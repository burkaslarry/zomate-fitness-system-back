"""[F005][S003] Durable count-increase alerts using the dashboard's pending-payment projection."""

import asyncio
from datetime import datetime

from sqlalchemy.exc import IntegrityError

from .config import settings
from .database import db_session
from .logutil import log_event
from .models import AdminPaymentAlertState, Coach, WhatsAppDispatch, WhatsAppLog
from .payment_records import build_payment_records
from .whatsapp_business import get_whatsapp_client, normalize_whatsapp_phone

TEMPLATE = "zomate_admin_await_payment_process"

# [F005][S003] Route templates, not raw user-controlled path fragments; unrelated writes never scan payments.
PAYMENT_MUTATION_ROUTES = frozenset({
    "/api/onboarding", "/api/v1/students/register", "/api/renewals", "/api/renewal",
    "/api/members/{hkid}/receipts", "/api/members/by-id/{student_id}/receipts",
    "/api/admin/payment-records/import", "/api/admin/payment-records/{record_type}/{ref_id}",
    "/api/admin/installment-plans/{plan_id}/payments/{installment_no}/confirm",
    "/api/admin/installment-plans/{plan_id}/payments/{installment_no}/amount",
    "/api/admin/installment-plans/{plan_id}/payments/{installment_no}/no-document",
    "/api/admin/installment-plans/{plan_id}/payments/{installment_no}/unconfirm",
    "/api/admin/students/{student_id}/category-enrollment",
    "/api/admin/courses", "/api/coach/register-course", "/api/admin/courses/{course_id}",
    "/api/admin/courses/{course_id}/installment-paid", "/api/admin/courses/{course_id}/installment-no-upload",
    "/api/coach/students/{student_id}/receipts",
})


def is_payment_mutation(route_path):
    """[F005][S003] Match only known routes that change the pending-payment projection."""
    return route_path in PAYMENT_MUTATION_ROUTES


def check_pending_payment_alert(db, *, coach_id=None, client=None, now=None):
    """[F005][S003] Commit one send claim before provider I/O; never auto-retry uncertain sends."""
    client = client or get_whatsapp_client()
    coach = db.get(Coach, coach_id or settings.admin_payment_alert_coach_id) if (coach_id or settings.admin_payment_alert_coach_id) else None
    if not coach or not coach.active or not normalize_whatsapp_phone(coach.phone):
        return "recipient_not_configured"
    if not client.enabled or not client.configured:
        return "disabled"
    # [F005][S003] Lock before reading the count so concurrent workers cannot send the same increase.
    state = db.query(AdminPaymentAlertState).filter_by(id=1).with_for_update().first()
    now = now or datetime.utcnow()
    rows = build_payment_records(db, status="pending_confirmation")
    ids = sorted({row["id"] for row in rows})
    if state is None:
        db.add(AdminPaymentAlertState(id=1, pending_ids=ids, checked_at=now))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
        return "baseline"
    previous = set(state.pending_ids)
    state.pending_ids = ids
    state.checked_at = now
    if len(ids) <= len(previous):
        db.commit()
        return "unchanged"
    # [F005][S003] A previously claimed payment cannot notify twice, even if removed and resubmitted.
    claimed_ids = set()
    for (saved_payload,) in db.query(WhatsAppDispatch.payload).filter(WhatsAppDispatch.payload["name"].as_string() == TEMPLATE).all():
        if saved_payload.get("name") == TEMPLATE:
            claimed_ids.update(saved_payload.get("record_ids", []))
    new_ids = set(ids) - previous - claimed_ids
    if not new_ids:
        db.commit()
        return "unchanged"
    name = coach.full_name
    message = f"你好，{name}。現正有 待確認付款{len(ids)} 筆\n\n請登入管理員後台查看及處理。如已處理，請以後台最新狀態為準。"
    log = WhatsAppLog(student_id=rows[0]["student_id"], recipient=normalize_whatsapp_phone(coach.phone), message=message)
    db.add(log)
    db.flush()
    payload = {"name": TEMPLATE, "language": settings.whatsapp_default_language, "parameters": [name, str(len(ids))], "record_ids": sorted(new_ids)}
    dispatch = WhatsAppDispatch(log_id=log.id, payload=payload, retry_state="sending")
    db.add(dispatch)
    db.commit()
    # [F005][S003] A crash/transport error leaves an uncertain claim, not an automatic duplicate.
    try:
        result = client.send_template(log.recipient, TEMPLATE, language_code=payload["language"], body_parameters=payload["parameters"])
        accepted = result.ok and not result.dry_run and bool(result.message_id)
        dispatch.retry_state = "accepted" if accepted else "uncertain" if result.uncertain else "failed"
        dispatch.message_id = result.message_id
        dispatch.last_error = result.error
    except Exception:
        dispatch.retry_state = "uncertain"
        dispatch.last_error = "Provider call interrupted; verify delivery before retry."
    if dispatch.retry_state != "accepted":
        log.message = "[send_failed:admin_payment_alert] " + message
    db.commit()
    return dispatch.retry_state


def payment_alert_tick():
    """[F005][S003] Separate session means monitoring never commits an in-flight payment request."""
    with db_session() as db:
        return check_pending_payment_alert(db)


def signal_payment_alert(app):
    """[F005][S003] Wake the startup-owned worker; no network I/O or task per request."""
    wakeup = getattr(app.state, "_payment_alert_wakeup", None)
    if wakeup is not None:
        wakeup.set()


async def payment_alert_loop(wakeup):
    """[F005][S003] Successful writes wake an immediate check; daily reconciliation catches missed signals."""
    while True:
        wakeup.clear()
        try:
            await asyncio.to_thread(payment_alert_tick)
        except Exception:
            log_event("[F005][S003] admin_payment_alert_tick_failed")
        try:
            await asyncio.wait_for(wakeup.wait(), timeout=86400)
        except asyncio.TimeoutError:
            pass
