"""[F004][S001] Dashboard cash totals from confirmed payment facts, never receipt uploads alone."""

import json
from datetime import date, datetime
from decimal import Decimal

from sqlalchemy import select

from .course_payment_state import course_payment_state
from .models import CategoryEnrollment, CourseEnrollment, DeletedRecord, InstallmentPayment, InstallmentPlan
from .timezone import hk_calendar_date


def build_payment_summary(db, today: date) -> dict:
    """[F004][S001] Count course snapshots and category payments once; use HKT confirmation dates."""
    deleted_students = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    deleted_courses = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "course_enrollments")
    courses = db.query(CourseEnrollment).filter(
        ~CourseEnrollment.student_id.in_(deleted_students), ~CourseEnrollment.id.in_(deleted_courses)
    ).all()
    entries = []
    mirrored_periods = set()
    confirmed_receipts = set()
    seen_receipts = set()
    # [F004][S001] Resolve confirmed evidence first, so stale pending copies cannot inflate totals.
    for course in courses:
        state = course_payment_state(course)
        for key, payment in (state.get("payments") or {}).items():
            if not isinstance(payment, dict):
                continue
            entries.append(("paid", payment))
            if payment.get("receipt_id"):
                confirmed_receipts.add(payment["receipt_id"])
            if course.legacy_category_enrollment_id:
                period = int(key.split(":")[-1]) if key.startswith("installment:") else None
                mirrored_periods.add((course.legacy_category_enrollment_id, period))
    for course in courses:
        state = course_payment_state(course)
        pending = state.get("pending_payments") or {}
        for key, payment in pending.items():
            if isinstance(payment, dict):
                entries.append(("pending", payment))
                if course.legacy_category_enrollment_id:
                    mirrored_periods.add((course.legacy_category_enrollment_id, int(key) if str(key).isdigit() else None))
        # [F004][S001] Waived document periods still await confirmation, including unknown amounts.
        waived = json.loads(course.no_upload_installment_nos_json or "[]")
        for segment in json.loads(course.segment_pins_json or "[]"):
            number = segment.get("installment_no")
            if number in waived and not segment.get("paid") and not any(k in pending for k in (str(number), "full", "unassigned")):
                entries.append(("pending", {"amount": segment.get("amount_hkd")}))
                if course.legacy_category_enrollment_id:
                    mirrored_periods.add((course.legacy_category_enrollment_id, number))
    # [F004][S001] The paper/category ledger may mirror course confirmation; suppress those copies.
    for payment, category_id in db.query(InstallmentPayment, CategoryEnrollment.id).join(
        InstallmentPlan, InstallmentPayment.installment_plan_id == InstallmentPlan.id
    ).join(CategoryEnrollment, InstallmentPlan.enrollment_id == CategoryEnrollment.id).filter(
        InstallmentPlan.status == "active", ~CategoryEnrollment.student_id.in_(deleted_students)
    ).all():
        if (category_id, payment.installment_no) in mirrored_periods or (category_id, None) in mirrored_periods:
            continue
        if payment.paid_at or payment.proof_receipt_id or payment.no_document_required:
            entries.append(("paid" if payment.paid_at else "pending", {
                "amount": payment.amount, "paid_at": payment.paid_at, "receipt_id": payment.proof_receipt_id,
            }))
    daily = monthly = pending_total = Decimal("0")
    unknown = undated = 0
    # [F004][S001] Confirmed category evidence also supersedes stale pending course evidence.
    confirmed_receipts.update(p.get("receipt_id") for status, p in entries if status == "paid" and p.get("receipt_id"))
    for status, payment in sorted(entries, key=lambda entry: entry[0] != "paid"):
        receipt_id = payment.get("receipt_id")
        if status == "pending" and receipt_id in confirmed_receipts:
            continue
        if receipt_id and receipt_id in seen_receipts:
            continue
        if receipt_id:
            seen_receipts.add(receipt_id)
        raw = payment.get("amount")
        if raw is None:
            if status == "pending":
                unknown += 1
            continue
        amount = Decimal(str(raw))
        if status == "pending":
            pending_total += amount
            continue
        paid_at = payment.get("paid_at")
        if not paid_at:
            undated += 1
            continue
        paid_date = hk_calendar_date(datetime.fromisoformat(paid_at) if isinstance(paid_at, str) else paid_at)
        if paid_date == today:
            daily += amount
        if paid_date.year == today.year and paid_date.month == today.month:
            monthly += amount
    return {
        "date": today.isoformat(), "month": today.strftime("%Y-%m"),
        "confirmed_today": float(daily.quantize(Decimal("0.01"))),
        "confirmed_this_month": float(monthly.quantize(Decimal("0.01"))),
        "pending_amount": float(pending_total.quantize(Decimal("0.01"))),
        "pending_unknown_amount_count": unknown, "confirmed_undated_count": undated,
    }
