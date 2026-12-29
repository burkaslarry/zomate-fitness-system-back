"""[F005][S003] Dashboard count alerts preserve exact template inputs and do not repeat."""

from types import SimpleNamespace
from datetime import datetime, timedelta
from unittest.mock import Mock
import asyncio

from app import admin_payment_alerts as alerts
from app.models import AdminPaymentAlertState, Coach, Student, WhatsAppDispatch, WhatsAppLog
from test_admin_installments import _seed


def test_count_increase_sends_once_with_current_total(db_session, monkeypatch):
    """[F005][S003] Baseline, increase, restart-equivalent repeat and decrease share one durable state."""
    _seed(db_session)
    coach = db_session.query(Coach).one()
    student = db_session.query(Student).first()
    coach.phone = "91234567"
    db_session.commit()
    rows = [{"id": "renewal-1", "student_id": student.id}]
    monkeypatch.setattr(alerts, "build_payment_records", lambda db, **kw: rows)
    client = Mock(enabled=True, configured=True)
    client.send_template.return_value = SimpleNamespace(ok=True, dry_run=False, message_id="wamid.test", uncertain=False, error=None)
    start = datetime(2026, 12, 28, 0, 0)
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client, now=start) == "baseline"
    client.send_template.assert_not_called()
    rows.append({"id": "installment-2", "student_id": student.id})
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client, now=start + timedelta(seconds=1)) == "accepted"
    client.send_template.assert_called_once_with("85291234567", "zomate_admin_await_payment_process",
        language_code=alerts.settings.whatsapp_default_language, body_parameters=[coach.full_name, "2"])
    db_session.expire_all()
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client, now=start + timedelta(seconds=2)) == "unchanged"
    rows.pop(0)
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client, now=start + timedelta(days=2)) == "unchanged"
    # [F005][S003] Same-sized replacement does not meet the requested count-increase condition.
    rows[0] = {"id": "renewal-3", "student_id": student.id}
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client, now=start + timedelta(days=3)) == "unchanged"
    assert client.send_template.call_count == 1
    assert db_session.query(WhatsAppLog).count() == 1
    assert db_session.query(WhatsAppDispatch).one().retry_state == "accepted"


def test_missing_recipient_or_disabled_does_not_claim(db_session, monkeypatch):
    """[F005][S003] No guessed recipient or pretend successful disabled send."""
    monkeypatch.setattr(alerts.settings, "admin_payment_alert_coach_id", None)
    client = Mock(enabled=False, configured=False)
    assert alerts.check_pending_payment_alert(db_session, client=client) == "recipient_not_configured"
    assert db_session.query(AdminPaymentAlertState).count() == 0
    client.send_template.assert_not_called()


def test_uncertain_send_is_not_automatically_repeated(db_session, monkeypatch):
    """[F005][S003] A timeout may already have delivered; keep one claim and its original payload."""
    _seed(db_session)
    coach = db_session.query(Coach).one()
    student = db_session.query(Student).first()
    coach.phone = "91234567"
    db_session.add(AdminPaymentAlertState(id=1, pending_ids=[]))
    db_session.commit()
    monkeypatch.setattr(alerts, "build_payment_records", lambda db, **kw: [{"id": "receipt-1", "student_id": student.id}])
    client = Mock(enabled=True, configured=True)
    client.send_template.side_effect = TimeoutError()
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client) == "uncertain"
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client) == "unchanged"
    assert client.send_template.call_count == 1
    assert db_session.query(WhatsAppDispatch).one().payload["parameters"] == [coach.full_name, "1"]
    # [F005][S003] Removing and resubmitting the same payment must not cause another uncertain send.
    monkeypatch.setattr(alerts, "build_payment_records", lambda db, **kw: [])
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client) == "unchanged"
    monkeypatch.setattr(alerts, "build_payment_records", lambda db, **kw: [{"id": "receipt-1", "student_id": student.id}])
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client) == "unchanged"
    assert client.send_template.call_count == 1


def test_write_response_signals_worker_but_reads_and_errors_do_not():
    """[F005][S003] The HTTP integration triggers only successful mutations and preserves responses."""
    from app.main import reject_oversized_body

    async def exercise():
        """[F005][S003] Isolated request fixtures never send real WhatsApp messages."""
        for method, status, expected in [("POST", 200, True), ("PATCH", 201, True), ("DELETE", 204, True), ("GET", 200, False), ("POST", 400, False)]:
            wakeup = asyncio.Event()
            request = SimpleNamespace(method=method, headers={}, scope={"route": SimpleNamespace(path="/api/renewals")}, app=SimpleNamespace(state=SimpleNamespace(_payment_alert_wakeup=wakeup)))
            response = SimpleNamespace(status_code=status)

            async def next_handler(_request):
                """[F005][S003] Simulate a completed business request."""
                return response

            assert await reject_oversized_body(request, next_handler) is response
            assert wakeup.is_set() is expected

    asyncio.run(exercise())


def test_unrelated_writes_do_not_trigger_payment_projection():
    """[F005][S003] Check-in, scheduling, auth and message retries are not payment mutations."""
    for path in ["/api/checkin", "/api/auth/login", "/api/coach/courses/{course_id}", "/api/admin/whatsapp-logs/{log_id}/resend", ""]:
        assert not alerts.is_payment_mutation(path)
    for path in ["/api/renewals", "/api/coach/students/{student_id}/receipts", "/api/admin/courses/{course_id}/installment-no-upload"]:
        assert alerts.is_payment_mutation(path)


def test_worker_checks_on_startup_and_immediate_signal(monkeypatch):
    """[F005][S003] No 24-hour delay after a write, and shutdown cancels the waiting worker."""
    async def exercise():
        """[F005][S003] Wait on deterministic events, not timing sleeps."""
        wakeup, checked = asyncio.Event(), asyncio.Event()
        loop = asyncio.get_running_loop()
        calls = []

        def tick():
            """[F005][S003] Mock provider-free worker tick."""
            calls.append(True)
            loop.call_soon_threadsafe(checked.set)

        monkeypatch.setattr(alerts, "payment_alert_tick", tick)
        task = asyncio.create_task(alerts.payment_alert_loop(wakeup))
        try:
            await asyncio.wait_for(checked.wait(), timeout=5)
            checked.clear()
            wakeup.set()
            await asyncio.wait_for(checked.wait(), timeout=5)
            assert len(calls) == 2
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    asyncio.run(exercise())
