"""[F005][S003] Dashboard count alerts preserve exact template inputs and do not repeat."""

from types import SimpleNamespace
from datetime import datetime, timedelta
from unittest.mock import Mock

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
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client, now=start + timedelta(hours=23)) == "not_due"
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client, now=start + timedelta(days=1)) == "accepted"
    client.send_template.assert_called_once_with("85291234567", "zomate_admin_await_payment_process",
        language_code=alerts.settings.whatsapp_default_language, body_parameters=[coach.full_name, "2"])
    db_session.expire_all()
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client, now=start + timedelta(days=1)) == "not_due"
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
    assert alerts.check_pending_payment_alert(db_session, coach_id=coach.id, client=client) == "not_due"
    assert client.send_template.call_count == 1
    assert db_session.query(WhatsAppDispatch).one().payload["parameters"] == [coach.full_name, "1"]
