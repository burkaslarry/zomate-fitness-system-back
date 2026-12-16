"""[F007][S005] Manual resend recovery, authorization, consent and duplicate prevention."""

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import main, whatsapp_retry as retry
from app.models import Student, WhatsAppLog, WhatsAppDispatch
from app.whatsapp_business import WhatsAppSendResult


@pytest.fixture
def failed_log(db_session):
    """[F007][S005] Historical failure with a saved exact template payload."""
    student = Student(full_name="Test Student", phone="85290000000", hkid="T123",
                      whatsapp_reminder_opt_in=True)
    db_session.add(student)
    db_session.flush()
    log = WhatsAppLog(student_id=student.id, recipient=student.phone,
                      message="[send_failed:Authentication Error] historical notification")
    db_session.add(log)
    db_session.flush()
    db_session.add(WhatsAppDispatch(log_id=log.id, payload={"name": "approved", "language": "zh_HK",
                                                          "parameters": ["historical", "8"]}))
    db_session.commit()
    return log


def sender(monkeypatch, result, calls):
    """[F007][S005] Capture calls without contacting Meta."""
    class Client:
        """[F007][S005] Provider stub with real-send readiness."""
        enabled = configured = True

        def send_template(self, *args, **kwargs):
            """[F007][S005] Capture arguments and expose configured result."""
            calls.append((args, kwargs))
            return result
    monkeypatch.setattr(retry, "get_whatsapp_client", Client)


def test_accepted_retry_cannot_be_repeated(db_session, failed_log, monkeypatch):
    """[F007][S005] Accept once, retain original evidence, refuse another send."""
    calls = []
    sender(monkeypatch, WhatsAppSendResult(ok=True, dry_run=False, message_id="wamid.test"), calls)
    assert retry.retry_log(db_session, failed_log.id, "staff")["ok"]
    with pytest.raises(HTTPException) as exc:
        retry.retry_log(db_session, failed_log.id, "staff")
    assert exc.value.status_code == 409
    assert len(calls) == 1
    assert calls[0][1]["body_parameters"] == ["historical", "8"]
    assert failed_log.message.startswith("[send_failed:")
    row = db_session.get(WhatsAppDispatch, failed_log.id)
    assert row.retry_count == 1 and row.retried_by == "staff"


@pytest.mark.parametrize("uncertain", [False, True])
def test_failure_retry_policy(db_session, failed_log, monkeypatch, uncertain):
    """[F007][S005] Only definite provider rejections unlock another attempt."""
    calls = []
    sender(monkeypatch, WhatsAppSendResult(ok=False, dry_run=False, error="provider failure",
                                           uncertain=uncertain), calls)
    result = retry.retry_log(db_session, failed_log.id, "staff")
    assert result["retry_state"] == ("uncertain" if uncertain else "failed")
    if uncertain:
        with pytest.raises(HTTPException):
            retry.retry_log(db_session, failed_log.id, "staff")
        assert len(calls) == 1
    else:
        retry.retry_log(db_session, failed_log.id, "staff")
        assert len(calls) == 2


def test_opt_out_blocks_retry(db_session, failed_log, monkeypatch):
    """[F007][S005] Current opt-out wins even for a previously permitted notification."""
    failed_log.student.whatsapp_reminder_opt_in = False
    db_session.commit()
    calls = []
    sender(monkeypatch, WhatsAppSendResult(ok=True, dry_run=False), calls)
    with pytest.raises(HTTPException):
        retry.retry_log(db_session, failed_log.id, "staff")
    assert calls == []


def test_historical_checkin_recovers_original_values(monkeypatch):
    """[F007][S005] Preserve historical reservations and package balances without DB inference."""
    monkeypatch.setattr(retry, "resolve_meta_template", lambda key: {
        "name": key, "language": "zh_HK", "body_params": ["checkin_time", "lessons_remaining", "lesson_balance"]})
    result = retry.recover_payload("[send_failed:Authentication Error] 【Zomate 簽到確認】\n"
        "Test，你已成功簽到。\n課程：Course\n簽到時間（香港）：2026-12-12 12:59\n"
        "本課程剩餘堂數：8 堂；已預約：2026-12-29\n各 package 剩餘堂數：\n"
        "· Course：剩 8 堂\n", "Test")
    assert result["parameters"] == ["2026-12-12 12:59", "8 堂；已預約：2026-12-29",
                                      "Course 剩8堂；Course：已預約：2026-12-29"]


def test_unknown_legacy_message_refused():
    """[F007][S005] Unknown formats must not select an unrelated approved template."""
    with pytest.raises(ValueError):
        retry.recover_payload("[send_failed:Authentication Error] unknown text", "Test")


def test_legacy_empty_packages(monkeypatch):
    """[F007][S005] An explicit empty historical package list retains the original dash."""
    monkeypatch.setattr(retry, "resolve_meta_template", lambda key: {
        "name": key, "language": "zh_HK", "body_params": ["lesson_balance"]})
    result = retry.recover_payload("[send_failed:Authentication Error] 【Zomate 簽到確認】\n"
        "各 package 剩餘堂數：\n（未有可扣堂 package）", "Test")
    assert result["parameters"] == ["—"]


def test_resend_endpoint_requires_staff(monkeypatch):
    """[F007][S005] Anonymous callers cannot trigger live messages."""
    with TestClient(main.app) as client:
        assert client.post("/api/admin/whatsapp-logs/1/resend").status_code == 401
