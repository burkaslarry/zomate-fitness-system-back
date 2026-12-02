"""[F005][S003] Unit tests for WhatsApp Business API helpers."""

import hashlib
import hmac
import json

import pytest

from fastapi.testclient import TestClient

from app.whatsapp_business import build_body_parameters, normalize_whatsapp_phone, resolve_meta_template, verify_whatsapp_webhook_signature


def test_normalize_whatsapp_phone_hk_local() -> None:
    assert normalize_whatsapp_phone("93103031") == "85293103031"


def test_normalize_whatsapp_phone_hk_with_country_code() -> None:
    assert normalize_whatsapp_phone("+85293103031") == "85293103031"
    assert normalize_whatsapp_phone("+852 93103031") == "85293103031"


def test_build_body_parameters_order() -> None:
    params = build_body_parameters(["student_name", "pin"], {"student_name": "Larry", "pin": "10192"})
    assert params == ["Larry", "10192"]


def test_resolve_meta_template_empty_when_unset(monkeypatch) -> None:
    from app.config import get_settings

    get_settings.cache_clear()
    monkeypatch.delenv("WHATSAPP_TEMPLATE_MAP", raising=False)
    assert resolve_meta_template("payment_student_full") is None


def test_verify_whatsapp_webhook_signature_valid() -> None:
    secret = "test_app_secret"
    body = b'{"object":"whatsapp_business_account","entry":[]}'
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    assert verify_whatsapp_webhook_signature(body, f"sha256={digest}", secret) is True


@pytest.mark.parametrize("raw", ["", "{}", "{invalid", "[]"])
def test_student_booking_uses_approved_fallback(monkeypatch, raw) -> None:
    """[F005][S003] Missing deployment mapping still reaches the Meta sender."""
    from app import whatsapp_business as wa

    monkeypatch.setattr(wa.settings, "whatsapp_template_map", raw)
    calls = []

    class Sender:
        """[F005][S003] Capture provider invocation without sending messages."""

        def send_template(self, phone, name, **kwargs):
            """[F005][S003] Return acceptance only for the captured test request."""
            calls.append((phone, name, kwargs))
            return wa.WhatsAppSendResult(ok=True, dry_run=False, template_name=name, message_id="stub")

    monkeypatch.setattr(wa, "get_whatsapp_client", Sender)
    result = wa.dispatch_reminder(
        "85290000000", "preview with PIN", template_key="schedule_booking_student",
        template_context={"pin": "12345", "next_lesson_date": "2026-12-10 17:00"},
    )
    assert result.ok and not result.dry_run
    assert calls == [("85290000000", "zomate_booking_confirmation", {"language_code": "zh_HK", "body_parameters": []})]
    assert "schedule_booking_student" in wa.WhatsAppBusinessClient().status()["template_map_keys"]


def test_student_booking_explicit_mapping_wins(monkeypatch) -> None:
    """[F005][S003] An explicitly approved dedicated template keeps its variable order."""
    from app import whatsapp_business as wa

    monkeypatch.setattr(wa.settings, "whatsapp_template_map", json.dumps({
        "schedule_booking_student": {"name": "dedicated", "language": "en", "body_params": ["pin", "coach_name"]},
    }))
    assert wa.resolve_meta_template("schedule_booking_student") == {
        "name": "dedicated", "language": "en", "body_params": ["pin", "coach_name"],
    }
    assert wa.resolve_meta_template("unknown_event") is None


def test_booking_log_records_actual_approved_body(monkeypatch, db_session) -> None:
    """[F005][S003] Accepted generic notices must not claim the PIN preview was sent."""
    from app import main
    from app.models import Student, WhatsAppLog
    from app.whatsapp_business import BOOKING_CONFIRMATION_BODY, BOOKING_CONFIRMATION_NAME, WhatsAppSendResult

    student = Student(full_name="Booking log test", phone="+85290000000", whatsapp_reminder_opt_in=True)
    db_session.add(student)
    db_session.flush()
    monkeypatch.setattr(main, "dispatch_reminder", lambda *args, **kwargs: WhatsAppSendResult(
        ok=True, dry_run=False, template_name=BOOKING_CONFIRMATION_NAME, message_id="stub",
    ))
    main.log_whatsapp(db_session, student, student.phone, "preview PIN 12345",
                      template_key="schedule_booking_student", template_context={})
    db_session.flush()
    log = db_session.query(WhatsAppLog).filter_by(student_id=student.id).one()
    assert log.message == "[api_accepted] " + BOOKING_CONFIRMATION_BODY


def test_verify_whatsapp_webhook_signature_rejects_tampered_body() -> None:
    secret = "test_app_secret"
    body = b'{"object":"whatsapp_business_account","entry":[]}'
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    assert verify_whatsapp_webhook_signature(b'{"object":"evil"}', f"sha256={digest}", secret) is False


def test_verify_whatsapp_webhook_signature_rejects_missing_header() -> None:
    assert verify_whatsapp_webhook_signature(b"{}", None, "secret") is False


def test_whatsapp_webhook_post_requires_signature(monkeypatch) -> None:
    from app import main

    monkeypatch.setattr(main.settings, "whatsapp_app_secret", "test_app_secret")

    client = TestClient(main.app)
    payload = {"object": "whatsapp_business_account", "entry": []}
    response = client.post("/api/webhooks/whatsapp", json=payload)
    assert response.status_code == 403

    body = json.dumps(payload).encode("utf-8")
    digest = hmac.new(b"test_app_secret", body, hashlib.sha256).hexdigest()
    response = client.post(
        "/api/webhooks/whatsapp",
        content=body,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": f"sha256={digest}"},
    )
    assert response.status_code == 200
    assert response.json() == {"ok": True}
