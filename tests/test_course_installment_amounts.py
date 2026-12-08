"""[F002][S003] Two-period and zero-valued installment registration."""

import json
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app import main
from app.models import CourseEnrollment
from app.schemas import CourseCreate
from test_client_payment_flow import _course, _dry_run


def payload(course, amounts, total=27208):
    """[F002][S003] Build the same installment payload as the registration wizard."""
    return dict(
        title="Renewal", branch_id=course.branch_id, coach_id=course.coach_id,
        student_ids=[course.student_id], scheduled_start=course.scheduled_start,
        scheduled_end=course.scheduled_end, total_lessons=10,
        total_installments=len(amounts), installment_amounts=amounts,
        payment_total_amount=total, whatsapp_reminder_opt_in=True,
    )


@pytest.mark.parametrize("amounts", [[14248, 12960], [14248, 12960, 0], [0, 27208]])
def test_registration_preserves_two_periods_and_zero_amounts(db_session, monkeypatch, amounts):
    """[F002][S003] Persist actual segments without changing zero to an omitted amount."""
    _, _, old = _course(db_session)
    monkeypatch.setattr(main, "dispatch_reminder", lambda *a, **k: _dry_run())
    result = main._create_course_impl(
        CourseCreate(**payload(old, amounts)), db_session, SimpleNamespace(role="ADMIN"),
    )
    segments = json.loads(db_session.get(CourseEnrollment, result.id).segment_pins_json)
    assert [s["amount_hkd"] for s in segments] == amounts
    assert len(segments) == len(amounts)
    assert segments[0]["lesson_from"] == 1
    assert segments[-1]["lesson_to"] == 10


@pytest.mark.parametrize("amounts", [[14248, 12959], [-1, 27209], [float("nan"), 27208], [float("inf"), 0], [0, 0]])
def test_registration_rejects_invalid_installment_totals(db_session, amounts):
    """[F002][S003] Equal displayed totals cannot bypass negative or non-finite validation."""
    _, _, course = _course(db_session)
    with pytest.raises(ValidationError):
        CourseCreate(**payload(course, amounts))
