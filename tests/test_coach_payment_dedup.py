"""[F004][S002] Explicit links deduplicate mirrors without hiding separate purchases."""

import json
from datetime import datetime
from types import SimpleNamespace

import pytest

from app import main
from app.models import CategoryEnrollment, Coach, CourseEnrollment
from test_admin_installments import _seed


@pytest.mark.parametrize("legacy", [False, True])
def test_linked_plan_has_one_payment_card(db_session, legacy):
    """[F004][S002] Course sales win; legacy shells retain category-plan payment controls."""
    _, bob = _seed(db_session)
    coach = db_session.query(Coach).one()
    ledger = db_session.query(CategoryEnrollment).filter_by(student_id=bob.id).one()
    course = CourseEnrollment(title="Yoga", student_id=bob.id, coach_id=coach.id,
        branch_id=coach.branch_id, total_lessons=10, checkin_pin="12345",
        scheduled_start=datetime(2026, 12, 28, 10), scheduled_end=datetime(2026, 12, 28, 11),
        legacy_category_enrollment_id=ledger.id,
        payment_state_json=json.dumps({"legacy_category": True}) if legacy else None,
        segment_pins_json=json.dumps([
            {"installment_no": 1, "lesson_from": 1, "lesson_to": 5, "pin": "12345", "paid": True, "amount_hkd": 1000},
            {"installment_no": 2, "lesson_from": 6, "lesson_to": 10, "pin": "", "paid": False, "amount_hkd": 1000}]))
    db_session.add(course)
    db_session.commit()
    result = main.coach_student_payments(coach.id, db_session, SimpleNamespace(role="ADMIN"))
    cards = [row for row in result if row.student_id == bob.id]
    assert len(cards) == 1
    assert cards[0].course_id == course.id
    assert cards[0].is_installment
    assert cards[0].installment_source == ("category" if legacy else "course")
    # [F004][S002] A separate purchase must not disappear just because its title matches.
    course.legacy_category_enrollment_id = None
    db_session.commit()
    result = main.coach_student_payments(coach.id, db_session, SimpleNamespace(role="ADMIN"))
    assert len([row for row in result if row.student_id == bob.id]) == 2
