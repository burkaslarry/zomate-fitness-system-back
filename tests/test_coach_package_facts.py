"""[F003][S005] Package money and original paper totals stay isolated from renewals."""
import json
from app import main
from app.coach_package_facts import package_money_facts, package_display_total
from app.course_payment_state import record_course_payment
from app.coach_sessions import build_coach_session_rows
from test_course_lesson_count_corrections import _seed


def test_package_facts_preserve_total_and_unknown_money(db_session):
    """[F003][S005] Remaining-only shells show purchased credits without invented payments."""
    _, course, _, _ = _seed(db_session, prior=9)
    category = db_session.get(main.CategoryEnrollment, course.legacy_category_enrollment_id)
    category.total_lessons = 10
    course.total_lessons = 1
    course.lesson_weekdays = str(course.scheduled_start.weekday())
    db_session.add(main.CoachSkill(coach_id=course.coach_id, course_category_id=category.course_category_id))
    db_session.flush()
    assert package_display_total(db_session, course) == 10
    rows = build_coach_session_rows(db_session, [course], coach_id=course.coach_id)
    assert rows
    assert rows[0]["lesson_no"] == 10
    assert rows[0]["total_lessons"] == 10
    assert package_money_facts(db_session, course)["amount_paid"] is None
    course.payment_state_json = "{}"
    course.total_lessons = 10
    assert package_display_total(db_session, course) == 10


def test_package_payment_history_is_confirmed_and_idempotent(db_session):
    """[F003][S005] Evidence replacement retains date; pending evidence is excluded."""
    _, course, _, _ = _seed(db_session)
    record_course_payment(course, amount=3000, total_amount=6000)
    first = package_money_facts(db_session, course)
    record_course_payment(course, amount=3000)
    facts = package_money_facts(db_session, course)
    assert facts["amount_total"] == 6000
    assert facts["amount_paid"] == 3000
    assert facts["payment_records"][0]["paid_at"] == first["payment_records"][0]["paid_at"]
    state = json.loads(course.payment_state_json)
    state["pending_payments"] = {"2": {"amount": 3000}}
    course.payment_state_json = json.dumps(state)
    assert package_money_facts(db_session, course)["amount_paid"] == 3000
