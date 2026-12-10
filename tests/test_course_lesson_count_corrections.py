"""[F007][S005] Authoritative package counts preserve paper prior and fractional check-ins."""
import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app import main
from app.models import Attendance, AuditLog, CategoryEnrollment, CourseCategory
from app.schemas import CourseLessonCountsUpdate
from test_client_payment_flow import _course


def _seed(db, *, prior=0, duration=1.0):
    """[F007][S005] Seed a real duration-aware check-in and optional imported paper count."""
    student, _, course = _course(db)
    course.coach_time_confirmed = True
    course.scheduled_end = course.scheduled_start + timedelta(hours=duration)
    if prior:
        category = CourseCategory(name="Paper package")
        db.add(category)
        db.flush()
        cat = CategoryEnrollment(student_id=student.id, course_category_id=category.id,
                                 total_lessons=30 + prior, started_at=course.scheduled_start.date())
        db.add(cat)
        db.flush()
        course.legacy_category_enrollment_id = cat.id
        course.payment_state_json = json.dumps({"legacy_category": True})
        db.add(AuditLog(action="category_prior_lessons_import", student_id=student.id,
                        detail=json.dumps({"enrollment_id": cat.id, "delta": prior})))
    real = Attendance(student_id=student.id, course_id=course.id,
                      session_calendar_date=course.scheduled_start.date(),
                      attended_at=course.scheduled_start)
    db.add(real)
    main.apply_lesson_ledger_delta(db, student, 30 - duration, "test_balance")
    db.commit()
    return student, course, real, SimpleNamespace(role="ADMIN", username="qa")


def test_legacy_display_counts_and_patch_exclude_prior_from_debit(db_session):
    """[F004][S002] Imported paper attendance is displayed but never debited a second time."""
    student, course, real, user = _seed(db_session, prior=15)
    initial = main.admin_get_course_lesson_counts(course.id, db_session, user)
    assert (initial["total_lessons"], initial["attended_lessons"], initial["remaining_lessons"]) == (45, 16, 29)
    for target, balance in [(18, 27), (18, 27), (16, 29)]:
        result = main.admin_course_lesson_counts(course.id, CourseLessonCountsUpdate(attended_lessons=target), db_session, user)
        assert result["attended_lessons"] == target
        assert result["total_lessons"] == 45
        assert result["remaining_lessons"] == 45 - target
        assert result["lesson_balance"] == balance
    assert db_session.get(Attendance, real.id) is real
    result = main.admin_course_lesson_counts(course.id, CourseLessonCountsUpdate(attended_lessons=15), db_session, user)
    assert result["attended_lessons"] == 15
    assert main._lesson_balance_sum(db_session, student.id) == 30
    assert db_session.get(Attendance, real.id) is real


def test_half_credit_source_uses_duration_and_integer_correction_delta(db_session):
    """[F004][S002] A real 0.5 credit survives add, replay, refund and invalid fractional delta."""
    student, course, real, user = _seed(db_session, prior=15, duration=0.5)
    result = main.admin_get_course_lesson_counts(course.id, db_session, user)
    assert (result["attended_lessons"], result["remaining_lessons"]) == (15.5, 29.5)
    # [F007][S005] Exercise public half-credit schema and route conversion together.
    for target, balance in [(17.5, 27.5), (17.5, 27.5), (15.5, 29.5)]:
        result = main.admin_course_lesson_counts(course.id, CourseLessonCountsUpdate(attended_lessons=target, reason="paper correction"), db_session, user)
        assert result["attended_lessons"] == target
        assert result["lesson_balance"] == balance
    for invalid in [15, 16, 46.5]:
        with pytest.raises(HTTPException):
            main.admin_course_lesson_counts(course.id, SimpleNamespace(attended_lessons=invalid, reason=None), db_session, user)
    assert main.course_redeemed_credits(db_session, course) == 0.5
    assert main._lesson_balance_sum(db_session, student.id) == 29.5
    assert db_session.get(Attendance, real.id) is real


def test_paper_seven_to_six_refunds_once_and_preserves_total(db_session, monkeypatch):
    """[F004][S002] Master corrects imported 7 to 6 without inventing attendance or changing package total."""
    student, course, real, user = _seed(db_session, prior=7)
    db_session.delete(real)
    course.total_lessons = 3
    category = db_session.get(CategoryEnrollment, course.legacy_category_enrollment_id)
    category.total_lessons = 10
    main.apply_lesson_ledger_delta(db_session, student, -26, "test_balance")
    db_session.commit()
    monkeypatch.setattr(main, "_notify_student_course_updated", lambda *args: None)
    for _ in range(2):
        result = main.admin_course_lesson_counts(course.id,
            CourseLessonCountsUpdate(total_lessons=10, attended_lessons=6, reason="Correct import typo"), db_session, user)
        assert (result["total_lessons"], result["attended_lessons"], result["remaining_lessons"]) == (10, 6, 4)
        assert result["lesson_balance"] == 4
    assert course.total_lessons == 4
    assert db_session.query(Attendance).count() == 0
    assert main._category_prior_lessons_imported(db_session, student.id, category.id) == 6


def test_import_correction_cannot_reduce_real_attendance(db_session, monkeypatch):
    """[F004][S002] Correcting paper history cannot erase a real check-in or refund its debit."""
    student, course, real, user = _seed(db_session, prior=7)
    balance = main._lesson_balance_sum(db_session, student.id)
    with pytest.raises(HTTPException) as error:
        main.admin_course_lesson_counts(course.id,
            CourseLessonCountsUpdate(attended_lessons=0, reason="Invalid correction"), db_session, user)
    assert error.value.status_code == 400
    assert main._lesson_balance_sum(db_session, student.id) == balance
    assert db_session.get(Attendance, real.id) is real
    assert main._category_prior_lessons_imported(db_session, student.id, course.legacy_category_enrollment_id) == 7


def test_internal_helper_keeps_redemption_contract_for_initial_confirmation(db_session):
    """[F004][S002] Internal confirmation adds credits to redemption without subtracting prior."""
    _, course, real, user = _seed(db_session, prior=15, duration=1.5)
    current = main.course_redeemed_credits(db_session, course)
    result = main._set_course_attended_lessons(db_session, course, current + 2, user, "payment_confirmation")
    assert result["redeemed_lessons"] == 3.5
    assert result["attended_lessons"] == 18.5
    assert result["remaining_lessons"] == result["lesson_balance"] == 26.5
    assert db_session.get(Attendance, real.id) is real
    assert db_session.query(Attendance).filter_by(remarks="admin_course_count_adjustment").count() == 2


def test_ordinary_linked_course_keeps_capacity_and_excludes_category_prior(db_session):
    """[F004][S002] A ledger link does not turn a new course into a remaining-only legacy shell."""
    student, course, _, user = _seed(db_session, prior=15)
    course.payment_state_json = "{}"
    category = db_session.get(CategoryEnrollment, course.legacy_category_enrollment_id)
    main._sync_legacy_shell_total_lessons(db_session, course, category, student)
    assert course.total_lessons == 30
    counts = main.admin_get_course_lesson_counts(course.id, db_session, user)
    assert counts["attended_lessons"] == 1
    assert counts["total_lessons"] == 30
    course.payment_state_json = json.dumps({"legacy_category": True})
    category.total_lessons = 40
    main._sync_legacy_shell_total_lessons(db_session, course, category, student)
    assert course.total_lessons == 25


@pytest.mark.parametrize("deleted_entity", ["course_enrollments", "students"])
def test_authoritative_counts_hide_soft_deleted_packages(db_session, deleted_entity):
    """[F004][S002] The count read follows the same deletion boundaries as the correction."""
    from app.models import DeletedRecord

    student, course, _, user = _seed(db_session)
    entity_id = course.id if deleted_entity == "course_enrollments" else student.id
    db_session.add(DeletedRecord(entity_type=deleted_entity, entity_id=entity_id))
    db_session.commit()
    with pytest.raises(HTTPException) as error:
        main.admin_get_course_lesson_counts(course.id, db_session, user)
    assert error.value.status_code == 404
