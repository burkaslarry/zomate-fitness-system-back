"""[F003][S007] Renewals never revive imported packages or borrow their history."""
import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from app import main
from app.models import AuditLog, CategoryEnrollment, CourseEnrollment
from test_course_lesson_count_corrections import _seed


def test_renewal_does_not_reset_paper_or_refund_credits(db_session):
    """[F002][S003] Reusing the category link must not mutate its original purchase."""
    student, original, _, user = _seed(db_session, prior=9)
    category = db_session.get(CategoryEnrollment, original.legacy_category_enrollment_id)
    before_balance = main._lesson_balance_sum(db_session, student.id)
    payload = SimpleNamespace(course_category_id=category.course_category_id, partner_phone=None,
        lessons_already_taken=0, total_lessons=10, total_installments=1)
    main._link_reg_course_category_ledger(db_session, student=student, course_enr=original, payload=payload, user=user)
    db_session.flush()
    assert category.total_lessons == 39
    assert main._category_prior_lessons_imported(db_session, student.id, category.id) == 9
    assert main._lesson_balance_sum(db_session, student.id) == before_balance


def test_corrupted_legacy_total_uses_pre_renewal_paper_audit(db_session):
    """[F003][S007] Recover the original 9/10 history even after an earlier renewal reset it."""
    student, original, _, _ = _seed(db_session, prior=9)
    category = db_session.get(CategoryEnrollment, original.legacy_category_enrollment_id)
    category.total_lessons = 10
    original.total_lessons = 10
    original.created_at = main.datetime.utcnow() - timedelta(days=10)
    db_session.add(AuditLog(action="category_enrollment_create", student_id=student.id,
        detail=json.dumps({"enrollment_id": category.id, "lessons": 10}), created_at=original.created_at))
    renewal = CourseEnrollment(title="Renewal", student_id=student.id, coach_id=original.coach_id,
        branch_id=original.branch_id, total_lessons=10, checkin_pin="54321",
        scheduled_start=original.scheduled_start, scheduled_end=original.scheduled_end,
        legacy_category_enrollment_id=category.id, created_at=main.datetime.utcnow()+timedelta(seconds=1))
    db_session.add(renewal)
    db_session.flush()
    db_session.add(AuditLog(action="category_prior_lessons_import", student_id=student.id,
        detail=json.dumps({"enrollment_id":category.id,"delta":-9}), created_at=renewal.created_at))
    db_session.flush()
    main._sync_legacy_shell_total_lessons(db_session, original, category, student)
    assert original.total_lessons == 1
    assert main.course_redeemed_credits(db_session, original) == 1
    assert renewal.total_lessons == 10


def test_exhausted_package_cannot_spend_another_packages_balance(db_session, monkeypatch):
    """[F003][S003] A valid schedule and positive account balance cannot bypass course capacity."""
    student, course, _, _ = _seed(db_session)
    course.total_lessons = 1
    monkeypatch.setattr(main, "_effective_intervals_for_enrollment_on_day", lambda *args: [(1, 2)])
    monkeypatch.setattr(main, "_checkin_credit_for_day", lambda *args: 1)
    balance = main._lesson_balance_sum(db_session, student.id)
    with pytest.raises(HTTPException, match="") as error:
        main.perform_lesson_checkin(db_session, student, "test", resolved_enrollment=course)
    assert "package" in error.value.detail
    assert main._lesson_balance_sum(db_session, student.id) == balance
