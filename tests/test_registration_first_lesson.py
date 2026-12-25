"""[F002][S003] Explicit registration attendance uses today's HK date and one debit."""

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app import main
from app.coach_sessions import build_coach_session_rows
from app.models import Attendance, AuditLog, Branch, Coach, CourseCategory, CourseEnrollment, Student
from app.schemas import CourseCreate
from app.timezone import HK


def _register(db, monkeypatch, *, checked=True, hours=1, duo=False):
    """[F002][S003] Isolate registration at HK midnight while the browser supplies yesterday."""
    instant = datetime(2026, 12, 10, 0, 15, 12, tzinfo=HK)
    monkeypatch.setattr(main, "now_hk", lambda: instant)
    monkeypatch.setattr(main, "send_payment_whatsapp_notifications", lambda *a, **kw: {})
    branch = Branch(name="Test", code="TEST", address="Test", active=True)
    coach = Coach(full_name="Coach", phone="91234567", branch=branch, active=True)
    student = Student(full_name="Student", phone="92345678")
    category = CourseCategory(name="新學生一對二" if duo else "Pilates", course_ratio="1:2" if duo else "1:1")
    db.add_all([branch, coach, student, category])
    if duo:
        db.add(Student(full_name="Partner", phone="93456789"))
    db.commit()
    start = datetime(2026, 12, 9, 10)
    payload = CourseCreate(title=category.name, branch_id=branch.id, coach_id=coach.id,
        student_ids=[student.id], scheduled_start=start, scheduled_end=start + timedelta(hours=hours),
        course_start_date=start.date(), lesson_weekdays=[start.weekday()], total_lessons=10,
        course_category_id=category.id, whatsapp_reminder_opt_in=True,
        partner_phone="93456789" if duo else None,
        first_lesson_completed_today=checked)
    actor = SimpleNamespace(role="COACH", username="coach")
    result = main._create_course_impl(payload, db, actor)
    return student, db.get(CourseEnrollment, result.id), actor, instant


@pytest.mark.parametrize("hours", [1, 1.5])
def test_registration_attendance_hk_date_duration_report_and_duplicate(db_session, monkeypatch, hours):
    """[F003][S003] Submission time, monthly attendance and duration credits agree; QR cannot debit again."""
    student, course, actor, instant = _register(db_session, monkeypatch, hours=hours)
    attendance = db_session.query(Attendance).one()
    assert attendance.session_calendar_date == instant.date()
    assert attendance.attended_at == datetime(2026, 12, 9, 16, 15, 12)
    assert course.scheduled_start == instant.replace(tzinfo=None)
    assert course.coach_time_confirmed
    assert main.course_redeemed_credits(db_session, course) == hours
    assert main._lesson_balance_sum(db_session, student.id) == 10 - hours
    rows = build_coach_session_rows(db_session, [course], coach_id=course.coach_id,
        from_date=instant.date(), to_date=instant.date())
    assert rows[0]["attendance_status"] == "已簽到"
    with pytest.raises(HTTPException) as exc:
        main.perform_lesson_checkin(db_session, student, "qr", resolved_enrollment=course)
    assert exc.value.status_code == 409
    assert main._lesson_balance_sum(db_session, student.id) == 10 - hours
    # [F004][S002] Later payment confirmation recognizes the same first lesson and debits zero.
    main._record_payment_confirmation_attendance(db_session, course, hours, actor)
    assert db_session.query(Attendance).count() == 1
    assert main._lesson_balance_sum(db_session, student.id) == 10 - hours
    assert db_session.query(AuditLog).filter(AuditLog.action == "checkin_redeem").count() == 1


def test_unchecked_registration_does_not_attend_or_debit(db_session, monkeypatch):
    """[F002][S003] Default registration leaves attendance for the student's normal check-in."""
    student, course, _actor, _instant = _register(db_session, monkeypatch, checked=False)
    assert not course.coach_time_confirmed
    assert db_session.query(Attendance).count() == 0
    assert main._lesson_balance_sum(db_session, student.id) == 10


def test_duo_registration_attends_both_and_debits_payer_once(db_session, monkeypatch):
    """[F003][S003] Registration binds the duo before sharing attendance and charging only its payer."""
    student, course, _actor, instant = _register(db_session, monkeypatch, duo=True)
    partner = db_session.query(Student).filter(Student.phone == "93456789").one()
    assert {a.student_id for a in db_session.query(Attendance).all()} == {student.id, partner.id}
    assert main.course_redeemed_credits(db_session, course) == 1
    assert main._lesson_balance_sum(db_session, student.id) == 9
    assert main._lesson_balance_sum(db_session, partner.id) == 0
    with pytest.raises(HTTPException):
        main.perform_lesson_checkin(db_session, partner, "qr", resolved_enrollment=course)
    assert main._lesson_balance_sum(db_session, student.id) == 9


def test_registration_cannot_combine_first_lesson_and_prior_import():
    """[F002][S003] Stale clients cannot debit today's first lesson as historical attendance too."""
    with pytest.raises(ValidationError, match="舊 package"):
        CourseCreate(title="Test", branch_id=1, coach_id=1, student_ids=[1],
            scheduled_start=datetime(2026, 12, 10, 10), scheduled_end=datetime(2026, 12, 10, 11),
            whatsapp_reminder_opt_in=True, lessons_already_taken=1, first_lesson_completed_today=True)
