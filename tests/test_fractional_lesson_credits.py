"""[F007][S002] Fractional ledger balance and duration-based check-in."""

from datetime import date, datetime

import pytest
from fastapi import HTTPException

from app import main
from app.lesson_credits import (
    format_lesson_credits,
    package_session_count,
    quantize_lesson_credits,
)
from app.models import AppUser, Branch, Coach, CourseEnrollment, Student
from app.schemas import CoachScheduleConfirm


def test_lesson_balance_shows_half_steps(db_session):
    branch = Branch(name="T", code="HALF", address="T", active=True)
    student = Student(full_name="Half Student", phone="90001111")
    db_session.add_all([branch, student])
    db_session.flush()
    main.apply_lesson_ledger_delta(db_session, student, 10, "seed")
    main.apply_lesson_ledger_delta(db_session, student, -0.5, "test")
    db_session.commit()
    assert main._lesson_balance_sum(db_session, student.id) == 9.5
    assert format_lesson_credits(9.5) == "9.5"


def test_checkin_deducts_slot_duration(db_session, monkeypatch):
    branch = Branch(name="T", code="DUR", address="T", active=True)
    coach = Coach(full_name="Coach", phone="+852 90000000", branch=branch, active=True)
    student = Student(full_name="Dur Student", phone="90002222")
    db_session.add_all([branch, coach, student])
    db_session.flush()
    enrollment = CourseEnrollment(
        title="Pilates",
        student_id=student.id,
        coach_id=coach.id,
        branch_id=branch.id,
        scheduled_start=datetime(2026, 10, 13, 10, 0),
        scheduled_end=datetime(2026, 10, 13, 11, 30),
        total_lessons=10,
        checkin_pin="10101",
        coach_time_confirmed=True,
    )
    db_session.add(enrollment)
    main.apply_lesson_ledger_delta(db_session, student, 10, "seed")
    db_session.commit()
    monkeypatch.setattr(main, "now_hk", lambda: datetime(2026, 10, 13, 10))
    main.perform_lesson_checkin(
        db_session, student, "qr_pin", resolved_enrollment=enrollment, notified_coach=coach
    )
    assert main._lesson_balance_sum(db_session, student.id) == 8.5
    with pytest.raises(HTTPException):
        main.perform_lesson_checkin(
            db_session, student, "qr_pin", resolved_enrollment=enrollment, notified_coach=coach
        )


def test_quantize_helpers():
    assert quantize_lesson_credits(9.3) == 9.5
    assert quantize_lesson_credits(9.76) == 10.0
    assert package_session_count(3, 1.5) == 2
    assert package_session_count(3, 1.0) == 3
    assert package_session_count(4.5, 1.5) == 3


def test_confirm_schedule_1_5h_with_3_credits_allows_first_slot(db_session, monkeypatch):
    """[F003][S003] First booking holds 1.5 堂 only — not 3×1.5=4.5 for the whole package."""
    monkeypatch.setattr(main, "now_hk", lambda: datetime(2026, 12, 2, 9, 0))
    # [F003][S003] Reservation calculations must share the fixture's frozen date.
    monkeypatch.setattr("app.lesson_credits.now_hk", lambda: datetime(2026, 12, 2, 9, 0))
    monkeypatch.setattr(main, "send_schedule_booking_whatsapp", lambda *a, **k: None)
    branch = Branch(name="T", code="15H", address="T", active=True)
    coach = Coach(full_name="Coach 15", phone="90003333", branch=branch, active=True)
    student = Student(full_name="Mandy Credits", phone="90004444")
    db_session.add_all([branch, coach, student])
    db_session.flush()
    enr = CourseEnrollment(
        title="新學生一對二（舊 package）",
        student_id=student.id,
        coach_id=coach.id,
        branch_id=branch.id,
        scheduled_start=datetime(2026, 12, 10, 9, 0),
        scheduled_end=datetime(2026, 12, 10, 10, 0),
        total_lessons=3,
        checkin_pin="15151",
        coach_time_confirmed=False,
    )
    db_session.add(enr)
    main.apply_lesson_ledger_delta(db_session, student, 3, "seed")
    db_session.commit()
    user = AppUser(username="coach15", role="COACH", coach_id=coach.id, is_active=True)

    out = main.coach_confirm_enrollment_schedule(
        enr.id,
        CoachScheduleConfirm(
            coach_id=coach.id,
            enrollment_id=enr.id,
            day=date(2026, 12, 2),
            start_hour=9,
            start_minute=45,
            duration_hours=1.5,
        ),
        db_session,
        user,
    )
    assert out.coach_time_confirmed is True
    assert enr.scheduled_start == datetime(2026, 12, 2, 9, 45)
    assert enr.scheduled_end == datetime(2026, 12, 2, 11, 15)
    # Soft-hold only the first 1.5h slot; ledger still 3 until check-in.
    assert main._lesson_balance_sum(db_session, student.id) == 3
    bal, avail, durations = main._student_lesson_credit_meta(db_session, student.id)
    assert bal == 3
    assert avail == 1.5
    assert 1.5 in durations
    assert 2.0 not in durations
