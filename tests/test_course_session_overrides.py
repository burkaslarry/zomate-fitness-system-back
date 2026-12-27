"""[F003][S009] One-lesson cancellation and reschedule keep the enrollment series intact."""

from datetime import date, datetime

import json
import pytest
from app import main

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.coach_sessions import build_coach_session_rows
from app.database import Base
from app.models import AppUser, Attendance, AuditLog, Branch, Coach, CourseCategory, CourseEnrollment, CourseSessionOverride, Student


def _series_fixture() -> tuple[Session, Coach, CourseEnrollment]:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    db = Session(engine)
    branch = Branch(name="TST", code="OVERRIDE", address="a", active=True)
    coach = Coach(full_name="Coach", phone="98880001", branch=branch, active=True)
    category = CourseCategory(name="Pilates", is_active=True, is_deleted=False, created_by_role="test")
    student = Student(full_name="Steven", phone="98880002")
    db.add_all([branch, coach, category, student])
    db.flush()
    enrollment = CourseEnrollment(
        title="Pilates · Steven",
        branch_id=branch.id,
        coach_id=coach.id,
        student_id=student.id,
        scheduled_start=datetime(2026, 10, 5, 10, 0),
        scheduled_end=datetime(2026, 10, 5, 11, 0),
        total_lessons=3,
        lesson_weekdays="0",
        series_start_date=date(2026, 10, 5),
        series_end_date=date(2026, 10, 19),
        checkin_pin="10192",
        coach_time_confirmed=True,
    )
    db.add(enrollment)
    db.flush()
    # [F003][S009] Later lessons are explicit coach appointments, never automatic recurrences.
    db.add(CourseSessionOverride(enrollment_id=enrollment.id, original_date=date(2026,10,19),
        action="scheduled", rescheduled_start=datetime(2026,10,19,10), rescheduled_end=datetime(2026,10,19,11)))
    db.commit()
    return db, coach, enrollment


def test_cancel_one_lesson_keeps_other_series_dates() -> None:
    db, coach, enrollment = _series_fixture()
    db.add(
        CourseSessionOverride(
            enrollment_id=enrollment.id,
            original_date=date(2026, 10, 12),
            action="cancelled",
        )
    )
    db.commit()

    rows = build_coach_session_rows(
        db,
        [enrollment],
        coach_id=coach.id,
        from_date=date(2026, 10, 1),
        to_date=date(2026, 10, 31),
    )

    assert [row["session_date"] for row in rows] == ["2026-10-05", "2026-10-19"]


def test_reschedule_one_lesson_preserves_lesson_number_and_pin() -> None:
    db, coach, enrollment = _series_fixture()
    db.add(
        CourseSessionOverride(
            enrollment_id=enrollment.id,
            original_date=date(2026, 10, 12),
            action="rescheduled",
            rescheduled_start=datetime(2026, 10, 15, 14, 30),
            rescheduled_end=datetime(2026, 10, 15, 15, 30),
        )
    )
    db.commit()

    rows = build_coach_session_rows(
        db,
        [enrollment],
        coach_id=coach.id,
        from_date=date(2026, 10, 1),
        to_date=date(2026, 10, 31),
    )
    moved = next(row for row in rows if row["session_override"] == "rescheduled")

    assert moved["session_date"] == "2026-10-15"
    assert moved["original_session_date"] == "2026-10-12"
    assert moved["lesson_no"] == 2
    assert moved["checkin_pin"] == "10192"


@pytest.mark.parametrize("role", ["COACH", "ADMIN", "MASTER_ADMIN", "CLERK"])
def test_past_proxy_cancel_preserves_package_and_audits_actor(monkeypatch, role):
    """[F003][S009] Exercise actual cancellation after end, with notifications stubbed locally."""
    db, coach, enrollment = _series_fixture()
    monkeypatch.setattr(main, "_session_policy_now", lambda: datetime(2026, 10, 6, 12))
    monkeypatch.setattr(main, "log_whatsapp", lambda *args, **kwargs: None)
    user = AppUser(username="cancel-qa", role=role, coach_id=coach.id, password_salt="", password_hash="")
    result = main.coach_cancel_one_session(enrollment.id, date(2026, 10, 5),
        main.CoachSessionCancelBody(), db, user)
    assert result["ok"]
    # [F003][S009] Reload persisted data after commit, rather than trusting the response or identity cache.
    db.expire_all()
    saved = db.query(CourseSessionOverride).filter_by(enrollment_id=enrollment.id,
        original_date=date(2026, 10, 5)).one()
    assert saved.action == "cancelled"
    assert saved.created_by_username == "cancel-qa"
    rows = build_coach_session_rows(db, [enrollment], coach_id=coach.id,
        from_date=date(2026, 10, 1), to_date=date(2026, 10, 31))
    assert [row["session_date"] for row in rows] == ["2026-10-19"]
    assert enrollment.total_lessons == 3
    assert enrollment.checkin_pin == "10192"
    audit = json.loads(db.query(AuditLog).filter_by(action="coach_cancel_session").one().detail)
    assert audit["actor_username"] == "cancel-qa"
    assert audit["actor_role"] == role
    assert audit["after_start"] is True
    db.close()


@pytest.mark.parametrize("role", ["COACH", "ADMIN", "MASTER_ADMIN"])
def test_past_proxy_cancel_keeps_attendance_and_ownership_locks(monkeypatch, role):
    """[F003][S009] Expired bookings do not let another coach cancel or undo consumed attendance."""
    db, coach, enrollment = _series_fixture()
    monkeypatch.setattr(main, "_session_policy_now", lambda: datetime(2026, 10, 6, 12))
    user = AppUser(username="other", role="COACH", coach_id=coach.id + 1, password_salt="", password_hash="")
    with pytest.raises(main.HTTPException) as denied:
        main.coach_cancel_one_session(enrollment.id, date(2026, 10, 5), main.CoachSessionCancelBody(), db, user)
    assert denied.value.status_code == 403
    user.coach_id = coach.id
    user.role = role
    db.add(Attendance(student_id=enrollment.student_id, course_id=enrollment.id,
        coach_id=coach.id, session_calendar_date=date(2026, 10, 5), attended_at=datetime(2026, 10, 5, 10)))
    db.commit()
    with pytest.raises(main.HTTPException) as locked:
        main.coach_cancel_one_session(enrollment.id, date(2026, 10, 5), main.CoachSessionCancelBody(), db, user)
    assert locked.value.status_code == 409
    assert db.query(CourseSessionOverride).filter_by(action="cancelled").count() == 0
    db.close()


@pytest.mark.parametrize("cancellation", [False, True])
@pytest.mark.parametrize("role", ["ADMIN", "MASTER_ADMIN"])
def test_admin_has_no_change_notice_window(monkeypatch, cancellation, role):
    """[F003][S009] Admin can manage December 13 bookings after that date."""
    monkeypatch.setattr(main, "_session_policy_now", lambda: datetime(2026, 12, 27, 12))
    main._assert_change_notice(datetime(2026, 12, 13, 14), actor_role=role, cancellation=cancellation)
