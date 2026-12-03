"""[F008][S006] Real bookings persist isolated notes without changing credits or sending note notices."""
from datetime import date, datetime
import pytest
from fastapi import HTTPException
from app import main
from app.models import BookingRemark, CourseCategory, CourseSessionOverride
from app.schemas import CoachBookSession, BookingRemarkInput
from app.coach_sessions import build_coach_session_rows
from test_same_day_booking import _fixture


def test_booking_notes_create_edit_clear_and_follow_reschedule(db_session, monkeypatch):
    """[F008][S006] Notes belong to original slot, not course or effective rescheduled date."""
    db = db_session
    student, coach, enr, user = _fixture(db, monkeypatch)
    monkeypatch.setattr(main, "send_schedule_booking_whatsapp", lambda *a, **k: None)
    db.add(CourseCategory(name="QA same-day", is_active=True, is_deleted=False))
    main.coach_book_session(CoachBookSession(enrollment_id=enr.id, day=date(2026,10,23), start_hour=15, duration_hours=1, booking_remark=" 首堂練習\n帶毛巾 "), db, user)
    main.coach_book_session(CoachBookSession(enrollment_id=enr.id, day=date(2026,10,30), start_hour=15, duration_hours=1, booking_remark="第二堂"), db, user)
    assert db.get(BookingRemark, (enr.id, date(2026,10,23))).remark == "首堂練習\n帶毛巾"
    before = main._lesson_balance_sum(db, student.id)
    main.coach_update_booking_remark(enr.id, date(2026,10,23), BookingRemarkInput(booking_remark="改備註"), db, user)
    assert main._lesson_balance_sum(db, student.id) == before
    moved = db.query(CourseSessionOverride).filter_by(enrollment_id=enr.id, original_date=date(2026,10,30)).one()
    moved.action = "rescheduled"
    moved.rescheduled_start = datetime(2026,10,31,15)
    moved.rescheduled_end = datetime(2026,10,31,16)
    db.commit()
    rows = build_coach_session_rows(db, [enr], coach_id=coach.id)
    assert next(r for r in rows if r["session_date"] == "2026-10-31")["booking_remark"] == "第二堂"
    main.coach_update_booking_remark(enr.id, date(2026,10,23), BookingRemarkInput(booking_remark=""), db, user)
    assert db.get(BookingRemark, (enr.id, date(2026,10,23))).remark == ""
    with pytest.raises(HTTPException) as missing:
        main.coach_update_booking_remark(enr.id, date(2026,11,1), BookingRemarkInput(booking_remark="no"), db, user)
    assert missing.value.status_code == 404
    user.coach_id = 9999
    with pytest.raises(HTTPException) as denied:
        main.coach_update_booking_remark(enr.id, date(2026,10,30), BookingRemarkInput(booking_remark="no"), db, user)
    assert denied.value.status_code == 403
