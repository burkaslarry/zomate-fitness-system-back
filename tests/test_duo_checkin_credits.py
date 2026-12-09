"""[F002][S003] Shared attendance counts once and partner selects only the payer's linked package."""
from datetime import date, datetime
import pytest
from fastapi import HTTPException
from app import main
from app.lesson_credits import course_redeemed_credits
from app.models import Attendance, CategoryEnrollment, CourseCategory, DuoGroup, Student
from test_checkin_whatsapp import _checkin_data


def _duo(db, monkeypatch):
    """[F002][S003] Isolate a funded payer and a zero-balance partner."""
    payer, coach, course = _checkin_data(db, opted_in=False)
    coach.phone = ""
    partner = Student(full_name="Duo Partner", phone="90001001")
    category = CourseCategory(name="新學生一對二", is_active=True)
    db.add_all([partner, category])
    db.flush()
    ledger = CategoryEnrollment(student_id=payer.id, course_category_id=category.id,
        status="active", started_at=date(2026, 10, 13), total_lessons=10)
    db.add(ledger)
    db.flush()
    group = DuoGroup(primary_student_id=payer.id, partner_student_id=partner.id,
        primary_category_enrollment_id=ledger.id, course_category_id=category.id)
    db.add(group)
    db.flush()
    ledger.duo_group_id = group.id
    course.legacy_category_enrollment_id = ledger.id
    db.commit()
    monkeypatch.setattr(main, "now_hk", lambda: datetime(2026, 10, 13, 16))
    return payer, partner, course


def test_partner_picker_and_shared_debit_once(db_session, monkeypatch):
    """[F002][S003] Either member selects the same course; two attendance rows consume one credit."""
    payer, partner, course = _duo(db_session, monkeypatch)
    assert [r["course_id"] for r in main.public_student_today_lessons(partner.id, db_session)] == [course.id]
    assert main.resolve_checkin_pin_context(db_session, partner, course.checkin_pin)[0].id == course.id
    main.perform_lesson_checkin(db_session, partner, "qr_pin", resolved_enrollment=course)
    assert db_session.query(Attendance).count() == 2
    assert course_redeemed_credits(db_session, course) == 1
    assert main._lesson_balance_sum(db_session, payer.id) == 9
    assert main._lesson_balance_sum(db_session, partner.id) == 0
    assert main.public_student_today_lessons(partner.id, db_session) == []
    with pytest.raises(HTTPException):
        main.perform_lesson_checkin(db_session, payer, "qr_pin", resolved_enrollment=course)
    assert main._lesson_balance_sum(db_session, payer.id) == 9


def test_insufficient_shared_credits_explain_duration(db_session, monkeypatch):
    """[F003][S010] One remaining credit cannot fund a 1.5-hour lesson, even through Master."""
    payer, partner, course = _duo(db_session, monkeypatch)
    course.scheduled_end = datetime(2026, 10, 13, 11, 30)
    main.apply_lesson_ledger_delta(db_session, payer, -9, "fixture")
    db_session.commit()
    with pytest.raises(HTTPException) as error:
        main.perform_lesson_checkin(db_session, partner, "master_proxy_checkin", resolved_enrollment=course)
    assert "付款主帳戶剩餘 1 堂" in error.value.detail
    assert "需扣 1.5 堂" in error.value.detail
    assert db_session.query(Attendance).count() == 0
