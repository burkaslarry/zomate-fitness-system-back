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
    category = CourseCategory(name="Partner training", course_ratio="1:2", is_active=True)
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
    # [F003][S001] The zero-credit partner sees the payer's package capacity without moving credit.
    option = main.public_student_today_lessons(partner.id, db_session)[0]
    assert option["shared_package"] is True
    assert option["remaining_lessons"] == 10
    assert option["primary_student_name"] == payer.full_name
    # [F003][S001] SQLite fixture supplies PostgreSQL's name-normalization function for public search.
    db_session.connection().connection.create_function("regexp_replace", 4, lambda value, *args: value)
    result = main.public_student_search(partner.phone, db_session)
    assert result[0]["shared_primary_names"] == [payer.full_name]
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


def test_shared_half_credit_cards_and_final_checkin(db_session, monkeypatch):
    """[F003][S005] Both cards show 1.5 redeemed; final 1.5-hour check-in consumes exactly 1.5."""
    payer, partner, course = _duo(db_session, monkeypatch)
    course.scheduled_end = datetime(2026, 10, 13, 11, 30)
    course.total_lessons = 3
    main.apply_lesson_ledger_delta(db_session, payer, -7, "fixture")
    db_session.commit()
    main.perform_lesson_checkin(db_session, partner, "qr_pin", resolved_enrollment=course)
    for member in (payer, partner):
        card = main._course_checkin_pins_for_student(db_session, member)[0]
        assert card["lessons_attended"] == 1.5
        assert card["total_lessons"] - card["lessons_attended"] == 1.5
    assert main._lesson_balance_sum(db_session, payer.id) == 1.5
    # [F003][S003] Model the next explicit booking while preserving the first attendance date.
    from app.models import CourseSessionOverride
    db_session.add(CourseSessionOverride(enrollment_id=course.id,
        original_date=date(2026, 10, 20), action="rescheduled",
        rescheduled_start=datetime(2026, 10, 20, 10), rescheduled_end=datetime(2026, 10, 20, 11, 30)))
    db_session.commit()
    monkeypatch.setattr(main, "now_hk", lambda: datetime(2026, 10, 20, 10))
    main.perform_lesson_checkin(db_session, payer, "master_proxy_checkin", resolved_enrollment=course)
    assert main._lesson_balance_sum(db_session, payer.id) == 0
    assert course_redeemed_credits(db_session, course) == 3
