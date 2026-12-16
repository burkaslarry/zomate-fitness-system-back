"""[F005][S003] Student bookings select existing payment templates by course state."""

import json
from datetime import datetime

import pytest

from app.models import Branch, Coach, CourseEnrollment, Student
from app.payment_notifications import send_schedule_booking_whatsapp


@pytest.mark.parametrize("installments,paid,expected", [
    (False, False, "payment_student_pending"),
    (False, True, "payment_student_full"),
    (True, True, "payment_student_installment"),
    (True, False, "payment_student_installment"),
])
def test_booking_payment_routing(db_session, installments, paid, expected):
    """[F005][S003] Verify all four rules, booked date, money and installment notes."""
    student = Student(full_name="Booking test", phone="+85290000000")
    branch = Branch(name="Booking", code="TST", address="Test", active=True)
    db_session.add_all([student, branch])
    db_session.flush()
    coach = Coach(full_name="Coach test", phone="", branch_id=branch.id, active=True)
    db_session.add(coach)
    db_session.flush()
    segments = [
        {"installment_no": 1, "lesson_from": 1, "lesson_to": 5, "pin": "12345", "paid": paid, "amount_hkd": 1000},
        {"installment_no": 2, "lesson_from": 6, "lesson_to": 10, "pin": "", "paid": paid, "amount_hkd": 1000},
    ] if installments else []
    enrollment = CourseEnrollment(
        student_id=student.id, branch_id=branch.id, coach_id=coach.id, title="Booking course", total_lessons=10,
        checkin_pin="12345", scheduled_start=datetime(2026, 11, 1, 9),
        scheduled_end=datetime(2026, 11, 1, 10),
        coach_time_confirmed=True, segment_pins_json=json.dumps(segments),
        payment_state_json=json.dumps({"confirmed": paid, "fully_paid": paid,
                                       "total_amount": 2000, "paid_total": 2000 if paid else 0,
                                       "last_amount": 2000 if paid else None}),
    )
    db_session.add(enrollment)
    db_session.flush()
    calls = []

    def capture(db, student, phone, message, **kwargs):
        """[F005][S003] Capture notification without external sends."""
        calls.append({"message": message, **kwargs})

    result = send_schedule_booking_whatsapp(
        db_session, capture, student=student, enrollment=enrollment,
        lesson_start=datetime(2026, 12, 8, 10, 30), lesson_updated=True,
    )
    assert len(calls) == 1
    assert calls[0]["template_key"] == expected
    assert result["student"]["template_key"] == expected
    context = calls[0]["template_context"]
    assert context["next_lesson_date"] == f"2026-12-08 10:30 (已更新) (第{float(context['lessons_attended']) + 1:g}堂)"
    assert context["pin"] == "12345"
    assert "2026-12-08 10:30 (已更新)" in calls[0]["message"]
    if installments:
        if not paid:
            assert context["installment_notes"]
        assert context["total_amount"] == "HKD 2000"
