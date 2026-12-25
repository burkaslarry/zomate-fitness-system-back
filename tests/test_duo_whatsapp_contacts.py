"""[F002][S003] 一對二 WhatsApp must list both students' names and phones."""

from __future__ import annotations

import json
from datetime import date, datetime

from app.models import (
    Branch,
    CategoryEnrollment,
    Coach,
    CourseCategory,
    CourseEnrollment,
    DuoGroup,
    Student,
)
from app.payment_notifications import send_payment_whatsapp_notifications
from app.whatsapp_templates import (
    build_payment_context,
    format_students_contact_line,
    pack_student_contact_fields,
    render_whatsapp_template,
)


def test_pack_student_contact_fields_one_and_two():
    assert pack_student_contact_fields([("(tst)A", "65444038")]) == ("(tst)A", "65444038")
    name, phone = pack_student_contact_fields(
        [("(tst)Jocelyn Ho", "65444038"), ("(tst)Partner Chan", "91234567")]
    )
    assert name == "(tst)Jocelyn Ho（65444038）、(tst)Partner Chan"
    assert phone == "91234567"
    assert (
        format_students_contact_line(
            [("(tst)Jocelyn Ho", "65444038"), ("(tst)Partner Chan", "91234567")]
        )
        == "(tst)Jocelyn Ho（65444038）、(tst)Partner Chan（91234567）"
    )


def test_build_payment_context_duo_lists_both_in_student_line():
    primary = Student(full_name="Jocelyn Ho", phone="65444038")
    ctx = build_payment_context(
        student=primary,
        course_title="新學生一對二 (舊 package)",
        pin="12345",
        next_lesson_date="待教練安排",
        lessons_attended=7,
        lessons_remaining=23,
        payment_status="已分期（部分付款待補足）",
        amount_paid=14950,
        total_amount=29900,
        amount_owing=14950,
        installment_notes="第1期 HKD 14,950；第2期 HKD 14,950",
        student_display_name="(tst)Jocelyn Ho",
        duo_contacts=[
            ("(tst)Jocelyn Ho", "65444038"),
            ("(tst)Partner Chan", "91234567"),
        ],
    )
    body = "學生：{{student_name}}（{{student_phone}}）"
    line = render_whatsapp_template(body, ctx)
    assert "Jocelyn Ho（65444038）" in line
    assert "Partner Chan（91234567）" in line


def test_send_payment_whatsapp_duo_student_and_coach_see_both(db_session):
    branch = Branch(name="TST", code="tst", address="Test", active=True)
    coach = Coach(full_name="Coach Fung", phone="60529291", branch=branch, active=True)
    primary = Student(full_name="Jocelyn Ho", phone="65444038", whatsapp_reminder_opt_in=True)
    partner = Student(full_name="Partner Chan", phone="91234567", whatsapp_reminder_opt_in=True)
    cat = CourseCategory(name="新學生一對二", course_ratio="1:2", is_active=True)
    db_session.add_all([branch, coach, primary, partner, cat])
    db_session.flush()

    ledger = CategoryEnrollment(
        student_id=primary.id,
        course_category_id=cat.id,
        status="active",
        started_at=date(2026, 10, 1),
        total_lessons=30,
    )
    db_session.add(ledger)
    db_session.flush()

    group = DuoGroup(
        primary_student_id=primary.id,
        partner_student_id=partner.id,
        primary_category_enrollment_id=ledger.id,
        course_category_id=cat.id,
    )
    db_session.add(group)
    db_session.flush()
    ledger.duo_group_id = group.id

    enrollment = CourseEnrollment(
        title="新學生一對二 (舊 package)",
        branch_id=branch.id,
        coach_id=coach.id,
        student_id=primary.id,
        scheduled_start=datetime(2026, 10, 16, 10),
        scheduled_end=datetime(2026, 10, 16, 11),
        checkin_pin="10192",
        total_lessons=30,
        coach_time_confirmed=False,
        legacy_category_enrollment_id=ledger.id,
        segment_pins_json=json.dumps(
            [
                {
                    "installment_no": 1,
                    "lesson_from": 1,
                    "lesson_to": 15,
                    "pin": "10192",
                    "paid": True,
                    "amount_hkd": 14950,
                },
                {
                    "installment_no": 2,
                    "lesson_from": 16,
                    "lesson_to": 30,
                    "pin": "10193",
                    "paid": False,
                    "amount_hkd": 14950,
                },
            ]
        ),
        payment_state_json=json.dumps(
            {
                "confirmed": True,
                "receipt_uploaded": True,
                "last_amount": 14950,
                "total_amount": 29900,
                "paid_total": 14950,
                "last_installment_no": 1,
            }
        ),
    )
    db_session.add(enrollment)
    db_session.commit()

    emitted: list[dict] = []

    def capture(db, student, phone, message, **kwargs):
        emitted.append({"phone": phone, "message": message, "student_id": student.id, **kwargs})

    result = send_payment_whatsapp_notifications(
        db_session,
        capture,
        student=primary,
        course_enrollment_id=enrollment.id,
        receipt_confirmed=True,
        notify_coach=True,
    )

    phones = [row["phone"] for row in emitted]
    assert primary.phone in phones
    assert partner.phone in phones
    assert coach.phone in phones

    coach_rows = [row for row in emitted if row["phone"] == coach.phone]
    assert len(coach_rows) == 1
    coach_msg = coach_rows[0]["message"]
    assert "Jocelyn Ho（65444038）" in coach_msg
    assert "Partner Chan（91234567）" in coach_msg
    assert coach_rows[0]["template_context"]["student_name"].startswith("(tst)Jocelyn Ho（65444038）")
    assert coach_rows[0]["template_context"]["student_phone"] == "91234567"

    for row in emitted:
        if row["phone"] in {primary.phone, partner.phone}:
            assert "Jocelyn Ho（65444038）" in row["message"]
            assert "Partner Chan（91234567）" in row["message"]

    assert "Jocelyn Ho（65444038）" in result["student"]["message"]
    assert "Partner Chan（91234567）" in result["coach"]["message"]
