"""[F005][S003] WhatsApp lesson counts include paper 已上 for legacy packages."""

import json
from datetime import date, datetime, timedelta

from app.models import AuditLog, Branch, CategoryEnrollment, Coach, CourseCategory, CourseEnrollment, Student
from app.whatsapp_templates import whatsapp_lesson_counts


def test_whatsapp_lesson_counts_includes_category_prior(db_session):
    branch = Branch(name="TST", code="TST", address="Test")
    coach = Coach(full_name="Coach", phone="91230000", branch=branch, active=True)
    student = Student(full_name="Legacy", phone="91110002", branch=branch)
    category = CourseCategory(name="Renew 1-1", created_by_role="admin")
    db_session.add_all([branch, coach, student, category])
    db_session.flush()
    ledger = CategoryEnrollment(
        student_id=student.id,
        course_category_id=category.id,
        status="active",
        started_at=date.today(),
        total_lessons=20,
    )
    start = datetime.utcnow() + timedelta(days=1)
    enr = CourseEnrollment(
        title="續會學生一對一（舊 package）",
        branch_id=branch.id,
        coach_id=coach.id,
        student_id=student.id,
        scheduled_start=start,
        scheduled_end=start + timedelta(hours=1),
        checkin_pin="22222",
        total_lessons=10,
        payment_state_json=json.dumps({"legacy_category": True}),
        legacy_category_enrollment_id=None,
    )
    db_session.add_all([ledger, enr])
    db_session.flush()
    enr.legacy_category_enrollment_id = ledger.id
    db_session.add(
        AuditLog(
            action="category_prior_lessons_import",
            student_id=student.id,
            detail=json.dumps({"enrollment_id": ledger.id, "delta": 8, "total_prior": 8}),
        )
    )
    db_session.commit()

    attended, remaining = whatsapp_lesson_counts(db_session, student.id, enr)
    assert attended == 8
    assert remaining == 10


def test_linked_renewal_notifications_exclude_old_package_attendance(db_session):
    """[F005][S003] New 10-lesson payment and booking messages start at zero using existing templates."""
    from app.course_payment_state import record_course_payment
    from app.payment_notifications import send_payment_whatsapp_notifications, send_schedule_booking_whatsapp
    from test_course_lesson_count_corrections import _seed

    student, old, _, _ = _seed(db_session, prior=9)
    fresh = CourseEnrollment(
        title="續會學生一對一", student_id=student.id, coach_id=old.coach_id,
        branch_id=old.branch_id, scheduled_start=old.scheduled_start,
        scheduled_end=old.scheduled_end, total_lessons=10, checkin_pin="98876",
        legacy_category_enrollment_id=old.legacy_category_enrollment_id,
        coach_time_confirmed=True,
    )
    db_session.add(fresh)
    db_session.flush()
    assert whatsapp_lesson_counts(db_session, student.id, fresh) == (0, 10)
    assert whatsapp_lesson_counts(db_session, student.id, old)[0] == 10

    captured = []

    def capture(db, student, phone, message, **kwargs):
        """[F005][S003] Capture existing templates without sending WhatsApp."""
        captured.append({"message": message, **kwargs})

    for confirmed in (False, True):
        if confirmed:
            record_course_payment(fresh, amount=10000, total_amount=10000, full_payment=True)
        captured.clear()
        send_payment_whatsapp_notifications(
            db_session, capture, student=student, course_enrollment_id=fresh.id,
            receipt_confirmed=confirmed,
        )
        emitted = captured
        assert emitted[0]["template_key"] == (
            "payment_student_full" if confirmed else "payment_student_pending"
        )
        for message in emitted:
            assert float(message["template_context"]["lessons_attended"]) == 0
            assert float(message["template_context"]["lessons_remaining"]) == 10

    captured.clear()
    send_schedule_booking_whatsapp(db_session, capture, student=student, enrollment=fresh)
    for message in captured:
        assert float(message["template_context"]["lessons_attended"]) == 0
        assert float(message["template_context"]["lessons_remaining"]) == 10
