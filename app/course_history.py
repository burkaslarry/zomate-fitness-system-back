"""[F003][S005] Read-only, course-scoped lesson history without inferred weekly bookings."""

from .enrollment_schedule import confirmed_lesson_slots
from .models import Attendance, CourseSessionOverride
from .timezone import utc_to_hk
from .lesson_credits import interval_credit_hours, quantize_lesson_credits
from .category_display import current_category_label, linked_category_name


def course_lesson_history(db, enrollment):
    """[F003][S005] Merge explicit bookings, cancelled slots and actual course attendance."""
    attendance = db.query(Attendance).filter(
        Attendance.course_id == enrollment.id,
        Attendance.student_id == enrollment.student_id,
    ).order_by(Attendance.session_calendar_date, Attendance.id).all()
    by_date = {row.session_calendar_date: row for row in attendance}
    rows = {}
    # [F003][S005] Booked capacity is measured in credits, not appointment count.
    scheduled_credits = 0.0
    for start, end, original in confirmed_lesson_slots(db, enrollment):
        scheduled_credits += interval_credit_hours(start, end)
        rows[start.date()] = {
            "date": start.date().isoformat(), "start_time": start.strftime("%H:%M"),
            "end_time": end.strftime("%H:%M"), "status": "未簽到", "attended_at": None,
        }
    for override in db.query(CourseSessionOverride).filter(
        CourseSessionOverride.enrollment_id == enrollment.id,
        CourseSessionOverride.action == "cancelled",
    ).all():
        rows.setdefault(override.original_date, {
            "date": override.original_date.isoformat(), "start_time": None,
            "end_time": None, "status": "已取消", "attended_at": None,
        })
    for day, row in by_date.items():
        entry = rows.setdefault(day, {"date": day.isoformat(), "start_time": None, "end_time": None})
        manual = row.remarks == "admin_course_count_adjustment"
        entry.update(status="已簽到", attended_at=utc_to_hk(row.attended_at).isoformat(),
                     attendance_id=row.id, manual=manual)
    # [F002][S001] History uses live names while its persisted lesson records stay unchanged.
    return {"course_id": enrollment.id, "course_title": current_category_label(db, enrollment.title, linked_category_name(db, enrollment)[0]),
            "unbooked_credits": quantize_lesson_credits(max(0, enrollment.total_lessons - scheduled_credits)),
            "total_lessons": enrollment.total_lessons,
            "lessons": [rows[day] for day in sorted(rows)]}
