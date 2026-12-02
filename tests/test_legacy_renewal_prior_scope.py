"""[F004][S002] Imported prior credits belong to the old shell, never its renewal."""
from app import main
from app.models import CourseEnrollment
from types import SimpleNamespace
from test_course_lesson_count_corrections import _seed


def test_imported_prior_is_not_copied_to_renewal(db_session):
    """[F004][S002] Old 10=8+2 and fresh 10 remain independent on student cards."""
    student, old, _, _ = _seed(db_session, prior=8)
    cat = db_session.get(main.CategoryEnrollment, old.legacy_category_enrollment_id)
    cat.total_lessons = 10
    fresh = CourseEnrollment(title="Renewal", student_id=student.id, coach_id=old.coach_id,
        branch_id=old.branch_id, scheduled_start=old.scheduled_start, scheduled_end=old.scheduled_end,
        total_lessons=10, checkin_pin="98876", legacy_category_enrollment_id=cat.id)
    db_session.add(fresh)
    db_session.flush()
    cards = {c["course_id"]: c for c in main._course_checkin_pins_for_student(db_session, student)}
    assert cards[old.id]["total_lessons"] == 2
    assert cards[old.id]["legacy_prior_lessons"] == 8
    assert cards[fresh.id]["total_lessons"] == 10
    assert cards[fresh.id]["legacy_prior_lessons"] == 0

    # [F003][S005] Coach Package 進度 must show the renewal as 10, never 10 + 8.
    roster = main.coach_list_students(
        coach_id=old.coach_id, db=db_session,
        user=SimpleNamespace(role="ADMIN", username="qa"),
    )
    packages = {p.enrollment_id: p for row in roster for p in row.packages}
    assert packages[old.id].total_lessons + packages[old.id].legacy_prior_lessons == 10
    assert packages[old.id].legacy_prior_lessons == 8
    renewal = packages[fresh.id]
    assert renewal.total_lessons == 10
    assert renewal.legacy_prior_lessons == 0
    assert renewal.used_lessons == 0
    assert renewal.remaining_lessons == 10
