"""[F004][S002] Master authorization, balance reconciliation and audited manual attendance dates."""
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from app import main
from app.models import Attendance, AuditLog
from app.schemas import CourseAttendanceDateUpdate, CourseLessonCountsUpdate
from test_course_lesson_count_corrections import _seed


@pytest.mark.parametrize("role,username", [("ADMIN", "ordinary"), ("CLERK", "worker"), ("COACH", "coach")])
def test_non_master_cannot_change_counts_or_manual_dates(role, username):
    """[F007][S005] Server rejects forged count/date edits independently of browser visibility."""
    main.app.dependency_overrides[main.get_current_user] = lambda: SimpleNamespace(role=role, username=username)
    try:
        with TestClient(main.app) as client:
            assert client.patch("/api/admin/courses/1/lesson-counts", json={"attended_lessons": 1, "total_lessons": 10}).status_code == 403
            assert client.patch("/api/admin/courses/1/attendance/1/date", json={"session_date": "2026-01-01", "reason": "test"}).status_code == 403
    finally:
        main.app.dependency_overrides.clear()


def test_master_total_replay_and_manual_date_keep_balance(db_session):
    """[F004][S002] Increase capacity and attendance once; date edits never debit twice."""
    student, course, real, _ = _seed(db_session)
    master = SimpleNamespace(role="ADMIN", username="masterzoe")
    payload = CourseLessonCountsUpdate(attended_lessons=2, total_lessons=35, reason="reconcile")
    result = main.admin_course_lesson_counts(course.id, payload, db_session, master)
    assert result["total_lessons"] == 35
    assert result["attended_lessons"] == 2
    assert result["lesson_balance"] == 33
    assert main.admin_course_lesson_counts(course.id, payload, db_session, master)["lesson_balance"] == 33
    manual = db_session.query(Attendance).filter_by(course_id=course.id, remarks="admin_course_count_adjustment").one()
    day = main.now_hk().date() - timedelta(days=10)
    if day == real.session_calendar_date:
        day -= timedelta(days=1)
    main.master_course_attendance_date(course.id, manual.id,
        CourseAttendanceDateUpdate(session_date=day, reason="Actual first visit"), db_session, master)
    assert manual.session_calendar_date == day
    assert main._lesson_balance_sum(db_session, student.id) == 33
    assert db_session.query(AuditLog).filter_by(action="course_attendance_date_edit").count() == 1
