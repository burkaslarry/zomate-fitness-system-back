"""[F003][S005] Course history authorization and actual-date regression tests."""
from datetime import date, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import main
from app.models import Attendance, CategoryEnrollment, CourseCategory, CourseSessionOverride, DuoGroup, Student
from test_course_session_overrides import _series_fixture


def test_history_only_explicit_dates_and_course_attendance():
    """[F003][S005] No weekly inference; attendance and cancellation keep their actual dates."""
    db, coach, enrollment = _series_fixture()
    try:
        db.add(Attendance(course_id=enrollment.id, student_id=enrollment.student_id,
            coach_id=coach.id, session_calendar_date=date(2026, 10, 5), attended_at=datetime(2026, 10, 5, 2)))
        db.add(CourseSessionOverride(enrollment_id=enrollment.id, original_date=date(2026, 10, 12), action="cancelled"))
        db.commit()
        result = main.admin_student_course_lessons(enrollment.student_id, enrollment.id, db, SimpleNamespace(role="ADMIN"))
        assert [(row["date"], row["status"]) for row in result["lessons"]] == [
            ("2026-10-05", "已簽到"), ("2026-10-12", "已取消"), ("2026-10-19", "未簽到")]
        assert result["lessons"][0]["attended_at"].endswith("+08:00")
        assert "checkin_pin" not in str(result)
        with pytest.raises(HTTPException) as error:
            main.admin_student_course_lessons(enrollment.student_id + 1, enrollment.id, db, SimpleNamespace(role="ADMIN"))
        assert error.value.status_code == 404
    finally:
        db.close()


def test_history_rejects_anonymous_and_coach():
    """[F003][S005] Admin history API rejects access before touching student data."""
    with TestClient(main.app) as client:
        assert client.get("/api/admin/students/404/courses/51/lessons").status_code == 401
        main.app.dependency_overrides[main.get_current_user] = lambda: SimpleNamespace(role="COACH", username="qa")
        try:
            assert client.get("/api/admin/students/404/courses/51/lessons").status_code == 403
        finally:
            main.app.dependency_overrides.clear()


def test_history_allows_only_explicit_duo_partner():
    """[F003][S005] Shared-course mirror authorizes only the linked duo member."""
    db, coach, enrollment = _series_fixture()
    try:
        course_category = db.query(CourseCategory).one()
        course_category.name = "新學生一對二"
        course_category.course_ratio = "1:2"
        partner = Student(full_name="Partner", phone="98880003")
        db.add(partner)
        db.flush()
        category = CategoryEnrollment(student_id=enrollment.student_id,
            course_category_id=course_category.id, total_lessons=3, status="active", started_at=date(2026, 10, 5))
        db.add(category)
        db.flush()
        group = DuoGroup(primary_student_id=enrollment.student_id, partner_student_id=partner.id,
            primary_category_enrollment_id=category.id, course_category_id=course_category.id)
        db.add(group)
        db.flush()
        category.duo_group_id = group.id
        enrollment.legacy_category_enrollment_id = category.id
        db.commit()
        assert main.admin_student_course_lessons(partner.id, enrollment.id, db, SimpleNamespace(role="ADMIN"))["course_id"] == enrollment.id
        with pytest.raises(HTTPException) as error:
            main.admin_student_course_lessons(partner.id + 1, enrollment.id, db, SimpleNamespace(role="ADMIN"))
        assert error.value.status_code == 404
    finally:
        db.close()
