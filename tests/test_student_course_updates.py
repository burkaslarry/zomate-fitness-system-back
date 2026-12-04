"""[F005][S003] Course-change notifications preserve parameters and suppress unchanged saves."""
from types import SimpleNamespace

from app import main
from app.models import Attendance, Branch, Coach
from app.schemas import CourseAssignBranch, CourseAssignCoach, CourseLessonCountsUpdate, CourseAttendanceDateUpdate
from test_course_lesson_count_corrections import _seed


def test_count_correction_sends_once_with_complete_context(db_session, monkeypatch):
    """[F005][S003] A successful correction notifies once; replay and rejected edits stay silent."""
    _, course, _, user = _seed(db_session)
    captured = []
    monkeypatch.setattr(main, "log_whatsapp", lambda *args, **kwargs: captured.append(kwargs))
    payload = CourseLessonCountsUpdate(attended_lessons=3, reason="核對紙本紀錄")
    main.admin_course_lesson_counts(course.id, payload, db_session, user)
    main.admin_course_lesson_counts(course.id, payload, db_session, user)
    assert len(captured) == 1
    assert captured[0]["template_key"] == "student_course_updated"
    ctx = captured[0]["template_context"]
    assert "已上 1 堂" in ctx["before_value"]
    assert "已上 3 堂" in ctx["after_value"]
    assert ctx["remarks"] == "核對紙本紀錄"
    assert all(ctx.values())


def test_coach_and_branch_changes_notify_but_unchanged_saves_do_not(db_session, monkeypatch):
    """[F009][S003] Actual assignments notify the student using before/after names."""
    _, course, _, user = _seed(db_session)
    branch = Branch(name="New branch", code="NEW", address="a", active=True)
    coach = Coach(full_name="New coach", phone="85290000001", branch=branch, active=True)
    db_session.add_all([branch, coach])
    db_session.commit()
    captured = []
    monkeypatch.setattr(main, "log_whatsapp", lambda *args, **kwargs: captured.append(kwargs))
    monkeypatch.setattr(main, "enrollment_to_out", lambda enr: SimpleNamespace(id=enr.id))
    for _ in range(2):
        main.admin_assign_course_coach(course.id, CourseAssignCoach(coach_id=coach.id), db_session, user)
        main.admin_assign_course_branch(course.id, CourseAssignBranch(branch_id=branch.id), db_session, user)
    assert [row["template_context"]["update_item"] for row in captured] == ["負責教練", "上課分店"]
    assert captured[0]["template_context"]["after_value"] == "New coach"


def test_approved_course_event_defaults_and_explicit_override(monkeypatch):
    """[F005][S003] Only the two approved new event types receive explicit defaults."""
    from app import whatsapp_business as wa
    monkeypatch.setattr(wa.settings, "whatsapp_template_map", "{}")
    config = wa.resolve_meta_template("student_course_updated")
    assert config["name"] == "zomate_student_course_updated"
    assert config["language"] == "zh_HK"
    assert config["body_params"] == ["student_name", "course_title", "update_item", "before_value", "after_value", "remarks"]
    assert wa.resolve_meta_template("booking_cancelled")["name"] == "zomate_booking_cancelled"
    assert wa.resolve_meta_template("unknown") is None
    monkeypatch.setattr(wa.settings, "whatsapp_template_map", '{"student_course_updated":{"name":"student_course_updated","language":"zh_HK"}}')
    assert wa.resolve_meta_template("student_course_updated")["name"] == "student_course_updated"


def test_manual_attendance_date_change_has_correct_dates(db_session, monkeypatch):
    """[F003][S005] Manual date corrections notify after validation and skip unchanged dates."""
    from datetime import timedelta

    student, course, _, user = _seed(db_session)
    # [F003][S005] Anchor to seeded attendance so the target never collides as today's date changes.
    before = course.scheduled_start.date() - timedelta(days=2)
    after = before + timedelta(days=1)
    row = Attendance(student_id=student.id, course_id=course.id,
        session_calendar_date=before, remarks="admin_course_count_adjustment")
    db_session.add(row)
    db_session.commit()
    captured = []
    monkeypatch.setattr(main, "log_whatsapp", lambda *args, **kwargs: captured.append(kwargs))
    payload = CourseAttendanceDateUpdate(session_date=after, reason="日期更正")
    for _ in range(2):
        main.master_course_attendance_date(course.id, row.id, payload, db_session, user)
    assert len(captured) == 1
    ctx = captured[0]["template_context"]
    assert (ctx["before_value"], ctx["after_value"]) == (before.isoformat(), after.isoformat())
