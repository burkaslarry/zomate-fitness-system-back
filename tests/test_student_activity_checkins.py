"""[F003][S005] Student activity exposes real check-ins without inventing paper attendance."""
from app import main
from test_course_lesson_count_corrections import _seed


def test_activity_contains_checkin_and_course(db_session):
    """[F003][S005] Eight imported lessons remain separate from one real attendance event."""
    student, course, attendance, _ = _seed(db_session, prior=8)
    payload = main._member_full_payload(db_session, student)
    rows = [row for row in payload["activity_log"] if row["type"] == "checkin"]
    assert len(rows) == 1
    assert rows[0]["id"] == -attendance.id
    assert rows[0]["ref_id"] == course.id
    # [F002][S001] The linked category is the live label; package title remains the original snapshot.
    assert rows[0]["course_title"] == "Paper package"
    assert rows[0]["session_date"] == attendance.session_calendar_date.isoformat()
