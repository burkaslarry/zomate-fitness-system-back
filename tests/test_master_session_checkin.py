"""[F003][S010] Master-only proxy attendance for students arriving after their booked time."""
import asyncio
import json
from datetime import date, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from app import main
from app.models import Attendance, AuditLog, CheckinLog
from app.schemas import MasterSessionCheckinInput
from test_checkin_whatsapp import _checkin_data


@pytest.mark.parametrize("role,username", [("ADMIN", "ordinary"), ("CLERK", "worker"), ("COACH", "coach")])
def test_proxy_checkin_rejects_non_master(role, username):
    """[F003][S010] API authorization rejects non-Master callers before any debit."""
    main.app.dependency_overrides[main.get_current_user] = lambda: SimpleNamespace(role=role, username=username)
    try:
        with TestClient(main.app) as client:
            assert client.post("/api/admin/sessions/1/master-checkin", json={"session_date": "2026-10-13"}).status_code == 403
    finally:
        main.app.dependency_overrides.clear()


def test_master_afternoon_checkin_debits_once_and_records_actor(db_session, monkeypatch):
    """[F003][S010] Morning booking may be checked in that afternoon without a student PIN."""
    student, coach, enrollment = _checkin_data(db_session, opted_in=False)
    coach.phone = ""
    db_session.commit()
    monkeypatch.setattr(main, "now_hk", lambda: datetime(2026, 10, 13, 16, 30))
    master = SimpleNamespace(role="ADMIN", username="masterfung")
    payload = MasterSessionCheckinInput(session_date=date(2026, 10, 13))
    asyncio.run(main.master_session_checkin(enrollment.id, payload, db_session, master))
    assert main._lesson_balance_sum(db_session, student.id) == 9
    attendance = db_session.query(Attendance).one()
    assert attendance.session_calendar_date == payload.session_date
    assert "masterfung" in attendance.remarks
    assert db_session.query(CheckinLog).one().channel == "master_proxy_checkin"
    audit = db_session.query(AuditLog).filter_by(action="checkin_redeem").one()
    assert json.loads(audit.detail)["actor_username"] == "masterfung"
    with pytest.raises(HTTPException) as duplicate:
        asyncio.run(main.master_session_checkin(enrollment.id, payload, db_session, master))
    assert duplicate.value.status_code == 409
    assert main._lesson_balance_sum(db_session, student.id) == 9


@pytest.mark.parametrize("day,confirmed", [(date(2026, 10, 12), True), (date(2026, 10, 14), True), (date(2026, 10, 13), False)])
def test_proxy_checkin_keeps_today_and_confirmed_booking_guards(db_session, monkeypatch, day, confirmed):
    """[F003][S010] Master exceptions cannot redeem another day or unconfirmed lessons."""
    student, _, enrollment = _checkin_data(db_session)
    enrollment.coach_time_confirmed = confirmed
    db_session.commit()
    monkeypatch.setattr(main, "now_hk", lambda: datetime(2026, 10, 13, 16, 30))
    with pytest.raises(HTTPException) as rejected:
        asyncio.run(main.master_session_checkin(enrollment.id, MasterSessionCheckinInput(session_date=day),
            db_session, SimpleNamespace(role="ADMIN", username="masterfung")))
    assert rejected.value.status_code == 400
    assert main._lesson_balance_sum(db_session, student.id) == 10
    assert db_session.query(Attendance).count() == 0
