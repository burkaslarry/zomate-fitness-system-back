"""[F003][S003] Coach「其他事項」supports same-day, 全天, and 跨日 ranges."""
from datetime import date, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app import main
from app.models import Branch, Coach
from app.schemas import CoachPersonalBlockCreate


def _coach_user(db, monkeypatch):
    monkeypatch.setattr(main, "now_hk", lambda: datetime(2026, 10, 23, 10, 0))
    branch = Branch(name="QA", code="MULTI", address="QA", active=True)
    coach = Coach(full_name="QA Coach", phone="90000011", branch=branch, active=True)
    db.add_all([branch, coach])
    db.commit()
    user = SimpleNamespace(role="COACH", coach_id=coach.id, username="qa-coach-multi")
    return coach, user


def test_all_day_cross_day_personal_block(db_session, monkeypatch):
    coach, user = _coach_user(db_session, monkeypatch)
    out = main.coach_create_personal_block(
        CoachPersonalBlockCreate(
            title="休假",
            day=date(2026, 10, 25),
            end_day=date(2026, 10, 28),
            all_day=True,
        ),
        db_session,
        user,
    )
    assert out.all_day is True
    assert out.start_at == datetime(2026, 10, 25, 0, 0)
    assert out.end_at == datetime(2026, 10, 29, 0, 0)

    mid = main.coach_list_personal_blocks(
        coach_id=coach.id,
        day=date(2026, 10, 27),
        db=db_session,
        user=user,
    )
    assert len(mid) == 1
    assert mid[0].id == out.id


def test_private_color_survives_reload_and_trial_is_red(db_session, monkeypatch):
    """[F003][S003] Colour belongs to the event; trials cannot override their fixed red."""
    coach, user = _coach_user(db_session, monkeypatch)
    main.coach_create_personal_block(CoachPersonalBlockCreate(
        title="私人安排", color="purple", day=date(2026, 10, 25), start_hour=10,
    ), db_session, user)
    main.coach_create_personal_block(CoachPersonalBlockCreate(
        title="試堂", color="green", kind="trial", student_phone="91234567",
        day=date(2026, 10, 26), start_hour=10,
    ), db_session, user)
    db_session.expire_all()
    blocks = main.coach_list_personal_blocks(coach_id=coach.id, db=db_session, user=user)
    assert [block.color for block in blocks] == ["purple", "red"]


def test_timed_cross_day_personal_block(db_session, monkeypatch):
    coach, user = _coach_user(db_session, monkeypatch)
    out = main.coach_create_personal_block(
        CoachPersonalBlockCreate(
            title="外出",
            day=date(2026, 10, 25),
            start_hour=16,
            start_minute=0,
            end_day=date(2026, 10, 27),
            end_hour=17,
            end_minute=0,
            duration_hours=None,
        ),
        db_session,
        user,
    )
    assert out.all_day is False
    assert out.start_at == datetime(2026, 10, 25, 16, 0)
    assert out.end_at == datetime(2026, 10, 27, 17, 0)


def test_trial_rejects_cross_day(db_session, monkeypatch):
    _, user = _coach_user(db_session, monkeypatch)
    with pytest.raises(HTTPException) as exc:
        main.coach_create_personal_block(
            CoachPersonalBlockCreate(
                title="新學生",
                day=date(2026, 10, 25),
                end_day=date(2026, 10, 26),
                kind="trial",
                student_phone="91234567",
                start_hour=10,
                duration_hours=1,
            ),
            db_session,
            user,
        )
    assert exc.value.status_code == 400


def test_cross_day_conflict_with_existing_block(db_session, monkeypatch):
    coach, user = _coach_user(db_session, monkeypatch)
    main.coach_create_personal_block(
        CoachPersonalBlockCreate(
            title="先佔",
            day=date(2026, 10, 26),
            start_hour=9,
            duration_hours=2,
        ),
        db_session,
        user,
    )
    with pytest.raises(HTTPException) as blocked:
        main.coach_create_personal_block(
            CoachPersonalBlockCreate(
                title="撞期",
                day=date(2026, 10, 25),
                end_day=date(2026, 10, 27),
                all_day=True,
            ),
            db_session,
            user,
        )
    assert blocked.value.status_code == 409
