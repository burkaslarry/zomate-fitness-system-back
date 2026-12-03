"""[F007][S004] Server-side workspace permissions, identity preservation and account merge."""
from datetime import datetime, timedelta
import pytest
from fastapi import HTTPException
from app import main
from app.models import AppUser, AuthSession, Coach
from app.schemas import WorkspaceSwitchInput
from scripts.link_master_workspaces import link_workspaces


def seed(db):
    """[F007][S004] Distinct verified profiles and three existing login identities."""
    fung_coach = Coach(full_name="Fung Lo", phone="90000001", active=True)
    zoe_coach = Coach(full_name="Zoe", phone="90000002", active=True)
    db.add_all([fung_coach, zoe_coach])
    db.flush()
    fung = AppUser(username="funglo", role="COACH", coach_id=fung_coach.id, password_hash="unchanged", password_salt="salt", is_active=True)
    old = AppUser(username="masterfung", role="MASTER_ADMIN", password_hash="old", password_salt="salt", is_active=True)
    zoe = AppUser(username="masterzoe", role="MASTER_ADMIN", password_hash="zoe", password_salt="salt", is_active=True)
    db.add_all([fung, old, zoe])
    db.commit()
    return fung, old, zoe, fung_coach, zoe_coach


@pytest.mark.parametrize("username", ["funglo", "masterzoe"])
def test_switch_preserves_actor_and_scopes_coach(db_session, username):
    """[F007][S004] Both requested accounts switch without making coach-mode calls master-authorized."""
    db = db_session
    fung, old, zoe, fc, zc = seed(db)
    link_workspaces(db, zoe_coach_id=zc.id, apply=True)
    assert fung.password_hash == "unchanged" and not old.is_active
    user = fung if username == "funglo" else zoe
    coach = fc if username == "funglo" else zc
    session = AuthSession(token="test-workspace", user_id=user.id, expires_at=datetime.utcnow() + timedelta(hours=1))
    db.add(session)
    db.commit()
    auth = "Bearer test-workspace"
    result = main.auth_switch_workspace(WorkspaceSwitchInput(workspace="coach"), Authorization=auth, db=db)
    assert result.available_workspaces == ["master", "coach"]
    assert result.role == "COACH" and not result.is_master_admin
    effective = main.get_current_user(Authorization=auth, db=db)
    assert effective.id == user.id and effective.username == user.username
    assert main._coach_row_for_user(db, effective).id == coach.id
    assert not main._coach_user_may_access_coach_row(db, effective, zc if username == "funglo" else fc)
    with pytest.raises(HTTPException) as denied:
        main.require_master_admin(effective)
    assert denied.value.status_code == 403
    assert db.get(AppUser, user.id).role == "MASTER_ADMIN"
    result = main.auth_switch_workspace(WorkspaceSwitchInput(workspace="master"), Authorization=auth, db=db)
    assert result.is_master_admin and result.role == "ADMIN"
    assert main.auth_me(Authorization=auth, db=db).workspace == "master"
    assert link_workspaces(db, zoe_coach_id=zc.id, apply=True)["already_linked"]
    main._seed_default_users(db)
    assert not old.is_active and zoe.password_hash == "zoe"


def test_unlinked_coach_cannot_switch(db_session):
    """[F007][S004] Ordinary coach cannot self-promote by calling the switch endpoint."""
    fung, *_ = seed(db_session)
    db_session.add(AuthSession(token="ordinary", user_id=fung.id, expires_at=datetime.utcnow() + timedelta(hours=1)))
    db_session.commit()
    with pytest.raises(HTTPException) as denied:
        main.auth_switch_workspace(WorkspaceSwitchInput(workspace="master"), Authorization="Bearer ordinary", db=db_session)
    assert denied.value.status_code == 403
