"""[F007][S004] Explicit, audited account merge; preview by default, no password/history deletion."""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app.models import AppUser, WorkspaceAudit, AuthSession, Coach, DeletedRecord


def link_workspaces(db, *, zoe_coach_id: int, apply: bool = False):
    """[F007][S004] Retain funglo identity/password; archive masterfung login, preserve all actor IDs."""
    fung = db.query(AppUser).filter_by(username="funglo").with_for_update().one()
    old = db.query(AppUser).filter_by(username="masterfung").with_for_update().one()
    zoe = db.query(AppUser).filter_by(username="masterzoe").with_for_update().one()
    if not fung.is_active or not zoe.is_active or zoe.role not in {"MASTER_ADMIN", "ADMIN"}:
        raise ValueError("Expected active funglo and masterzoe accounts.")
    if old.role not in {"MASTER_ADMIN", "ADMIN"} or fung.role not in {"COACH", "MASTER_ADMIN"}:
        raise ValueError("Unexpected roles; review before granting privileges.")
    if not fung.coach_id:
        raise ValueError("funglo must have an explicit verified coach_id first.")
    targets = {"funglo": fung.coach_id, "masterzoe": zoe_coach_id}
    if len(set(targets.values())) != 2:
        raise ValueError("Fung and Zoe must not share a coach profile.")
    for coach_id in targets.values():
        coach = db.get(Coach, coach_id)
        deleted = db.query(DeletedRecord).filter_by(entity_type="coaches", entity_id=coach_id).first()
        if coach is None or not coach.active or deleted:
            raise ValueError("Target coach must be active and not deleted.")
    changes = {"accounts": targets, "archive_login": "masterfung", "preserve_passwords": True}
    already = fung.role == "MASTER_ADMIN" and fung.workspace_coach_id == fung.coach_id and zoe.workspace_coach_id == zoe_coach_id and not old.is_active
    if apply and not already:
        fung.role = "MASTER_ADMIN"
        fung.custom_permissions = None
        fung.workspace_coach_id = fung.coach_id
        zoe.workspace_coach_id = zoe_coach_id
        old.is_active = False
        # [F007][S004] Require fresh login after privilege change; retain every session row for history.
        from datetime import datetime
        for session in db.query(AuthSession).filter(AuthSession.user_id.in_([fung.id, old.id, zoe.id])).all():
            session.expires_at = datetime.utcnow()
        db.add(WorkspaceAudit(user_id=fung.id, action="master_workspace_merge", detail=json.dumps(changes)))
        db.commit()
    return {"applied": apply, "already_linked": already, **changes}


if __name__ == "__main__":
    # [F007][S004] The operator must verify Zoe's exact profile; never fuzzy-match a privilege grant.
    parser = argparse.ArgumentParser()
    parser.add_argument("--zoe-coach-id", type=int, required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    with Session(create_engine(os.environ["DATABASE_URL"])) as db:
        print(json.dumps(link_workspaces(db, zoe_coach_id=args.zoe_coach_id, apply=args.apply)))
