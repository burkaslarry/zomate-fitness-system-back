"""[F007][S001] Fixed 30-day staff session lifetime and expiry enforcement."""

from datetime import datetime, timedelta

import pytest
from fastapi import HTTPException

from app import main
from app.models import AppUser, AuthSession
from app.schemas import LoginInput


def test_new_login_has_fixed_thirty_day_expiry(db_session):
    """[F007][S001] New logins last 30 days; reads do not refresh the expiry."""
    salt, hashed = main._make_password_record("session-test-password")
    user = AppUser(username="session-lifetime", role="CLERK", password_salt=salt,
                   password_hash=hashed, is_active=True)
    db_session.add(user)
    db_session.commit()
    before = datetime.utcnow()
    main.auth_login(LoginInput(username=user.username, password="session-test-password"), db_session)
    after = datetime.utcnow()
    session = db_session.query(AuthSession).filter_by(user_id=user.id).one()
    assert before + timedelta(days=30) <= session.expires_at <= after + timedelta(days=30)
    expiry = session.expires_at
    # [F007][S001] A session older than the former 12-hour limit remains usable.
    session.expires_at = expiry - timedelta(days=1)
    db_session.commit()
    main.auth_me(Authorization=f"Bearer {session.token}", db=db_session)
    main.get_current_user(Authorization=f"Bearer {session.token}", db=db_session)
    db_session.refresh(session)
    assert session.expires_at == expiry - timedelta(days=1)


@pytest.mark.parametrize("validator", [main.auth_me, main.get_current_user])
def test_expired_sessions_still_rejected(db_session, validator):
    """[F007][S001] Both identity and protected-route checks reject expired credentials."""
    user = AppUser(username="expired-lifetime", role="CLERK", password_salt="unused",
                   password_hash="unused", is_active=True)
    db_session.add(user)
    db_session.flush()
    db_session.add(AuthSession(token="expired-lifetime", user_id=user.id,
                              expires_at=datetime.utcnow() - timedelta(seconds=1)))
    db_session.commit()
    with pytest.raises(HTTPException) as error:
        validator(Authorization="Bearer expired-lifetime", db=db_session)
    assert error.value.status_code == 401
    assert error.value.detail == "Session expired."
    assert db_session.query(AuthSession).filter_by(token="expired-lifetime").first() is None
