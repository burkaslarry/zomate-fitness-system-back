"""[F007][S004] / [F002][S001] Account ownership and in-place category renaming."""
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app import main
from app.models import AppUser, AuthSession, CourseCategory
from app.schemas import PasswordChangeInput, CourseCategoryAdminUpdate


def test_master_password_requires_current_secret_and_revokes_other_sessions(db_session):
    """[F007][S004] Wrong passwords cannot mutate credentials; valid changes retain this login only."""
    salt, hashed = main._make_password_record("old-password-123")
    user = AppUser(username="masterzoe", role="MASTER_ADMIN", password_salt=salt, password_hash=hashed, is_active=True)
    db_session.add(user)
    db_session.flush()
    for token in ("current", "other"):
        db_session.add(AuthSession(token=token, user_id=user.id, expires_at=datetime.utcnow() + timedelta(hours=1)))
    db_session.commit()
    with pytest.raises(HTTPException) as denied:
        main.auth_change_password(PasswordChangeInput(current_password="wrong", new_password="new-password-456"), Authorization="Bearer current", db=db_session)
    assert denied.value.status_code == 400
    assert user.password_hash == hashed
    main.auth_change_password(PasswordChangeInput(current_password="old-password-123", new_password="new-password-456"), Authorization="Bearer current", db=db_session)
    assert main._verify_password("new-password-456", user.password_salt, user.password_hash)
    assert not main._verify_password("old-password-123", user.password_salt, user.password_hash)
    assert [s.token for s in db_session.query(AuthSession).all()] == ["current"]


def test_ordinary_coach_cannot_change_password_via_master_endpoint(db_session):
    """[F007][S004] A valid ordinary coach login cannot use the Master-only endpoint."""
    salt, hashed = main._make_password_record("old-password-123")
    user = AppUser(username="ordinarycoach", role="COACH", password_salt=salt, password_hash=hashed, is_active=True)
    db_session.add(user)
    db_session.flush()
    db_session.add(AuthSession(token="coach", user_id=user.id, expires_at=datetime.utcnow() + timedelta(hours=1)))
    db_session.commit()
    with pytest.raises(HTTPException) as denied:
        main.auth_change_password(PasswordChangeInput(current_password="old-password-123", new_password="new-password-456"), Authorization="Bearer coach", db=db_session)
    assert denied.value.status_code == 403
    assert user.password_hash == hashed


def test_category_rename_keeps_id_and_rejects_blank_or_duplicate(db_session):
    """[F002][S001] Renaming preserves identity and prevents unusable category labels."""
    category = CourseCategory(name="原課堂", created_by_role="admin")
    other = CourseCategory(name="其他課堂", created_by_role="admin")
    db_session.add_all([category, other])
    db_session.commit()
    user = SimpleNamespace(role="ADMIN")
    result = main.admin_patch_course_category(category.id, CourseCategoryAdminUpdate(name=" 新課堂 "), db_session, user)
    assert result["id"] == category.id and result["name"] == "新課堂"
    for name in (" ", "其他課堂"):
        with pytest.raises(HTTPException):
            main.admin_patch_course_category(category.id, CourseCategoryAdminUpdate(name=name), db_session, user)
    assert category.name == "新課堂"


def test_rename_alias_chain_keeps_legacy_payment_labels_current(db_session):
    """[F002][S001] Multiple renames update unlinked labels without rewriting financial snapshots."""
    from app.category_display import current_category_label
    from app.models import CourseCategoryNameAlias
    category = CourseCategory(name="續會學生一對一", created_by_role="admin")
    db_session.add(category)
    db_session.commit()
    user = SimpleNamespace(role="ADMIN")
    main.admin_patch_course_category(category.id, CourseCategoryAdminUpdate(name="續1:1"), db_session, user)
    main.admin_patch_course_category(category.id, CourseCategoryAdminUpdate(name="續會私教"), db_session, user)
    assert current_category_label(db_session, "10 堂 · 續會學生一對一") == "10 堂 · 續會私教"
    assert current_category_label(db_session, "續1:1（舊 package）") == "續會私教（舊 package）"
    assert db_session.query(CourseCategoryNameAlias).count() == 2


def test_renamed_duo_category_retains_duo_behavior(db_session):
    """[F002][S003] Label changes cannot turn a shared duo package into an individual package."""
    from app.duo_groups import is_duo_course_category
    category = CourseCategory(name="新學生一對二", course_ratio="1:2", created_by_role="admin")
    db_session.add(category)
    db_session.commit()
    main.admin_patch_course_category(category.id, CourseCategoryAdminUpdate(name="新1:2"), db_session, SimpleNamespace(role="ADMIN"))
    assert is_duo_course_category(category)
