"""[F002][S003] Explicit ratio API and legacy migration regression coverage."""

from types import SimpleNamespace
from datetime import date

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app import main
from app.course_category_schema import ensure_course_category_ratio
from app.models import CategoryEnrollment, CourseCategory, CourseCategoryNameAlias, Student
from app.schemas import CourseCategoryAdminUpdate, CourseCategoryCreate


def test_migration_adds_column_to_legacy_schema():
    """[F002][S003] Upgrade a real pre-ratio schema, then safely repeat the migration."""
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session

    engine = create_engine("sqlite:///:memory:")
    try:
        with Session(engine) as db:
            db.execute(text("CREATE TABLE zomate_fs_course_categories (id INTEGER PRIMARY KEY, name VARCHAR(160))"))
            db.execute(text("CREATE TABLE zomate_fs_course_category_name_aliases (category_id INTEGER, name VARCHAR(160))"))
            db.execute(text("CREATE TABLE zomate_fs_duo_groups (course_category_id INTEGER)"))
            db.execute(text("INSERT INTO zomate_fs_course_categories VALUES (1, 'Custom paired'), (2, '1:20')"))
            db.execute(text("INSERT INTO zomate_fs_duo_groups VALUES (1)"))
            ensure_course_category_ratio(db)
            db.commit()
            ensure_course_category_ratio(db)
            assert db.execute(text("SELECT course_ratio FROM zomate_fs_course_categories ORDER BY id")).scalars().all() == ["1:2", "1:1"]
    finally:
        engine.dispose()


def test_legacy_backfill_preserves_configuration(db_session):
    """[F002][S003] Names/aliases migrate once; explicit settings and 1:20 remain single."""
    rows = [CourseCategory(name=name, course_ratio=ratio) for name, ratio in [
        ("Custom 1:2 package", None), ("1:20 group", None), ("Renamed", None),
        ("一對二 display only", "1:1"), ("1對2", None), ("Pair training", "1:2")]]
    db_session.add_all(rows)
    db_session.flush()
    db_session.add(CourseCategoryNameAlias(category_id=rows[2].id, name="舊名一對二"))
    db_session.commit()
    ensure_course_category_ratio(db_session)
    db_session.commit()
    db_session.expire_all()
    assert [row.course_ratio for row in rows] == ["1:2", "1:1", "1:2", "1:1", "1:2", "1:2"]
    rows[0].name = "Renamed again"
    db_session.commit()
    ensure_course_category_ratio(db_session)
    db_session.expire_all()
    assert rows[0].course_ratio == "1:2"


def test_category_api_uses_explicit_ratio(db_session):
    """[F011][S001] Both API lists expose configuration and renaming preserves it."""
    user = SimpleNamespace(role="ADMIN")
    created = main.admin_create_course_category(CourseCategoryCreate(name="Partner training", course_ratio="1:2"), db_session, user)
    assert created["course_ratio"] == "1:2"
    assert main.list_course_categories_public(None, db_session)[0]["course_ratio"] == "1:2"
    assert main.admin_list_course_categories(False, db_session, user)[0]["course_ratio"] == "1:2"
    updated = main.admin_patch_course_category(created["id"], CourseCategoryAdminUpdate(name="Custom gym label"), db_session, user)
    assert updated["course_ratio"] == "1:2"
    student = Student(full_name="Test", phone="90000001")
    db_session.add(student)
    db_session.flush()
    db_session.add(CategoryEnrollment(student_id=student.id, course_category_id=created["id"], total_lessons=10, started_at=date(2026, 12, 25)))
    db_session.commit()
    with pytest.raises(HTTPException) as exc:
        main.admin_patch_course_category(created["id"], CourseCategoryAdminUpdate(course_ratio="1:1"), db_session, user)
    assert exc.value.status_code == 409


def test_creation_requires_supported_ratio():
    """[F011][S001] Name-only creation is allowed; unsupported explicit ratios are rejected."""
    assert CourseCategoryCreate(name="1:2").course_ratio is None
    with pytest.raises(ValidationError):
        CourseCategoryCreate(name="Group", course_ratio="1:20")


@pytest.mark.parametrize("name,expected", [("新學生 1:2 私教", "1:2"), ("任意一對二課堂", "1:2"), ("Group 1:20", "1:1"), ("Yoga", "1:1")])
def test_name_only_admin_creation(db_session, name, expected):
    """[F011][S001] Owners only type names; save-time inference persists the ratio."""
    user = SimpleNamespace(role="ADMIN")
    result = main.admin_create_course_category(CourseCategoryCreate(name=name), db_session, user)
    assert result["course_ratio"] == expected
    assert main.list_course_categories_public(None, db_session)[0]["course_ratio"] == expected


def test_rename_configures_pair_before_enrollment(db_session):
    """[F011][S001] Adding paired notation to an unused category persists its behavior."""
    user = SimpleNamespace(role="ADMIN")
    row = main.admin_create_course_category(CourseCategoryCreate(name="Training"), db_session, user)
    result = main.admin_patch_course_category(row["id"], CourseCategoryAdminUpdate(name="Training 1:2"), db_session, user)
    assert result["course_ratio"] == "1:2"
