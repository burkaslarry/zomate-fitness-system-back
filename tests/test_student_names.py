"""[F001][S001] Coach names preserve identity and handle legacy rows."""
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from app.student_names import coach_student_name
from app import main


@pytest.mark.parametrize("english,full,expected", [
    ("alan", "chan tai man", "Alan (Chan Tai Man)"),
    (" Alan Chan ", " Chan   Tai Man ", "Alan Chan (Chan Tai Man)"),
    (None, "Chan Tai Man", "Chan Tai Man"),
    ("Alan", "Alan Chan Tai Man", "Alan (Alan Chan Tai Man)"),
    ("Alan Chan", "Alan Chan", "Alan Chan"),
    ("May", "陳大文", "May (陳大文)"),
])
def test_coach_name(english, full, expected):
    """[F001][S001] Formatting never rewrites stored legal names."""
    student = SimpleNamespace(nickname=english, full_name=full)
    assert coach_student_name(student) == expected
    assert student.full_name == full


def test_new_registration_rejects_blank_english_name():
    """[F001][S001] Server rejects blank names before any persistence or notifications."""
    with pytest.raises(HTTPException) as exc:
        main._create_member_impl(None, SimpleNamespace(nickname="  "))
    assert exc.value.status_code == 422
