"""[F001][S001] Coach names preserve identity and handle legacy rows."""
from types import SimpleNamespace
import pytest
from app.student_names import coach_student_name
from app.schemas import MemberCreate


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


@pytest.mark.parametrize("nickname", [None, "", "  ", "Alan"])
def test_registration_english_name_is_optional(nickname):
    """[F001][S001] The API accepts omitted or blank optional English names."""
    from pydantic import TypeAdapter
    assert TypeAdapter(MemberCreate.model_fields["nickname"].annotation).validate_python(nickname) == nickname
