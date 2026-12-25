"""[F002][S003] 1-on-2 shared package helpers."""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.duo_groups import is_duo_course_category, _hk_local_eight
from app.models import CourseCategory


def test_is_duo_course_category_configuration():
  """[F002][S003] Labels never override explicit ratios, including after a rename."""
  category = CourseCategory(id=1, name="Custom partner training", course_ratio="1:2")
  assert is_duo_course_category(category)
  category.name = "任意新名稱"
  assert is_duo_course_category(category)
  assert not is_duo_course_category(CourseCategory(name="新學生一對二", course_ratio="1:1"))
  assert not is_duo_course_category(CourseCategory(name="1:2"))
  assert not is_duo_course_category(None)


@pytest.mark.parametrize(
  "raw,expected",
  [
    ("91234567", "91234567"),
    ("85291234567", "91234567"),
    ("+85291234567", "91234567"),
    ("bad", None),
  ],
)
def test_hk_local_eight(raw, expected):
  assert _hk_local_eight(raw) == expected


def test_resolve_partner_invalid_phone_raises():
  from unittest.mock import MagicMock

  from app.duo_groups import resolve_partner_student

  db = MagicMock()
  with pytest.raises(HTTPException) as exc:
    resolve_partner_student(db, "123", primary_student_id=1)
  assert exc.value.status_code == 400
