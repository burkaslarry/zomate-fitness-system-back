"""[F007][S005] Payment date ordinal uses displayed attendance plus one."""

from types import SimpleNamespace

import pytest

from app.whatsapp_templates import build_payment_context, DEFAULT_WHATSAPP_TEMPLATES, render_whatsapp_template


@pytest.mark.parametrize("attended,expected", [(0, "第1堂"), (1, "第2堂"), (19, "第20堂"), (1.5, "第2.5堂")])
def test_payment_date_ordinal(attended, expected):
    """[F007][S005] All payment audiences reuse the unchanged date placeholder."""
    ctx = build_payment_context(student=SimpleNamespace(full_name="Test", phone="90000000"),
        course_title="Course", pin="12345", next_lesson_date="2026-12-14",
        lessons_attended=attended, lessons_remaining=19, payment_status="付款已確認",
        amount_paid=13448, total_amount=13448, amount_owing=0, installment_notes="")
    assert ctx["next_lesson_date"] == f"2026-12-14 ({expected})"
    assert ctx["lessons_attended"] == str(attended)
    for row in DEFAULT_WHATSAPP_TEMPLATES:
        if row["key"].startswith("payment_"):
            assert f"課程開始日期：2026-12-14 ({expected})" in render_whatsapp_template(row["body"], ctx)
