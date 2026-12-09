"""[F007][S002] Startup repairs existing integer schemas before fractional writes."""

from unittest.mock import Mock
from app.lesson_ledger_schema import ensure_fractional_lesson_ledger


def test_integer_ledger_is_widened_once():
    """[F007][S002] Existing integer columns are widened; numeric columns stay unchanged."""
    db = Mock()
    db.get_bind.return_value.dialect.name = "postgresql"
    db.execute.return_value.scalar.return_value = "integer"
    ensure_fractional_lesson_ledger(db)
    assert "TYPE numeric(10,1)" in str(db.execute.call_args.args[0])
    db.reset_mock()
    db.execute.return_value.scalar.return_value = "numeric"
    ensure_fractional_lesson_ledger(db)
    assert db.execute.call_count == 1
