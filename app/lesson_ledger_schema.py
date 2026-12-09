"""[F007][S002] Preserve half-lesson credits on databases upgraded through startup."""

from sqlalchemy import text


def ensure_fractional_lesson_ledger(db):
    """[F007][S002] Widen historical integer storage before any credit posting."""
    if db.get_bind().dialect.name != "postgresql":
        return
    column = db.execute(text("""
        SELECT data_type FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'zomate_fs_lesson_ledger' AND column_name = 'delta_lessons'
    """)).scalar()
    if column in {"integer", "smallint", "bigint"}:
        db.execute(text("""
            ALTER TABLE zomate_fs_lesson_ledger ALTER COLUMN delta_lessons
            TYPE numeric(10,1) USING delta_lessons::numeric(10,1)
        """))
