"""[F002][S003] Additive migration from legacy labels to explicit category ratios."""

from .course_category_ratio import ratio_from_category_name

from sqlalchemy import inspect, text
from sqlalchemy.orm import Session


def ensure_course_category_ratio(db: Session) -> None:
    """[F002][S003] Backfill only unset ratios; preserve renamed and existing paired categories."""
    columns = {column["name"] for column in inspect(db.connection()).get_columns("zomate_fs_course_categories")}
    if "course_ratio" not in columns:
        db.execute(text("ALTER TABLE zomate_fs_course_categories ADD COLUMN course_ratio VARCHAR(8) NULL"))
    rows = db.execute(text("SELECT id, name FROM zomate_fs_course_categories WHERE course_ratio IS NULL")).all()
    if not rows:
        return
    aliases: dict[int, list[str]] = {}
    for category_id, name in db.execute(text("SELECT category_id, name FROM zomate_fs_course_category_name_aliases")):
        aliases.setdefault(category_id, []).append(name)
    paired_ids = set(db.execute(text("SELECT DISTINCT course_category_id FROM zomate_fs_duo_groups")).scalars())
    for category_id, name in rows:
        labels = [name, *aliases.get(category_id, [])]
        paired = category_id in paired_ids or any(
            ratio_from_category_name(label or "") == "1:2"
            for label in labels
        )
        db.execute(text("UPDATE zomate_fs_course_categories SET course_ratio = :ratio WHERE id = :id AND course_ratio IS NULL"),
                   {"id": category_id, "ratio": "1:2" if paired else "1:1"})
