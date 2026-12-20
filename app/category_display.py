"""[F002][S001] Current display labels; never mutate financial or message snapshots."""

from .models import CategoryEnrollment, CourseCategory, CourseCategoryNameAlias, CourseEnrollment


def backfill_category_aliases(db):
    """[F002][S001] Recover pre-release rename labels only from explicit same-student links."""
    existing = {(a.category_id, a.name) for a in db.query(CourseCategoryNameAlias).all()}
    for course, linked in db.query(CourseEnrollment, CategoryEnrollment).join(
        CategoryEnrollment, CourseEnrollment.legacy_category_enrollment_id == CategoryEnrollment.id
    ).filter(CourseEnrollment.student_id == CategoryEnrollment.student_id).all():
        label = course.title.split("（舊 package）", 1)[0].split(" · ", 1)[0].strip()
        key = (linked.course_category_id, label)
        if label and linked.course_category and label != linked.course_category.name and key not in existing:
            db.add(CourseCategoryNameAlias(category_id=key[0], name=key[1]))
            existing.add(key)


def current_category_label(db, label, category_id=None):
    """[F002][S001] Resolve ID or unambiguous recorded aliases, retaining surrounding text."""
    if category_id:
        category = db.get(CourseCategory, category_id)
        if category:
            return category.name
    if not label:
        return label
    categories = {c.id: c.name for c in db.query(CourseCategory).all()}
    names = {}
    for alias in db.query(CourseCategoryNameAlias).all():
        names.setdefault(alias.name, set()).add(alias.category_id)
    for cid, name in categories.items():
        names.setdefault(name, set()).add(cid)
    for old in sorted(names, key=len, reverse=True):
        ids = names[old]
        if old in label and len(ids) == 1:
            new = categories.get(next(iter(ids)))
            if new:
                return label.replace(old, new)
    return label


def linked_category_name(db, enrollment):
    """[F002][S001] Exact persisted ownership link takes priority over heuristic title matching."""
    if enrollment.legacy_category_enrollment_id:
        linked = db.get(CategoryEnrollment, enrollment.legacy_category_enrollment_id)
        if linked and linked.student_id == enrollment.student_id and linked.course_category:
            return linked.course_category_id, linked.course_category.name
    return None, None
