"""[F003][S007] Preview or apply the verified 67/111 renewal paper-reset correction.

Run from the backend root with DATABASE_URL supplied securely; defaults to preview.
No records are deleted and no notification is sent. An audit marker prevents replay.
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app import main
from app.models import AuditLog, CategoryEnrollment, CourseEnrollment, Student


def repair(db, *, apply=False):
    """[F003][S007] Restore only the demonstrated reset; verify ownership and paper audit first."""
    marker = "repair_renewal_paper_reset_67_111"
    if db.query(AuditLog).filter_by(action=marker).first():
        return {"already_applied": True}
    student = db.query(Student).filter_by(id=3910).with_for_update().one()
    old = db.query(CourseEnrollment).filter_by(id=67, student_id=student.id).with_for_update().one()
    new = db.query(CourseEnrollment).filter_by(id=111, student_id=student.id).with_for_update().one()
    assert old.legacy_category_enrollment_id == new.legacy_category_enrollment_id == 40
    assert main.course_payment_state(old).get("legacy_category")
    assert main.course_payment_state(new).get("renewal_id") == 50
    assert new.total_lessons == 10
    category = db.query(CategoryEnrollment).filter_by(id=40, student_id=student.id).with_for_update().one()
    assert category.total_lessons == 10
    reset = db.query(AuditLog).filter_by(id=507, student_id=student.id, action="category_prior_lessons_import").one()
    assert json.loads(reset.detail) == {"enrollment_id": 40, "delta": -9, "total_prior": 0}
    assert main._category_prior_lessons_imported(db, student.id, 40) == 0
    assert main.course_redeemed_credits(db, old) == 1
    before = main._lesson_balance_sum(db, student.id)
    result = {"student_id": student.id, "old_course_id": 67, "new_course_id": 111,
        "old_remaining_before": old.total_lessons - 1, "old_remaining_after": 0,
        "new_package_total": 10, "account_before": before, "account_after": before - 9,
        "restored_paper_attendance": 9, "applied": apply}
    if apply:
        main._apply_category_prior_lessons(db, student, category, 9, "package_repair")
        old.total_lessons = 1
        db.add(AuditLog(action=marker, student_id=student.id, course_id=old.id,
            detail=json.dumps(result, ensure_ascii=False)))
        db.commit()
    return result


if __name__ == "__main__":
    # [F003][S007] Explicit apply mode; preview rolls the transaction back on exit.
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    with Session(create_engine(os.environ["DATABASE_URL"])) as session:
        print(json.dumps(repair(session, apply=args.apply), ensure_ascii=False))
