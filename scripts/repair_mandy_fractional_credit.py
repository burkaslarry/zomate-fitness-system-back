"""[F004][S002] Audited, idempotent correction of rounded ledger entry 250."""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.database import SessionLocal
from app.lesson_ledger_schema import ensure_fractional_lesson_ledger
from app.models import AuditLog, LessonLedgerEntry, Student
from app.main import apply_lesson_ledger_delta


def repair():
    """[F004][S002] Restore only the proven 0.5 over-debit; retain original ledger history."""
    reason = "fractional_storage_correction_ledger_250"
    with SessionLocal() as db:
        ensure_fractional_lesson_ledger(db)
        student = db.query(Student).filter(Student.id == 3816).with_for_update().one()
        if db.query(LessonLedgerEntry).filter_by(student_id=student.id, reason=reason).first():
            db.rollback()
            print("[F004][S002] Correction already applied.")
            return
        entry = db.get(LessonLedgerEntry, 250)
        audit = db.get(AuditLog, 480)
        detail = json.loads(audit.detail)
        assert entry.student_id == student.id and entry.reason == "checkin_redeem"
        assert float(entry.delta_lessons) == -2 and detail["lessons_redeemed"] == 1.5
        assert audit.student_id == student.id and detail["course_enrollment_id"] == 91
        balance = apply_lesson_ledger_delta(db, student, 0.5, reason,
            enrollment_id=64, created_by_role="system")
        db.add(AuditLog(action="fractional_storage_correction", student_id=student.id,
            course_id=91, detail=json.dumps({"source_ledger_id": 250, "source_audit_id": 480,
                "delta": 0.5, "reason": "Integer storage rounded -1.5 to -2", "balance_after": balance})))
        db.commit()
        print(f"[F004][S002] Corrected +0.5 credit; balance={balance}.")


if __name__ == "__main__":
    repair()
