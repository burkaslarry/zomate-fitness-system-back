"""[F004][S002] Persist current time for confirmed uploaded payments missing paid_at."""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app.course_payment_state import course_payment_state
from app.models import AuditLog, CourseEnrollment, Receipt


def backfill(db, *, apply=False):
    """[F004][S002] Only confirmed positive payments with same-student proof qualify; replay is safe."""
    timestamp = datetime.now(timezone.utc).isoformat()
    changes = []
    courses = db.query(CourseEnrollment).order_by(CourseEnrollment.id).with_for_update().all()
    for course in courses:
        state = course_payment_state(course)
        if not state.get("confirmed"):
            continue
        keys = []
        for key, payment in (state.get("payments") or {}).items():
            if payment.get("paid_at") or not payment.get("receipt_id") or float(payment.get("amount") or 0) <= 0:
                continue
            receipt = db.get(Receipt, payment["receipt_id"])
            if receipt is None or receipt.student_id != course.student_id:
                continue
            payment["paid_at"] = timestamp
            payment["paid_at_source"] = "backfilled_current_timestamp"
            keys.append(key)
        if keys:
            changes.append({"course_id": course.id, "payment_keys": keys, "paid_at": timestamp})
            if apply:
                course.payment_state_json = json.dumps(state, ensure_ascii=False)
                db.add(AuditLog(action="payment_timestamp_backfill", student_id=course.student_id,
                    course_id=course.id, detail=json.dumps({"payment_keys": keys, "paid_at": timestamp,
                    "source": "user_requested_current_timestamp"})))
    if apply:
        db.commit()
    return {"applied": apply, "changes": changes}


if __name__ == "__main__":
    # [F004][S002] Preview by default; apply requires an explicit flag.
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    with Session(create_engine(os.environ["DATABASE_URL"])) as db:
        print(json.dumps(backfill(db, apply=args.apply)))
