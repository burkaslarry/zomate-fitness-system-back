"""[F004][S001] Real payment facts: confirmation dates, pending proofs and duplicate ledgers."""
import json
from datetime import date, datetime

from app.models import CourseEnrollment, DeletedRecord, InstallmentPayment, Receipt
from app.payment_summary import build_payment_summary
from test_admin_installments import _seed


def test_confirmation_totals_use_hong_kong_date_and_never_receipt_upload(db_session):
    """[F004][S001] UTC month boundary, decimal cents and partial installments remain independent."""
    _seed(db_session)
    course = db_session.query(CourseEnrollment).filter(CourseEnrollment.title == "Pilates").one()
    course.payment_state_json = json.dumps({
        "payments": {
            "installment:1": {"amount": 100.10, "receipt_id": 100, "paid_at": "2026-11-30T16:00:00+00:00"},
            "installment:2": {"amount": 200.20, "paid_at": "2026-12-05T16:00:00+00:00"},
            "old": {"amount": 999, "paid_at": "2026-11-30T15:59:59+00:00"},
            "undated": {"amount": 888},
        },
        "pending_payments": {
            "3": {"amount": 300.30, "receipt_id": 101},
            "unknown": {"amount": None},
            "stale": {"amount": 100.10, "receipt_id": 100},
        },
    })
    db_session.add(Receipt(student_id=course.student_id, member_hkid="QA", source="RENEWAL", file_path="proof.png", amount=99999))
    db_session.flush()
    summary = build_payment_summary(db_session, date(2026, 12, 6))
    assert summary["confirmed_today"] == 200.20
    assert summary["confirmed_this_month"] == 300.30
    assert summary["pending_amount"] == 300.30
    assert summary["pending_unknown_amount_count"] == 1
    assert summary["confirmed_undated_count"] == 1


def test_category_confirmation_and_mirrored_course_count_once(db_session):
    """[F004][S001] No-document confirmations also deduplicate by linked category/period."""
    _seed(db_session)
    course = db_session.query(CourseEnrollment).filter(CourseEnrollment.title == "Pilates").one()
    pay = db_session.query(InstallmentPayment).filter(InstallmentPayment.installment_no == 1).one()
    pay.paid_at = datetime(2026, 12, 5, 16)
    course.legacy_category_enrollment_id = pay.plan.enrollment_id
    course.payment_state_json = json.dumps({"payments": {"installment:1": {"amount": 1000, "paid_at": "2026-12-06T00:00:00+08:00"}}})
    db_session.flush()
    assert build_payment_summary(db_session, date(2026, 12, 6))["confirmed_today"] == 1000
    db_session.add(DeletedRecord(entity_type="students", entity_id=course.student_id))
    db_session.flush()
    assert build_payment_summary(db_session, date(2026, 12, 6))["confirmed_today"] == 1000
