"""[F007][S005] Receipt reuse and owned, unambiguous CRM payment projections."""
import json
from datetime import date
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app import main
from app.models import CategoryEnrollment, CourseCategory, CourseEnrollment, DeletedRecord, InstallmentPayment, InstallmentPlan, Receipt, RenewalRecord, Student
from app.payment_records import build_payment_records
from app.schemas import CourseInstallmentMarkPaid
from test_client_payment_flow import _course


def _category(db, student):
    """[F007][S005] Seed one active category period with owned proof."""
    category = CourseCategory(name="Proof QA")
    db.add(category); db.flush()
    enrollment = CategoryEnrollment(student_id=student.id, course_category_id=category.id, total_lessons=30, started_at=date(2026, 12, 1))
    db.add(enrollment); db.flush()
    plan = InstallmentPlan(enrollment_id=enrollment.id, total_installments=1, status="active")
    db.add(plan); db.flush()
    payment = InstallmentPayment(installment_plan_id=plan.id, installment_no=1, amount=3000, due_date=date(2026, 12, 1), proof_receipt_id=1)
    db.add(payment); db.flush()
    return enrollment, payment


@pytest.mark.parametrize("association", ["unique", "deleted", "foreign", "ambiguous", "deleted_sibling"])
def test_category_course_projection_requires_unique_live_owned_link(db_session, association):
    """[F004][S007] Coach filtering and count editing use the same safe association."""
    student, coach, course = _course(db_session)
    category, _ = _category(db_session, student)
    course.legacy_category_enrollment_id = category.id
    if association == "deleted":
        db_session.add(DeletedRecord(entity_type="course_enrollments", entity_id=course.id))
    if association == "foreign":
        other = Student(full_name="Other", phone="95555555")
        db_session.add(other); db_session.flush()
        course.student_id = other.id
    if association in {"ambiguous", "deleted_sibling"}:
        sibling = CourseEnrollment(title="Sibling", student_id=student.id, coach_id=coach.id, branch_id=course.branch_id,
            scheduled_start=course.scheduled_start, scheduled_end=course.scheduled_end, total_lessons=30,
            checkin_pin="99112", legacy_category_enrollment_id=category.id)
        db_session.add(sibling); db_session.flush()
        if association == "deleted_sibling":
            db_session.add(DeletedRecord(entity_type="course_enrollments", entity_id=sibling.id))
    db_session.commit()
    row = next(row for row in build_payment_records(db_session) if row["record_type"] == "installment")
    safe = association in {"unique", "deleted_sibling"}
    assert row["course_enrollment_id"] == (course.id if safe else None)
    assert row["coach_id"] == (coach.id if safe else None)


@pytest.mark.parametrize("proof_kind", ["valid", "deleted", "foreign", "missing"])
def test_payment_projections_hide_invalid_proof(db_session, proof_kind):
    """[F004][S002] Renewal and category rows cannot advertise unusable proof."""
    student, coach, _ = _course(db_session)
    _, payment = _category(db_session, student)
    receipt_id = 1
    if proof_kind == "deleted":
        db_session.add(DeletedRecord(entity_type="receipts", entity_id=1))
    elif proof_kind == "foreign":
        other = Student(full_name="Other", phone="95555555")
        db_session.add(other); db_session.flush()
        receipt = Receipt(student_id=other.id, member_hkid="X123", file_path="foreign.png", amount=3000)
        db_session.add(receipt); db_session.flush()
        receipt_id = receipt.id
    elif proof_kind == "missing":
        receipt_id = 999
    payment.proof_receipt_id = receipt_id
    db_session.add(RenewalRecord(student_id=student.id, student_name=student.full_name, phone=student.phone,
        course_ratio="1:1", lessons=30, payment_method="fps", coach_id=coach.id, amount=3000,
        receipt_id=receipt_id, applicant_name="QA", signature="QA", renewal_date=date(2026, 12, 1)))
    db_session.commit()
    rows = [row for row in build_payment_records(db_session, file_url_fn=lambda path: path) if row["record_type"] in {"renewal", "installment"}]
    assert len(rows) == 2
    for row in rows:
        assert row["receipt_id"] == (1 if proof_kind == "valid" else None)
        if proof_kind != "valid":
            assert row["receipt_url"] is None
            assert row["download_url"] is None
            assert row["status"] == ("outstanding" if row["record_type"] == "installment" else "missing_receipt")


def test_same_receipt_cannot_fund_two_installments(db_session, monkeypatch):
    """[F004][S002] Replays are safe while another period cannot count the same money again."""
    student, _, course = _course(db_session)
    monkeypatch.setattr(main, "send_payment_whatsapp_notifications", lambda *args, **kwargs: {})
    user = SimpleNamespace(role="ADMIN", username="qa")
    course.payment_state_json = json.dumps({"pending_payments": {"1": {"amount": 3000, "receipt_id": 1}}})
    db_session.commit()
    payload = CourseInstallmentMarkPaid(student_id=student.id, installment_no=1)
    main.admin_course_mark_installment_paid(course.id, payload, db_session, user)
    main.admin_course_mark_installment_paid(course.id, payload, db_session, user)
    state = json.loads(course.payment_state_json)
    state["pending_payments"] = {"2": {"amount": 3000, "receipt_id": 1}}
    course.payment_state_json = json.dumps(state); db_session.commit()
    with pytest.raises(HTTPException) as error:
        main.admin_course_mark_installment_paid(course.id, CourseInstallmentMarkPaid(student_id=student.id, installment_no=2), db_session, user)
    assert error.value.status_code == 409
    assert json.loads(course.payment_state_json)["paid_total"] == 3000


def test_scoped_full_payment_and_replay_remain_valid(db_session, monkeypatch):
    """[F004][S002] One full-payment proof covers all segments without duplicate fund entries."""
    student, _, course = _course(db_session)
    monkeypatch.setattr(main, "send_payment_whatsapp_notifications", lambda *args, **kwargs: {})
    user = SimpleNamespace(role="ADMIN", username="qa")
    course.payment_state_json = json.dumps({"total_amount": 9000, "pending_payments": {"full": {"amount": 9000, "receipt_id": 1, "full_payment": True}}})
    db_session.commit()
    payload = CourseInstallmentMarkPaid(student_id=student.id, installment_no=1)
    main.admin_course_mark_installment_paid(course.id, payload, db_session, user)
    main.admin_course_mark_installment_paid(course.id, payload, db_session, user)
    state = json.loads(course.payment_state_json)
    assert state["paid_total"] == 9000
    assert list(state["payments"]) == ["full"]
    assert all(segment["paid"] for segment in json.loads(course.segment_pins_json))


@pytest.mark.parametrize("association", ["unique", "foreign", "ambiguous", "deleted"])
def test_renewal_course_projection_requires_unique_live_owned_link(db_session, association):
    """[F004][S007] Renewal links cannot expose a deleted, foreign or arbitrary course target."""
    student, coach, course = _course(db_session)
    renewal = RenewalRecord(student_id=student.id, student_name=student.full_name, phone=student.phone,
        course_ratio="1:1", lessons=30, payment_method="fps", amount=3000,
        receipt_id=1, applicant_name="QA", signature="QA", renewal_date=date(2026, 12, 1))
    db_session.add(renewal); db_session.flush()
    course.payment_state_json = json.dumps({"renewal_id": renewal.id})
    if association == "foreign":
        other = Student(full_name="Other", phone="95555555")
        db_session.add(other); db_session.flush()
        course.student_id = other.id
    elif association == "deleted":
        db_session.add(DeletedRecord(entity_type="course_enrollments", entity_id=course.id))
    elif association == "ambiguous":
        db_session.add(CourseEnrollment(title="Sibling", student_id=student.id, coach_id=coach.id,
            branch_id=course.branch_id, scheduled_start=course.scheduled_start, scheduled_end=course.scheduled_end,
            total_lessons=30, checkin_pin="99112", payment_state_json=course.payment_state_json))
    db_session.commit()
    row = next(row for row in build_payment_records(db_session) if row["record_type"] == "renewal")
    assert row.get("course_enrollment_id") == (course.id if association == "unique" else None)
    assert row["coach_id"] == (coach.id if association == "unique" else None)
