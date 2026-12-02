"""[F007][S005] Scoped proof resolution, atomic debit, count correction and payment filtering."""
import json
from datetime import date, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from app import main
from app.models import Attendance, AuditLog, CategoryEnrollment, CourseCategory, InstallmentPlan, InstallmentPayment, Receipt, RenewalRecord, Student
from app.schemas import CourseInstallmentMarkPaid, CourseLessonCountsUpdate, CategoryInstallmentConfirm
from app.payment_records import build_payment_records
from test_client_payment_flow import _course


def _admin():
    """[F007][S005] Isolated staff identity."""
    return SimpleNamespace(role="ADMIN", username="masterzoe")


def _prepare(db, monkeypatch):
    """[F007][S005] Seed actual proof and package credits without external messaging."""
    student, coach, course = _course(db)
    course.coach_time_confirmed = False
    main.apply_lesson_ledger_delta(db, student, 30, "test_credit")
    monkeypatch.setattr(main, "send_payment_whatsapp_notifications", lambda *a, **kw: {})
    db.commit()
    return student, coach, course


def test_renewal_receipt_fallback_debit_and_replay(db_session, monkeypatch):
    """[F004][S002] Actual linked checkout proof confirms; repeated clicks cannot debit twice."""
    student, coach, course = _prepare(db_session, monkeypatch)
    renewal = RenewalRecord(student_id=student.id, student_name=student.full_name, phone=student.phone,
        course_ratio="1:1", lessons=30, payment_method="fps", coach_id=coach.id, amount=3000,
        receipt_id=1, applicant_name="QA", signature="QA", renewal_date=date(2026, 12, 1))
    db_session.add(renewal); db_session.flush()
    course.payment_state_json = json.dumps({"renewal_id": renewal.id})
    db_session.commit()
    payload = CourseInstallmentMarkPaid(student_id=student.id, installment_no=1, deduct_lessons=3)
    main.admin_course_mark_installment_paid(course.id, payload, db_session, _admin())
    main.admin_course_mark_installment_paid(course.id, payload, db_session, _admin())
    assert main._lesson_balance_sum(db_session, student.id) == 27
    assert db_session.query(Attendance).filter_by(course_id=course.id).count() == 3
    assert db_session.query(AuditLog).filter_by(action="course_lesson_counts_edit").count() == 1
    assert json.loads(course.payment_state_json)["paid_total"] == 3000


def test_category_proof_and_course_confirmation_share_state(db_session, monkeypatch):
    """[F004][S002] Coach category proof is recognized by a segmented new course."""
    student, _, course = _prepare(db_session, monkeypatch)
    category = CourseCategory(name="QA")
    db_session.add(category); db_session.flush()
    cat = CategoryEnrollment(student_id=student.id, course_category_id=category.id, total_lessons=30, started_at=date(2026,12,1))
    db_session.add(cat); db_session.flush()
    plan = InstallmentPlan(enrollment_id=cat.id, total_installments=3, status="active")
    db_session.add(plan); db_session.flush()
    payment = InstallmentPayment(installment_plan_id=plan.id, installment_no=1, amount=3000,
        due_date=date(2026,12,1), proof_receipt_id=1)
    db_session.add(payment)
    course.legacy_category_enrollment_id = cat.id
    course.payment_state_json = json.dumps({"pending_payments":{"1":{"amount":3000,"receipt_id":None}}})
    db_session.commit()
    result = main.admin_confirm_category_installment(plan.id, 1, CategoryInstallmentConfirm(deduct_lessons=2), db_session, _admin())
    assert result["ok"]
    assert payment.paid_at is not None
    assert json.loads(course.payment_state_json)["paid_total"] == 3000
    assert main._lesson_balance_sum(db_session, student.id) == 28
    main.admin_confirm_category_installment(plan.id, 1, CategoryInstallmentConfirm(deduct_lessons=2), db_session, _admin())
    assert main._lesson_balance_sum(db_session, student.id) == 28


@pytest.mark.parametrize("proof", [None, 999, "other_student", "deleted"])
def test_missing_foreign_and_deleted_proof_rejected(db_session, monkeypatch, proof):
    """[F004][S002] Money or arbitrary receipt IDs cannot bypass owned proof checks."""
    student, _, course = _prepare(db_session, monkeypatch)
    if proof == "other_student":
        other = Student(full_name="Other", phone="95555555")
        db_session.add(other); db_session.flush()
        receipt = Receipt(student_id=other.id, member_hkid="X123", file_path="other.png", amount=3000)
        db_session.add(receipt); db_session.flush(); proof = receipt.id
    if proof == "deleted":
        from app.models import DeletedRecord
        db_session.add(DeletedRecord(entity_type="receipts", entity_id=1)); proof = 1
    course.payment_state_json = json.dumps({"pending_payments":{"1":{"amount":3000,"receipt_id":proof}}})
    db_session.commit()
    with pytest.raises(HTTPException) as error:
        main.admin_course_mark_installment_paid(course.id, CourseInstallmentMarkPaid(student_id=student.id, installment_no=1, deduct_lessons=2), db_session, _admin())
    assert error.value.status_code == 400
    assert main._lesson_balance_sum(db_session, student.id) == 30
    assert db_session.query(Attendance).count() == 0


def test_absolute_count_updates_apply_difference_preserve_real_attendance(db_session, monkeypatch):
    """[F004][S002] Re-saving is idempotent and lowering adjustments refunds exactly the delta."""
    student, _, course = _prepare(db_session, monkeypatch)
    for count, balance in [(5,25),(5,25),(2,28)]:
        response = main.admin_course_lesson_counts(course.id, CourseLessonCountsUpdate(attended_lessons=count, reason="paper reconciliation"), db_session, _admin())
        assert response["remaining_lessons"] == 30-count
        assert response["lesson_balance"] == balance
    real = Attendance(student_id=student.id, course_id=course.id, session_calendar_date=date(2026,11,1), attended_at=datetime(2026,11,1,10))
    db_session.add(real); db_session.commit()
    with pytest.raises(HTTPException):
        main.admin_course_lesson_counts(course.id, CourseLessonCountsUpdate(attended_lessons=0), db_session, _admin())
    assert db_session.get(Attendance, real.id) is real


def test_count_endpoint_denies_coach_and_clerk():
    """[F004][S002] Only ADMIN may correct package counts."""
    try:
        for role in ["COACH", "CLERK"]:
            main.app.dependency_overrides[main.get_current_user] = lambda: SimpleNamespace(role=role, username="qa")
            with TestClient(main.app) as client:
                assert client.patch("/api/admin/courses/1/lesson-counts", json={"attended_lessons":2}).status_code == 403
    finally:
        main.app.dependency_overrides.clear()


def test_invalid_debit_rolls_back_payment_and_attendance(db_session, monkeypatch):
    """[F004][S002] An invalid count aborts confirmation; request rollback preserves pending funds."""
    student, _, course = _prepare(db_session, monkeypatch)
    course.payment_state_json = json.dumps({"pending_payments":{"1":{"amount":3000,"receipt_id":1}}})
    db_session.commit()
    with pytest.raises(HTTPException):
        main.admin_course_mark_installment_paid(course.id, CourseInstallmentMarkPaid(student_id=student.id, installment_no=1, deduct_lessons=31), db_session, _admin())
    db_session.rollback()
    assert not json.loads(course.payment_state_json).get("payments")
    assert main._lesson_balance_sum(db_session, student.id) == 30
    assert db_session.query(Attendance).count() == 0


def test_payment_hkt_bounds_coach_filter_and_order(db_session, monkeypatch):
    """[F004][S007] Inclusive HK dates and coach identity match chronological payment rows."""
    student, coach, _ = _prepare(db_session, monkeypatch)
    for stamp in [datetime(2026,11,30,15,59), datetime(2026,11,30,16), datetime(2026,12,1,15,59), datetime(2026,12,1,16)]:
        db_session.add(RenewalRecord(student_id=student.id, student_name=student.full_name, phone=student.phone,
            course_ratio="1:1", lessons=10, payment_method="fps", coach_id=coach.id, amount=3000,
            applicant_name="QA", signature="QA", renewal_date=date(2026,12,1), created_at=stamp))
    db_session.commit()
    rows = build_payment_records(db_session, start_date=date(2026,12,1), end_date=date(2026,12,1), coach_id=coach.id, sort_order="asc")
    assert len(rows) == 2
    assert rows[0]["created_at"] == "2026-12-01T00:00:00+08:00"
    assert rows[1]["created_at"] == "2026-12-01T23:59:00+08:00"
    assert build_payment_records(db_session, coach_id=999) == []
    with pytest.raises(HTTPException):
        build_payment_records(db_session, start_date=date(2026,12,2), end_date=date(2026,12,1))
