"""[F003][S005] Package money and original paper totals stay isolated from renewals."""
import json
from app import main
from app.coach_package_facts import package_money_facts, package_display_total
from app.course_payment_state import record_course_payment
from app.coach_sessions import build_coach_session_rows
from test_course_lesson_count_corrections import _seed


def test_package_facts_preserve_total_and_unknown_money(db_session):
    """[F003][S005] Remaining-only shells show purchased credits without invented payments."""
    _, course, _, _ = _seed(db_session, prior=9)
    category = db_session.get(main.CategoryEnrollment, course.legacy_category_enrollment_id)
    category.total_lessons = 10
    course.total_lessons = 1
    course.lesson_weekdays = str(course.scheduled_start.weekday())
    db_session.add(main.CoachSkill(coach_id=course.coach_id, course_category_id=category.course_category_id))
    db_session.flush()
    assert package_display_total(db_session, course) == 10
    rows = build_coach_session_rows(db_session, [course], coach_id=course.coach_id)
    assert rows
    assert rows[0]["lesson_no"] == 10
    assert rows[0]["total_lessons"] == 10
    assert package_money_facts(db_session, course)["amount_paid"] is None
    course.payment_state_json = "{}"
    course.total_lessons = 10
    assert package_display_total(db_session, course) == 10


def test_package_payment_history_is_confirmed_and_idempotent(db_session):
    """[F003][S005] Evidence replacement retains date; pending evidence is excluded."""
    _, course, _, _ = _seed(db_session)
    record_course_payment(course, amount=3000, total_amount=6000)
    first = package_money_facts(db_session, course)
    record_course_payment(course, amount=3000)
    facts = package_money_facts(db_session, course)
    assert facts["amount_total"] == 6000
    assert facts["amount_paid"] == 3000
    assert facts["payment_records"][0]["paid_at"] == first["payment_records"][0]["paid_at"]
    state = json.loads(course.payment_state_json)
    state["pending_payments"] = {"2": {"amount": 3000}}
    course.payment_state_json = json.dumps(state)
    assert package_money_facts(db_session, course)["amount_paid"] == 3000


def test_legacy_admin_confirmed_payment_needs_no_uploaded_proof(db_session):
    """[F004][S002] Waived proof is independent from confirmed payment and receipt ownership."""
    student, course, _, _ = _seed(db_session, prior=9)
    plan = main.InstallmentPlan(enrollment_id=course.legacy_category_enrollment_id, total_installments=1)
    db_session.add(plan)
    db_session.flush()
    db_session.add(main.InstallmentPayment(installment_plan_id=plan.id, installment_no=1,
        amount=7600, due_date=course.scheduled_start.date(), status="paid",
        paid_at=course.scheduled_start, no_document_required=True))
    db_session.flush()
    facts = package_money_facts(db_session, course)
    assert facts["amount_paid"] == 7600
    assert facts["payment_records"][0]["no_document_required"] is True
    assert facts["payment_records"][0]["receipt_id"] is None
    assert main._coach_payment_summary(db_session, course, student)[0] == "Paid"
    assert main._enrollment_receipt_source(db_session, course) is None


def test_missing_uploaded_payment_date_is_backfilled_once(db_session):
    """[F004][S002] Persist the requested current timestamp without changing existing dates."""
    from scripts.backfill_payment_timestamps import backfill
    from app.models import Receipt
    student, course, _, _ = _seed(db_session)
    receipt = Receipt(student_id=student.id, member_hkid="DATE-QA-001", source="RENEWAL", file_path="test.jpg", amount=7600)
    db_session.add(receipt)
    db_session.flush()
    course.payment_state_json = json.dumps({"confirmed": True, "payments": {
        "full": {"amount": 7600, "receipt_id": receipt.id},
        "existing": {"amount": 1, "receipt_id": receipt.id, "paid_at": "2026-12-01T00:00:00Z"},
        "no-proof": {"amount": 1}}})
    db_session.flush()
    assert len(backfill(db_session)["changes"]) == 1
    assert "paid_at" not in json.loads(course.payment_state_json)["payments"]["full"]
    result = backfill(db_session, apply=True)
    payments = json.loads(course.payment_state_json)["payments"]
    assert payments["full"]["paid_at"] == result["changes"][0]["paid_at"]
    assert payments["existing"]["paid_at"] == "2026-12-01T00:00:00Z"
    assert "paid_at" not in payments["no-proof"]
    assert backfill(db_session, apply=True)["changes"] == []
