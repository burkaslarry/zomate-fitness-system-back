"""[F004][S008] Explicit empty mirrors and confirmed partial installment reporting."""

import json
from datetime import date, datetime

from app.installments import build_installment_ledger
from app.models import CategoryEnrollment, CourseCategory, CourseEnrollment, InstallmentPayment, InstallmentPlan
from tests.test_admin_installments import _seed


def test_empty_linked_mirror_hidden_and_partial_receipt_counted(db_session):
    """[F004][S008] Same package appears once and retains a real shortfall without financial writes."""
    alice, bob = _seed(db_session)
    course = db_session.query(CourseEnrollment).filter_by(student_id=alice.id).one()
    category = CourseCategory(name="Partial QA")
    db_session.add(category)
    db_session.flush()
    linked = CategoryEnrollment(student_id=alice.id, course_category_id=category.id, started_at=date(2026, 12, 27))
    db_session.add(linked)
    db_session.flush()
    course.legacy_category_enrollment_id = linked.id
    course.segment_pins_json = json.dumps([
        {"installment_no": 1, "paid": False, "amount_hkd": 14280},
        {"installment_no": 2, "paid": False, "amount_hkd": 12928}])
    course.payment_state_json = json.dumps({"payments": {"installment:1": {
        "amount": 14248, "paid_at": "2026-12-27T10:24:17+00:00"}}})
    plan = InstallmentPlan(enrollment_id=linked.id, total_installments=2, status="active")
    db_session.add(plan)
    db_session.flush()
    for no in (1, 2):
        db_session.add(InstallmentPayment(installment_plan_id=plan.id, installment_no=no,
                                         amount=0, due_date=date(2026, 12, 27)))
    db_session.commit()
    rows = build_installment_ledger(db_session, student_id=alice.id)
    assert len(rows) == 1
    assert rows[0]["paid_amount"] == 14248
    assert rows[0]["outstanding_amount"] == 12960
    first = rows[0]["periods"][0]
    assert first["partially_paid"] and not first["paid"]
    assert first["outstanding_amount"] == 32
    # [F004][S008] An unrelated student plan remains visible; populated linked plans are not discarded.
    assert len(build_installment_ledger(db_session, student_id=bob.id)) == 1
    pay = db_session.query(InstallmentPayment).filter_by(installment_plan_id=plan.id).first()
    # [F004][S008] Ivy-style mirror has the same paid flag but zero amounts, so it is not a second debt.
    segments = json.loads(course.segment_pins_json)
    segments[0]["paid"] = True
    course.segment_pins_json = json.dumps(segments)
    pay.paid_at = datetime(2026, 12, 27)
    db_session.commit()
    assert len(build_installment_ledger(db_session, student_id=alice.id)) == 1
    pay.amount = 50
    db_session.commit()
    assert len(build_installment_ledger(db_session, student_id=alice.id)) == 2
