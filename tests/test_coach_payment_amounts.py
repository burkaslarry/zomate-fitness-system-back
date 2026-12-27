"""[F004][S002] Collection balances never mix packages or count pending evidence twice."""

import json
from types import SimpleNamespace

from app.coach_payment_amounts import collection_amounts, course_collection_amounts


def test_collection_separates_pending_confirmation():
    """[F004][S002] Confirmed first payment, uploaded second and unpaid third stay separate."""
    result = collection_amounts([
        {"amount": 1000, "paid": True, "pending_confirmation": False},
        {"amount": 2000, "paid": False, "pending_confirmation": True},
        {"amount": 3000, "paid": False, "pending_confirmation": False},
    ])
    assert result == {"amount_outstanding": 5000, "amount_to_collect": 3000, "amount_pending_confirmation": 2000}


def test_unknown_amount_is_not_zero():
    """[F004][S002] Missing amount must be visible rather than presented as settled."""
    assert collection_amounts([{"amount": None, "paid": False, "pending_confirmation": False}])["amount_to_collect"] is None


def test_course_total_and_paid_are_package_scoped():
    """[F004][S002] Full-payment snapshots expose only their own remaining balance."""
    course = SimpleNamespace(segment_pins_json=None, payment_state_json=json.dumps({"total_amount": 9000, "paid_total": 3000}))
    assert course_collection_amounts(course)["amount_to_collect"] == 6000
    course.payment_state_json = json.dumps({"total_amount": 9000, "paid_total": 3000, "pending_payments": {"full": {"receipt_id": 1}}})
    assert course_collection_amounts(course)["amount_to_collect"] == 0
    assert course_collection_amounts(course)["amount_pending_confirmation"] == 6000
