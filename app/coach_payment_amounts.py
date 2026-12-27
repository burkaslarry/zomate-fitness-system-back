"""[F004][S002] Package-scoped collection totals for the coach follow-up cards."""

from .course_payment_state import course_payment_state
from .installments import _course_periods, _category_periods


def collection_amounts(periods: list[dict]) -> dict:
    """[F004][S002] Unknown amounts stay unknown; proof awaiting approval is not collected twice."""
    unpaid = [p for p in periods if not p["paid"]]
    collect = [p for p in unpaid if not p["pending_confirmation"]]
    pending = [p for p in unpaid if p["pending_confirmation"]]

    def total(rows: list[dict]) -> float | None:
        """[F004][S002] Never treat an unset period amount as zero."""
        if any(p["amount"] is None for p in rows):
            return None
        return round(sum(float(p["amount"]) for p in rows), 2)

    return {"amount_outstanding": total(unpaid), "amount_to_collect": total(collect),
            "amount_pending_confirmation": total(pending)}


def course_collection_amounts(enrollment) -> dict:
    """[F004][S002] Use only this package's segments or saved payment snapshot."""
    periods = _course_periods(enrollment, {})
    if periods:
        return collection_amounts(periods)
    state = course_payment_state(enrollment)
    amount = state.get("total_amount")
    remaining = max(0, float(amount) - float(state.get("paid_total") or 0)) if amount is not None else None
    if state.get("fully_paid") or state.get("legacy_category"):
        remaining = 0
    pending = bool(state.get("pending_payments"))
    return collection_amounts([{"amount": remaining, "paid": remaining == 0, "pending_confirmation": pending}])


def category_collection_amounts(plan) -> dict:
    """[F004][S002] Read category amounts from their own installment plan."""
    return collection_amounts(_category_periods(plan))
