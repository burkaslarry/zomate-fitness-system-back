"""[F003][S005] Display facts for coach packages; never infer money from unrelated receipts."""

from .course_payment_state import course_payment_state
from .models import CategoryEnrollment, Receipt, RenewalRecord, InstallmentPlan, InstallmentPayment
from .payment_records import payment_created_at_iso


def package_display_total(db, enrollment):
    """[F003][S005] Include paper attendance only in the original imported package denominator."""
    total = float(enrollment.total_lessons or 0)
    if course_payment_state(enrollment).get("legacy_category") and enrollment.legacy_category_enrollment_id:
        category = db.get(CategoryEnrollment, enrollment.legacy_category_enrollment_id)
        if category is not None:
            return float(category.total_lessons)
    return total


def package_money_facts(db, enrollment):
    """[F003][S005] Confirmed course snapshots are authoritative; uploads alone are not received funds."""
    state = course_payment_state(enrollment)
    renewal = db.get(RenewalRecord, state["renewal_id"]) if state.get("renewal_id") else None
    if renewal is not None and renewal.student_id != enrollment.student_id:
        renewal = None
    total = state.get("total_amount")
    payments = state.get("payments") or {}
    rows = []
    # [F003][S005] Imported original packages may retain payments in the paper ledger.
    if not payments and state.get("legacy_category") and enrollment.legacy_category_enrollment_id:
        installments = db.query(InstallmentPayment).join(InstallmentPlan).filter(
            InstallmentPlan.enrollment_id == enrollment.legacy_category_enrollment_id,
        ).all()
        if installments:
            total = sum(float(p.amount) for p in installments) or None
            for payment in installments:
                rows.append({"reference": f"ledger:{payment.id}", "amount": float(payment.amount),
                             "paid_at": payment_created_at_iso(payment.paid_at) or None,
                             "recorded_at": None, "payment_method": None,
                             "status": "paid" if payment.status == "paid" else "outstanding",
                             "receipt_id": payment.proof_receipt_id})
    for key, payment in payments.items():
        receipt = db.get(Receipt, payment["receipt_id"]) if payment.get("receipt_id") else None
        if receipt is not None and receipt.student_id != enrollment.student_id:
            receipt = None
        rows.append({
            "reference": key, "amount": payment.get("amount"),
            "paid_at": payment.get("paid_at"),
            "recorded_at": payment_created_at_iso(receipt.created_at if receipt else renewal.created_at if renewal else None) or None,
            "payment_method": receipt.payment_method if receipt else renewal.payment_method if renewal else None,
            "status": "paid", "receipt_id": receipt.id if receipt else None,
        })
    for key, payment in (state.get("pending_payments") or {}).items():
        # [F003][S005] Confirming uploaded evidence must not leave a duplicate pending row.
        if payment.get("receipt_id") and any(p.get("receipt_id") == payment["receipt_id"] for p in payments.values()):
            continue
        rows.append({"reference": f"pending:{key}", "amount": payment.get("amount"), "paid_at": None,
                     "recorded_at": None, "payment_method": payment.get("payment_method"), "status": "pending_confirmation", "receipt_id": payment.get("receipt_id")})
    return {"amount_total": float(total) if total is not None else None,
            "amount_paid": round(sum(float(p.get("amount") or 0) for p in rows if p["status"] == "paid"), 2) if rows else None,
            "payment_records": rows}
