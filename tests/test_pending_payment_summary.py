"""[F004][S001] Homepage pending count must match the actionable payment queue."""
from app import main
from app.models import AppUser
from app.payment_records import build_payment_records
from test_admin_installments import _seed


def test_summary_counts_pending_queue(db_session):
    """[F004][S001] Confirmed rows are excluded, using the same projection as the payment page."""
    _, student = _seed(db_session)
    proof = main.Receipt(student_id=student.id, member_hkid="SUMMARY-QA", source="RENEWAL", file_path="proof.jpg", amount=2000)
    db_session.add(proof)
    db_session.flush()
    period = db_session.query(main.InstallmentPayment).filter(main.InstallmentPayment.paid_at.is_(None)).first()
    period.proof_receipt_id = proof.id
    db_session.flush()
    expected = build_payment_records(db_session, status="pending_confirmation", file_url_fn=main._file_url)
    assert expected
    summary = main.admin_summary(db=db_session, user=AppUser(role="ADMIN", username="master-qa"))
    assert summary["pending_payment_confirmations"] == len(expected)
    # [F004][S001] Waiving proof still requires Admin confirmation and stays in the queue.
    period.proof_receipt_id = None
    period.no_document_required = True
    db_session.flush()
    assert main.admin_summary(db=db_session, user=AppUser(role="ADMIN"))["pending_payment_confirmations"] == len(expected)
    period.paid_at = main.datetime.utcnow()
    db_session.flush()
    assert main.admin_summary(db=db_session, user=AppUser(role="ADMIN"))["pending_payment_confirmations"] == len(expected) - 1
