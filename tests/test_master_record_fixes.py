"""[F004][S002] Payment mirrors, paper attendance and staff privacy regressions."""
import json
from datetime import date
from types import SimpleNamespace

from app import main
from app.models import CategoryEnrollment, CourseEnrollment, RenewalRecord
from app.payment_records import build_payment_records
from app.schemas import CoachPersonalBlockCreate
from test_admin_installments import _seed
from test_personal_block_multiday import _coach_user


def test_confirmed_full_payment_hides_only_mirrored_first_period(db_session):
    """[F004][S002] Preserve the renewal and other real installments, not a duplicate zero row."""
    alice, bob = _seed(db_session)
    course = db_session.query(CourseEnrollment).filter_by(student_id=alice.id).one()
    category = db_session.query(CategoryEnrollment).filter_by(student_id=bob.id).one()
    category.student_id = alice.id
    course.legacy_category_enrollment_id = category.id
    renewal = RenewalRecord(student_id=alice.id, student_name=alice.full_name, phone=alice.phone,
                            course_ratio="1:1", lessons=30, amount=3000, payment_method="Visa",
                            applicant_name="QA", signature="QA", renewal_date=date(2026, 12, 6))
    db_session.add(renewal)
    db_session.flush()
    course.payment_state_json = json.dumps({"renewal_id": renewal.id, "payments": {"full": {"amount": 3000}}})
    db_session.flush()
    rows = build_payment_records(db_session, student_id=alice.id)
    assert len([r for r in rows if r["record_type"] == "renewal"]) == 1
    assert [r["installment_no"] for r in rows if r["record_type"] == "installment"] == [2]


def test_category_mirror_does_not_debit_course_prior_twice(db_session):
    """[F002][S003] Course owns the debit; category mirror keeps paper facts without another debit."""
    _, student = _seed(db_session)
    category = db_session.query(CategoryEnrollment).filter_by(student_id=student.id).one()
    main.apply_lesson_ledger_delta(db_session, student, 40, "course_open_package", created_by_role="admin")
    main.apply_lesson_ledger_delta(db_session, student, -1, "course_prior_lessons_import", created_by_role="admin")
    main._apply_category_prior_lessons(db_session, student, category, 1, "admin", debit=False)
    db_session.flush()
    assert main._lesson_balance_sum(db_session, student.id) == 39
    assert main._category_prior_lessons_imported(db_session, student.id, category.id) == 1
    main._apply_category_prior_lessons(db_session, student, category, 1, "admin")
    assert main._lesson_balance_sum(db_session, student.id) == 39


def test_staff_sees_busy_period_without_private_notes(db_session, monkeypatch):
    """[F003][S003] Redaction never mutates the owner's stored note."""
    coach, user = _coach_user(db_session, monkeypatch)
    main.coach_create_personal_block(CoachPersonalBlockCreate(
        title="私人事項", notes="private medical details", day=date(2026, 10, 25),
        start_hour=10, duration_hours=1), db_session, user)
    staff = main.coach_list_personal_blocks(db=db_session, user=SimpleNamespace(role="ADMIN"))
    assert len(staff) == 1
    assert staff[0].coach_id == coach.id
    assert staff[0].notes is None
    owner = main.coach_list_personal_blocks(db=db_session, user=user)
    assert owner[0].notes == "private medical details"
