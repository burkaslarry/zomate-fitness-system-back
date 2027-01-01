"""[F004][S002]
Feature: Admin Reports & Financials
Step: Unified payment / receipt / installment record helpers
Logic: Build admin CRM payment rows; resolve onboarding coach; missing-receipt detection.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import TYPE_CHECKING, Literal

from .timezone import utc_to_hk
from .category_display import current_category_label, linked_category_name

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from .models import Student

PaymentRecordStatus = Literal["paid", "outstanding", "missing_receipt", "pending_confirmation"]


def _index_course_links_by_renewal(db: Session, student_ids: list[int]) -> dict[int, dict]:
    """[F004][S002] Map renewal_id → course enrollment + pending Admin-confirm state."""
    import json

    from .course_payment_state import course_payment_state
    from .models import CourseEnrollment, DeletedRecord
    from sqlalchemy import select

    deleted_course_ids = select(DeletedRecord.entity_id).where(
        DeletedRecord.entity_type == "course_enrollments"
    )
    enrollments = (
        db.query(CourseEnrollment)
        .filter(
            CourseEnrollment.student_id.in_(student_ids),
            ~CourseEnrollment.id.in_(deleted_course_ids),
        )
        .all()
    )
    by_renewal: dict[int, dict] = {}
    ambiguous_renewals: set[int] = set()
    for enr in enrollments:
        state = course_payment_state(enr)
        rid = state.get("renewal_id")
        if rid is None:
            continue
        try:
            renewal_id = int(rid)
        except (TypeError, ValueError):
            continue
        # [F004][S007] A renewal shared by courses must not choose an arbitrary count-edit target.
        if renewal_id in by_renewal or renewal_id in ambiguous_renewals:
            by_renewal.pop(renewal_id, None)
            ambiguous_renewals.add(renewal_id)
            continue
        pending = state.get("pending_payments") or {}
        payments = state.get("payments") or {}
        installment_no = 1
        if isinstance(pending, dict) and pending:
            for key in pending:
                if str(key).isdigit():
                    installment_no = int(key)
                    break
                if key in {"full", "unassigned"}:
                    installment_no = 1
                    break
        elif state.get("last_installment_no"):
            try:
                installment_no = int(state["last_installment_no"])
            except (TypeError, ValueError):
                installment_no = 1
        else:
            # Fall back to first unpaid segment if present.
            try:
                segs = json.loads(enr.segment_pins_json or "[]")
                if isinstance(segs, list):
                    unpaid = next(
                        (
                            s
                            for s in segs
                            if isinstance(s, dict) and not s.get("paid")
                        ),
                        None,
                    )
                    if unpaid and unpaid.get("installment_no") is not None:
                        installment_no = int(unpaid["installment_no"])
            except (TypeError, ValueError, json.JSONDecodeError):
                pass
        by_renewal[renewal_id] = {
            # [F004][S002] Current installment evidence supplies its own collection metadata.
            "receipt_id": ((pending.get(str(installment_no)) or pending.get("full") or pending.get("unassigned") or {})
                           if pending else (payments.get(f"installment:{installment_no}") or payments.get("full") or {})).get("receipt_id"),
            "category_id": linked_category_name(db, enr)[0],
            "course_enrollment_id": enr.id,
            "student_id": enr.student_id,
            "installment_no": installment_no,
            "has_pending": bool(pending),
            "confirmed": bool(payments),
            "branch_id": enr.branch_id,
            "coach_id": enr.coach_id,
            "coach_name": enr.coach.full_name if enr.coach else None,
        }
    return by_renewal


def _linked_installment_receipt_ids(db: Session, student_ids: list[int]) -> set[int]:
    """[F004][S002] Proof receipts already shown on an installment row — never repeat as paid receipts."""
    from .course_payment_state import course_payment_state
    from .models import (
        CategoryEnrollment,
        CourseEnrollment,
        InstallmentPayment,
        InstallmentPlan,
    )

    ids: set[int] = set()
    for enr in (
        db.query(CourseEnrollment).filter(CourseEnrollment.student_id.in_(student_ids)).all()
    ):
        state = course_payment_state(enr)
        for bucket in (state.get("payments") or {}, state.get("pending_payments") or {}):
            if not isinstance(bucket, dict):
                continue
            for entry in bucket.values():
                rid = entry.get("receipt_id") if isinstance(entry, dict) else None
                if rid:
                    try:
                        ids.add(int(rid))
                    except (TypeError, ValueError):
                        continue
    for pay in (
        db.query(InstallmentPayment)
        .join(InstallmentPlan, InstallmentPayment.installment_plan_id == InstallmentPlan.id)
        .join(CategoryEnrollment, InstallmentPlan.enrollment_id == CategoryEnrollment.id)
        .filter(CategoryEnrollment.student_id.in_(student_ids))
        .all()
    ):
        if pay.proof_receipt_id:
            ids.add(int(pay.proof_receipt_id))
    return ids


def payment_created_at_iso(dt: datetime | None) -> str:
    """[F004][S002] Serialize naive UTC ``created_at`` as Asia/Hong_Kong ISO (+08:00)."""
    if dt is None:
        return ""
    if not isinstance(dt, datetime):
        dt = datetime(dt.year, dt.month, dt.day)
    return utc_to_hk(dt).isoformat()

_ONBOARDING_COACH_RE = re.compile(r"Onboarding coach=([^\s,]+)", re.I)
_HEALTH_NOTES_COACH_RE = re.compile(r"^Coach:\s*([^\s/]+)\s*/\s*(\d+)\s*$", re.I | re.M)
_RENEWAL_CATEGORY_RE = re.compile(r"^\[([^\]]+)\]")


def _coach_label_from_health_notes(notes: str | None) -> str | None:
    """[F001][S002] Onboarding writes ``Coach: <username> / <id>``; prefer the numeric id."""
    match = _HEALTH_NOTES_COACH_RE.search(notes or "")
    if not match:
        return None
    return match.group(2) or match.group(1)


def extract_renewal_category_label(remarks: str | None) -> str | None:
    """[F004][S002] Parse ``[Category]`` prefix from regCourse renewal notes."""
    if not remarks:
        return None
    match = _RENEWAL_CATEGORY_RE.match(remarks.strip())
    return match.group(1).strip() if match else None


def humanize_payment_source_label(raw: str | None) -> str:
    """[F004][S002] Map machine source codes to staff-facing Chinese labels."""
    text = (raw or "").strip()
    if not text:
        return "收據"
    upper = text.upper()
    if upper in {"RENEWAL", "RENEW"}:
        return "續會"
    if upper in {"REGISTER", "REGISTRATION", "NEW"}:
        return "新登記"
    # "[Category: Yoga 瑜珈] …" → "Yoga 瑜珈 · …"
    cat = extract_renewal_category_label(text)
    if cat:
        rest = _RENEWAL_CATEGORY_RE.sub("", text, count=1).strip()
        cat_clean = re.sub(r"^Category:\s*", "", cat, flags=re.I).strip() or cat
        return f"{cat_clean} · {rest}" if rest else cat_clean
    return text


def build_renewal_payment_label(
    *,
    lessons: int,
    remarks: str | None,
    package_name: str | None = None,
) -> str:
    """[F004][S002] Human-readable renewal row label with course category when known."""
    category = package_name or extract_renewal_category_label(remarks)
    if category:
        rest = _RENEWAL_CATEGORY_RE.sub("", (remarks or "").strip(), count=1).strip()
        cat_clean = re.sub(r"^Category:\s*", "", category, flags=re.I).strip() or category
        label = f"{lessons} 堂 · {cat_clean}"
        if rest:
            label += f" · {rest}"
        return label
    remarks_h = humanize_payment_source_label(remarks) if remarks else None
    if remarks_h and remarks_h not in {"收據", "續會", "新登記"}:
        return f"{lessons} 堂 · {remarks_h}"
    return f"{lessons} 堂 · 續會"


def _coach_slug(full_name: str) -> str:
    slug = full_name.lower().replace(" ", "").replace("-", "")
    return "".join(c for c in slug if c.isalnum()) or "coach"


def _resolve_onboarding_coach_label(db: Session, label: str) -> tuple[int | None, str | None]:
    """[F002][S001] Map `Onboarding coach=` note token to coach id + display name."""
    from .models import AppUser, Coach

    raw = (label or "").strip()
    if not raw:
        return None, None
    if raw.isdigit():
        coach = db.get(Coach, int(raw))
        if coach:
            return coach.id, coach.full_name
    slug = raw.lower()
    user = db.query(AppUser).filter(AppUser.username == slug).first()
    if user and user.coach_id:
        coach = db.get(Coach, int(user.coach_id))
        if coach:
            return coach.id, coach.full_name
    for coach in db.query(Coach).filter(Coach.active.is_(True)).all():
        if _coach_slug(coach.full_name) == slug:
            return coach.id, coach.full_name
        # Match default login username style (spaces → empty, lower).
        uname = "".join(c for c in coach.full_name.lower() if c.isalnum())
        if uname and uname == slug:
            return coach.id, coach.full_name
    return None, None


def student_onboarding_coach(db: Session, student_id: int) -> tuple[int | None, str | None]:
    """[F002][S001] Coach chosen at /register — from category enrollment notes or latest renewal."""
    from .models import CategoryEnrollment, Coach, RenewalRecord

    enrollments = (
        db.query(CategoryEnrollment)
        .filter(CategoryEnrollment.student_id == student_id)
        .filter(CategoryEnrollment.notes.isnot(None))
        .order_by(CategoryEnrollment.id.desc())
        .all()
    )
    for enr in enrollments:
        notes = enr.notes or ""
        match = _ONBOARDING_COACH_RE.search(notes)
        if not match:
            continue
        resolved = _resolve_onboarding_coach_label(db, match.group(1).strip())
        if resolved[0] is not None:
            return resolved
    from .models import Student

    student = db.get(Student, student_id)
    label = _coach_label_from_health_notes(student.health_notes if student else None)
    if label:
        resolved = _resolve_onboarding_coach_label(db, label)
        if resolved[0] is not None:
            return resolved
    renewal = (
        db.query(RenewalRecord)
        .filter(RenewalRecord.student_id == student_id, RenewalRecord.coach_id.isnot(None))
        .order_by(RenewalRecord.id.desc())
        .first()
    )
    if renewal and renewal.coach_id:
        coach = db.get(Coach, renewal.coach_id)
        return renewal.coach_id, (coach.full_name if coach else renewal.coach_name)
    return None, None


def student_onboarding_category(db: Session, student_id: int) -> tuple[int | None, str | None]:
    """[F002][S003]
    Feature: Course Entry & Automation
    Step: Category chosen at /register (e.g. 新學生一對一) for coach reg-course lock-in
    Logic: Prefer CategoryEnrollment with Onboarding notes; coach should not re-pick.
    """
    from sqlalchemy.orm import joinedload

    from .models import CategoryEnrollment

    enrollments = (
        db.query(CategoryEnrollment)
        .options(joinedload(CategoryEnrollment.course_category))
        .filter(CategoryEnrollment.student_id == student_id)
        .filter(CategoryEnrollment.notes.isnot(None))
        .order_by(CategoryEnrollment.id.desc())
        .all()
    )
    for enr in enrollments:
        if not _ONBOARDING_COACH_RE.search(enr.notes or ""):
            continue
        cat = enr.course_category
        if cat is None:
            return enr.course_category_id, None
        return enr.course_category_id, cat.name
    return None, None


def students_onboarded_to_coach(
    db: Session, coach_id: int
) -> list[tuple["Student", str | None]]:
    """[F002][S001]
    Feature: Registration → coach roster
    Step: Students who selected this coach at /register (CategoryEnrollment notes)
    Logic: Parse ``Onboarding coach=…``; return (student, category_name) for coach portal / admin grids.
    """
    from sqlalchemy import select
    from sqlalchemy.orm import joinedload

    from .models import CategoryEnrollment, DeletedRecord, Student

    deleted_s = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    rows = (
        db.query(CategoryEnrollment)
        .options(
            joinedload(CategoryEnrollment.student),
            joinedload(CategoryEnrollment.course_category),
        )
        .filter(CategoryEnrollment.notes.isnot(None))
        .filter(~CategoryEnrollment.student_id.in_(deleted_s))
        .order_by(CategoryEnrollment.id.desc())
        .all()
    )
    out: dict[int, tuple[Student, str | None]] = {}
    # [F008][S005] Repeated onboarding labels resolve once per call, never across requests.
    resolved_labels: dict[str, tuple] = {}
    for enr in rows:
        match = _ONBOARDING_COACH_RE.search(enr.notes or "")
        if not match:
            continue
        label = match.group(1).strip()
        if label not in resolved_labels:
            resolved_labels[label] = _resolve_onboarding_coach_label(db, label)
        resolved_id, _ = resolved_labels[label]
        if resolved_id != coach_id:
            continue
        st = enr.student
        if st is None or st.id in out:
            continue
        cat_name = enr.course_category.name if enr.course_category is not None else None
        out[st.id] = (st, cat_name)
    # [F001][S002] Coach-only onboarding creates no category ledger; read the coach from student notes.
    for st in (
        db.query(Student)
        .filter(~Student.id.in_(deleted_s), Student.health_notes.like("%Coach:%"))
        .all()
    ):
        if st.id in out:
            continue
        label = _coach_label_from_health_notes(st.health_notes)
        if not label:
            continue
        if label not in resolved_labels:
            resolved_labels[label] = _resolve_onboarding_coach_label(db, label)
        resolved_id, _ = resolved_labels[label]
        if resolved_id != coach_id:
            continue
        out[st.id] = (st, None)
    return list(out.values())


def build_payment_records(db, **kwargs) -> list[dict]:
    """[F004][S002] Bound repeated category-label reads to this projection; no cross-request stale state."""
    from .category_display import category_label_scope

    with category_label_scope(db):
        return _build_payment_records(db, **kwargs)


def _build_payment_records(
    db: Session,
    *,
    student_id: int | None = None,
    status: str | None = None,
    q: str | None = None,
    month: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    coach_id: int | None = None,
    sort_order: Literal["asc", "desc"] = "desc",
    file_url_fn=None,
) -> list[dict]:
    """[F004][S002] Aggregate renewals, receipts, and category installment payments.

    Optional ``month`` (yyyy-MM) filters by Hong Kong ``created_at`` month — used by CSV export.
    """
    from sqlalchemy import select
    from sqlalchemy.orm import joinedload

    from .models import (
        Branch,
        CategoryEnrollment,
        CourseEnrollment,
        DeletedRecord,
        InstallmentPlan,
        Package,
        Receipt,
        RenewalRecord,
        Student,
    )

    deleted_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    deleted_renewal_ids = select(DeletedRecord.entity_id).where(
        DeletedRecord.entity_type == "renewal_records"
    )
    deleted_receipt_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "receipts")
    students_q = db.query(Student).filter(~Student.id.in_(deleted_ids))
    if student_id is not None:
        students_q = students_q.filter(Student.id == student_id)
    students = {s.id: s for s in students_q.all()}
    if not students:
        return []

    student_ids = list(students.keys())
    rows: list[dict] = []
    course_by_renewal = _index_course_links_by_renewal(db, student_ids)
    branch_map = {b.id: b for b in db.query(Branch).all()}

    def _branch_fields(bid: int | None) -> dict:
        """[F004][S002] Attach SW/TST branch fields for 付款詳情."""
        if not bid:
            return {"branch_id": None, "branch_name": None, "branch_code": None}
        b = branch_map.get(int(bid))
        if b is None:
            return {"branch_id": int(bid), "branch_name": None, "branch_code": None}
        return {"branch_id": b.id, "branch_name": b.name, "branch_code": b.code}

    renewals = (
        db.query(RenewalRecord)
        .filter(RenewalRecord.student_id.in_(student_ids))
        .filter(~RenewalRecord.id.in_(deleted_renewal_ids))
        .order_by(RenewalRecord.created_at.desc())
        .all()
    )
    receipt_ids = {r.receipt_id for r in renewals if r.receipt_id}
    # [F004][S002] Batch current course evidence together with original renewal receipts.
    receipt_ids.update(link["receipt_id"] for link in course_by_renewal.values() if link.get("receipt_id"))
    receipt_map: dict[int, Receipt] = {}
    if receipt_ids:
        for rec in db.query(Receipt).filter(Receipt.id.in_(receipt_ids), ~Receipt.id.in_(deleted_receipt_ids)).all():
            receipt_map[rec.id] = rec

    package_ids = {r.package_id for r in renewals if r.package_id}
    package_map: dict[int, Package] = {}
    if package_ids:
        for pkg in db.query(Package).filter(Package.id.in_(package_ids)).all():
            package_map[pkg.id] = pkg

    for rr in renewals:
        st = students.get(rr.student_id)
        if not st:
            continue
        rec = receipt_map.get(rr.receipt_id) if rr.receipt_id else None
        # [F004][S002] Display proof only when it belongs to this payment's student.
        if rec is not None and rec.student_id != st.id:
            rec = None
        course_link = course_by_renewal.get(rr.id)
        if course_link and course_link["student_id"] != st.id:
            course_link = None
        if course_link and course_link.get("receipt_id"):
            evidence = receipt_map.get(course_link["receipt_id"])
            if evidence and evidence.student_id == st.id:
                rec = evidence
        # [F004][S002] Receipt upload ≠ Admin confirm — pending course funds stay 待確認.
        if course_link and course_link.get("has_pending"):
            rec_status: PaymentRecordStatus = "pending_confirmation"
        elif course_link and course_link.get("confirmed"):
            rec_status = "paid"
        elif rec:
            rec_status = "paid"
        elif rr.amount and float(rr.amount) > 0:
            rec_status = "missing_receipt"
        else:
            rec_status = "outstanding"
        pkg = package_map.get(rr.package_id) if rr.package_id else None
        category_name = current_category_label(db, extract_renewal_category_label(rr.remarks) or (pkg.name if pkg else None), course_link.get("category_id") if course_link else None)
        # [F002][S001] An exact linked category also overrides stale package labels in payment rows.
        original_category = pkg.name if pkg else extract_renewal_category_label(rr.remarks)
        payment_label = build_renewal_payment_label(lessons=int(rr.lessons), remarks=rr.remarks, package_name=pkg.name if pkg else None)
        if original_category and category_name and course_link and course_link.get("category_id"):
            payment_label = payment_label.replace(original_category, category_name)
        resolved_branch = (
            (rec.branch_id if rec else None) or rr.branch_id
            or (course_link.get("branch_id") if course_link else None)
            or st.branch_id
        )
        row: dict = {
            "id": f"renewal-{rr.id}",
            "record_type": "renewal",
            "ref_id": rr.id,
            "student_id": st.id,
            "student_name": st.full_name,
            "student_phone": st.phone,
            "amount": float(rr.amount) if rr.amount is not None else None,
            "payment_method": (rec.payment_method if rec else None) or rr.payment_method,
            "note": rr.remarks,
            "status": rec_status,
            "coach_id": rr.coach_id or (course_link.get("coach_id") if course_link else None),
            "coach_name": rr.coach_name or (course_link.get("coach_name") if course_link else None),
            "label": current_category_label(db, payment_label),
            "category_name": category_name,
            "receipt_id": rec.id if rec else None,
            "receipt_url": file_url_fn(rec.file_path) if rec and file_url_fn else None,
            "receipt_file_path": rec.file_path if rec else None,
            "download_url": f"/api/receipts/{rec.id}/download" if rec else None,
            "created_at": payment_created_at_iso(rr.created_at),
            **_branch_fields(resolved_branch),
        }
        if course_link:
            row["course_enrollment_id"] = course_link["course_enrollment_id"]
            row["installment_no"] = course_link["installment_no"]
        rows.append(row)

    standalone_receipts = (
        db.query(Receipt)
        .filter(Receipt.student_id.in_(student_ids))
        .filter(~Receipt.id.in_(deleted_receipt_ids))
        .order_by(Receipt.created_at.desc())
        .all()
    )
    linked_receipt_ids = {r.receipt_id for r in renewals if r.receipt_id}
    linked_proof_receipt_ids = _linked_installment_receipt_ids(db, student_ids)
    for rec in standalone_receipts:
        if rec.id in linked_receipt_ids or rec.id in linked_proof_receipt_ids:
            continue
        st = students.get(rec.student_id)
        if not st:
            continue
        rows.append(
            {
                "id": f"receipt-{rec.id}",
                "record_type": "receipt",
                "ref_id": rec.id,
                "student_id": st.id,
                "student_name": st.full_name,
                "student_phone": st.phone,
                "amount": float(rec.amount) if rec.amount is not None else None,
                "payment_method": rec.payment_method,
                "note": rec.note,
                "status": "paid",
                "coach_id": None,
                "coach_name": None,
                "label": current_category_label(db, humanize_payment_source_label(rec.note or rec.source)),
                "receipt_id": rec.id,
                "receipt_url": file_url_fn(rec.file_path) if file_url_fn else None,
                "receipt_file_path": rec.file_path,
                "download_url": f"/api/receipts/{rec.id}/download",
                "created_at": payment_created_at_iso(rec.created_at),
                **_branch_fields(rec.branch_id or st.branch_id),
            }
        )

    cat_rows = (
        db.query(CategoryEnrollment)
        .options(
            joinedload(CategoryEnrollment.course_category),
            joinedload(CategoryEnrollment.installment_plans).joinedload(InstallmentPlan.payments),
        )
        .filter(CategoryEnrollment.student_id.in_(student_ids))
        .all()
    )
    cat_proof_ids = {
        int(pay.proof_receipt_id)
        for ce in cat_rows
        for plan in ce.installment_plans or []
        for pay in plan.payments or []
        if pay.proof_receipt_id
    }
    proof_receipt_map = {}
    if cat_proof_ids:
        for rec in (
            db.query(Receipt)
            .filter(Receipt.id.in_(cat_proof_ids))
            .filter(~Receipt.id.in_(deleted_receipt_ids))
            .all()
        ):
            proof_receipt_map[rec.id] = rec
    # [F004][S007] Expose count editing and coach identity only for one live, owned course link.
    deleted_course_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "course_enrollments")
    category_courses: dict[tuple[int, int], list] = {}
    for course in db.query(CourseEnrollment).filter(
        CourseEnrollment.student_id.in_(student_ids), ~CourseEnrollment.id.in_(deleted_course_ids)
    ).all():
        if course.legacy_category_enrollment_id:
            category_courses.setdefault((course.student_id, course.legacy_category_enrollment_id), []).append(course)
    for ce in cat_rows:
        st = students.get(ce.student_id)
        if not st:
            continue
        linked_courses = category_courses.get((st.id, ce.id), [])
        course = linked_courses[0] if len(linked_courses) == 1 else None
        for plan in ce.installment_plans or []:
            if plan.status != "active":
                continue
            for pay in sorted(plan.payments or [], key=lambda p: p.installment_no):
                # [F004][S002] A paid course renewal already represents this mirrored payment.
                # Never merge by student alone: later installments and other packages remain visible.
                if course is not None:
                    from .course_payment_state import course_payment_state

                    state = course_payment_state(course)
                    renewal_row = next((r for r in rows if r["record_type"] == "renewal"
                                        and r.get("course_enrollment_id") == course.id), None)
                    payments = state.get("payments") or {}
                    if renewal_row and renewal_row["status"] == "paid" and (
                        ("full" in payments and pay.installment_no == 1)
                        or (f"installment:{pay.installment_no}" in payments
                            and renewal_row.get("installment_no") == pay.installment_no)
                    ):
                        continue
                # [F004][S002] Pending status and proof links share the confirmation ownership rules.
                proof = proof_receipt_map.get(pay.proof_receipt_id) if pay.proof_receipt_id else None
                if proof is not None and proof.student_id != st.id:
                    proof = None
                if pay.paid_at:
                    pay_status: PaymentRecordStatus = "paid"
                elif proof or pay.no_document_required:
                    pay_status = "pending_confirmation"
                else:
                    pay_status = "outstanding"
                rows.append(
                    {
                        "id": f"installment-{pay.id}",
                        "record_type": "installment",
                        "ref_id": pay.id,
                        "student_id": st.id,
                        "student_name": st.full_name,
                        "student_phone": st.phone,
                        "amount": float(pay.amount) if pay.amount else None,
                        "payment_method": proof.payment_method if proof else None,
                        "status": pay_status,
                        "course_enrollment_id": course.id if course else None,
                        "coach_id": course.coach_id if course else None,
                        "coach_name": course.coach.full_name if course and course.coach else None,
                        "label": f"{ce.course_category.name} · 分期第{pay.installment_no}期",
                        "installment_no": pay.installment_no,
                        "installment_plan_id": plan.id,
                        "category_enrollment_id": ce.id,
                        "due_date": pay.due_date.isoformat() if pay.due_date else None,
                        "paid_at": pay.paid_at.isoformat() if pay.paid_at else None,
                        # [F004][S002] Hydrate 「唔需要上傳文件」 after Admin reloads 付款紀錄.
                        "no_document_required": bool(pay.no_document_required),
                        "receipt_id": proof.id if proof else None,
                        "receipt_url": file_url_fn(proof.file_path) if proof and file_url_fn else None,
                        "receipt_file_path": proof.file_path if proof else None,
                        "download_url": f"/api/receipts/{proof.id}/download" if proof else None,
                        "created_at": payment_created_at_iso(
                            pay.paid_at or pay.proof_uploaded_at or pay.due_date or ce.started_at
                        ),
                        **_branch_fields((proof.branch_id if proof else None) or st.branch_id),
                    }
                )

    # [F004][S007] Filter inclusive Hong Kong dates and use a deterministic chronological order.
    if start_date and end_date and start_date > end_date:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail="start_date must not be after end_date.")
    if coach_id is not None:
        rows = [r for r in rows if r.get("coach_id") == coach_id]
    if start_date:
        rows = [r for r in rows if str(r.get("created_at") or "")[:10] >= start_date.isoformat()]
    if end_date:
        rows = [r for r in rows if str(r.get("created_at") or "")[:10] <= end_date.isoformat()]
    rows.sort(key=lambda r: (r.get("created_at") or "", r["id"]), reverse=sort_order != "asc")

    if status:
        norm = status.strip().lower()
        if norm in {"missing_receipt", "missing-receipt"}:
            rows = [r for r in rows if r["status"] == "missing_receipt"]
        elif norm in {"pending_confirmation", "pending", "awaiting_confirmation"}:
            rows = [r for r in rows if r["status"] == "pending_confirmation"]
        elif norm == "outstanding":
            rows = [r for r in rows if r["status"] == "outstanding"]
        elif norm == "paid":
            rows = [r for r in rows if r["status"] == "paid"]

    if q and q.strip():
        needle = q.strip().lower()
        rows = [
            r
            for r in rows
            if needle in (r.get("student_name") or "").lower()
            or needle in (r.get("student_phone") or "")
            or needle in (r.get("label") or "").lower()
        ]

    # [F004][S002] Month filter for export / optional list scope (HK wall-date prefix).
    if month and len(month.strip()) >= 7 and month.strip()[4] == "-":
        month_key = month.strip()[:7]
        rows = [r for r in rows if str(r.get("created_at") or "").startswith(month_key)]

    return rows


def build_sales_report_rows(db: Session) -> list[dict]:
    """[F004][S001] Map unified payment records to monthly sales report row shape."""
    rows: list[dict] = []
    for r in build_payment_records(db, file_url_fn=None):
        status = str(r.get("status") or "")
        if status == "paid":
            pay = "付款已確認"
        elif status == "pending_confirmation":
            pay = "待確認"
        elif status == "missing_receipt":
            pay = "缺收據"
        elif status == "outstanding":
            pay = "待付"
        else:
            pay = status.upper() if status else "—"
        if r.get("record_type") == "installment":
            inst = (
                "進行中"
                if status == "outstanding"
                else "已付"
                if status == "paid"
                else "待確認"
                if status == "pending_confirmation"
                else "—"
            )
        elif r.get("installment_no"):
            inst = f"第{r['installment_no']}期"
        else:
            inst = "無"
        created = str(r.get("created_at") or "")
        date_part = created[:10] if len(created) >= 10 else created
        rows.append(
            {
                "date": date_part,
                "clientName": r.get("student_name") or "",
                "courseType": r.get("label") or "",
                "amount": float(r.get("amount") or 0),
                "coachName": r.get("coach_name") or "—",
                "paymentStatus": pay,
                "installmentStatus": inst,
            }
        )
    return rows


def count_missing_receipt_renewals(db: Session) -> int:
    """[F004][S002] Renewals with amount but no receipt file linked."""
    from sqlalchemy import select

    from .models import DeletedRecord, RenewalRecord

    deleted_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    return (
        db.query(RenewalRecord)
        .filter(~RenewalRecord.student_id.in_(deleted_ids))
        .filter(RenewalRecord.receipt_id.is_(None))
        .filter(RenewalRecord.amount.isnot(None))
        .filter(RenewalRecord.amount > 0)
        .count()
    )
