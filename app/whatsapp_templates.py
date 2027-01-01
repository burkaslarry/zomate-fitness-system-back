"""[F005][S003]
Feature: Balance Sync & Integrations
Step: WhatsApp payment reminder templates
Logic: Seed, render, and select admin-editable message templates for student/coach payment notifications.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import TYPE_CHECKING, Literal

from sqlalchemy.orm import Session

if TYPE_CHECKING:
    from .models import Coach, CourseEnrollment, InstallmentPayment, Student, WhatsAppMessageTemplate

PaymentTemplateKey = Literal[
    "payment_student_pending",
    "payment_student_installment",
    "payment_student_full",
    "payment_coach",
]

# [F005][S003] Fixed wording agreed by the client; only context variables change.
DEFAULT_WHATSAPP_TEMPLATES: list[dict[str, str]] = [
    {
        "key": "payment_student_pending",
        "audience": "student",
        "title": "收據未確認（學生）",
        "body": """收據／付款待確認
【Zomate 開課】{{course_title}}
學生：{{student_name}}（{{student_phone}}）
課堂 PIN：{{pin}}
課程開始日期：{{next_lesson_date}}
已上堂數：{{lessons_attended}}
餘下堂數：{{lessons_remaining}}
公司正在核對付款記錄。

如有疑問，請 WhatsApp 6052 9291 查詢。此號碼用作系統通知。""",
    },
    {
        "key": "payment_student_installment",
        "audience": "student",
        "title": "收據已上傳 · 分期（學生）",
        "body": """收據已上傳（分期）
【Zomate 開課】{{course_title}}
學生：{{student_name}}（{{student_phone}}）
課堂 PIN：{{pin}}
課程開始日期：{{next_lesson_date}}
已上堂數：{{lessons_attended}}
餘下堂數：{{lessons_remaining}}
付款狀態：{{payment_status}}
付款記錄金額：{{amount_paid}}
課程總額：{{total_amount}}
尚欠：{{amount_owing}}

如有疑問，請 WhatsApp 6052 9291 查詢。此號碼用作系統通知。""",
    },
    {
        "key": "payment_student_full",
        "audience": "student",
        "title": "收據已上傳 · 全數（學生）",
        "body": """收據已上傳（全數付款）
【Zomate 開課】{{course_title}}
學生：{{student_name}}（{{student_phone}}）
課堂 PIN：{{pin}}
課程開始日期：{{next_lesson_date}}
已上堂數：{{lessons_attended}}
餘下堂數：{{lessons_remaining}}
付款狀態：{{payment_status}}
付款記錄金額：{{amount_paid}}
課程總額：{{total_amount}}

如有疑問，請 WhatsApp 6052 9291 查詢。此號碼用作系統通知。""",
    },
    {
        "key": "payment_coach",
        "audience": "coach",
        "title": "開課／付款通知（教練）",
        "body": """【Zomate 開課／付款通知】{{course_title}}
學生：{{student_name}}（{{student_phone}}）
課程開始日期：{{next_lesson_date}}
已上堂數：{{lessons_attended}}
餘下堂數：{{lessons_remaining}}
付款狀態：{{payment_status}}
付款記錄金額：{{amount_paid}}
課程總額：{{total_amount}}
尚欠：{{amount_owing}}

如有疑問，請 WhatsApp 6052 9291 查詢。此號碼用作系統通知。""",
    },
    {
        "key": "receipt_upload_request",
        "audience": "student",
        "title": "請學生上傳收據",
        "body": """【Zomate Fitness】{{student_name}} 你好，

我們已收到你的報名／付款記錄（{{course_title}}），請盡快上傳付款收據。
可 WhatsApp 回覆此對話附上收據相片（FPS／轉數／現金收據均可）。

如有疑問請聯絡我們，謝謝！
— Zomate Fitness""",
    },
]

_PLACEHOLDER_RE = re.compile(r"\{\{(\w+)\}\}")


def render_whatsapp_template(body: str, context: dict[str, str]) -> str:
    """[F005][S003] Replace {{key}} placeholders; unknown keys become empty strings."""

    def repl(match: re.Match[str]) -> str:
        return context.get(match.group(1), "")

    return _PLACEHOLDER_RE.sub(repl, body).strip()


def seed_whatsapp_templates(db: Session) -> None:
    """[F005][S003] Insert default templates when table is empty or missing keys."""
    from .models import WhatsAppMessageTemplate

    existing = {row.key for row in db.query(WhatsAppMessageTemplate.key).all()}
    for row in DEFAULT_WHATSAPP_TEMPLATES:
        if row["key"] in existing:
            continue
        db.add(
            WhatsAppMessageTemplate(
                key=row["key"],
                audience=row["audience"],
                title=row["title"],
                body=row["body"],
            )
        )


def get_template_body(db: Session, key: str) -> str:
    """[F005][S003] Client-approved payment wording is fixed; other legacy previews may be editable."""
    from .models import WhatsAppMessageTemplate

    if key.startswith("payment_"):
        return next((row["body"] for row in DEFAULT_WHATSAPP_TEMPLATES if row["key"] == key), "")
    row = db.query(WhatsAppMessageTemplate).filter(WhatsAppMessageTemplate.key == key).first()
    if row:
        return row.body
    for default in DEFAULT_WHATSAPP_TEMPLATES:
        if default["key"] == key:
            return default["body"]
    return ""


def _fmt_hkd(amount: float | None) -> str:
    if amount is None:
        return "—"
    if float(amount).is_integer():
        return f"HKD {int(amount)}"
    return f"HKD {amount:g}"


def _display_phone(phone: str) -> str:
    digits = "".join(ch for ch in phone if ch.isdigit())
    if len(digits) == 11 and digits.startswith("852"):
        return digits[3:]
    if len(digits) == 8:
        return digits
    return phone.strip()


def display_phone(phone: str | None) -> str:
    """[F005][S003] Public HK local-8 display for WhatsApp student contact lines."""
    return _display_phone(phone or "")


def pack_student_contact_fields(contacts: list[tuple[str, str]]) -> tuple[str, str]:
    """[F002][S003] Pack 1–N (name, phone) into ``student_name`` / ``student_phone``.

    Templates render ``學生：{{student_name}}（{{student_phone}}）``.
    One student → ``學生：A（pa）``.
    Two students → ``學生：A（pa）、B（pb）`` (name field holds all but the last phone).
    """
    cleaned: list[tuple[str, str]] = []
    for raw_name, raw_phone in contacts:
        name = (raw_name or "").strip() or "—"
        phone = (raw_phone or "").strip() or "—"
        cleaned.append((name, phone))
    if not cleaned:
        return "—", "—"
    if len(cleaned) == 1:
        return cleaned[0]
    *head, (last_name, last_phone) = cleaned
    name_field = "、".join(f"{n}（{p}）" for n, p in head) + f"、{last_name}"
    return name_field, last_phone


def format_students_contact_line(contacts: list[tuple[str, str]]) -> str:
    """[F002][S003] Full ``Name（phone）`` list for free-form WhatsApp bodies."""
    name, phone = pack_student_contact_fields(contacts)
    if not contacts or len(contacts) == 1:
        return f"{name}（{phone}）"
    return f"{name}（{phone}）"


def _ordinal_en(n: int) -> str:
    if 10 <= n % 100 <= 20:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def build_installment_notes_from_segments(segments: list[dict]) -> str:
    """[F005][S003] Request the next installment before its lesson tranche starts."""
    lines: list[str] = []
    for seg in segments:
        if not isinstance(seg, dict):
            continue
        if seg.get("paid"):
            continue
        ino = int(seg.get("installment_no") or 0)
        lo = int(seg.get("lesson_from") or 0)
        if ino <= 1 or lo <= 0:
            continue
        previous = next((p for p in segments if isinstance(p, dict) and int(p.get("installment_no") or 0) == ino - 1), {})
        reminder_lesson = int(previous.get("reminder_lesson") or max(1, lo - 2))
        lines.append(f"第{reminder_lesson}堂付第{ino}期")
    return "；".join(lines)


def resolve_payment_template_key(
    *,
    receipt_confirmed: bool,
    is_installment: bool,
    audience: Literal["student", "coach"],
) -> PaymentTemplateKey:
    """[F005][S003] Pick template key from payment/receipt state."""
    if audience == "coach":
        return "payment_coach"
    if not receipt_confirmed:
        return "payment_student_pending"
    if is_installment:
        return "payment_student_installment"
    return "payment_student_full"


def build_payment_context(
    *,
    student: Student,
    course_title: str,
    pin: str,
    next_lesson_date: str,
    lessons_attended: int,
    lessons_remaining: int,
    payment_status: str,
    amount_paid: float | None,
    total_amount: float | None,
    amount_owing: float | None,
    installment_notes: str,
    student_display_name: str | None = None,
    duo_contacts: list[tuple[str, str]] | None = None,
    coach_name: str | None = None,
) -> dict[str, str]:
    """[F005][S003] Context map for template rendering.

    When ``duo_contacts`` is set (一對二), ``student_name`` / ``student_phone`` list
    both members so coach and student WhatsApp show both names and phones.
    """
    if duo_contacts:
        student_name, student_phone = pack_student_contact_fields(duo_contacts)
    else:
        student_name = student_display_name or student.full_name or "—"
        student_phone = _display_phone(student.phone)
    # [F005][S003] Annotate an actual course date using the same displayed attendance count.
    course_date = next_lesson_date or "—"
    if re.match(r"^\d{4}-\d{2}-\d{2}(?:\b|T)", course_date):
        course_date = f"{course_date} (第{max(0, lessons_attended) + 1:g}堂)"
    return {
        "course_title": course_title or "—",
        "student_name": student_name,
        "student_phone": student_phone,
        "pin": pin or "—",
        "next_lesson_date": course_date,
        "lessons_attended": str(max(0, lessons_attended)),
        "lessons_remaining": str(max(0, lessons_remaining)),
        "payment_status": payment_status,
        "amount_paid": _fmt_hkd(amount_paid),
        "total_amount": _fmt_hkd(total_amount),
        "amount_owing": _fmt_hkd(amount_owing),
        # [F005][S003] Keep the approved Meta template; replace only its schedule input.
        "installment_notes": f"請向教練（{coach_name.strip()}）查詢" if coach_name and coach_name.strip() else "請向教練查詢",
    }


def sum_receipt_amounts(receipts: list) -> float:
    total = 0.0
    for r in receipts:
        amt = getattr(r, "amount", None)
        if amt is not None:
            total += float(amt)
    return total


def sum_installment_paid_amount(payments: list[InstallmentPayment]) -> float:
    total = 0.0
    for pay in payments:
        if pay.paid_at is not None or pay.status.lower() == "paid":
            total += float(pay.amount or 0)
    return total


def derive_payment_amounts(
    *,
    receipt_amount: float | None,
    total_receipts: float,
    installment_payments: list[InstallmentPayment] | None,
    renewal_amount: float | None,
    is_installment: bool,
) -> tuple[float | None, float | None, float | None]:
    """[F005][S003] Return (paid, total, owing) best-effort from available records."""
    paid = receipt_amount if receipt_amount is not None else total_receipts
    if paid <= 0 and installment_payments:
        inst_paid = sum_installment_paid_amount(installment_payments)
        if inst_paid > 0:
            paid = inst_paid
    if paid <= 0 and renewal_amount is not None:
        paid = float(renewal_amount)
    total = renewal_amount if renewal_amount is not None else paid
    if is_installment and installment_payments:
        inst_total = sum(float(p.amount or 0) for p in installment_payments)
        if inst_total > 0:
            total = inst_total
    owing = max(0.0, float(total or 0) - float(paid or 0)) if is_installment else 0.0
    return paid or None, total or None, owing if is_installment else None


def format_lesson_datetime(enr: CourseEnrollment | None) -> str:
    if enr is None or enr.scheduled_start is None:
        return "—"
    return enr.scheduled_start.strftime("%Y-%m-%d %H:%M")


def count_course_checkins(db: Session, student_id: int, course_id: int | None) -> int:
    from .models import Attendance

    if course_id is None:
        return 0
    return (
        db.query(Attendance)
        .filter(
            Attendance.student_id == student_id,
            Attendance.course_id == course_id,
        )
        .count()
    )


def category_prior_lessons_imported(db: Session, student_id: int, category_enrollment_id: int) -> int:
    """[F002][S003] Paper 已上 from category ledger ``category_prior_lessons_import`` audit rows."""
    import json

    from .models import AuditLog

    total = 0
    rows = (
        db.query(AuditLog)
        .filter(
            AuditLog.action == "category_prior_lessons_import",
            AuditLog.student_id == student_id,
        )
        .all()
    )
    for row in rows:
        try:
            detail = json.loads(row.detail or "{}")
            if int(detail.get("enrollment_id") or 0) != category_enrollment_id:
                continue
            total += int(detail.get("delta") or 0)
        except (TypeError, ValueError, AttributeError):
            continue
    return max(0, total)


def legacy_prior_for_course(db: Session, student_id: int, enr: CourseEnrollment | None) -> int:
    """[F002][S003][F005][S003] Legacy package shell → category enrollment with paper 已上."""
    from .course_payment_state import course_payment_state

    # [F005][S003] A renewal can share the ledger link without owning its imported attendance.
    if enr is None or not course_payment_state(enr).get("legacy_category"):
        return 0
    cat_id = getattr(enr, "legacy_category_enrollment_id", None)
    if not cat_id:
        return 0
    return category_prior_lessons_imported(db, student_id, int(cat_id))


def whatsapp_lesson_counts(
    db: Session, student_id: int, enr: CourseEnrollment | None
) -> tuple[int, int]:
    """[F005][S003] (attended_display, remaining) for WhatsApp — attended includes paper 已上."""
    from .duo_groups import duo_group_for_legacy_category, shared_course_checkin_count

    group = duo_group_for_legacy_category(
        db, getattr(enr, "legacy_category_enrollment_id", None) if enr else None
    )
    if group is not None and enr is not None:
        checkins = shared_course_checkin_count(db, enr.id, group)
        prior = legacy_prior_for_course(db, int(group.primary_student_id), enr)
    else:
        checkins = count_course_checkins(db, student_id, enr.id if enr else None)
        prior = legacy_prior_for_course(db, student_id, enr)
    attended_display = checkins + prior
    total = int(enr.total_lessons or 0) if enr else 0
    from .lesson_credits import course_redeemed_credits, quantize_lesson_credits

    if enr and total:
        redeemed = course_redeemed_credits(db, enr)
        remaining = quantize_lesson_credits(max(0.0, float(total) - redeemed))
    else:
        remaining = 0
    return attended_display, remaining
