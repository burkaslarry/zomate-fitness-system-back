"""[F008][S002]
Feature: Coach Session Management
Step: Filtered session query and export helpers
Logic: Expand enrollments into per-session rows with category resolution and attendance.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, time

from sqlalchemy.orm import Session, joinedload

from .enrollment_schedule import get_lesson_dates_for_enrollment, confirmed_lesson_slots
from .lesson_credits import course_redeemed_credits
from .coach_package_facts import package_display_total
from .models import Attendance, BookingRemark, CategoryEnrollment, CourseCategory, CourseCategoryNameAlias, CourseEnrollment, CourseSessionOverride
from .timezone import hk_calendar_date, now_hk, utc_to_hk
from .student_names import coach_student_name
from .category_display import current_category_label


def coach_skill_category_ids(db: Session, coach_id: int) -> list[int]:
    """[F008][S001] Category ids assigned to coach via skills table."""
    from .models import CoachSkill

    return [
        int(row[0])
        for row in (
            db.query(CoachSkill.course_category_id)
            .filter(CoachSkill.coach_id == coach_id)
            .order_by(CoachSkill.course_category_id.asc())
            .all()
        )
    ]


def resolve_enrollment_category(
    db: Session, enr: CourseEnrollment, *, skill_ids: set[int] | None = None, context=None
) -> tuple[int | None, str | None]:
    """[F008][S001] Map scheduled enrollment to course category via CategoryEnrollment or title."""
    # [F008][S001] Persisted package linkage wins over mutable titles and current coach skills.
    if enr.legacy_category_enrollment_id:
        linked = context["linked"].get(enr.legacy_category_enrollment_id) if context is not None else db.get(CategoryEnrollment, enr.legacy_category_enrollment_id)
        if linked is not None and linked.student_id == enr.student_id and linked.course_category:
            return linked.course_category_id, linked.course_category.name
    if skill_ids is None:
        skill_ids = set(coach_skill_category_ids(db, enr.coach_id))

    cat_rows = context["by_student"].get(enr.student_id, []) if context is not None else (
        db.query(CategoryEnrollment)
        .options(joinedload(CategoryEnrollment.course_category))
        .filter(
            CategoryEnrollment.student_id == enr.student_id,
            CategoryEnrollment.status == "active",
        )
        .all()
    )
    best: tuple[int | None, str | None] = (None, None)
    candidates = set()
    label = context["labels"].get(enr.title, enr.title) if context is not None else current_category_label(db, enr.title)
    for ce in cat_rows:
        if ce.course_category_id not in skill_ids:
            continue
        name = ce.course_category.name
        if name in label:
            return ce.course_category_id, name
        candidates.add(ce.course_category_id)
        if best[0] is None:
            best = (ce.course_category_id, name)

    if best[0] is not None and len(candidates) == 1:
        return best

    cats = context["categories"] if context is not None else (
        db.query(CourseCategory)
        .filter(CourseCategory.is_active.is_(True), CourseCategory.is_deleted.is_(False))
        .order_by(CourseCategory.id.asc())
        .all()
    )
    for cat in sorted(cats, key=lambda c: -len(c.name)):
        if cat.name in label:
            return cat.id, cat.name
    return None, None


def _session_category_context(db: Session, enrollments: list[CourseEnrollment]) -> dict:
    """[F008][S002] Batch current labels and ownership links within one request, never a stale global cache."""
    from sqlalchemy import or_

    student_ids = {e.student_id for e in enrollments}
    linked_ids = {e.legacy_category_enrollment_id for e in enrollments if e.legacy_category_enrollment_id}
    links = db.query(CategoryEnrollment).options(joinedload(CategoryEnrollment.course_category)).filter(or_(
        CategoryEnrollment.student_id.in_(student_ids), CategoryEnrollment.id.in_(linked_ids))).all()
    by_student = {}
    for link in links:
        if link.status == "active":
            by_student.setdefault(link.student_id, []).append(link)
    categories = db.query(CourseCategory).order_by(CourseCategory.id.asc()).all()
    names = {}
    for alias in db.query(CourseCategoryNameAlias).all():
        names.setdefault(alias.name, set()).add(alias.category_id)
    current = {c.id: c.name for c in categories}
    for cid, name in current.items():
        names.setdefault(name, set()).add(cid)
    labels = {}
    # [F002][S001] Match current_category_label's longest unambiguous alias rule exactly.
    for title in {e.title for e in enrollments}:
        label = title
        if title:
            for old in sorted(names, key=len, reverse=True):
                ids = names[old]
                if old in title and len(ids) == 1:
                    new = current.get(next(iter(ids)))
                    if new:
                        label = title.replace(old, new)
                        break
        labels[title] = label
    return {"linked": {c.id: c for c in links}, "by_student": by_student, "labels": labels,
            "categories": [c for c in categories if c.is_active and not c.is_deleted]}


def enrollment_display_title(db: Session, enr: CourseEnrollment) -> str:
    """[F002][S001] Live category label without rewriting historical package/payment snapshots."""
    _category_id, name = resolve_enrollment_category(db, enr)
    return name or current_category_label(db, enr.title)


def session_attendance_status(
    db: Session, *, enrollment_id: int, student_id: int, session_date: date
) -> str:
    """[F008][S002] Attendance label for one session calendar date."""
    row = (
        db.query(Attendance.id)
        .filter(
            Attendance.course_id == enrollment_id,
            Attendance.student_id == student_id,
            Attendance.session_calendar_date == session_date,
        )
        .first()
    )
    return "已簽到" if row else "未簽到"


def enrollment_interval_on_date(enr: CourseEnrollment, day: date) -> tuple[datetime, datetime] | None:
    """[F008][S002] Scheduled start/end on a specific lesson date."""
    if day not in get_lesson_dates_for_enrollment(enr):
        return None
    start = datetime.combine(day, enr.scheduled_start.time())
    end = datetime.combine(day, enr.scheduled_end.time())
    if end <= start:
        from datetime import timedelta

        end = start + timedelta(hours=1)
    return start, end


def build_coach_session_rows(
    db: Session,
    enrollments: list[CourseEnrollment],
    *,
    coach_id: int,
    day: date | None = None,
    from_date: date | None = None,
    to_date: date | None = None,
    category_ids: list[int] | None = None,
) -> list[dict]:
    """[F008][S002] Flatten enrollments into session rows for API and export."""
    filter_cats = set(category_ids) if category_ids else None
    if not enrollments:
        return []
    skill_ids = set(coach_skill_category_ids(db, coach_id))
    rows: list[dict] = []
    enrollment_ids = [enr.id for enr in enrollments]
    category_context = _session_category_context(db, enrollments)
    # [F008][S002] One attendance query serves course credit totals and per-student session labels.
    attendance = db.query(Attendance.course_id, Attendance.student_id, Attendance.session_calendar_date).filter(
        Attendance.course_id.in_(enrollment_ids)).all()
    attended = set(attendance)
    attendance_days = {}
    for course_id, _student_id, attended_day in attendance:
        attendance_days.setdefault(course_id, set()).add(attended_day)
    # [F008][S006] Batch notes using original booking identity, including moved lessons.
    remarks = {(r.enrollment_id, r.original_date): r.remark for r in db.query(BookingRemark).filter(BookingRemark.enrollment_id.in_(enrollment_ids)).all()} if enrollment_ids else {}
    overrides: dict[tuple[int, date], CourseSessionOverride] = {}
    if enrollment_ids:
        for override in (
            db.query(CourseSessionOverride)
            .filter(CourseSessionOverride.enrollment_id.in_(enrollment_ids))
            .all()
        ):
            overrides[(override.enrollment_id, override.original_date)] = override

    for enr in enrollments:
        cat_id, cat_name = resolve_enrollment_category(db, enr, skill_ids=skill_ids, context=category_context)
        if cat_id is None or not cat_name:
            continue
        if filter_cats is not None and cat_id not in filter_cats:
            continue

        student = enr.student
        branch = enr.branch
        lesson_dates = get_lesson_dates_for_enrollment(enr)
        try:
            total_lessons = max(1, min(30, int(enr.total_lessons)))
        except (TypeError, ValueError):
            total_lessons = max(1, len(lesson_dates))

        booked_slots = confirmed_lesson_slots(db, enr, overrides={original: row for (eid, original), row in overrides.items() if eid == enr.id})
        # [F008][S005] Current package credits, not the student's balance across all packages.
        remaining_lessons = enr.total_lessons - course_redeemed_credits(db, enr, slots=booked_slots, attendance_days=attendance_days.get(enr.id, set()))
        display_total = None
        for start_dt, end_dt, original_date in booked_slots:
            override = overrides.get((enr.id, original_date))
            session_date = start_dt.date()
            override_label = "rescheduled" if override and override.action == "rescheduled" else None
            if day is not None and session_date != day:
                continue
            if from_date is not None and to_date is not None:
                if session_date < from_date or session_date > to_date:
                    continue

            if end_dt <= start_dt:
                end_dt = start_dt + timedelta(hours=1)
            # [F008][S005] Original date keeps rescheduled lessons stable; imported lessons precede the shell.
            # [F003][S005] Historical package totals do not change between slots in the same response.
            if display_total is None:
                display_total = package_display_total(db, enr)
            lesson_no = sorted(o for _a, _b, o in booked_slots).index(original_date) + 1 + max(0, display_total - enr.total_lessons)

            coach = enr.coach
            rows.append(
                {
                    "enrollment_id": enr.id,
                    "student_id": student.id,
                    "student_name": coach_student_name(student),
                    "student_phone": student.phone,
                    "coach_id": coach.id if coach else coach_id,
                    "coach_name": coach.full_name if coach else "",
                    "category_id": cat_id,
                    "category_name": cat_name,
                    "session_date": session_date.isoformat(),
                    "start_time": start_dt.strftime("%H:%M"),
                    "end_time": end_dt.strftime("%H:%M"),
                    "branch_name": branch.name if branch else "—",
                    "branch_id": branch.id if branch else None,
                    "checkin_pin": enr.checkin_pin,
                    "coach_time_confirmed": bool(enr.coach_time_confirmed),
                    "attendance_status": "已簽到" if (enr.id, student.id, session_date) in attended else "未簽到",
                    "course_title": cat_name,
                    "lesson_no": lesson_no,
                    "total_lessons": display_total,
                    "branch_code": branch.code if branch else None,
                    "remaining_lessons": remaining_lessons,
                    "original_session_date": original_date.isoformat(),
                    "booking_remark": remarks.get((enr.id, original_date), ""),
                    "session_override": override_label,
                }
            )

    rows.sort(key=lambda r: (r["session_date"], r["start_time"], r["student_name"]))
    return rows


def build_coach_attendance_report_rows(session_rows: list[dict]) -> list[dict]:
    """[F008][S004] Group sessions by course type → students (+ phone) + 上堂日期."""
    groups: dict[str, dict[str, set[str]]] = {}
    order: list[str] = []
    for row in session_rows:
        course_type = str(row.get("category_name") or "").strip()
        if not course_type or course_type == "—":
            continue
        student = str(row.get("student_name") or "").strip()
        phone = str(row.get("student_phone") or "").strip()
        student_label = f"{student}（{phone}）" if student and phone else student
        session_date = str(row.get("session_date") or "").strip()
        if course_type not in groups:
            groups[course_type] = {"students": set(), "dates": set()}
            order.append(course_type)
        if student_label:
            groups[course_type]["students"].add(student_label)
        if session_date:
            groups[course_type]["dates"].add(session_date)

    report: list[dict] = []
    for course_type in order:
        bucket = groups[course_type]
        report.append(
            {
                "course_type": course_type,
                "students": ", ".join(sorted(bucket["students"])),
                "session_dates": ", ".join(sorted(bucket["dates"])),
            }
        )
    report.sort(key=lambda r: r["course_type"])
    return report


def _parse_hhmm(value: str) -> tuple[int, int]:
    parts = str(value or "00:00").split(":")
    h = int(parts[0]) if parts and parts[0].isdigit() else 0
    m = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    return h, m


def _format_hkt_time(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    local = utc_to_hk(dt)
    return local.strftime("%H:%M")


def _session_duration_hours(start_time: str, end_time: str) -> float:
    sh, sm = _parse_hhmm(start_time)
    eh, em = _parse_hhmm(end_time)
    start_m = sh * 60 + sm
    end_m = eh * 60 + em
    if end_m <= start_m:
        end_m += 24 * 60
    return round(max(0, end_m - start_m) / 60, 1)


def _attendance_for_session(
    db: Session, *, enrollment_id: int, student_id: int, session_date: date
) -> Attendance | None:
    return (
        db.query(Attendance)
        .filter(
            Attendance.course_id == enrollment_id,
            Attendance.student_id == student_id,
            Attendance.session_calendar_date == session_date,
        )
        .first()
    )


def _derive_ledger_status(
    *,
    attended: bool,
    attended_at: datetime | None,
    session_date: date,
    start_time: str,
    end_time: str,
    now: datetime,
) -> str:
    """[F008][S005] Only mark an unchecked lesson absent after its actual HKT end."""
    if not attended:
        sh, sm = _parse_hhmm(start_time)
        eh, em = _parse_hhmm(end_time)
        scheduled_start = datetime.combine(session_date, time(sh, sm))
        scheduled_end = datetime.combine(session_date, time(eh, em))
        if scheduled_end <= scheduled_start:
            scheduled_end += timedelta(days=1)
        return "absent" if now.replace(tzinfo=None) > scheduled_end else "upcoming"
    if attended_at is None:
        return "normal"
    sh, sm = _parse_hhmm(start_time)
    scheduled = datetime.combine(session_date, time(sh, sm))
    actual = utc_to_hk(attended_at)
    actual_local = datetime.combine(session_date, actual.time())
    if actual_local > scheduled + timedelta(minutes=5):
        return "late"
    return "normal"


def build_coach_attendance_ledger_rows(
    db: Session,
    session_rows: list[dict],
    *,
    coach_id: int,
    coach_name: str,
    coach_username: str | None,
) -> list[dict]:
    """[F008][S005] Flat ledger rows: branch, coach, times, status, remarks."""
    now = now_hk()
    ledger: list[dict] = []
    for row in session_rows:
        session_date = date.fromisoformat(str(row["session_date"]))
        att = _attendance_for_session(
            db,
            enrollment_id=int(row["enrollment_id"]),
            student_id=int(row["student_id"]),
            session_date=session_date,
        )
        attended = att is not None or str(row.get("attendance_status")) == "已簽到"
        status = _derive_ledger_status(
            attended=attended,
            attended_at=att.attended_at if att else None,
            session_date=session_date,
            start_time=str(row.get("start_time") or "00:00"),
            end_time=str(row.get("end_time") or "00:00"),
            now=now,
        )
        check_in = _format_hkt_time(att.attended_at if att else None) or "--:--"
        check_out = _format_hkt_time(att.checked_out_at if att else None) or "--:--"
        hours = _session_duration_hours(str(row.get("start_time") or ""), str(row.get("end_time") or ""))
        remarks = (att.remarks or "").strip() if att and att.remarks else ""
        ledger.append(
            {
                "branch_id": row.get("branch_id"),
                "branch_name": str(row.get("branch_name") or "—"),
                "coach_id": coach_id,
                "coach_name": coach_name,
                "coach_username": coach_username,
                "student_id": row.get("student_id"),
                "student_name": str(row.get("student_name") or ""),
                "student_phone": str(row.get("student_phone") or ""),
                "session_date": session_date.isoformat(),
                "check_in_time": check_in,
                "check_out_time": check_out,
                "lessons_hours": f"1堂 · {hours:g}hr",
                "course_type": str(row.get("category_name") or "—"),
                "status": status,
                "remarks": remarks,
            }
        )
    return ledger


def sort_coach_attendance_ledger_rows(
    rows: list[dict], *, sort_by: str, order: str
) -> list[dict]:
    """[F008][S005] Server-side sort for ledger API."""
    key_map = {
        "branch": lambda r: (r.get("branch_name") or "").lower(),
        "coach": lambda r: (r.get("coach_name") or "").lower(),
        "date": lambda r: (r.get("session_date") or "", r.get("check_in_time") or ""),
        "check_in": lambda r: (r.get("session_date") or "", r.get("check_in_time") or ""),
        "status": lambda r: (r.get("status") or "").lower(),
    }
    key_fn = key_map.get(sort_by, key_map["date"])
    reverse = order.lower() == "desc"
    return sorted(rows, key=key_fn, reverse=reverse)
