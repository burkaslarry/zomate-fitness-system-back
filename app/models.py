"""[F007][S002]
Feature: Backend platform (FastAPI & PostgreSQL)
Step: (see Logic)
Logic: SQLAlchemy ORM models for zomate_fs domain tables.
"""

from datetime import datetime, date

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, LargeBinary, Numeric, String, Text, UniqueConstraint
from sqlalchemy import Date as DateColumn
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


class Branch(Base):
    __tablename__ = "zomate_fs_branches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    address: Mapped[str] = mapped_column(String(255), nullable=False)
    code: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    business_start_time: Mapped[str] = mapped_column(String(5), nullable=False, default="09:00")
    business_end_time: Mapped[str] = mapped_column(String(5), nullable=False, default="22:00")
    remarks: Mapped[str | None] = mapped_column(Text, nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    coaches: Mapped[list["Coach"]] = relationship(back_populates="branch")
    course_enrollments: Mapped[list["CourseEnrollment"]] = relationship(back_populates="branch")


class Coach(Base):
    __tablename__ = "zomate_fs_coaches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    phone: Mapped[str] = mapped_column(String(30), nullable=False, unique=True, index=True)
    specialty: Mapped[str | None] = mapped_column(String(160), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    branch_id: Mapped[int | None] = mapped_column(
        ForeignKey("zomate_fs_branches.id"), nullable=True
    )
    hire_date: Mapped[date | None] = mapped_column(DateColumn, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    branch: Mapped["Branch | None"] = relationship(back_populates="coaches")
    course_enrollments: Mapped[list["CourseEnrollment"]] = relationship(back_populates="coach")
    skills: Mapped[list["CoachSkill"]] = relationship(back_populates="coach")


class CoachSkill(Base):
    """[F011][S002] Many-to-many: which course categories a coach may teach."""

    __tablename__ = "zomate_fs_coach_skills"
    __table_args__ = (
        UniqueConstraint("coach_id", "course_category_id", name="uq_zomate_fs_coach_skill"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    coach_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_coaches.id"), nullable=False, index=True)
    course_category_id: Mapped[int] = mapped_column(
        ForeignKey("zomate_fs_course_categories.id"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    coach: Mapped["Coach"] = relationship(back_populates="skills")
    course_category: Mapped["CourseCategory"] = relationship()


class CourseEnrollment(Base):
    """Scheduled class package: one row per student (merged former ``Course`` + enrollment fields)."""

    __tablename__ = "zomate_fs_course_enrollments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    branch_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_branches.id"), nullable=False)
    coach_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_coaches.id"), nullable=False)
    scheduled_start: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    scheduled_end: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    total_lessons: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    lesson_weekdays: Mapped[str] = mapped_column(String(32), nullable=False, default="0")
    series_start_date: Mapped[date | None] = mapped_column(DateColumn, nullable=True)
    series_end_date: Mapped[date | None] = mapped_column(DateColumn, nullable=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False)
    checkin_pin: Mapped[str] = mapped_column(String(5), nullable=False, index=True)
    #: JSON array: [{"installment_no":1,"lesson_from":1,"lesson_to":10,"pin":"12345"}, ...] — each payment tranche PIN.
    segment_pins_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # [F005][S003] Course-specific payment snapshot; never aggregate unrelated student receipts.
    payment_state_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # [F004][S002] JSON array of installment_no the Admin ticked 「唔需要上傳文件」 for.
    no_upload_installment_nos_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: False until coach assigns this student a calendar slot on the coach dashboard.
    coach_time_confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # [F003][S007] Set when a coach turns one imported paper ledger into this schedulable course.
    legacy_category_enrollment_id: Mapped[int | None] = mapped_column(
        ForeignKey("zomate_fs_category_enrollments.id"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    branch: Mapped["Branch"] = relationship(back_populates="course_enrollments")
    coach: Mapped["Coach"] = relationship(back_populates="course_enrollments")
    student: Mapped["Student"] = relationship(back_populates="course_enrollments")


class CourseSessionOverride(Base):
    """[F003][S009] One-lesson cancel/reschedule override; never deletes the enrollment series."""

    __tablename__ = "zomate_fs_course_session_overrides"
    __table_args__ = (
        UniqueConstraint("enrollment_id", "original_date", name="uq_zomate_fs_session_override"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    enrollment_id: Mapped[int] = mapped_column(
        ForeignKey("zomate_fs_course_enrollments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    original_date: Mapped[date] = mapped_column(DateColumn, nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(24), nullable=False)  # cancelled | rescheduled
    rescheduled_start: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    rescheduled_end: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_by_username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Student(Base):
    __tablename__ = "zomate_fs_students"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    chinese_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    nickname: Mapped[str | None] = mapped_column(String(80), nullable=True)
    gender: Mapped[str | None] = mapped_column(String(20), nullable=True)
    hkid: Mapped[str | None] = mapped_column(String(32), nullable=True, unique=False, index=True)
    phone: Mapped[str] = mapped_column(String(30), nullable=False, unique=True, index=True)
    email: Mapped[str | None] = mapped_column(String(120), nullable=True)
    # [F001][S001] Required client onboarding identity field; nullable keeps existing records deployable.
    date_of_birth: Mapped[date | None] = mapped_column(DateColumn, nullable=True)
    used_mobile_number: Mapped[str | None] = mapped_column(String(30), nullable=True)
    emergency_contact_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    emergency_contact_relationship: Mapped[str | None] = mapped_column(String(80), nullable=True)
    emergency_contact_phone: Mapped[str | None] = mapped_column(String(30), nullable=True)
    health_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: JSON object mirroring PAR-Q checklist from registration wizard.
    parq_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: not_required | pending (PAR-Q yes, no file) | received
    medical_clearance_status: Mapped[str] = mapped_column(String(32), nullable=False, default="not_required")
    medical_clearance_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # [F007][S004] Durable copy of the PAR-Q doctor note (disk is ephemeral on Render).
    medical_clearance_blob: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)
    medical_clearance_content_type: Mapped[str | None] = mapped_column(String(80), nullable=True)
    disclaimer_accepted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    #: [F005][S003] WhatsApp Business opt-in for booking confirmations & class reminders.
    whatsapp_reminder_opt_in: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    whatsapp_reminder_opt_in_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    photo_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    signature_image_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    #: [F007][S004] Deferred so roster queries never drag every signature PNG across the wire.
    signature_image_blob: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)
    face_id_external: Mapped[str | None] = mapped_column(String(80), nullable=True, unique=True)
    coach_trial_quota_remaining: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    #: [F001][S001] Home branch from registration — SW / TST for display prefixes.
    branch_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_branches.id"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    branch: Mapped["Branch | None"] = relationship()
    checkins: Mapped[list["CheckinLog"]] = relationship(back_populates="student")
    whatsapp_logs: Mapped[list["WhatsAppLog"]] = relationship(back_populates="student")
    course_enrollments: Mapped[list["CourseEnrollment"]] = relationship(
        back_populates="student"
    )
    renewal_records: Mapped[list["RenewalRecord"]] = relationship(back_populates="student")
    photos: Mapped[list["StudentPhoto"]] = relationship(back_populates="student")
    receipts: Mapped[list["Receipt"]] = relationship(back_populates="student")
    category_enrollments: Mapped[list["CategoryEnrollment"]] = relationship(back_populates="student")


class CourseCategory(Base):
    """[F002][S003] Display names and configured enrollment ratios are independent."""
    __tablename__ = "zomate_fs_course_categories"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    course_ratio: Mapped[str | None] = mapped_column(String(8), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_deleted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by_role: Mapped[str] = mapped_column(String(24), nullable=False, default="admin")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    enrollments: Mapped[list["CategoryEnrollment"]] = relationship(back_populates="course_category")
    coach_skills: Mapped[list["CoachSkill"]] = relationship(back_populates="course_category")


class CourseCategoryNameAlias(Base):
    """[F002][S001] Preserve rename history for unlinked legacy display labels."""

    __tablename__ = "zomate_fs_course_category_name_aliases"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    category_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_course_categories.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False, index=True)


class CategoryEnrollment(Base):
    """Enrollment in a dynamic course category (Phase-1 spec), distinct from ``CourseEnrollment`` (scheduled class)."""

    __tablename__ = "zomate_fs_category_enrollments"
    __table_args__ = (
        UniqueConstraint("student_id", "course_category_id", name="uq_zomate_fs_cat_enrollment_student_category"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False, index=True)
    course_category_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_course_categories.id"), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    started_at: Mapped[date] = mapped_column(DateColumn, nullable=False)
    total_lessons: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    student: Mapped["Student"] = relationship(back_populates="category_enrollments")
    course_category: Mapped["CourseCategory"] = relationship(back_populates="enrollments")
    installment_plans: Mapped[list["InstallmentPlan"]] = relationship(back_populates="enrollment")
    # [F002][S003] Set on primary student's category ledger when a 1-on-2 group exists.
    duo_group_id: Mapped[int | None] = mapped_column(
        ForeignKey("zomate_fs_duo_groups.id"), nullable=True, index=True
    )
    duo_group: Mapped["DuoGroup | None"] = relationship(foreign_keys=[duo_group_id])


class DuoGroup(Base):
    """[F002][S003] One shared 1-on-2 package — payment on primary category enrollment only."""

    __tablename__ = "zomate_fs_duo_groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    primary_student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False, index=True)
    partner_student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False, index=True)
    primary_category_enrollment_id: Mapped[int | None] = mapped_column(
        ForeignKey("zomate_fs_category_enrollments.id"), nullable=True, unique=True, index=True
    )
    course_category_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_course_categories.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    primary_student: Mapped["Student"] = relationship(foreign_keys=[primary_student_id])
    partner_student: Mapped["Student"] = relationship(foreign_keys=[partner_student_id])
    primary_category_enrollment: Mapped["CategoryEnrollment | None"] = relationship(
        foreign_keys=[primary_category_enrollment_id]
    )


class InstallmentPlan(Base):
    __tablename__ = "zomate_fs_installment_plans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    enrollment_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_category_enrollments.id", ondelete="CASCADE"), nullable=False)
    total_installments: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    enrollment: Mapped["CategoryEnrollment"] = relationship(back_populates="installment_plans")
    payments: Mapped[list["InstallmentPayment"]] = relationship(back_populates="plan")


class InstallmentPayment(Base):
    __tablename__ = "zomate_fs_installment_payments"
    __table_args__ = (
        UniqueConstraint("installment_plan_id", "installment_no", name="uq_zomate_fs_installment_no"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    installment_plan_id: Mapped[int] = mapped_column(
        ForeignKey("zomate_fs_installment_plans.id", ondelete="CASCADE"), nullable=False
    )
    installment_no: Mapped[int] = mapped_column(Integer, nullable=False)
    amount: Mapped[float] = mapped_column(Numeric(12, 2), nullable=False, default=0)
    due_date: Mapped[date] = mapped_column(DateColumn, nullable=False)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    # [F004][S002] Uploaded proof is evidence only; paid_at/status change after Admin confirms.
    proof_receipt_id: Mapped[int | None] = mapped_column(
        ForeignKey("zomate_fs_receipts.id", ondelete="SET NULL"), nullable=True
    )
    proof_uploaded_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # [F004][S002] Admin ticked 「唔需要上傳文件」 — confirm allowed without an uploaded proof.
    no_document_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    plan: Mapped["InstallmentPlan"] = relationship(back_populates="payments")


class LessonLedgerEntry(Base):
    __tablename__ = "zomate_fs_lesson_ledger"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False, index=True)
    enrollment_id: Mapped[int | None] = mapped_column(
        ForeignKey("zomate_fs_category_enrollments.id", ondelete="SET NULL"), nullable=True
    )
    delta_lessons: Mapped[float] = mapped_column(Numeric(10, 1), nullable=False)
    reason: Mapped[str] = mapped_column(String(160), nullable=False)
    created_by_role: Mapped[str] = mapped_column(String(24), nullable=False, default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class Attendance(Base):
    __tablename__ = "zomate_fs_attendance"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False)
    enrollment_id: Mapped[int | None] = mapped_column(
        ForeignKey("zomate_fs_category_enrollments.id", ondelete="SET NULL"), nullable=True
    )
    coach_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_coaches.id"), nullable=True)
    branch_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_branches.id"), nullable=True)
    course_id: Mapped[int | None] = mapped_column(
        ForeignKey("zomate_fs_course_enrollments.id", ondelete="SET NULL"), nullable=True
    )
    attended_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    checked_out_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    session_calendar_date: Mapped[date] = mapped_column(DateColumn, nullable=False)
    remarks: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class RenewalRecord(Base):
    __tablename__ = "zomate_fs_renewal_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False, index=True)
    student_name: Mapped[str] = mapped_column(String(120), nullable=False)
    phone: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    course_ratio: Mapped[str] = mapped_column(String(8), nullable=False)
    lessons: Mapped[int] = mapped_column(Integer, nullable=False)
    payment_method: Mapped[str] = mapped_column(String(80), nullable=False)
    coach_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    package_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_packages.id"), nullable=True)
    coach_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_coaches.id"), nullable=True)
    branch_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_branches.id"), nullable=True)
    amount: Mapped[float | None] = mapped_column(Numeric(12, 2), nullable=True)
    receipt_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_receipts.id"), nullable=True)
    remarks: Mapped[str | None] = mapped_column(Text, nullable=True)
    applicant_name: Mapped[str] = mapped_column(String(120), nullable=False)
    signature: Mapped[str] = mapped_column(String(120), nullable=False)
    renewal_date: Mapped[date] = mapped_column(DateColumn, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    student: Mapped["Student"] = relationship(back_populates="renewal_records")


class Package(Base):
    __tablename__ = "zomate_fs_packages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    sessions: Mapped[int] = mapped_column(Integer, nullable=False)
    price: Mapped[float] = mapped_column(Numeric(12, 2), nullable=False, default=0)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class StudentPhoto(Base):
    __tablename__ = "zomate_fs_student_photos"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False, index=True)
    member_hkid: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    # [F007][S004] Render disk is ephemeral; keep bytes in Postgres so photos survive redeploys.
    # Deferred so listing photos never loads the blobs unless accessed.
    file_data: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)
    content_type: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)

    student: Mapped["Student"] = relationship(back_populates="photos")


class Receipt(Base):
    __tablename__ = "zomate_fs_receipts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False, index=True)
    member_hkid: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    amount: Mapped[float | None] = mapped_column(Numeric(12, 2), nullable=True)
    payment_method: Mapped[str | None] = mapped_column(String(80), nullable=True)
    # [F004][S002] Collection branch belongs to this payment, not the student's home branch.
    branch_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_branches.id"), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(24), nullable=False, default="REGISTER")
    # [F007][S004] Durable copy of the uploaded receipt image/PDF (disk is ephemeral on Render).
    # Deferred so receipt lists never load multi-MB blobs unless accessed.
    file_data: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)
    content_type: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)

    student: Mapped["Student"] = relationship(back_populates="receipts")


class Expense(Base):
    __tablename__ = "zomate_fs_expenses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    date: Mapped[date] = mapped_column(DateColumn, nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    amount: Mapped[float] = mapped_column(Numeric(12, 2), nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class CheckinLog(Base):
    __tablename__ = "zomate_fs_checkin_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False)
    channel: Mapped[str] = mapped_column(String(30), nullable=False, default="qr_pin")
    remarks: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    student: Mapped["Student"] = relationship(back_populates="checkins")


class WhatsAppLog(Base):
    __tablename__ = "zomate_fs_whatsapp_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False)
    recipient: Mapped[str] = mapped_column(String(120), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    student: Mapped["Student"] = relationship(back_populates="whatsapp_logs")


class AdminPaymentAlertState(Base):
    """[F005][S003] Singleton snapshot serializes payment-count alerts across workers/restarts."""

    __tablename__ = "zomate_fs_admin_payment_alert_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    pending_ids: Mapped[list] = mapped_column(JSON, nullable=False)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class WhatsAppDispatch(Base):
    """[F005][S004] Original template payload and durable manual retry claim per log."""

    __tablename__ = "zomate_fs_whatsapp_dispatches"

    log_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_whatsapp_logs.id", ondelete="CASCADE"), primary_key=True)
    payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    retry_state: Mapped[str] = mapped_column(String(20), default="ready", nullable=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    retried_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    retried_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    message_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class WhatsAppMessageTemplate(Base):
    """[F005][S003] Admin-editable WhatsApp message templates (student / coach audiences)."""

    __tablename__ = "zomate_fs_whatsapp_templates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    audience: Mapped[str] = mapped_column(String(16), nullable=False, default="student")
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class ActivityLog(Base):
    __tablename__ = "zomate_fs_activity_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    member_hkid: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    type: Mapped[str] = mapped_column(String(80), nullable=False)
    ref_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class AuditLog(Base):
    __tablename__ = "zomate_fs_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    student_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_students.id"), nullable=False)
    course_id: Mapped[int | None] = mapped_column(
        ForeignKey("zomate_fs_course_enrollments.id"), nullable=True
    )
    coach_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_coaches.id"), nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)


class DeletedRecord(Base):
    __tablename__ = "zomate_fs_deleted_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    entity_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    deleted_by_username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    deleted_hard: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    class Config:
        unique_together = ("entity_type", "entity_id")


class AppUser(Base):
    __tablename__ = "zomate_fs_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(120), nullable=False, unique=True, index=True)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    password_salt: Mapped[str] = mapped_column(String(80), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: When set, COACH login maps directly to this coach profile (replaces slug-only matching).
    coach_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_coaches.id"), nullable=True, unique=True)
    #: When set, replaces role-default Access Rights (list of feature keys).
    custom_permissions: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # [F007][S004] Explicit, verified coach identity for a dual-workspace master account.
    workspace_coach_id: Mapped[int | None] = mapped_column(ForeignKey("zomate_fs_coaches.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class BookingRemark(Base):
    """[F008][S006] Per-booking note follows the immutable original date through rescheduling."""
    __tablename__ = "zomate_fs_booking_remarks"
    enrollment_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_course_enrollments.id"), primary_key=True)
    original_date: Mapped[date] = mapped_column(DateColumn, primary_key=True)
    remark: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_by: Mapped[str] = mapped_column(String(120), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class WorkspaceAudit(Base):
    """[F007][S004] Account events are independent of student financial audit records."""
    __tablename__ = "zomate_fs_workspace_audit"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_users.id"), nullable=False)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class AuthSession(Base):
    __tablename__ = "zomate_fs_auth_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    token: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    # [F007][S004] Server-owned mode; never accept a client-supplied effective role.
    workspace: Mapped[str | None] = mapped_column(String(16), nullable=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_users.id"), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    user: Mapped["AppUser"] = relationship()


class CoachPersonalBlock(Base):
    """[F003][S003] Coach private calendar marks（其他事項／試堂）— not student lessons."""

    __tablename__ = "zomate_fs_coach_personal_blocks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    coach_id: Mapped[int] = mapped_column(ForeignKey("zomate_fs_coaches.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False, default="其他事項")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # [F003][S003] "personal" = 其他事項; "trial" = 新學生試堂 (name in title, phone below).
    color: Mapped[str] = mapped_column(String(20), nullable=False, default="slate", server_default="slate")
    kind: Mapped[str] = mapped_column(String(20), nullable=False, default="personal", server_default="personal")
    student_phone: Mapped[str | None] = mapped_column(String(30), nullable=True)
    start_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    end_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
