"""[F007][S002]
Feature: Backend platform (FastAPI & PostgreSQL)
Step: (see Logic)
Logic: Pydantic request and response models for HTTP routes.
"""

from datetime import date, datetime

import re
import math
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator


# [F001][S001] New students only ever supply the HKID prefix (≤4 chars); full numbers are rejected.
HKID_PREFIX_RE = re.compile(r"^[A-Z]{1,2}[0-9]{2,3}$")


def _normalize_hkid_prefix(value: object) -> object:
    if not isinstance(value, str):
        return value
    raw = "".join(value.split()).upper()
    if not HKID_PREFIX_RE.fullmatch(raw):
        raise ValueError("HKID 只填頭 4 個字元（例：A123），唔可以填完整身份證號碼。")
    return raw


class StudentOnboardCreate(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    phone: str = Field(min_length=6, max_length=30)
    email: str | None = None
    date_of_birth: date
    health_notes: str | None = None
    disclaimer_accepted: bool = True


class TrialPurchaseInput(BaseModel):
    phone: str
    credits: int = Field(default=10, ge=1, le=200)


class ParqQuestionsIn(BaseModel):
    """Frontend PAR-Q checklist — aligns with ``lib/schemas/student.ts``."""

    q1_heart_condition: bool = False
    q2_chest_pain_activity: bool = False
    q3_chest_pain_rest: bool = False
    q4_dizziness: bool = False
    q5_bone_joint_problem: bool = False
    q6_blood_pressure_meds: bool = False
    q7_other_reason: bool = False

    def any_yes(self) -> bool:
        return any(self.model_dump().values())


class StudentRegisterV1(BaseModel):
    """``POST /api/v1/students/register`` — F01 wizard body (Zod mirror)."""

    full_name: str = Field(min_length=1, max_length=120)
    hkid: str = Field(min_length=4, max_length=4)
    phone: str = Field(min_length=8, max_length=30)
    email: str | None = None
    date_of_birth: date
    emergency_contact_name: str = Field(min_length=1, max_length=120)
    emergency_contact_phone: str = Field(min_length=8, max_length=30)
    form_type: Literal["new", "renewal"]
    parq: ParqQuestionsIn
    medical_clearance_file_name: str | None = ""
    cooling_off_acknowledged: bool = True
    disclaimer_accepted: bool = True
    digital_signature: str = Field(default="", max_length=12_000_000)
    package_sessions: Literal[10, 30]
    renewal_notes: str | None = None
    whatsapp_reminder_opt_in: bool = False

    @field_validator("hkid", mode="before")
    @classmethod
    def normalize_hkid(cls, v: object) -> object:
        return _normalize_hkid_prefix(v)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, v: object) -> object:
        if v == "":
            return None
        return v

    @model_validator(mode="after")
    def validate_ack_and_clearance(self) -> "StudentRegisterV1":
        """[F001][S001] Reject registration without explicit WhatsApp consent."""
        if not self.cooling_off_acknowledged or not self.disclaimer_accepted:
            raise ValueError("請確認冷靜期條款及免責聲明。")
        if not self.whatsapp_reminder_opt_in:
            raise ValueError("請同意接收 WhatsApp 提醒。")
        return self


class MemberProspectDupCheck(BaseModel):
    """F01 步驟 1 — 未登記前預檢姓名／HKID／電話是否已有會員紀錄（無須 Bearer）。"""

    full_name: str = Field(min_length=1, max_length=120)
    hkid: str = Field(min_length=4, max_length=32)
    phone: str = Field(min_length=3, max_length=36)


class RenewalCreate(BaseModel):
    """續會須對應已存在學員（以 admin / student-search 揀選後帶 student_id）。"""
    student_id: int = Field(ge=1)
    full_name: str = Field(min_length=2, max_length=120)
    phone: str = Field(min_length=6, max_length=30)
    course_ratio: Literal["1:1", "1:2"]
    lessons: Literal[10, 30]
    payment_method: str = Field(min_length=1, max_length=80)
    coach_name: str | None = Field(default=None, max_length=120)
    remarks: str | None = None
    applicant_name: str = Field(min_length=1, max_length=120)
    signature: str = Field(min_length=1, max_length=120)
    renewal_date: date
    whatsapp_reminder_opt_in: bool = False


class MemberCreate(BaseModel):
    chinese_name: str = Field(min_length=1, max_length=120)
    full_name: str = Field(min_length=1, max_length=120)
    nickname: str | None = Field(default=None, max_length=80)
    gender: Literal["male", "female"]
    hkid: str = Field(min_length=4, max_length=4)
    phone: str = Field(min_length=8, max_length=30)
    email: str | None = None
    date_of_birth: date
    emergency_contact_name: str = Field(min_length=1, max_length=120)
    emergency_contact_relationship: str = Field(min_length=1, max_length=80)
    emergency_contact_phone: str = Field(min_length=8, max_length=30)
    parq: ParqQuestionsIn
    medical_clearance_file_name: str | None = ""
    pdpo_acknowledged: bool = True
    cooling_off_acknowledged: bool = True
    disclaimer_accepted: bool = True
    whatsapp_reminder_opt_in: bool = False
    # Empty allowed — staff can 候補簽署 later from admin student detail.
    digital_signature: str = Field(default="", max_length=12_000_000)
    # Optional — onboarding only requires a coach; branch is set by the payment flow.
    branch_id: int | None = Field(default=None, ge=1)
    coach_id: int | None = Field(default=None, ge=1)
    coach_username: str | None = Field(default=None, min_length=1, max_length=120)
    course_category_id: int | None = Field(default=None, ge=1)

    @field_validator("hkid", mode="before")
    @classmethod
    def normalize_hkid(cls, v: object) -> object:
        return _normalize_hkid_prefix(v)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, v: object) -> object:
        if v == "":
            return None
        return v

    @model_validator(mode="after")
    def validate_ack_and_clearance(self) -> "MemberCreate":
        if not self.pdpo_acknowledged or not self.cooling_off_acknowledged or not self.disclaimer_accepted:
            raise ValueError("請確認收集個人資料聲明、冷靜期條款及免責聲明。")
        if not self.whatsapp_reminder_opt_in:
            raise ValueError("請同意接收 WhatsApp 預約確認及上課提醒。")
        return self


class MemberUpdate(BaseModel):
    """[F001][S003] Staff profile edit from admin student detail."""

    full_name: str | None = Field(default=None, min_length=1, max_length=120)
    phone: str | None = Field(default=None, min_length=8, max_length=30)
    email: str | None = None
    date_of_birth: date | None = None
    emergency_contact_name: str | None = Field(default=None, max_length=120)
    emergency_contact_phone: str | None = Field(default=None, max_length=30)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_update_email(cls, v: object) -> object:
        if v == "":
            return None
        return v


class PackageOut(BaseModel):
    id: int
    name: str
    sessions: int
    price: float
    active: bool = True
    created_at: datetime

    class Config:
        from_attributes = True


class CourseCategoryAdminUpdate(BaseModel):
    """[F011][S001] 課堂和分店管理 — 啟用／停用 course category。"""

    is_active: bool | None = None
    name: str | None = Field(default=None, min_length=1, max_length=120)
    # [F011][S001] Null leaves the configured ratio unchanged.
    course_ratio: Literal["1:1", "1:2"] | None = None


class TrialClassCreate(BaseModel):
    """試堂／加堂 — 學員請提供其一：`student_phone`（建議）、`member_hkid` 或 `student_id`。"""

    type: Literal["TRIAL", "ADD_ON"]
    course_category_id: int | None = None
    coach_id: int | None = None
    branch_id: int | None = None
    class_date: date
    note: str | None = None
    member_hkid: str | None = Field(default=None, max_length=32)
    student_phone: str | None = Field(default=None, max_length=36)
    student_id: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def exactly_one_student_identity(self) -> "TrialClassCreate":
        hk = (self.member_hkid or "").strip()
        ph = (self.student_phone or "").strip()
        sid = self.student_id
        n = sum([bool(hk), bool(ph), sid is not None])
        if n != 1:
            raise ValueError("請提供其一：student_phone、member_hkid 或 student_id")
        return self


class ExpenseCreate(BaseModel):
    date: date
    category: Literal["rent", "salary", "supplies", "other"]
    amount: float = Field(gt=0)
    note: str | None = None


class CheckinInput(BaseModel):
    """Redeem one lesson: identify by phone XOR student_id, then PIN."""

    pin_code: str = Field(min_length=4, max_length=10)
    phone: str | None = None
    student_id: int | None = None
    # [F003][S002] Optional for older clients; current picker binds redemption to one package.
    course_id: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def exactly_one_identity(self) -> "CheckinInput":
        phone_ok = self.phone is not None and str(self.phone).strip() != ""
        sid_ok = self.student_id is not None
        if phone_ok == sid_ok:
            raise ValueError("Provide exactly one of phone or student_id")
        return self


class MasterSessionCheckinInput(BaseModel):
    """[F003][S010] Bind Master proxy attendance to the displayed Hong Kong date."""

    session_date: date


class ManualLessonRedeemInput(BaseModel):
    """Staff-only ledger redeem that intentionally bypasses same-day QR attendance duplicate guards."""

    lessons: int = Field(default=1, ge=1, le=30)
    reason: str = Field(default="admin_manual_redeem", min_length=1, max_length=160)
    remarks: str | None = Field(default=None, max_length=255)


class LedgerAdjustInput(BaseModel):
    """[F007][S002] Admin correction when payment + course open double-credited the ledger."""

    delta_lessons: float = Field(..., ge=-100, le=100)
    reason: str = Field(default="admin_ledger_adjust", min_length=1, max_length=160)
    remarks: str | None = Field(default=None, max_length=255)


class FaceIdCheckinInput(BaseModel):
    face_id_external: str


class StudentOut(BaseModel):
    id: int
    full_name: str
    hkid: str | None = None
    phone: str
    email: str | None
    date_of_birth: date | None = None
    used_mobile_number: str | None = None
    emergency_contact_name: str | None = None
    emergency_contact_phone: str | None = None
    health_notes: str | None = None
    disclaimer_accepted: bool = False
    photo_path: str | None = None
    signature_image_url: str | None = None
    lesson_balance: float = Field(description="由 zomate_fs_lesson_ledger 加總（0.5 步進）；ORM Student 無此欄。")
    face_id_external: str | None
    created_at: datetime

    class Config:
        from_attributes = True


class LoginInput(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=64)


class LoginSession(BaseModel):
    token: str
    username: str
    role: str
    access_role: str = "CLERK"
    is_master_admin: bool = False
    permissions: list[str] = Field(default_factory=list)
    # [F007][S004] Workspace controls are advertised only for explicitly linked master accounts.
    available_workspaces: list[str] = Field(default_factory=list)
    workspace: str | None = None


class WorkspaceSwitchInput(BaseModel):
    """[F007][S004] Only two server-validated destinations are accepted."""
    workspace: Literal["master", "coach"]


class PasswordChangeInput(BaseModel):
    """[F007][S004] Self-service password update requires the current secret."""
    current_password: str = Field(min_length=1, max_length=64)
    new_password: str = Field(min_length=12, max_length=64)


class AccessRightsMatrixOut(BaseModel):
    rows: list[dict]
    role_labels: dict[str, str]


class SystemUserOut(BaseModel):
    id: int
    username: str
    role: str
    access_role: str
    is_master_admin: bool
    is_active: bool
    coach_id: int | None = None
    permissions: list[str] = Field(default_factory=list)
    uses_custom_permissions: bool = False
    created_at: datetime


class SystemUserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=6, max_length=64)
    role: Literal["CLERK", "COACH", "MASTER_ADMIN"] = "CLERK"
    coach_id: int | None = Field(default=None, ge=1)
    permissions: list[str] | None = None


class SystemUserUpdate(BaseModel):
    password: str | None = Field(default=None, min_length=6, max_length=64)
    role: Literal["CLERK", "COACH", "MASTER_ADMIN"] | None = None
    is_active: bool | None = None
    coach_id: int | None = Field(default=None, ge=1)
    permissions: list[str] | None = None
    reset_permissions: bool = False


class BranchOut(BaseModel):
    id: int
    name: str
    address: str
    code: str
    business_start_time: str = "09:00"
    business_end_time: str = "22:00"
    remarks: str | None = None
    active: bool = True
    created_at: datetime

    class Config:
        from_attributes = True


class BranchCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    address: str = Field(min_length=1, max_length=255)
    code: str | None = Field(default=None, max_length=32)
    business_start_time: str = Field(default="09:00", pattern=r"^\d{2}:\d{2}$")
    business_end_time: str = Field(default="22:00", pattern=r"^\d{2}:\d{2}$")
    remarks: str | None = None


class BranchUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    address: str | None = Field(default=None, min_length=1, max_length=255)
    code: str | None = Field(default=None, min_length=1, max_length=32)
    business_start_time: str | None = Field(default=None, pattern=r"^\d{2}:\d{2}$")
    business_end_time: str | None = Field(default=None, pattern=r"^\d{2}:\d{2}$")
    remarks: str | None = None
    active: bool | None = None


class CoachEnrolledStudentOut(BaseModel):
    """學員透過至少一個 ``CourseEnrollment`` 報讀該教練名下課程。"""

    id: int
    full_name: str
    phone: str


class CoachOut(BaseModel):
    id: int
    full_name: str
    phone: str
    specialty: str | None = None
    active: bool = True
    branch_id: int | None
    branch_name: str | None = None
    hire_date: date | None = None
    login_username: str | None = None
    created_at: datetime
    enrolled_students: list[CoachEnrolledStudentOut] = Field(default_factory=list)
    skill_category_ids: list[int] = Field(default_factory=list)

    class Config:
        from_attributes = True


class CoachSkillsUpdate(BaseModel):
    """[F011][S002] Admin assigns course categories a coach may teach."""

    course_category_ids: list[int] = Field(default_factory=list)


class CoachCreate(BaseModel):
    full_name: str = Field(min_length=1, max_length=120)
    phone: str = Field(min_length=6, max_length=30)
    specialty: str | None = Field(default=None, max_length=160)
    branch_id: int | None = None
    hire_date: date | None = Field(default=None, description="入職日期；省略則為伺服器今日（UTC 日期）")
    login_username: str | None = Field(default=None, min_length=3, max_length=120)
    password: str | None = Field(default=None, min_length=6, max_length=64)


class CoachUpdate(BaseModel):
    """Partial update — omit fields you do not want to change."""

    full_name: str | None = Field(default=None, min_length=1, max_length=120)
    phone: str | None = Field(default=None, min_length=6, max_length=30)
    specialty: str | None = Field(default=None, max_length=160)
    active: bool | None = None
    branch_id: int | None = None
    hire_date: date | None = None
    login_username: str | None = Field(default=None, min_length=3, max_length=120)
    password: str | None = Field(default=None, min_length=6, max_length=64)


class CourseCreate(BaseModel):
    """[F002][S003] Register/open a course package — total_lessons + optional lessons_already_taken."""

    title: str = Field(min_length=1, max_length=200)
    branch_id: int
    coach_id: int
    scheduled_start: datetime
    scheduled_end: datetime
    student_ids: list[int] = Field(default_factory=list)
    # Calendar start for the series — defaults to scheduled_start.date() if omitted.
    course_start_date: date | None = None
    lesson_weekdays: list[int] = Field(default_factory=lambda: [0])
    # [F002][S003] Coach/staff may set any package size when registering a course for a student.
    total_lessons: int = Field(default=10, ge=1, le=999)
    # [F002][S003] Lessons already taken before this package was entered into the system.
    lessons_already_taken: int = Field(default=0, ge=0, le=998)
    # [F002][S003] Explicit registration-only attendance, dated by the HK server clock.
    first_lesson_completed_today: bool = False
    # [F002][S003] >1 → one PIN per installment tranche (2, 3 or 5 periods in the UI).
    total_installments: int = Field(default=1, ge=1, le=5)
    # Optional HKD split per installment (length must match total_installments when set).
    installment_amounts: list[float] | None = None
    # Optional: staff records a verbally agreed first session time — logged to coach WhatsApp.
    student_first_session_at: datetime | None = None
    coach_schedule_note: str | None = Field(default=None, max_length=500)
    # [F002][S001] Link checkout only after the new course and PIN exist.
    whatsapp_reminder_opt_in: bool = False
    payment_renewal_id: int | None = Field(default=None, ge=1)
    payment_total_amount: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    payment_received: bool = False
    # [F002][S003] Reg-course / staff checkout — links category ledger + 一對二 duo bind.
    course_category_id: int | None = Field(default=None, ge=1)
    partner_phone: str | None = Field(default=None, max_length=32)

    @model_validator(mode="after")
    def validate_weekdays(self) -> "CourseCreate":
        """[F002][S001] Course forms require consent and a single linked checkout owner."""
        if not self.whatsapp_reminder_opt_in:
            raise ValueError("請同意接收 WhatsApp 提醒。")
        if self.payment_renewal_id is not None and (len(self.student_ids) != 1 or self.payment_total_amount is None):
            raise ValueError("Linked payment requires one student and the course total amount.")
        u = sorted(set(self.lesson_weekdays))
        if not u:
            raise ValueError("lesson_weekdays must include at least one day (Mon–Sun).")
        if len(u) > 3:
            raise ValueError("At most 3 weekdays may be selected.")
        if any(d < 0 or d > 6 for d in u):
            raise ValueError("weekday must be between 0 (Mon) and 6 (Sun).")
        object.__setattr__(self, "lesson_weekdays", u)
        return self

    @model_validator(mode="after")
    def validate_installments_vs_lessons(self) -> "CourseCreate":
        """[F002][S003] Accept zero installments while enforcing finite amounts and the agreed total."""
        if self.total_installments > self.total_lessons:
            raise ValueError("total_installments cannot exceed total_lessons.")
        if self.lessons_already_taken > self.total_lessons:
            raise ValueError("lessons_already_taken cannot exceed total_lessons.")
        if self.first_lesson_completed_today and self.lessons_already_taken:
            raise ValueError("今日首堂簽到不可同時填寫舊 package 已上堂數，請填 0。")
        if self.first_lesson_completed_today and self.scheduled_end <= self.scheduled_start:
            raise ValueError("首堂時長必須大於 0。")
        if self.installment_amounts is not None:
            if len(self.installment_amounts) != self.total_installments:
                raise ValueError("installment_amounts length must match total_installments.")
            if any(not math.isfinite(a) or a < 0 for a in self.installment_amounts):
                raise ValueError("installment_amounts must be finite and non-negative.")
            total = math.fsum(self.installment_amounts)
            if total <= 0:
                raise ValueError("installment_amounts total must be positive.")
            if self.payment_total_amount is not None and abs(total - self.payment_total_amount) >= 0.01:
                raise ValueError("installment_amounts must add up to payment_total_amount.")
        return self


class CourseReschedule(BaseModel):
    scheduled_start: datetime
    scheduled_end: datetime


class CoachScheduleConfirm(BaseModel):
    """[F003][S001] Coach assigns 0.5–2 hour slot on a calendar day for one enrollment."""

    coach_id: int | None = None
    booking_remark: str = Field(default="", max_length=2000)
    enrollment_id: int = Field(ge=1)
    day: date
    # [F003][S003] Full-day scheduling (00:00–24:00), not limited to 09–18.
    start_hour: int = Field(ge=0, le=23)
    start_minute: int = Field(default=0, ge=0, le=45)
    duration_hours: float = Field(ge=0.5, le=2)

    @model_validator(mode="after")
    def validate_slot_within_business_hours(self) -> "CoachScheduleConfirm":
        allowed = {0.5, 1.0, 1.5, 2.0}
        if self.duration_hours not in allowed:
            raise ValueError("duration_hours must be 0.5, 1, 1.5, or 2.")
        if self.start_minute not in {0, 15, 30, 45}:
            raise ValueError("start_minute must be 0, 15, 30, or 45.")
        if self.start_hour + self.start_minute / 60.0 + self.duration_hours > 24:
            raise ValueError("Time slot must end by midnight (24:00).")
        return self


class CoachSignatureUpdate(BaseModel):
    digital_signature: str = Field(min_length=1, max_length=12_000_000)


class CoachMeOut(BaseModel):
    id: int
    full_name: str
    phone: str
    branch_id: int | None = None
    branch_name: str | None = None


class CoachPendingStudentOut(BaseModel):
    enrollment_id: int
    course_id: int
    student_id: int
    student_name: str
    student_phone: str
    course_title: str
    branch_name: str
    total_lessons: int
    placeholder_start: datetime


class CoachStudentPaymentOut(BaseModel):
    """[F004][S002] Coach payments tab row — unpaid_installment_nos drives 第N期 upload buttons."""

    student_id: int
    student_name: str
    student_phone: str
    course_id: int
    course_title: str
    payment_status: str
    installment_status: str
    is_installment: bool = False
    amount_paid: float | None = None
    amount_total: float | None = None
    # [F004][S002] Separate uncollected money from uploaded evidence awaiting approval.
    amount_outstanding: float | None = None
    amount_to_collect: float | None = None
    amount_pending_confirmation: float | None = None
    next_installment_no: int | None = None
    next_reminder_lesson: int | None = None
    # [F004][S002] All unpaid tranche numbers so coach UI can offer 第2／第3期 upload buttons.
    unpaid_installment_nos: list[int] = Field(default_factory=list)
    # [F004][S002] Category installment plan row (course_id=0) — proof uploads await Admin confirm.
    installment_plan_id: int | None = None
    installment_source: str = "course"
    pending_installment_nos: list[int] = Field(default_factory=list)
    signature_image_url: str | None = None
    receipt_available: bool = False


class CoachInstallmentPeriodOut(BaseModel):
    """[F003][S005] One installment period's lesson range — when that tranche of lessons is due."""

    installment_no: int
    lesson_from: int
    lesson_to: int
    paid: bool
    reminder_lesson: int | None = None


class CoachStudentCategoryOut(BaseModel):
    """[F003][S005] Category ledger import, distinct from schedulable courses."""

    id: int
    category_name: str
    total_lessons: int
    lessons_already_taken: int
    remaining_from_paper: int
    # [F003][S007] Set once the paper ledger has been converted to a schedulable course.
    scheduled_enrollment_id: int | None = None
    scheduled_once: bool = False


class CoachStudentPackageOut(BaseModel):
    """[F003][S005] One course package (= one enrollment) on the coach roster row."""

    enrollment_id: int
    course_title: str
    branch_name: str | None = None
    branch_code: str | None = None
    total_lessons: int
    used_lessons: float
    remaining_lessons: float
    coach_time_confirmed: bool
    payment_status: str
    installment_status: str
    installment_periods: list[CoachInstallmentPeriodOut] = []
    next_installment_no: int | None = None
    next_reminder_lesson: int | None = None
    # [F003][S007] Paper lessons imported into this schedulable legacy package.
    legacy_prior_lessons: int = 0
    amount_total: float | None = None
    amount_paid: float | None = None


class CoachStudentBriefOut(BaseModel):
    """[F003][S005] Coach roster — students assigned via course enrollments."""

    student_id: int
    full_name: str
    phone: str
    lesson_balance: float
    lesson_credits_available: float = Field(
        description="Ledger minus credits committed to future scheduled slots.",
    )
    allowed_duration_hours: list[float] = Field(
        default_factory=list,
        description="Durations (0.5–2h) affordable with lesson_credits_available.",
    )
    enrollment_count: int
    pending_schedule: bool
    packages: list[CoachStudentPackageOut] = []
    # [F003][S005] Imported paper ledgers are shown on the roster too, not only in the dossier.
    category_packages: list[CoachStudentCategoryOut] = []


class CoachStudentEnrollmentOut(BaseModel):
    enrollment_id: int
    course_title: str
    branch_id: int | None = None
    branch_name: str | None = None
    branch_code: str | None = None
    scheduled_start: datetime
    scheduled_end: datetime
    total_lessons: int
    coach_time_confirmed: bool
    payment_status: str
    installment_status: str
    next_installment_no: int | None = None
    next_reminder_lesson: int | None = None
    installment_periods: list[CoachInstallmentPeriodOut] = []
    # [F003][S007] Paper lessons already taken before this legacy package was scheduled.
    legacy_prior_lessons: int = 0
    # [F003][S007] When set, coach 揀 Package must not also list the matching paper ledger.
    legacy_category_enrollment_id: int | None = None
    amount_total: float | None = None
    amount_paid: float | None = None
    payment_records: list[dict] = []
    # [F003][S005] Detail preserves history while booking only permits positive package credits.
    remaining_lessons: float = 0
    receipt_available: bool = False


class CoachStudentCheckinOut(BaseModel):
    id: int
    channel: str
    remarks: str | None
    created_at: datetime


class CoachStudentReceiptOut(BaseModel):
    """[F003][S005] Uploaded receipt/proof file — Q4.2 lets coaches view what they uploaded."""

    id: int
    source: str
    amount: float | None = None
    payment_method: str | None = None
    note: str | None = None
    file_url: str
    created_at: datetime


class CoachStudentAttendanceOut(BaseModel):
    id: int
    course_id: int | None
    course_title: str | None
    session_calendar_date: date
    attended_at: datetime


class CoachStudentRecordOut(BaseModel):
    """[F003][S005] Full student dossier for coach portal."""

    student_id: int
    full_name: str
    phone: str
    lesson_balance: float
    lesson_credits_available: float = Field(
        description="Ledger minus credits committed to future scheduled slots.",
    )
    allowed_duration_hours: list[float] = Field(default_factory=list)
    date_of_birth: date | None = None
    # [F008][S005] Read-only onboarding basics on the coach-owned student dossier.
    hkid: str | None = None
    email: str | None = None
    chinese_name: str | None = None
    nickname: str | None = None
    gender: str | None = None
    health_notes: str | None = None
    emergency_contact_name: str | None = None
    emergency_contact_relationship: str | None = None
    emergency_contact_phone: str | None = None
    enrollments: list[CoachStudentEnrollmentOut]
    category_enrollments: list[CoachStudentCategoryOut] = []
    checkins: list[CoachStudentCheckinOut]
    attendance: list[CoachStudentAttendanceOut]
    receipts: list[CoachStudentReceiptOut] = []


class CoachRemindPaymentBody(BaseModel):
    """[F003][S006] Coach-triggered installment / balance payment reminder."""

    course_id: int = Field(ge=1)
    coach_id: int | None = None


class CoachRemindPaymentOut(BaseModel):
    ok: bool
    message: str
    wa_link: str
    logged: bool


class CoachStudentFollowUpOut(BaseModel):
    """[F003][S008] Admin coach student follow-up grid row."""

    student_id: int
    full_name: str
    phone: str
    courses: str
    attendance_status: str
    next_lesson: str
    payment_reminder: str | None = None


class CoachBookSession(BaseModel):
    """[F003][S007] Coach books or reschedules 0.5–2h session; server rejects slot conflicts."""

    coach_id: int | None = None
    booking_remark: str = Field(default="", max_length=2000)
    enrollment_id: int = Field(ge=1)
    day: date
    # [F003][S003] Full-day scheduling (00:00–24:00), not limited to 09–18.
    start_hour: int = Field(ge=0, le=23)
    start_minute: int = Field(default=0, ge=0, le=45)
    duration_hours: float = Field(ge=0.5, le=2)

    @model_validator(mode="after")
    def validate_slot_within_business_hours(self) -> "CoachBookSession":
        allowed = {0.5, 1.0, 1.5, 2.0}
        if self.duration_hours not in allowed:
            raise ValueError("duration_hours must be 0.5, 1, 1.5, or 2.")
        if self.start_minute not in {0, 15, 30, 45}:
            raise ValueError("start_minute must be 0, 15, 30, or 45.")
        if self.start_hour + self.start_minute / 60.0 + self.duration_hours > 24:
            raise ValueError("Time slot must end by midnight (24:00).")
        return self


class CoachCategoryBooking(BaseModel):
    """[F003][S007] Schedule the remaining paper lessons of one imported category ledger."""

    coach_id: int | None = None
    booking_remark: str = Field(default="", max_length=2000)
    category_enrollment_id: int = Field(ge=1)
    day: date
    start_hour: int = Field(ge=0, le=23)
    start_minute: int = Field(default=0, ge=0, le=45)
    duration_hours: float = Field(ge=0.5, le=2)

    @model_validator(mode="after")
    def validate_slot_within_business_hours(self) -> "CoachCategoryBooking":
        allowed = {0.5, 1.0, 1.5, 2.0}
        if self.duration_hours not in allowed:
            raise ValueError("duration_hours must be 0.5, 1, 1.5, or 2.")
        if self.start_minute not in {0, 15, 30, 45}:
            raise ValueError("start_minute must be 0, 15, 30, or 45.")
        if self.start_hour + self.start_minute / 60.0 + self.duration_hours > 24:
            raise ValueError("Time slot must end by midnight (24:00).")
        return self


class CourseAssignCoach(BaseModel):
    """Reassign a course series to another coach (staff)."""

    coach_id: int = Field(ge=1)


class CourseAssignBranch(BaseModel):
    """[F009][S004] Admin reassigns enrollment branch (分店)."""

    branch_id: int = Field(ge=1)


class InstallmentSegmentPinOut(BaseModel):
    installment_no: int = Field(ge=1)
    lesson_from: int = Field(ge=1)
    lesson_to: int = Field(ge=1)
    # [F003][S002] Later installment PINs remain unissued until Admin confirms payment.
    pin: str = Field(default="", max_length=8)
    paid: bool = True
    reminder_lesson: int | None = Field(default=None, ge=1)
    amount_hkd: float | None = Field(default=None, ge=0)


class CourseInstallmentMarkPaid(BaseModel):
    """Staff marks one scheduled-package installment segment as collected — unlocks that tranche PIN for check-in."""

    student_id: int = Field(ge=1)
    # [F002][S003] Category / old-package plans may have up to 12 periods.
    installment_no: int = Field(ge=1, le=12)
    # [F004][S002] Optional one-time historical lesson debit on the first confirmation.
    deduct_lessons: float = Field(default=0, ge=0, le=999, multiple_of=0.5, allow_inf_nan=False)


class CourseLessonCountsUpdate(BaseModel):
    """[F004][S002] Absolute attended credits; real check-ins are immutable."""

    model_config = {"extra": "forbid"}
    attended_lessons: float = Field(ge=0, le=999, multiple_of=0.5, strict=True)
    total_lessons: int | None = Field(default=None, ge=1, le=999, strict=True)
    reason: str | None = Field(default=None, max_length=255)


class CourseAttendanceDateUpdate(BaseModel):
    """[F003][S005] Master supplies an actual date for a manually entered attendance row."""

    model_config = {"extra": "forbid"}
    session_date: date
    reason: str = Field(min_length=1, max_length=255)


class CourseInstallmentReminderUpdate(BaseModel):
    """[F003][S003] Staff adjusts the lesson number that triggers a WhatsApp installment reminder."""

    student_id: int = Field(ge=1)
    installment_no: int = Field(ge=1, le=12)
    reminder_lesson: int = Field(ge=1, le=999)


class CourseInstallmentNoUpload(BaseModel):
    """[F004][S002] Admin ticks 「唔需要上傳文件」 for one course installment period."""

    student_id: int = Field(ge=1)
    installment_no: int = Field(ge=1, le=12)
    no_upload: bool = True


class CategoryInstallmentNoDocument(BaseModel):
    """[F004][S002] Admin ticks 「唔需要上傳文件」 for one category installment period."""

    no_document_required: bool = True


class CategoryInstallmentConfirm(BaseModel):
    """[F004][S002] Admin confirms a coach-uploaded category installment proof."""

    amount: float | None = Field(default=None, ge=0)
    deduct_lessons: float = Field(default=0, ge=0, le=999, multiple_of=0.5, allow_inf_nan=False)


class CategoryInstallmentAmountUpdate(BaseModel):
    """[F004][S002] Admin sets / corrects the HKD amount on one category installment period."""

    amount: float = Field(gt=0, le=9999999999, allow_inf_nan=False)


class CourseEnrollmentOut(BaseModel):
    student_id: int
    student_name: str
    student_phone: str
    checkin_pin: str
    installment_segments: list[InstallmentSegmentPinOut] = Field(default_factory=list)

    class Config:
        from_attributes = True


class CourseOut(BaseModel):
    # [F005][S003] Return the same client-approved preview that was dispatched after checkout.
    payment_whatsapp: dict | None = None
    id: int
    title: str
    branch_id: int
    branch_name: str
    branch_address: str
    coach_id: int
    coach_name: str
    scheduled_start: datetime
    scheduled_end: datetime
    created_at: datetime
    total_lessons: int = 1
    lesson_weekdays: list[int] = Field(default_factory=lambda: [0])
    series_start_date: date | None = None
    series_end_date: date | None = None
    coach_time_confirmed: bool = True
    enrollments: list[CourseEnrollmentOut] = Field(default_factory=list)


class CoachEnrollmentCancelBody(BaseModel):
    """[F003][S009] Coach soft-cancels an assigned enrollment."""

    coach_id: int | None = None


class CoachSessionCancelBody(BaseModel):
    """[F003][S009] Cancel exactly one lesson date while preserving the enrollment and other lessons."""

    coach_id: int | None = None
    reason: str | None = Field(default=None, max_length=255)


class CoachSessionRescheduleBody(BaseModel):
    """[F003][S009] Move exactly one lesson; staff may pick same-day/soon slots; 24h change notice still applies to the current lesson."""

    coach_id: int | None = None
    scheduled_start: datetime
    scheduled_end: datetime
    reason: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def validate_interval(self) -> "CoachSessionRescheduleBody":
        if self.scheduled_end <= self.scheduled_start:
            raise ValueError("scheduled_end must be after scheduled_start.")
        duration = (self.scheduled_end - self.scheduled_start).total_seconds() / 3600
        if duration not in {0.5, 1.0, 1.5, 2.0}:
            raise ValueError("Session duration must be 0.5, 1, 1.5, or 2 hours.")
        if self.scheduled_start.minute not in {0, 15, 30, 45}:
            raise ValueError("Session start must use a 15-minute interval.")
        # [F003][S003] Match CoachBookSession — full-day slots (00:00–24:00), not legacy 09–19.
        start_frac = self.scheduled_start.hour + self.scheduled_start.minute / 60.0
        if start_frac + duration > 24:
            raise ValueError("Time slot must end by midnight (24:00).")
        return self


class BookingRemarkInput(BaseModel):
    """[F008][S006] Empty text intentionally clears a booking note."""
    coach_id: int | None = None
    booking_remark: str = Field(max_length=2000)


class CoachSessionOut(BaseModel):
    branch_code: str | None = None
    booking_remark: str = ""
    """[F008][S002] One coach session row (student + date + category)."""

    enrollment_id: int
    student_id: int
    student_name: str
    student_phone: str
    coach_id: int | None = None
    coach_name: str | None = None
    category_id: int | None = None
    category_name: str
    session_date: str
    start_time: str
    end_time: str
    branch_id: int | None = None
    branch_name: str
    checkin_pin: str
    coach_time_confirmed: bool
    attendance_status: str
    course_title: str
    lesson_no: int | None = None
    total_lessons: int | None = None
    # [F008][S005] Live package balance; fractional lesson credits remain intact.
    remaining_lessons: float | None = None
    original_session_date: str | None = None
    session_override: Literal["rescheduled"] | None = None


class CoachAttendanceReportRowOut(BaseModel):
    """[F008][S004] Monthly coach attendance rollup by course type."""

    course_type: str
    students: str
    session_dates: str


class CoachAttendanceReportOut(BaseModel):
    """[F008][S004] Month-scoped coach attendance dashboard payload."""

    month: str
    from_date: date
    to_date: date
    rows: list[CoachAttendanceReportRowOut] = Field(default_factory=list)


class CoachAttendanceLedgerRowOut(BaseModel):
    """[F008][S005] One coached session row for attendance ledger table."""

    branch_id: int | None = None
    branch_name: str
    coach_id: int
    coach_name: str
    coach_username: str | None = None
    student_id: int | None = None
    student_name: str = ""
    student_phone: str = ""
    session_date: str
    check_in_time: str
    check_out_time: str
    lessons_hours: str
    course_type: str
    status: str
    remarks: str = ""


class CoachAttendanceLedgerPackageOut(BaseModel):
    """[F008][S005] One coached package with its lesson counts."""

    enrollment_id: int
    student_name: str
    course_title: str
    branch_name: str | None = None
    total_lessons: int
    used_lessons: float
    remaining_lessons: float


class CoachAttendanceLedgerSummaryOut(BaseModel):
    """[F008][S005] 本月 + 累計簽到 counters for the attendance page."""

    month_checkins: int = 0
    cumulative_checkins: int = 0
    month_lessons: int = 0


class CoachAttendanceLedgerOut(BaseModel):
    """[F008][S005] Filterable coach attendance ledger for admin / coach UI."""

    month: str
    from_date: date
    to_date: date
    rows: list[CoachAttendanceLedgerRowOut] = Field(default_factory=list)
    summary: CoachAttendanceLedgerSummaryOut = Field(default_factory=CoachAttendanceLedgerSummaryOut)
    packages: list[CoachAttendanceLedgerPackageOut] = Field(default_factory=list)


class CourseCategoryCreate(BaseModel):
    """[F011][S001] Name-only admin input automatically configures paired notation."""
    name: str = Field(min_length=1, max_length=160)
    course_ratio: Literal["1:1", "1:2"] | None = None


class StudentCategoryEnrollmentCreate(BaseModel):
    course_category_id: int
    # [F004][S002] Legacy PIN shell / WhatsApp 待教練安排 — staff picks responsible coach.
    coach_id: int = Field(ge=1)
    total_lessons: int = Field(ge=1, le=999)
    # Admin may split a paper package into any number of periods (bounded by total lessons).
    total_installments: int = Field(default=3, ge=1, le=999)
    # [F002][S003] Lessons already taken before the paper package was entered here.
    lessons_already_taken: int = Field(default=0, ge=0, le=998)
    # [F002][S003] Required when course category is 新／續會 一對二 (companion B).
    partner_phone: str | None = Field(default=None, max_length=30)

    @model_validator(mode="after")
    def validate_prior_lessons(self) -> "StudentCategoryEnrollmentCreate":
        if self.lessons_already_taken > self.total_lessons:
            raise ValueError("lessons_already_taken cannot exceed total_lessons.")
        if self.total_installments > self.total_lessons:
            raise ValueError("total_installments cannot exceed total_lessons.")
        return self


class CoachTrialGrantBody(BaseModel):
    coach_id: int | None = None
    branch_id: int | None = None
    class_date: date | None = None


class WhatsAppTemplateOut(BaseModel):
    """[F005][S003] Admin WhatsApp template row."""

    key: str
    audience: str
    title: str
    body: str
    updated_at: datetime | None = None

    class Config:
        from_attributes = True


class WhatsAppTemplateUpdate(BaseModel):
    """[F005][S003] Update template body (placeholders preserved)."""

    body: str = Field(min_length=1)


class PaymentNotificationSendBody(BaseModel):
    """[F005][S003] Staff triggers payment reminder WhatsApp logs for student + coach."""

    course_enrollment_id: int | None = Field(default=None, ge=1)
    # Category plans can have any period count, so this is not capped at the course max of 5.
    installment_no: int | None = Field(default=None, ge=1, le=999)
    installment_plan_id: int | None = Field(default=None, ge=1)
    receipt_confirmed: bool = True
    notify_coach: bool = True
    amount: float | None = Field(default=None, ge=0)


class WhatsAppStatusOut(BaseModel):
    """[F005][S003] WhatsApp Business API configuration snapshot (no secrets)."""

    enabled: bool
    configured: bool
    phone_number_id_set: bool
    access_token_set: bool
    business_account_id_set: bool
    app_id_set: bool
    default_language: str
    template_map_keys: list[str]


class WhatsAppAnalyticsOut(BaseModel):
    """[F005][S003] Basic WhatsApp log analytics for admin dashboard."""

    total_logs: int
    logs_today: int
    logs_last_7_days: int
    unique_recipients: int
    templates_count: int
    last_sent_at: datetime | None = None
    enabled: bool
    configured: bool
    template_map_keys: list[str]


class WhatsAppTestSendBody(BaseModel):
    """[F005][S003] Admin test send using a Meta-approved template name."""

    phone: str = Field(min_length=8, max_length=30)
    template_name: str = Field(min_length=1, max_length=128)
    language_code: str = Field(default="zh_HK", min_length=2, max_length=16)
    body_parameters: list[str] = Field(default_factory=list)


class CoachPersonalBlockCreate(BaseModel):
    """[F003][S003] Coach private calendar block（其他事項）or 新學生試堂.

    Same-day timed: day + start_hour/minute + duration_hours (legacy).
    Cross-day / 跨日: set end_day (and end_hour/minute), or all_day=True.
    """

    day: date
    start_hour: int = Field(default=0, ge=0, le=23)
    start_minute: int = Field(default=0, ge=0, le=59)
    duration_hours: float | None = Field(default=1.0, ge=0.5, le=8.0)
    end_day: date | None = None
    end_hour: int | None = Field(default=None, ge=0, le=23)
    end_minute: int | None = Field(default=None, ge=0, le=59)
    all_day: bool = False
    title: str = Field(default="其他事項", min_length=1, max_length=200)
    notes: str | None = Field(default=None, max_length=500)
    kind: Literal["personal", "trial"] = "personal"
    # [F003][S003] Named palette prevents arbitrary CSS; trials always render red.
    color: Literal["slate", "blue", "green", "purple", "orange", "pink", "red"] = "slate"
    student_phone: str | None = Field(default=None, max_length=30)
    coach_id: int | None = None


class CoachPersonalBlockOut(BaseModel):
    # [F003][S003] Persist per-event colour across devices and calendar views.
    color: str = "slate"
    id: int
    coach_id: int
    title: str
    notes: str | None = None
    kind: str = "personal"
    student_phone: str | None = None
    start_at: datetime
    end_at: datetime
    all_day: bool = False
    created_at: datetime

    class Config:
        from_attributes = True


class PaymentRecordUpdate(BaseModel):
    """[F004][S002] Scoped Admin corrections; payment confirmation is a separate action."""
    model_config = {"extra": "forbid"}
    amount: float | None = Field(default=None, ge=0, le=9999999999, allow_inf_nan=False)
    payment_method: str | None = Field(default=None, max_length=80)
    note: str | None = Field(default=None, max_length=2000)
    created_at: datetime | None = None
    due_date: date | None = None
    #: [F004][S002] SW / TST on 付款詳情 — persists to renewal / course / student home branch.
    branch_id: int | None = Field(default=None, ge=1)
