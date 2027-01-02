"""[F007][S001]
Feature: Backend platform (FastAPI & PostgreSQL)
Step: (see Logic)
Logic: FastAPI monolith: lifespan, CORS, REST plus WebSocket; domains F001 through F005.
"""

import asyncio
import base64
import calendar
import csv
import io
import json
import hashlib
import hmac
import os
import re
import secrets
import zipfile
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, time, timezone
from pathlib import Path
from time import perf_counter
from typing import Literal
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from sqlalchemy import and_, distinct, func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen.canvas import Canvas
import qrcode

from .config import settings
from .models import WhatsAppDispatch
from .whatsapp_retry import retry_log
from .course_payment_state import course_payment_state, record_course_payment
from .coach_package_facts import package_money_facts, legacy_package_facts
from .database import Base, db_session, engine, get_db
from .excel_csv_compat import (
    excel_csv_text,
    FUNG_PAYMENT_HEADERS,
    FUNG_STUDENT_HEADERS,
    csv_cell,
    fix_fung_student_csv_headers,
    format_emergency_contact,
    gender_label_zh,
    is_fung_payment_headers,
    is_fung_student_headers,
    looks_like_payment_headers,
    looks_like_student_headers,
    normalize_gender,
    parse_amount,
    parse_emergency_contact,
    parse_flexible_date,
    parse_installment_label,
    phone_display_member_code,
    upload_bytes_to_csv_text,
)
from .health_app import liveness_payload
from .installments import build_installment_ledger, summarize_installments
from .keepalive import keepalive_loop
from .logutil import configure_logging, instance_id, log_event
from .register_public import router as register_public_router
from .timezone import HK, hk_calendar_date, now_hk, utc_to_hk_iso
from .models import (
    ActivityLog,
    AppUser,
    Attendance,
    AuditLog,
    AuthSession,
    WorkspaceAudit,
    Branch,
    CategoryEnrollment,
    CheckinLog,
    Coach,
    CoachPersonalBlock,
    CoachSkill,
    CourseCategory,
    CourseEnrollment,
    CourseSessionOverride,
    DeletedRecord,
    Expense,
    InstallmentPayment,
    InstallmentPlan,
    LessonLedgerEntry,
    Package,
    Receipt,
    RenewalRecord,
    Student,
    StudentPhoto,
    WhatsAppLog,
    WhatsAppMessageTemplate,
)
from .schemas import (
    MasterSessionCheckinInput,
    BranchCreate,
    BranchUpdate,
    BranchOut,
    CheckinInput,
    CoachCreate,
    CoachEnrolledStudentOut,
    CoachInstallmentPeriodOut,
    CoachMeOut,
    CoachOut,
    CoachSkillsUpdate,
    CoachPendingStudentOut,
    CoachScheduleConfirm,
    CoachSignatureUpdate,
    CoachStudentPaymentOut,
    CoachStudentBriefOut,
    CoachStudentPackageOut,
    CoachStudentRecordOut,
    CoachStudentEnrollmentOut,
    CoachStudentCategoryOut,
    CoachStudentCheckinOut,
    CoachStudentReceiptOut,
    CoachStudentAttendanceOut,
    CoachStudentFollowUpOut,
    CoachRemindPaymentBody,
    CoachRemindPaymentOut,
    CoachSessionOut,
    CoachAttendanceReportOut,
    CoachAttendanceLedgerOut,
    CoachAttendanceLedgerPackageOut,
    CoachAttendanceLedgerRowOut,
    CoachAttendanceLedgerSummaryOut,
    CoachAttendanceReportRowOut,
    CoachBookSession,
    CoachCategoryBooking,
    CoachEnrollmentCancelBody,
    CoachPersonalBlockCreate,
    CoachPersonalBlockOut,
    CoachSessionCancelBody,
    CoachSessionRescheduleBody,
    CoachTrialGrantBody,
    CoachUpdate,
    CategoryInstallmentConfirm,
    CategoryInstallmentAmountUpdate,
    CategoryInstallmentNoDocument,
    CourseCategoryCreate,
    CourseCategoryAdminUpdate,
    CourseAssignBranch,
    CourseAssignCoach,
    CourseCreate,
    CourseInstallmentReminderUpdate,
    CourseInstallmentMarkPaid,
    CourseLessonCountsUpdate,
    CourseAttendanceDateUpdate,
    CourseInstallmentNoUpload,
    CourseOut,
    CourseReschedule,
    FaceIdCheckinInput,
    AccessRightsMatrixOut,
    SystemUserCreate,
    SystemUserOut,
    SystemUserUpdate,
    ManualLessonRedeemInput,
    LedgerAdjustInput,
    LoginInput,
    WorkspaceSwitchInput,
    PasswordChangeInput,
    BookingRemarkInput,
    LoginSession,
    ExpenseCreate,
    MemberCreate,
    MemberProspectDupCheck,
    MemberUpdate,
    PackageOut,
    ParqQuestionsIn,
    RenewalCreate,
    StudentCategoryEnrollmentCreate,
    StudentOnboardCreate,
    StudentOut,
    StudentRegisterV1,
    TrialClassCreate,
    PaymentNotificationSendBody,
    PaymentRecordUpdate,
    WhatsAppTemplateOut,
    WhatsAppTemplateUpdate,
    WhatsAppAnalyticsOut,
    WhatsAppStatusOut,
    WhatsAppTestSendBody,
    TrialPurchaseInput,
)
from .access_rights import (
    MASTER_ADMIN_USERNAMES,
    access_matrix_rows,
    effective_permissions_for_user,
    is_master_admin,
    normalize_access_role,
    permissions_for_role,
    sanitize_custom_permissions,
)
from .medical_clearance import (
    compute_medical_clearance_status,
    legacy_had_medical_filename,
    medical_clearance_payload,
    parse_parq_from_health_notes,
    parq_dict_any_yes,
    validate_medical_upload,
)
from .payment_notifications import (
    _mark_category_installment_paid,
    _mark_course_installment_paid,
    apply_receipt_payment_match,
    format_student_display_name,
    mark_category_installment_pending,
    send_checkin_coach_whatsapp,
    send_checkin_student_whatsapp,
    send_payment_whatsapp_notifications,
    send_receipt_upload_request_whatsapp,
    send_schedule_booking_whatsapp,
)
from .duo_groups import (
    duo_group_for_legacy_category,
    duo_member_student_ids,
    duo_meta_for_category_row,
    duplicate_partner_course_pins,
    ensure_duo_partner_bound,
    is_duo_course_category,
    member_category_enrollments,
    notify_duo_partner_student_whatsapp,
    partner_category_enrollment_mirrors,
    shared_course_checkin_count,
)
from .payment_records import (
    build_payment_records,
    build_sales_report_rows,
    count_missing_receipt_renewals,
    extract_renewal_category_label,
    student_onboarding_category,
    student_onboarding_coach,
    students_onboarded_to_coach,
)
from .enrollment_schedule import (
    enrollment_to_out,
    enumerate_lesson_dates,
    get_lesson_dates_for_enrollment,
    parse_lesson_weekdays_str,
    parse_segment_pins_json,
)
from .lesson_credits import (
    allowed_duration_hours,
    course_redeemed_credits,
    format_lesson_credits,
    interval_credit_hours,
    lesson_credits_available,
    package_session_count,
    quantize_lesson_credits,
    student_scheduled_unredeemed_credits,
)
from .coach_sessions import (
    build_coach_attendance_ledger_rows,
    build_coach_attendance_report_rows,
    build_coach_session_rows,
    enrollment_display_title,
    sort_coach_attendance_ledger_rows,
)
from .category_display import current_category_label, backfill_category_aliases
from .models import CourseCategoryNameAlias
from .whatsapp_templates import count_course_checkins, seed_whatsapp_templates, get_template_body
from .whatsapp_business import (
    dispatch_reminder,
    get_whatsapp_client,
    normalize_whatsapp_phone,
    verify_whatsapp_webhook_signature,
)
from .storage import FileStorageService

# -----------------------------------------------------------------------------
# Zomate Fitness — FastAPI service (zomate-fitness-system-back)
#
# REST + WebSocket; PostgreSQL ``zomate_fs_*``. Bearer auth ADMIN / CLERK / COACH（COACH：僅自用課程曆）；CORS。
#
# Inline feature registry (cross-reference README "Feature codes"):
#
#   Features F001:HealthAndProbes -- ``app/health_app.py``; GET /health, /api/health (no DB);
#                                   readiness GET /health/db, /api/health/db via SELECT 1.
#   Features F002:StructuredLogging -- ``app/logutil.py``; JSON-ish events + instance_id.
#   Features F003:TypedSettingsEnv -- ``app/config.py``; pydantic-settings mirrors Render/.env knobs.
#   Features F004:RenderKeepalive -- ``app/keepalive.py``; lifespan pings PUBLIC_BASE_URL/api/health.
#   Features F005:HongKongClock -- ``app/timezone.py``; attendances keyed on Asia/Hong_Kong date.
#   Features F006:SmsOtpAdapterSeam -- ``app/otp_sms.py``; mock OTP; Twilio TODO behind Protocol.
#   Features F007:QrRegistrationFlow -- ``app/register_public.py``, ``app/pin_util.py``;
#                                       POST /api/register/* (OTP then hashed PIN).
#   Features F008:StaffStudentOnboarding -- POST /api/v1/students/register; /api/onboarding; /api/members.
#   Features F009:ScheduledCourseAndPins -- POST /api/admin/courses; enrollment ``checkin_pin``.
#   Features F010:CheckInLedger -- POST /api/checkin; LessonLedger + Attendance de-dupe (HK calendar).
#   Features F011:CourseCategoryOps -- /api/admin/course-categories (soft-hide via is_deleted).
#   Features F012:CategoryEnrollmentFinance -- category enrollment POST + InstallmentPlan seeding hooks.
#   Features F013:CoachTrialQuota -- POST .../coach-trial-grant; ``coach_trial_quota_remaining``.
#   Features F014:FinanceReportsV1 -- GET /api/v1/reports/*.
#   Features F015:AdminChromeFrontend -- Next.js shell (``components/backend-shell.tsx``); sidebar + pings.
#
# Swagger: /docs · ReDoc: /redoc · OpenAPI: /openapi.json
# -----------------------------------------------------------------------------

app = FastAPI(
    title="Zomate Fitness API",
    description="""
REST API + WebSocket；資料表前缀 ``zomate_fs_*``（PostgreSQL）。

**Swagger UI：** [`/docs`](/docs) · **ReDoc：** [`/redoc`](/redoc) · **OpenAPI JSON：** [`/openapi.json`](/openapi.json)

多數受保護路由需在 **Authorize** 貼上 `Bearer <token>`（由 `POST /api/auth/login` 取得）。
""",
    version="1.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    swagger_ui_parameters={"persistAuthorization": True},
    openapi_tags=[
        {
            "name": "health",
            "description": "Liveness / readiness；**毋須** Authorization。",
        },
    ],
)

_AGENT_DEBUG_LOG = "/Users/larrylo/SourceProject/zomate-fitness/.cursor/debug-195967.log"


def _agent_dbg(hypothesis_id: str, location: str, message: str, data: dict) -> None:
    if os.environ.get("AGENT_DEBUG", "").lower() not in ("1", "true", "yes"):
        return
    try:
        payload = {
            "sessionId": "195967",
            "hypothesisId": hypothesis_id,
            "location": location,
            "message": message,
            "data": data,
            "timestamp": int(datetime.utcnow().timestamp() * 1000),
        }
        with open(_AGENT_DEBUG_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(payload, ensure_ascii=False) + "\n")
    except OSError:
        pass


@app.get("/", include_in_schema=False)
def root_redirect_to_docs() -> RedirectResponse:
    """Landing：導向 Swagger UI。"""
    return RedirectResponse(url="/docs")

def _cors_origins_from_env() -> list[str]:
    return settings.cors_origins


app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins_from_env(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# [F006][S002] Upload ceiling — matches the 100MB allowance of the Vercel rewrite path.
MAX_REQUEST_BODY_BYTES = 100 * 1024 * 1024


@app.middleware("http")
async def reject_oversized_body(request: Request, call_next):
    """Return a readable 413 instead of a proxy/uvicorn aborted socket."""
    if request.method in {"POST", "PUT", "PATCH"}:
        raw_len = request.headers.get("content-length", "")
        if raw_len.isdigit() and int(raw_len) > MAX_REQUEST_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"error": "payload_too_large", "message": "上載內容過大（上限 100MB）。", "details": None},
            )
    response = await call_next(request)
    # [F005][S003] Only committed payment-related mutations wake the expensive pending-payment projection.
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and 200 <= response.status_code < 300:
        from .admin_payment_alerts import signal_payment_alert, is_payment_mutation
        route = request.scope.get("route")
        if is_payment_mutation(getattr(route, "path", "")):
            signal_payment_alert(request.app)
    return response

UPLOADS_DIR = settings.uploads_dir.resolve()
ACTIVE_MEMBER_DAYS = settings.active_member_days
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)


def _upload_media_type(path: str) -> str:
    """[F007][S004] Content type for a stored upload path."""
    return {
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".png": "image/png",
        ".webp": "image/webp",
        ".gif": "image/gif",
        ".pdf": "application/pdf",
    }.get(Path(path).suffix.lower(), "application/octet-stream")


class UploadBlobStaticFiles(StaticFiles):
    """[F007][S004] Q4.2 — serve /uploads from disk, then from the Postgres blob copy.

    Render's container disk is ephemeral, so receipt/photo files disappear on every
    redeploy while rows survive in Postgres. New uploads store a durable copy.
    """

    def _blob_response(self, path: str) -> Response:
        rel = _signature_relative_path(path)
        if not rel:
            raise StarletteHTTPException(status_code=404)
        with db_session() as db:
            receipt = (
                db.query(Receipt)
                .filter(Receipt.file_path == rel, Receipt.file_data.isnot(None))
                .first()
            )
            if receipt is not None:
                return Response(
                    content=receipt.file_data,
                    media_type=receipt.content_type or _upload_media_type(rel),
                )
            photo = (
                db.query(StudentPhoto)
                .filter(StudentPhoto.file_path == rel, StudentPhoto.file_data.isnot(None))
                .first()
            )
            if photo is not None:
                return Response(
                    content=photo.file_data,
                    media_type=photo.content_type or _upload_media_type(rel),
                )
            student = (
                db.query(Student)
                .filter(
                    Student.medical_clearance_path == rel,
                    Student.medical_clearance_blob.isnot(None),
                )
                .first()
            )
            if student is not None:
                return Response(
                    content=student.medical_clearance_blob,
                    media_type=student.medical_clearance_content_type or _upload_media_type(rel),
                )
        raise StarletteHTTPException(status_code=404)

    async def get_response(self, path: str, scope) -> Response:
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code != 404:
                raise
            return await run_in_threadpool(self._blob_response, path)


app.mount("/uploads", UploadBlobStaticFiles(directory=str(UPLOADS_DIR)), name="uploads")
storage_service = FileStorageService(UPLOADS_DIR)
app.include_router(register_public_router)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": "http_error", "message": str(exc.detail), "details": None},
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """[F007][S001] Serialize validator failures without exception objects or submitted personal data."""
    details = [{key: error[key] for key in ("type", "loc", "msg") if key in error} for error in exc.errors()]
    path = request.url.path or ""
    if path.startswith("/api/coach/"):
        coach_msg = "排程資料不正確，請檢查日期、時間（15 分鐘刻度）及課堂時長（0.5–2 小時）。"
        for row in details:
            raw = str(row.get("msg") or "")
            if raw:
                coach_msg = raw
                break
        message = coach_msg
    else:
        message = "資料格式有誤，請檢查必填欄位（姓名、電話、生日、同意聲明）後再試。"
    return JSONResponse(
        status_code=422,
        content={
            "error": "validation_error",
            "message": message,
            "details": details,
        },
    )


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self._connections:
            self._connections.remove(websocket)

    async def broadcast_json(self, payload: dict) -> None:
        disconnected: list[WebSocket] = []
        for connection in self._connections:
            try:
                await connection.send_text(json.dumps(payload))
            except Exception:
                disconnected.append(connection)
        for connection in disconnected:
            self.disconnect(connection)


manager = ConnectionManager()

# CF08: Authentication and deletion baseline.
# Steps:
# 01. 使用 PBKDF2 + secure random salt 做 password hash 與驗證
# 02. 每次 login 建立有時效的 session token，落在 AuthSession
# 03. get_current_user / require_* 透過依賴注入（ADMIN／CLERK 後台全權；COACH 見 ``require_staff_for_coach_routes`` + slug 對應教練列）


def _hash_password(password: str, salt_hex: str) -> str:
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        180_000,
    )
    return key.hex()


def _new_session_token() -> str:
    return secrets.token_urlsafe(32)


def _make_password_record(password: str) -> tuple[str, str]:
    salt_hex = secrets.token_hex(16)
    return salt_hex, _hash_password(password, salt_hex)


def _verify_password(password: str, salt_hex: str, expected_hash: str) -> bool:
    return hmac.compare_digest(_hash_password(password, salt_hex), expected_hash)


def _get_active_rows(db: Session, entity: str, id_field):
    subq = db.query(DeletedRecord.entity_id).filter(DeletedRecord.entity_type == entity)
    return db.query(id_field).filter(~id_field.in_(subq))


def _is_deleted(db: Session, entity_type: str, entity_id: int) -> bool:
    return (
        db.query(DeletedRecord)
        .filter(
            DeletedRecord.entity_type == entity_type,
            DeletedRecord.entity_id == entity_id,
        )
        .first()
        is not None
    )


def _record_soft_delete(db: Session, entity_type: str, entity_id: int, actor: AppUser) -> None:
    if _is_deleted(db, entity_type, entity_id):
        return
    db.add(
        DeletedRecord(
            entity_type=entity_type,
            entity_id=entity_id,
            deleted_by_username=actor.username,
            deleted_hard=False,
        )
    )


def _clear_soft_delete(db: Session, entity_type: str, entity_id: int) -> bool:
    """[F001][S003] Undelete soft-deleted entity; return True if a DeletedRecord was removed."""
    deleted = (
        db.query(DeletedRecord)
        .filter(DeletedRecord.entity_type == entity_type, DeletedRecord.entity_id == entity_id)
        .delete(synchronize_session=False)
    )
    return bool(deleted)


def _build_qr_code_pdf_bytes(label: str, payload: str) -> bytes:
    """[F002][S004] A4 printable QR PDF with Zomate Fitness Limited branding."""
    qr_img = qrcode.make(payload)
    qr_buffer = io.BytesIO()
    qr_img.save(qr_buffer, format="PNG")
    qr_buffer.seek(0)

    packet = io.BytesIO()
    canvas = Canvas(packet, pagesize=A4)
    width, _ = A4
    canvas.setFont("Helvetica-Bold", 22)
    title = "Zomate Fitness Limited"
    title_w = canvas.stringWidth(title, "Helvetica-Bold", 22)
    canvas.drawString((width - title_w) / 2, 800, title)
    canvas.setFont("Helvetica-Bold", 14)
    canvas.drawString(40, 768, f"QR — {label}")
    canvas.setFont("Helvetica", 10)
    canvas.drawString(40, 748, "Print this page and display at reception / gym floor.")
    canvas.drawImage(
        ImageReader(qr_buffer),
        (width - 260) / 2,
        290,
        width=260,
        height=260,
        preserveAspectRatio=True,
        mask="auto",
    )
    canvas.setFont("Helvetica", 9)
    canvas.drawString(40, 56, "Scan with mobile — Zomate Fitness Limited check-in / onboarding.")
    canvas.drawString(40, 42, "A4 printable layout · QR for counter display.")
    canvas.showPage()
    canvas.save()
    return packet.getvalue()


def _build_official_receipt_pdf_bytes(
    *,
    date_str: str,
    name: str,
    tel: str,
    item: str,
    method: str | None,
    price: float,
    receipt_no: str | None = None,
) -> bytes:
    """[F004][S002]
    Feature: Admin Reports & Financials
    Step: Official receipt PDF generation
    Logic: Use the official paper receipt wording and embed Traditional Chinese glyphs
    so desktop PDF readers do not need an installed CJK font.
    """
    from reportlab.lib.colors import HexColor
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    cjk = "ZomateNotoSansTC"
    if cjk not in pdfmetrics.getRegisteredFontNames():
        font_path = Path(__file__).resolve().parent / "assets" / "NotoSansTC.ttf"
        pdfmetrics.registerFont(TTFont(cjk, str(font_path)))

    ink = HexColor("#2d2422")
    muted = HexColor("#8a7f7b")
    rule = HexColor("#e7e0dc")
    peach = HexColor("#e8a598")
    paper = HexColor("#f7f2f1")

    def segments(text: str, latin: str) -> list[tuple[str, str]]:
        """[F004][S002] Split a string into Latin/CJK runs so both scripts render cleanly."""
        runs: list[list] = []
        for ch in text:
            font = latin if 32 <= ord(ch) < 127 else cjk
            if runs and runs[-1][0] == font:
                runs[-1][1].append(ch)
            else:
                runs.append([font, [ch]])
        return [(font, "".join(chars)) for font, chars in runs]

    packet = io.BytesIO()
    canvas = Canvas(packet, pagesize=A4)
    width, height = A4
    left, right = 48.0, width - 48.0

    def text_width(text: str, size: float, latin: str = "Helvetica") -> float:
        """[F004][S002] Measure the actual embedded/Latin font runs before placement."""
        return sum(canvas.stringWidth(chunk, font, size) for font, chunk in segments(text, latin))

    def draw_text(
        x: float,
        y: float,
        text: str,
        size: float,
        *,
        latin: str = "Helvetica",
        color=ink,
        align: str = "left",
    ) -> float:
        """[F004][S002] Draw aligned text using the same fonts used for measurement."""
        total = text_width(text, size, latin)
        if align == "center":
            x -= total / 2
        elif align == "right":
            x -= total
        canvas.setFillColor(color)
        for font, chunk in segments(text, latin):
            canvas.setFont(font, size)
            canvas.drawString(x, y, chunk)
            x += canvas.stringWidth(chunk, font, size)
        return total

    def draw_tracked(x: float, y: float, text: str, size: float, tracking: float, color) -> None:
        """[F004][S002] Draw the receipt heading with consistent letter spacing."""
        canvas.setFont("Helvetica", size)
        canvas.setFillColor(color)
        for ch in text:
            canvas.drawString(x, y, ch)
            x += canvas.stringWidth(ch, "Helvetica", size) + tracking

    def wrap(text: str, size: float, max_width: float) -> list[str]:
        """[F004][S002] Keep long course names inside the item column."""
        lines: list[str] = []
        current = ""
        for ch in text:
            if ch == "\n":
                lines.append(current)
                current = ""
                continue
            if current and text_width(current + ch, size) > max_width:
                lines.append(current.rstrip())
                current = ch.lstrip()
                continue
            current += ch
        lines.append(current.rstrip())
        return [ln for ln in lines if ln] or [""]

    money = f"HK$ {price:,.2f}"

    canvas.setFillColor(peach)
    canvas.rect(0, height - 6, width, 6, stroke=0, fill=1)

    # [F004][S002] Center the bold company title and both bilingual branch addresses.
    logo_path = Path(__file__).resolve().parent / "assets" / "zomate-logo.png"
    if logo_path.exists():
        canvas.drawImage(
            ImageReader(str(logo_path)),
            left,
            height - 102,
            width=56,
            height=56,
            preserveAspectRatio=True,
            mask="auto",
        )
    else:
        canvas.setFillColor(ink)
        canvas.roundRect(left, height - 84, 42, 42, 10, stroke=0, fill=1)
        canvas.setFillColor(peach)
        canvas.setFont("Helvetica-Bold", 26)
        z_w = canvas.stringWidth("Z", "Helvetica-Bold", 26)
        canvas.drawString(left + (42 - z_w) / 2, height - 74, "Z")
        draw_text(left + 54, height - 58, "ZOMATE", 19, latin="Helvetica-Bold")
        draw_tracked(left + 55.5, height - 72, "FITNESS LIMITED", 7.2, 1.6, muted)
    draw_text(width / 2, height - 48, "Zomate Fitness Limited", 20, latin="Helvetica-Bold", align="center")
    for offset, address in (
        (74, "22/F, No.102 Austin Road, Tsim Sha Tsui, Kowloon"),
        (88, "九龍尖沙咀柯士甸道102號22/F"),
        (108, "1/F, Well View Commercial Building, No.10 Morrison Street, Hong Kong"),
        (122, "香港摩利臣街10號宏基商業大廈1/F"),
    ):
        draw_text(width / 2, height - offset, address, 8, color=muted, align="center")

    canvas.setStrokeColor(rule)
    canvas.setLineWidth(0.8)
    canvas.line(left, height - 138, right, height - 138)

    # Title + receipt number.
    draw_text(left, height - 174, "Official Receipt", 18, latin="Helvetica-Bold")
    if receipt_no:
        canvas.setFillColor(muted)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawRightString(right, height - 160, "RECEIPT NO.")
        canvas.setFillColor(ink)
        canvas.setFont("Helvetica-Bold", 10.5)
        canvas.drawRightString(right, height - 174, receipt_no)

    # Details band.
    band_top = height - 204
    canvas.setFillColor(paper)
    canvas.rect(left, band_top - 44, right - left, 44, stroke=0, fill=1)
    canvas.setFillColor(peach)
    canvas.rect(left, band_top - 44, 3, 44, stroke=0, fill=1)
    columns = [(left + 18, "Date:", date_str), (left + 190, "Name:", name), (left + 360, "Tel.:", tel)]
    for x, label, value in columns:
        draw_text(x, band_top - 16, label, 6.8, color=muted)
        draw_text(x, band_top - 33, value or "—", 10.5)

    # Items table header.
    table_top = band_top - 72
    canvas.setFillColor(ink)
    canvas.rect(left, table_top - 24, right - left, 24, stroke=0, fill=1)
    draw_text(left + 10, table_top - 16, "Item", 8, latin="Helvetica-Bold", color=HexColor("#ffffff"))
    canvas.setFillColor(HexColor("#ffffff"))
    canvas.setFont("Helvetica-Bold", 8)
    canvas.drawRightString(right - 10, table_top - 16, "Price")

    amount_col = 120.0
    desc_width = (right - left) - amount_col - 30
    item_lines = wrap(item, 11, desc_width)
    row_height = 22 + 15 * (len(item_lines) - 1) + (14 if method else 0)
    canvas.setStrokeColor(rule)
    canvas.setLineWidth(0.6)
    canvas.line(left, table_top - 24 - row_height, right, table_top - 24 - row_height)

    baseline = table_top - 42
    for line_text in item_lines:
        draw_text(left + 10, baseline, line_text, 11)
        baseline -= 15
    canvas.setFillColor(ink)
    canvas.setFont("Helvetica-Bold", 12)
    canvas.drawRightString(right - 10, table_top - 42, money)
    if method:
        # [F004][S002] Print this payment's stored method without substituting a template value.
        draw_text(left + 10, baseline + 4, method, 8.5, color=muted)

    # Total block.
    total_y = table_top - 24 - row_height - 44
    draw_text(right - 10, total_y + 14, "Total:", 8, color=muted, align="right")
    canvas.setFillColor(ink)
    canvas.setFont("Helvetica-Bold", 17)
    canvas.drawRightString(right - 10, total_y - 6, money)
    canvas.setFillColor(peach)
    canvas.rect(right - 150, total_y - 12, 140, 2.5, stroke=0, fill=1)

    # Footer: company note on the left, signature on the right.
    footer_y = 150.0
    canvas.setStrokeColor(rule)
    canvas.setLineWidth(0.8)
    canvas.line(left, footer_y + 46, right, footer_y + 46)
    sign_left, sign_right = left, left + 170
    chop_path = Path(__file__).resolve().parent / "assets" / "zomate-chop.png"
    if chop_path.exists():
        chop_w = 72.0
        canvas.drawImage(
            ImageReader(str(chop_path)),
            (sign_left + sign_right) / 2 - chop_w / 2,
            footer_y + 5,
            width=chop_w,
            height=chop_w * 244 / 284,
            preserveAspectRatio=True,
            mask="auto",
        )
    else:
        canvas.saveState()
        canvas.translate(sign_right - 96, footer_y + 24)
        canvas.rotate(-5)
        canvas.setFillColor(ink)
        canvas.setFont("Times-Italic", 25)
        canvas.drawString(0, 0, "Zomate")
        canvas.setStrokeColor(ink)
        canvas.setLineWidth(1.1)
        path = canvas.beginPath()
        path.moveTo(-4, -4)
        path.curveTo(30, -12, 96, -14, 128, -2)
        canvas.drawPath(path, stroke=1, fill=0)
        canvas.restoreState()
    canvas.setStrokeColor(ink)
    canvas.setLineWidth(0.8)
    canvas.line(sign_left, footer_y + 4, sign_right, footer_y + 4)
    canvas.setFillColor(ink)
    canvas.setFont("Helvetica-Bold", 8.5)
    canvas.drawString(sign_left, footer_y - 22, "Zomate Fitness Limited")

    canvas.showPage()
    canvas.save()
    return packet.getvalue()


def _official_receipt_item(*, lessons: int, ratio: str | None = None, category: str | None = None) -> str:
    """[F004][S002] Describe only the purchased course and lesson count, never staff notes."""
    category = (category or "").strip()
    # [F004][S002] Retain distinct class types instead of labelling every course as fitness.
    for tokens, title in (
        (("pilates", "普拉提"), "普拉提課程"),
        (("yoga", "瑜伽", "瑜珈"), "瑜伽課程"),
        (("thai boxing", "泰拳"), "泰拳課程"),
    ):
        if any(token in category.casefold() for token in tokens):
            return f"{title}{lessons}堂" if lessons > 0 else title
    normalized_ratio = (ratio or category).replace(" ", "").casefold()
    duo = any(token in normalized_ratio for token in ("1:2", "1-2", "1on2", "1對2", "一對二"))
    if ratio or any(token in normalized_ratio for token in ("一對一", "一對二", "1:1", "1:2", "1on1", "1on2", "健身", "personal")):
        title = "一對二健身課程" if duo else "一對一健身課程"
    else:
        title = "課程費用"
    return f"{title}{lessons}堂" if lessons > 0 else title


def _payment_receipt_item(db: Session, projection: dict) -> str:
    """[F004][S002] Read structured purchase fields without copying CRM labels or coach names."""
    if projection["record_type"] == "renewal":
        renewal = db.get(RenewalRecord, projection["ref_id"])
        return _official_receipt_item(
            lessons=int(renewal.lessons), ratio=renewal.course_ratio,
            category=projection.get("category_name"),
        )
    if projection.get("category_enrollment_id"):
        enrollment = db.get(CategoryEnrollment, projection["category_enrollment_id"])
        return _official_receipt_item(lessons=0, category=enrollment.course_category.name)
    # [F004][S002] Standalone proof has no reliable lesson/ratio metadata; do not invent it.
    return "課程費用"


def _receipt_pdf_date(value) -> str:
    """[F004][S002] Normalize an ISO date/datetime to DD/MM/YYYY for the receipt."""
    if value is None:
        return ""
    text = str(value)
    try:
        return datetime.fromisoformat(text[:10]).strftime("%d/%m/%Y")
    except ValueError:
        return text[:10]


def _receipt_pdf_tel(phone: str | None) -> str:
    """[F004][S002] Show an 8-digit HK mobile on the receipt (strip 852 country code)."""
    digits = "".join(ch for ch in (phone or "") if ch.isdigit())
    if len(digits) == 11 and digits.startswith("852"):
        return digits[3:]
    if len(digits) > 8 and digits.startswith("852"):
        return digits[-8:]
    return digits


def _seed_default_users(db: Session) -> None:
    # CF09:CoachSeedAccount — 種子 COACH 帳號：coachdemo／COACH 只可用「教練曆」（前端限 /coach/calendar）；worker／CLERK 仍為後台職員。
    users = [
        ("masterzoe", "12345678", "MASTER_ADMIN"),
        ("masterfung", "12345678", "MASTER_ADMIN"),
        ("worker", "12347890", "CLERK"),
        ("coachdemo", "12347890", "COACH"),
    ]
    for username, password, role in users:
        row = db.query(AppUser).filter(AppUser.username == username).first()
        if row:
            # [F007][S004] Startup seeding must not reactivate an archived login or reset existing credentials.
            continue
        salt, pwd = _make_password_record(password)
        db.add(AppUser(username=username, role=role, password_salt=salt, password_hash=pwd))


def _parse_auth_header(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    if not auth_header.lower().startswith("bearer "):
        return None
    token = auth_header.split(" ", 1)[1].strip()
    return token if token else None


def get_current_user(
    Authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> AppUser:
    token = _parse_auth_header(Authorization)
    if token is None:
        raise HTTPException(status_code=401, detail="Missing auth token.")
    session = (
        db.query(AuthSession, AppUser)
        .join(AppUser, AppUser.id == AuthSession.user_id)
        .filter(AuthSession.token == token)
        .first()
    )
    if not session:
        raise HTTPException(status_code=401, detail="Invalid auth token.")
    auth_session = session[0]
    user = session[1]
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled.")
    if auth_session.expires_at <= datetime.utcnow():
        db.delete(auth_session)
        db.commit()
        raise HTTPException(status_code=401, detail="Session expired.")
    return _workspace_user(db, user, auth_session)


def _workspace_user(db: Session, user: AppUser, session: AuthSession) -> AppUser:
    """[F007][S004] Project a detached identity: keep actor ID, narrow coach privileges, never mutate stored roles."""
    linked = user.workspace_coach_id
    eligible = is_master_admin(user.username, user.role) and linked is not None
    if eligible:
        eligible = db.query(Coach.id).filter(Coach.id == linked, Coach.active.is_(True)).first() is not None and not _is_deleted(db, "coaches", linked)
    effective = AppUser(**{column.name: getattr(user, column.name) for column in AppUser.__table__.columns})
    effective._available_workspaces = ["master", "coach"] if eligible else []
    effective._workspace = (session.workspace or "master") if eligible else None
    if session.workspace == "coach":
        if not eligible:
            raise HTTPException(status_code=403, detail="Coach workspace is no longer available.")
        effective.role = "COACH"
        effective.coach_id = linked
        effective.custom_permissions = None
    return effective


def _alnum_slug(value: str) -> str:
    return "".join(ch for ch in value.lower() if ch.isalnum())


def _default_coach_username(full_name: str) -> str:
    slug = _alnum_slug(full_name)
    return slug[:120] if slug else ""


def _coach_login_user(db: Session, coach_id: int) -> AppUser | None:
    return db.query(AppUser).filter(AppUser.coach_id == coach_id).first()


def _sync_coach_login(
    db: Session,
    coach: Coach,
    *,
    login_username: str | None = None,
    password: str | None = None,
    create_if_missing: bool = False,
) -> None:
    """[F003][S002] Admin-managed COACH login: create or update AppUser linked to coach row."""
    user = _coach_login_user(db, coach.id)
    uname: str | None = None
    if login_username is not None:
        uname = login_username.strip().lower()
        if not uname:
            raise HTTPException(status_code=400, detail="login_username cannot be empty.")
    pwd = (password or "").strip() or None

    if user is None and not create_if_missing and pwd is None and uname is None:
        return
    if user is None and (create_if_missing or pwd or uname):
        if not uname:
            uname = _default_coach_username(coach.full_name)
        if not uname:
            raise HTTPException(status_code=400, detail="Provide login_username or use an alphanumeric coach name.")
        if not pwd:
            raise HTTPException(status_code=400, detail="password required when creating coach login.")
        conflict = db.query(AppUser).filter(AppUser.username == uname).first()
        if conflict:
            raise HTTPException(status_code=409, detail="Login username already exists.")
        salt, ph = _make_password_record(pwd)
        db.add(AppUser(username=uname, role="COACH", password_salt=salt, password_hash=ph, coach_id=coach.id))
        return

    if user is None:
        return

    if uname and uname != user.username:
        conflict = db.query(AppUser).filter(AppUser.username == uname, AppUser.id != user.id).first()
        if conflict:
            raise HTTPException(status_code=409, detail="Login username already exists.")
        user.username = uname
    if pwd:
        salt, ph = _make_password_record(pwd)
        user.password_salt = salt
        user.password_hash = ph
    # [F007][S004] Editing the linked coach must not demote a merged master account.
    if user.workspace_coach_id is None:
        user.role = "COACH"
    user.coach_id = coach.id
    user.is_active = bool(coach.active)


def _login_role_for_response(user: AppUser) -> str:
    """Map DB ``zomate_fs_users.role`` to API contract: ADMIN | CLERK | COACH."""
    r = (user.role or "").strip().upper()
    if r in {"ADMIN", "MASTER_ADMIN"}:
        return "ADMIN"
    if r == "COACH":
        return "COACH"
    return "CLERK"


def _login_session_payload(user: AppUser, token: str) -> LoginSession:
    """[F007][S003] Bearer session + Excel access matrix permissions."""
    access_role = normalize_access_role(user.role, user.username)
    perms = effective_permissions_for_user(user.role, user.username, getattr(user, "custom_permissions", None))
    return LoginSession(
        token=token,
        username=user.username,
        role=_login_role_for_response(user),
        access_role=access_role,
        is_master_admin=is_master_admin(user.username, user.role),
        available_workspaces=getattr(user, "_available_workspaces", []),
        workspace=getattr(user, "_workspace", None),
        permissions=perms,
    )


def require_master_admin(user: AppUser = Depends(get_current_user)) -> AppUser:
    """[F007][S003] Only masterzoe / masterfung (or MASTER_ADMIN role) manage system accounts."""
    if not is_master_admin(user.username, user.role):
        raise HTTPException(status_code=403, detail="Only master admin may manage system accounts.")
    return user


def require_admin_or_clerk(user: AppUser = Depends(get_current_user)) -> AppUser:
    """後台職員（不含 COACH）；COACH 帳號不可用依賴此注入的路由。"""
    if user.role not in {"ADMIN", "CLERK", "MASTER_ADMIN"}:
        raise HTTPException(status_code=403, detail="Role not allowed.")
    return user


def require_staff_for_coach_routes(user: AppUser = Depends(get_current_user)) -> AppUser:
    """`/api/coach/courses*` — ADMIN／CLERK 全 coach_id；COACH 僅可查與 slug 對應之教練列。"""
    if user.role not in {"ADMIN", "CLERK", "COACH", "MASTER_ADMIN"}:
        raise HTTPException(status_code=403, detail="Role not allowed.")
    return user


def _coach_user_may_access_coach_row(db: Session, user: AppUser, coach: Coach | None) -> bool:
    if user.role != "COACH":
        return True
    if not coach:
        return False
    # [F007][S004] An explicit profile binding is authoritative, including merged logins.
    if user.coach_id is not None:
        return user.coach_id == coach.id
    us = _alnum_slug(user.username)
    fs = _alnum_slug(coach.full_name)
    if not us or not fs:
        return False
    return us in fs or fs in us


def _coach_row_for_user(db: Session, user: AppUser) -> Coach | None:
    """[F003][S001] Map COACH login to ``Coach`` via ``AppUser.coach_id`` or username slug fallback."""
    if user.role != "COACH":
        return None
    deleted = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")
    if user.coach_id is not None:
        coach = (
            db.query(Coach)
            .filter(
                Coach.id == user.coach_id,
                Coach.active.is_(True),
                ~Coach.id.in_(deleted),
            )
            .first()
        )
        if coach:
            return coach
    rows = (
        db.query(Coach)
        .filter(Coach.active.is_(True), ~Coach.id.in_(deleted))
        .order_by(Coach.id.asc())
        .all()
    )
    for coach in rows:
        if _coach_user_may_access_coach_row(db, user, coach):
            return coach
    return None


def _require_coach_access(db: Session, user: AppUser, coach_id: int) -> Coach:
    coach = db.query(Coach).filter(Coach.id == coach_id).first()
    if not coach or _is_deleted(db, "coaches", coach_id):
        raise HTTPException(status_code=404, detail="Coach not found.")
    if not _coach_user_may_access_coach_row(db, user, coach):
        raise HTTPException(status_code=403, detail="This coach schedule is not linked to your login.")
    return coach


def _resolve_coach_id_param(db: Session, user: AppUser, coach_id: int | None) -> int:
    if user.role == "COACH":
        row = _coach_row_for_user(db, user)
        if row is None:
            raise HTTPException(status_code=403, detail="Coach login is not linked to a coach profile.")
        if coach_id is not None and coach_id != row.id:
            raise HTTPException(status_code=403, detail="Coach may only access their own schedule.")
        return row.id
    if coach_id is None:
        raise HTTPException(status_code=400, detail="coach_id is required.")
    _require_coach_access(db, user, coach_id)
    return coach_id


def _deleted_course_enrollment_ids():
    return select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "course_enrollments")


def _enrollment_load_options():
    return (
        joinedload(CourseEnrollment.branch),
        joinedload(CourseEnrollment.coach),
        joinedload(CourseEnrollment.student),
    )


def _enrollment_interval_on_date(enr: CourseEnrollment, day: date) -> tuple[datetime, datetime] | None:
    if day not in get_lesson_dates_for_enrollment(enr):
        return None
    start = datetime.combine(day, enr.scheduled_start.time())
    end = datetime.combine(day, enr.scheduled_end.time())
    if end <= start:
        end = start + timedelta(hours=1)
    return start, end


def _session_policy_now() -> datetime:
    """[F003][S004] Current HKT wall clock for staff booking / 24h change rules."""
    return now_hk().replace(tzinfo=None)


def _assert_initial_staff_booking(start: datetime, end: datetime) -> None:
    """[F003][S004]
    Feature: Attendance & Today-Only QR Check-in
    Step: Coach/staff arrange lesson time for a student
    Logic: No minimum 72h advance — today and upcoming unexpired slots are allowed; past/ended slots are not.
    """
    now = _session_policy_now()
    if start.date() < now.date() or end <= now:
        raise HTTPException(status_code=400, detail="不能安排已完結的課堂，請選今日未完結或未來時段。")


def _assert_change_notice(start: datetime, *, actor_role: str | None = None, cancellation: bool = False) -> None:
    """[F003][S004]
    Staff may cancel an unchecked single lesson after its start/end; ownership and attendance locks apply upstream.
    Admin changes have no notice window; coach and clerk rescheduling retain existing rules.
    """
    # [F003][S009] Proxy cancellation corrects forgotten bookings without changing consumed lessons.
    if (actor_role or "").upper() in {"ADMIN", "MASTER_ADMIN"}:
        return
    if cancellation and (actor_role or "").upper() in {"COACH", "ADMIN", "CLERK"}:
        return
    now = _session_policy_now()
    if (actor_role or "").upper() == "COACH":
        if start <= now:
            raise HTTPException(
                status_code=400,
                detail="課堂已開始或已完結，教練不可再改期。",
            )
        return
    if start < now + timedelta(hours=24):
        raise HTTPException(
            status_code=400,
            detail="改期或取消必須最少提前 24 小時；逾時請聯絡管理員處理。",
        )


def _session_override_map(db: Session, enrollment_id: int) -> dict[date, CourseSessionOverride]:
    """[F003][S009] Session exceptions keyed by the immutable original lesson date."""
    return {
        row.original_date: row
        for row in db.query(CourseSessionOverride)
        .filter(CourseSessionOverride.enrollment_id == enrollment_id)
        .all()
    }


def _effective_intervals_for_enrollment_on_day(
    db: Session, enr: CourseEnrollment, day: date
) -> list[tuple[datetime, datetime, date]]:
    """[F003][S009] Only explicitly confirmed appointments can appear or permit check-in."""
    from .enrollment_schedule import confirmed_lesson_slots
    return [(start, end, original) for start, end, original in confirmed_lesson_slots(db, enr)
            if start.date() == day]


def _next_effective_session_start(db: Session, enr: CourseEnrollment) -> datetime | None:
    """[F003][S009] Find the next explicitly booked appointment, excluding cancelled lessons."""
    from .enrollment_schedule import confirmed_lesson_slots
    starts = [start for start, _end, _original in confirmed_lesson_slots(db, enr)
              if start >= _session_policy_now()]
    return min(starts) if starts else None


def _coach_confirmed_intervals_on_day(
    db: Session,
    coach_id: int,
    day: date,
    *,
    exclude_enrollment_id: int | None = None,
    exclude_original_date: date | None = None,
) -> list[tuple[datetime, datetime]]:
    deleted_e = _deleted_course_enrollment_ids()
    rows = (
        db.query(CourseEnrollment)
        .filter(
            CourseEnrollment.coach_id == coach_id,
            CourseEnrollment.coach_time_confirmed.is_(True),
            ~CourseEnrollment.id.in_(deleted_e),
        )
        .all()
    )
    out: list[tuple[datetime, datetime]] = []
    for enr in rows:
        for start, end, original_date in _effective_intervals_for_enrollment_on_day(db, enr, day):
            if (
                exclude_enrollment_id is not None
                and enr.id == exclude_enrollment_id
                and (exclude_original_date is None or original_date == exclude_original_date)
            ):
                continue
            out.append((start, end))
    return out


def _assert_coach_slot_available(
    db: Session,
    coach_id: int,
    day: date,
    start: datetime,
    end: datetime,
    *,
    exclude_enrollment_id: int | None = None,
    exclude_original_date: date | None = None,
    exclude_personal_block_id: int | None = None,
    allow_lesson_overlap: bool = False,
) -> None:
    # [F003][S003] Teaching blocks may overlap (1-to-many / co-coaching), so lesson
    # collisions are only rejected for private 其他事項 marks.
    if not allow_lesson_overlap:
        for a0, a1 in _coach_confirmed_intervals_on_day(
            db,
            coach_id,
            day,
            exclude_enrollment_id=exclude_enrollment_id,
            exclude_original_date=exclude_original_date,
        ):
            if start < a1 and a0 < end:
                raise HTTPException(status_code=409, detail="Time slot conflicts with another lesson.")
    # [F003][S003] Also block against coach private「其他事項」marks.
    day_start = datetime.combine(day, time(0, 0))
    day_end = datetime.combine(day, time(23, 59, 59))
    blocks = (
        db.query(CoachPersonalBlock)
        .filter(
            CoachPersonalBlock.coach_id == coach_id,
            CoachPersonalBlock.start_at <= day_end,
            CoachPersonalBlock.end_at >= day_start,
        )
        .all()
    )
    for blk in blocks:
        if exclude_personal_block_id is not None and blk.id == exclude_personal_block_id:
            continue
        if start < blk.end_at and blk.start_at < end:
            raise HTTPException(status_code=409, detail="Time slot conflicts with a personal block.")


def _coach_teaches_student(db: Session, coach_id: int, student_id: int) -> bool:
    """[F003][S005] True if student has a course under this coach, or chose them at /register."""
    deleted_e = _deleted_course_enrollment_ids()
    deleted_s = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    hit = (
        db.query(CourseEnrollment.id)
        .filter(
            CourseEnrollment.coach_id == coach_id,
            CourseEnrollment.student_id == student_id,
            ~CourseEnrollment.id.in_(deleted_e),
            ~CourseEnrollment.student_id.in_(deleted_s),
        )
        .first()
    )
    if hit is not None:
        return True
    ob_id, _ = student_onboarding_coach(db, student_id)
    return ob_id == coach_id


def require_admin(user: AppUser = Depends(get_current_user)) -> AppUser:
    if user.role not in {"ADMIN", "MASTER_ADMIN"} and not is_master_admin(user.username, user.role):
        raise HTTPException(status_code=403, detail="Only ADMIN allowed.")
    return user


def log_whatsapp(
    db: Session,
    student: Student,
    recipient: str,
    message: str,
    *,
    template_key: str | None = None,
    template_context: dict[str, str] | None = None,
) -> None:
    """[F005][S003] Persist WhatsApp log row and optionally dispatch via Meta Cloud API.

    Skips dispatch to the student's own phone when ``whatsapp_reminder_opt_in`` is False.
    Coach / staff recipients are unaffected.
    """
    recip = (recipient or "").strip()
    student_phone = (student.phone or "").strip()
    student_digits = re.sub(r"\D", "", student_phone)
    recip_digits = re.sub(r"\D", "", recip)
    is_student_recipient = bool(
        recip_digits
        and student_digits
        and (
            recip_digits == student_digits
            or recip_digits.endswith(student_digits[-8:])
            or student_digits.endswith(recip_digits[-8:])
        )
    )
    if is_student_recipient and not bool(getattr(student, "whatsapp_reminder_opt_in", True)):
        db.add(
            WhatsAppLog(
                student_id=student.id,
                recipient=recip,
                message=f"[skipped:whatsapp_opt_out] {message}",
            )
        )
        return
    # [F005][S003] Dispatch first; log prefix shows Meta accepted vs dry-run vs failed (not phone delivery).
    # Recipient logged as Meta digits (from DB E.164) — country code must already be on student.phone.
    meta_recipient = normalize_whatsapp_phone(recip) or recip
    result = dispatch_reminder(
        recip,
        message,
        template_key=template_key,
        template_context=template_context,
    )
    if not normalize_whatsapp_phone(recip):
        log_message = f"[send_failed:phone_missing_country_code_in_db] {message}"
    elif result.dry_run:
        log_message = f"[dry_run:{result.error or 'not_dispatched'}] {message}"
    elif not result.ok:
        log_message = f"[send_failed:{result.error or 'error'}] {message}"
    else:
        # [F005][S003] Log Meta acceptance without wamid; keep sent body for admin viewer.
        log_message = f"[api_accepted] {message}"
    log = WhatsAppLog(student_id=student.id, recipient=meta_recipient, message=log_message)
    db.add(log)
    # [F005][S003] Preserve original approved template parameters for exact future retries.
    if template_key and template_context is not None:
        from .whatsapp_business import resolve_meta_template, build_body_parameters
        meta = resolve_meta_template(template_key)
        if meta:
            db.flush()
            db.add(WhatsAppDispatch(log_id=log.id, payload={
                "name": meta["name"], "language": meta["language"],
                "parameters": build_body_parameters(meta["body_params"], template_context),
            }))


def _set_whatsapp_reminder_opt_in(student: Student, opted_in: bool) -> None:
    """[F005][S003] Persist WhatsApp booking/reminder consent on the student row."""
    student.whatsapp_reminder_opt_in = bool(opted_in)
    student.whatsapp_reminder_opt_in_at = datetime.utcnow() if opted_in else None


def _form_bool(value: str | bool | None, default: bool = True) -> bool:
    """[F004][S002] Parse multipart checkbox values from admin receipt upload."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _save_member_receipt_row(
    db: Session,
    *,
    student: Student,
    file: UploadFile,
    member_key: str,
    amount: float | None,
    payment_method: str | None,
    note: str | None,
    context: str | None,
    source: str,
    installment_no: int | None = None,
    course_enrollment_id: int | None = None,
    installment_plan_id: int | None = None,
    full_payment: bool = False,
    send_whatsapp: bool = True,
    notify_coach: bool = True,
    renewal_id: int | None = None,
    payment_confirmed: bool = False,
    branch_id: int | None = None,
) -> dict:
    """[F004][S002] Persist receipt, optionally match installment/renewal, and log WhatsApp payment reminders."""
    # [F004][S002] Require an explicit Course only when WhatsApp would unlock / scope a PIN tranche.
    # Renewal「跟進收條」uploads notify「已收到收據」without course selection.
    needs_course_scope = (
        installment_no is not None or full_payment or installment_plan_id is not None
    )
    # [F004][S002] A category installment plan owns its own periods — never infer a Course.
    if course_enrollment_id is None and installment_plan_id is None:
        courses = db.query(CourseEnrollment).filter(
            CourseEnrollment.student_id == student.id,
            ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()),
        ).limit(2).all()
        if len(courses) == 1:
            course_enrollment_id = courses[0].id
        elif len(courses) > 1 and send_whatsapp and needs_course_scope:
            raise HTTPException(status_code=400, detail="請選擇對應 Course，避免通知錯誤課程。")
    path = _save_upload_file(file, "receipts", member_key, 5 * 1024 * 1024)
    blob_data, blob_media = _read_upload_blob(path)
    note_text = (note or "").strip()
    context_text = (context or "").strip()
    if context_text:
        note_text = f"[{context_text}] {note_text}".strip()
    receipt = Receipt(
        student_id=student.id,
        member_hkid=student.hkid or member_key,
        file_path=path,
        amount=amount,
        payment_method=(payment_method or "").strip() or None,
        branch_id=branch_id,
        note=note_text or None,
        source=source if source in {"REGISTER", "RENEWAL"} else "RENEWAL",
        file_data=blob_data,
        content_type=blob_media,
    )
    db.add(receipt)
    db.flush()

    linked_renewal_id: int | None = None
    if renewal_id is not None:
        renewal = (
            db.query(RenewalRecord)
            .filter(
                RenewalRecord.id == renewal_id,
                RenewalRecord.student_id == student.id,
            )
            .first()
        )
        if renewal is None:
            raise HTTPException(status_code=404, detail="Renewal record not found for this student.")
        renewal.receipt_id = receipt.id
        linked_renewal_id = renewal.id

    match_result = apply_receipt_payment_match(
        db,
        student=student,
        installment_no=installment_no,
        course_enrollment_id=course_enrollment_id,
        installment_plan_id=installment_plan_id,
        amount=amount,
        full_payment=full_payment,
    ) if payment_confirmed else {"installment_marked_paid": False, "pending_admin_confirmation": True}
    # [F004][S002] Category plans keep the proof on the period row until Admin confirms.
    if installment_plan_id is not None and installment_no is not None and not payment_confirmed:
        mark_category_installment_pending(
            db,
            student_id=student.id,
            plan_id=installment_plan_id,
            installment_no=installment_no,
            receipt_id=receipt.id,
            amount=amount,
        )
        match_result["proof_pending_confirmation"] = True
    db.add(
        AuditLog(
            action="receipt_upload",
            student_id=student.id,
            detail=json.dumps(
                {
                    "receipt_id": receipt.id,
                    "source": receipt.source,
                    "renewal_id": linked_renewal_id,
                    **match_result,
                },
                ensure_ascii=False,
            ),
        )
    )
    record_activity(db, student, "receipt_upload", receipt.id)
    # [F004][S002] Persist course-scoped money before selecting the client-approved wording.
    if course_enrollment_id is not None:
        paid_course = db.query(CourseEnrollment).filter(
            CourseEnrollment.id == course_enrollment_id, CourseEnrollment.student_id == student.id,
        ).first()
        if paid_course is None:
            raise HTTPException(status_code=404, detail="Course enrollment not found for this student.")
        if payment_confirmed:
            record_course_payment(
                paid_course, amount=amount, installment_no=installment_no,
                full_payment=full_payment, receipt_id=receipt.id,
            )
            _issue_confirmed_course_pins(db, paid_course)
        else:
            # [F004][S002] An uploaded proof is pending evidence, never permission to unlock a PIN.
            state = course_payment_state(paid_course)
            pending = state.setdefault("pending_payments", {})
            pending["full" if full_payment else str(installment_no) if installment_no else "unassigned"] = {"amount": amount, "receipt_id": receipt.id, "full_payment": full_payment}
            paid_course.payment_state_json = json.dumps(state, ensure_ascii=False)
    # [F005][S003] SOP3: upload is evidence only — payment WhatsApp fires after Admin confirm.
    whatsapp_result: dict = {}
    if payment_confirmed and send_whatsapp:
        whatsapp_result = send_payment_whatsapp_notifications(
            db,
            log_whatsapp,
            student=student,
            receipt_confirmed=None if course_enrollment_id is not None else True,
            notify_coach=notify_coach,
            course_enrollment_id=course_enrollment_id,
            installment_no=installment_no,
            installment_plan_id=installment_plan_id,
            amount=amount,
            full_payment=full_payment,
            log_messages=True,
        )
    return {
        "id": receipt.id,
        "file_path": path,
        "file_url": _file_url(path),
        "download_url": f"/api/receipts/{receipt.id}/download",
        "renewal_id": linked_renewal_id,
        "installment_match": match_result,
        "whatsapp": whatsapp_result,
    }


# TODO [F005][S003]
# Feature: Balance Sync & Integrations
# Step: WhatsApp balance / renewal reminder
# Logic: Add a scheduled reminder job for low remaining paid lessons and upcoming
#        installment due dates. Do not remind for unpaid future PIN tranches until
#        staff marks that installment `paid`; use an idempotency key such as
#        student_id + course_id + reminder_type + HK business date.


# [F009][S002]
# Feature: Scheduled course & enrollment PINs
# Step: Allocate ``checkin_pin`` unique on this course (no two students share) and
#       unique per student across all enrollments so PIN resolution is unambiguous.
def allocate_enrollment_pin(
    db: Session,
    enrollment_id: int | None,
    student_id: int,
    *,
    peer_branch_id: int,
    peer_coach_id: int,
    peer_title: str,
    peer_series_start: date | None,
    avoid_pins: frozenset[str] | None = None,
) -> str:
    """Allocate a PIN unique among same-class peers, this student's rows, and any ``avoid_pins``."""
    reserved = frozenset(avoid_pins or ())
    peers_q = db.query(CourseEnrollment).filter(
        CourseEnrollment.branch_id == peer_branch_id,
        CourseEnrollment.coach_id == peer_coach_id,
        CourseEnrollment.title == peer_title,
        CourseEnrollment.series_start_date == peer_series_start,
    )
    if enrollment_id is not None:
        peers_q = peers_q.filter(CourseEnrollment.id != enrollment_id)
    peers_course = peers_q.all()
    peers_student = db.query(CourseEnrollment).filter(CourseEnrollment.student_id == student_id).all()
    for _ in range(200):
        pin = f"{secrets.randbelow(90000) + 10000}"
        if pin in reserved:
            continue
        if any(_enrollment_matches_class_pin(e, pin) for e in peers_course):
            continue
        if any(_enrollment_matches_class_pin(e, pin) for e in peers_student):
            continue
        return pin
    raise HTTPException(status_code=500, detail="Could not allocate class PIN.")


def _lesson_segment_ranges(total_lessons: int, n_segments: int) -> list[tuple[int, int]]:
    """Inclusive 1-based lesson indices per installment (split remainder across first tranches)."""
    tl = max(10, total_lessons)
    n = max(1, min(5, n_segments))
    if n == 1:
        return [(1, tl)]
    remainder = tl % n
    base = tl // n
    sizes = [base + (1 if i < remainder else 0) for i in range(n)]
    out: list[tuple[int, int]] = []
    cur = 1
    for sz in sizes:
        out.append((cur, cur + sz - 1))
        cur += sz
    return out


def _issue_confirmed_course_pins(db: Session, enrollment: CourseEnrollment) -> None:
    """[F003][S002] Issue a distinct later PIN only after confirmed payment; retain existing paid PINs."""
    rows = json.loads(enrollment.segment_pins_json or "[]")
    reserved = {str(r.get("pin")) for r in rows if r.get("pin")}
    for row in rows:
        if row.get("pin") or not row.get("paid"):
            continue
        row["pin"] = allocate_enrollment_pin(
            db, enrollment.id, enrollment.student_id, peer_branch_id=enrollment.branch_id,
            peer_coach_id=enrollment.coach_id, peer_title=enrollment.title,
            peer_series_start=enrollment.series_start_date, avoid_pins=frozenset(reserved),
        )
        reserved.add(row["pin"])
    if rows:
        enrollment.segment_pins_json = json.dumps(rows, ensure_ascii=False)


def _course_no_upload_nos(enr: CourseEnrollment) -> set[int]:
    """[F004][S002] Installment periods the Admin ticked 「唔需要上傳文件」 for (JSON column)."""
    raw = getattr(enr, "no_upload_installment_nos_json", None)
    if not raw:
        return set()
    try:
        rows = json.loads(raw)
    except json.JSONDecodeError:
        return set()
    if not isinstance(rows, list):
        return set()
    out: set[int] = set()
    for item in rows:
        try:
            out.add(int(item))
        except (TypeError, ValueError):
            continue
    return out


def _set_course_no_upload_nos(enr: CourseEnrollment, nos: set[int]) -> None:
    enr.no_upload_installment_nos_json = json.dumps(sorted(nos), ensure_ascii=False)


def _default_installment_reminder_lesson(lesson_from: int, lesson_to: int) -> int:
    """[F003][S003] Reminder fires one lesson before each tranche boundary by default."""
    if lesson_to <= lesson_from:
        return lesson_to
    return max(lesson_from, lesson_to - 1)


def _enrollment_matches_class_pin(enr: CourseEnrollment, pin: str) -> bool:
    """True if ``pin`` matches primary enrollment PIN or any installment-segment PIN."""
    p = pin.strip()
    if enr.checkin_pin == p:
        return True
    raw = getattr(enr, "segment_pins_json", None)
    if not raw:
        return False
    try:
        rows = json.loads(raw)
    except json.JSONDecodeError:
        return False
    if not isinstance(rows, list):
        return False
    for row in rows:
        if isinstance(row, dict) and str(row.get("pin", "")).strip() == p:
            return True
    return False


def _segment_paid_for_matched_pin(enr: CourseEnrollment, pin: str) -> bool:
    """[F003][S002]
    Segment PIN must belong to an installment marked paid (except legacy rows: missing paid → installment 1 only).
    Logic: Scheduled package multi-PIN gated until staff marks installments collected via PATCH.
    """
    p = pin.strip()
    raw = getattr(enr, "segment_pins_json", None)
    if not raw:
        return True
    try:
        rows = json.loads(raw)
    except json.JSONDecodeError:
        return True
    if not isinstance(rows, list) or len(rows) == 0:
        return True

    seg: dict | None = None
    for row in rows:
        if isinstance(row, dict) and str(row.get("pin", "")).strip() == p:
            seg = row
            break
    if seg is None and enr.checkin_pin == p:
        seg = next((r for r in rows if isinstance(r, dict) and int(r.get("installment_no") or 0) == 1), None)
    if seg is None or not isinstance(seg, dict):
        return False

    ino = int(seg.get("installment_no") or 0)
    if ino == 1:
        return True  # [F003][S002] First-tranche grace is separate from actual payment status.
    pr = seg.get("paid")
    if pr is None:
        return ino <= 1
    return bool(pr)


def _add_calendar_months(d: date, months: int) -> date:
    y, month = d.year, d.month + months
    while month > 12:
        y += 1
        month -= 12
    while month < 1:
        y -= 1
        month += 12
    last = calendar.monthrange(y, month)[1]
    return date(y, month, min(d.day, last))


def _membership_expiry_iso(package_sessions: int) -> str:
    """Match ``computeMembershipExpiryIso`` (10→+3 months, 30→+6 months, from today)."""
    start = datetime.utcnow().date()
    months_add = 3 if package_sessions == 10 else 6
    end_d = _add_calendar_months(start, months_add)
    dt = datetime(end_d.year, end_d.month, end_d.day, 12, 0, 0, tzinfo=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _register_v1_health_notes(payload: StudentRegisterV1) -> str:
    parts = [
        f"HKID: {payload.hkid.strip()}",
        f"Emergency: {payload.emergency_contact_name.strip()} / {payload.emergency_contact_phone.strip()}",
        f"Form type: {payload.form_type}",
        "Digital signature (step 3): canvas image saved",
        f"PAR-Q JSON: {json.dumps(payload.parq.model_dump(), ensure_ascii=False)}",
    ]
    em = (payload.email or "").strip()
    if em:
        parts.insert(2, f"Email: {em}")
    clr = (payload.medical_clearance_file_name or "").strip()
    if clr:
        parts.append(f"Medical clearance file: {clr}")
    rn = (payload.renewal_notes or "").strip()
    if rn:
        parts.append(f"Renewal notes: {rn}")
    return "\n".join(parts)


def _active_branches_filter():
    return ~Branch.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "branches"))


def allocate_branch_code(db: Session, preferred: str | None, name: str) -> str:
    raw = (preferred or "").strip().upper()
    if not raw:
        ascii_part = "".join(ch for ch in name.upper() if ch.isalnum())[:12]
        raw = ascii_part or f"BR{secrets.randbelow(9000) + 1000}"
    raw = raw[:32]
    if not db.query(Branch).filter(Branch.code == raw).filter(_active_branches_filter()).first():
        return raw
    for i in range(2, 100):
        candidate = f"{raw[:28]}{i}"
        if not db.query(Branch).filter(Branch.code == candidate).filter(_active_branches_filter()).first():
            return candidate
    raise HTTPException(status_code=409, detail="Branch code already exists.")


def normalize_hkid(raw: str) -> str:
    return "".join((raw or "").upper().split())


def normalize_hk_phone_local_eight(raw: str | None) -> str | None:
    """[F001][S001] Parse HK mobile to 8 local digits; accept +852 / 852 / bare 8."""
    digits = "".join(ch for ch in (raw or "") if ch.isdigit())
    if len(digits) == 11 and digits.startswith("852"):
        tail = digits[3:]
        return tail if len(tail) == 8 else None
    if len(digits) == 8:
        return digits
    return None


def canonical_hk_mobile_e164(raw: str | None) -> str | None:
    """[F001][S001] Canonical DB form for student/coach mobiles: ``+852XXXXXXXX``."""
    local = normalize_hk_phone_local_eight(raw)
    return f"+852{local}" if local else None


def _require_hk_mobile_e164(raw: str | None, *, field_label: str = "電話") -> str:
    """[F011][S002] Coach/student write path — reject non-HK mobiles; persist ``+852…``."""
    e164 = canonical_hk_mobile_e164(raw)
    if not e164:
        raise HTTPException(
            status_code=400,
            detail=f"{field_label}須為香港 8 位手機號碼（請填 +852xxxxxxxx 或只填八位數字）。",
        )
    return e164


def _hk_phone_lookup_variants(local_eight: str) -> list[str]:
    """比對資料庫內現有紀錄可能存 8 位、+852 或 852 前置。"""
    return [local_eight, f"+852{local_eight}", f"852{local_eight}"]


def _backfill_student_phones_e164(db: Session) -> int:
    """[F005][S003] Persist +852 on student.phone in DB — WhatsApp must not invent country code at send.

    Skips live duplicates; frees soft-deleted holders of the same E.164 so active rows can upgrade.
    """
    deleted_ids = {
        int(row[0])
        for row in db.query(DeletedRecord.entity_id)
        .filter(DeletedRecord.entity_type == "students")
        .all()
    }
    students = db.query(Student).order_by(Student.id.asc()).all()
    phone_owner: dict[str, Student] = {st.phone: st for st in students if st.phone}
    n = 0
    skipped = 0
    for st in students:
        canonical = canonical_hk_mobile_e164(st.phone)
        if not canonical or st.phone == canonical:
            continue
        digits = "".join(ch for ch in (st.phone or "") if ch.isdigit())
        if not (len(digits) == 8 or (len(digits) == 11 and digits.startswith("852"))):
            continue
        owner = phone_owner.get(canonical)
        if owner is not None and owner.id != st.id:
            if owner.id in deleted_ids:
                # Free unique index so the live 8-digit row can take +852…
                freed = f"{canonical[:18]}~{owner.id}"[:30]
                owner.phone = freed
                phone_owner.pop(canonical, None)
                phone_owner[freed] = owner
            else:
                skipped += 1
                log_event(
                    "student_phone_e164_skip_dup",
                    student_id=st.id,
                    phone=canonical,
                    owner_id=owner.id,
                )
                continue
        old = st.phone
        st.phone = canonical
        phone_owner.pop(old, None)
        phone_owner[canonical] = st
        n += 1
    if n or skipped:
        log_event("student_phone_e164_backfill", updated=n, skipped_dup=skipped)
    return n


def _backfill_coach_phones_e164(db: Session) -> int:
    """[F011][S002] Persist +852 on coach.phone (same canonical form as students)."""
    deleted_ids = {
        int(row[0])
        for row in db.query(DeletedRecord.entity_id)
        .filter(DeletedRecord.entity_type == "coaches")
        .all()
    }
    coaches = db.query(Coach).order_by(Coach.id.asc()).all()
    phone_owner: dict[str, Coach] = {c.phone: c for c in coaches if c.phone}
    n = 0
    skipped = 0
    for coach in coaches:
        if coach.id in deleted_ids:
            continue
        canonical = canonical_hk_mobile_e164(coach.phone)
        if not canonical or coach.phone == canonical:
            continue
        digits = "".join(ch for ch in (coach.phone or "") if ch.isdigit())
        if not (len(digits) == 8 or (len(digits) == 11 and digits.startswith("852"))):
            continue
        owner = phone_owner.get(canonical)
        if owner is not None and owner.id != coach.id:
            if owner.id in deleted_ids:
                freed = f"{canonical[:18]}~{owner.id}"[:30]
                owner.phone = freed
                phone_owner.pop(canonical, None)
                phone_owner[freed] = owner
            else:
                skipped += 1
                log_event(
                    "coach_phone_e164_skip_dup",
                    coach_id=coach.id,
                    phone=canonical,
                    owner_id=owner.id,
                )
                continue
        old = coach.phone
        coach.phone = canonical
        phone_owner.pop(old, None)
        phone_owner[canonical] = coach
        n += 1
    if n or skipped:
        log_event("coach_phone_e164_backfill", updated=n, skipped_dup=skipped)
    return n


def _student_import_has_name_column(fieldnames: list[str]) -> bool:
    """[F001][S003] Detect whether uploaded headers include a student name column."""
    keys = {(h or "").strip().lstrip("\ufeff").lower() for h in fieldnames if h}
    return bool(keys & {"name", "full_name", "會員", "姓名"})


def _student_import_skip_message(
    row_no: int,
    code: str,
    *,
    field: str = "",
    name: str = "",
    phone: str = "",
    detail: str = "",
) -> str:
    """[F001][S003] Human-readable skip reason for admin import feedback."""
    labels = {
        "missing_name": "缺少姓名",
        "missing_phone": "缺少有效電話",
        "phone_exists_name_mismatch": "電話已存在但姓名唔同",
        "db_conflict": "資料庫衝突",
    }
    parts = [f"第{row_no}行", labels.get(code, code)]
    if field:
        parts.append(f"欄位「{field}」")
    if phone:
        parts.append(f"電話 {phone}")
    if name:
        parts.append(f"CSV 姓名 {name}")
    if detail:
        parts.append(detail)
    head = "：".join(parts[:2])
    tail = "；".join(parts[2:])
    return f"{head} — {tail}" if tail else head


def _normalize_student_csv_name(name: str | None) -> str:
    """CSV 學員比對：去頭尾空白後 casefold，須與電話同時吻合才更新。"""
    return (name or "").strip().casefold()


def get_student_by_hkid_or_404(db: Session, hkid: str) -> Student:
    normalized = normalize_hkid(hkid)
    student = db.query(Student).filter(Student.hkid == normalized).first()
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Member not found.")
    return student


def _student_from_trial_class_payload(db: Session, payload: TrialClassCreate) -> Student:
    deleted_ids_sq = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    if payload.student_id is not None:
        st = db.query(Student).filter(~Student.id.in_(deleted_ids_sq), Student.id == payload.student_id).first()
        if st is None:
            raise HTTPException(status_code=404, detail="Student not found.")
        return st
    ph = (payload.student_phone or "").strip()
    if ph:
        local = normalize_hk_phone_local_eight(ph)
        if not local:
            raise HTTPException(
                status_code=400,
                detail="電話須為香港 8 位手機號碼（請填 +852xxxxxxxx 或只填八位數字）。",
            )
        variants = _hk_phone_lookup_variants(local)
        st = db.query(Student).filter(~Student.id.in_(deleted_ids_sq), Student.phone.in_(variants)).first()
        if st is None:
            raise HTTPException(status_code=404, detail="找不到此電話的學員。")
        return st
    hk = (payload.member_hkid or "").strip()
    if hk:
        return get_student_by_hkid_or_404(db, hk)
    raise HTTPException(status_code=400, detail="缺少學員識別。")


def _resolve_active_course_category(db: Session, category_id: int | None) -> CourseCategory:
    """[F011][S001] Resolve an enabled course category for trial / renewal flows."""
    if category_id is not None:
        row = db.get(CourseCategory, category_id)
        if row is None or row.is_deleted or not row.is_active:
            raise HTTPException(status_code=400, detail="Invalid course_category_id.")
        return row
    row = (
        db.query(CourseCategory)
        .filter(CourseCategory.is_active.is_(True), CourseCategory.is_deleted.is_(False))
        .order_by(CourseCategory.id.asc())
        .first()
    )
    if row is None:
        raise HTTPException(status_code=500, detail="course_categories 未初始化，請聯絡管理員。")
    return row


def _trial_records_from_audit(db: Session, student_id: int) -> list[dict]:
    """[F002][S001] Trial history stored in audit logs after dropping zomate_fs_trial_classes."""
    rows = (
        db.query(AuditLog)
        .filter(
            AuditLog.student_id == student_id,
            AuditLog.action.in_(("trial_class_create", "coach_trial_quota_grant")),
        )
        .order_by(AuditLog.created_at.desc())
        .limit(200)
        .all()
    )
    coach_ids = [r.coach_id for r in rows if r.coach_id is not None]
    coaches = {c.id: c.full_name for c in db.query(Coach).filter(Coach.id.in_(coach_ids)).all()} if coach_ids else {}
    branch_ids: list[int] = []
    for row in rows:
        try:
            detail = json.loads(row.detail or "{}")
        except json.JSONDecodeError:
            detail = {}
        bid = detail.get("branch_id")
        if isinstance(bid, int):
            branch_ids.append(bid)
    branches = {b.id: b.name for b in db.query(Branch).filter(Branch.id.in_(branch_ids)).all()} if branch_ids else {}
    out: list[dict] = []
    for row in rows:
        try:
            detail = json.loads(row.detail or "{}")
        except json.JSONDecodeError:
            detail = {}
        cat_id = detail.get("course_category_id")
        cat_name = detail.get("course_category_name")
        if cat_id and not cat_name:
            cat = db.get(CourseCategory, cat_id)
            cat_name = cat.name if cat else None
        branch_id = detail.get("branch_id")
        out.append(
            {
                "id": row.id,
                "type": detail.get(
                    "type",
                    "coach_quota_1" if row.action == "coach_trial_quota_grant" else "TRIAL",
                ),
                "coach_id": row.coach_id or detail.get("coach_id"),
                "coach_name": coaches.get(row.coach_id) if row.coach_id is not None else None,
                "branch_id": branch_id,
                "branch_name": branches.get(branch_id) if isinstance(branch_id, int) else None,
                "course_category_id": cat_id,
                "course_category_name": cat_name,
                "trial_kind_id": cat_id,
                "trial_kind_label_zh": cat_name,
                "class_date": detail.get("class_date"),
                "note": detail.get("note"),
                "created_at": row.created_at.isoformat(),
            }
        )
    return out


def _enrolled_students_for_coaches(db: Session, coach_ids: list[int]) -> dict[int, list[CoachEnrolledStudentOut]]:
    """[F002][S001]
    Feature: Course Entry & Automation
    Step: Admin coach grid — course enrollments plus /register onboarding coach picks.
    Logic: Distinct (coach_id, student_id) via CourseEnrollment ∪ CategoryEnrollment notes.
    """
    if not coach_ids:
        return {}
    rows = (
        db.query(CourseEnrollment.coach_id, Student.id, Student.full_name, Student.phone)
        .join(Student, Student.id == CourseEnrollment.student_id)
        .filter(CourseEnrollment.coach_id.in_(coach_ids))
        .order_by(CourseEnrollment.coach_id, Student.full_name, Student.id)
        .all()
    )
    seen: dict[int, set[int]] = {}
    out: dict[int, list[CoachEnrolledStudentOut]] = {}
    for cid, sid, name, phone in rows:
        bucket = seen.setdefault(cid, set())
        if sid in bucket:
            continue
        bucket.add(sid)
        out.setdefault(cid, []).append(
            CoachEnrolledStudentOut(id=int(sid), full_name=name, phone=phone or "")
        )
    for cid in coach_ids:
        bucket = seen.setdefault(cid, set())
        for st, _cat in students_onboarded_to_coach(db, cid):
            if st.id in bucket:
                continue
            bucket.add(st.id)
            out.setdefault(cid, []).append(
                CoachEnrolledStudentOut(id=int(st.id), full_name=st.full_name, phone=st.phone or "")
            )
        if cid in out:
            out[cid].sort(key=lambda r: (r.full_name.lower(), r.id))
    return out


def _coach_skill_category_ids(db: Session, coach_id: int) -> list[int]:
    """[F011][S002] Course category IDs this coach is permitted to teach."""
    rows = (
        db.query(CoachSkill.course_category_id)
        .filter(CoachSkill.coach_id == coach_id)
        .order_by(CoachSkill.course_category_id.asc())
        .all()
    )
    return [int(r[0]) for r in rows]


def _set_coach_skills(db: Session, coach_id: int, category_ids: list[int]) -> list[int]:
    """[F011][S002] Replace coach skill mappings; return normalized category id list."""
    unique_ids = sorted({int(cid) for cid in category_ids if int(cid) > 0})
    if unique_ids:
        active = (
            db.query(CourseCategory.id)
            .filter(
                CourseCategory.id.in_(unique_ids),
                CourseCategory.is_active.is_(True),
                CourseCategory.is_deleted.is_(False),
            )
            .all()
        )
        valid = {int(r[0]) for r in active}
        invalid = [cid for cid in unique_ids if cid not in valid]
        if invalid:
            raise HTTPException(status_code=400, detail=f"Invalid or inactive course category ids: {invalid}")
        unique_ids = sorted(valid)
    db.query(CoachSkill).filter(CoachSkill.coach_id == coach_id).delete(synchronize_session=False)
    for cid in unique_ids:
        db.add(CoachSkill(coach_id=coach_id, course_category_id=cid))
    return unique_ids


def _assert_coach_teaches_category(db: Session, coach_id: int, category_id: int) -> None:
    """[F011][S002] Registration — selected category must be ticked on coach skills."""
    skill_rows = _coach_skill_category_ids(db, coach_id)
    if not skill_rows:
        raise HTTPException(status_code=400, detail="此教練未獲分配任何課程種類，請聯絡職員。")
    if category_id not in skill_rows:
        raise HTTPException(status_code=400, detail="所選課程種類未分配俾此教練，請重新選擇。")


def coach_row_to_out(
    db: Session,
    coach: Coach,
    *,
    enrolled_students: list[CoachEnrolledStudentOut] | None = None,
) -> CoachOut:
    bn: str | None = None
    if coach.branch_id is not None:
        br = db.get(Branch, coach.branch_id)
        if br is not None and not _is_deleted(db, "branches", br.id):
            bn = br.name
    login_user = _coach_login_user(db, coach.id)
    return CoachOut(
        id=coach.id,
        full_name=coach.full_name,
        phone=coach.phone,
        specialty=coach.specialty,
        active=coach.active,
        branch_id=coach.branch_id,
        branch_name=bn,
        hire_date=coach.hire_date,
        login_username=login_user.username if login_user else None,
        created_at=coach.created_at,
        enrolled_students=list(enrolled_students or ()),
        skill_category_ids=_coach_skill_category_ids(db, coach.id),
    )


def _file_url(relative_path: str | None) -> str | None:
    if not relative_path:
        return None
    path = f"/uploads/{relative_path}"
    public_base = settings.public_base_url.strip().rstrip("/")
    return f"{public_base}{path}" if public_base else path


def _signature_relative_path(stored: str | None) -> str | None:
    """Normalize legacy ``/uploads/...`` values to storage-relative paths."""
    if not stored:
        return None
    value = stored.strip()
    if value.startswith("/uploads/"):
        return value[len("/uploads/") :]
    if value.startswith("uploads/"):
        return value[len("uploads/") :]
    return value or None


def _read_upload_blob(relative_path: str | None) -> tuple[bytes | None, str | None]:
    """[F007][S004] Q4.2 — read a just-saved upload so it can be mirrored into Postgres."""
    rel = _signature_relative_path(relative_path)
    if not rel:
        return None, None
    try:
        data = (UPLOADS_DIR / rel).read_bytes()
    except OSError:
        return None, None
    return data, _upload_media_type(rel)


def _signature_image_for_member(student: Student, blob_present: bool | None = None) -> str | None:
    """[F001][S004] Stable API URL for canvas signature (blob or disk)."""
    blob = getattr(student, "signature_image_blob", None) if blob_present is None else blob_present
    relative_path = _signature_relative_path(student.signature_image_url)
    has_file = bool(relative_path and (UPLOADS_DIR / relative_path).is_file())
    if not blob and not has_file:
        return None
    if student.id:
        path = f"/api/members/by-id/{student.id}/signature"
        public_base = settings.public_base_url.strip().rstrip("/")
        return f"{public_base}{path}" if public_base else path
    if blob:
        encoded = base64.b64encode(blob).decode("ascii")
        return f"data:image/png;base64,{encoded}"
    return _file_url(relative_path)


def _save_signature_image(data_url: str, student_id: int) -> str:
    """[F001][S004] Persist canvas signature PNG to disk; return relative path only (no DB blob)."""
    prefix = "data:image/png;base64,"
    raw = data_url.strip()
    if not raw.startswith(prefix):
        raise HTTPException(status_code=400, detail="簽名格式不正確，請清除後重新簽署。")
    try:
        payload = base64.b64decode(raw[len(prefix) :], validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="簽名資料損壞，請清除後重新簽署。") from exc
    if len(payload) > 9_000_000:
        raise HTTPException(status_code=413, detail="簽名圖檔過大，請清除後重新簽署。")
    relative_dir = f"signatures/{student_id}"
    out_dir = UPLOADS_DIR / relative_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    filename = f"sig_{student_id}_{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}.png"
    relative_path = f"{relative_dir}/{filename}"
    try:
        (UPLOADS_DIR / relative_path).write_bytes(payload)
    except OSError:
        pass
    return relative_path


def _apply_signature_image(student: Student, data_url: str | None) -> None:
    """[F001][S004] Persist signature PNG when provided; empty = skip (staff 候補 later)."""
    raw = (data_url or "").strip()
    if not raw:
        return
    prefix = "data:image/png;base64,"
    if not raw.startswith(prefix):
        raise HTTPException(status_code=400, detail="Signature must be a PNG canvas data URL.")
    try:
        payload = base64.b64decode(raw[len(prefix) :], validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid signature image data.") from exc
    # Allow up to ~9MB decoded (~12M base64 data URL); still guard runaway payloads.
    if len(payload) > 9_000_000:
        raise HTTPException(status_code=413, detail="Signature image is too large.")
    student.signature_image_blob = payload
    relative_path = _save_signature_image(data_url or raw, student.id)
    student.signature_image_url = relative_path


def _save_upload_file(file: UploadFile, kind: str, hkid: str, max_bytes: int) -> str:
    return storage_service.save_upload(file, kind, hkid, max_bytes=max_bytes)


def _is_active_member(db: Session, student_id: int) -> bool:
    cutoff = datetime.utcnow() - timedelta(days=ACTIVE_MEMBER_DAYS)
    return (
        db.query(CheckinLog.id)
        .filter(CheckinLog.student_id == student_id, CheckinLog.created_at >= cutoff)
        .first()
        is not None
    )


def _package_status_from_counts(active_category_count: int, scheduled_course_count: int) -> str:
    if active_category_count and scheduled_course_count:
        return f"Active package + {scheduled_course_count} scheduled course(s)"
    if active_category_count:
        return "Active package"
    if scheduled_course_count:
        return f"{scheduled_course_count} scheduled course(s)"
    return "No active package"


def _member_package_status(db: Session, student_id: int) -> str:
    """[F001][S003]
    Feature: Student Onboarding
    Step: Admin member list package status
    Logic: Summarize category/course enrollments into a compact roster label.
    """
    active_category_count = (
        db.query(func.count(CategoryEnrollment.id))
        .filter(CategoryEnrollment.student_id == student_id, CategoryEnrollment.status == "active")
        .scalar()
        or 0
    )
    scheduled_course_count = (
        db.query(func.count(CourseEnrollment.id))
        .filter(CourseEnrollment.student_id == student_id)
        .scalar()
        or 0
    )
    return _package_status_from_counts(int(active_category_count), int(scheduled_course_count))


def _student_last_checkin_iso(db: Session, student_id: int) -> str | None:
    """[F001][S003] Latest check-in timestamp for admin roster context."""
    last_at = (
        db.query(func.max(CheckinLog.created_at))
        .filter(CheckinLog.student_id == student_id)
        .scalar()
    )
    return last_at.isoformat() if last_at else None


def _student_home_branch_code(db: Session, student: Student) -> str | None:
    """[F001][S001] SW/TST code from registration home branch."""
    bid = getattr(student, "branch_id", None)
    if not bid:
        return None
    branch = db.get(Branch, bid)
    return branch.code if branch else None


def _batch_onboarding_labels(db: Session, students: list[Student]) -> dict[int, tuple]:
    """[F002][S001] Resolve onboarding coach/category for a whole page with ~5 queries (no per-row lookups)."""
    from .payment_records import _ONBOARDING_COACH_RE, _coach_label_from_health_notes, _coach_slug

    ids = [s.id for s in students]
    if not ids:
        return {}
    enrollments = (
        db.query(CategoryEnrollment)
        .filter(CategoryEnrollment.student_id.in_(ids), CategoryEnrollment.notes.isnot(None))
        .order_by(CategoryEnrollment.id.desc())
        .all()
    )
    by_student: dict[int, list[CategoryEnrollment]] = {}
    for enr in enrollments:
        by_student.setdefault(enr.student_id, []).append(enr)

    cat_ids = {enr.course_category_id for enr in enrollments if enr.course_category_id}
    categories = (
        {c.id: c for c in db.query(CourseCategory).filter(CourseCategory.id.in_(cat_ids)).all()}
        if cat_ids
        else {}
    )
    coaches = db.query(Coach).all()
    coach_by_id = {c.id: c for c in coaches}
    coach_by_slug: dict[str, Coach] = {}
    for coach in coaches:
        if not coach.active:
            continue
        coach_by_slug.setdefault(_coach_slug(coach.full_name), coach)
        uname = "".join(ch for ch in coach.full_name.lower() if ch.isalnum())
        if uname:
            coach_by_slug.setdefault(uname, coach)
    users = {u.username: u for u in db.query(AppUser).filter(AppUser.coach_id.isnot(None)).all()}

    latest_renewal: dict[int, RenewalRecord] = {}
    for rr in (
        db.query(RenewalRecord)
        .filter(RenewalRecord.student_id.in_(ids), RenewalRecord.coach_id.isnot(None))
        .order_by(RenewalRecord.id.desc())
        .all()
    ):
        latest_renewal.setdefault(rr.student_id, rr)

    def resolve(raw: str | None) -> tuple[int | None, str | None]:
        token = (raw or "").strip()
        if not token:
            return None, None
        if token.isdigit():
            coach = coach_by_id.get(int(token))
            if coach:
                return coach.id, coach.full_name
        slug = token.lower()
        user = users.get(slug)
        if user and user.coach_id and int(user.coach_id) in coach_by_id:
            coach = coach_by_id[int(user.coach_id)]
            return coach.id, coach.full_name
        coach = coach_by_slug.get(slug)
        if coach:
            return coach.id, coach.full_name
        return None, None

    out: dict[int, tuple] = {}
    for student in students:
        coach_id: int | None = None
        coach_name: str | None = None
        for enr in by_student.get(student.id, []):
            match = _ONBOARDING_COACH_RE.search(enr.notes or "")
            if not match:
                continue
            resolved_id, resolved_name = resolve(match.group(1))
            if resolved_id is not None:
                coach_id, coach_name = resolved_id, resolved_name
                break
        if coach_id is None:
            label = _coach_label_from_health_notes(student.health_notes)
            if label:
                resolved_id, resolved_name = resolve(label)
                if resolved_id is not None:
                    coach_id, coach_name = resolved_id, resolved_name
        if coach_id is None:
            rr = latest_renewal.get(student.id)
            if rr and rr.coach_id:
                coach = coach_by_id.get(rr.coach_id)
                coach_id = rr.coach_id
                coach_name = coach.full_name if coach else rr.coach_name

        cat_id: int | None = None
        cat_name: str | None = None
        for enr in by_student.get(student.id, []):
            if not _ONBOARDING_COACH_RE.search(enr.notes or ""):
                continue
            cat = categories.get(enr.course_category_id) if enr.course_category_id else None
            cat_id = enr.course_category_id
            cat_name = cat.name if cat else None
            break
        out[student.id] = (coach_id, coach_name, cat_id, cat_name)
    return out


def _roster_context(db: Session, students: list[Student]) -> dict:
    """[F001][S003] Page-level roster facts in ~10 queries; avoids the 10-per-student N+1 hang."""
    ids = [s.id for s in students]
    if not ids:
        return {
            "balances": {},
            "last_checkins": {},
            "active": set(),
            "categories": {},
            "courses": {},
            "branches": {},
            "signatures": {},
            "onboarding": {},
        }
    balances = {
        sid: int(total or 0)
        for sid, total in db.query(
            LessonLedgerEntry.student_id,
            func.coalesce(func.sum(LessonLedgerEntry.delta_lessons), 0),
        )
        .filter(LessonLedgerEntry.student_id.in_(ids))
        .group_by(LessonLedgerEntry.student_id)
        .all()
    }
    last_checkins = dict(
        db.query(CheckinLog.student_id, func.max(CheckinLog.created_at))
        .filter(CheckinLog.student_id.in_(ids))
        .group_by(CheckinLog.student_id)
        .all()
    )
    cutoff = datetime.utcnow() - timedelta(days=ACTIVE_MEMBER_DAYS)
    active_ids = {
        sid
        for (sid,) in db.query(CheckinLog.student_id)
        .filter(CheckinLog.student_id.in_(ids), CheckinLog.created_at >= cutoff)
        .distinct()
        .all()
    }
    category_counts = dict(
        db.query(CategoryEnrollment.student_id, func.count(CategoryEnrollment.id))
        .filter(CategoryEnrollment.student_id.in_(ids), CategoryEnrollment.status == "active")
        .group_by(CategoryEnrollment.student_id)
        .all()
    )
    course_counts = dict(
        db.query(CourseEnrollment.student_id, func.count(CourseEnrollment.id))
        .filter(CourseEnrollment.student_id.in_(ids))
        .group_by(CourseEnrollment.student_id)
        .all()
    )
    branch_ids = sorted({s.branch_id for s in students if s.branch_id})
    branches = (
        {b.id: b for b in db.query(Branch).filter(Branch.id.in_(branch_ids)).all()} if branch_ids else {}
    )
    signatures = dict(
        db.query(Student.id, Student.signature_image_blob.isnot(None)).filter(Student.id.in_(ids)).all()
    )
    return {
        "balances": balances,
        "last_checkins": last_checkins,
        "active": active_ids,
        "categories": category_counts,
        "courses": course_counts,
        "branches": branches,
        "signatures": signatures,
        "onboarding": _batch_onboarding_labels(db, students),
    }


def _member_dict(
    student: Student,
    *,
    branch: Branch | None,
    lesson_balance: int,
    is_active: bool,
    package_status: str,
    last_checkin_iso: str | None,
    signature_url: str | None,
    onboarding: tuple[int | None, str | None, int | None, str | None],
) -> dict:
    ob_coach_id, ob_coach_name, ob_cat_id, ob_cat_name = onboarding
    trial_q = getattr(student, "coach_trial_quota_remaining", 1)
    return {
        "id": student.id,
        "hkid": student.hkid,
        "full_name": student.full_name,
        "phone": student.phone,
        "email": student.email,
        "gender": student.gender,
        "date_of_birth": student.date_of_birth.isoformat() if student.date_of_birth else None,
        "emergency_contact_name": student.emergency_contact_name,
        "emergency_contact_relationship": student.emergency_contact_relationship,
        "emergency_contact_phone": student.emergency_contact_phone,
        "lesson_balance": lesson_balance,
        "coach_trial_quota_remaining": int(trial_q),
        "photo_path": student.photo_path,
        "photo_url": _file_url(student.photo_path),
        "signature_image_url": signature_url,
        "used_mobile_number": student.used_mobile_number,
        "is_active": is_active,
        "current_course_package_status": package_status,
        "last_checkin_at": last_checkin_iso,
        "created_at": student.created_at.isoformat(),
        "medical_clearance_status": getattr(student, "medical_clearance_status", None) or "not_required",
        "parq_any_yes": _student_parq_any_yes(student),
        "onboarding_coach_id": ob_coach_id,
        "onboarding_coach_name": ob_coach_name,
        "onboarding_course_category_id": ob_cat_id,
        "onboarding_course_category_name": ob_cat_name,
        "whatsapp_reminder_opt_in": bool(getattr(student, "whatsapp_reminder_opt_in", False)),
        "branch_id": student.branch_id,
        "branch_code": branch.code if branch else None,
        "branch_name": branch.name if branch else None,
        "display_name": format_student_display_name(student, branch.code if branch else None),
    }


def student_to_member_dicts(db: Session, students: list[Student]) -> list[dict]:
    """[F001][S003] Batched member dicts for roster pages — one query set per page."""
    ctx = _roster_context(db, students)
    out: list[dict] = []
    for student in students:
        last_checkin = ctx["last_checkins"].get(student.id)
        out.append(
            _member_dict(
                student,
                branch=ctx["branches"].get(student.branch_id) if student.branch_id else None,
                lesson_balance=ctx["balances"].get(student.id, 0),
                is_active=student.id in ctx["active"],
                package_status=_package_status_from_counts(
                    int(ctx["categories"].get(student.id, 0)),
                    int(ctx["courses"].get(student.id, 0)),
                ),
                last_checkin_iso=last_checkin.isoformat() if last_checkin else None,
                signature_url=_signature_image_for_member(
                    student, ctx["signatures"].get(student.id, False)
                ),
                onboarding=ctx["onboarding"].get(student.id, (None, None, None, None)),
            )
        )
    return out


def student_to_member_dict(db: Session, student: Student) -> dict:
    """[F001][S003]
    Member dict for admin / public profile. Sign-in PINs are **per course enrollment** only.
    """
    return student_to_member_dicts(db, [student])[0]


def _student_parq_any_yes(student: Student) -> bool:
    """[F001][S002] Whether PAR-Q has any「是」for admin roster badges."""
    raw = getattr(student, "parq_json", None)
    if raw:
        try:
            parq = json.loads(raw)
            if isinstance(parq, dict):
                return parq_dict_any_yes(parq)
        except json.JSONDecodeError:
            pass
    parq = parse_parq_from_health_notes(student.health_notes)
    return parq_dict_any_yes(parq) if parq else False


def student_to_student_out(db: Session, student: Student) -> StudentOut:
    """[F007][S002] API model includes ``lesson_balance`` computed from ``zomate_fs_lesson_ledger`` (not a table column)."""
    return StudentOut(
        id=student.id,
        full_name=student.full_name,
        hkid=student.hkid,
        phone=student.phone,
        email=student.email,
        date_of_birth=student.date_of_birth,
        emergency_contact_name=student.emergency_contact_name,
        emergency_contact_phone=student.emergency_contact_phone,
        health_notes=student.health_notes,
        disclaimer_accepted=student.disclaimer_accepted,
        photo_path=student.photo_path,
        signature_image_url=_signature_image_for_member(student),
        lesson_balance=_lesson_balance_sum(db, student.id),
        face_id_external=student.face_id_external,
        created_at=student.created_at,
    )


def _active_installment_plan_for_category(
    db: Session, category_enrollment_id: int
) -> InstallmentPlan | None:
    """[F004][S002] Latest active category installment plan for an imported old package."""
    return (
        db.query(InstallmentPlan)
        .options(joinedload(InstallmentPlan.payments))
        .filter(
            InstallmentPlan.enrollment_id == category_enrollment_id,
            InstallmentPlan.status == "active",
        )
        .order_by(InstallmentPlan.id.desc())
        .first()
    )


def _legacy_category_segments_for_pin_card(
    db: Session, enr: CourseEnrollment
) -> tuple[int | None, list[dict], list[int]]:
    """[F004][S002] Mirror category installment periods onto the old-package course PIN card.

    Old package shells often have no ``segment_pins_json``. Without this mirror the Admin UI
    only shows a synthetic 第1期 and hides 「唔需要上傳文件」.
    """
    legacy_cat_id = getattr(enr, "legacy_category_enrollment_id", None)
    if not legacy_cat_id:
        return None, [], []
    plan = _active_installment_plan_for_category(db, int(legacy_cat_id))
    if plan is None:
        return None, [], []
    pays = sorted(plan.payments or [], key=lambda p: int(p.installment_no or 0))
    if not pays:
        return int(plan.id), [], []
    total_lessons = max(1, int(enr.total_lessons or 0) or len(pays))
    n = len(pays)
    seg_dicts: list[dict] = []
    no_upload_nos: list[int] = []
    for index, pay in enumerate(pays):
        ino = int(pay.installment_no)
        lesson_from = (index * total_lessons) // n + 1
        lesson_to = ((index + 1) * total_lessons) // n
        if lesson_to < lesson_from:
            lesson_to = lesson_from
        paid = pay.paid_at is not None
        amount = float(pay.amount) if pay.amount is not None else None
        if amount is not None and amount <= 0:
            amount = None
        seg_dicts.append(
            {
                "installment_no": ino,
                "lesson_from": lesson_from,
                "lesson_to": lesson_to,
                "pin": str(enr.checkin_pin or "") if (ino == 1 or paid) else "",
                "paid": paid,
                "reminder_lesson": max(lesson_from, lesson_to - 1),
                "amount_hkd": amount,
                "has_pending_payment": (not paid) and pay.proof_receipt_id is not None,
            }
        )
        if (not paid) and bool(pay.no_document_required):
            no_upload_nos.append(ino)
    return int(plan.id), seg_dicts, sorted(no_upload_nos)


def _course_checkin_pins_for_student(
    db: Session, student: Student, *, include_deleted: bool = False
) -> list[dict]:
    query = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.branch), joinedload(CourseEnrollment.coach))
        .filter(CourseEnrollment.student_id == student.id)
    )
    # [F004][S002] Removed packages stay readable (visible N by default) so their payment records survive.
    if not include_deleted:
        query = query.filter(~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()))
    rows = query.all()
    deleted_ids = set(db.scalars(_deleted_course_enrollment_ids()).all())
    # [F004][S002] Attendance is per course: a student may hold concurrent packages, so a
    # student-wide check-in count would repeat the same「已上」value on every course card.
    enr_ids = [enr.id for enr in rows]
    # [F003][S005] Cards use redeemed duration, including one debit per shared date.
    used_by_course = {enr.id: course_redeemed_credits(db, enr) for enr in rows}
    # [F003][S007] Converted paper ledgers keep their 已上 on the category ledger.
    legacy_prior = _category_prior_lessons_by_enrollment(db, student.id)
    # [F004][S002] Heal stale legacy shell totals before Admin Package 進度 renders.
    for enr in rows:
        cat_id = getattr(enr, "legacy_category_enrollment_id", None)
        if not cat_id or _is_deleted(db, "course_enrollments", enr.id):
            continue
        cat_row = db.get(CategoryEnrollment, int(cat_id))
        if cat_row is not None:
            _sync_legacy_shell_total_lessons(db, enr, cat_row, student)
    if db.dirty:
        db.commit()
    out: list[dict] = []
    for enr in rows:
        segs = parse_segment_pins_json(enr.segment_pins_json)
        pending_keys = set((course_payment_state(enr).get("pending_payments") or {}).keys())
        seg_dicts = []
        for s in segs:
            d = s.model_dump()
            d["has_pending_payment"] = (
                str(s.installment_no) in pending_keys
                or "full" in pending_keys
                or "unassigned" in pending_keys
            )
            seg_dicts.append(d)
        legacy_plan_id = None
        no_upload_nos = sorted(_course_no_upload_nos(enr))
        # [F004][S002] Old package PIN shells have no course segments — surface category periods.
        if not seg_dicts and getattr(enr, "legacy_category_enrollment_id", None):
            legacy_plan_id, seg_dicts, legacy_no_upload = _legacy_category_segments_for_pin_card(db, enr)
            if legacy_no_upload:
                no_upload_nos = legacy_no_upload
        duo_meta = None
        legacy_cat_id = getattr(enr, "legacy_category_enrollment_id", None)
        if legacy_cat_id:
            grp = duo_group_for_legacy_category(db, int(legacy_cat_id))
            if grp is not None:
                ce_row = db.get(CategoryEnrollment, int(legacy_cat_id))
                if ce_row is not None:
                    duo_meta = duo_meta_for_category_row(db, student, ce_row, grp)
        out.append(
            {
                "course_id": enr.id,
                "course_title": enrollment_display_title(db, enr),
                "branch_id": enr.branch_id,
                "branch_name": enr.branch.name,
                "coach_name": (enr.coach.full_name if enr.coach else None) or "—",
                "coach_id": enr.coach_id,
                "scheduled_start": enr.scheduled_start.isoformat(),
                "series_end_date": enr.series_end_date.isoformat() if enr.series_end_date else None,
                "total_lessons": enr.total_lessons,
                "checkin_pin": enr.checkin_pin,
                "installment_segments": seg_dicts,
                "no_upload_installment_nos": no_upload_nos,
                "lessons_attended": used_by_course.get(enr.id, 0),
                "legacy_prior_lessons": (
                    legacy_prior.get(int(enr.legacy_category_enrollment_id), 0)
                    if enr.legacy_category_enrollment_id and course_payment_state(enr).get("legacy_category")
                    else 0
                ),
                "legacy_category_enrollment_id": (
                    int(enr.legacy_category_enrollment_id)
                    if enr.legacy_category_enrollment_id
                    else None
                ),
                "legacy_installment_plan_id": legacy_plan_id,
                "deleted": enr.id in deleted_ids,
                "duo": duo_meta,
            }
        )
    # [F002][S003] 一對二同伴：鏡像主學生共用 PIN（其他課種不受影響）。
    out = duplicate_partner_course_pins(db, student, out, include_deleted=include_deleted)
    for row in out:
        cat_id = row.get("legacy_category_enrollment_id")
        if not cat_id:
            continue
        grp = duo_group_for_legacy_category(db, int(cat_id))
        if grp is None:
            continue
        shared_course = db.get(CourseEnrollment, int(row["course_id"]))
        row["lessons_attended"] = course_redeemed_credits(db, shared_course)
    return out


def _installment_plan_seed_rows(db: Session, enrollment_id: int, n: int) -> None:
    n = max(1, int(n))
    plan = InstallmentPlan(enrollment_id=enrollment_id, total_installments=n, status="active")
    db.add(plan)
    db.flush()
    today = datetime.utcnow().date()
    for i in range(1, n + 1):
        due = today + timedelta(days=30 * (i - 1))
        db.add(
            InstallmentPayment(
                installment_plan_id=plan.id,
                installment_no=i,
                amount=0,
                due_date=due,
                status="pending",
            )
        )


def _resize_category_installment_plan(db: Session, enrollment_id: int, n: int) -> None:
    """[F002][S003] Admin may change the period count until a proof or payment exists."""
    n = max(1, int(n))
    plan = (
        db.query(InstallmentPlan)
        .filter(InstallmentPlan.enrollment_id == enrollment_id)
        .order_by(InstallmentPlan.id.desc())
        .first()
    )
    if plan is None:
        _installment_plan_seed_rows(db, enrollment_id, n)
        return
    if plan.status != "active":
        raise HTTPException(status_code=400, detail="已關閉的分期計劃不可更改期數。")
    if plan.total_installments == n:
        return
    rows = (
        db.query(InstallmentPayment)
        .filter(InstallmentPayment.installment_plan_id == plan.id)
        .all()
    )
    if any(r.paid_at is not None or r.proof_receipt_id is not None for r in rows):
        raise HTTPException(status_code=400, detail="此分期計劃已有付款或收據紀錄，不可更改期數。")
    for row in rows:
        if row.installment_no > n:
            db.delete(row)
    existing_nos = {r.installment_no for r in rows}
    base_due = min((r.due_date for r in rows), default=datetime.utcnow().date())
    for i in range(1, n + 1):
        if i in existing_nos:
            continue
        db.add(
            InstallmentPayment(
                installment_plan_id=plan.id,
                installment_no=i,
                amount=0,
                due_date=base_due + timedelta(days=30 * (i - 1)),
                status="pending",
            )
        )
    plan.total_installments = n


def _link_reg_course_category_ledger(
    db: Session,
    *,
    student: Student,
    course_enr: CourseEnrollment,
    payload: CourseCreate,
    user: AppUser,
) -> None:
    """[F002][S003] Reg-course: category ledger + duo bind; lesson credit stays on course_open_package."""
    cat_id = payload.course_category_id
    if not cat_id:
        return
    cat = db.get(CourseCategory, int(cat_id))
    if not cat or cat.is_deleted:
        raise HTTPException(status_code=400, detail="Invalid course category.")
    if is_duo_course_category(cat) and not (payload.partner_phone or "").strip():
        raise HTTPException(status_code=400, detail="一對二 package 必須填寫同伴電話。")
    role = user.role.lower()
    prior = min(int(payload.lessons_already_taken or 0), int(payload.total_lessons or 0))
    n_inst = max(1, min(5, int(payload.total_installments)))
    existing = (
        db.query(CategoryEnrollment)
        .filter(
            CategoryEnrollment.student_id == student.id,
            CategoryEnrollment.course_category_id == int(cat_id),
        )
        .first()
    )
    if existing:
        # [F002][S003] A renewal owns a new course; never reset the original paper ledger,
        # refund imported attendance, or resize its historical payment plan.
        cat_enr = existing
    else:
        cat_enr = CategoryEnrollment(
            student_id=student.id,
            course_category_id=int(cat_id),
            status="active",
            started_at=datetime.utcnow().date(),
            total_lessons=payload.total_lessons,
            notes=None,
        )
        db.add(cat_enr)
        db.flush()
        _installment_plan_seed_rows(db, cat_enr.id, n_inst)
        _apply_category_prior_lessons(db, student, cat_enr, prior, role, debit=False)
    ensure_duo_partner_bound(
        db,
        primary_student=student,
        category=cat,
        enrollment=cat_enr,
        partner_phone=payload.partner_phone,
    )
    course_enr.legacy_category_enrollment_id = cat_enr.id
    db.add(course_enr)


def record_activity(db: Session, student: Student, activity_type: str, ref_id: int | None = None) -> None:
    if student.hkid:
        db.add(ActivityLog(member_hkid=student.hkid, type=activity_type, ref_id=ref_id))


def _activity_logs_for_student(db: Session, student: Student, *, limit: int = 100) -> list[ActivityLog]:
    """[F001][S002] Activity rows scoped to this student — HKID may be reused after soft delete."""
    if not student.hkid:
        return []
    renewal_ids = {
        r.id
        for r in db.query(RenewalRecord.id).filter(RenewalRecord.student_id == student.id).all()
    }
    rows = (
        db.query(ActivityLog)
        .filter(ActivityLog.member_hkid == student.hkid)
        .order_by(ActivityLog.created_at.desc())
        .limit(limit * 3)
        .all()
    )
    out: list[ActivityLog] = []
    for row in rows:
        if row.type == "member_create" and row.ref_id != student.id:
            continue
        if row.type == "renewal_create" and row.ref_id not in renewal_ids:
            continue
        out.append(row)
        if len(out) >= limit:
            break
    return out


def _migrate_enrollment_merged_columns(db: Session) -> None:
    """[F009][S004] Bootstrap + production: merge courses into enrollments (alembic 20260606_0012)."""
    stmts = [
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS title VARCHAR(200)",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS branch_id INTEGER",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS coach_id INTEGER",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS scheduled_start TIMESTAMP",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS scheduled_end TIMESTAMP",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS total_lessons INTEGER NOT NULL DEFAULT 1",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS lesson_weekdays VARCHAR(32) NOT NULL DEFAULT '0'",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS series_start_date DATE NULL",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS series_end_date DATE NULL",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS coach_time_confirmed BOOLEAN NOT NULL DEFAULT TRUE",
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS legacy_category_enrollment_id INTEGER NULL",
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.tables
                WHERE table_schema = 'public' AND table_name = 'zomate_fs_courses'
            ) THEN
                UPDATE zomate_fs_course_enrollments e
                SET
                    title = c.title,
                    branch_id = c.branch_id,
                    coach_id = c.coach_id,
                    scheduled_start = c.scheduled_start,
                    scheduled_end = c.scheduled_end,
                    total_lessons = c.total_lessons,
                    lesson_weekdays = c.lesson_weekdays,
                    series_start_date = c.series_start_date,
                    series_end_date = c.series_end_date
                FROM zomate_fs_courses c
                WHERE e.course_id = c.id;
            END IF;
        END $$;
        """,
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'zomate_fs_course_enrollments' AND column_name = 'course_id'
            ) THEN
                UPDATE zomate_fs_attendance a
                SET course_id = e.id
                FROM zomate_fs_course_enrollments e
                WHERE a.course_id IS NOT NULL
                  AND a.course_id = e.course_id
                  AND a.student_id = e.student_id;
            END IF;
        END $$;
        """,
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'zomate_fs_course_enrollments' AND column_name = 'course_id'
            ) THEN
                UPDATE zomate_fs_audit_logs al
                SET course_id = e.id
                FROM zomate_fs_course_enrollments e
                WHERE al.course_id IS NOT NULL
                  AND al.course_id = e.course_id
                  AND al.student_id = e.student_id;
            END IF;
        END $$;
        """,
        "ALTER TABLE zomate_fs_course_enrollments DROP CONSTRAINT IF EXISTS uq_zomate_fs_enrollment_course_student",
        "ALTER TABLE zomate_fs_course_enrollments DROP CONSTRAINT IF EXISTS zomate_fs_course_enrollments_course_id_fkey",
        "ALTER TABLE zomate_fs_course_enrollments DROP COLUMN IF EXISTS course_id",
        """
        UPDATE zomate_fs_course_enrollments
        SET title = COALESCE(title, 'Legacy enrollment'),
            branch_id = COALESCE(branch_id, 1),
            coach_id = COALESCE(coach_id, 1),
            scheduled_start = COALESCE(scheduled_start, created_at),
            scheduled_end = COALESCE(scheduled_end, created_at + interval '1 hour')
        WHERE title IS NULL OR branch_id IS NULL OR coach_id IS NULL
           OR scheduled_start IS NULL OR scheduled_end IS NULL
        """,
        "ALTER TABLE zomate_fs_course_enrollments ALTER COLUMN title SET NOT NULL",
        "ALTER TABLE zomate_fs_course_enrollments ALTER COLUMN branch_id SET NOT NULL",
        "ALTER TABLE zomate_fs_course_enrollments ALTER COLUMN coach_id SET NOT NULL",
        "ALTER TABLE zomate_fs_course_enrollments ALTER COLUMN scheduled_start SET NOT NULL",
        "ALTER TABLE zomate_fs_course_enrollments ALTER COLUMN scheduled_end SET NOT NULL",
        "ALTER TABLE zomate_fs_attendance DROP CONSTRAINT IF EXISTS zomate_fs_attendance_course_id_fkey",
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint WHERE conname = 'zomate_fs_attendance_course_id_fkey'
            ) THEN
                ALTER TABLE zomate_fs_attendance
                ADD CONSTRAINT zomate_fs_attendance_course_id_fkey
                FOREIGN KEY (course_id) REFERENCES zomate_fs_course_enrollments(id) ON DELETE SET NULL;
            END IF;
        END $$;
        """,
        "ALTER TABLE zomate_fs_audit_logs DROP CONSTRAINT IF EXISTS zomate_fs_audit_logs_course_id_fkey",
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint WHERE conname = 'zomate_fs_audit_logs_course_id_fkey'
            ) THEN
                ALTER TABLE zomate_fs_audit_logs
                ADD CONSTRAINT zomate_fs_audit_logs_course_id_fkey
                FOREIGN KEY (course_id) REFERENCES zomate_fs_course_enrollments(id);
            END IF;
        END $$;
        """,
        "DROP TABLE IF EXISTS zomate_fs_courses CASCADE",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_branch_extended_columns(db: Session) -> None:
    stmts = [
        "ALTER TABLE zomate_fs_branches ADD COLUMN IF NOT EXISTS business_start_time VARCHAR(5) NOT NULL DEFAULT '09:00'",
        "ALTER TABLE zomate_fs_branches ADD COLUMN IF NOT EXISTS business_end_time VARCHAR(5) NOT NULL DEFAULT '22:00'",
        "ALTER TABLE zomate_fs_branches ADD COLUMN IF NOT EXISTS remarks TEXT NULL",
        "ALTER TABLE zomate_fs_branches ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_branch_sw_code(db: Session) -> None:
    """[F002][S001] Normalize legacy 上環 branch code SHEUNGWAN → SW."""
    try:
        legacy = db.query(Branch).filter(Branch.code == "SHEUNGWAN").first()
        if legacy is None:
            return
        conflict = db.query(Branch).filter(Branch.code == "SW", Branch.id != legacy.id).first()
        if conflict:
            return
        legacy.code = "SW"
        db.commit()
    except Exception:
        db.rollback()


def _migrate_duo_group_columns(db: Session) -> None:
    """[F002][S003] duo_groups table + category_enrollments.duo_group_id."""
    stmts = [
        "ALTER TABLE zomate_fs_category_enrollments ADD COLUMN IF NOT EXISTS duo_group_id INTEGER NULL",
        "CREATE INDEX IF NOT EXISTS ix_zomate_fs_category_enrollments_duo_group_id "
        "ON zomate_fs_category_enrollments (duo_group_id)",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_management_columns(db: Session) -> None:
    stmts = [
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS hkid VARCHAR(32) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS date_of_birth DATE NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS used_mobile_number VARCHAR(30) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS emergency_contact_name VARCHAR(120) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS emergency_contact_phone VARCHAR(30) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS photo_path VARCHAR(512) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS signature_image_url VARCHAR(512) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS signature_image_blob BYTEA NULL",
        # Phone remains the unique member key; HKID may repeat (簡填 / family).
        "DROP INDEX IF EXISTS ix_zomate_fs_students_hkid",
        "ALTER TABLE zomate_fs_students DROP CONSTRAINT IF EXISTS zomate_fs_students_hkid_key",
        "CREATE INDEX IF NOT EXISTS ix_zomate_fs_students_hkid ON zomate_fs_students (hkid)",
        "ALTER TABLE zomate_fs_coaches ADD COLUMN IF NOT EXISTS specialty VARCHAR(160) NULL",
        "ALTER TABLE zomate_fs_coaches ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE",
        "ALTER TABLE zomate_fs_renewal_records ADD COLUMN IF NOT EXISTS package_id INTEGER NULL REFERENCES zomate_fs_packages(id)",
        "ALTER TABLE zomate_fs_renewal_records ADD COLUMN IF NOT EXISTS coach_id INTEGER NULL REFERENCES zomate_fs_coaches(id)",
        "ALTER TABLE zomate_fs_renewal_records ADD COLUMN IF NOT EXISTS branch_id INTEGER NULL REFERENCES zomate_fs_branches(id)",
        "ALTER TABLE zomate_fs_renewal_records ADD COLUMN IF NOT EXISTS amount NUMERIC(12,2) NULL",
        "ALTER TABLE zomate_fs_renewal_records ADD COLUMN IF NOT EXISTS receipt_id INTEGER NULL REFERENCES zomate_fs_receipts(id)",
        # [F005][S003] Additive migration for course-specific paid amounts and checkout association.
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS payment_state_json TEXT NULL",
        "CREATE INDEX IF NOT EXISTS ix_zomate_fs_receipts_member_hkid ON zomate_fs_receipts (member_hkid)",
        "CREATE INDEX IF NOT EXISTS ix_zomate_fs_expenses_date ON zomate_fs_expenses (date)",
        "CREATE INDEX IF NOT EXISTS ix_zomate_fs_activity_log_member_hkid ON zomate_fs_activity_log (member_hkid)",
        "CREATE INDEX IF NOT EXISTS ix_zomate_fs_activity_log_created_at ON zomate_fs_activity_log (created_at)",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_member_profile_columns(db: Session) -> None:
    """[F001][S001] Extended member profile fields from paper membership form."""
    stmts = [
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS chinese_name VARCHAR(120) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS nickname VARCHAR(80) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS gender VARCHAR(20) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS emergency_contact_relationship VARCHAR(80) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS whatsapp_reminder_opt_in BOOLEAN NOT NULL DEFAULT TRUE",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS whatsapp_reminder_opt_in_at TIMESTAMP NULL",
        # [F001][S001] Preferred branch (SW / TST) from new-member registration.
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS branch_id INTEGER NULL REFERENCES zomate_fs_branches(id)",
        "CREATE INDEX IF NOT EXISTS ix_zomate_fs_students_branch_id ON zomate_fs_students (branch_id)",
        # [F001][S003] HKID not unique — phone is the unique key.
        "DROP INDEX IF EXISTS ix_zomate_fs_students_hkid",
        "ALTER TABLE zomate_fs_students DROP CONSTRAINT IF EXISTS zomate_fs_students_hkid_key",
        "CREATE INDEX IF NOT EXISTS ix_zomate_fs_students_hkid ON zomate_fs_students (hkid)",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_attendance_ledger_columns(db: Session) -> None:
    """[F008][S005] Coach attendance ledger: check-out time and remarks on attendance rows."""
    stmts = [
        "ALTER TABLE zomate_fs_attendance ADD COLUMN IF NOT EXISTS checked_out_at TIMESTAMP NULL",
        "ALTER TABLE zomate_fs_attendance ADD COLUMN IF NOT EXISTS remarks TEXT NULL",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_installment_proof_columns(db: Session) -> None:
    """[F004][S002] Category installment proof upload state (coach uploads, Admin confirms)."""
    stmts = [
        "ALTER TABLE zomate_fs_installment_payments ADD COLUMN IF NOT EXISTS proof_receipt_id INTEGER NULL",
        "ALTER TABLE zomate_fs_installment_payments ADD COLUMN IF NOT EXISTS proof_uploaded_at TIMESTAMP NULL",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_no_document_columns(db: Session) -> None:
    """[F004][S002] Admin 「唔需要上傳文件」 tick per installment period (course + category)."""
    stmts = [
        "ALTER TABLE zomate_fs_course_enrollments ADD COLUMN IF NOT EXISTS no_upload_installment_nos_json TEXT NULL",
        "ALTER TABLE zomate_fs_installment_payments ADD COLUMN IF NOT EXISTS no_document_required BOOLEAN NOT NULL DEFAULT FALSE",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_upload_blob_columns(db: Session) -> None:
    """[F007][S004] Q4.2 — durable blob copies for receipts, student photos and medical notes."""
    stmts = [
        "ALTER TABLE zomate_fs_receipts ADD COLUMN IF NOT EXISTS file_data BYTEA NULL",
        "ALTER TABLE zomate_fs_receipts ADD COLUMN IF NOT EXISTS content_type VARCHAR(80) NULL",
        "ALTER TABLE zomate_fs_receipts ADD COLUMN IF NOT EXISTS branch_id INTEGER NULL REFERENCES zomate_fs_branches(id)",
        "ALTER TABLE zomate_fs_student_photos ADD COLUMN IF NOT EXISTS file_data BYTEA NULL",
        "ALTER TABLE zomate_fs_student_photos ADD COLUMN IF NOT EXISTS content_type VARCHAR(80) NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS medical_clearance_blob BYTEA NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS medical_clearance_content_type VARCHAR(80) NULL",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _backfill_upload_blobs(db: Session) -> None:
    """[F007][S004] Copy files still present on disk into Postgres (idempotent, capped)."""
    touched = False
    for row in (
        db.query(Receipt)
        .filter(Receipt.file_data.is_(None))
        .order_by(Receipt.id.desc())
        .limit(500)
        .all()
    ):
        data, media = _read_upload_blob(row.file_path)
        if data is not None:
            row.file_data = data
            row.content_type = media
            touched = True
    for photo in (
        db.query(StudentPhoto)
        .filter(StudentPhoto.file_data.is_(None))
        .order_by(StudentPhoto.id.desc())
        .limit(500)
        .all()
    ):
        data, media = _read_upload_blob(photo.file_path)
        if data is not None:
            photo.file_data = data
            photo.content_type = media
            touched = True
    for student in (
        db.query(Student)
        .filter(Student.medical_clearance_path.isnot(None), Student.medical_clearance_blob.is_(None))
        .order_by(Student.id.desc())
        .limit(500)
        .all()
    ):
        data, media = _read_upload_blob(student.medical_clearance_path)
        if data is not None:
            student.medical_clearance_blob = data
            student.medical_clearance_content_type = media
            touched = True
    if touched:
        db.commit()


def _migrate_medical_clearance_columns(db: Session) -> None:
    """[F001][S002] PAR-Q JSON + medical clearance status/path on students."""
    stmts = [
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS parq_json TEXT NULL",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS medical_clearance_status VARCHAR(32) NOT NULL DEFAULT 'not_required'",
        "ALTER TABLE zomate_fs_students ADD COLUMN IF NOT EXISTS medical_clearance_path VARCHAR(512) NULL",
        "CREATE INDEX IF NOT EXISTS ix_zomate_fs_students_medical_status ON zomate_fs_students (medical_clearance_status)",
    ]
    try:
        for s in stmts:
            db.execute(text(s))
        db.commit()
    except Exception:
        db.rollback()


def _backfill_medical_clearance_columns(db: Session) -> None:
    """[F001][S002] Populate new columns from legacy health_notes text."""
    rows = db.query(Student).all()
    touched = False
    for student in rows:
        parq: dict | None = None
        raw = getattr(student, "parq_json", None)
        if raw:
            try:
                parsed = json.loads(raw)
                parq = parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                parq = None
        if parq is None:
            parq = parse_parq_from_health_notes(student.health_notes)
            if parq:
                student.parq_json = json.dumps(parq, ensure_ascii=False)
                touched = True
        if not parq:
            if getattr(student, "medical_clearance_status", "not_required") != "not_required":
                student.medical_clearance_status = "not_required"
                touched = True
            continue
        any_yes = parq_dict_any_yes(parq)
        has_file = bool(getattr(student, "medical_clearance_path", None)) or legacy_had_medical_filename(
            student.health_notes
        )
        new_status = compute_medical_clearance_status(parq_any_yes=any_yes, has_file=has_file)
        if student.medical_clearance_status != new_status:
            student.medical_clearance_status = new_status
            touched = True
    if touched:
        db.commit()


def _migrate_coach_hire_date(db: Session) -> None:
    """教練入職日期：新欄位，並以 created_at 日期回填既有資料。"""
    try:
        db.execute(text("ALTER TABLE zomate_fs_coaches ADD COLUMN IF NOT EXISTS hire_date DATE NULL"))
        db.commit()
    except Exception:
        db.rollback()
    try:
        db.execute(text("UPDATE zomate_fs_coaches SET hire_date = CAST(created_at AS date) WHERE hire_date IS NULL"))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_coach_user_links(db: Session) -> None:
    """[F003][S002] Link COACH AppUser rows to coach profiles via coach_id."""
    try:
        db.execute(
            text(
                "ALTER TABLE zomate_fs_users ADD COLUMN IF NOT EXISTS coach_id INTEGER "
                "UNIQUE REFERENCES zomate_fs_coaches(id)"
            )
        )
        db.commit()
    except Exception:
        db.rollback()
    deleted = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")
    try:
        for user in db.query(AppUser).filter(AppUser.role == "COACH", AppUser.coach_id.is_(None)).all():
            for coach in (
                db.query(Coach)
                .filter(Coach.active.is_(True), ~Coach.id.in_(deleted))
                .order_by(Coach.id.asc())
                .all()
            ):
                if _coach_user_may_access_coach_row(db, user, coach):
                    user.coach_id = coach.id
                    break
        db.commit()
    except Exception:
        db.rollback()


def _seed_default_branches(db: Session) -> None:
    branches = [
        {
            "code": "TST",
            "name": "尖沙咀分店",
            "address": "柯士甸道102號22樓",
            "business_start_time": "09:00",
            "business_end_time": "22:00",
            "remarks": "近佐敦地鐵站D出口",
        },
        {
            "code": "SW",
            "name": "上環分店",
            "address": "宏基商業大廈一樓全層",
            "business_start_time": "09:00",
            "business_end_time": "22:00",
            "remarks": "上環街市及文娛中心對面",
        },
    ]
    for item in branches:
        row = db.query(Branch).filter(Branch.code == item["code"]).first()
        if row is None:
            db.add(Branch(**item))
            continue
        row.name = item["name"]
        row.address = item["address"]
        row.business_start_time = item["business_start_time"]
        row.business_end_time = item["business_end_time"]
        row.remarks = item["remarks"]
        row.active = True


def _hard_delete_course_category_by_name(db: Session, name: str) -> bool:
    """[F011][S001] Hard-delete a course category after clearing CoachSkill + CategoryEnrollment trees."""
    cat = db.query(CourseCategory).filter(CourseCategory.name == name).first()
    if cat is None:
        return False
    db.query(CoachSkill).filter(CoachSkill.course_category_id == cat.id).delete(synchronize_session=False)
    enrollments = (
        db.query(CategoryEnrollment).filter(CategoryEnrollment.course_category_id == cat.id).all()
    )
    for en in enrollments:
        plans = db.query(InstallmentPlan).filter(InstallmentPlan.enrollment_id == en.id).all()
        for plan in plans:
            db.query(InstallmentPayment).filter(InstallmentPayment.installment_plan_id == plan.id).delete(
                synchronize_session=False
            )
            db.delete(plan)
        db.delete(en)
    db.flush()
    cat_id = cat.id
    db.delete(cat)
    log_event("course_category_hard_deleted", name=name, category_id=cat_id)
    return True


def _seed_management_defaults(db: Session) -> None:
    packages = [
        {"name": "10 堂套票", "sessions": 10, "price": 0},
        {"name": "30 堂套票", "sessions": 30, "price": 0},
    ]
    for item in packages:
        row = db.query(Package).filter(Package.name == item["name"]).first()
        if row is None:
            db.add(Package(**item))
        else:
            row.sessions = item["sessions"]
            row.price = item["price"]
            row.active = True

    # [F011][S001] Remove legacy 泰拳 1:1/1:2 names (hard delete); keep Thai Boxing.
    for doomed in ("泰拳一對一", "泰拳一對二"):
        _hard_delete_course_category_by_name(db, doomed)

    # [F011][S001] Seed configuration declares ratios explicitly, just like the admin form.
    for category_name, course_ratio in [
        ("新學生一對一", "1:1"),
        ("新學生一對二", "1:2"),
        ("續會學生一對一", "1:1"),
        ("續會學生一對二", "1:2"),
        ("自帶學生一對一", "1:1"),
        ("自帶學生一對二", "1:2"),
        ("Yoga 瑜珈", "1:1"),
        ("Stretching 拉伸", "1:1"),
        ("Pilates 普拉提", "1:1"),
        ("Thai Boxing", "1:1"),
        ("紮肚", "1:1"),
        ("Group Class", "1:1"),
        ("1:1 Pilates 4堂", "1:1"),
    ]:
        category = db.query(CourseCategory).filter(CourseCategory.name == category_name).first()
        # [F002][S001] A renamed seed category must not be recreated under its old name at boot.
        if category is None and db.query(CourseCategoryNameAlias.id).filter_by(name=category_name).first():
            continue
        if category is None:
            db.add(CourseCategory(name=category_name, course_ratio=course_ratio, is_active=True, is_deleted=False, created_by_role="seed"))
        else:
            category.is_active = True
            category.is_deleted = False

    first_branch = db.query(Branch).order_by(Branch.id).first()
    if first_branch and db.query(Coach).count() == 0:
        db.add(
            Coach(
                full_name="Zomate Coach",
                phone="00000000",
                branch_id=first_branch.id,
                specialty="General",
                active=True,
                hire_date=date.today(),
            )
        )
    if first_branch and not db.query(Coach).filter(Coach.phone == "90000001").first():
        db.add(
            Coach(
                full_name="Coach Demo",
                phone="90000001",
                branch_id=first_branch.id,
                specialty="General",
                active=True,
                hire_date=date.today(),
            )
        )

    tst_branch = db.query(Branch).filter(Branch.code == "TST").first() or first_branch
    if tst_branch and not db.query(Coach).filter(Coach.phone == "90008888").first():
        db.add(
            Coach(
                full_name="Fung Lo",
                phone="90008888",
                branch_id=tst_branch.id,
                specialty=None,
                active=True,
                hire_date=date.today(),
            )
        )


def resolve_today_primary_enrollment_for_student(
    db: Session, student: Student, now: datetime | None = None
) -> tuple[CourseEnrollment | None, Coach | None]:
    """Pick one class today when using account PIN / FaceID (not class PIN)."""
    now = now or now_hk()
    rows = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.coach))
        .filter(
            CourseEnrollment.student_id == student.id,
            ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()),
            ~CourseEnrollment.coach_id.in_(
                select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")
            ),
        )
        .all()
    )
    candidates: list[tuple[CourseEnrollment, Coach, datetime, datetime]] = []
    now_naive = now.replace(tzinfo=None)
    for enr in rows:
        coach = enr.coach
        if not coach:
            continue
        for start, end, _original_date in _effective_intervals_for_enrollment_on_day(db, enr, now.date()):
            if start <= now_naive <= end:
                candidates.append((enr, coach, start, end))
    if not candidates:
        return None, None
    if len(candidates) == 1:
        return candidates[0][0], candidates[0][1]
    best = min(candidates, key=lambda r: abs((r[2] - now_naive).total_seconds()))
    return best[0], best[1]


def _try_class_pin_match(
    db: Session,
    student: Student,
    pin: str,
    enr: CourseEnrollment,
    *,
    attendance_student_id: int | None = None,
    dup_student_ids: list[int] | None = None,
) -> tuple[CourseEnrollment, Coach, str] | Literal["blocked_installment_unpaid"] | None:
    """[F003][S002] Match one enrollment to today's class PIN (optional duo attendance scope)."""
    now = now_hk()
    att_sid = int(attendance_student_id or student.id)
    dup_ids = dup_student_ids or [student.id]
    if not enr.coach_time_confirmed:
        return None
    if not _enrollment_matches_class_pin(enr, pin):
        return None
    segments = json.loads(enr.segment_pins_json or "[]")
    if segments:
        used = (
            db.query(Attendance)
            .filter(Attendance.student_id == att_sid, Attendance.course_id == enr.id)
            .count()
        )
        current = next((s for s in segments if int(s["lesson_from"]) <= used + 1 <= int(s["lesson_to"])), None)
        if current is None:
            return None
        if int(current["installment_no"]) > 1 and not current.get("paid"):
            return "blocked_installment_unpaid"
        if str(current.get("pin") or "") != pin:
            return None
    if not _segment_paid_for_matched_pin(enr, pin):
        return "blocked_installment_unpaid"
    if _effective_intervals_for_enrollment_on_day(db, enr, now.date()):
        consumed = (
            db.query(Attendance.id)
            .filter(
                Attendance.course_id == enr.id,
                Attendance.student_id.in_(dup_ids),
                Attendance.session_calendar_date == now.date(),
            )
            .first()
        )
        if not consumed:
            return enr, enr.coach, "class_pin"
    return None


def resolve_checkin_pin_context(
    db: Session, student: Student, pin: str
) -> tuple[CourseEnrollment, Coach, str] | Literal["blocked_installment_unpaid"] | None:
    """[F003][S002] Today-only PIN with first-term credit and a paid/current later-term gate."""
    pin = pin.strip()
    enrs = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.coach))
        .filter(CourseEnrollment.student_id == student.id)
        .filter(~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()))
        .order_by(CourseEnrollment.id.asc())
        .all()
    )
    for enr in enrs:
        matched = _try_class_pin_match(db, student, pin, enr)
        if matched is not None:
            return matched
    # [F002][S003] 一對二 only: partner B may redeem primary A's shared PIN.
    for group in partner_category_enrollment_mirrors(db, student.id):
        primary_id = int(group.primary_student_id)
        primary_enrs = (
            db.query(CourseEnrollment)
            .options(joinedload(CourseEnrollment.coach))
            .filter(
                CourseEnrollment.student_id == primary_id,
                CourseEnrollment.legacy_category_enrollment_id == group.primary_category_enrollment_id,
                ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()),
            )
            .order_by(CourseEnrollment.id.asc())
            .all()
        )
        dup_ids = duo_member_student_ids(group)
        for enr in primary_enrs:
            matched = _try_class_pin_match(
                db,
                student,
                pin,
                enr,
                attendance_student_id=primary_id,
                dup_student_ids=dup_ids,
            )
            if matched is not None:
                return matched
    return None


def _lesson_balance_sum(db: Session, student_id: int) -> float:
    """[F007][S002]
    Feature: Lesson ledger (Phase-1)
    Step: Balance query
    Logic: 學員剩餘堂數 = ``SUM(zomate_fs_lesson_ledger.delta_lessons)``；唔再讀 ``students.lesson_balance`` 欄位。
    """
    total = db.scalar(
        select(func.coalesce(func.sum(LessonLedgerEntry.delta_lessons), 0)).where(
            LessonLedgerEntry.student_id == student_id,
        ),
    )
    return quantize_lesson_credits(float(total or 0))


def _student_lesson_credit_meta(db: Session, student_id: int) -> tuple[float, float, list[float]]:
    """[F007][S002] Ledger balance, bookable credits, and allowed slot durations."""
    bal = _lesson_balance_sum(db, student_id)
    avail = lesson_credits_available(db, student_id, bal)
    return bal, avail, allowed_duration_hours(avail)


def _checkin_credit_for_day(db: Session, enr: CourseEnrollment, day: date) -> float:
    """[F003][S003] Redeem credits from today's confirmed slot duration."""
    intervals = _effective_intervals_for_enrollment_on_day(db, enr, day)
    if not intervals:
        return 1.0
    start, end, _original = intervals[0]
    return interval_credit_hours(start, end)


def _assert_booking_lesson_credits(
    db: Session,
    student: Student,
    duration_hours: float,
    *,
    exclude_enrollment_id: int | None = None,
    exclude_original_date: date | None = None,
) -> None:
    """[F003][S003] Block bookings when ledger cannot cover committed + new slot credits."""
    duration_hours = quantize_lesson_credits(float(duration_hours))
    balance = _lesson_balance_sum(db, student.id)
    held = student_scheduled_unredeemed_credits(
        db,
        student.id,
        exclude_enrollment_id=exclude_enrollment_id,
        exclude_original_date=exclude_original_date,
    )
    available = quantize_lesson_credits(balance - held)
    if duration_hours > available + 1e-9:
        raise HTTPException(
            status_code=400,
            detail=(
                f"餘額不足：尚可排 {format_lesson_credits(available)} 堂"
                f"（帳面 {format_lesson_credits(balance)} 堂，"
                f"已排未簽到 {format_lesson_credits(held)} 堂），"
                f"今次需 {format_lesson_credits(duration_hours)} 堂。"
            ),
        )


def apply_lesson_ledger_delta(
    db: Session,
    student: Student,
    delta_lessons: float,
    reason: str,
    *,
    enrollment_id: int | None = None,
    created_by_role: str = "system",
) -> float:
    """[F007][S002]
    Feature: Lesson ledger (Phase-1)
    Step: Credit / debit posting
    Logic: 寫入一筆 ledger 後；回傳該學員 SUM(ledger)（冇 denormalized 欄位）。
    """
    delta_lessons = quantize_lesson_credits(float(delta_lessons))
    if delta_lessons == 0:
        return _lesson_balance_sum(db, student.id)
    db.add(
        LessonLedgerEntry(
            student_id=student.id,
            enrollment_id=enrollment_id,
            delta_lessons=delta_lessons,
            reason=reason,
            created_by_role=created_by_role,
        )
    )
    db.flush()
    return _lesson_balance_sum(db, student.id)


def perform_lesson_checkin(
    db: Session,
    student: Student,
    channel: str,
    remarks: str | None = None,
    *,
    resolved_enrollment: CourseEnrollment | None = None,
    notified_coach: Coach | None = None,
    pin_resolution: str = "unknown",
    master_actor: AppUser | None = None,
) -> tuple[dict, dict]:
    """[F003][S003] Persist successful check-in before notifying the student and course coach."""
    # [F003][S002] Serialize check-ins and revalidate schedule; direct/FaceID paths cannot bypass it.
    db.query(Student).filter(Student.id == student.id).with_for_update().one()
    if resolved_enrollment is None or not resolved_enrollment.coach_time_confirmed or not _effective_intervals_for_enrollment_on_day(db, resolved_enrollment, now_hk().date()):
        raise HTTPException(status_code=400, detail="請先由教練確認今日排程，再簽到。")
    # [F003][S007] Reconcile historical shell capacity before authorizing its final debit.
    if course_payment_state(resolved_enrollment).get("legacy_category"):
        category = db.get(CategoryEnrollment, resolved_enrollment.legacy_category_enrollment_id)
        if category:
            _sync_legacy_shell_total_lessons(db, resolved_enrollment, category, student)
    duo_group = duo_group_for_legacy_category(
        db, getattr(resolved_enrollment, "legacy_category_enrollment_id", None)
    )
    billing_student = student
    if duo_group is not None:
        billing_student = db.get(Student, int(duo_group.primary_student_id)) or student
    session_day = now_hk().date()
    redeem_credits = (
        _checkin_credit_for_day(db, resolved_enrollment, session_day)
        if resolved_enrollment
        else 1.0
    )
    balance = _lesson_balance_sum(db, billing_student.id)
    if balance < redeem_credits - 1e-9:
        # [F003][S010] Explain shared-account duration requirements without bypassing real credits.
        raise HTTPException(status_code=400, detail=(
            f"堂數不足：{'一對二付款主帳戶' if duo_group else '學生帳戶'}"
            f"剩餘 {format_lesson_credits(balance)} 堂，"
            f"此預約需扣 {format_lesson_credits(redeem_credits)} 堂（按預約時長計算）。"
            "請 Master 核對堂數或調整實際上課時長後再簽到。"
        ))
    # [F003][S003] Credits bought on another package cannot fund an exhausted course PIN.
    db.query(CourseEnrollment).filter(CourseEnrollment.id == resolved_enrollment.id).with_for_update().one()
    if resolved_enrollment.total_lessons - course_redeemed_credits(db, resolved_enrollment) < redeem_credits - 1e-9:
        raise HTTPException(status_code=400, detail="此 package 已完成或剩餘堂數不足，請選擇有效套票。")

    attended_at = datetime.utcnow()

    if resolved_enrollment:
        dup_filter = [student.id]
        if duo_group is not None:
            dup_filter = duo_member_student_ids(duo_group)
        dup = (
            db.query(Attendance)
            .filter(
                Attendance.student_id.in_(dup_filter),
                Attendance.course_id == resolved_enrollment.id,
                Attendance.session_calendar_date == session_day,
            )
            .first()
        )
        if dup:
            raise HTTPException(status_code=409, detail="Already checked in for this session today.")

    # TODO [F003][S006] True course-enrollment redeem:
    # `zomate_fs_lesson_ledger.enrollment_id` and `zomate_fs_attendance.enrollment_id`
    # currently point to `zomate_fs_category_enrollments`, not `zomate_fs_course_enrollments`.
    # Add `course_enrollment_id` nullable FKs in a migration, then persist
    # `resolved_enrollment.id` here for exact course package traceability.
    bal_after = apply_lesson_ledger_delta(
        db,
        billing_student,
        -redeem_credits,
        "checkin_redeem",
        created_by_role=master_actor.role.lower() if master_actor else "student",
    )
    checkin_log = CheckinLog(student_id=student.id, channel=channel, remarks=remarks)
    db.add(checkin_log)
    db.flush()

    if resolved_enrollment:
        attend_ids = [student.id]
        if duo_group is not None:
            attend_ids = duo_member_student_ids(duo_group)
        for sid in attend_ids:
            exists = (
                db.query(Attendance.id)
                .filter(
                    Attendance.student_id == sid,
                    Attendance.course_id == resolved_enrollment.id,
                    Attendance.session_calendar_date == session_day,
                )
                .first()
            )
            if exists:
                continue
            db.add(
                Attendance(
                    student_id=sid,
                    enrollment_id=None,
                    coach_id=resolved_enrollment.coach_id,
                    branch_id=resolved_enrollment.branch_id,
                    course_id=resolved_enrollment.id,
                    attended_at=attended_at,
                    session_calendar_date=session_day,
                    remarks=remarks if master_actor else None,
                )
            )

    detail_obj: dict = {
        "actor_username": master_actor.username if master_actor else None,
        "actor_role": master_actor.role if master_actor else None,
        "channel": channel,
        "pin_resolution": pin_resolution,
        "lesson_balance_after": bal_after,
        "lessons_redeemed": redeem_credits,
        "checkin_id": checkin_log.id,
        "course_title": enrollment_display_title(db, resolved_enrollment) if resolved_enrollment else None,
        "course_enrollment_id": resolved_enrollment.id if resolved_enrollment else None,
        "notified_coach_phone": notified_coach.phone if notified_coach else None,
    }
    db.add(
        AuditLog(
            action="checkin_redeem",
            student_id=student.id,
            course_id=resolved_enrollment.id if resolved_enrollment else None,
            coach_id=notified_coach.id if notified_coach else None,
            detail=json.dumps(detail_obj, ensure_ascii=False),
        )
    )

    db.commit()
    db.refresh(student)
    db.refresh(checkin_log)

    # [F003][S003] After successful check-in: student confirm + coach notify (Meta templates).
    if resolved_enrollment is not None:
        coach = notified_coach or (
            db.get(Coach, resolved_enrollment.coach_id) if resolved_enrollment.coach_id else None
        )
        student_wa = send_checkin_student_whatsapp(
            db,
            log_whatsapp,
            student=student,
            enrollment=resolved_enrollment,
            lesson_balance_after=bal_after,
            checked_in_at=attended_at,
        )
        send_checkin_coach_whatsapp(
            db,
            log_whatsapp,
            student=student,
            enrollment=resolved_enrollment,
            coach=coach,
            lesson_balance_after=bal_after,
            checked_in_at=attended_at,
        )
        if duo_group is not None and student_wa:
            partner = db.get(Student, int(duo_group.partner_student_id))
            primary = db.get(Student, int(duo_group.primary_student_id))
            for peer in (partner, primary):
                if peer is None:
                    continue
                notify_duo_partner_student_whatsapp(
                    db,
                    log_whatsapp,
                    group=duo_group,
                    triggering_student=student,
                    recipient=peer,
                    message=str(student_wa.get("message") or ""),
                    template_key=student_wa.get("template_key"),
                    template_context=None,
                )
    db.commit()

    checkin_branch = None
    if resolved_enrollment is not None and resolved_enrollment.branch_id:
        checkin_branch = db.get(Branch, resolved_enrollment.branch_id)

    event_payload = {
        "event": "checkin_acknowledged",
        "checkin_id": checkin_log.id,
        "student_id": student.id,
        "student_name": student.full_name,
        "student_phone": student.phone,
        "lesson_balance": bal_after,
        "channel": "qr_pin",
        # [F007][S004] Always emit HKT (+08:00) so front never treats UTC naive as local wall clock.
        "created_at": utc_to_hk_iso(checkin_log.created_at),
        # Coach calendar UX：前台用 course_id／session_calendar_date 標記「已簽到扣堂」之課程格。
        "course_id": resolved_enrollment.id if resolved_enrollment else None,
        "session_calendar_date": session_day.isoformat() if resolved_enrollment else None,
        "course_title": enrollment_display_title(db, resolved_enrollment) if resolved_enrollment else None,
        "branch_name": checkin_branch.name if checkin_branch else None,
    }

    return (
        {
            "message": "Check-in success",
            "student": {
                "id": student.id,
                "full_name": student.full_name,
                "phone": student.phone,
                "lesson_balance": bal_after,
                "channel": channel,
            },
            "notified_coach": (
                {"id": notified_coach.id, "full_name": notified_coach.full_name, "phone": notified_coach.phone}
                if notified_coach
                else None
            ),
            "resolved_course_id": resolved_enrollment.id if resolved_enrollment else None,
            "course_title": enrollment_display_title(db, resolved_enrollment) if resolved_enrollment else None,
            "branch_name": checkin_branch.name if checkin_branch else None,
            "branch_code": checkin_branch.code if checkin_branch else None,
        },
        event_payload,
    )


def _migrate_user_custom_permissions(db: Session) -> None:
    """[F007][S003] Per-user Access Rights overrides (JSON feature keys)."""
    try:
        db.execute(text("ALTER TABLE zomate_fs_users ADD COLUMN IF NOT EXISTS custom_permissions JSONB NULL"))
        # [F007][S004] Additive schema only; identity linking requires an explicit audited migration.
        db.execute(text("ALTER TABLE zomate_fs_users ADD COLUMN IF NOT EXISTS workspace_coach_id INTEGER REFERENCES zomate_fs_coaches(id)"))
        db.execute(text("ALTER TABLE zomate_fs_auth_sessions ADD COLUMN IF NOT EXISTS workspace VARCHAR(16) NULL"))
        db.commit()
    except Exception:
        db.rollback()


def _migrate_coach_personal_block_kind(db: Session) -> None:
    """[F003][S003] Coach calendar marks gain 試堂 kind + trial student phone."""
    try:
        # [F003][S003] Existing private events retain their slate colour.
        db.execute(text("ALTER TABLE zomate_fs_coach_personal_blocks ADD COLUMN IF NOT EXISTS color VARCHAR(20) NOT NULL DEFAULT 'slate'"))
        db.execute(
            text(
                "ALTER TABLE zomate_fs_coach_personal_blocks "
                "ADD COLUMN IF NOT EXISTS kind VARCHAR(20) NOT NULL DEFAULT 'personal'"
            )
        )
        db.execute(
            text("ALTER TABLE zomate_fs_coach_personal_blocks ADD COLUMN IF NOT EXISTS student_phone VARCHAR(30) NULL")
        )
        db.commit()
    except Exception:
        db.rollback()


def _sync_startup() -> None:
    """[F007][S002] Short DB sessions at boot so the pool stays available during Render health checks."""
    from .lesson_ledger_schema import ensure_fractional_lesson_ledger
    from .course_category_schema import ensure_course_category_ratio
    Base.metadata.create_all(bind=engine)

    def _boot_pass(label: str, fn) -> None:
        with db_session() as db:
            fn(db)
            db.commit()
        log_event("startup_db_pass_ok", pass_label=label)

    _boot_pass("schema_migrations", lambda db: (
        ensure_fractional_lesson_ledger(db),
        _migrate_branch_extended_columns(db),
        _migrate_branch_sw_code(db),
        _migrate_enrollment_merged_columns(db),
        _migrate_management_columns(db),
        _migrate_medical_clearance_columns(db),
        _migrate_installment_proof_columns(db),
        _migrate_no_document_columns(db),
        _migrate_upload_blob_columns(db),
        _migrate_member_profile_columns(db),
        _migrate_attendance_ledger_columns(db),
        _migrate_coach_hire_date(db),
        _migrate_coach_user_links(db),
        _migrate_user_custom_permissions(db),
        _migrate_coach_personal_block_kind(db),
        _migrate_duo_group_columns(db),
        ensure_course_category_ratio(db),
    ))

    _boot_pass("category_display_aliases", backfill_category_aliases)
    _boot_pass("backfill_medical", lambda db: _backfill_medical_clearance_columns(db))

    def _blob_backfill(db) -> None:
        try:
            _backfill_upload_blobs(db)
        except Exception as exc:  # noqa: BLE001 — boot must continue
            db.rollback()
            log_event("upload_blob_backfill_error", error=str(exc)[:240])

    _boot_pass("upload_blob_backfill", _blob_backfill)
    _boot_pass(
        "seed_defaults",
        lambda db: (
            seed_whatsapp_templates(db),
            _seed_default_branches(db),
            _seed_management_defaults(db),
            _seed_default_users(db),
        ),
    )

    def _phone_backfill(db) -> None:
        try:
            with db.begin_nested():
                _backfill_student_phones_e164(db)
        except Exception as exc:  # noqa: BLE001 — boot must continue
            log_event("student_phone_e164_backfill_error", error=str(exc)[:240])
        try:
            with db.begin_nested():
                _backfill_coach_phones_e164(db)
        except Exception as exc:  # noqa: BLE001 — boot must continue
            log_event("coach_phone_e164_backfill_error", error=str(exc)[:240])

    _boot_pass("phone_e164_backfill", _phone_backfill)


@app.on_event("startup")
async def _startup_keepalive_and_db() -> None:
    configure_logging(settings.log_level)
    log_event("startup_begin")
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _sync_startup)
    # [F005][S003] Count alerts run independently of dashboard refreshes; durable DB claim prevents duplicates.
    from .admin_payment_alerts import payment_alert_loop
    app.state._payment_alert_wakeup = asyncio.Event()
    app.state._payment_alert_task = asyncio.create_task(payment_alert_loop(app.state._payment_alert_wakeup))
    if os.environ.get("AGENT_DEBUG", "").lower() in ("1", "true", "yes"):
        paths = [getattr(r, "path", "") for r in app.routes if getattr(r, "path", None)]
        _agent_dbg(
            "H4",
            "main.py:startup",
            "renewal_route_probe",
            {"renewal_in_routes": "/api/renewal" in paths, "nroutes": len(paths)},
        )
    if settings.keepalive_enabled and (settings.public_base_url or "").strip():
        stop = asyncio.Event()
        app.state._keepalive_stop = stop
        app.state._keepalive_task = asyncio.create_task(keepalive_loop(settings, stop))
        log_event("keepalive_task_scheduled")


@app.on_event("shutdown")
async def _shutdown_keepalive() -> None:
    # [F005][S003] Cancel the alert monitor without interrupting payment request transactions.
    alert_task = getattr(app.state, "_payment_alert_task", None)
    if alert_task:
        alert_task.cancel()
        try:
            await alert_task
        except asyncio.CancelledError:
            pass
    task = getattr(app.state, "_keepalive_task", None)
    stop = getattr(app.state, "_keepalive_stop", None)
    if task and stop:
        stop.set()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    # [F007][S002] Release pooled connections on Render recycle/deploy.
    await asyncio.get_event_loop().run_in_executor(None, engine.dispose)
    log_event("database_pool_disposed")


API_SERVICE_NAME = "zomate-fitness-api"


def _health_liveness_payload() -> dict:
    return liveness_payload(instance_id())


def _health_database_payload(db: Session) -> dict:
    db.execute(text("SELECT 1"))
    return {
        "status": "ok",
        "database": "connected",
        "service": API_SERVICE_NAME,
        "instance_id": instance_id(),
    }


# [F007][S004]
# Feature: Backend platform (FastAPI & PostgreSQL)
# Step: Ops & observability — health and readiness probes
# Logic: Liveness without PostgreSQL; readiness runs SELECT 1 on DATABASE_URL (Swagger tags=health).
# -----------------------------------------------------------------------------


@app.get("/health", tags=["health"], summary="Liveness（程序運行）")
def health() -> dict:
    """Kubernetes / Render **liveness**：不依賴資料庫。"""
    return _health_liveness_payload()


@app.get("/health/db", tags=["health"], summary="Readiness · PostgreSQL")
def health_db(db: Session = Depends(get_db)) -> dict:
    """**Readiness**：``SELECT 1`` on ``DATABASE_URL``（eventxp / Render PostgreSQL）。"""
    return _health_database_payload(db)


@app.get("/api/health", tags=["health"], summary="Liveness（/api 前缀）")
def api_health() -> dict:
    """與 ``GET /health`` 相同，方便前端與統一路径前缀。"""
    return _health_liveness_payload()


@app.get("/api/health/db", tags=["health"], summary="Readiness · PostgreSQL（/api 前缀）")
def api_health_db(db: Session = Depends(get_db)) -> dict:
    """與 ``GET /health/db`` 相同。"""
    return _health_database_payload(db)


# [F003][S001]
# Feature: Attendance & Today-Only QR Check-in
# Step: QR scan / paste — public kiosk search after scanning QR
# Logic: Name or phone fragment lookup returning id and balance before PIN verification.


@app.get("/api/public/student-search")
def public_student_search(q: str = "", db: Session = Depends(get_db)) -> list[dict]:
    """Kiosk-friendly search after QR scan (name or phone fragment).

    Matches **full_name** with collapsed whitespace so ``Larry Lo`` finds ``Larry  Lo``.
    """
    raw = " ".join((q or "").split()).strip()
    if len(raw) < 1:
        return []
    if len(raw) > 64:
        raise HTTPException(status_code=400, detail="Query too long")

    escaped = raw.replace("\\", "").replace("%", "").replace("_", "").strip()
    if not escaped:
        return []

    deleted_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")

    normalized_name = func.regexp_replace(func.trim(Student.full_name), "[[:space:]]+", " ", "g")
    pattern = f"%{escaped}%"

    rows = (
        db.query(Student)
        .filter(~Student.id.in_(deleted_ids))
        .filter(
            or_(
                normalized_name.ilike(pattern),
                Student.phone.ilike(pattern),
            )
        )
        .order_by(Student.full_name.asc())
        .limit(25)
        .all()
    )
    # [F003][S001] Search labels identify the linked primary members without exposing their contacts.
    out = []
    for s in rows:
        groups = partner_category_enrollment_mirrors(db, s.id)
        out.append({
            "id": s.id,
            "full_name": s.full_name,
            "phone": s.phone,
            "lesson_balance": _lesson_balance_sum(db, s.id),
            # [F003][S001] A partner's personal ledger is not the shared package balance.
            "has_shared_package": bool(groups),
            "shared_primary_names": list(dict.fromkeys(
                group.primary_student.full_name for group in groups if group.primary_student
            )),
        })
    return out


# [F003][S001]
# Feature: Attendance & Today-Only QR Check-in
# Step: Today's lessons for enrolled student (Hong Kong calendar day)
# Logic: Courses where today ∈ lesson dates; omit checkin_pin from public JSON.


@app.get("/api/public/student-today-lessons")
def public_student_today_lessons(
    student_id: int = Query(..., ge=1),
    db: Session = Depends(get_db),
) -> list[dict]:
    student = db.query(Student).filter(Student.id == student_id).first()
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    today = now_hk().date()
    # [F002][S003] Partner can find the payer's shared course, scoped to the linked package only.
    shared_category_ids = [group.primary_category_enrollment_id
        for group in partner_category_enrollment_mirrors(db, student.id)
        if group.primary_category_enrollment_id]
    rows = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.coach), joinedload(CourseEnrollment.branch))
        .filter(
            or_(CourseEnrollment.student_id == student_id,
                CourseEnrollment.legacy_category_enrollment_id.in_(shared_category_ids)),
            ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()),
            ~CourseEnrollment.coach_id.in_(
                select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")
            ),
        )
        .all()
    )
    out: list[dict] = []
    for enr in rows:
        # [F003][S001] A completed appointment disappears immediately from public check-in choices.
        if course_redeemed_credits(db, enr) >= enr.total_lessons:
            continue
        if db.query(Attendance.id).filter(Attendance.course_id == enr.id,
                Attendance.student_id == student.id, Attendance.session_calendar_date == today).first():
            continue
        slots = _effective_intervals_for_enrollment_on_day(db, enr, today)
        if not slots:
            continue
        coach = enr.coach
        for start, end, _original_date in slots:
            out.append(
                {
                    "course_id": enr.id,
                    # [F002][S003] Shared package availability comes from the payer's course, not partner credit.
                    "remaining_lessons": max(0, float(enr.total_lessons) - course_redeemed_credits(db, enr)),
                    "shared_package": enr.student_id != student.id,
                    # [F002][S003] Identify only this linked package's primary member, never an inferred name match.
                    "primary_student_name": enr.student.full_name if enr.student_id != student.id else None,
                    "title": enrollment_display_title(db, enr) or "Course",
                    "coach_name": coach.full_name if coach else "—",
                    "branch_name": enr.branch.name if enr.branch else None,
                    "branch_code": enr.branch.code if enr.branch else None,
                    "scheduled_start": start.isoformat(),
                    "scheduled_end": end.isoformat(),
                }
            )
    out.sort(key=lambda x: x["scheduled_start"])
    return out


# [F003][S001]
# Feature: Attendance & Today-Only QR Check-in
# Step: Realtime check-in broadcast channel
# Logic: WebSocket endpoint for coach calendar and kiosk monitors (manager hub).


@app.websocket("/ws/checkins")
async def websocket_checkins(websocket: WebSocket) -> None:
    """[F003][S001] Retired public stream must never disclose other students' attendance or balances."""
    await websocket.close(code=1008)


# [F001][S001]
# Feature: Student Onboarding
# Step: Entry form and registration HTTP (legacy / wizard payloads)
# Logic: Persist Student rows, PAR-Q paths, WhatsApp welcome hooks.


@app.post("/api/onboarding", response_model=StudentOut)
def onboarding(payload: StudentOnboardCreate, db: Session = Depends(get_db)) -> StudentOut:
    existing = db.query(Student).filter(Student.phone == payload.phone).first()
    if existing:
        raise HTTPException(status_code=409, detail="Phone already exists.")

    data = payload.model_dump()
    student = Student(**data)
    db.add(student)
    db.commit()
    db.refresh(student)
    return student_to_student_out(db, student)


@app.post("/api/v1/students/register")
def register_student_v1(payload: StudentRegisterV1, db: Session = Depends(get_db)) -> dict:
    """F01 multi-step wizard — persist to PostgreSQL + return PIN + membership expiry.

    QR / kiosk **registration with SMS OTP** uses ``POST /api/register/*`` instead; keep this route for staff-assisted onboarding.
    """
    phone_raw = normalize_hk_phone_local_eight(payload.phone.strip())
    if not phone_raw:
        raise HTTPException(
            status_code=400,
            detail="電話須為香港 8 位手機號碼（請填 +852xxxxxxxx 或只填八位數字）。",
        )
    phone_vars = _hk_phone_lookup_variants(phone_raw)

    hkid = normalize_hkid(payload.hkid)
    eco_raw = normalize_hk_phone_local_eight(payload.emergency_contact_phone.strip())
    if not eco_raw:
        raise HTTPException(
            status_code=400,
            detail="緊急聯絡電話須為香港 8 位手機號碼。",
        )
    emergency_contact_phone = eco_raw

    deleted_ids_sq = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")

    existing = (
        db.query(Student).filter(~Student.id.in_(deleted_ids_sq)).filter(Student.phone.in_(phone_vars)).first()
    )
    # HKID is not unique — only phone blocks duplicate registration.
    expiry_iso = _membership_expiry_iso(payload.package_sessions)

    if existing is not None and _is_deleted(db, "students", existing.id):
        raise HTTPException(status_code=409, detail="Student phone belongs to a deleted record.")

    if existing is not None:
        if payload.form_type != "renewal":
            raise HTTPException(
                status_code=409,
                detail="電話已登記。如需續會請選「Renewal 續會」或聯絡中心。",
            )
        merged_notes = (existing.health_notes or "").strip()
        block = _register_v1_health_notes(payload)
        existing.health_notes = (merged_notes + "\n\n--- renewal registration ---\n" + block)[-120_000:]
        existing.full_name = payload.full_name.strip()
        existing.hkid = hkid
        existing.date_of_birth = payload.date_of_birth
        existing.emergency_contact_name = payload.emergency_contact_name.strip()
        existing.emergency_contact_phone = emergency_contact_phone
        if payload.email is not None:
            existing.email = (payload.email.strip() or None)
        existing.disclaimer_accepted = True
        _set_whatsapp_reminder_opt_in(existing, True)
        _apply_signature_image(existing, payload.digital_signature)
        apply_lesson_ledger_delta(
            db,
            existing,
            int(payload.package_sessions),
            "register_v1_renewal",
            created_by_role="onboarding",
        )
        db.add(
            AuditLog(
                action="register_student_v1_renewal",
                student_id=existing.id,
                detail=json.dumps({"package_sessions": payload.package_sessions}, ensure_ascii=False),
            )
        )
        log_whatsapp(
            db,
            existing,
            phone_raw,
            f"續會登記已收到：已加 {payload.package_sessions} 堂，現有餘額 {_lesson_balance_sum(db, existing.id)} 堂。",
        )
        db.commit()
        db.refresh(existing)
        return {"membership_expiry_iso": expiry_iso}

    if payload.form_type == "renewal":
        raise HTTPException(
            status_code=404,
            detail="找不到此電話之學籍。請改選「新人申請」或核對號碼。",
        )

    student = Student(
        full_name=payload.full_name.strip(),
        hkid=hkid,
        phone=f"+852{phone_raw}",
        email=(payload.email or "").strip() or None,
        date_of_birth=payload.date_of_birth,
        emergency_contact_name=payload.emergency_contact_name.strip(),
        emergency_contact_phone=emergency_contact_phone,
        health_notes=_register_v1_health_notes(payload),
        disclaimer_accepted=True,
        whatsapp_reminder_opt_in=True,
        whatsapp_reminder_opt_in_at=datetime.utcnow(),
    )
    db.add(student)
    db.flush()
    _apply_signature_image(student, payload.digital_signature)
    apply_lesson_ledger_delta(
        db,
        student,
        int(payload.package_sessions),
        "register_v1_new",
        created_by_role="onboarding",
    )
    db.add(
        AuditLog(
            action="register_student_v1",
            student_id=student.id,
            detail=json.dumps(
                {"hkid": payload.hkid.strip(), "sessions": payload.package_sessions},
                ensure_ascii=False,
            ),
        )
    )
    log_whatsapp(
        db,
        student,
        phone_raw,
        (
            f"歡迎 {student.full_name}！已存入 {payload.package_sessions} 堂。"
            "簽到請使用課程專屬 PIN（報名課程後將以 WhatsApp 發送）。\n\n"
            "預約須最少提前 72 小時；改期或取消須最少於課堂開始前 24 小時通知，"
            "否則照計一堂及不設補堂。"
        ),
    )
    db.commit()
    db.refresh(student)
    return {"membership_expiry_iso": expiry_iso}


@app.post("/api/members/duplicate-check")
def member_duplicate_check(payload: MemberProspectDupCheck, db: Session = Depends(get_db)) -> dict:
    """Feature F008:F01 -- 第一步「下一步」前預檢；毋須 Bearer。"""
    deleted_ids_sq = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    active = db.query(Student).filter(~Student.id.in_(deleted_ids_sq))
    phone_local = normalize_hk_phone_local_eight(payload.phone.strip())
    if not phone_local:
        raise HTTPException(
            status_code=400,
            detail="電話須為香港 8 位手機號碼（預設 +852，只可填數字八位亦可）。",
        )
    variants = _hk_phone_lookup_variants(phone_local)
    if active.filter(Student.phone.in_(variants)).first():
        return {
            "blocked": True,
            "message": "此電話號碼已被登記。請改用「續會」或聯絡櫃台。",
        }
    # [F001][S001] phone has a DB unique index, so a soft-deleted row still blocks new registration.
    if db.query(Student.id).filter(Student.phone.in_(variants)).first():
        return {
            "blocked": True,
            "message": "此電話號碼屬於已刪除紀錄，請聯絡職員完整刪除後再登記。",
        }
    return {"blocked": False, "message": None}


@app.get("/api/members/phone-check")
def member_phone_check(phone: str = Query(..., min_length=3), db: Session = Depends(get_db)) -> dict:
    """[F001][S001] Public onboarding phone pre-check — booleans only, never member PII."""
    phone_local = normalize_hk_phone_local_eight(phone.strip())
    if not phone_local:
        return {"registered": False, "deleted": False, "message": None}
    variants = _hk_phone_lookup_variants(phone_local)
    deleted_ids_sq = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    if db.query(Student.id).filter(~Student.id.in_(deleted_ids_sq), Student.phone.in_(variants)).first():
        return {
            "registered": True,
            "deleted": False,
            "message": "此電話號碼已登記。請改用「續會」或聯絡櫃台。",
        }
    if db.query(Student.id).filter(Student.phone.in_(variants)).first():
        return {
            "registered": True,
            "deleted": True,
            "message": "此電話號碼屬於已刪除紀錄，請聯絡職員處理後再登記。",
        }
    return {"registered": False, "deleted": False, "message": None}


def _resolve_coach_id_from_registration(
    db: Session,
    *,
    coach_id: int | None,
    coach_username: str | None,
) -> int | None:
    """[F001][S001] Resolve coach from username slug or linked AppUser login."""
    if coach_id is not None and coach_id >= 1:
        return coach_id
    uname = (coach_username or "").strip().lower()
    if not uname:
        return None
    user = db.query(AppUser).filter(AppUser.username == uname).first()
    if user and user.coach_id:
        return int(user.coach_id)
    deleted = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")
    rows = db.query(Coach).filter(~Coach.id.in_(deleted), Coach.active.is_(True)).all()
    for coach in rows:
        if _default_coach_username(coach.full_name) == uname:
            return coach.id
    return None


from .student_names import coach_student_name


def _create_member_impl(
    db: Session,
    payload: MemberCreate,
    medical_file: UploadFile | None = None,
) -> Student:
    """[F001][S002] Persist new student with PAR-Q, optional medical file, signature, coach enrollment."""
    hkid = normalize_hkid(payload.hkid)
    phone_raw = normalize_hk_phone_local_eight(payload.phone.strip())
    if not phone_raw:
        raise HTTPException(status_code=400, detail="電話須為香港 8 位手機號碼（預設 +852）。")
    phone_vars = _hk_phone_lookup_variants(phone_raw)
    eco_raw = normalize_hk_phone_local_eight(payload.emergency_contact_phone.strip())
    if not eco_raw:
        raise HTTPException(status_code=400, detail="緊急聯絡電話須為香港 8 位手機號碼。")
    # [F001][S004] Client requires a signature at registration; staff can only re-sign from admin detail.
    if not (payload.digital_signature or "").strip():
        raise HTTPException(status_code=400, detail="請先於第 3 步簽署，方可提交登記。")
    deleted_ids_sq = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    # HKID may repeat; phone is the unique identity key.
    if db.query(Student).filter(~Student.id.in_(deleted_ids_sq)).filter(Student.phone.in_(phone_vars)).first():
        raise HTTPException(status_code=409, detail="此電話號碼已被登記。請改用「續會」或聯絡櫃台。")
    # [F001][S001] Soft-deleted rows keep the unique phone index — surface a clear 409, not a 500.
    if db.query(Student.id).filter(Student.phone.in_(phone_vars)).first():
        raise HTTPException(
            status_code=409,
            detail="此電話號碼屬於已刪除紀錄，請聯絡職員完整刪除後再登記。",
        )

    parq_data = payload.parq.model_dump()
    any_yes = payload.parq.any_yes()
    medical_path: str | None = None
    medical_blob: bytes | None = None
    medical_media: str | None = None
    medical_label = (payload.medical_clearance_file_name or "").strip()
    if medical_file is not None and medical_file.filename:
        validate_medical_upload(medical_file)
        medical_path = _save_upload_file(medical_file, "medical_clearance", hkid, 3 * 1024 * 1024)
        medical_blob, medical_media = _read_upload_blob(medical_path)
        medical_label = medical_file.filename or medical_label

    clearance_status = compute_medical_clearance_status(
        parq_any_yes=any_yes,
        has_file=bool(medical_path),
    )
    notes = "\n".join(
        [
            f"HKID: {hkid}",
            f"Chinese name: {payload.chinese_name.strip()}",
            f"English name: {payload.full_name.strip()}",
            f"Nickname: {(payload.nickname or '').strip()}",
            f"Gender: {payload.gender}",
            f"Date of birth: {payload.date_of_birth.isoformat()}",
            f"Emergency: {payload.emergency_contact_name.strip()} / {payload.emergency_contact_relationship.strip()} / {eco_raw}",
            "Digital signature (step 3): canvas image saved",
            f"PAR-Q JSON: {json.dumps(parq_data, ensure_ascii=False)}",
            f"Medical clearance file: {medical_label or (medical_path or '')}",
            f"PDPO acknowledged: {payload.pdpo_acknowledged}",
            f"Branch id: {payload.branch_id or '-'}",
            f"Coach: {(payload.coach_username or '').strip() or '-'} / {payload.coach_id or '-'}",
        ]
    )
    branch: Branch | None = None
    if payload.branch_id:
        branch = db.get(Branch, payload.branch_id)
        if branch is None or _is_deleted(db, "branches", branch.id) or not branch.active:
            raise HTTPException(status_code=400, detail="請選擇有效分店（尖沙咀 TST 或上環 SW）。")
        code_u = (branch.code or "").strip().upper()
        if code_u not in {"TST", "SW", "SHEUNGWAN"}:
            raise HTTPException(status_code=400, detail="新會友分店只可選尖沙咀 (TST) 或上環 (SW)。")
    student = Student(
        full_name=payload.full_name.strip(),
        chinese_name=payload.chinese_name.strip(),
        nickname=(payload.nickname or "").strip() or None,
        gender=payload.gender,
        hkid=hkid,
        phone=f"+852{phone_raw}",
        email=(payload.email or "").strip() or None,
        date_of_birth=payload.date_of_birth,
        emergency_contact_name=payload.emergency_contact_name.strip(),
        emergency_contact_relationship=payload.emergency_contact_relationship.strip(),
        emergency_contact_phone=eco_raw,
        health_notes=notes,
        parq_json=json.dumps(parq_data, ensure_ascii=False),
        medical_clearance_status=clearance_status,
        medical_clearance_path=medical_path,
        medical_clearance_blob=medical_blob,
        medical_clearance_content_type=medical_media,
        disclaimer_accepted=True,
        whatsapp_reminder_opt_in=bool(payload.whatsapp_reminder_opt_in),
        whatsapp_reminder_opt_in_at=datetime.utcnow() if payload.whatsapp_reminder_opt_in else None,
        branch_id=(branch.id if branch else None),
    )
    db.add(student)
    db.flush()
    _apply_signature_image(student, payload.digital_signature)
    resolved_coach_id = _resolve_coach_id_from_registration(
        db,
        coach_id=payload.coach_id,
        coach_username=payload.coach_username,
    )
    if resolved_coach_id is not None:
        coach = db.get(Coach, resolved_coach_id)
        if not coach or _is_deleted(db, "coaches", coach.id) or not coach.active:
            raise HTTPException(status_code=400, detail="所選教練無效或已停用，請重新選擇。")
    # [F001][S001] Course category is optional now — only create the ledger when one is supplied.
    if resolved_coach_id is not None and payload.course_category_id is not None:
        _assert_coach_teaches_category(db, resolved_coach_id, payload.course_category_id)
        cat = _resolve_active_course_category(db, payload.course_category_id)
        coach_label = (payload.coach_username or "").strip() or str(resolved_coach_id)
        # Store numeric coach id first so coach roster / follow-up resolve reliably.
        db.add(
            CategoryEnrollment(
                student_id=student.id,
                course_category_id=cat.id,
                status="active",
                started_at=date.today(),
                total_lessons=0,
                notes=f"Onboarding coach={resolved_coach_id} username={coach_label}",
            )
        )
    db.add(
        AuditLog(
            action="member_create",
            student_id=student.id,
            detail=json.dumps({"hkid": hkid, "medical_clearance_status": clearance_status}, ensure_ascii=False),
        )
    )
    record_activity(db, student, "member_create", student.id)
    if medical_path:
        record_activity(db, student, "medical_clearance_upload", student.id)
    return student


@app.post("/api/members")
def create_member(
    chinese_name: str = Form(...),
    full_name: str = Form(...),
    nickname: str | None = Form(default=None),
    gender: str = Form(...),
    hkid: str = Form(...),
    phone: str = Form(...),
    email: str | None = Form(default=None),
    date_of_birth: str = Form(...),
    emergency_contact_name: str = Form(...),
    emergency_contact_relationship: str = Form(...),
    emergency_contact_phone: str = Form(...),
    parq: str = Form(...),
    medical_clearance_file_name: str | None = Form(default=""),
    pdpo_acknowledged: str = Form(default="false"),
    cooling_off_acknowledged: str = Form(default="false"),
    disclaimer_accepted: str = Form(default="false"),
    whatsapp_reminder_opt_in: str = Form(default="false"),
    digital_signature: str = Form(default=""),
    branch_id: int | None = Form(default=None),
    coach_id: int | None = Form(default=None),
    coach_username: str | None = Form(default=None),
    course_category_id: int | None = Form(default=None),
    medical_clearance: UploadFile | None = File(default=None),
    db: Session = Depends(get_db),
) -> dict:
    """[F001][S002] Public registration — multipart; signature optional (staff can 候補 later)."""
    try:
        parq_obj = ParqQuestionsIn.model_validate(json.loads(parq))
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid PAR-Q payload.") from exc
    if gender not in {"male", "female"}:
        raise HTTPException(status_code=400, detail="Invalid gender.")
    try:
        payload = MemberCreate(
            chinese_name=chinese_name,
            full_name=full_name,
            nickname=nickname,
            gender=gender,  # type: ignore[arg-type]
            hkid=hkid,
            phone=phone,
            email=email,
            date_of_birth=date.fromisoformat(date_of_birth.strip()),
            emergency_contact_name=emergency_contact_name,
            emergency_contact_relationship=emergency_contact_relationship,
            emergency_contact_phone=emergency_contact_phone,
            parq=parq_obj,
            medical_clearance_file_name=medical_clearance_file_name,
            pdpo_acknowledged=_form_bool(pdpo_acknowledged, default=False),
            cooling_off_acknowledged=_form_bool(cooling_off_acknowledged, default=False),
            disclaimer_accepted=_form_bool(disclaimer_accepted, default=False),
            whatsapp_reminder_opt_in=_form_bool(whatsapp_reminder_opt_in, default=False),
            digital_signature=digital_signature,
            branch_id=branch_id,
            coach_id=coach_id,
            coach_username=coach_username,
            course_category_id=course_category_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    student = _create_member_impl(db, payload, medical_file=medical_clearance)
    try:
        db.commit()
    except IntegrityError:
        # [F001][S001] Concurrent submits can pass the pre-check; the unique phone index still wins.
        db.rollback()
        raise HTTPException(status_code=409, detail="此電話號碼已被登記。請改用「續會」或聯絡櫃台。")
    db.refresh(student)
    return {"member": student_to_member_dict(db, student)}


@app.get("/api/members/search")
def search_members(q: str = "", db: Session = Depends(get_db)) -> list[dict]:
    raw = " ".join((q or "").split()).strip()
    if len(raw) < 1:
        return []
    escaped = raw.replace("\\", "").replace("%", "").replace("_", "")
    pattern = f"%{escaped}%"
    deleted_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    rows = (
        db.query(Student)
        .filter(~Student.id.in_(deleted_ids))
        .filter(or_(Student.full_name.ilike(pattern), Student.phone.ilike(pattern), Student.hkid.ilike(pattern)))
        .order_by(Student.full_name)
        .limit(20)
        .all()
    )
    return student_to_member_dicts(db, rows)


@app.get("/api/members/lookup-phone")
def lookup_member_by_phone(phone: str = Query(..., min_length=3), db: Session = Depends(get_db)) -> dict:
    """續會 Step 1：以電話（預設 +852 八位）查找唯一學員。"""
    local = normalize_hk_phone_local_eight(phone.strip())
    if not local:
        raise HTTPException(
            status_code=400,
            detail="電話須為香港 8 位手機號碼（請填 +852xxxxxxxx 或只填八位數字）。",
        )
    variants = _hk_phone_lookup_variants(local)
    deleted_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    st = db.query(Student).filter(~Student.id.in_(deleted_ids), Student.phone.in_(variants)).first()
    if st is None:
        raise HTTPException(status_code=404, detail="找不到此電話的學員。")
    return student_to_member_dict(db, st)


@app.get("/api/members/{hkid}")
def get_member(hkid: str, db: Session = Depends(get_db)) -> dict:
    return student_to_member_dict(db, get_student_by_hkid_or_404(db, hkid))


def _member_full_payload(
    db: Session,
    student: Student,
    *,
    fallback_hkid: str | None = None,
    include_deleted: bool = False,
) -> dict:
    """[F001][S002] Build student detail payload; route may lookup by id or HKID."""
    deleted_receipt_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "receipts")
    deleted_renewal_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "renewal_records")
    receipts = (
        db.query(Receipt)
        .filter(Receipt.student_id == student.id, ~Receipt.id.in_(deleted_receipt_ids))
        .order_by(Receipt.created_at.desc())
        .all()
    )
    renewals = (
        db.query(RenewalRecord)
        .filter(RenewalRecord.student_id == student.id, ~RenewalRecord.id.in_(deleted_renewal_ids))
        .order_by(RenewalRecord.created_at.desc())
        .all()
    )
    trials = _trial_records_from_audit(db, student.id)
    trial_coach_ids = [t["coach_id"] for t in trials if t.get("coach_id") is not None]
    trial_branch_ids = [t["branch_id"] for t in trials if t.get("branch_id") is not None]
    trial_coaches = {c.id: c.full_name for c in db.query(Coach).filter(Coach.id.in_(trial_coach_ids)).all()} if trial_coach_ids else {}
    trial_branches = {b.id: b.name for b in db.query(Branch).filter(Branch.id.in_(trial_branch_ids)).all()} if trial_branch_ids else {}
    logs = _activity_logs_for_student(db, student, limit=100)
    # [F003][S005] Project actual attendance into activity history; imports are not check-ins.
    activity = [{"id": a.id, "type": a.type, "ref_id": a.ref_id,
                 "created_at": a.created_at.isoformat()} for a in logs]
    checkins = (db.query(Attendance, CourseEnrollment)
        .outerjoin(CourseEnrollment, CourseEnrollment.id == Attendance.course_id)
        .filter(Attendance.student_id == student.id)
        .order_by(Attendance.attended_at.desc()).limit(100).all())
    for attendance, course in checkins:
        activity.append({"id": -attendance.id, "type": "manual_attendance" if attendance.remarks == "admin_course_count_adjustment" else "checkin",
            "ref_id": attendance.course_id, "created_at": attendance.attended_at.isoformat(),
            "course_title": enrollment_display_title(db, course) if course else None, "session_date": attendance.session_calendar_date.isoformat() if attendance.session_calendar_date else None})
    activity.sort(key=lambda item: item["created_at"], reverse=True)
    category_prior = _category_prior_lessons_by_enrollment(db, student.id)
    return {
        "profile": student_to_member_dict(db, student),
        "health": medical_clearance_payload(student, _file_url),
        "receipts": [
            {
                "id": r.id,
                "file_path": r.file_path,
                "file_url": _file_url(r.file_path),
                "amount": float(r.amount) if r.amount is not None else None,
                "payment_method": r.payment_method,
                "note": r.note,
                "source": r.source,
                "created_at": r.created_at.isoformat(),
            }
            for r in receipts
        ],
        "packages": [
            {
                "id": rr.id,
                "package_id": rr.package_id,
                "coach_id": rr.coach_id,
                "branch_id": rr.branch_id,
                "name": (
                    f"{extract_renewal_category_label(rr.remarks)} · {rr.lessons} 堂"
                    if extract_renewal_category_label(rr.remarks)
                    else f"{rr.lessons} 堂"
                ),
                "category_name": current_category_label(db, extract_renewal_category_label(rr.remarks)),
                "lessons": rr.lessons,
                "coach": rr.coach_name,
                "payment_method": rr.payment_method,
                "amount": float(rr.amount) if rr.amount is not None else None,
                "renewal_date": rr.renewal_date.isoformat(),
                "remarks": rr.remarks,
                "created_at": rr.created_at.isoformat(),
            }
            for rr in renewals
        ],
        "trial_classes": [
            {
                "id": t["id"],
                "type": t["type"],
                "coach_id": t.get("coach_id"),
                "coach_name": t.get("coach_name") or (trial_coaches.get(t["coach_id"]) if t.get("coach_id") is not None else None),
                "branch_id": t.get("branch_id"),
                "branch_name": t.get("branch_name") or (trial_branches.get(t["branch_id"]) if t.get("branch_id") is not None else None),
                "course_category_id": t.get("course_category_id"),
                "course_category_name": t.get("course_category_name"),
                "trial_kind_id": t.get("trial_kind_id"),
                "trial_kind_label_zh": t.get("trial_kind_label_zh"),
                "class_date": t.get("class_date"),
                "note": t.get("note"),
                "created_at": t["created_at"],
            }
            for t in trials
        ],
        "activity_log": activity[:100],
        "course_checkin_pins": _course_checkin_pins_for_student(db, student, include_deleted=include_deleted),
        "payment_records": build_payment_records(db, student_id=student.id, file_url_fn=_file_url),
        "category_enrollments": member_category_enrollments(
            db,
            student,
            category_prior,
            primary_prior_fn=lambda sid: _category_prior_lessons_by_enrollment(db, sid),
        ),
    }


@app.get("/api/members/by-id/{student_id}/full")
def get_member_full_by_id(
    student_id: int, include_deleted: bool = False, db: Session = Depends(get_db)
) -> dict:
    student = db.get(Student, student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    return _member_full_payload(db, student, include_deleted=include_deleted)


@app.get("/api/members/by-id/{student_id}/signature")
def get_member_signature_image(student_id: int, db: Session = Depends(get_db)) -> Response:
    """[F001][S004] Serve onboarding canvas signature PNG from DB blob or disk."""
    student = db.get(Student, student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    blob = getattr(student, "signature_image_blob", None)
    if blob:
        return Response(
            content=blob,
            media_type="image/png",
            headers={"Cache-Control": "private, max-age=3600"},
        )
    relative_path = _signature_relative_path(student.signature_image_url)
    if relative_path:
        path = UPLOADS_DIR / relative_path
        if path.is_file():
            return FileResponse(path, media_type="image/png")
    raise HTTPException(status_code=404, detail="Signature not found.")


@app.patch("/api/members/by-id/{student_id}")
def update_member_by_id(
    student_id: int,
    payload: MemberUpdate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F001][S003] Staff profile edit; mobile changes retain previous number for traceability."""
    student = db.get(Student, student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    if payload.full_name is not None:
        student.full_name = payload.full_name.strip()
    if payload.email is not None:
        student.email = payload.email.strip() or None
    if payload.date_of_birth is not None:
        student.date_of_birth = payload.date_of_birth
    if payload.emergency_contact_name is not None:
        student.emergency_contact_name = payload.emergency_contact_name.strip() or None
    if payload.emergency_contact_phone is not None:
        raw_emergency = payload.emergency_contact_phone.strip()
        if raw_emergency:
            emergency_phone = normalize_hk_phone_local_eight(raw_emergency)
            if not emergency_phone:
                raise HTTPException(status_code=400, detail="緊急聯絡電話須為香港 8 位手機號碼。")
            student.emergency_contact_phone = emergency_phone
        else:
            student.emergency_contact_phone = None
    if payload.phone is not None:
        phone_raw = normalize_hk_phone_local_eight(payload.phone.strip())
        if not phone_raw:
            raise HTTPException(status_code=400, detail="電話須為香港 8 位手機號碼。")
        phone_e164 = f"+852{phone_raw}"
        if phone_raw != normalize_hk_phone_local_eight(student.phone):
            variants = _hk_phone_lookup_variants(phone_raw)
            active_ids_sq = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
            other = (
                db.query(Student)
                .filter(~Student.id.in_(active_ids_sq), Student.id != student.id, Student.phone.in_(variants))
                .first()
            )
            if other:
                raise HTTPException(status_code=409, detail="Phone already registered.")
            previous = student.phone
            if student.used_mobile_number:
                used = [x.strip() for x in student.used_mobile_number.split(",") if x.strip()]
                if previous not in used:
                    used.append(previous)
                student.used_mobile_number = ",".join(used)[-30:]
            else:
                student.used_mobile_number = previous
            student.phone = phone_e164
        elif student.phone != phone_e164:
            # [F001][S001] Same local number already on row — still canonicalize to +852 in DB.
            student.phone = phone_e164
    db.add(
        AuditLog(
            action="member_profile_update",
            student_id=student.id,
            detail=json.dumps({"updated_by": user.username}, ensure_ascii=False),
        )
    )
    record_activity(db, student, "member_profile_update", student.id)
    db.commit()
    db.refresh(student)
    return {"member": student_to_member_dict(db, student)}


@app.get("/api/members/{hkid}/full")
def get_member_full(hkid: str, db: Session = Depends(get_db)) -> dict:
    student = get_student_by_hkid_or_404(db, hkid)
    return _member_full_payload(db, student, fallback_hkid=hkid)


@app.post("/api/members/{hkid}/photo")
def upload_member_photo(hkid: str, file: UploadFile = File(...), db: Session = Depends(get_db)) -> dict:
    student = get_student_by_hkid_or_404(db, hkid)
    path = _save_upload_file(file, "photos", student.hkid or hkid, 2 * 1024 * 1024)
    blob_data, blob_media = _read_upload_blob(path)
    student.photo_path = path
    photo = StudentPhoto(
        student_id=student.id,
        member_hkid=student.hkid or normalize_hkid(hkid),
        file_path=path,
        file_data=blob_data,
        content_type=blob_media,
    )
    db.add(photo)
    db.add(AuditLog(action="member_photo_upload", student_id=student.id, detail=path))
    record_activity(db, student, "member_photo_upload", photo.id)
    db.commit()
    return {"id": photo.id, "file_path": path, "file_url": _file_url(path)}


@app.post("/api/members/{hkid}/receipts")
def upload_member_receipt(
    hkid: str,
    file: UploadFile = File(...),
    amount: float | None = Form(default=None),
    payment_method: str | None = Form(default=None),
    note: str | None = Form(default=None),
    context: str | None = Form(default=None),
    source: str = Form(default="REGISTER"),
    installment_no: int | None = Form(default=None),
    course_enrollment_id: int | None = Form(default=None),
    installment_plan_id: int | None = Form(default=None),
    full_payment: str | None = Form(default="false"),
    send_whatsapp: str | None = Form(default="true"),
    notify_coach: str | None = Form(default="true"),
    renewal_id: int | None = Form(default=None),
    db: Session = Depends(get_db),
) -> dict:
    """[F004][S002] Receipt upload with optional installment match + WhatsApp payment reminder."""
    student = get_student_by_hkid_or_404(db, hkid)
    result = _save_member_receipt_row(
        db,
        student=student,
        file=file,
        member_key=student.hkid or hkid,
        amount=amount,
        payment_method=payment_method,
        note=note,
        context=context,
        source=source,
        installment_no=installment_no,
        course_enrollment_id=course_enrollment_id,
        installment_plan_id=installment_plan_id,
        full_payment=_form_bool(full_payment, default=False),
        send_whatsapp=_form_bool(send_whatsapp),
        notify_coach=_form_bool(notify_coach),
        renewal_id=renewal_id,
    )
    db.commit()
    return result


@app.post("/api/members/by-id/{student_id}/receipts")
def upload_member_receipt_by_id(
    student_id: int,
    file: UploadFile = File(...),
    amount: float | None = Form(default=None),
    payment_method: str | None = Form(default=None),
    note: str | None = Form(default=None),
    context: str | None = Form(default=None),
    source: str = Form(default="RENEWAL"),
    installment_no: int | None = Form(default=None),
    course_enrollment_id: int | None = Form(default=None),
    installment_plan_id: int | None = Form(default=None),
    full_payment: str | None = Form(default="false"),
    send_whatsapp: str | None = Form(default="true"),
    notify_coach: str | None = Form(default="true"),
    renewal_id: int | None = Form(default=None),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F004][S002] Admin uploads pending proof; explicit course confirmation records the payment."""
    student = db.get(Student, student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    key = student.hkid or f"student-{student.id}"
    result = _save_member_receipt_row(
        db,
        student=student,
        file=file,
        member_key=key,
        amount=amount,
        payment_method=payment_method,
        note=note,
        context=context,
        source=source,
        installment_no=installment_no,
        course_enrollment_id=course_enrollment_id,
        installment_plan_id=installment_plan_id,
        full_payment=_form_bool(full_payment, default=False),
        send_whatsapp=_form_bool(send_whatsapp),
        notify_coach=_form_bool(notify_coach),
        renewal_id=renewal_id,
        # [F004][S002] Even Admin uploads proof first; the explicit confirm action records payment.
        payment_confirmed=False,
    )
    db.commit()
    return result


@app.get("/api/receipts/{receipt_id}/download")
def download_receipt(
    receipt_id: int,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> FileResponse:
    """[F004][S002] Authenticated receipt download (PDF / image) for admin & portal users."""
    receipt = db.get(Receipt, receipt_id)
    if receipt is None or _is_deleted(db, "receipts", receipt.id):
        raise HTTPException(status_code=404, detail="Receipt not found.")
    if user.role == "COACH":
        coach = _coach_row_for_user(db, user)
        if coach is None:
            raise HTTPException(status_code=403, detail="Coach profile not linked.")
        allowed = (
            db.query(CourseEnrollment.id)
            .filter(
                CourseEnrollment.student_id == receipt.student_id,
                CourseEnrollment.coach_id == coach.id,
            )
            .first()
            is not None
        ) or (
            db.query(RenewalRecord.id)
            .filter(
                RenewalRecord.student_id == receipt.student_id,
                RenewalRecord.coach_id == coach.id,
            )
            .first()
            is not None
        )
        if not allowed:
            raise HTTPException(status_code=403, detail="Not allowed to download this receipt.")
    rel = _signature_relative_path(receipt.file_path) or str(receipt.file_path).lstrip("/")
    path = (UPLOADS_DIR / rel).resolve()
    if not str(path).startswith(str(UPLOADS_DIR)) or not path.is_file():
        # [F007][S004] Q4.2 — disk lost on redeploy: serve the durable Postgres copy.
        if receipt.file_data:
            filename = Path(rel).name or f"receipt-{receipt.id}"
            return Response(
                content=receipt.file_data,
                media_type=receipt.content_type or _upload_media_type(rel),
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        raise HTTPException(status_code=404, detail="Receipt file missing on disk.")
    suffix = path.suffix.lower()
    media = {
        ".pdf": "application/pdf",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
    }.get(suffix, "application/octet-stream")
    filename = path.name
    return FileResponse(
        path,
        media_type=media,
        filename=filename,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/members/by-id/{student_id}/medical-clearance")
def upload_medical_clearance_by_id(
    student_id: int,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F001][S002] Staff upload PAR-Q medical clearance — marks student as received."""
    student = db.get(Student, student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    if not _student_parq_any_yes(student):
        raise HTTPException(status_code=400, detail="此學員 PAR-Q 毋須醫生證明。")
    validate_medical_upload(file)
    key = student.hkid or f"student-{student.id}"
    path = _save_upload_file(file, "medical_clearance", key, 3 * 1024 * 1024)
    student.medical_clearance_path = path
    student.medical_clearance_blob, student.medical_clearance_content_type = _read_upload_blob(path)
    student.medical_clearance_status = compute_medical_clearance_status(parq_any_yes=True, has_file=True)
    db.add(
        AuditLog(
            action="medical_clearance_upload",
            student_id=student.id,
            detail=json.dumps({"path": path}, ensure_ascii=False),
        )
    )
    record_activity(db, student, "medical_clearance_upload", student.id)
    db.commit()
    db.refresh(student)
    return {
        "ok": True,
        "health": medical_clearance_payload(student, _file_url),
        "profile": student_to_member_dict(db, student),
    }


@app.post("/api/members/{hkid}/resend-pin")
def resend_member_pin(hkid: str, db: Session = Depends(get_db)) -> dict:
    get_student_by_hkid_or_404(db, hkid)
    raise HTTPException(status_code=501, detail="WhatsApp 未接駁 — Coming soon")


@app.post("/api/renewals")
def create_renewal_multipart(
    student_id: int | None = Form(default=None),
    member_hkid: str | None = Form(default=None),
    student_phone: str | None = Form(default=None),
    total_lessons: int = Form(...),
    package_id: int | None = Form(default=None),
    coach_id: int | None = Form(default=None),
    branch_id: int | None = Form(default=None),
    amount: float = Form(...),
    payment_method: str = Form(...),
    transaction_type: str = Form(default="renewal"),
    course_package_type_code: str | None = Form(default=None),
    course_package_type_label: str | None = Form(default=None),
    note: str | None = Form(default=None),
    skip_lesson_ledger: bool = Form(default=False),
    # [F002][S001] Checkout may defer notifications until the new course/PIN is available.
    send_whatsapp: bool = Form(default=True),
    whatsapp_reminder_opt_in: str = Form(default="false"),
    receipt: UploadFile | None = File(default=None),
    db: Session = Depends(get_db),
) -> dict:
    deleted_ids_sq = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    student: Student | None = None
    if student_id is not None:
        student = db.query(Student).filter(~Student.id.in_(deleted_ids_sq), Student.id == student_id).first()
    elif member_hkid and member_hkid.strip():
        student = get_student_by_hkid_or_404(db, member_hkid.strip())
    elif student_phone and student_phone.strip():
        local = normalize_hk_phone_local_eight(student_phone.strip())
        if not local:
            raise HTTPException(
                status_code=400,
                detail="電話須為香港 8 位手機號碼（請填 +852xxxxxxxx 或只填八位數字）。",
            )
        variants = _hk_phone_lookup_variants(local)
        student = db.query(Student).filter(~Student.id.in_(deleted_ids_sq), Student.phone.in_(variants)).first()
    if student is None:
        raise HTTPException(status_code=400, detail="請提供 student_id、member_hkid 或 student_phone。")
    if not _form_bool(whatsapp_reminder_opt_in, default=False):
        raise HTTPException(
            status_code=400,
            detail="請同意接收 Zomate Fitness 經 WhatsApp 發出嘅預約確認及上課提醒。",
        )
    _set_whatsapp_reminder_opt_in(student, True)
    receipt_tag = student.hkid or student.phone or str(student.id)
    if total_lessons < 1 or total_lessons > 999:
        raise HTTPException(status_code=400, detail="total_lessons must be between 1 and 999.")
    package = db.get(Package, package_id) if package_id else None
    if package_id is not None and (package is None or not package.active):
        raise HTTPException(status_code=400, detail="Invalid package_id.")
    tx_type = transaction_type if transaction_type in {"trial", "new_package", "renewal"} else "renewal"
    kind_code = (course_package_type_code or "").strip() or None
    kind_label = (course_package_type_label or "").strip() or None
    coach = db.get(Coach, coach_id) if coach_id else None
    branch = db.get(Branch, branch_id) if branch_id else None
    receipt_row = None
    if receipt is not None and receipt.filename:
        path = _save_upload_file(receipt, "receipts", receipt_tag, 5 * 1024 * 1024)
        blob_data, blob_media = _read_upload_blob(path)
        receipt_row = Receipt(
            student_id=student.id,
            member_hkid=(student.hkid or "").strip() or (student.phone or str(student.id)),
            file_path=path,
            amount=amount,
            payment_method=payment_method,
            note=note,
            source="RENEWAL",
            file_data=blob_data,
            content_type=blob_media,
        )
        db.add(receipt_row)
        db.flush()
    if skip_lesson_ledger:
        bal_after = _lesson_balance_sum(db, student.id)
    else:
        bal_after = apply_lesson_ledger_delta(
            db,
            student,
            int(total_lessons),
            "renewal_package",
            created_by_role="renewal",
        )
    renewal_row = RenewalRecord(
        student_id=student.id,
        student_name=student.full_name,
        phone=student.phone,
        course_ratio="1:1",
        lessons=int(total_lessons),
        payment_method=payment_method,
        coach_name=coach.full_name if coach else None,
        package_id=package.id if package else None,
        coach_id=coach.id if coach else None,
        branch_id=branch.id if branch else None,
        amount=amount,
        receipt_id=receipt_row.id if receipt_row else None,
        remarks=note,
        applicant_name=student.full_name,
        signature=student.full_name,
        renewal_date=date.today(),
    )
    db.add(renewal_row)
    db.flush()
    detail_obj = {
        "renewal_id": renewal_row.id,
        "package_id": package.id if package else None,
        "total_lessons": int(total_lessons),
        "transaction_type": tx_type,
        "course_package_type_code": kind_code,
        "course_package_type_label": kind_label,
        "amount": amount,
        "payment_method": payment_method,
        "lesson_balance_after": bal_after,
    }
    db.add(AuditLog(action="renewal_create", student_id=student.id, detail=json.dumps(detail_obj, ensure_ascii=False)))
    record_activity(db, student, "renewal_create", renewal_row.id)
    if send_whatsapp and not skip_lesson_ledger:
        send_payment_whatsapp_notifications(
            db, log_whatsapp, student=student, receipt_confirmed=receipt_row is not None,
            notify_coach=True, amount=float(amount),
        )
    log_event(
        "[F002][S003] checkout_summary_created",
        student_id=student.id,
        transaction_type=tx_type,
        course_package_type_code=kind_code,
        amount=amount,
    )
    db.commit()
    return {
        "renewal_id": renewal_row.id,
        "receipt_id": receipt_row.id if receipt_row else None,
        "transaction_type": tx_type,
        "course_package_type_code": kind_code,
        "course_package_type_label": kind_label,
        "total_lessons": int(total_lessons),
        "amount": amount,
        "payment_method": payment_method,
        "lesson_balance_after": bal_after,
        "member": student_to_member_dict(db, student),
    }


@app.post("/api/renewal")
def renewal(payload: RenewalCreate, db: Session = Depends(get_db)) -> dict:
    # region agent log
    _agent_dbg(
        "H5",
        "main.py:renewal",
        "handler_entered",
        {
            "student_id": payload.student_id,
            "phone_len": len((payload.phone or "").strip()),
            "name_len": len((payload.full_name or "").strip()),
        },
    )
    # endregion
    full_name = payload.full_name.strip()
    phone = payload.phone.strip()
    payment_method = payload.payment_method.strip()
    coach_name = payload.coach_name.strip() if payload.coach_name else None
    remarks = payload.remarks.strip() if payload.remarks else None
    applicant_name = payload.applicant_name.strip()
    signature = payload.signature.strip()

    if not full_name or not phone or not payment_method or not applicant_name or not signature:
        raise HTTPException(status_code=400, detail="Required fields cannot be blank.")

    student = db.get(Student, payload.student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    if student.phone.strip() != phone:
        raise HTTPException(status_code=400, detail="Phone does not match the selected student.")
    if student.full_name.strip() != full_name:
        raise HTTPException(status_code=400, detail="Name does not match the selected student.")

    if not payload.whatsapp_reminder_opt_in:
        raise HTTPException(
            status_code=400,
            detail="請同意接收 Zomate Fitness 經 WhatsApp 發出嘅預約確認及上課提醒。",
        )
    _set_whatsapp_reminder_opt_in(student, True)

    bal_after = apply_lesson_ledger_delta(db, student, int(payload.lessons), "renewal_package", created_by_role="renewal")
    renewal_record = RenewalRecord(
        student_id=student.id,
        student_name=full_name,
        phone=phone,
        course_ratio=payload.course_ratio,
        lessons=int(payload.lessons),
        payment_method=payment_method,
        coach_name=coach_name,
        remarks=remarks,
        applicant_name=applicant_name,
        signature=signature,
        renewal_date=payload.renewal_date,
    )
    db.add(renewal_record)
    db.flush()

    detail_obj = {
        "renewal_id": renewal_record.id,
        "course_ratio": payload.course_ratio,
        "lessons_added": int(payload.lessons),
        "payment_method": payment_method,
        "coach_name": coach_name,
        "renewal_date": payload.renewal_date.isoformat(),
        "lesson_balance_after": bal_after,
    }
    db.add(
        AuditLog(
            action="renewal_submit",
            student_id=student.id,
            detail=json.dumps(detail_obj, ensure_ascii=False),
        )
    )
    log_whatsapp(
        db,
        student,
        student.phone,
        f"續會已確認：已加入 {payload.lessons} 堂，現有餘額 {bal_after} 堂。",
    )

    db.commit()
    db.refresh(student)
    db.refresh(renewal_record)
    return {
        "message": "Renewal submitted",
        "student": {
            "id": student.id,
            "full_name": student.full_name,
            "phone": student.phone,
            "lesson_balance": bal_after,
        },
        "renewal": {
            "id": renewal_record.id,
            "course_ratio": renewal_record.course_ratio,
            "lessons": renewal_record.lessons,
            "payment_method": renewal_record.payment_method,
            "coach_name": renewal_record.coach_name,
            "renewal_date": renewal_record.renewal_date.isoformat(),
        },
    }


@app.get("/api/students")
def list_students(
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None),
    medical_pending: bool = Query(default=False),
    active_only: bool = Query(default=False),
) -> dict:
    """[F001][S003]
    Feature: Student Onboarding
    Step: Admin roster paginated list (default 100)
    Logic: Filter/search in SQL; enrich only the current page to avoid N+1 hang on 1k+ rows.
    """
    deleted_students = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    base = db.query(Student).filter(~Student.id.in_(deleted_students))
    if medical_pending:
        base = base.filter(Student.medical_clearance_status == "pending")
    # [F001][S003] Same definition as roster summary card: ledger balance or recent check-in.
    if active_only:
        ledger_positive = (
            select(LessonLedgerEntry.student_id.label("sid"))
            .group_by(LessonLedgerEntry.student_id)
            .having(func.coalesce(func.sum(LessonLedgerEntry.delta_lessons), 0) > 0)
            .subquery()
        )
        cutoff = datetime.utcnow() - timedelta(days=ACTIVE_MEMBER_DAYS)
        recent_checkin = (
            select(CheckinLog.student_id.label("sid"))
            .where(CheckinLog.created_at >= cutoff)
            .distinct()
            .subquery()
        )
        base = base.filter(
            or_(
                Student.id.in_(select(ledger_positive.c.sid)),
                Student.id.in_(select(recent_checkin.c.sid)),
            )
        )
    q_norm = (q or "").strip()
    if q_norm:
        pattern = f"%{q_norm}%"
        base = base.filter(
            or_(
                Student.full_name.ilike(pattern),
                Student.phone.ilike(pattern),
                Student.hkid.ilike(pattern),
            )
        )
    total = int(base.count() or 0)
    rows = base.order_by(Student.id.desc()).offset(offset).limit(limit).all()
    items = student_to_member_dicts(db, rows)

    # Global summary cards (ignore current search so totals stay stable while paging).
    total_all = int(
        db.query(Student).filter(~Student.id.in_(deleted_students)).count() or 0
    )
    medical_pending_count = int(
        db.query(Student)
        .filter(~Student.id.in_(deleted_students))
        .filter(Student.medical_clearance_status == "pending")
        .count()
        or 0
    )
    ledger_positive = (
        select(LessonLedgerEntry.student_id.label("sid"))
        .group_by(LessonLedgerEntry.student_id)
        .having(func.coalesce(func.sum(LessonLedgerEntry.delta_lessons), 0) > 0)
        .subquery()
    )
    cutoff = datetime.utcnow() - timedelta(days=ACTIVE_MEMBER_DAYS)
    recent_checkin = (
        select(CheckinLog.student_id.label("sid"))
        .where(CheckinLog.created_at >= cutoff)
        .distinct()
        .subquery()
    )
    active_count = (
        db.query(func.count(Student.id))
        .filter(~Student.id.in_(deleted_students))
        .filter(
            or_(
                Student.id.in_(select(ledger_positive.c.sid)),
                Student.id.in_(select(recent_checkin.c.sid)),
            )
        )
        .scalar()
        or 0
    )
    return {
        "items": items,
        "total": int(total),
        "limit": limit,
        "offset": offset,
        "total_all": int(total_all),
        "active_count": int(active_count),
        "medical_pending_count": int(medical_pending_count),
    }


# [F007][S001]
# Feature: Backend platform (FastAPI & PostgreSQL)
# Step: Staff session authentication (Bearer token protocol)
# Logic: Login verifies AppUser password, issues AuthSession token; me validates; logout deletes session row.


@app.post("/api/auth/login", response_model=LoginSession)
def auth_login(payload: LoginInput, db: Session = Depends(get_db)) -> LoginSession:
    username = payload.username.strip()
    user = db.query(AppUser).filter(AppUser.username == username).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Invalid credentials.")
    if not _verify_password(payload.password, user.password_salt, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials.")
    token = _new_session_token()
    auth_session = AuthSession(
        token=token,
        user_id=user.id,
        # [F007][S001] Fixed 30-day lifetime; activity does not renew existing sessions.
        expires_at=datetime.utcnow() + timedelta(days=30),
    )
    db.add(auth_session)
    db.commit()
    return _login_session_payload(_workspace_user(db, user, auth_session), token)


@app.get("/api/auth/me", response_model=LoginSession)
def auth_me(
    Authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> LoginSession:
    """[F006][S002] Validate the active Bearer session using the same expiry rules as protected routes."""
    token = _parse_auth_header(Authorization)
    if token is None:
        raise HTTPException(status_code=401, detail="Missing auth token.")
    session = (
        db.query(AuthSession, AppUser)
        .join(AuthSession, AuthSession.user_id == AppUser.id)
        .filter(AuthSession.token == token)
        .first()
    )
    if not session:
        raise HTTPException(status_code=401, detail="Invalid auth token.")
    auth_session = session[0]
    user = session[1]
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled.")
    if auth_session.expires_at <= datetime.utcnow():
        db.delete(auth_session)
        db.commit()
        raise HTTPException(status_code=401, detail="Session expired.")
    return _login_session_payload(_workspace_user(db, user, auth_session), token)


@app.post("/api/auth/workspace", response_model=LoginSession)
def auth_switch_workspace(payload: WorkspaceSwitchInput, Authorization: str | None = Header(default=None), db: Session = Depends(get_db)) -> LoginSession:
    """[F007][S004] Authorize against the real account; retain login/actor and audit every mode switch."""
    get_current_user(Authorization=Authorization, db=db)
    token = _parse_auth_header(Authorization)
    session = db.query(AuthSession).filter(AuthSession.token == token).one()
    user = db.query(AppUser).filter(AppUser.id == session.user_id).one()
    effective = _workspace_user(db, user, session)
    if payload.workspace not in effective._available_workspaces:
        raise HTTPException(status_code=403, detail="This account has no linked workspace.")
    session.workspace = payload.workspace
    db.add(WorkspaceAudit(user_id=user.id, action="workspace_switch", detail=json.dumps({"username": user.username, "workspace": payload.workspace})))
    db.commit()
    return _login_session_payload(_workspace_user(db, user, session), token)


@app.post("/api/auth/password")
def auth_change_password(payload: PasswordChangeInput, Authorization: str | None = Header(default=None), db: Session = Depends(get_db)) -> dict:
    """[F007][S004] Master changes only their own password, retaining only this session."""
    actor = get_current_user(Authorization=Authorization, db=db)
    user = db.query(AppUser).filter(AppUser.id == actor.id).with_for_update().one()
    if not is_master_admin(user.username, user.role):
        raise HTTPException(status_code=403, detail="僅 Master 可修改本人密碼。")
    if not _verify_password(payload.current_password, user.password_salt, user.password_hash):
        raise HTTPException(status_code=400, detail="原密碼不正確。")
    if payload.new_password == payload.current_password or not payload.new_password.strip():
        raise HTTPException(status_code=400, detail="請使用與原密碼不同的新密碼。")
    user.password_salt, user.password_hash = _make_password_record(payload.new_password)
    token = _parse_auth_header(Authorization)
    db.query(AuthSession).filter(AuthSession.user_id == user.id, AuthSession.token != token).delete(synchronize_session=False)
    db.add(WorkspaceAudit(user_id=user.id, action="password_change", detail="Self-service password change; other sessions revoked."))
    db.commit()
    return {"ok": True}


def _system_user_out(user: AppUser) -> SystemUserOut:
    access_role = normalize_access_role(user.role, user.username)
    custom = getattr(user, "custom_permissions", None)
    perms = effective_permissions_for_user(user.role, user.username, custom)
    return SystemUserOut(
        id=user.id,
        username=user.username,
        role=user.role,
        access_role=access_role,
        is_master_admin=is_master_admin(user.username, user.role),
        is_active=bool(user.is_active),
        coach_id=user.coach_id,
        permissions=perms,
        uses_custom_permissions=bool(isinstance(custom, list) and sanitize_custom_permissions(custom)),
        created_at=user.created_at,
    )


@app.get("/api/admin/access-rights", response_model=AccessRightsMatrixOut)
def admin_access_rights_matrix(user: AppUser = Depends(require_master_admin)) -> AccessRightsMatrixOut:
    """[F007][S003] Excel matrix — masterzoe / masterfung only."""
    return AccessRightsMatrixOut(
        rows=access_matrix_rows(),
        role_labels={"MASTER_ADMIN": "Masteradmin", "COACH": "PT", "CLERK": "clerk"},
    )


@app.get("/api/admin/system-users", response_model=list[SystemUserOut])
def admin_list_system_users(
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_master_admin),
) -> list[SystemUserOut]:
    """[F007][S003] List staff logins for master admin."""
    rows = db.query(AppUser).order_by(AppUser.username.asc()).all()
    return [_system_user_out(r) for r in rows]


@app.post("/api/admin/system-users", response_model=SystemUserOut)
def admin_create_system_user(
    payload: SystemUserCreate,
    db: Session = Depends(get_db),
    actor: AppUser = Depends(require_master_admin),
) -> SystemUserOut:
    """[F007][S003] Create clerk / coach login; master admin can bootstrap operations."""
    uname = payload.username.strip().lower()
    if not uname:
        raise HTTPException(status_code=400, detail="Username required.")
    existing = db.query(AppUser).filter(AppUser.username == uname).first()
    if existing and existing.is_active:
        raise HTTPException(status_code=409, detail="Username already exists.")
    role = payload.role
    if role == "MASTER_ADMIN" and uname not in MASTER_ADMIN_USERNAMES:
        raise HTTPException(status_code=400, detail="Only masterzoe / masterfung may use MASTER_ADMIN role.")
    coach_id = payload.coach_id
    if role == "COACH":
        if not coach_id:
            raise HTTPException(status_code=400, detail="COACH login requires coach_id.")
        coach = db.get(Coach, coach_id)
        if not coach or _is_deleted(db, "coaches", coach.id):
            raise HTTPException(status_code=400, detail="Invalid coach_id.")
        if _coach_login_user(db, coach_id):
            raise HTTPException(status_code=409, detail="Coach already has a login.")
    elif coach_id:
        raise HTTPException(status_code=400, detail="coach_id only valid for COACH role.")
    salt, pwd = _make_password_record(payload.password)
    custom_perms = None
    if payload.permissions is not None:
        custom_perms = sanitize_custom_permissions(payload.permissions)
    if existing and not existing.is_active:
        existing.role = role
        existing.password_salt = salt
        existing.password_hash = pwd
        existing.is_active = True
        existing.coach_id = coach_id if role == "COACH" else None
        existing.custom_permissions = custom_perms if custom_perms else None
        row = existing
    else:
        row = AppUser(
            username=uname,
            role=role,
            password_salt=salt,
            password_hash=pwd,
            coach_id=coach_id if role == "COACH" else None,
            is_active=True,
            custom_permissions=custom_perms if custom_perms else None,
        )
        db.add(row)
    log_event(
        "[F007][S003] system_user_create",
        username=uname,
        role=role,
        by=actor.username,
    )
    db.commit()
    db.refresh(row)
    return _system_user_out(row)


@app.patch("/api/admin/system-users/{user_id}", response_model=SystemUserOut)
def admin_update_system_user(
    user_id: int,
    payload: SystemUserUpdate,
    db: Session = Depends(get_db),
    actor: AppUser = Depends(require_master_admin),
) -> SystemUserOut:
    """[F007][S003] Set password, role, active flag, or custom permissions."""
    row = db.query(AppUser).filter(AppUser.id == user_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    if row.username in MASTER_ADMIN_USERNAMES and actor.id != row.id and payload.is_active is False:
        raise HTTPException(status_code=400, detail="Cannot disable master admin account.")
    permissions_changed = False
    if payload.password:
        salt, pwd = _make_password_record(payload.password)
        row.password_salt = salt
        row.password_hash = pwd
        db.query(AuthSession).filter(AuthSession.user_id == row.id).delete(synchronize_session=False)
    if payload.role is not None:
        if row.username in MASTER_ADMIN_USERNAMES and payload.role != "MASTER_ADMIN":
            raise HTTPException(status_code=400, detail="Cannot change master admin role.")
        if payload.role == "MASTER_ADMIN" and row.username not in MASTER_ADMIN_USERNAMES:
            raise HTTPException(status_code=400, detail="Only masterzoe / masterfung may use MASTER_ADMIN.")
        row.role = payload.role
    if payload.is_active is not None:
        row.is_active = payload.is_active
        if not payload.is_active:
            db.query(AuthSession).filter(AuthSession.user_id == row.id).delete(synchronize_session=False)
    if payload.coach_id is not None and row.role == "COACH":
        row.coach_id = payload.coach_id
    if row.username in MASTER_ADMIN_USERNAMES:
        if payload.permissions is not None or payload.reset_permissions:
            raise HTTPException(status_code=400, detail="Cannot customize master admin permissions.")
    elif payload.reset_permissions:
        row.custom_permissions = None
        permissions_changed = True
    elif payload.permissions is not None:
        row.custom_permissions = sanitize_custom_permissions(payload.permissions)
        permissions_changed = True
    if permissions_changed:
        db.query(AuthSession).filter(AuthSession.user_id == row.id).delete(synchronize_session=False)
    log_event(
        "[F007][S003] system_user_update",
        user_id=user_id,
        by=actor.username,
    )
    db.commit()
    db.refresh(row)
    return _system_user_out(row)


@app.delete("/api/admin/system-users/{user_id}")
def admin_delete_system_user(
    user_id: int,
    db: Session = Depends(get_db),
    actor: AppUser = Depends(require_master_admin),
) -> dict:
    """[F007][S003] Disable account and revoke sessions (soft operational delete)."""
    if actor.id == user_id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account.")
    row = db.query(AppUser).filter(AppUser.id == user_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    if row.username in MASTER_ADMIN_USERNAMES:
        raise HTTPException(status_code=400, detail="Cannot delete master admin account.")
    row.is_active = False
    db.query(AuthSession).filter(AuthSession.user_id == row.id).delete(synchronize_session=False)
    log_event(
        "[F007][S003] system_user_delete",
        user_id=user_id,
        username=row.username,
        by=actor.username,
    )
    db.commit()
    return {"ok": True, "user_id": user_id, "username": row.username}


@app.post("/api/auth/logout")
def auth_logout(
    Authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict:
    token = _parse_auth_header(Authorization)
    if not token:
        return {"message": "Logged out."}
    db.query(AuthSession).filter(AuthSession.token == token).delete(synchronize_session=False)
    db.commit()
    return {"message": "Logged out."}


# [F002][S001]
# Feature: Course Entry & Automation
# Step: Trial course / credit top-up
# Logic: Credits via lesson ledger; API still returns ``lesson_balance`` as SUM(ledger); WhatsApp hook.


@app.post("/api/trial-purchase")
def trial_purchase(payload: TrialPurchaseInput, db: Session = Depends(get_db)) -> dict:
    student = db.query(Student).filter(Student.phone == payload.phone).first()
    if not student:
        raise HTTPException(status_code=404, detail="Student not found.")
    if _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")

    bal = apply_lesson_ledger_delta(
        db,
        student,
        payload.credits,
        "trial_purchase",
        created_by_role="trial_purchase",
    )
    log_whatsapp(
        db,
        student,
        student.phone,
        f"Congrats! 你已有 {bal} 堂課餘額。",
    )
    db.commit()
    db.refresh(student)
    return {"message": "Credits added", "lesson_balance": bal}


# [F003][S001]
# Feature: Attendance & Today-Only QR Check-in
# Step: Student PIN verification and lesson redeem
# Logic: resolve_checkin_pin_context; perform_lesson_checkin; optional WS broadcast to coaches.


@app.post("/api/checkin")
async def checkin(payload: CheckinInput) -> dict:
    with db_session() as db:
        if payload.student_id is not None:
            student = db.query(Student).filter(Student.id == payload.student_id).first()
        else:
            student = db.query(Student).filter(Student.phone == str(payload.phone).strip()).first()
        if student and _is_deleted(db, "students", student.id):
            student = None
        if not student:
            raise HTTPException(status_code=404, detail="Student not found.")
        ctx = resolve_checkin_pin_context(db, student, payload.pin_code)
        if ctx == "blocked_installment_unpaid":
            raise HTTPException(
                status_code=403,
                detail="此方分期 PIN 尚未啟用 — 請先完成該期付款或由櫃台標記已找數後再試。",
            )
        if ctx is None:
            raise HTTPException(status_code=400, detail="Invalid PIN.")
        enrollment, coach, pin_kind = ctx
        # [F003][S002] Bind the PIN redemption to the package explicitly selected by the student.
        if payload.course_id is not None and enrollment.id != payload.course_id:
            raise HTTPException(status_code=400, detail="PIN 不屬於所選課程，請重新選擇課程或核對 PIN。")
        result, event_payload = perform_lesson_checkin(
            db,
            student,
            channel="qr_pin",
            resolved_enrollment=enrollment,
            notified_coach=coach,
            pin_resolution=pin_kind,
        )
    await manager.broadcast_json(event_payload)
    return result


@app.post("/api/admin/sessions/{enrollment_id}/master-checkin")
async def master_session_checkin(
    enrollment_id: int,
    payload: MasterSessionCheckinInput,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_master_admin),
) -> dict:
    """[F003][S010]
    Feature: Attendance & Today-Only QR Check-in
    Step: Master proxy check-in for a same-day confirmed appointment
    Logic: Skip the student PIN; retain schedule, credit and duplicate guards and audit the Master.
    """
    if payload.session_date != now_hk().date():
        raise HTTPException(status_code=400, detail="只可代簽到香港今日的預約。")
    enrollment = db.query(CourseEnrollment).filter(
        CourseEnrollment.id == enrollment_id,
        ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()),
    ).first()
    if enrollment is None:
        raise HTTPException(status_code=404, detail="Course not found.")
    student = db.get(Student, enrollment.student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    result, event_payload = perform_lesson_checkin(
        db, student, channel="master_proxy_checkin",
        remarks=f"Master 代簽到：{user.username}",
        resolved_enrollment=enrollment,
        notified_coach=db.get(Coach, enrollment.coach_id),
        pin_resolution="master_authorized", master_actor=user,
    )
    await manager.broadcast_json(event_payload)
    return result


@app.post("/api/admin/students/{student_id}/manual-redeem")
def admin_manual_redeem_lessons(
    student_id: int,
    payload: ManualLessonRedeemInput,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F003][S005]
    Feature: Attendance & Today-Only QR Check-in
    Step: Staff manual session ledger redeem
    Logic: Deduct lessons without creating Attendance rows, so staff can settle manual/legacy corrections
           while QR check-in remains protected by same-day duplicate guards.
    """
    student = db.query(Student).filter(Student.id == student_id).first()
    if student is None or _is_deleted(db, "students", student_id):
        raise HTTPException(status_code=404, detail="Student not found.")
    before = _lesson_balance_sum(db, student.id)
    if before < payload.lessons:
        raise HTTPException(status_code=400, detail="Student has insufficient remaining lessons.")
    note = (payload.remarks or "").strip() or f"Manual redeem by {user.username}"
    after = before
    for i in range(payload.lessons):
        after = apply_lesson_ledger_delta(
            db,
            student,
            -1,
            payload.reason,
            created_by_role=user.role.lower(),
        )
        db.add(
            CheckinLog(
                student_id=student.id,
                channel="admin_manual_redeem",
                remarks=f"{note} ({i + 1}/{payload.lessons})",
            )
        )
    log_whatsapp(
        db,
        student,
        student.phone,
        f"手動扣堂通知：已扣 {payload.lessons} 堂，剩餘堂數 {after}。",
    )
    db.add(
        AuditLog(
            action="admin_manual_redeem",
            student_id=student.id,
            detail=json.dumps(
                {
                    "lessons": payload.lessons,
                    "before": before,
                    "after": after,
                    "reason": payload.reason,
                    "remarks": payload.remarks,
                    "user": user.username,
                },
                ensure_ascii=False,
            ),
        )
    )
    db.commit()
    db.refresh(student)
    return {
        "ok": True,
        "student": student_to_student_out(db, student).model_dump(mode="json"),
        "redeemed_lessons": payload.lessons,
        "lesson_balance_before": before,
        "lesson_balance_after": after,
    }


@app.post("/api/admin/students/{student_id}/ledger-adjust")
def admin_ledger_adjust(
    student_id: int,
    payload: LedgerAdjustInput,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F007][S002] Staff ledger correction (e.g. undo duplicate course-open credit)."""
    if payload.delta_lessons == 0:
        raise HTTPException(status_code=400, detail="delta_lessons must not be zero.")
    student = db.query(Student).filter(Student.id == student_id).first()
    if student is None or _is_deleted(db, "students", student_id):
        raise HTTPException(status_code=404, detail="Student not found.")
    before = _lesson_balance_sum(db, student.id)
    if before + payload.delta_lessons < 0:
        raise HTTPException(status_code=400, detail="Adjustment would make lesson balance negative.")
    after = apply_lesson_ledger_delta(
        db,
        student,
        payload.delta_lessons,
        payload.reason,
        created_by_role=user.role.lower(),
    )
    note = (payload.remarks or "").strip() or f"Ledger adjust by {user.username}"
    db.add(
        AuditLog(
            action="admin_ledger_adjust",
            student_id=student.id,
            detail=json.dumps(
                {
                    "delta_lessons": payload.delta_lessons,
                    "before": before,
                    "after": after,
                    "reason": payload.reason,
                    "remarks": note,
                    "user": user.username,
                },
                ensure_ascii=False,
            ),
        )
    )
    db.commit()
    db.refresh(student)
    return {
        "ok": True,
        "student_id": student.id,
        "lesson_balance_before": before,
        "lesson_balance_after": after,
    }


@app.post("/api/students/{student_id}/bind-face")
def bind_face(student_id: int, face_id_external: str, db: Session = Depends(get_db)) -> dict:
    student = db.query(Student).filter(Student.id == student_id).first()
    if student is not None and _is_deleted(db, "students", student.id):
        student = None
    if not student:
        raise HTTPException(status_code=404, detail="Student not found.")
    student.face_id_external = face_id_external
    db.commit()
    return {"message": "Face ID linked", "face_id_external": face_id_external}


@app.post("/api/faceid-checkin")
async def faceid_checkin(payload: FaceIdCheckinInput) -> dict:
    with db_session() as db:
        student = (
            db.query(Student)
            .filter(Student.face_id_external == payload.face_id_external)
            .first()
        )
        if not student:
            raise HTTPException(status_code=404, detail="Face not recognized.")
        if _is_deleted(db, "students", student.id):
            raise HTTPException(status_code=404, detail="Student not found.")
        enrollment, coach = resolve_today_primary_enrollment_for_student(db, student)
        result, event_payload = perform_lesson_checkin(
            db,
            student,
            channel="hikvision_faceid",
            remarks="simulated",
            resolved_enrollment=enrollment,
            notified_coach=coach,
            pin_resolution="faceid",
        )
    await manager.broadcast_json(event_payload)
    return result


# [F002][S001]
# Feature: Course Entry & Automation
# Step: Reference data — packages, branches, coaches, trial classes
# Logic: CRUD and listings feeding admin course-set and coach scheduling UIs.


@app.get("/api/packages", response_model=list[PackageOut])
def list_packages(active: bool | None = True, db: Session = Depends(get_db)) -> list[Package]:
    query = db.query(Package)
    if active is not None:
        query = query.filter(Package.active == active)
    return query.order_by(Package.sessions, Package.id).all()


@app.get("/api/branches", response_model=list[BranchOut])
def list_public_branches(active: bool | None = True, db: Session = Depends(get_db)) -> list[Branch]:
    query = db.query(Branch).filter(~Branch.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "branches")))
    if active is not None:
        query = query.filter(Branch.active == active)
    return query.order_by(Branch.id).all()


@app.post("/api/branches", response_model=BranchOut)
def create_public_branch(payload: BranchCreate, db: Session = Depends(get_db), user: AppUser = Depends(require_admin)) -> Branch:
    return create_branch(payload, db, user)


@app.patch("/api/branches/{branch_id}", response_model=BranchOut)
def update_public_branch(branch_id: int, payload: BranchUpdate, db: Session = Depends(get_db), user: AppUser = Depends(require_admin)) -> Branch:
    return update_branch(branch_id, payload, db, user)


@app.get("/api/coaches", response_model=list[CoachOut])
def list_public_coaches(active: bool | None = True, db: Session = Depends(get_db)) -> list[CoachOut]:
    query = db.query(Coach).filter(~Coach.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")))
    if active is not None:
        query = query.filter(Coach.active == active)
    coaches = query.order_by(Coach.id).all()
    return [coach_row_to_out(db, c) for c in coaches]


@app.post("/api/coaches", response_model=CoachOut)
def create_public_coach(payload: CoachCreate, db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)) -> CoachOut:
    return create_coach(payload, db, user)


@app.patch("/api/coaches/{coach_id}", response_model=CoachOut)
def update_public_coach(coach_id: int, payload: CoachUpdate, db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)) -> CoachOut:
    return update_coach(coach_id, payload, db, user)


@app.get("/api/course-categories")
def list_course_categories_public(
    coach_id: int | None = Query(default=None, ge=1),
    db: Session = Depends(get_db),
) -> list[dict]:
    """[F011][S001] 報 Course / 試堂 / 新會員 — 啟用 category；coach_id 只返回已勾選權限的種類。"""
    q = db.query(CourseCategory).filter(
        CourseCategory.is_active.is_(True), CourseCategory.is_deleted.is_(False)
    )
    if coach_id is not None:
        skill_ids = _coach_skill_category_ids(db, coach_id)
        q = q.filter(CourseCategory.id.in_(skill_ids))
    rows = q.order_by(CourseCategory.id.asc()).all()
    return [{"id": c.id, "name": c.name, "course_ratio": c.course_ratio, "is_active": c.is_active} for c in rows]


@app.post("/api/trial-classes")
def create_trial_class(payload: TrialClassCreate, db: Session = Depends(get_db)) -> dict:
    student = _student_from_trial_class_payload(db, payload)
    category = _resolve_active_course_category(db, payload.course_category_id)
    coach = db.get(Coach, payload.coach_id) if payload.coach_id else None
    branch = db.get(Branch, payload.branch_id) if payload.branch_id else None
    audit = AuditLog(
        action="trial_class_create",
        student_id=student.id,
        coach_id=coach.id if coach else None,
        detail=json.dumps(
            {
                "type": payload.type,
                "course_category_id": category.id,
                "course_category_name": category.name,
                "branch_id": branch.id if branch else None,
                "class_date": payload.class_date.isoformat(),
                "note": (payload.note or "").strip() or None,
            },
            ensure_ascii=False,
        ),
    )
    db.add(audit)
    db.flush()
    record_activity(db, student, "trial_class_create", audit.id)
    db.commit()
    db.refresh(student)
    pins = _course_checkin_pins_for_student(db, student)
    return {
        "id": audit.id,
        "member": student_to_member_dict(db, student),
        "course_checkin_pins": pins,
    }


@app.get("/api/trial-classes")
def list_trial_classes(member_hkid: str | None = None, db: Session = Depends(get_db)) -> list[dict]:
    if member_hkid:
        student = get_student_by_hkid_or_404(db, member_hkid)
        return _trial_records_from_audit(db, student.id)
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.action.in_(("trial_class_create", "coach_trial_quota_grant")))
        .order_by(AuditLog.created_at.desc())
        .limit(200)
        .all()
    )
    if not rows:
        return []
    student_ids = list({r.student_id for r in rows})
    by_student = {sid: _trial_records_from_audit(db, sid) for sid in student_ids}
    out: list[dict] = []
    seen: set[int] = set()
    for row in rows:
        if row.id in seen:
            continue
        seen.add(row.id)
        for item in by_student.get(row.student_id, []):
            if item["id"] == row.id:
                out.append(item)
                break
    return out


@app.post("/api/expenses")
def create_expense(payload: ExpenseCreate, db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)) -> dict:
    row = Expense(date=payload.date, category=payload.category, amount=payload.amount, note=(payload.note or "").strip() or None)
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "date": row.date.isoformat(), "category": row.category, "amount": float(row.amount), "note": row.note}


@app.get("/api/finance/summary")
def finance_summary(from_: date | None = Query(default=None, alias="from"), to: date | None = None, db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)) -> dict:
    today = date.today()
    start = from_ or today.replace(day=1)
    end = to or today
    income_rows = db.query(Receipt).filter(func.date(Receipt.created_at) >= start, func.date(Receipt.created_at) <= end).all()
    expense_rows = db.query(Expense).filter(Expense.date >= start, Expense.date <= end).all()
    total_income = sum(float(r.amount or 0) for r in income_rows)
    total_expense = sum(float(e.amount or 0) for e in expense_rows)

    def grouped(items: list[tuple[str, float]]) -> list[dict]:
        totals: dict[str, float] = {}
        for key, amount in items:
            label = key or "未填"
            totals[label] = totals.get(label, 0) + float(amount or 0)
        return [{"key": k, "amount": v} for k, v in sorted(totals.items())]

    renewal_rows = db.query(RenewalRecord).filter(func.date(RenewalRecord.created_at) >= start, func.date(RenewalRecord.created_at) <= end).all()
    branch_names = {b.id: b.name for b in db.query(Branch).all()}
    coach_names = {c.id: c.full_name for c in db.query(Coach).all()}
    daily: dict[str, float] = {}
    for r in income_rows:
        key = r.created_at.date().isoformat()
        daily[key] = daily.get(key, 0) + float(r.amount or 0)
    return {
        "total_income": total_income,
        "total_expense": total_expense,
        "net": total_income - total_expense,
        "txn_count": len(income_rows) + len(expense_rows),
        "by_payment_method": grouped([(r.payment_method or "未填", float(r.amount or 0)) for r in income_rows]),
        "by_branch": grouped([(branch_names.get(r.branch_id, "未填"), float(r.amount or 0)) for r in renewal_rows]),
        "by_coach": grouped([(coach_names.get(r.coach_id, r.coach_name or "未填"), float(r.amount or 0)) for r in renewal_rows]),
        "daily_income": [{"date": k, "amount": v} for k, v in sorted(daily.items())],
    }


# [F004][S001]
# Feature: Admin Reports & Financials
# Step: Admin dashboard KPIs and back-office JSON APIs
# Logic: Summary counts, WhatsApp logs, CSV import/export, hard-delete guards for ADMIN.


@app.get("/api/admin/payment-records")
def admin_payment_records(
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    month: str | None = Query(default=None, description="yyyy-MM optional filter"),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    coach_id: int | None = Query(default=None, ge=1),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F004][S002] Global payment / receipt / installment history for admin CRM."""
    rows = build_payment_records(db, status=status, q=q, month=month, start_date=start_date,
        end_date=end_date, coach_id=coach_id, sort_order=sort_order, file_url_fn=_file_url)
    return {"records": rows, "total": len(rows)}


_PAYMENT_CSV_HEADERS = [
    "id",
    "record_type",
    "ref_id",
    "student_id",
    "student_name",
    "student_phone",
    "amount",
    "payment_method",
    "status",
    "coach_id",
    "coach_name",
    "label",
    "category_name",
    "receipt_id",
    "receipt_url",
    "receipt_file_path",
    "download_url",
    "installment_no",
    "installment_plan_id",
    "category_enrollment_id",
    "due_date",
    "paid_at",
    "created_at",
]


def _payment_records_csv_text(
    db: Session,
    *,
    status: str | None = None,
    q: str | None = None,
    month: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    coach_id: int | None = None,
    sort_order: Literal["asc", "desc"] = "desc",
) -> tuple[str, list[dict]]:
    rows = build_payment_records(db, status=status, q=q, month=month, start_date=start_date,
        end_date=end_date, coach_id=coach_id, sort_order=sort_order, file_url_fn=_file_url)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(_PAYMENT_CSV_HEADERS)
    for r in rows:
        w.writerow([r.get(h, "") if r.get(h) is not None else "" for h in _PAYMENT_CSV_HEADERS])
    return buf.getvalue(), rows


@app.get("/api/admin/payment-records/export.csv")
def export_payment_records_csv(
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    month: str | None = Query(default=None, description="yyyy-MM; export one calendar month"),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    coach_id: int | None = Query(default=None, ge=1),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> PlainTextResponse:
    """[F004][S002] Export payment records (full detail columns) as CSV."""
    text, _ = _payment_records_csv_text(db, status=status, q=q, month=month,
        start_date=start_date, end_date=end_date, coach_id=coach_id, sort_order=sort_order)
    filename = f'payment-records-{month}.csv' if month else "payment-records.csv"
    return PlainTextResponse(
        excel_csv_text(text),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _payment_records_workbook(rows: list[dict]) -> bytes:
    """[F004][S002] Real Unicode XLSX with literal text phones and safe string cells."""
    from openpyxl import Workbook

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "付款紀錄"
    sheet.append(_PAYMENT_CSV_HEADERS)
    for row in rows:
        sheet.append([row.get(key, "") if row.get(key) is not None else "" for key in _PAYMENT_CSV_HEADERS])
        for cell, key in zip(sheet[sheet.max_row], _PAYMENT_CSV_HEADERS):
            if isinstance(cell.value, str):
                cell.data_type = "s"
            if "phone" in key:
                cell.value = str(cell.value or "")
                cell.data_type = "s"
                cell.number_format = "@"
    sheet.freeze_panes = "A2"
    output = io.BytesIO()
    workbook.save(output)
    return output.getvalue()


@app.get("/api/admin/payment-records/export.xlsx")
def export_payment_records_xlsx(
    status: str | None = Query(default=None), q: str | None = Query(default=None),
    month: str | None = Query(default=None), start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None), coach_id: int | None = Query(default=None, ge=1),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk),
) -> Response:
    """[F004][S002] Export the filtered payment rows as Excel only."""
    rows = build_payment_records(db, status=status, q=q, month=month, start_date=start_date,
        end_date=end_date, coach_id=coach_id, sort_order=sort_order, file_url_fn=_file_url)
    return Response(content=_payment_records_workbook(rows),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="payment-records.xlsx"'})


@app.get("/api/admin/payment-records/export.zip")
def export_payment_records_zip(
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    month: str | None = Query(default=None, description="yyyy-MM; export one calendar month"),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    coach_id: int | None = Query(default=None, ge=1),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> Response:
    """[F004][S002] Export Excel and the selected records' uploaded payment proofs."""
    csv_text, rows = _payment_records_csv_text(db, status=status, q=q, month=month,
        start_date=start_date, end_date=end_date, coach_id=coach_id, sort_order=sort_order)
    mem = io.BytesIO()
    with zipfile.ZipFile(mem, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("payment-records.xlsx", _payment_records_workbook(rows))
        added: set[str] = set()
        for r in rows:
            rel = (r.get("receipt_file_path") or "").strip()
            if not rel or rel in added:
                continue
            path = (UPLOADS_DIR / rel).resolve()
            if not path.is_relative_to(UPLOADS_DIR.resolve()) or not path.is_file():
                continue
            # Keep folder layout: receipts/{HKID}/filename
            arc = rel if rel.startswith("receipts/") else f"receipts/{rel}"
            zf.write(path, arcname=arc)
            added.add(rel)
        zf.writestr(
            "README.txt",
            (
                "Zomate payment-records export\n"
                "- payment-records.xlsx: full payment / renewal / installment rows\n"
                "- receipts/: receipt images & PDFs linked from receipt_file_path\n"
                "Payment proof files belong to the exported payment rows.\n"
            ),
        )
    mem.seek(0)
    zip_name = f"payment-records-{month}.zip" if month else "payment-records-export.zip"
    return Response(
        content=mem.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
    )


@app.get("/api/admin/payment-records/export.fung.csv")
def export_payment_records_fung_csv(
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    month: str | None = Query(default=None, description="yyyy-MM; export one calendar month"),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    coach_id: int | None = Query(default=None, ge=1),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> PlainTextResponse:
    """[F004][S002] Fung 收錢template-compatible payment CSV for re-import."""
    rows = build_payment_records(db, status=status, q=q, month=month, start_date=start_date,
        end_date=end_date, coach_id=coach_id, sort_order=sort_order, file_url_fn=_file_url)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(FUNG_PAYMENT_HEADERS)
    for r in rows:
        paid = r.get("paid_at") or r.get("created_at") or ""
        date_cell = ""
        if paid:
            try:
                date_cell = datetime.fromisoformat(str(paid).replace("Z", "+00:00")).strftime("%m/%d")
            except ValueError:
                date_cell = str(paid)[:10]
        label = (r.get("label") or "").strip()
        nr = "Renewal"
        low = label.lower()
        if "new" in low or label.startswith("NEW"):
            nr = "New"
        inst_no = r.get("installment_no")
        inst_total = None
        # installment_total not always on row — leave blank or parse from label
        installment_cell = ""
        if inst_no is not None:
            installment_cell = f"{inst_no}/? payment" if not inst_total else f"{inst_no}/{inst_total} payment"
        phone = (r.get("student_phone") or "").strip()
        w.writerow(
            [
                date_cell,
                phone_display_member_code(phone),
                r.get("student_name") or "",
                phone,
                r.get("category_name") or label,
                r.get("coach_name") or "",
                nr,
                r.get("amount") if r.get("amount") is not None else "",
                r.get("payment_method") or "",
                installment_cell,
            ]
        )
    fung_name = f"payment-records-fung-{month}.csv" if month else "payment-records-fung.csv"
    return PlainTextResponse(
        excel_csv_text(buf.getvalue()),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fung_name}"'},
    )


def _find_student_for_payment_import(db: Session, phone: str, student_id: str | None) -> Student | None:
    deleted = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    if student_id and str(student_id).strip().isdigit():
        st = (
            db.query(Student)
            .filter(~Student.id.in_(deleted), Student.id == int(student_id))
            .first()
        )
        if st:
            return st
    local = normalize_hk_phone_local_eight((phone or "").strip())
    if not local:
        return None
    variants = _hk_phone_lookup_variants(local)
    return db.query(Student).filter(~Student.id.in_(deleted), Student.phone.in_(variants)).first()


@app.post("/api/admin/payment-records/import")
async def import_payment_records(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F004][S002] Import payment CSV, Excel (.xlsx/.xls first sheet), or ZIP (CSV + receipts/).

    - CSV / Excel: create/update renewal rows by student phone; Fung 收錢 columns supported.
    - ZIP: expects ``payment-records.csv`` plus optional ``receipts/...`` files.
    """
    raw_bytes = await file.read()
    name = (file.filename or "").lower()
    csv_text = ""
    receipt_blobs: dict[str, bytes] = {}

    # xlsx is also a ZIP (PK…); only treat as payment ZIP when extension is .zip
    is_zip_upload = name.endswith(".zip")
    if is_zip_upload or (raw_bytes[:2] == b"PK" and not name.endswith((".xlsx", ".xlsm", ".xls"))):
        # Heuristic: if PK but looks like xlsx content type via [Content_Types], prefer Excel
        looks_xlsx = b"[Content_Types].xml" in raw_bytes[:8000] or b"xl/workbook" in raw_bytes[:8000]
        if looks_xlsx and not is_zip_upload:
            try:
                csv_text = upload_bytes_to_csv_text(raw_bytes, file.filename or "upload.xlsx")
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Cannot read Excel/CSV: {exc}") from exc
        else:
            try:
                with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        entry = info.filename.replace("\\", "/")
                        data = zf.read(info)
                        base = Path(entry).name.lower()
                        if base == "payment-records.csv" or entry.endswith("/payment-records.csv"):
                            csv_text = data.decode("utf-8-sig")
                        elif base == "payment-records.xlsx":
                            # [F004][S002] Accept the Excel workbook from the current ZIP export.
                            csv_text = upload_bytes_to_csv_text(data, base)
                        elif "/receipts/" in f"/{entry}" or entry.startswith("receipts/"):
                            # Normalize to receipts/...
                            idx = entry.find("receipts/")
                            key = entry[idx:] if idx >= 0 else f"receipts/{Path(entry).name}"
                            receipt_blobs[key] = data
            except zipfile.BadZipFile as exc:
                raise HTTPException(status_code=400, detail="Invalid ZIP file.") from exc
    else:
        try:
            csv_text = upload_bytes_to_csv_text(raw_bytes, file.filename)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Cannot read Excel/CSV: {exc}") from exc

    if not csv_text.strip():
        raise HTTPException(status_code=400, detail="Missing payment CSV/Excel data in upload.")

    reader = csv.DictReader(io.StringIO(csv_text))
    fung_mode = is_fung_payment_headers(list(reader.fieldnames or []))
    imported = 0
    updated = 0
    receipts_saved = 0
    skipped = 0

    for row in reader:
        if fung_mode:
            phone = csv_cell(row, "電話號碼", "MemberCode", "student_phone")
            student = _find_student_for_payment_import(db, phone, None)
            if not student:
                skipped += 1
                continue
            amount = parse_amount(csv_cell(row, "收費", "amount"))
            payment_method = csv_cell(row, "付款方法", "payment_method") or "cash"
            course_label = csv_cell(row, "課程", "label", "category_name")
            coach_name = csv_cell(row, "教練", "coach_name") or None
            nr = csv_cell(row, "New/Renewal", "New/ Renewal", "label")
            inst_raw = csv_cell(row, "分期付款")
            inst_no, inst_total = parse_installment_label(inst_raw)
            remarks_parts = []
            if nr:
                remarks_parts.append(nr.strip())
            if course_label:
                remarks_parts.append(course_label)
            if inst_raw:
                remarks_parts.append(inst_raw)
            label = " · ".join(remarks_parts) if remarks_parts else None
            _ = (inst_no, inst_total)  # parsed for future installment plan link
            # Fung header may be 日期 or 日期yyyy/mm/dd
            date_raw = csv_cell(row, "日期", "paid_at", "created_at")
            if not date_raw:
                for k, v in row.items():
                    if k and str(k).strip().startswith("日期") and v is not None and str(v).strip():
                        date_raw = str(v).strip()
                        break
            pay_date = parse_flexible_date(date_raw) or date.today()
            coach_id = None
            if coach_name:
                c = db.query(Coach).filter(Coach.full_name == coach_name).first()
                if c:
                    coach_id = c.id
            lessons = 10
            if course_label:
                m = re.search(r"(\d+)\s*堂", course_label)
                if m:
                    lessons = max(1, min(30, int(m.group(1))))
            # Fung sheet has no system ref_id — always create renewal rows
            rr = RenewalRecord(
                student_id=student.id,
                student_name=student.full_name,
                phone=student.phone,
                course_ratio="1:1" if "1:2" not in (course_label or "") else "1:2",
                lessons=lessons,
                payment_method=payment_method,
                coach_name=coach_name,
                coach_id=coach_id,
                amount=amount,
                receipt_id=None,
                remarks=label,
                applicant_name=student.full_name,
                signature=student.full_name,
                renewal_date=pay_date,
            )
            db.add(rr)
            imported += 1
            continue

        record_type = (row.get("record_type") or "renewal").strip().lower()
        phone = (row.get("student_phone") or "").strip()
        student = _find_student_for_payment_import(db, phone, row.get("student_id"))
        if not student:
            skipped += 1
            continue

        amount_raw = (row.get("amount") or "").strip()
        try:
            amount = float(amount_raw) if amount_raw else None
        except ValueError:
            amount = None
        payment_method = (row.get("payment_method") or "cash").strip() or "cash"
        label = (row.get("label") or "").strip() or None
        coach_name = (row.get("coach_name") or "").strip() or None
        coach_id_raw = (row.get("coach_id") or "").strip()
        coach_id = int(coach_id_raw) if coach_id_raw.isdigit() else None

        # Persist receipt file from ZIP when path present
        receipt_rel = (row.get("receipt_file_path") or "").strip().replace("\\", "/")
        linked_receipt_id: int | None = None
        if receipt_rel:
            blob_key = receipt_rel if receipt_rel.startswith("receipts/") else f"receipts/{receipt_rel}"
            blob = receipt_blobs.get(blob_key) or receipt_blobs.get(receipt_rel)
            # Also try by basename
            if blob is None:
                base = Path(receipt_rel).name
                for k, v in receipt_blobs.items():
                    if Path(k).name == base:
                        blob = v
                        blob_key = k
                        break
            if blob is not None:
                member_key = student.hkid or student.phone or str(student.id)
                suffix = Path(blob_key).suffix.lower() or ".bin"
                safe = "".join(ch for ch in Path(blob_key).name if ch.isalnum() or ch in "._-")
                stamp = datetime.utcnow().strftime("%Y%m%d%H%M%S%f")
                rel_dir = Path("receipts") / "".join(member_key.upper().split())
                out_dir = UPLOADS_DIR / rel_dir
                out_dir.mkdir(parents=True, exist_ok=True)
                rel_path = rel_dir / f"{stamp}-{safe or ('receipt' + suffix)}"
                (UPLOADS_DIR / rel_path).write_bytes(blob)
                rec = Receipt(
                    student_id=student.id,
                    member_hkid=student.hkid or member_key,
                    file_path=str(rel_path).replace("\\", "/"),
                    amount=amount,
                    payment_method=payment_method,
                    note=label,
                    source="RENEWAL",
                    file_data=blob,
                    content_type=_upload_media_type(str(rel_path)),
                )
                db.add(rec)
                db.flush()
                linked_receipt_id = rec.id
                receipts_saved += 1

        if record_type == "renewal":
            ref_raw = (row.get("ref_id") or "").strip()
            existing = None
            if ref_raw.isdigit():
                existing = db.query(RenewalRecord).filter(RenewalRecord.id == int(ref_raw)).first()
                if existing and existing.student_id != student.id:
                    existing = None
            if existing and not _is_deleted(db, "renewal_records", existing.id):
                if amount is not None:
                    existing.amount = amount
                if payment_method:
                    existing.payment_method = payment_method
                if coach_name:
                    existing.coach_name = coach_name
                if coach_id is not None:
                    existing.coach_id = coach_id
                if label:
                    existing.remarks = label
                if linked_receipt_id is not None:
                    existing.receipt_id = linked_receipt_id
                elif (row.get("receipt_id") or "").strip().isdigit() and not existing.receipt_id:
                    rid = int(row["receipt_id"])
                    if db.get(Receipt, rid):
                        existing.receipt_id = rid
                updated += 1
            else:
                lessons = 10
                # Try parse "30 堂" from label
                if label:
                    m = re.search(r"(\d+)\s*堂", label)
                    if m:
                        lessons = max(1, min(30, int(m.group(1))))
                rr = RenewalRecord(
                    student_id=student.id,
                    student_name=student.full_name,
                    phone=student.phone,
                    course_ratio="1:1",
                    lessons=lessons,
                    payment_method=payment_method,
                    coach_name=coach_name,
                    coach_id=coach_id,
                    amount=amount,
                    receipt_id=linked_receipt_id,
                    remarks=label,
                    applicant_name=student.full_name,
                    signature=student.full_name,
                    renewal_date=date.today(),
                )
                db.add(rr)
                imported += 1
        elif record_type == "receipt":
            if linked_receipt_id is None and amount is not None:
                # Create receipt row without file
                rec = Receipt(
                    student_id=student.id,
                    member_hkid=student.hkid or student.phone or str(student.id),
                    file_path="receipts/_imported/placeholder.txt",
                    amount=amount,
                    payment_method=payment_method,
                    note=label,
                    source="RENEWAL",
                )
                # Prefer not creating placeholder files without bytes — skip if no file
                skipped += 1
                continue
            elif linked_receipt_id is not None:
                imported += 1
            else:
                skipped += 1
        else:
            # installment rows: skip create (require live enrollments)
            skipped += 1

    db.commit()
    log_event(
        "payment_records_imported",
        imported=imported,
        updated=updated,
        receipts_saved=receipts_saved,
        skipped=skipped,
        format="fung" if fung_mode else "system",
    )
    return {
        "imported": imported,
        "updated": updated,
        "receipts_saved": receipts_saved,
        "skipped": skipped,
        "format": "fung" if fung_mode else "system",
    }


@app.get("/api/admin/course-categories/export.csv")
def export_course_categories_csv(
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> PlainTextResponse:
    """[F011][S001] Export course category names only."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["name"])
    for c in (
        db.query(CourseCategory)
        .filter(CourseCategory.is_deleted.is_(False))
        .order_by(CourseCategory.id.asc())
        .all()
    ):
        w.writerow([c.name])
    return PlainTextResponse(
        excel_csv_text(buf.getvalue()),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="course-categories.csv"'},
    )


@app.patch("/api/admin/payment-records/{record_type}/{ref_id}")
def admin_update_payment_record(record_type: str, ref_id: int, payload: PaymentRecordUpdate,
    db: Session = Depends(get_db), user: AppUser = Depends(require_admin)) -> dict:
    """[F004][S002] Audited Admin edit; never silently rewrite confirmed funds or issue notifications."""
    models = {"renewal": (RenewalRecord, "renewal_records"), "receipt": (Receipt, "receipts"),
              "installment": (InstallmentPayment, "installment_payments")}
    if record_type not in models:
        raise HTTPException(status_code=400, detail="Invalid payment record type.")
    model, entity = models[record_type]
    row = db.query(model).filter(model.id == ref_id).with_for_update().first()
    if row is None or _is_deleted(db, entity, ref_id):
        raise HTTPException(status_code=404, detail="Payment record not found.")
    records = build_payment_records(db, file_url_fn=_file_url)
    projection = next((r for r in records if r["record_type"] == record_type and r["ref_id"] == ref_id), None)
    if projection is None:
        raise HTTPException(status_code=404, detail="Active payment record not found.")
    changes = payload.model_dump(exclude_unset=True)
    # [F004][S002] branch_id is applied to renewal / course / student — not a column on every payment row.
    branch_id = changes.pop("branch_id", None) if "branch_id" in changes else None
    branch_touched = "branch_id" in payload.model_fields_set
    if any(value is None for value in changes.values()) or (branch_touched and branch_id is None):
        raise HTTPException(status_code=400, detail="修改欄位不可為 null。")
    amount_changed = "amount" in changes and float(changes["amount"]) != float(row.amount or 0)
    if amount_changed and projection["status"] == "paid":
        raise HTTPException(status_code=409, detail="已確認付款的金額已鎖定；可編輯方式、日期及備註，金額需另作更正處理。")
    if "payment_method" in changes and (record_type == "installment" or not changes["payment_method"].strip()):
        raise HTTPException(status_code=400, detail="此記錄不支援該付款方式修改。")
    if "note" in changes and record_type == "installment":
        raise HTTPException(status_code=400, detail="分期記錄不支援備註修改。")
    if "due_date" in changes and record_type != "installment":
        raise HTTPException(status_code=400, detail="此記錄沒有到期日欄位。")
    if branch_touched:
        branch = db.get(Branch, int(branch_id))
        if branch is None:
            raise HTTPException(status_code=400, detail="分店不存在。")
    # [F004][S002] Lock fresh course state before editing; concurrent Admin confirmation must win safely.
    linked = db.query(CourseEnrollment).filter(CourseEnrollment.student_id == projection["student_id"]).with_for_update().populate_existing().all()
    # [F004][S002] A renewal with both confirmed and pending installments still owns historical money.
    if amount_changed and record_type == "renewal":
        for enr in linked:
            state = course_payment_state(enr)
            if state.get("renewal_id") == ref_id and state.get("payments"):
                raise HTTPException(status_code=409, detail="此記錄已有已確認款項，金額需另作更正處理。")
    before = {}
    for key, value in changes.items():
        field = "remarks" if key == "note" and record_type == "renewal" else key
        before[key] = str(getattr(row, field, None))
        if key == "created_at" and value.tzinfo is not None:
            from datetime import timezone
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        setattr(row, field, value)
    # [F004][S002] Keep receipt and its renewal amount/method in agreement; pending course funds follow.
    receipt = db.get(Receipt, row.receipt_id) if record_type == "renewal" and row.receipt_id else None
    if receipt:
        for key in ("amount", "payment_method"):
            if key in changes:
                setattr(receipt, key, changes[key])
    for enr in linked:
        state = course_payment_state(enr)
        matches = record_type == "renewal" and state.get("renewal_id") == ref_id
        if amount_changed:
            for pending in (state.get("pending_payments") or {}).values():
                if matches or (record_type == "receipt" and pending.get("receipt_id") == ref_id):
                    pending["amount"] = changes["amount"]
            enr.payment_state_json = json.dumps(state, ensure_ascii=False)
    if branch_touched:
        before["branch_id"] = str(projection.get("branch_id"))
        changes["branch_id"] = branch_id
        if record_type == "renewal":
            row.branch_id = int(branch_id)
        course_enr_id = projection.get("course_enrollment_id")
        if course_enr_id:
            for enr in linked:
                if enr.id == int(course_enr_id):
                    enr.branch_id = int(branch_id)
                    break
        # [F004][S002] Fung: 課程跟分店 — do not rewrite student home branch here.
    db.add(AuditLog(action="payment_record_edit", student_id=projection["student_id"],
        detail=json.dumps({"record_type": record_type, "ref_id": ref_id, "edited_by": user.username,
                           "before": before, "after": {k: str(v) for k,v in changes.items()}}, ensure_ascii=False)))
    db.commit()
    updated = next(r for r in build_payment_records(db, student_id=projection["student_id"], file_url_fn=_file_url)
        if r["record_type"] == record_type and r["ref_id"] == ref_id)
    return {"ok": True, "record": updated}


@app.get("/api/admin/students/{student_id}/courses/{course_id}/lessons")
def admin_student_course_lessons(
    student_id: int,
    course_id: int,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F003][S005] Staff-only course history; bind course id to the requested student."""
    from .course_history import course_lesson_history

    enrollment = db.query(CourseEnrollment).filter(CourseEnrollment.id == course_id).first()
    if enrollment is None or _is_deleted(db, "students", student_id):
        raise HTTPException(status_code=404, detail="Course not found for this student.")
    # [F003][S005] A partner may read only their explicitly linked shared package.
    if enrollment.student_id != student_id:
        group = duo_group_for_legacy_category(db, enrollment.legacy_category_enrollment_id)
        if group is None or student_id not in duo_member_student_ids(group):
            raise HTTPException(status_code=404, detail="Course not found for this student.")
    return course_lesson_history(db, enrollment)


@app.get("/api/admin/payment-records/{record_type}/{ref_id}/receipt.pdf")
def admin_payment_record_receipt_pdf(
    record_type: str,
    ref_id: int,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> Response:
    """[F004][S002] Generate the Zomate official receipt PDF for a confirmed (paid) payment record."""
    norm = record_type.strip().lower()
    records = build_payment_records(db, file_url_fn=_file_url)
    projection = next(
        (r for r in records if r["record_type"] == norm and r["ref_id"] == ref_id),
        None,
    )
    if projection is None:
        raise HTTPException(status_code=404, detail="Payment record not found.")
    if projection["status"] != "paid":
        raise HTTPException(status_code=409, detail="待 Admin 確認付款後先可以出收據。")
    amount = projection.get("amount")
    if amount is None or float(amount) <= 0:
        raise HTTPException(status_code=400, detail="此記錄沒有已付金額，未能產生收據。")
    student = db.get(Student, projection["student_id"])
    if student is None:
        raise HTTPException(status_code=404, detail="Student not found.")
    pdf = _build_official_receipt_pdf_bytes(
        date_str=_receipt_pdf_date(projection.get("paid_at") or projection.get("created_at")),
        name=student.full_name or "",
        tel=_receipt_pdf_tel(student.phone),
        item=_payment_receipt_item(db, projection),
        method=(str(projection.get("payment_method") or "").strip() or None),
        price=float(amount),
        receipt_no=f"ZC-{ref_id:05d}",
    )
    print(f"[F004][S002] Success: Official receipt PDF generated for {norm}-{ref_id} by {user.username}.")
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="receipt-{norm}-{ref_id}.pdf"'},
    )


@app.delete("/api/admin/payment-records/{record_type}/{ref_id}")
def admin_delete_payment_record(
    record_type: str,
    ref_id: int,
    reverse_lessons: bool = Query(default=True),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> dict:
    """[F004][S002] Soft-delete renewal/receipt payment rows; optional lesson ledger reversal."""
    norm = record_type.strip().lower()
    if norm == "renewal":
        row = db.query(RenewalRecord).filter(RenewalRecord.id == ref_id).first()
        if not row or _is_deleted(db, "renewal_records", ref_id):
            raise HTTPException(status_code=404, detail="Renewal record not found.")
        student = db.query(Student).filter(Student.id == row.student_id).first()
        if not student or _is_deleted(db, "students", student.id):
            raise HTTPException(status_code=404, detail="Student not found.")
        _record_soft_delete(db, "renewal_records", ref_id, user)
        bal_after = None
        if reverse_lessons and int(row.lessons or 0) > 0:
            bal_after = apply_lesson_ledger_delta(
                db,
                student,
                -int(row.lessons),
                "renewal_void",
                created_by_role="admin",
            )
        db.add(
            AuditLog(
                action="renewal_void",
                student_id=student.id,
                detail=json.dumps(
                    {"renewal_id": ref_id, "lessons_reversed": int(row.lessons or 0)},
                    ensure_ascii=False,
                ),
            )
        )
        db.commit()
        return {"ok": True, "record_type": "renewal", "ref_id": ref_id, "lesson_balance": bal_after}
    if norm == "receipt":
        row = db.query(Receipt).filter(Receipt.id == ref_id).first()
        if not row or _is_deleted(db, "receipts", ref_id):
            raise HTTPException(status_code=404, detail="Receipt not found.")
        _record_soft_delete(db, "receipts", ref_id, user)
        db.commit()
        return {"ok": True, "record_type": "receipt", "ref_id": ref_id}
    raise HTTPException(status_code=400, detail="Only renewal or receipt records can be deleted.")


@app.get("/api/admin/missing-receipt-registrations")
def admin_missing_receipt_registrations(
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F004][S002] Course registrations (renewals) lacking receipt upload."""
    rows = build_payment_records(db, status="missing_receipt", file_url_fn=_file_url)
    return {"records": rows, "total": len(rows)}


def _hk_day_start_utc(day: date) -> datetime:
    """[F004][S008] HK calendar midnight as naive UTC for CheckinLog.created_at filters."""
    return datetime(day.year, day.month, day.day, tzinfo=HK).astimezone(timezone.utc).replace(tzinfo=None)


def _checkin_counts(db: Session, today: date) -> dict:
    """[F004][S008] 簽到次數 dashboard: today, this HK month, and the last 7 HK days."""
    today_start = _hk_day_start_utc(today)
    tomorrow_start = _hk_day_start_utc(today + timedelta(days=1))
    month_start = _hk_day_start_utc(today.replace(day=1))
    first_day = today - timedelta(days=6)
    week_start = _hk_day_start_utc(first_day)
    today_count = (
        db.query(func.count(CheckinLog.id))
        .filter(CheckinLog.created_at >= today_start, CheckinLog.created_at < tomorrow_start)
        .scalar()
        or 0
    )
    month_count = (
        db.query(func.count(CheckinLog.id))
        .filter(CheckinLog.created_at >= month_start, CheckinLog.created_at < tomorrow_start)
        .scalar()
        or 0
    )
    buckets = {(first_day + timedelta(days=i)).isoformat(): 0 for i in range(7)}
    for (created_at,) in (
        db.query(CheckinLog.created_at)
        .filter(CheckinLog.created_at >= week_start, CheckinLog.created_at < tomorrow_start)
        .all()
    ):
        key = hk_calendar_date(created_at).isoformat()
        if key in buckets:
            buckets[key] += 1
    return {
        "today": today_count,
        "month": month_count,
        "last_7_days": [{"date": key, "count": count} for key, count in buckets.items()],
    }


@app.get("/api/admin/summary")
def admin_summary(db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)) -> dict:
    total_students = (
        db.query(func.count(Student.id))
        .filter(~Student.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")))
        .scalar()
        or 0
    )
    total_checkins = db.query(func.count(CheckinLog.id)).scalar() or 0
    checkin_stats = _checkin_counts(db, hk_calendar_date())
    total_messages = db.query(func.count(WhatsAppLog.id)).scalar() or 0
    seven_days_ago = datetime.utcnow() - timedelta(days=7)
    whatsapp_messages_7d = (
        db.query(func.count(WhatsAppLog.id)).filter(WhatsAppLog.created_at >= seven_days_ago).scalar() or 0
    )
    audit_rows = db.query(func.count(AuditLog.id)).scalar() or 0
    ledger_positive = (
        select(LessonLedgerEntry.student_id.label("sid"))
        .group_by(LessonLedgerEntry.student_id)
        .having(func.coalesce(func.sum(LessonLedgerEntry.delta_lessons), 0) > 0)
        .subquery()
    )
    active_students = (
        db.query(func.count(Student.id))
        .join(ledger_positive, ledger_positive.c.sid == Student.id)
        .filter(~Student.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")))
        .scalar()
        or 0
    )
    branches = (
        db.query(func.count(Branch.id))
        .filter(~Branch.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "branches")))
        .scalar()
        or 0
    )
    coaches = (
        db.query(func.count(Coach.id))
        .filter(~Coach.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")))
        .scalar()
        or 0
    )
    courses = (
        db.query(func.count(CourseEnrollment.id))
        .filter(~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()))
        .scalar()
        or 0
    )
    # [F004][S008] Same ledger as 付款紀錄/分期 board — course seg-PIN + category plans, period counts.
    installment_summary = summarize_installments(build_installment_ledger(db))
    deleted_student_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    medical_clearance_pending = (
        db.query(func.count(Student.id))
        .filter(~Student.id.in_(deleted_student_ids))
        .filter(Student.medical_clearance_status == "pending")
        .scalar()
        or 0
    )
    missing_receipt_registrations = count_missing_receipt_renewals(db)
    # [F004][S001] Match the actionable payment queue, including full payments and waived proofs.
    pending_payment_confirmations = len(build_payment_records(db, status="pending_confirmation", file_url_fn=_file_url))
    # [F004][S001] Money totals require explicit confirmation, independently of receipt status.
    from .payment_summary import build_payment_summary
    payment_summary = build_payment_summary(db, hk_calendar_date())
    return {
        "total_students": total_students,
        "active_students": active_students,
        "total_checkins": total_checkins,
        "checkins_today": checkin_stats["today"],
        "checkins_this_month": checkin_stats["month"],
        "checkins_last_7_days": checkin_stats["last_7_days"],
        "whatsapp_messages": total_messages,
        "whatsapp_messages_7d": whatsapp_messages_7d,
        "audit_logs": audit_rows,
        "branches": branches,
        "coaches": coaches,
        "courses": courses,
        "installment_students_unpaid": installment_summary["students_unpaid"],
        "installment_students_total": installment_summary["students_total"],
        "installment_periods_unpaid": installment_summary["periods_unpaid"],
        "installment_periods_total": installment_summary["periods_total"],
        "installment_periods_paid": installment_summary["periods_paid"],
        "installment_outstanding_amount": installment_summary["outstanding_amount"],
        "medical_clearance_pending": medical_clearance_pending,
        "missing_receipt_registrations": missing_receipt_registrations,
        "pending_payment_confirmations": pending_payment_confirmations,
        "payment_summary": payment_summary,
    }


@app.get("/api/admin/installments")
def admin_installments(
    only_unpaid: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F004][S008] 分期付款學生 board: one row per course/category installment plan."""
    rows = build_installment_ledger(db)
    summary = summarize_installments(rows)
    if only_unpaid:
        rows = [r for r in rows if r["unpaid_installments"] > 0]
    return {"rows": rows, "summary": summary}


def _resolve_legacy_shell_coach_branch(
    db: Session, student: Student, *, preferred_coach_id: int | None = None
) -> tuple[int, int]:
    """[F004][S002] Pick coach_id + branch_id for a PIN shell when no schedule exists yet."""
    if preferred_coach_id is not None:
        coach = db.get(Coach, int(preferred_coach_id))
        if (
            coach is not None
            and coach.active
            and not _is_deleted(db, "coaches", coach.id)
            and coach.branch_id
        ):
            branch_id = int(student.branch_id or coach.branch_id)
            return int(coach.id), branch_id
        raise HTTPException(status_code=400, detail="Invalid or inactive coach_id.")
    deleted_e = _deleted_course_enrollment_ids()
    existing = (
        db.query(CourseEnrollment)
        .filter(
            CourseEnrollment.student_id == student.id,
            ~CourseEnrollment.id.in_(deleted_e),
        )
        .order_by(CourseEnrollment.id.desc())
        .first()
    )
    if existing is not None:
        coach = db.get(Coach, existing.coach_id)
        if coach is not None and not _is_deleted(db, "coaches", coach.id) and coach.branch_id:
            return int(coach.id), int(existing.branch_id)

    ob_id, _ = student_onboarding_coach(db, student.id)
    if ob_id:
        coach = db.get(Coach, ob_id)
        if (
            coach is not None
            and coach.active
            and not _is_deleted(db, "coaches", coach.id)
            and coach.branch_id
        ):
            return int(coach.id), int(student.branch_id or coach.branch_id)

    branch_id = student.branch_id
    q = db.query(Coach).filter(Coach.active.is_(True), Coach.branch_id.isnot(None))
    if branch_id:
        coach = q.filter(Coach.branch_id == branch_id).order_by(Coach.id.asc()).first()
        if coach is not None and not _is_deleted(db, "coaches", coach.id):
            return int(coach.id), int(branch_id)
    coach = q.order_by(Coach.id.asc()).first()
    if coach is None or _is_deleted(db, "coaches", coach.id) or not coach.branch_id:
        raise HTTPException(status_code=400, detail="找不到可用教練以發出課堂 PIN。")
    return int(coach.id), int(coach.branch_id)


def _legacy_shell_remaining_lessons(
    db: Session, category: CategoryEnrollment, student: Student
) -> int:
    """[F004][S002] Schedulable shell stores remaining-only (purchased − paper 已上)."""
    prior = _category_prior_lessons_imported(db, student.id, category.id)
    total = int(category.total_lessons or 0)
    remaining = max(0, total - prior)
    return remaining


def _sync_legacy_shell_total_lessons(
    db: Session, shell: CourseEnrollment, category: CategoryEnrollment, student: Student
) -> CourseEnrollment:
    """
    [F004][S002]
    Feature: Admin Reports & Financials
    Step: Keep legacy PIN shell total_lessons = remaining after 以上堂數 changes
    Logic: Reused shells previously returned unchanged → UI 總 = shell + prior inflated (e.g. 10+2=12).
    """
    # [F004][S002] Ordinary registered courses also link category ledgers but retain full capacity.
    if not course_payment_state(shell).get("legacy_category"):
        return shell
    facts = legacy_package_facts(db, shell)
    remaining = max(0, facts["total"] - facts["prior"])
    if int(shell.total_lessons or 0) != remaining:
        shell.total_lessons = remaining
        db.add(shell)
    return shell


def _ensure_legacy_category_course_enrollment(
    db: Session,
    category: CategoryEnrollment,
    student: Student,
    *,
    preferred_coach_id: int | None = None,
) -> CourseEnrollment:
    """[F004][S002] Reuse or create a shell CourseEnrollment so confirm WhatsApp can unlock a PIN."""
    existing_rows = (
        db.query(CourseEnrollment)
        .filter(CourseEnrollment.legacy_category_enrollment_id == category.id)
        .order_by(CourseEnrollment.id.asc())
        .all()
    )
    for row in existing_rows:
        if not _is_deleted(db, "course_enrollments", row.id):
            # [F004][S002] Admin may change responsible coach on category upsert.
            if preferred_coach_id is not None and int(row.coach_id) != int(preferred_coach_id):
                cid, bid = _resolve_legacy_shell_coach_branch(
                    db, student, preferred_coach_id=preferred_coach_id
                )
                row.coach_id = cid
                row.branch_id = bid
                db.add(row)
            # [F004][S002] Always resync remaining when Admin changes 總堂／以上堂數.
            return _sync_legacy_shell_total_lessons(db, row, category, student)

    cat = (
        db.query(CategoryEnrollment)
        .options(joinedload(CategoryEnrollment.course_category))
        .filter(CategoryEnrollment.id == category.id)
        .first()
    ) or category
    cat_name = cat.course_category.name if getattr(cat, "course_category", None) else "課程"
    title = f"{cat_name}（舊 package）"
    remaining = _legacy_shell_remaining_lessons(db, category, student)
    coach_id, branch_id = _resolve_legacy_shell_coach_branch(
        db, student, preferred_coach_id=preferred_coach_id
    )
    placeholder_day = date.today() + timedelta(days=7)
    start = datetime.combine(placeholder_day, time(10, 0))
    end = start + timedelta(hours=1)
    pin = allocate_enrollment_pin(
        db,
        None,
        student.id,
        peer_branch_id=branch_id,
        peer_coach_id=coach_id,
        peer_title=title,
        peer_series_start=placeholder_day,
    )
    enr = CourseEnrollment(
        title=title,
        branch_id=branch_id,
        coach_id=coach_id,
        scheduled_start=start,
        scheduled_end=end,
        total_lessons=remaining,
        lesson_weekdays=str(placeholder_day.weekday()),
        series_start_date=placeholder_day,
        series_end_date=placeholder_day,
        student_id=student.id,
        checkin_pin=pin,
        segment_pins_json=None,
        payment_state_json=json.dumps({"legacy_category": True}, ensure_ascii=False),
        coach_time_confirmed=False,
        legacy_category_enrollment_id=category.id,
    )
    db.add(enr)
    db.flush()
    return enr


def _unlock_pin_for_category_confirm(
    db: Session, course: CourseEnrollment, installment_no: int
) -> None:
    """[F004][S002] Issue/rotate a usable check-in PIN for this Admin category confirm."""
    raw = getattr(course, "segment_pins_json", None)
    if raw:
        try:
            rows = json.loads(raw)
        except json.JSONDecodeError:
            rows = None
        if isinstance(rows, list) and any(
            isinstance(r, dict) and int(r.get("installment_no") or 0) == installment_no
            for r in rows
        ):
            _mark_course_installment_paid(course, installment_no)
            _issue_confirmed_course_pins(db, course)
            return
    course.checkin_pin = allocate_enrollment_pin(
        db,
        course.id,
        course.student_id,
        peer_branch_id=course.branch_id,
        peer_coach_id=course.coach_id,
        peer_title=course.title,
        peer_series_start=course.series_start_date,
    )


@app.patch("/api/admin/installment-plans/{plan_id}/payments/{installment_no}/confirm")
def admin_confirm_category_installment(
    plan_id: int,
    installment_no: int,
    payload: CategoryInstallmentConfirm | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> dict:
    """[F004][S002]
    Feature: Admin Reports & Financials
    Step: Admin 確認付款 for a coach-uploaded category installment proof
    Logic: Mark that period paid once, ensure a linked course PIN, then notify with 開課 WhatsApp.
    """
    plan = db.query(InstallmentPlan).filter(InstallmentPlan.id == plan_id).first()
    if plan is None:
        raise HTTPException(status_code=404, detail="Installment plan not found.")
    enrollment = db.get(CategoryEnrollment, plan.enrollment_id)
    if enrollment is None:
        raise HTTPException(status_code=404, detail="Category enrollment not found.")
    student = db.get(Student, enrollment.student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    pay = (
        db.query(InstallmentPayment)
        .filter(
            InstallmentPayment.installment_plan_id == plan_id,
            InstallmentPayment.installment_no == installment_no,
        )
        .with_for_update()
        .first()
    )
    if pay is None:
        raise HTTPException(status_code=404, detail="Installment payment row not found.")
    if pay.paid_at is not None:
        return {
            "ok": True,
            "already_paid": True,
            "payment_id": pay.id,
            "installment_plan_id": plan_id,
            "installment_no": installment_no,
            "paid_at": pay.paid_at.isoformat(),
        }
    # [F004][S002] A new course with segment PINs owns payment truth even when UI selects its category plan.
    linked_course = (db.query(CourseEnrollment).filter(
        CourseEnrollment.legacy_category_enrollment_id == enrollment.id,
        CourseEnrollment.student_id == student.id,
        ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()),
    ).with_for_update().all())
    linked_course = [course for course in linked_course if not course_payment_state(course).get("legacy_category")]
    if len(linked_course) > 1:
        raise HTTPException(status_code=409, detail="此分期計劃關聯多個 Course，請先核對課程關聯。")
    if len(linked_course) == 1:
        course = linked_course[0]
        if payload is not None and payload.amount is not None:
            pay.amount = payload.amount
        result = admin_course_mark_installment_paid(course.id, CourseInstallmentMarkPaid(
            student_id=student.id, installment_no=installment_no,
            deduct_lessons=payload.deduct_lessons if payload else 0), db, user)
        return {**result, "ok": True, "course_enrollment_id": course.id,
                "installment_plan_id": plan_id, "installment_no": installment_no}
    # [F004][S002] Every installment needs its own uploaded payment record before Admin confirms,
    # unless the Admin ticked 「唔需要上傳文件」 for this period.
    proof = db.get(Receipt, pay.proof_receipt_id) if pay.proof_receipt_id else None
    if not pay.no_document_required and (proof is None or proof.student_id != student.id or _is_deleted(db, "receipts", proof.id)):
        raise HTTPException(status_code=400, detail="請先上載此期付款記錄，Admin 才可確認。")
    amount = payload.amount if payload is not None and payload.amount is not None else None
    if amount is None and pay.amount:
        amount = float(pay.amount)
    # [F004][S002] Old-package cash confirm without receipt still needs a tranche amount.
    if (amount is None or float(amount) <= 0) and pay.no_document_required:
        raise HTTPException(
            status_code=400,
            detail="請先輸入並儲存本期金額，或在確認付款時一併提供金額。",
        )
    _mark_category_installment_paid(db, plan_id, installment_no, amount)
    # [F004][S002] Imported category packages often have no CourseEnrollment yet — create a PIN shell.
    course = _ensure_legacy_category_course_enrollment(db, enrollment, student)
    _unlock_pin_for_category_confirm(db, course, installment_no)
    # [F004][S002] The category confirmation owns the same optional atomic first-period debit.
    if payload is not None and payload.deduct_lessons and not course_payment_state(course).get("confirmation_lesson_debit_applied"):
        require_master_admin(user)
        if installment_no != 1:
            raise HTTPException(status_code=400, detail="只可在首期確認時扣除首 N 堂。")
        _record_payment_confirmation_attendance(db, course, payload.deduct_lessons, user)
        saved_state = course_payment_state(course)
        saved_state["confirmation_lesson_debit_applied"] = payload.deduct_lessons
        course.payment_state_json = json.dumps(saved_state, ensure_ascii=False)
    # [F005][S003] Mirror category tranche into course payment_state for WhatsApp totals.
    if amount is not None and float(amount) > 0:
        plan_rows = (
            db.query(InstallmentPayment)
            .filter(InstallmentPayment.installment_plan_id == plan_id)
            .order_by(InstallmentPayment.installment_no.asc())
            .all()
        )
        plan_total = sum(float(p.amount or 0) for p in plan_rows)
        record_course_payment(
            course,
            amount=float(amount),
            total_amount=plan_total if plan_total > 0 else None,
            installment_no=installment_no,
        )
    db.add(
        AuditLog(
            action="category_installment_confirmed",
            student_id=student.id,
            course_id=course.id,
            detail=json.dumps(
                {
                    "installment_plan_id": plan_id,
                    "installment_no": installment_no,
                    "proof_receipt_id": pay.proof_receipt_id,
                    "amount": amount,
                    "course_enrollment_id": course.id,
                    "checkin_pin": course.checkin_pin,
                },
                ensure_ascii=False,
            ),
        )
    )
    record_activity(db, student, "admin_confirm_installment_payment", plan_id)
    db.commit()
    whatsapp = send_payment_whatsapp_notifications(
        db,
        log_whatsapp,
        student=student,
        receipt_confirmed=True,
        notify_coach=True,
        course_enrollment_id=course.id,
        installment_plan_id=plan_id,
        installment_no=installment_no,
        amount=amount,
    )
    db.commit()
    return {
        "ok": True,
        "payment_id": pay.id,
        "installment_plan_id": plan_id,
        "installment_no": installment_no,
        "paid_at": pay.paid_at.isoformat() if pay.paid_at else None,
        "course_enrollment_id": course.id,
        "whatsapp": whatsapp,
    }


@app.patch("/api/admin/installment-plans/{plan_id}/payments/{installment_no}/amount")
def admin_set_category_installment_amount(
    plan_id: int,
    installment_no: int,
    payload: CategoryInstallmentAmountUpdate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> dict:
    """[F004][S002]
    Feature: Admin Reports & Financials
    Step: Fill「未設定金額」on one category / old-package installment period
    Logic: Persist amount only — does not mark paid or send WhatsApp.
    """
    pay = (
        db.query(InstallmentPayment)
        .filter(
            InstallmentPayment.installment_plan_id == plan_id,
            InstallmentPayment.installment_no == installment_no,
        )
        .with_for_update()
        .first()
    )
    if pay is None:
        raise HTTPException(status_code=404, detail="Installment payment row not found.")
    pay.amount = float(payload.amount)
    plan = db.get(InstallmentPlan, plan_id)
    enrollment = db.get(CategoryEnrollment, plan.enrollment_id) if plan is not None else None
    student_id = enrollment.student_id if enrollment is not None else None
    db.add(
        AuditLog(
            action="category_installment_amount_set",
            student_id=student_id,
            detail=json.dumps(
                {
                    "installment_plan_id": plan_id,
                    "installment_no": installment_no,
                    "amount": float(payload.amount),
                    "by": user.username,
                },
                ensure_ascii=False,
            ),
        )
    )
    db.commit()
    return {
        "ok": True,
        "payment_id": pay.id,
        "installment_plan_id": plan_id,
        "installment_no": installment_no,
        "amount": float(pay.amount),
    }


@app.patch("/api/admin/installment-plans/{plan_id}/payments/{installment_no}/no-document")
def admin_set_category_installment_no_document(
    plan_id: int,
    installment_no: int,
    payload: CategoryInstallmentNoDocument,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> dict:
    """[F004][S002]
    Feature: Admin Reports & Financials
    Step: Admin ticks 「唔需要上傳文件」 for one category installment period
    Logic: Persist the boolean so Admin 確認付款 no longer demands an uploaded proof.
    """
    pay = (
        db.query(InstallmentPayment)
        .filter(
            InstallmentPayment.installment_plan_id == plan_id,
            InstallmentPayment.installment_no == installment_no,
        )
        .with_for_update()
        .first()
    )
    if pay is None:
        raise HTTPException(status_code=404, detail="Installment payment row not found.")
    if pay.paid_at is not None:
        raise HTTPException(status_code=400, detail="此期已確認付款，毋須再更改。")
    pay.no_document_required = bool(payload.no_document_required)
    db.commit()
    return {
        "ok": True,
        "payment_id": pay.id,
        "installment_plan_id": plan_id,
        "installment_no": installment_no,
        "no_document_required": pay.no_document_required,
    }


@app.patch("/api/admin/installment-plans/{plan_id}/payments/{installment_no}/unconfirm")
def admin_unconfirm_category_installment(
    plan_id: int,
    installment_no: int,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> dict:
    """[F004][S002]
    Feature: Admin Reports & Financials
    Step: Undo a mistaken Admin 確認付款 on one category / old-package period
    Logic: Clear paid_at only for that period — never auto-mark sibling periods paid.
    """
    pay = (
        db.query(InstallmentPayment)
        .filter(
            InstallmentPayment.installment_plan_id == plan_id,
            InstallmentPayment.installment_no == installment_no,
        )
        .with_for_update()
        .first()
    )
    if pay is None:
        raise HTTPException(status_code=404, detail="Installment payment row not found.")
    if pay.paid_at is None:
        return {
            "ok": True,
            "already_unpaid": True,
            "payment_id": pay.id,
            "installment_plan_id": plan_id,
            "installment_no": installment_no,
        }
    pay.paid_at = None
    pay.status = "pending"
    # Keep proof / no_document flags so Admin can re-confirm the same period.
    plan = db.get(InstallmentPlan, plan_id)
    enrollment = db.get(CategoryEnrollment, plan.enrollment_id) if plan else None
    db.add(
        AuditLog(
            action="category_installment_unconfirmed",
            student_id=enrollment.student_id if enrollment else None,
            detail=json.dumps(
                {
                    "installment_plan_id": plan_id,
                    "installment_no": installment_no,
                    "payment_id": pay.id,
                    "by": user.username,
                },
                ensure_ascii=False,
            ),
        )
    )
    db.commit()
    return {
        "ok": True,
        "payment_id": pay.id,
        "installment_plan_id": plan_id,
        "installment_no": installment_no,
        "paid_at": None,
        "status": pay.status,
        "no_document_required": bool(pay.no_document_required),
        "proof_receipt_id": pay.proof_receipt_id,
    }


@app.get("/api/admin/course-categories")
def admin_list_course_categories(
    include_deleted: bool = False,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> list[dict]:
    q = db.query(CourseCategory).order_by(CourseCategory.id.asc())
    if not include_deleted:
        q = q.filter(CourseCategory.is_deleted.is_(False))
    return [
        {
            "id": c.id,
            "name": c.name,
            "is_active": c.is_active,
            "is_deleted": c.is_deleted,
            "course_ratio": c.course_ratio,
            "created_by_role": c.created_by_role,
            "created_at": c.created_at.isoformat(),
        }
        for c in q.all()
    ]


@app.post("/api/admin/course-categories")
def admin_create_course_category(
    payload: CourseCategoryCreate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    # [F011][S001] Parse only at save time; enrollment reads the stored ratio.
    from .course_category_ratio import ratio_from_category_name
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="請輸入課堂類別名稱。")
    dup = (
        db.query(CourseCategory)
        .filter(CourseCategory.name == name, CourseCategory.is_deleted.is_(False))
        .first()
    )
    if dup:
        raise HTTPException(status_code=409, detail="Category name already exists.")
    role = "ADMIN" if user.role == "ADMIN" else "CLERK"
    ratio = "1:2" if ratio_from_category_name(name) == "1:2" else (payload.course_ratio or "1:1")
    row = CourseCategory(name=name, course_ratio=ratio, is_active=True, is_deleted=False, created_by_role=role.lower())
    db.add(row)
    db.commit()
    db.refresh(row)
    log_event("course_category_created", category_id=row.id, name=name)
    return {"id": row.id, "name": row.name, "course_ratio": row.course_ratio}


@app.post("/api/admin/course-categories/{category_id}/hide")
def admin_hide_course_category(
    category_id: int,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    row = db.get(CourseCategory, category_id)
    if not row:
        raise HTTPException(status_code=404, detail="Category not found.")
    row.is_deleted = True
    db.commit()
    log_event("course_category_hidden", category_id=category_id)
    return {"id": category_id, "is_deleted": True}


@app.post("/api/admin/course-categories/{category_id}/show")
def admin_show_course_category(
    category_id: int,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    row = db.get(CourseCategory, category_id)
    if not row:
        raise HTTPException(status_code=404, detail="Category not found.")
    row.is_deleted = False
    db.commit()
    log_event("course_category_shown", category_id=category_id)
    return {"id": category_id, "is_deleted": False}


@app.patch("/api/admin/course-categories/{category_id}")
def admin_patch_course_category(
    category_id: int,
    payload: CourseCategoryAdminUpdate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F011][S001] 課堂和分店管理 — toggle is_active on course category."""
    row = db.get(CourseCategory, category_id)
    if not row or row.is_deleted:
        raise HTTPException(status_code=404, detail="Category not found.")
    data = payload.model_dump(exclude_unset=True)
    if not data:
        raise HTTPException(status_code=400, detail="No fields to update.")
    # [F011][S001] Paired notation in a saved name configures the companion requirement.
    from .course_category_ratio import ratio_from_category_name
    if "name" in data and ratio_from_category_name(data["name"] or "") == "1:2":
        data["course_ratio"] = "1:2"
    if "is_active" in data and data["is_active"] is not None:
        row.is_active = bool(data["is_active"])
    # [F011][S001] Preserve existing paired ledgers when editing category configuration.
    if data.get("course_ratio") is not None:
        if data["course_ratio"] != row.course_ratio and db.query(CategoryEnrollment.id).filter(
            CategoryEnrollment.course_category_id == row.id
        ).first():
            raise HTTPException(status_code=409, detail="已有學生報讀，請新增另一課堂種類設定不同比例。")
        row.course_ratio = data["course_ratio"]
    # [F002][S001] Rename the existing category, preserving every enrollment reference.
    if "name" in data:
        name = (data["name"] or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail="請輸入課堂類別名稱。")
        duplicate = db.query(CourseCategory.id).filter(CourseCategory.id != row.id,
            func.lower(CourseCategory.name) == name.lower()).first()
        if duplicate:
            raise HTTPException(status_code=409, detail="課堂類別名稱已存在。")
        # [F002][S001] Keep old names resolvable on legacy rows without rewriting stored records.
        if row.name != name and not db.query(CourseCategoryNameAlias.id).filter_by(category_id=row.id, name=row.name).first():
            db.add(CourseCategoryNameAlias(category_id=row.id, name=row.name))
        row.name = name
    db.commit()
    db.refresh(row)
    log_event("course_category_patched", category_id=category_id, is_active=row.is_active)
    return {
        "id": row.id,
        "name": row.name,
        "course_ratio": row.course_ratio,
        "is_active": row.is_active,
        "is_deleted": row.is_deleted,
        "created_by_role": row.created_by_role,
        "created_at": row.created_at.isoformat(),
    }


def _category_prior_lessons_by_enrollment(db: Session, student_id: int) -> dict[int, int]:
    """[F002][S003] Sum paper-record imports independently for each category ledger."""
    totals: dict[int, int] = {}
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
            enrollment_id = int(detail.get("enrollment_id") or 0)
            delta = int(detail.get("delta") or 0)
        except (TypeError, ValueError, AttributeError):
            continue
        totals[enrollment_id] = totals.get(enrollment_id, 0) + delta
    return {enrollment_id: max(0, total) for enrollment_id, total in totals.items()}


def _category_prior_lessons_imported(db: Session, student_id: int, enrollment_id: int) -> int:
    """[F002][S003] Read the imported paper count for one category enrollment."""
    return _category_prior_lessons_by_enrollment(db, student_id).get(enrollment_id, 0)


def _category_prior_totals_for_students(
    db: Session, student_ids: list[int]
) -> dict[tuple[int, int], int]:
    """[F003][S005] Batch paper-count lookup so the coach roster stays single-query."""
    if not student_ids:
        return {}
    totals: dict[tuple[int, int], int] = {}
    rows = (
        db.query(AuditLog)
        .filter(
            AuditLog.action == "category_prior_lessons_import",
            AuditLog.student_id.in_(student_ids),
        )
        .all()
    )
    for row in rows:
        try:
            detail = json.loads(row.detail or "{}")
            enrollment_id = int(detail.get("enrollment_id") or 0)
            delta = int(detail.get("delta") or 0)
        except (TypeError, ValueError, AttributeError):
            continue
        key = (row.student_id, enrollment_id)
        totals[key] = totals.get(key, 0) + delta
    return {key: max(0, total) for key, total in totals.items()}


def _apply_category_prior_lessons(
    db: Session, student: Student, enrollment: CategoryEnrollment, prior: int, role: str,
    *, debit: bool = True,
) -> None:
    """[F002][S003] Deduct imported「以上堂數」once; re-saves only apply the difference."""
    diff = int(prior) - _category_prior_lessons_imported(db, student.id, enrollment.id)
    if diff == 0:
        return
    # [F002][S003] Reg-course already debited the same paper attendance; mirror facts only.
    if debit:
        apply_lesson_ledger_delta(
            db, student, -diff, "admin_category_prior_lessons_import",
            enrollment_id=enrollment.id, created_by_role=role,
        )
    db.add(
        AuditLog(
            action="category_prior_lessons_import",
            student_id=student.id,
            detail=json.dumps(
                {"enrollment_id": enrollment.id, "delta": diff, "total_prior": int(prior)},
                ensure_ascii=False,
            ),
        )
    )


def _category_enrollment_pin_shell_fields(
    db: Session,
    enrollment: CategoryEnrollment,
    student: Student,
    *,
    preferred_coach_id: int | None = None,
) -> dict:
    """[F004][S002] Ensure a usable PIN shell after Admin saves an active package with remaining lessons.

    Does not mark installments paid and does not send WhatsApp — Admin confirm owns notify/unlock.
    """
    if (enrollment.status or "active") != "active":
        return {}
    prior = _category_prior_lessons_imported(db, student.id, enrollment.id)
    remaining = max(0, int(enrollment.total_lessons or 0) - prior)
    if remaining <= 0:
        return {}
    course = _ensure_legacy_category_course_enrollment(
        db, enrollment, student, preferred_coach_id=preferred_coach_id
    )
    return {
        "course_enrollment_id": course.id,
        "checkin_pin": course.checkin_pin,
    }


@app.post("/api/admin/students/{student_id}/category-enrollment")
def admin_upsert_category_enrollment(
    student_id: int,
    payload: StudentCategoryEnrollmentCreate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    student = db.get(Student, student_id)
    if not student or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    cat = db.get(CourseCategory, payload.course_category_id)
    if not cat or cat.is_deleted:
        raise HTTPException(status_code=400, detail="Invalid or hidden course category.")
    _assert_coach_teaches_category(db, int(payload.coach_id), int(payload.course_category_id))
    role = user.role.lower()
    preferred_coach_id = int(payload.coach_id)
    existing = (
        db.query(CategoryEnrollment)
        .filter(
            CategoryEnrollment.student_id == student_id,
            CategoryEnrollment.course_category_id == payload.course_category_id,
        )
        .first()
    )
    if existing:
        # [F004][S002] Existing ledger corrections follow the same Master boundary as package counts.
        if (payload.total_lessons != existing.total_lessons or
            payload.lessons_already_taken != _category_prior_lessons_imported(db, student.id, existing.id)):
            require_master_admin(user)
        delta = payload.total_lessons - existing.total_lessons
        if delta != 0:
            existing.total_lessons = payload.total_lessons
            apply_lesson_ledger_delta(
                db,
                student,
                delta,
                "admin_category_lesson_adjust",
                enrollment_id=existing.id,
                created_by_role=role,
            )
        _apply_category_prior_lessons(db, student, existing, payload.lessons_already_taken, role)
        _resize_category_installment_plan(db, existing.id, payload.total_installments)
        ensure_duo_partner_bound(
            db,
            primary_student=student,
            category=cat,
            enrollment=existing,
            partner_phone=payload.partner_phone,
        )
        pin_fields = _category_enrollment_pin_shell_fields(
            db, existing, student, preferred_coach_id=preferred_coach_id
        )
        db.commit()
        return {
            "enrollment_id": existing.id,
            "total_lessons": existing.total_lessons,
            "total_installments": payload.total_installments,
            "lessons_already_taken": _category_prior_lessons_imported(db, student.id, existing.id),
            "lesson_balance": _lesson_balance_sum(db, student.id),
            **pin_fields,
        }

    enr = CategoryEnrollment(
        student_id=student_id,
        course_category_id=payload.course_category_id,
        status="active",
        started_at=datetime.utcnow().date(),
        total_lessons=payload.total_lessons,
        notes=None,
    )
    db.add(enr)
    db.flush()
    _installment_plan_seed_rows(db, enr.id, payload.total_installments)
    apply_lesson_ledger_delta(
        db,
        student,
        payload.total_lessons,
        "admin_category_enrollment",
        enrollment_id=enr.id,
        created_by_role=role,
    )
    _apply_category_prior_lessons(db, student, enr, payload.lessons_already_taken, role)
    ensure_duo_partner_bound(
        db,
        primary_student=student,
        category=cat,
        enrollment=enr,
        partner_phone=payload.partner_phone,
    )
    db.add(
        AuditLog(
            action="category_enrollment_create",
            student_id=student.id,
            detail=json.dumps(
                {
                    "enrollment_id": enr.id,
                    "category_id": payload.course_category_id,
                    "lessons": payload.total_lessons,
                    "lessons_already_taken": payload.lessons_already_taken,
                },
                ensure_ascii=False,
            ),
        )
    )
    pin_fields = _category_enrollment_pin_shell_fields(
        db, enr, student, preferred_coach_id=preferred_coach_id
    )
    db.commit()
    db.refresh(enr)
    return {
        "enrollment_id": enr.id,
        "total_lessons": enr.total_lessons,
        "lessons_already_taken": _category_prior_lessons_imported(db, student.id, enr.id),
        "lesson_balance": _lesson_balance_sum(db, student.id),
        **pin_fields,
    }


@app.post("/api/admin/students/{student_id}/coach-trial-grant")
def admin_grant_coach_trial_quota(
    student_id: int,
    payload: CoachTrialGrantBody,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    student = db.get(Student, student_id)
    if not student or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    q = getattr(student, "coach_trial_quota_remaining", 1)
    if int(q) < 1:
        raise HTTPException(status_code=409, detail="Coach trial quota already used for this student.")
    student.coach_trial_quota_remaining = int(q) - 1
    apply_lesson_ledger_delta(
        db,
        student,
        1,
        "coach_trial_quota",
        created_by_role=user.role.lower(),
    )
    class_date = payload.class_date or datetime.utcnow().date()
    db.add(
        AuditLog(
            action="coach_trial_quota_grant",
            student_id=student.id,
            coach_id=payload.coach_id,
            detail=json.dumps(
                {
                    "type": "coach_quota_1",
                    "branch_id": payload.branch_id,
                    "class_date": class_date.isoformat(),
                    "note": "教練／後台試堂額度（每學生 1 次）",
                },
                ensure_ascii=False,
            ),
        )
    )
    db.commit()
    db.refresh(student)
    log_event("coach_trial_granted", student_id=student_id)
    return {
        "lesson_balance": _lesson_balance_sum(db, student.id),
        "coach_trial_quota_remaining": student.coach_trial_quota_remaining,
    }


@app.get("/api/admin/whatsapp-logs")
def whatsapp_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> list[dict]:
    logs = db.query(WhatsAppLog).order_by(WhatsAppLog.id.desc()).limit(limit).all()
    # [F005][S004] Include retry results while retaining the original failure evidence.
    retries = {row.log_id: row for row in db.query(WhatsAppDispatch).filter(
        WhatsAppDispatch.log_id.in_([item.id for item in logs])).all()}
    return [
        {
            "id": item.id,
            "recipient": item.recipient,
            "message": item.message,
            "created_at": utc_to_hk_iso(item.created_at),
            "retry_state": retries[item.id].retry_state if item.id in retries else "ready",
            "retry_count": retries[item.id].retry_count if item.id in retries else 0,
            "retry_error": retries[item.id].last_error if item.id in retries else None,
        }
        for item in logs
    ]


@app.post("/api/admin/whatsapp-logs/{log_id}/resend")
def resend_whatsapp_log(log_id: int, db: Session = Depends(get_db),
                        user: AppUser = Depends(require_admin_or_clerk)) -> dict:
    """[F005][S004] Authorized manual retry without replaying attendance or payments."""
    return retry_log(db, log_id, user.username)


@app.get("/api/webhooks/whatsapp")
def whatsapp_webhook_verify(
    hub_mode: str | None = Query(default=None, alias="hub.mode"),
    hub_verify_token: str | None = Query(default=None, alias="hub.verify_token"),
    hub_challenge: str | None = Query(default=None, alias="hub.challenge"),
) -> PlainTextResponse:
    """[F005][S004] Meta webhook verification handshake for WhatsApp callbacks."""
    verify_token = settings.whatsapp_webhook_verify_token.strip()
    if not verify_token:
        log_event("[F005][S004] whatsapp_webhook_verify_missing_token")
        raise HTTPException(status_code=503, detail="WHATSAPP_WEBHOOK_VERIFY_TOKEN is not configured.")
    if hub_mode == "subscribe" and hub_verify_token == verify_token:
        log_event("[F005][S004] whatsapp_webhook_verify_ok")
        return PlainTextResponse(hub_challenge or "", status_code=200)
    log_event("[F005][S004] whatsapp_webhook_verify_failed", hub_mode=hub_mode or "")
    raise HTTPException(status_code=403, detail="Webhook verify token mismatch.")


@app.post("/api/webhooks/whatsapp")
async def whatsapp_webhook_event(request: Request) -> dict:
    """[F005][S004] Receive Meta webhook events (incoming messages and status updates)."""
    app_secret = settings.whatsapp_app_secret.strip()
    if not app_secret:
        log_event("[F005][S004] whatsapp_webhook_missing_app_secret")
        raise HTTPException(status_code=503, detail="WHATSAPP_APP_SECRET is not configured.")

    body = await request.body()
    signature = request.headers.get("X-Hub-Signature-256")
    if not verify_whatsapp_webhook_signature(body, signature, app_secret):
        log_event("[F005][S004] whatsapp_webhook_signature_invalid")
        raise HTTPException(status_code=403, detail="Invalid webhook signature.")

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        log_event("[F005][S004] whatsapp_webhook_event_invalid_json")
        return {"ok": True}
    if isinstance(payload, dict):
        entries = payload.get("entry")
        entry_count = len(entries) if isinstance(entries, list) else 0
        log_event(
            "[F005][S004] whatsapp_webhook_event",
            object=str(payload.get("object") or ""),
            entries=entry_count,
        )
    else:
        log_event("[F005][S004] whatsapp_webhook_event_non_object")
    return {"ok": True}


@app.get("/api/admin/whatsapp-templates", response_model=list[WhatsAppTemplateOut])
def list_whatsapp_templates(
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> list[WhatsAppMessageTemplate]:
    """[F005][S003] Admin-editable WhatsApp message templates (student / coach)."""
    seed_whatsapp_templates(db)
    db.commit()
    rows = db.query(WhatsAppMessageTemplate).order_by(WhatsAppMessageTemplate.audience, WhatsAppMessageTemplate.key).all()
    return rows


@app.put("/api/admin/whatsapp-templates/{template_key}", response_model=WhatsAppTemplateOut)
def update_whatsapp_template(
    template_key: str,
    payload: WhatsAppTemplateUpdate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> WhatsAppMessageTemplate:
    """[F005][S003] Update template body; placeholders like {{student_name}} are preserved."""
    # [F005][S003] The four client-agreed bodies cannot drift from the approved Meta text.
    if template_key.startswith("payment_") and payload.body.strip() != get_template_body(db, template_key):
        raise HTTPException(status_code=409, detail="此範本文字已由客戶確認，固定字眼不可修改。")
    row = db.query(WhatsAppMessageTemplate).filter(WhatsAppMessageTemplate.key == template_key).first()
    if row is None:
        seed_whatsapp_templates(db)
        db.flush()
        row = db.query(WhatsAppMessageTemplate).filter(WhatsAppMessageTemplate.key == template_key).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Template not found.")
    row.body = payload.body.strip()
    row.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    return row


@app.get("/api/admin/whatsapp/status", response_model=WhatsAppStatusOut)
def admin_whatsapp_status(user: AppUser = Depends(require_admin_or_clerk)) -> WhatsAppStatusOut:
    """[F005][S003] Show whether WhatsApp Business API credentials are configured (no secrets)."""
    _ = user
    snap = get_whatsapp_client().status()
    return WhatsAppStatusOut(**snap)


@app.get("/api/admin/whatsapp/analytics", response_model=WhatsAppAnalyticsOut)
def admin_whatsapp_analytics(
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> WhatsAppAnalyticsOut:
    """[F005][S003] WhatsApp log counts + API readiness for admin settings and dashboard."""
    _ = user
    now = datetime.utcnow()
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    seven_days_ago = now - timedelta(days=7)
    total_logs = db.query(func.count(WhatsAppLog.id)).scalar() or 0
    logs_today = (
        db.query(func.count(WhatsAppLog.id)).filter(WhatsAppLog.created_at >= today_start).scalar() or 0
    )
    logs_last_7_days = (
        db.query(func.count(WhatsAppLog.id)).filter(WhatsAppLog.created_at >= seven_days_ago).scalar() or 0
    )
    unique_recipients = db.query(func.count(distinct(WhatsAppLog.recipient))).scalar() or 0
    templates_count = db.query(func.count(WhatsAppMessageTemplate.id)).scalar() or 0
    last_row = db.query(WhatsAppLog).order_by(WhatsAppLog.id.desc()).first()
    snap = get_whatsapp_client().status()
    return WhatsAppAnalyticsOut(
        total_logs=total_logs,
        logs_today=logs_today,
        logs_last_7_days=logs_last_7_days,
        unique_recipients=unique_recipients,
        templates_count=templates_count,
        last_sent_at=last_row.created_at if last_row else None,
        enabled=snap["enabled"],
        configured=snap["configured"],
        template_map_keys=snap["template_map_keys"],
    )


def require_whatsapp_test_masterzoe(user: AppUser = Depends(get_current_user)) -> AppUser:
    """[F005][S003] Only the masterzoe administrator may invoke live WhatsApp test sends."""
    if user.username != "masterzoe" or user.role not in {"ADMIN", "MASTER_ADMIN"}:
        raise HTTPException(status_code=403, detail="Only masterzoe may send WhatsApp test messages.")
    return user


@app.post("/api/admin/whatsapp/test-send")
def admin_whatsapp_test_send(
    payload: WhatsAppTestSendBody,
    user: AppUser = Depends(require_whatsapp_test_masterzoe),
) -> dict:
    """[F005][S003] Send one Meta-approved template; restricted to masterzoe."""
    _ = user
    result = get_whatsapp_client().send_template(
        payload.phone,
        payload.template_name,
        language_code=payload.language_code,
        body_parameters=payload.body_parameters,
    )
    return {
        "ok": result.ok,
        "dry_run": result.dry_run,
        "message_id": result.message_id,
        "to": result.to,
        "template_name": result.template_name,
        "error": result.error,
    }


@app.post("/api/admin/students/{student_id}/send-payment-reminder")
def admin_send_payment_reminder(
    student_id: int,
    payload: PaymentNotificationSendBody,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F005][S003] After payment record: log WhatsApp reminders for student and coach (copy via wa.me)."""
    student = db.get(Student, student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    result = send_payment_whatsapp_notifications(
        db,
        log_whatsapp,
        student=student,
        receipt_confirmed=payload.receipt_confirmed,
        notify_coach=payload.notify_coach,
        course_enrollment_id=payload.course_enrollment_id,
        installment_no=payload.installment_no,
        installment_plan_id=payload.installment_plan_id,
        amount=payload.amount,
    )
    record_activity(db, student, "payment_whatsapp_reminder", payload.course_enrollment_id)
    db.commit()
    return {"ok": True, "whatsapp": result}


@app.post("/api/admin/students/{student_id}/request-receipt-upload")
def admin_request_receipt_upload(
    student_id: int,
    payload: PaymentNotificationSendBody,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F005][S003] WhatsApp template: ask student to upload payment receipt (wa.me for manual send)."""
    _ = user
    student = db.get(Student, student_id)
    if student is None or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    result = send_receipt_upload_request_whatsapp(
        db,
        log_whatsapp,
        student=student,
        course_enrollment_id=payload.course_enrollment_id,
    )
    record_activity(db, student, "receipt_upload_request_whatsapp", payload.course_enrollment_id)
    db.commit()
    return {"ok": True, "whatsapp": result}


@app.get("/api/admin/audit-logs")
def list_audit_logs(
    limit: int = 80, db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)
) -> list[dict]:
    limit = min(max(limit, 1), 200)
    rows = (
        db.query(AuditLog, Student, CourseEnrollment, Coach)
        .join(Student, AuditLog.student_id == Student.id)
        .outerjoin(CourseEnrollment, AuditLog.course_id == CourseEnrollment.id)
        .outerjoin(Coach, AuditLog.coach_id == Coach.id)
        .order_by(AuditLog.id.desc())
        .limit(limit)
        .all()
    )
    out: list[dict] = []
    for a, st, enr, ch in rows:
        detail_parsed: dict | None = None
        if a.detail:
            try:
                detail_parsed = json.loads(a.detail)
            except json.JSONDecodeError:
                detail_parsed = None
        out.append(
            {
                "id": a.id,
                "created_at": a.created_at.isoformat(),
                "action": a.action,
                "student_id": a.student_id,
                "student_name": st.full_name,
                "course_id": a.course_id,
                "course_title": enrollment_display_title(db, enr) if enr else None,
                "coach_id": a.coach_id,
                "coach_name": ch.full_name if ch else None,
                "coach_phone": ch.phone if ch else None,
                "detail": detail_parsed,
            }
        )
    return out


@app.get("/api/checkins")
def list_checkins(
    checkin_date: date | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> list[dict]:
    query = db.query(CheckinLog, Student).join(Student, CheckinLog.student_id == Student.id)
    if checkin_date:
        query = query.filter(func.date(CheckinLog.created_at) == checkin_date)

    rows = query.order_by(CheckinLog.created_at.desc()).limit(200).all()
    return [
        {
            "id": checkin.id,
            "student_id": student.id,
            "student_name": student.full_name,
            "student_phone": student.phone,
            "channel": checkin.channel,
            "remarks": checkin.remarks,
            "created_at": utc_to_hk_iso(checkin.created_at),
        }
        for checkin, student in rows
    ]


# --- Branches ---


@app.get("/api/admin/branches", response_model=list[BranchOut])
def list_branches(db: Session = Depends(get_db), user: AppUser = Depends(require_admin)) -> list[Branch]:
    return (
        db.query(Branch)
        .filter(~Branch.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "branches")))
        .order_by(Branch.id)
        .all()
    )


@app.post("/api/admin/branches", response_model=BranchOut)
def create_branch(
    payload: BranchCreate, db: Session = Depends(get_db), user: AppUser = Depends(require_admin)
) -> Branch:
    data = payload.model_dump()
    data["name"] = data["name"].strip()
    data["address"] = data["address"].strip()
    data["remarks"] = data["remarks"].strip() if data.get("remarks") else None
    data["code"] = allocate_branch_code(db, data.get("code"), data["name"])
    if data.get("code"):
        data["code"] = str(data["code"]).strip().upper()
    if not data["name"] or not data["address"]:
        raise HTTPException(status_code=400, detail="Branch name and address are required.")
    b = Branch(**data)
    db.add(b)
    db.commit()
    db.refresh(b)
    return b


@app.patch("/api/admin/branches/{branch_id}", response_model=BranchOut)
def update_branch(
    branch_id: int,
    payload: BranchUpdate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> Branch:
    branch = db.query(Branch).filter(Branch.id == branch_id).first()
    if not branch or _is_deleted(db, "branches", branch.id):
        raise HTTPException(status_code=404, detail="Branch not found.")
    data = payload.model_dump(exclude_unset=True)
    if not data:
        raise HTTPException(status_code=400, detail="No fields to update.")
    if "code" in data and data["code"] is not None:
        code = str(data["code"]).strip().upper()
        if not code:
            raise HTTPException(status_code=400, detail="code cannot be empty.")
        other = (
            db.query(Branch)
            .filter(Branch.code == code, Branch.id != branch_id)
            .filter(_active_branches_filter())
            .first()
        )
        if other:
            raise HTTPException(status_code=409, detail="Branch code already exists.")
        branch.code = code
    for key in ("name", "address", "business_start_time", "business_end_time", "remarks", "active"):
        if key not in data:
            continue
        val = data[key]
        if isinstance(val, str):
            val = val.strip()
        if key in {"name", "address"}:
            if not val:
                raise HTTPException(status_code=400, detail=f"{key} cannot be empty.")
        if key == "remarks" and isinstance(val, str) and val == "":
            val = None
        setattr(branch, key, val)
    db.commit()
    db.refresh(branch)
    return branch


@app.get("/api/admin/branches/export.csv")
def export_branches_csv(
    db: Session = Depends(get_db), user: AppUser = Depends(require_admin)
) -> PlainTextResponse:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["name", "address", "code", "business_start_time", "business_end_time", "remarks"])
    for row in (
        db.query(Branch)
        .filter(~Branch.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "branches")))
        .order_by(Branch.id)
        .all()
    ):
        w.writerow(
            [
                row.name,
                row.address,
                row.code,
                row.business_start_time,
                row.business_end_time,
                row.remarks or "",
            ]
        )
    return PlainTextResponse(
        excel_csv_text(buf.getvalue()),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="branches.csv"'},
    )


@app.post("/api/admin/branches/import")
def import_branches_csv(
    file: UploadFile = File(...), db: Session = Depends(get_db), user: AppUser = Depends(require_admin)
) -> dict:
    raw = file.file.read().decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(raw))
    added = 0
    skipped = 0
    for row in reader:
        name = (row.get("name") or "").strip()
        address = (row.get("address") or "").strip()
        code = (row.get("code") or "").strip() or None
        start = (row.get("business_start_time") or "09:00").strip() or "09:00"
        end = (row.get("business_end_time") or "22:00").strip() or "22:00"
        remarks = (row.get("remarks") or "").strip() or None
        if not name or not address:
            skipped += 1
            continue
        dup_name = (
            db.query(Branch)
            .filter(Branch.name == name)
            .filter(_active_branches_filter())
            .first()
        )
        if dup_name:
            skipped += 1
            continue
        branch_code = allocate_branch_code(db, code, name)
        db.add(
            Branch(
                name=name,
                address=address,
                code=branch_code,
                business_start_time=start,
                business_end_time=end,
                remarks=remarks,
            )
        )
        added += 1
    db.commit()
    return {"imported": added, "skipped": skipped}


# --- Coaches ---


@app.get("/api/admin/coaches")
def list_coaches(
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
    q: str | None = Query(default=None, description="搜尋關鍵字"),
    search_by: str = Query(default="name", description="name 或 phone"),
) -> list[CoachOut]:
    query = db.query(Coach).filter(~Coach.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")))
    raw_q = (q or "").strip()
    if raw_q:
        esc = raw_q.replace("\\", "").replace("%", "").replace("_", "")
        pattern = f"%{esc}%"
        if (search_by or "name").strip().lower() == "phone":
            query = query.filter(Coach.phone.ilike(pattern))
        else:
            query = query.filter(Coach.full_name.ilike(pattern))
    coaches = query.order_by(Coach.id).all()
    en_by_coach = _enrolled_students_for_coaches(db, [c.id for c in coaches])
    return [coach_row_to_out(db, c, enrolled_students=en_by_coach.get(c.id, [])) for c in coaches]


@app.post("/api/admin/coaches", response_model=CoachOut)
def create_coach(
    payload: CoachCreate, db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)
) -> CoachOut:
    # [F011][S002] Persist coach mobiles as +852… (same canonical form as students).
    phone_e164 = _require_hk_mobile_e164(payload.phone, field_label="教練電話")
    local_eight = normalize_hk_phone_local_eight(phone_e164) or ""
    if db.query(Coach).filter(Coach.phone.in_(_hk_phone_lookup_variants(local_eight))).first():
        raise HTTPException(status_code=409, detail="Coach phone already exists.")
    if payload.branch_id is not None:
        if not db.query(Branch).filter(
            Branch.id == payload.branch_id,
            ~Branch.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "branches")),
        ).first():
            raise HTTPException(status_code=400, detail="Invalid branch_id.")
    data = payload.model_dump()
    login_username = data.pop("login_username", None)
    password = data.pop("password", None)
    data["phone"] = phone_e164
    if data.get("hire_date") is None:
        data["hire_date"] = date.today()
    c = Coach(**data)
    db.add(c)
    db.flush()
    if login_username or password:
        _sync_coach_login(
            db,
            c,
            login_username=login_username,
            password=password,
            create_if_missing=True,
        )
    db.commit()
    db.refresh(c)
    en_map = _enrolled_students_for_coaches(db, [c.id])
    return coach_row_to_out(db, c, enrolled_students=en_map.get(c.id, []))


@app.patch("/api/admin/coaches/{coach_id}", response_model=CoachOut)
def update_coach(
    coach_id: int,
    payload: CoachUpdate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> CoachOut:
    coach = db.query(Coach).filter(Coach.id == coach_id).first()
    if not coach or _is_deleted(db, "coaches", coach.id):
        raise HTTPException(status_code=404, detail="Coach not found.")

    raw = payload.model_dump(exclude_unset=True)
    if not raw:
        raise HTTPException(status_code=400, detail="No fields to update.")

    login_username = raw.pop("login_username") if "login_username" in raw else None
    password = raw.pop("password") if "password" in raw else None
    data = raw

    if "phone" in data and data["phone"]:
        # [F011][S002] Canonicalize coach phone to +852… on every update.
        phone_e164 = _require_hk_mobile_e164(data["phone"], field_label="教練電話")
        local_eight = normalize_hk_phone_local_eight(phone_e164) or ""
        other = (
            db.query(Coach)
            .filter(Coach.phone.in_(_hk_phone_lookup_variants(local_eight)), Coach.id != coach_id)
            .first()
        )
        if other:
            raise HTTPException(status_code=409, detail="Coach phone already exists.")
        data["phone"] = phone_e164

    if "branch_id" in data:
        bid = data["branch_id"]
        if bid is not None:
            if not db.query(Branch).filter(
                Branch.id == bid,
                ~Branch.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "branches")),
            ).first():
                raise HTTPException(status_code=400, detail="Invalid branch_id.")
        coach.branch_id = bid

    if "full_name" in data and data["full_name"] is not None:
        coach.full_name = data["full_name"].strip()
    if "phone" in data and data["phone"]:
        coach.phone = data["phone"]
    if "specialty" in data:
        coach.specialty = data["specialty"].strip() if data["specialty"] else None
    if "active" in data and data["active"] is not None:
        coach.active = bool(data["active"])
    if "hire_date" in data:
        coach.hire_date = data["hire_date"]

    if login_username is not None or password is not None:
        _sync_coach_login(
            db,
            coach,
            login_username=login_username,
            password=password,
            create_if_missing=bool(password),
        )
    elif "active" in data and data["active"] is not None:
        login_user = _coach_login_user(db, coach.id)
        if login_user:
            login_user.is_active = bool(coach.active)

    db.commit()
    db.refresh(coach)
    en_map = _enrolled_students_for_coaches(db, [coach.id])
    return coach_row_to_out(db, coach, enrolled_students=en_map.get(coach.id, []))


@app.get("/api/admin/coaches/{coach_id}/skills")
def admin_get_coach_skills(
    coach_id: int,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    """[F011][S002] 教練課程權限分配 — list assigned category ids."""
    coach = db.query(Coach).filter(Coach.id == coach_id).first()
    if not coach or _is_deleted(db, "coaches", coach.id):
        raise HTTPException(status_code=404, detail="Coach not found.")
    return {"coach_id": coach_id, "course_category_ids": _coach_skill_category_ids(db, coach_id)}


@app.put("/api/admin/coaches/{coach_id}/skills")
def admin_set_coach_skills(
    coach_id: int,
    payload: CoachSkillsUpdate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> dict:
    """[F011][S002] 教練課程權限分配 — Admin-only replace category checkboxes."""
    coach = db.query(Coach).filter(Coach.id == coach_id).first()
    if not coach or _is_deleted(db, "coaches", coach.id):
        raise HTTPException(status_code=404, detail="Coach not found.")
    ids = _set_coach_skills(db, coach_id, payload.course_category_ids)
    db.commit()
    log_event("coach_skills_updated", coach_id=coach_id, category_ids=ids)
    return {"coach_id": coach_id, "course_category_ids": ids}


@app.get("/api/admin/coaches/{coach_id}/student-follow-up", response_model=list[CoachStudentFollowUpOut])
def admin_coach_student_follow_up(
    coach_id: int,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> list[CoachStudentFollowUpOut]:
    """[F003][S008] Admin grid: attendance status, next lesson, installment payment reminder."""
    coach = db.query(Coach).filter(Coach.id == coach_id).first()
    if not coach or _is_deleted(db, "coaches", coach.id):
        raise HTTPException(status_code=404, detail="Coach not found.")
    deleted_e = _deleted_course_enrollment_ids()
    deleted_s = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    enrollments = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.student))
        .filter(
            CourseEnrollment.coach_id == coach_id,
            ~CourseEnrollment.id.in_(deleted_e),
            ~CourseEnrollment.student_id.in_(deleted_s),
        )
        .order_by(CourseEnrollment.student_id.asc(), CourseEnrollment.scheduled_start.asc())
        .all()
    )
    by_student: dict[int, dict] = {}
    today = date.today()
    for enr in enrollments:
        st = enr.student
        sid = st.id
        pay_st, inst_st, _, _ = _coach_payment_summary(db, enr, st)
        if sid not in by_student:
            last_att = (
                db.query(Attendance)
                .filter(Attendance.student_id == sid, Attendance.coach_id == coach_id)
                .order_by(Attendance.attended_at.desc())
                .first()
            )
            last_chk = (
                db.query(CheckinLog)
                .filter(CheckinLog.student_id == sid)
                .order_by(CheckinLog.created_at.desc())
                .first()
            )
            if last_att:
                att_status = f"最近上堂 {last_att.session_calendar_date.isoformat()}"
            elif last_chk:
                att_status = f"最近簽到 {last_chk.created_at.date().isoformat()}"
            else:
                att_status = "從未簽到"
            by_student[sid] = {
                "student_id": sid,
                "full_name": st.full_name,
                "phone": st.phone,
                "courses": [],
                "_course_titles": set(),
                "attendance_status": att_status,
                "next_lesson": "—",
                "payment_reminder": None,
                "_next_dt": None,
            }
        row = by_student[sid]
        display_title = enrollment_display_title(db, enr)
        if display_title not in row["_course_titles"]:
            row["_course_titles"].add(display_title)
            row["courses"].append(display_title)
        if not enr.coach_time_confirmed:
            row["next_lesson"] = "待排程"
        else:
            lesson_day = enr.scheduled_start.date()
            if lesson_day >= today:
                if row["_next_dt"] is None or lesson_day < row["_next_dt"]:
                    row["_next_dt"] = lesson_day
                    t0 = enr.scheduled_start.strftime("%H:%M")
                    t1 = enr.scheduled_end.strftime("%H:%M")
                    row["next_lesson"] = f"{lesson_day.isoformat()} {t0}–{t1} · {display_title}"
        if pay_st != "Paid" and inst_st:
            reminder = f"{inst_st} · {display_title}"
            if row["payment_reminder"]:
                row["payment_reminder"] = f"{row['payment_reminder']}；{reminder}"
            else:
                row["payment_reminder"] = reminder
    # [F001][S002] Include /register members who selected this coach but have no CourseEnrollment yet.
    for st, cat_name in students_onboarded_to_coach(db, coach_id):
        if st.id in by_student:
            continue
        course_label = cat_name.strip() if cat_name else "新入會"
        by_student[st.id] = {
            "student_id": st.id,
            "full_name": st.full_name,
            "phone": st.phone,
            "courses": [f"{course_label}（待報課）"],
            "_course_titles": {course_label},
            "attendance_status": "新入會",
            "next_lesson": "待報課",
            "payment_reminder": None,
            "_next_dt": None,
        }
    out: list[CoachStudentFollowUpOut] = []
    for data in by_student.values():
        out.append(
            CoachStudentFollowUpOut(
                student_id=data["student_id"],
                full_name=data["full_name"],
                phone=data["phone"],
                courses="、".join(data["courses"]) if data["courses"] else "—",
                attendance_status=data["attendance_status"],
                next_lesson=data["next_lesson"],
                payment_reminder=data["payment_reminder"],
            )
        )
    out.sort(key=lambda r: r.full_name)
    return out


@app.get("/api/admin/coaches/export.csv")
def export_coaches_csv(
    db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)
) -> PlainTextResponse:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["full_name", "phone", "branch_code", "hire_date"])
    for coach in (
        db.query(Coach)
        .filter(~Coach.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")))
        .order_by(Coach.id)
        .all()
    ):
        code = ""
        if coach.branch_id:
            br = db.query(Branch).filter(Branch.id == coach.branch_id).first()
            code = br.code if br else ""
        hd = coach.hire_date.isoformat() if coach.hire_date else ""
        w.writerow([coach.full_name, coach.phone, code, hd])
    return PlainTextResponse(
        excel_csv_text(buf.getvalue()),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="coaches.csv"'},
    )


@app.post("/api/admin/coaches/import")
def import_coaches_csv(
    file: UploadFile = File(...), db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)
) -> dict:
    raw = file.file.read().decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(raw))
    added = 0
    for row in reader:
        full_name = (row.get("full_name") or "").strip()
        phone = (row.get("phone") or "").strip()
        branch_code = (row.get("branch_code") or "").strip() or None
        hire_raw = (row.get("hire_date") or "").strip()
        hire_d: date | None = None
        if hire_raw:
            try:
                hire_d = date.fromisoformat(hire_raw[:10])
            except ValueError:
                hire_d = None
        if not full_name or not phone:
            continue
        phone_e164 = canonical_hk_mobile_e164(phone)
        if not phone_e164:
            continue
        local_eight = normalize_hk_phone_local_eight(phone_e164) or ""
        if db.query(Coach).filter(Coach.phone.in_(_hk_phone_lookup_variants(local_eight))).first():
            continue
        branch_id = None
        if branch_code:
            br = db.query(Branch).filter(Branch.code == branch_code).first()
            if br:
                branch_id = br.id
        db.add(
            Coach(
                full_name=full_name,
                phone=phone_e164,
                branch_id=branch_id,
                hire_date=hire_d if hire_d is not None else date.today(),
            )
        )
        added += 1
    db.commit()
    return {"imported": added}


# -----------------------------------------------------------------------------
# Students CSV — PostgreSQL table ``zomate_fs_students``
# GET ``/api/admin/students/export.csv`` · ``export.fung.csv`` · POST ``/api/admin/students/import``
# Dual headers: system English + Fung Excel (MemberCode / Name / Gender 男女 …)
# Auth: ``require_admin_or_clerk``.
# -----------------------------------------------------------------------------

_STUDENT_CSV_HEADERS = [
    "full_name",
    "phone",
    "hkid",
    "gender",
    "date_of_birth",
    "email",
    "health_notes",
    "disclaimer_accepted",
    "lesson_balance",
    "emergency_contact_name",
    "emergency_contact_relationship",
    "emergency_contact_phone",
    "face_id_external",
    "created_at",
]


def _students_for_admin_export(db: Session, coach_id: int | None = None) -> list[Student]:
    """[F001][S003] Active roster for CSV/Excel export; optional coach roster filter."""
    deleted_s = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    q = db.query(Student).filter(~Student.id.in_(deleted_s)).order_by(Student.id)
    if coach_id is not None:
        roster = (
            select(CourseEnrollment.student_id)
            .where(
                CourseEnrollment.coach_id == coach_id,
                ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()),
            )
            .distinct()
        )
        q = q.filter(Student.id.in_(roster))
    return q.all()


def _student_system_row(db: Session, s: Student) -> list:
    return [
        s.full_name,
        s.phone,
        s.hkid or "",
        s.gender or "",
        s.date_of_birth.isoformat() if s.date_of_birth else "",
        s.email or "",
        s.health_notes or "",
        "1" if s.disclaimer_accepted else "0",
        _lesson_balance_sum(db, s.id),
        s.emergency_contact_name or "",
        s.emergency_contact_relationship or "",
        s.emergency_contact_phone or "",
        s.face_id_external or "",
        s.created_at.isoformat(),
    ]


@app.get("/api/admin/students/export.csv")
def export_students_csv(
    coach_id: int | None = Query(default=None),
    db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)
) -> PlainTextResponse:
    """[F001][S003] System-format student CSV (includes gender + emergency contacts)."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(_STUDENT_CSV_HEADERS)
    for s in _students_for_admin_export(db, coach_id):
        w.writerow(_student_system_row(db, s))
    return PlainTextResponse(
        excel_csv_text(buf.getvalue()),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="students.csv"'},
    )


@app.get("/api/admin/students/export.xlsx")
def export_students_xlsx(
    coach_id: int | None = Query(default=None),
    db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)
) -> Response:
    """[F001][S003] Student roster as a real Excel workbook (same columns as the CSV)."""
    from openpyxl import Workbook

    wb = Workbook()
    ws = wb.active
    ws.title = "學生資料"
    ws.append(_STUDENT_CSV_HEADERS)
    for s in _students_for_admin_export(db, coach_id):
        ws.append(_student_system_row(db, s))
        # [F001][S003] Preserve phone prefixes and leading zeros as literal Excel text.
        for column in (2, 12):
            cell = ws.cell(ws.max_row, column)
            cell.value = str(cell.value or "")
            cell.data_type = "s"
            cell.number_format = "@"
    ws.freeze_panes = "A2"
    buf = io.BytesIO()
    wb.save(buf)
    return Response(
        content=buf.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="students.xlsx"'},
    )


@app.get("/api/admin/students/export.fung.csv")
def export_students_fung_csv(
    db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)
) -> PlainTextResponse:
    """[F001][S003] Fung Excel-compatible student CSV for direct re-import."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(FUNG_STUDENT_HEADERS)
    for s in (
        db.query(Student)
        .filter(~Student.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")))
        .order_by(Student.id)
        .all()
    ):
        w.writerow(
            [
                phone_display_member_code(s.phone),
                "",
                s.full_name,
                gender_label_zh(s.gender),
                s.phone or "",
                s.date_of_birth.isoformat() if s.date_of_birth else "",
                s.hkid or "",
                format_emergency_contact(s.emergency_contact_name, s.emergency_contact_relationship),
                s.emergency_contact_phone or "",
            ]
        )
    return PlainTextResponse(
        excel_csv_text(buf.getvalue()),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="students-fung.csv"'},
    )


@app.post("/api/admin/students/import")
def import_students_csv(
    file: UploadFile = File(...), db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)
) -> dict:
    """[F001][S003] Additive batch upsert — never deletes existing students.

    Accepts CSV or Excel (.xlsx/.xls; prefers 學生資料 sheet). Existing lesson balances
    are preserved on match; soft-deleted phone matches are restored instead of skipped.
    """
    raw_bytes = file.file.read()
    try:
        raw = upload_bytes_to_csv_text(raw_bytes, file.filename, prefer_student_sheet=True)
        raw = fix_fung_student_csv_headers(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Cannot read Excel/CSV: {exc}") from exc
    reader = csv.DictReader(io.StringIO(raw))
    fieldnames = list(reader.fieldnames or [])
    if looks_like_payment_headers(fieldnames) and not looks_like_student_headers(fieldnames):
        raise HTTPException(
            status_code=400,
            detail="此檔似係收錢紀錄，唔係學生名單。請用「學生資料」sheet 或學生範本再匯入。",
        )
    if not _student_import_has_name_column(fieldnames):
        raise HTTPException(
            status_code=400,
            detail=(
                "搵唔到姓名欄。請確認第一行表頭包含 Name、full_name 或 姓名。"
                f" 目前讀到：{', '.join(h for h in fieldnames[:12] if h) or '（空白）'}"
            ),
        )
    added = 0
    updated = 0
    restored = 0
    skipped = 0
    skip_reasons: list[dict] = []
    deleted_student_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    active_students_sq = ~Student.id.in_(deleted_student_ids)
    before_count = db.query(func.count(Student.id)).filter(active_students_sq).scalar() or 0
    fung_mode = is_fung_student_headers(fieldnames)
    header_keys = {(h or "").strip().lstrip("\ufeff").lower() for h in fieldnames if h}
    # Prefer real phone columns; only fall back to MemberCode when no phone header exists.
    has_phone_header = bool(header_keys & {"phone number", "phone", "電話號碼"})

    def _skip(
        row_no: int,
        code: str,
        *,
        field: str = "",
        name: str = "",
        phone: str = "",
        detail: str = "",
    ) -> None:
        nonlocal skipped
        skipped += 1
        if len(skip_reasons) < 20:
            skip_reasons.append(
                {
                    "row": row_no,
                    "code": code,
                    "field": field or None,
                    "reason": code,
                    "message": _student_import_skip_message(
                        row_no, code, field=field, name=name, phone=phone, detail=detail
                    ),
                    "name": name or None,
                    "phone": phone or None,
                }
            )

    for row_idx, row in enumerate(reader, start=2):
        full_name = csv_cell(row, "Name", "full_name", "會員", "姓名")
        if has_phone_header:
            phone_raw = csv_cell(row, "phone number", "phone", "電話號碼")
        else:
            phone_raw = csv_cell(row, "phone number", "phone", "電話號碼", "MemberCode", "Member Code")
        hkid_raw = csv_cell(row, "ID Number", "hkid")
        if not full_name and not phone_raw and not hkid_raw:
            continue
        dob_raw = csv_cell(row, "Date of Birth", "date_of_birth")
        gender_raw = csv_cell(row, "Gender", "gender")
        emerg_raw = csv_cell(row, "Emergency Contact")
        emerg_name, emerg_rel = parse_emergency_contact(emerg_raw)
        if not emerg_name:
            emerg_name = csv_cell(row, "emergency_contact_name") or None
            emerg_rel = csv_cell(row, "emergency_contact_relationship") or None
        emerg_phone = csv_cell(row, "Emergency Contact Number", "emergency_contact_phone") or None
        if not emerg_phone and emerg_raw and re.sub(r"\D", "", emerg_raw).isdigit():
            emerg_phone = re.sub(r"\D", "", emerg_raw)
            emerg_raw = ""
            emerg_name, emerg_rel = None, None
        email = csv_cell(row, "email") or None
        health_notes = csv_cell(row, "health_notes") or None
        disc = csv_cell(row, "disclaimer_accepted") or "1"
        wa_raw = csv_cell(row, "whatsapp_reminder_opt_in")
        face = csv_cell(row, "face_id_external") or None
        balance_raw = csv_cell(row, "lesson_balance")

        hkid_norm = normalize_hkid(hkid_raw) if hkid_raw else None
        dob = parse_flexible_date(dob_raw) if dob_raw else None
        gender = normalize_gender(gender_raw)
        disc_bool = disc.strip().lower() in ("1", "true", "yes", "y")
        wa_bool = True if not wa_raw else wa_raw.strip().lower() in ("1", "true", "yes", "y")
        try:
            balance = int((balance_raw or "0").strip() or 0)
        except ValueError:
            balance = 0

        local_eight = normalize_hk_phone_local_eight(phone_raw) if phone_raw else None
        variants = _hk_phone_lookup_variants(local_eight) if local_eight else []

        try:
            with db.begin_nested():
                existing: Student | None = None
                was_soft_deleted = False
                if variants:
                    # Include soft-deleted so we restore instead of failing unique phone / "losing" roster.
                    existing = db.query(Student).filter(Student.phone.in_(variants)).first()
                    if existing is not None and _is_deleted(db, "students", existing.id):
                        was_soft_deleted = True

                if existing is not None:
                    csv_name_key = _normalize_student_csv_name(full_name)
                    if not csv_name_key:
                        _skip(
                            row_idx,
                            "missing_name",
                            field="Name / full_name / 姓名",
                            phone=phone_raw,
                            detail="電話已在系統，但 CSV 姓名欄空白",
                        )
                        continue
                    if _normalize_student_csv_name(existing.full_name) != csv_name_key:
                        _skip(
                            row_idx,
                            "phone_exists_name_mismatch",
                            field="Name / phone number",
                            name=full_name,
                            phone=phone_raw,
                            detail=f"系統已有 {existing.full_name}",
                        )
                        continue
                    if was_soft_deleted:
                        if _clear_soft_delete(db, "students", existing.id):
                            restored += 1
                    if full_name:
                        existing.full_name = full_name.strip()
                    if hkid_norm:
                        existing.hkid = hkid_norm
                    if dob is not None:
                        existing.date_of_birth = dob
                    if gender:
                        existing.gender = gender
                    if emerg_name is not None:
                        existing.emergency_contact_name = emerg_name
                    if emerg_rel is not None:
                        existing.emergency_contact_relationship = emerg_rel
                    if emerg_phone is not None:
                        existing.emergency_contact_phone = emerg_phone
                    supplied_columns = {str(key).strip().lower() for key in row if key is not None}
                    if "email" in supplied_columns:
                        existing.email = email
                    if "health_notes" in supplied_columns:
                        existing.health_notes = health_notes
                    if "disclaimer_accepted" in supplied_columns:
                        existing.disclaimer_accepted = disc_bool
                    if wa_raw:
                        _set_whatsapp_reminder_opt_in(existing, wa_bool)
                    # [F001][S003] Never adjust lesson ledger on update — mass import must not wipe packages.
                    if "face_id_external" in supplied_columns:
                        existing.face_id_external = face
                    if local_eight:
                        existing.phone = f"+852{local_eight}"
                    updated += 1
                    continue

                if not full_name:
                    _skip(
                        row_idx,
                        "missing_name",
                        field="Name / full_name / 姓名",
                        phone=phone_raw,
                        detail="請填學員姓名",
                    )
                    continue
                if not local_eight:
                    _skip(
                        row_idx,
                        "missing_phone",
                        field="phone number / MemberCode",
                        name=full_name,
                        detail="須為香港 8 位數字",
                    )
                    continue

                canonical = f"+852{local_eight}"
                st = Student(
                    full_name=full_name,
                    phone=canonical,
                    hkid=hkid_norm,
                    gender=gender,
                    date_of_birth=dob,
                    email=email,
                    health_notes=health_notes,
                    disclaimer_accepted=disc_bool if csv_cell(row, "disclaimer_accepted") else True,
                    whatsapp_reminder_opt_in=wa_bool,
                    whatsapp_reminder_opt_in_at=datetime.utcnow() if wa_bool else None,
                    face_id_external=face,
                    emergency_contact_name=emerg_name,
                    emergency_contact_relationship=emerg_rel,
                    emergency_contact_phone=emerg_phone,
                )
                db.add(st)
                db.flush()
                if balance > 0:
                    db.add(
                        LessonLedgerEntry(
                            student_id=st.id,
                            enrollment_id=None,
                            delta_lessons=balance,
                            reason="admin_csv_import_new",
                            created_by_role=user.role.lower(),
                        )
                    )
                    db.flush()
                added += 1
        except IntegrityError:
            _skip(
                row_idx,
                "db_conflict",
                field="phone / face_id",
                name=full_name,
                phone=phone_raw,
                detail="資料庫唯一鍵衝突（電話或 face id 已存在）",
            )

    db.commit()
    after_count = (
        db.query(func.count(Student.id))
        .filter(~Student.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")))
        .scalar()
        or 0
    )
    return {
        "imported": added,
        "updated": updated,
        "restored": restored,
        "skipped": skipped,
        "before_count": int(before_count),
        "after_count": int(after_count),
        "format": "fung" if fung_mode else "system",
        "skip_reasons": skip_reasons,
        "note": "Import never deletes students; existing lesson balances are preserved on update.",
    }


@app.post("/api/admin/students/restore-soft-deleted")
def restore_soft_deleted_students(
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> dict:
    """[F001][S003] Undelete all soft-deleted students (recovery after accidental roster wipe)."""
    rows = (
        db.query(DeletedRecord)
        .filter(DeletedRecord.entity_type == "students", DeletedRecord.deleted_hard.is_(False))
        .all()
    )
    restored_ids: list[int] = []
    for row in rows:
        student = db.get(Student, row.entity_id)
        if student is None:
            db.delete(row)
            continue
        db.delete(row)
        restored_ids.append(int(row.entity_id))
    db.commit()
    log_event("students_restore_soft_deleted", actor=user.username, count=len(restored_ids))
    return {"ok": True, "restored": len(restored_ids), "student_ids": restored_ids}


def _hard_purge_student_dependencies(db: Session, student_id: int) -> None:
    """[F001][S003] Remove all FK-linked rows before deleting ``zomate_fs_students``."""
    course_ids = [
        row[0]
        for row in db.query(CourseEnrollment.id).filter(CourseEnrollment.student_id == student_id).all()
    ]
    cat_enrollment_ids = [
        row[0]
        for row in db.query(CategoryEnrollment.id).filter(CategoryEnrollment.student_id == student_id).all()
    ]
    student = db.query(Student).filter(Student.id == student_id).first()
    hkid_norm = normalize_hkid(student.hkid) if student and student.hkid else None

    audit_filters = [AuditLog.student_id == student_id]
    if course_ids:
        audit_filters.append(AuditLog.course_id.in_(course_ids))
    db.query(AuditLog).filter(or_(*audit_filters)).delete(synchronize_session=False)

    db.query(Attendance).filter(Attendance.student_id == student_id).delete(synchronize_session=False)
    db.query(LessonLedgerEntry).filter(LessonLedgerEntry.student_id == student_id).delete(synchronize_session=False)
    if cat_enrollment_ids:
        db.query(CategoryEnrollment).filter(CategoryEnrollment.id.in_(cat_enrollment_ids)).delete(
            synchronize_session=False
        )
    db.query(RenewalRecord).filter(RenewalRecord.student_id == student_id).delete(synchronize_session=False)
    db.query(StudentPhoto).filter(StudentPhoto.student_id == student_id).delete(synchronize_session=False)
    db.query(Receipt).filter(Receipt.student_id == student_id).delete(synchronize_session=False)
    if course_ids:
        db.query(CourseSessionOverride).filter(CourseSessionOverride.enrollment_id.in_(course_ids)).delete(
            synchronize_session=False
        )
        db.query(CourseEnrollment).filter(CourseEnrollment.id.in_(course_ids)).delete(synchronize_session=False)
    db.query(CheckinLog).filter(CheckinLog.student_id == student_id).delete(synchronize_session=False)
    db.query(WhatsAppLog).filter(WhatsAppLog.student_id == student_id).delete(synchronize_session=False)
    db.query(DeletedRecord).filter(
        DeletedRecord.entity_type == "students", DeletedRecord.entity_id == student_id
    ).delete(synchronize_session=False)
    if hkid_norm:
        db.query(ActivityLog).filter(ActivityLog.member_hkid == hkid_norm).delete(synchronize_session=False)


@app.delete("/api/admin/students/{student_id}")
def delete_student(
    student_id: int,
    hard: bool = False,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    student = db.query(Student).filter(Student.id == student_id).first()
    if not student or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")

    if hard and user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Only ADMIN can hard delete.")

    if hard:
        _hard_purge_student_dependencies(db, student.id)
        db.delete(student)
    else:
        _record_soft_delete(db, "students", student.id, user)
    db.commit()
    return {"ok": True, "student_id": student.id, "hard": bool(hard)}


@app.delete("/api/admin/branches/{branch_id}")
def delete_branch(
    branch_id: int,
    hard: bool = False,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> dict:
    branch = db.query(Branch).filter(Branch.id == branch_id).first()
    if not branch or _is_deleted(db, "branches", branch.id):
        raise HTTPException(status_code=404, detail="Branch not found.")

    if hard and user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Only ADMIN can hard delete.")

    if hard:
        if db.query(CourseEnrollment).filter(CourseEnrollment.branch_id == branch.id).first():
            raise HTTPException(
                status_code=409,
                detail="Cannot hard delete: this branch has linked courses. Soft delete or remove courses first.",
            )
        db.delete(branch)
    else:
        _record_soft_delete(db, "branches", branch.id, user)
    db.commit()
    return {"ok": True, "branch_id": branch.id, "hard": bool(hard)}


@app.delete("/api/admin/coaches/{coach_id}")
def delete_coach(
    coach_id: int,
    hard: bool = False,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    coach = db.query(Coach).filter(Coach.id == coach_id).first()
    if not coach or _is_deleted(db, "coaches", coach.id):
        raise HTTPException(status_code=404, detail="Coach not found.")

    if hard and user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Only ADMIN can hard delete.")

    if hard:
        if db.query(CourseEnrollment).filter(CourseEnrollment.coach_id == coach.id).first():
            raise HTTPException(
                status_code=409,
                detail="Cannot hard delete: this coach has linked courses. Soft delete or reassign courses first.",
            )
        db.delete(coach)
    else:
        _record_soft_delete(db, "coaches", coach.id, user)
    db.commit()
    return {"ok": True, "coach_id": coach.id, "hard": bool(hard)}


@app.delete("/api/admin/courses/{course_id}")
def delete_course(
    course_id: int,
    hard: bool = False,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    enr = db.query(CourseEnrollment).filter(CourseEnrollment.id == course_id).first()
    if not enr or _is_deleted(db, "course_enrollments", enr.id):
        raise HTTPException(status_code=404, detail="Course not found.")

    if hard and user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Only ADMIN can hard delete.")

    if hard:
        db.delete(enr)
    else:
        _record_soft_delete(db, "course_enrollments", enr.id, user)
    db.commit()
    return {"ok": True, "course_id": enr.id, "hard": bool(hard)}


@app.get("/api/admin/qrcode-pdf")
def download_qrcode_pdf(
    request: Request,
    kind: str,
    origin: str | None = None,
    payload: str | None = None,
) -> Response:
    """[F002][S004] Onboard or check-in URL QR PDF (payload kind removed)."""
    if kind not in ("onboard", "checkin"):
        raise HTTPException(status_code=400, detail="Invalid kind. Use onboard or checkin.")

    base = (origin or str(request.base_url).rstrip("/")).rstrip("/")
    if kind == "onboard":
        data = f"{base}/student/onboard"
        name = "onboard_qr.pdf"
        label = "Registration"
    else:
        data = payload or f"{base}/student/checkin?from=qr"
        label = "Check-In"
        name = "checkin_qr.pdf"

    pdf = _build_qr_code_pdf_bytes(label=label, payload=data)
    headers = {"Content-Disposition": f'attachment; filename="{name}"'}
    return Response(content=pdf, media_type="application/pdf", headers=headers)


# -----------------------------------------------------------------------------
# Attendance: CSV template only (batch import pipeline TBD)
# -----------------------------------------------------------------------------


@app.get("/api/admin/attendance/template.csv")
def export_attendance_template_csv(user: AppUser = Depends(require_admin_or_clerk)) -> PlainTextResponse:
    """CSV template for attendance workflows (stored/processed server-side later)."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["student_name", "phone", "pin", "checkin_time_iso"])
    w.writerow(["Larry Lo", "+85291234567", "12345", "2026-04-26T10:00:00Z"])
    return PlainTextResponse(
        excel_csv_text(buf.getvalue()),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="attendance-template.csv"'},
    )


# -----------------------------------------------------------------------------
# NEXT.js-compatible report mocks (PostgreSQL-backed where applicable).
# Frontend uses NEXT_PUBLIC_API_BASE_URL=http://localhost:8000 with these paths.
# -----------------------------------------------------------------------------

_V1_EXPENSE_ROWS: list[dict] = [
    {
        "id": "e1",
        "category": "Rent",
        "amount": 28000,
        "date": "2026-04-01",
        "memo": "Studio rent",
        "invoiceRef": "INV-R-001",
    },
    {
        "id": "e2",
        "category": "Utilities",
        "amount": 1200,
        "date": "2026-04-05",
        "memo": "Electricity",
        "invoiceRef": "",
    },
]


# [F004][S001]
# Feature: Admin Reports & Financials
# Step: v1 reports — sales, expenses, coach-attendance rollups
# Logic: JSON rows for TanStack tables; coach-attendance joins check-in audit events.


@app.get("/api/v1/reports/sales")
def v1_reports_sales(
    sort: str | None = None,
    columns: str | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    rows = build_sales_report_rows(db)
    if sort:
        part = sort.split(",")[0]
        if ":" in part:
            col, direction = part.split(":", 1)
            desc = direction.lower() == "desc"
            if col == "amount":
                rows.sort(key=lambda r: r.get("amount", 0), reverse=desc)
            elif col == "date":
                rows.sort(key=lambda r: r.get("date", ""), reverse=desc)
            elif col in ("clientName", "courseType", "coachName", "paymentStatus", "installmentStatus"):
                rows.sort(key=lambda r: str(r.get(col, "")).lower(), reverse=desc)
    meta: dict[str, object] = {"source": "fastapi", "sort": sort or ""}
    if columns:
        meta["columns"] = columns
    return {"rows": rows, "meta": meta}


@app.get("/api/v1/reports/expenses")
def v1_reports_expenses_get(user: AppUser = Depends(require_admin_or_clerk)) -> dict:
    return {"rows": list(_V1_EXPENSE_ROWS)}


@app.post("/api/v1/reports/expenses")
def v1_reports_expenses_post(payload: dict, user: AppUser = Depends(require_admin_or_clerk)) -> dict:
    cat = payload.get("category")
    amt = payload.get("amount")
    if not isinstance(amt, (int, float)) or not cat:
        raise HTTPException(status_code=400, detail="category and amount required")
    nid = f"e{len(_V1_EXPENSE_ROWS) + 1}-{secrets.token_hex(4)}"
    row = {
        "id": nid,
        "category": str(cat),
        "amount": float(amt),
        "date": str(payload.get("date") or datetime.utcnow().date().isoformat()),
        "memo": str(payload.get("memo") or ""),
        "invoiceRef": str(payload.get("invoiceRef") or ""),
    }
    _V1_EXPENSE_ROWS.append(row)
    return {"ok": True, "row": row}


@app.get("/api/v1/reports/coach-attendance")
def v1_reports_coach_attendance(
    month: str | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> dict:
    q = (
        db.query(AuditLog, Student, CourseEnrollment, Coach)
        .join(Student, AuditLog.student_id == Student.id)
        .outerjoin(CourseEnrollment, AuditLog.course_id == CourseEnrollment.id)
        .outerjoin(Coach, AuditLog.coach_id == Coach.id)
        .filter(AuditLog.action == "checkin_redeem")
    )
    if month and len(month) >= 7 and month[4] == "-":
        try:
            y = int(month[:4])
            mo = int(month[5:7])
            range_start = datetime(y, mo, 1)
            range_end_excl = datetime(y + (1 if mo == 12 else 0), (1 if mo == 12 else mo + 1), 1)
            q = q.filter(AuditLog.created_at >= range_start, AuditLog.created_at < range_end_excl)
        except ValueError:
            pass
    tuples = q.order_by(AuditLog.created_at.desc()).limit(2000).all()
    detail_rows: list[dict[str, object]] = []
    coach_buckets: dict[tuple[str, str], dict[str, float]] = {}
    for a, st, enr, coach in tuples:
        coach_name = coach.full_name if coach else ""
        st_d = ""
        ed = ""
        ctitle = ""
        if enr:
            ctitle = enrollment_display_title(db, enr) or ""
            st_d = enr.series_start_date.isoformat() if enr.series_start_date else enr.scheduled_start.date().isoformat()
            ed = enr.series_end_date.isoformat() if enr.series_end_date else enr.scheduled_end.date().isoformat()
            dur_h = max(
                0.25,
                (enr.scheduled_end - enr.scheduled_start).total_seconds() / 3600.0,
            )
        else:
            dur_h = 1.0
        ym = a.created_at.strftime("%Y-%m")
        ck = (coach_name, ym)
        if ck not in coach_buckets:
            coach_buckets[ck] = {"hours": 0.0, "classes": 0.0}
        coach_buckets[ck]["hours"] += dur_h
        coach_buckets[ck]["classes"] += 1.0
        detail_rows.append(
            {
                "studentName": st.full_name,
                "courseName": ctitle,
                "sessionTimeIso": a.created_at.isoformat(),
                "coachName": coach_name,
                "courseStartDate": st_d,
                "courseEndDate": ed,
            }
        )
    summary_rows: list[dict[str, object]] = []
    for (cname, mon), agg in sorted(coach_buckets.items(), key=lambda x: (x[0][0], x[0][1])):
        hrs = agg["hours"]
        cls_ct = int(agg["classes"])
        summary_rows.append(
            {
                "coachName": cname or "—",
                "month": mon,
                "classesTaught": cls_ct,
                "hoursOnFloor": round(hrs, 2),
                "grossPayHkd": int(hrs * 450),
            }
        )
    return {"rows": detail_rows, "summary": summary_rows, "month": month}


# --- Courses (admin + coach) — URL ``course_id`` = enrollment id ---


@app.get("/api/admin/courses", response_model=list[CourseOut])
def admin_list_courses(db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)) -> list[CourseOut]:
    rows = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()))
        .order_by(CourseEnrollment.scheduled_start.desc())
        .limit(200)
        .all()
    )
    return [enrollment_to_out(e) for e in rows]


@app.get("/api/admin/courses/by-day", response_model=list[CourseOut])
def admin_courses_by_day(
    day: date = Query(..., description="Calendar day (Hong Kong) to match against course lesson dates."),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> list[CourseOut]:
    # [F009][S003]
    # Feature: Scheduled course & enrollment PINs
    # Step: Staff lists enrollments that fall on ``day`` for coach assignment UI.
    rows_raw = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()))
        .order_by(CourseEnrollment.scheduled_start.asc())
        .limit(800)
        .all()
    )
    picked = [e for e in rows_raw if day in get_lesson_dates_for_enrollment(e)]
    return [enrollment_to_out(e) for e in picked]


def _record_registration_attendance(db: Session, enr: CourseEnrollment, user: AppUser, submitted_at: datetime) -> None:
    """[F003][S003] Register today's first attendance atomically; shared partners consume one debit."""
    student = db.query(Student).filter(Student.id == enr.student_id).with_for_update().one()
    credits = interval_credit_hours(enr.scheduled_start, enr.scheduled_end)
    if credits > enr.total_lessons or credits > _lesson_balance_sum(db, student.id) + 1e-9:
        raise HTTPException(status_code=400, detail="剩餘堂數不足以簽到首堂。")
    group = duo_group_for_legacy_category(db, enr.legacy_category_enrollment_id)
    member_ids = duo_member_student_ids(group) if group else [student.id]
    attended_at = submitted_at.astimezone(timezone.utc).replace(tzinfo=None)
    for sid in member_ids:
        db.add(Attendance(student_id=sid, course_id=enr.id, coach_id=enr.coach_id,
            branch_id=enr.branch_id, session_calendar_date=submitted_at.date(),
            attended_at=attended_at, remarks="course_registration_first_lesson"))
    balance = apply_lesson_ledger_delta(db, student, -credits, "checkin_redeem",
        enrollment_id=enr.legacy_category_enrollment_id, created_by_role=user.role.lower())
    checkin = CheckinLog(student_id=student.id, channel="course_registration",
        remarks="今日首堂已完成，報 course 時簽到")
    db.add(checkin)
    db.flush()
    db.add(AuditLog(action="checkin_redeem", student_id=student.id, course_id=enr.id,
        coach_id=enr.coach_id, detail=json.dumps({"actor_username": user.username,
            "actor_role": user.role, "channel": "course_registration", "checkin_id": checkin.id,
            "lessons_redeemed": credits, "lesson_balance_after": balance,
            "session_date": submitted_at.date().isoformat(), "submitted_at": submitted_at.isoformat()}, ensure_ascii=False)))


def _create_course_impl(payload: CourseCreate, db: Session, user: AppUser) -> CourseOut:
    """[F002][S002]/[S003] Shared enrollment + PIN; credits package and seeds「以上堂數」attendance."""
    if not db.query(Branch).filter(
        Branch.id == payload.branch_id,
        ~Branch.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "branches")),
    ).first():
        raise HTTPException(status_code=400, detail="Invalid branch_id.")
    coach = db.query(Coach).filter(
        Coach.id == payload.coach_id,
        ~Coach.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")),
    ).first()
    if not coach:
        raise HTTPException(status_code=400, detail="Invalid coach_id.")

    start_d = payload.course_start_date or payload.scheduled_start.date()
    ws = list(payload.lesson_weekdays)
    lesson_dates = enumerate_lesson_dates(start_d, ws, payload.total_lessons)
    if not lesson_dates:
        raise HTTPException(status_code=400, detail="Could not schedule lessons from the given start date.")
    series_end = lesson_dates[-1]
    dur = payload.scheduled_end - payload.scheduled_start
    first_start = datetime.combine(lesson_dates[0], payload.scheduled_start.time())
    first_end = first_start + dur
    # [F002][S003] Submission attendance uses one server timestamp, never the browser's default date.
    submitted_at = now_hk()
    if payload.first_lesson_completed_today:
        first_start = submitted_at.replace(tzinfo=None)
        first_end = first_start + dur
        lesson_dates = enumerate_lesson_dates(submitted_at.date(), [submitted_at.weekday()], payload.total_lessons)
        ws = [submitted_at.weekday()]
        series_end = lesson_dates[-1]

    branch = db.query(Branch).filter(Branch.id == payload.branch_id).first()
    assert branch is not None
    n_inst = max(1, min(5, getattr(payload, "total_installments", 1)))
    segment_ranges = _lesson_segment_ranges(payload.total_lessons, n_inst)
    inst_amounts = getattr(payload, "installment_amounts", None)
    if inst_amounts is not None and len(inst_amounts) != n_inst:
        raise HTTPException(status_code=400, detail="installment_amounts length must match total_installments.")
    first_created: CourseEnrollment | None = None
    created_enrollments: list[CourseEnrollment] = []
    # [F002][S001] Validate checkout association before creating or sending anything.
    linked_renewal = db.get(RenewalRecord, payload.payment_renewal_id) if payload.payment_renewal_id else None
    if payload.payment_renewal_id and (
        linked_renewal is None or linked_renewal.student_id not in payload.student_ids
        or linked_renewal.coach_id != payload.coach_id
    ):
        raise HTTPException(status_code=400, detail="Payment record does not match the student and coach.")

    for sid in payload.student_ids:
        student = db.query(Student).filter(Student.id == sid).first()
        if not student:
            continue
        if _is_deleted(db, "students", student.id):
            continue
        seg_payload: list[dict] = []
        seg_json: str | None = None
        peer_kwargs = {
            "peer_branch_id": payload.branch_id,
            "peer_coach_id": payload.coach_id,
            "peer_title": payload.title,
            "peer_series_start": lesson_dates[0],
        }
        if n_inst <= 1:
            primary_pin = allocate_enrollment_pin(db, None, student.id, **peer_kwargs)
        else:
            batch_reserved: set[str] = set()
            for idx, (lo, hi) in enumerate(segment_ranges):
                p = allocate_enrollment_pin(
                    db, None, student.id, avoid_pins=frozenset(batch_reserved), **peer_kwargs
                ) if idx == 0 else ""
                batch_reserved.add(p)
                seg_payload.append(
                    {
                        "installment_no": idx + 1,
                        "lesson_from": lo,
                        "lesson_to": hi,
                        "reminder_lesson": _default_installment_reminder_lesson(lo, hi),
                        "pin": p,
                        "paid": False,
                        **(
                            {"amount_hkd": float(inst_amounts[idx])}
                            if inst_amounts is not None and idx < len(inst_amounts)
                            else {}
                        ),
                    }
                )
            seg_json = json.dumps(seg_payload, ensure_ascii=False)
            primary_pin = str(seg_payload[0]["pin"])
        enr = CourseEnrollment(
            title=payload.title,
            branch_id=payload.branch_id,
            coach_id=payload.coach_id,
            scheduled_start=first_start,
            scheduled_end=first_end,
            total_lessons=payload.total_lessons,
            lesson_weekdays=",".join(str(x) for x in ws),
            series_start_date=lesson_dates[0],
            series_end_date=series_end,
            student_id=student.id,
            checkin_pin=primary_pin,
            segment_pins_json=seg_json,
            coach_time_confirmed=payload.first_lesson_completed_today,
        )
        db.add(enr)
        db.flush()
        if first_created is None:
            first_created = enr
        created_enrollments.append(enr)
        _set_whatsapp_reminder_opt_in(student, True)
        if linked_renewal is not None:
            record_course_payment(
                enr, amount=float(linked_renewal.amount or 0), total_amount=payload.payment_total_amount,
                installment_no=1 if n_inst > 1 else None, received=False,
                renewal_id=linked_renewal.id, receipt_id=linked_renewal.receipt_id,
            )
            # [F004][S002] Checkout reports payment evidence; only the separate Admin action confirms it.
            state = course_payment_state(enr)
            state.setdefault("pending_payments", {})["1"] = {
                "amount": float(linked_renewal.amount or 0), "receipt_id": linked_renewal.receipt_id,
            }
            enr.payment_state_json = json.dumps(state, ensure_ascii=False)
        db.add(AuditLog(
            action="course_create", student_id=student.id, course_id=enr.id, coach_id=coach.id,
            detail=json.dumps({"coach_schedule_note": payload.coach_schedule_note,
                               "student_first_session_at": str(payload.student_first_session_at or ""),
                               "renewal_id": payload.payment_renewal_id}, ensure_ascii=False),
        ))
        pkg_sessions = payload.total_lessons
        prior = min(int(getattr(payload, "lessons_already_taken", 0) or 0), int(payload.total_lessons or 0))
        credit_delta = 0
        if pkg_sessions > 0:
            # [F002][S002] Checkout (reg-course) records the payment with skip_lesson_ledger, so the
            # purchase must be credited in full here. Topping up to the balance would swallow the
            # student's unused lessons from an earlier package (e.g. 9 left + 15 bought → only 6 added).
            # [F002][S003] Importing「以上堂數」also needs the full package credited before deduction.
            checkout_credits_ledger = (
                (linked_renewal is not None and linked_renewal.student_id == student.id) or prior > 0
                or payload.first_lesson_completed_today
            )
            current_bal = _lesson_balance_sum(db, student.id)
            credit_delta = pkg_sessions if checkout_credits_ledger else max(0, pkg_sessions - current_bal)
            if credit_delta > 0:
                apply_lesson_ledger_delta(
                    db,
                    student,
                    credit_delta,
                    "course_open_package",
                    created_by_role=user.role.lower(),
                )
        # [F002][S003] Seed prior attended lessons so package「已上堂數」matches paper records.
        if prior > 0:
            base_day = lesson_dates[0] - timedelta(days=1)
            for i in range(prior):
                day = base_day - timedelta(days=i)
                db.add(
                    Attendance(
                        student_id=student.id,
                        enrollment_id=None,
                        coach_id=payload.coach_id,
                        branch_id=payload.branch_id,
                        course_id=enr.id,
                        attended_at=datetime.combine(day, time(12, 0)),
                        session_calendar_date=day,
                    )
                )
            apply_lesson_ledger_delta(
                db,
                student,
                -prior,
                "course_prior_lessons_import",
                created_by_role=user.role.lower(),
            )
        if payload.course_category_id:
            # [F002][S003] Staff reg-course — sync category row + 一對二 companion for admin/installments UI.
            _link_reg_course_category_ledger(db, student=student, course_enr=enr, payload=payload, user=user)
        if payload.first_lesson_completed_today:
            # [F003][S003] Attendance, category link and debit commit with enrollment or all roll back.
            _record_registration_attendance(db, enr, user, submitted_at)
    if first_created is None:
        raise HTTPException(status_code=400, detail="No valid student_ids to enroll.")
    db.commit()
    # [F005][S003] One complete message for each side after the new course/PIN/payment commit.
    first_notification = None
    for enrollment in created_enrollments:
        notification = send_payment_whatsapp_notifications(
            db, log_whatsapp, student=db.get(Student, enrollment.student_id),
            course_enrollment_id=enrollment.id, receipt_confirmed=None, notify_coach=True,
        )
        if first_notification is None:
            first_notification = notification
    db.commit()
    full = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == first_created.id)
        .first()
    )
    assert full is not None
    output = enrollment_to_out(full)
    output.payment_whatsapp = first_notification
    return output


@app.post("/api/admin/courses", response_model=CourseOut)
def admin_create_course(
    payload: CourseCreate, db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)
) -> CourseOut:
    return _create_course_impl(payload, db, user)


def _redact_course_pins_for_coach(out: CourseOut) -> CourseOut:
    """[F002][S003] Course PIN is student-only — strip from coach-facing API payloads."""
    data = out.model_dump()
    for enr in data.get("enrollments") or []:
        enr["checkin_pin"] = ""
        for seg in enr.get("installment_segments") or []:
            if isinstance(seg, dict):
                seg["pin"] = ""
    # WhatsApp student body often embeds PIN — do not return it to coach clients.
    if isinstance(data.get("payment_whatsapp"), dict):
        student_wa = data["payment_whatsapp"].get("student")
        if isinstance(student_wa, dict):
            student_wa["message"] = ""
    return CourseOut.model_validate(data)


@app.post("/api/coach/register-course", response_model=CourseOut)
def coach_register_course(
    payload: CourseCreate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CourseOut:
    """[F002][S003] Coach (or staff) registers a paid course package and issues check-in PIN(s)."""
    _require_coach_access(db, user, payload.coach_id)
    if user.role == "COACH":
        coach_row = _coach_row_for_user(db, user)
        if coach_row is None or coach_row.id != payload.coach_id:
            raise HTTPException(status_code=403, detail="COACH may only register courses under their own profile.")
    out = _create_course_impl(payload, db, user)
    if user.role == "COACH":
        return _redact_course_pins_for_coach(out)
    return out


def _notify_student_course_updated(db: Session, enr: CourseEnrollment, item: str,
    before: str, after: str, remarks: str | None = None) -> None:
    """[F005][S003] Notify a committed course change; repeated unchanged saves stay silent."""
    if before == after:
        return
    context = {"student_name": enr.student.full_name, "course_title": enr.title,
               "update_item": item, "before_value": before, "after_value": after,
               "remarks": (remarks or "課程紀錄已更新。請核對最新課程安排。 ").strip()}
    message = (f"【Zomate Fitness】課程資料更新通知\n學生：{context['student_name']}\n"
               f"課程：{enr.title}\n更新項目：{item}\n更新前：{before}\n更新後：{after}\n"
               f"備註：{context['remarks']}")
    log_whatsapp(db, enr.student, enr.student.phone, message,
                 template_key="student_course_updated", template_context=context)
    db.commit()


def _course_counts_notification_value(counts: dict) -> str:
    """[F005][S003] Show total, attended and remaining credits together after correction."""
    return (f"總堂數 {format_lesson_credits(counts['total_lessons'])} 堂，"
            f"已上 {format_lesson_credits(counts['attended_lessons'])} 堂，"
            f"剩餘 {format_lesson_credits(counts['remaining_lessons'])} 堂")


def _course_lesson_counts(db: Session, enr: CourseEnrollment) -> dict:
    """[F004][S002] Display paper imports plus duration-aware redemption without double debit."""
    prior = (legacy_package_facts(db, enr)["prior"]
             if course_payment_state(enr).get("legacy_category") else 0)
    redeemed = course_redeemed_credits(db, enr)
    return {"ok": True, "course_id": enr.id, "student_id": enr.student_id,
            "legacy_prior_lessons": prior, "redeemed_lessons": redeemed,
            "total_lessons": prior + enr.total_lessons, "attended_lessons": prior + redeemed,
            "remaining_lessons": enr.total_lessons - redeemed,
            "lesson_balance": _lesson_balance_sum(db, enr.student_id)}


def _record_payment_confirmation_attendance(db: Session, enr: CourseEnrollment, credits: float, user: AppUser) -> None:
    """[F004][S002] Record paid first lessons on booked dates; debit only newly attended slots."""
    from .enrollment_schedule import confirmed_lesson_slots

    student = db.query(Student).filter(Student.id == enr.student_id).with_for_update().one()
    db.query(CourseEnrollment).filter(CourseEnrollment.id == enr.id).with_for_update().one()
    group = duo_group_for_legacy_category(db, enr.legacy_category_enrollment_id)
    member_ids = duo_member_student_ids(group) if group else [student.id]
    existing = {day for (day,) in db.query(Attendance.session_calendar_date).filter(Attendance.course_id == enr.id).all()}
    selected = []
    total = 0.0
    for start, end, original in sorted(confirmed_lesson_slots(db, enr)):
        if total >= credits - 1e-9:
            break
        if start.date() > now_hk().date():
            break
        total += interval_credit_hours(start, end)
        selected.append((start, end, original))
    if abs(total - credits) > 1e-9:
        raise HTTPException(status_code=400, detail="扣首堂數必須符合已上課預約時長及日期；請核對排程，未上課請填 0，之後正常簽到。")
    # [F003][S003] A prior QR check-in already paid for the shared slot; never debit it again.
    missing = [(start, end, original) for start, end, original in selected
               if start.date() not in existing and original not in existing]
    debit = sum(interval_credit_hours(start, end) for start, end, _original in missing)
    if debit > _lesson_balance_sum(db, student.id) + 1e-9 or course_redeemed_credits(db, enr) + debit > enr.total_lessons + 1e-9:
        raise HTTPException(status_code=400, detail="剩餘堂數不足以扣除首堂。")
    for start, _end, _original in missing:
        for sid in member_ids:
            db.add(Attendance(student_id=sid, course_id=enr.id, coach_id=enr.coach_id,
                branch_id=enr.branch_id, session_calendar_date=start.date(),
                attended_at=start.replace(tzinfo=HK).astimezone(timezone.utc).replace(tzinfo=None),
                remarks="payment_confirmation_attendance"))
    if debit:
        apply_lesson_ledger_delta(db, student, -debit, "payment_confirmation_attendance",
            enrollment_id=enr.legacy_category_enrollment_id, created_by_role=user.role.lower())
    db.add(AuditLog(action="payment_confirmation_attendance", student_id=student.id, course_id=enr.id,
        detail=json.dumps({"credits_requested": credits, "credits_debited": debit,
            "session_dates": [start.date().isoformat() for start, _end, _original in selected],
            "edited_by": user.username}, ensure_ascii=False)))
    db.flush()


def _set_course_attended_lessons(db: Session, enr: CourseEnrollment, attended: float, user: AppUser, reason: str | None = None) -> dict:
    """[F004][S002] Set internal redeemed credits (excluding paper prior); preserve real check-ins."""
    student = db.query(Student).filter(Student.id == enr.student_id).with_for_update().one()
    marker = "admin_course_count_adjustment"
    adjustments = db.query(Attendance).filter(Attendance.course_id == enr.id, Attendance.remarks == marker).all()
    current = course_redeemed_credits(db, enr)
    immutable = current - len(adjustments)
    if attended < immutable or attended > enr.total_lessons:
        raise HTTPException(status_code=400, detail="已上堂數不可少於實際簽到堂數，亦不可超過套餐總堂數。")
    delta = attended - current
    if delta > 0 and delta > _lesson_balance_sum(db, student.id) - student_scheduled_unredeemed_credits(db, student.id) + 1e-9:
        raise HTTPException(status_code=400, detail="扣堂後餘額不足以支付已排課堂。")
    if not float(delta).is_integer():
        raise HTTPException(status_code=400, detail="此課程包含半堂記錄，請保留實際簽到堂數。")
    if delta > 0:
        # [F004][S002] Synthetic rows must never inherit a rescheduled slot's fractional duration.
        from .enrollment_schedule import confirmed_lesson_slots

        base = min(enr.scheduled_start.date(), now_hk().date()) - timedelta(days=1)
        existing_days = {r[0] for r in db.query(Attendance.session_calendar_date).filter(Attendance.course_id == enr.id).all()}
        for start, _end, original in confirmed_lesson_slots(db, enr):
            existing_days.update((start.date(), original))
        for _ in range(int(delta)):
            while base in existing_days:
                base -= timedelta(days=1)
            db.add(Attendance(student_id=student.id, course_id=enr.id, coach_id=enr.coach_id,
                branch_id=enr.branch_id, session_calendar_date=base,
                attended_at=datetime.combine(base, time(12)), remarks=marker))
            existing_days.add(base)
            base -= timedelta(days=1)
    elif delta < 0:
        for entry in adjustments[:int(-delta)]:
            db.delete(entry)
    if delta:
        apply_lesson_ledger_delta(db, student, -delta, marker,
            enrollment_id=enr.legacy_category_enrollment_id, created_by_role=user.role.lower())
        db.add(AuditLog(action="course_lesson_counts_edit", student_id=student.id, course_id=enr.id,
            detail=json.dumps({"before": current, "after": attended, "delta": delta,
                               "edited_by": user.username, "reason": reason}, ensure_ascii=False)))
    db.flush()
    return _course_lesson_counts(db, enr)


@app.get("/api/admin/courses/{course_id}/lesson-counts")
def admin_get_course_lesson_counts(course_id: int,
    db: Session = Depends(get_db), user: AppUser = Depends(require_admin_or_clerk)) -> dict:
    """[F004][S002] Authoritative displayed counts, including paper prior and fractional credits."""
    enr = db.get(CourseEnrollment, course_id)
    if not enr or _is_deleted(db, "course_enrollments", course_id) or _is_deleted(db, "students", enr.student_id):
        raise HTTPException(status_code=404, detail="Course not found.")
    return _course_lesson_counts(db, enr)


@app.patch("/api/admin/courses/{course_id}/lesson-counts")
def admin_course_lesson_counts(course_id: int, payload: "CourseLessonCountsUpdate",
    db: Session = Depends(get_db), user: AppUser = Depends(require_master_admin)) -> dict:
    """[F004][S002] Convert displayed attended to internal redeemed credits before audited correction."""
    enr = db.query(CourseEnrollment).filter(CourseEnrollment.id == course_id).with_for_update().first()
    if not enr or _is_deleted(db, "course_enrollments", course_id) or _is_deleted(db, "students", enr.student_id):
        raise HTTPException(status_code=404, detail="Course not found.")
    prior = (_category_prior_lessons_imported(db, enr.student_id, int(enr.legacy_category_enrollment_id or 0))
             if course_payment_state(enr).get("legacy_category") else 0)
    before_notification = _course_counts_notification_value(_course_lesson_counts(db, enr))
    # [F004][S002] Paper imports are editable facts, not immutable physical check-ins.
    # Lowering their count refunds only the import difference and expands remaining shell capacity.
    if prior and payload.attended_lessons < prior + course_redeemed_credits(db, enr):
        redeemed = course_redeemed_credits(db, enr)
        adjustments = db.query(Attendance).filter(Attendance.course_id == enr.id,
            Attendance.remarks == "admin_course_count_adjustment").count()
        immutable = redeemed - adjustments
        if payload.attended_lessons < immutable:
            raise HTTPException(status_code=400, detail="已上堂數不可少於實際簽到堂數。")
        if payload.attended_lessons < prior + immutable:
            new_prior = payload.attended_lessons - immutable
            if not float(new_prior).is_integer():
                raise HTTPException(status_code=400, detail="舊帳已上堂數須為整數，請保留實際簽到時長。")
            category = db.get(CategoryEnrollment, enr.legacy_category_enrollment_id)
            student = db.query(Student).filter(Student.id == enr.student_id).with_for_update().one()
            if payload.total_lessons is not None and payload.total_lessons < payload.attended_lessons:
                raise HTTPException(status_code=400, detail="總堂數不可少於已上堂數。")
            _apply_category_prior_lessons(db, student, category, int(new_prior), user.role.lower())
            enr.total_lessons += prior - int(new_prior)
            db.add(AuditLog(action="course_imported_prior_edit", student_id=student.id, course_id=enr.id,
                detail=json.dumps({"before": prior, "after": int(new_prior), "edited_by": user.username,
                    "reason": payload.reason}, ensure_ascii=False)))
            prior = int(new_prior)
            db.flush()
    # [F004][S002] A capacity correction changes balance once; imported prior stays outside the shell.
    new_total = getattr(payload, "total_lessons", None)
    if new_total is not None:
        if new_total < payload.attended_lessons or new_total <= prior:
            raise HTTPException(status_code=400, detail="總堂數不可少於已上堂數，亦須大於舊帳已上堂數。")
        old_total = enr.total_lessons
        new_internal = new_total - prior
        delta = new_internal - old_total
        if delta:
            student = db.query(Student).filter(Student.id == enr.student_id).with_for_update().one()
            balance = _lesson_balance_sum(db, student.id)
            if balance + delta < student_scheduled_unredeemed_credits(db, student.id):
                raise HTTPException(status_code=400, detail="總堂數調整後不足以支付已排課堂。")
            enr.total_lessons = new_internal
            if enr.legacy_category_enrollment_id:
                category = db.get(CategoryEnrollment, enr.legacy_category_enrollment_id)
                category.total_lessons += delta
            apply_lesson_ledger_delta(db, student, delta, "master_course_total_adjustment",
                enrollment_id=enr.legacy_category_enrollment_id, created_by_role=user.role.lower())
            db.add(AuditLog(action="course_total_lessons_edit", student_id=student.id, course_id=enr.id,
                detail=json.dumps({"before": old_total + prior, "after": new_total, "edited_by": user.username,
                                   "reason": payload.reason}, ensure_ascii=False)))
    result = _set_course_attended_lessons(db, enr, payload.attended_lessons - prior, user, payload.reason)
    db.commit()
    _notify_student_course_updated(db, enr, "課程堂數及出席紀錄", before_notification,
        _course_counts_notification_value(result), payload.reason)
    return result


@app.patch("/api/admin/courses/{course_id}/attendance/{attendance_id}/date")
def master_course_attendance_date(course_id: int, attendance_id: int, payload: "CourseAttendanceDateUpdate",
    db: Session = Depends(get_db), user: AppUser = Depends(require_master_admin)) -> dict:
    """[F003][S005] Correct a manual attendance date without changing credited lessons."""
    enr = db.query(CourseEnrollment).filter(CourseEnrollment.id == course_id).with_for_update().first()
    if not enr or _is_deleted(db, "course_enrollments", course_id) or _is_deleted(db, "students", enr.student_id):
        raise HTTPException(status_code=404, detail="Course not found.")
    row = db.query(Attendance).filter(Attendance.id == attendance_id, Attendance.course_id == course_id,
        Attendance.student_id == enr.student_id).with_for_update().first()
    if not row or row.remarks != "admin_course_count_adjustment":
        raise HTTPException(status_code=400, detail="只可修正 Master 補登的簽到日期。")
    if payload.session_date > now_hk().date():
        raise HTTPException(status_code=400, detail="簽到日期不可在將來。")
    if db.query(Attendance).filter(Attendance.course_id == course_id, Attendance.id != row.id,
        Attendance.session_calendar_date == payload.session_date).first():
        raise HTTPException(status_code=409, detail="此課程當日已有簽到紀錄。")
    before = row.session_calendar_date
    before_credits = course_redeemed_credits(db, enr)
    row.session_calendar_date = payload.session_date
    row.attended_at = datetime.combine(payload.session_date, time(4))
    db.flush()
    if course_redeemed_credits(db, enr) != before_credits:
        db.rollback()
        raise HTTPException(status_code=400, detail="此日期排課時長不同，請先核對堂數，不能只移動日期。")
    db.add(AuditLog(action="course_attendance_date_edit", student_id=enr.student_id, course_id=enr.id,
        detail=json.dumps({"attendance_id": row.id, "before": before.isoformat(),
            "after": payload.session_date.isoformat(), "reason": payload.reason, "edited_by": user.username}, ensure_ascii=False)))
    db.commit()
    _notify_student_course_updated(db, enr, "出席日期", before.isoformat(),
        payload.session_date.isoformat(), payload.reason)
    return {"ok": True}


@app.patch("/api/admin/courses/{course_id}/installment-paid")
def admin_course_mark_installment_paid(
    course_id: int,
    payload: CourseInstallmentMarkPaid,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> dict:
    """[F002][S002]
    Feature: Course Entry & Automation
    Step: Unlock scheduled-package installment PIN after staff confirms payment
    Logic: Confirm scoped funds under a row lock, issue the eligible PIN, then notify both parties once.
    """
    if _is_deleted(db, "course_enrollments", course_id):
        raise HTTPException(status_code=404, detail="Course not found.")
    enr = (
        db.query(CourseEnrollment)
        .filter(
            CourseEnrollment.id == course_id,
            CourseEnrollment.student_id == payload.student_id,
        )
        .with_for_update()
        .first()
    )
    if not enr:
        raise HTTPException(status_code=404, detail="Enrollment not found.")
    # [F004][S002] Old package course card confirms the linked category period (WhatsApp + PIN).
    legacy_cat_id = getattr(enr, "legacy_category_enrollment_id", None)
    if legacy_cat_id and not getattr(enr, "segment_pins_json", None) and course_payment_state(enr).get("legacy_category"):
        plan = _active_installment_plan_for_category(db, int(legacy_cat_id))
        if plan is None:
            raise HTTPException(status_code=404, detail="舊 package 分期計劃不存在。")
        confirmed = admin_confirm_category_installment(
            plan_id=plan.id,
            installment_no=payload.installment_no,
            payload=CategoryInstallmentConfirm(deduct_lessons=payload.deduct_lessons),
            db=db,
            user=user,
        )
        full = (
            db.query(CourseEnrollment)
            .options(*_enrollment_load_options())
            .filter(CourseEnrollment.id == course_id)
            .first()
        )
        if full is None or _is_deleted(db, "course_enrollments", full.id):
            raise HTTPException(status_code=404, detail="Course not found.")
        out = enrollment_to_out(full)
        payload_out = out.model_dump() if hasattr(out, "model_dump") else out.dict()
        if isinstance(confirmed, dict) and confirmed.get("whatsapp"):
            payload_out["whatsapp"] = confirmed["whatsapp"]
        return payload_out
    raw = getattr(enr, "segment_pins_json", None)
    if not raw:
        # [F004][S002] The same confirmation action also supports a one-payment course.
        raw = json.dumps([{"installment_no": 1, "lesson_from": 1, "lesson_to": enr.total_lessons,
                           "pin": enr.checkin_pin, "paid": False}])
    try:
        rows = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500, detail="Corrupt installment segment payload.") from exc
    if not isinstance(rows, list):
        raise HTTPException(status_code=500, detail="Invalid installment segment payload.")
    row = next((r for r in rows if isinstance(r, dict) and int(r.get("installment_no") or 0) == payload.installment_no), None)
    if row is None:
        raise HTTPException(status_code=404, detail="Installment segment not found for this enrollment.")
    # [F004][S002] Confirm the scoped payment once; repeated clicks neither rotate PIN nor resend.
    state = course_payment_state(enr)
    existing = (state.get("payments") or {}).get(f"installment:{payload.installment_no}")
    if len(rows) == 1:
        existing = existing or (state.get("payments") or {}).get("full")
    pending = (state.setdefault("pending_payments", {}).get(str(payload.installment_no))
               or state["pending_payments"].get("full")
               or state["pending_payments"].get("unassigned", {}))
    # [F004][S002] New reg-course packages also link a category plan; coach may upload there.
    linked_pay = None
    if legacy_cat_id:
        sibling_ids = db.query(CourseEnrollment.id).filter(
            CourseEnrollment.legacy_category_enrollment_id == legacy_cat_id,
            ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids())).all()
        linked_pay = (db.query(InstallmentPayment).join(InstallmentPlan)
            .filter(InstallmentPlan.enrollment_id == legacy_cat_id, InstallmentPlan.status == "active",
                    InstallmentPayment.installment_no == payload.installment_no)
            .with_for_update().first())
        if len(sibling_ids) != 1:
            linked_pay = None
        if not pending.get("receipt_id") and linked_pay and linked_pay.proof_receipt_id and linked_pay.paid_at is None:
            pending = {"receipt_id": linked_pay.proof_receipt_id, "amount": float(linked_pay.amount or 0)}
    if (existing or (state.get("fully_paid") and row.get("paid"))) and not pending:
        out = enrollment_to_out(enr)
        return out.model_dump() if hasattr(out, "model_dump") else out.dict()
    # [F004][S002] Admin 「唔需要上傳文件」 tick also authorizes confirmation without an uploaded proof.
    no_document_required = payload.installment_no in _course_no_upload_nos(enr) or bool(linked_pay and linked_pay.no_document_required)
    # [F004][S002] Checkout proof may live on the explicitly linked renewal rather than pending JSON.
    receipt_id = pending.get("receipt_id")
    if receipt_id is None and payload.installment_no == 1 and state.get("renewal_id"):
        renewal = db.get(RenewalRecord, state["renewal_id"])
        if renewal and renewal.student_id == enr.student_id and not _is_deleted(db, "renewal_records", renewal.id):
            receipt_id = renewal.receipt_id
            if receipt_id:
                pending = {**pending, "receipt_id": receipt_id,
                           "amount": pending.get("amount") if pending.get("amount") is not None else float(renewal.amount or 0)}
    receipt = db.get(Receipt, receipt_id) if receipt_id else None
    valid_proof = receipt is not None and receipt.student_id == enr.student_id and not _is_deleted(db, "receipts", receipt.id)
    if not valid_proof and not no_document_required:
        raise HTTPException(status_code=400, detail="請先上載此期付款記錄，Admin 才可確認。")
    # [F004][S002] One proof funds one payment key; replay and scoped full payments keep their key.
    if valid_proof:
        payment_key = "full" if pending.get("full_payment") or len(rows) == 1 else f"installment:{payload.installment_no}"
        if any(key != payment_key and isinstance(payment, dict) and payment.get("receipt_id") == receipt.id
               for key, payment in (state.get("payments") or {}).items()):
            raise HTTPException(status_code=409, detail="此收據已確認於另一付款期數，請核對付款記錄。")
        for other in db.query(CourseEnrollment).filter(CourseEnrollment.student_id == enr.student_id, CourseEnrollment.id != enr.id).all():
            other_payments = course_payment_state(other).get("payments") or {}
            if any(p.get("receipt_id") == receipt.id for p in other_payments.values() if isinstance(p, dict)):
                raise HTTPException(status_code=409, detail="此收據已確認於另一 Course，請核對付款記錄。")
    if not valid_proof:
        pending = {**pending, "receipt_id": None}
    amount = (pending or {}).get("amount")
    if amount is None and valid_proof:
        amount = float(receipt.amount) if receipt.amount is not None else None
    if amount is None:
        amount = row.get("amount_hkd")
    if amount is None and linked_pay is not None:
        amount = float(linked_pay.amount or 0)
    if (amount is None or float(amount) <= 0) and not no_document_required:
        raise HTTPException(status_code=400, detail="請先上傳有金額的付款收據或設定本期金額。")
    if amount is None:
        amount = 0
    state["pending_payments"].pop(str(payload.installment_no), None)
    if pending is state["pending_payments"].get("unassigned"):
        state["pending_payments"].pop("unassigned", None)
    if pending.get("full_payment"):
        state["pending_payments"].pop("full", None)
    # [F004][S002] An explicitly scoped full payment consumes all pending evidence it supersedes.
    if pending.get("full_payment"):
        state["pending_payments"] = {}
    for segment in rows:
        if int(segment.get("installment_no", 0)) > 1 and not segment.get("paid") and (segment is row or pending.get("full_payment")):
            segment["pin"] = ""  # [F003][S002] Do not expose a legacy pre-issued code as a newly approved PIN.
    if len(rows) == 1:
        row["amount_hkd"] = state.get("total_amount") or amount
    enr.payment_state_json = json.dumps(state, ensure_ascii=False)
    enr.segment_pins_json = json.dumps(rows, ensure_ascii=False)
    record_course_payment(enr, amount=amount, installment_no=payload.installment_no,
                          full_payment=bool(pending.get("full_payment")) or len(rows) == 1, receipt_id=pending.get("receipt_id"))
    _issue_confirmed_course_pins(db, enr)
    if linked_pay is not None:
        paid_segments = json.loads(enr.segment_pins_json or "[]")
        period_paid = any(int(s.get("installment_no", 0)) == payload.installment_no and s.get("paid") for s in paid_segments)
        if period_paid:
            linked_pay.status = "paid"
            linked_pay.paid_at = datetime.utcnow()
    # [F004][S002] Confirmation and optional debit commit together; paid replays return above.
    if payload.deduct_lessons and "confirmation_lesson_debit_applied" not in state:
        require_master_admin(user)
        if payload.installment_no != 1:
            raise HTTPException(status_code=400, detail="只可在首期確認時扣除首 N 堂。")
        _record_payment_confirmation_attendance(db, enr, payload.deduct_lessons, user)
        saved_state = course_payment_state(enr)
        saved_state["confirmation_lesson_debit_applied"] = payload.deduct_lessons
        enr.payment_state_json = json.dumps(saved_state, ensure_ascii=False)
    if payload.installment_no == 1:
        saved_state = course_payment_state(enr)
        saved_state.setdefault("confirmation_lesson_debit_applied", 0)
        enr.payment_state_json = json.dumps(saved_state, ensure_ascii=False)
    record_activity(db, enr.student, "admin_confirm_installment_payment", enr.id)
    db.commit()
    whatsapp = send_payment_whatsapp_notifications(
        db, log_whatsapp, student=enr.student, course_enrollment_id=enr.id,
        installment_no=payload.installment_no, receipt_confirmed=None, notify_coach=True,
    )
    db.commit()
    full = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == course_id)
        .first()
    )
    if full is None or _is_deleted(db, "course_enrollments", full.id):
        raise HTTPException(status_code=404, detail="Course not found.")
    out = enrollment_to_out(full)
    payload_out = out.model_dump() if hasattr(out, "model_dump") else out.dict()
    payload_out["whatsapp"] = whatsapp
    return payload_out


@app.patch("/api/admin/courses/{course_id}/installment-no-upload", response_model=CourseOut)
def admin_course_set_installment_no_upload(
    course_id: int,
    payload: CourseInstallmentNoUpload,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> CourseOut:
    """[F004][S002]
    Feature: Admin Reports & Financials
    Step: Admin ticks 「唔需要上傳文件」 for one installment period
    Logic: Persist the per-period flag (JSON column) so Admin 確認付款 no longer demands an uploaded receipt.
    """
    if _is_deleted(db, "course_enrollments", course_id):
        raise HTTPException(status_code=404, detail="Course not found.")
    enr = (
        db.query(CourseEnrollment)
        .filter(
            CourseEnrollment.id == course_id,
            CourseEnrollment.student_id == payload.student_id,
        )
        .with_for_update()
        .first()
    )
    if not enr:
        raise HTTPException(status_code=404, detail="Enrollment not found.")
    # [F004][S002] Old package shells store the tick on the category installment row.
    legacy_cat_id = getattr(enr, "legacy_category_enrollment_id", None)
    if legacy_cat_id and not getattr(enr, "segment_pins_json", None):
        plan = _active_installment_plan_for_category(db, int(legacy_cat_id))
        if plan is None:
            raise HTTPException(status_code=404, detail="舊 package 分期計劃不存在。")
        admin_set_category_installment_no_document(
            plan_id=plan.id,
            installment_no=payload.installment_no,
            payload=CategoryInstallmentNoDocument(no_document_required=bool(payload.no_upload)),
            db=db,
            user=user,
        )
        full = (
            db.query(CourseEnrollment)
            .options(*_enrollment_load_options())
            .filter(CourseEnrollment.id == course_id)
            .first()
        )
        if full is None or _is_deleted(db, "course_enrollments", full.id):
            raise HTTPException(status_code=404, detail="Course not found.")
        return enrollment_to_out(full)
    rows = parse_segment_pins_json(enr.segment_pins_json)
    # [F004][S002] Single-payment courses may have no segment JSON yet — allow period 1 tick.
    if not rows and payload.installment_no == 1:
        nos = _course_no_upload_nos(enr)
        if payload.no_upload:
            nos.add(1)
        else:
            nos.discard(1)
        _set_course_no_upload_nos(enr, nos)
        db.commit()
        full = (
            db.query(CourseEnrollment)
            .options(*_enrollment_load_options())
            .filter(CourseEnrollment.id == course_id)
            .first()
        )
        if full is None or _is_deleted(db, "course_enrollments", full.id):
            raise HTTPException(status_code=404, detail="Course not found.")
        return enrollment_to_out(full)
    segment = next((s for s in rows if s.installment_no == payload.installment_no), None)
    if segment is None:
        raise HTTPException(status_code=404, detail="Installment segment not found for this enrollment.")
    if segment.paid:
        raise HTTPException(status_code=400, detail="此期已確認付款，毋須再更改。")
    nos = _course_no_upload_nos(enr)
    if payload.no_upload:
        nos.add(payload.installment_no)
    else:
        nos.discard(payload.installment_no)
    _set_course_no_upload_nos(enr, nos)
    db.commit()
    full = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == course_id)
        .first()
    )
    if full is None or _is_deleted(db, "course_enrollments", full.id):
        raise HTTPException(status_code=404, detail="Course not found.")
    return enrollment_to_out(full)


@app.patch("/api/admin/courses/{course_id}/installment-reminder", response_model=CourseOut)
def admin_course_update_installment_reminder(
    course_id: int,
    payload: CourseInstallmentReminderUpdate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin_or_clerk),
) -> CourseOut:
    """[F003][S003] Adjust scheduled-package WhatsApp reminder lesson without changing payment state."""
    if _is_deleted(db, "course_enrollments", course_id):
        raise HTTPException(status_code=404, detail="Course not found.")
    enr = (
        db.query(CourseEnrollment)
        .filter(
            CourseEnrollment.id == course_id,
            CourseEnrollment.student_id == payload.student_id,
        )
        .first()
    )
    if not enr:
        raise HTTPException(status_code=404, detail="Enrollment not found.")
    raw = getattr(enr, "segment_pins_json", None)
    if not raw:
        raise HTTPException(status_code=400, detail="This enrollment has no installment PIN segments.")
    try:
        rows = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500, detail="Corrupt installment segment payload.") from exc
    if not isinstance(rows, list):
        raise HTTPException(status_code=500, detail="Invalid installment segment payload.")
    touched = False
    for row in rows:
        if not isinstance(row, dict) or int(row.get("installment_no") or 0) != payload.installment_no:
            continue
        lesson_from = int(row.get("lesson_from") or 1)
        lesson_to = int(row.get("lesson_to") or enr.total_lessons or lesson_from)
        if not lesson_from <= payload.reminder_lesson <= lesson_to:
            raise HTTPException(status_code=400, detail="Reminder lesson must stay inside this installment lesson range.")
        row["reminder_lesson"] = payload.reminder_lesson
        touched = True
        break
    if not touched:
        raise HTTPException(status_code=404, detail="Installment segment not found for this enrollment.")
    enr.segment_pins_json = json.dumps(rows, ensure_ascii=False)
    db.commit()
    full = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == course_id)
        .first()
    )
    if full is None or _is_deleted(db, "course_enrollments", full.id):
        raise HTTPException(status_code=404, detail="Course not found.")
    return enrollment_to_out(full)


@app.patch("/api/admin/courses/{course_id}/assign-coach", response_model=CourseOut)
def admin_assign_course_coach(
    course_id: int,
    payload: CourseAssignCoach,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> CourseOut:
    # [F009][S003]
    # Feature: Scheduled course & enrollment PINs
    # Step: Admin-only reassign enrollment ``coach_id`` (轉教練).
    enr = db.query(CourseEnrollment).filter(CourseEnrollment.id == course_id).first()
    if not enr or _is_deleted(db, "course_enrollments", enr.id):
        raise HTTPException(status_code=404, detail="Course not found.")
    coach = db.query(Coach).filter(
        Coach.id == payload.coach_id,
        ~Coach.id.in_(select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")),
    ).first()
    if not coach:
        raise HTTPException(status_code=400, detail="Invalid coach_id.")
    previous_coach = db.get(Coach, enr.coach_id) if enr.coach_id else None
    before_name = previous_coach.full_name if previous_coach else "未安排"
    changed = enr.coach_id != payload.coach_id
    enr.coach_id = payload.coach_id
    enr.coach_time_confirmed = False
    db.commit()
    if changed:
        _notify_student_course_updated(db, enr, "負責教練", before_name, coach.full_name,
            "教練已更新，上課安排待教練確認。請核對最新課程安排。")
    full = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == course_id)
        .first()
    )
    assert full is not None
    return enrollment_to_out(full)


@app.patch("/api/admin/courses/{course_id}/assign-branch", response_model=CourseOut)
def admin_assign_course_branch(
    course_id: int,
    payload: CourseAssignBranch,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_admin),
) -> CourseOut:
    """[F009][S004] Admin-only: change which branch (分店) an opened package belongs to."""
    enr = db.query(CourseEnrollment).filter(CourseEnrollment.id == course_id).first()
    if not enr or _is_deleted(db, "course_enrollments", enr.id):
        raise HTTPException(status_code=404, detail="Course not found.")
    branch = db.query(Branch).filter(Branch.id == payload.branch_id).first()
    if branch is None or _is_deleted(db, "branches", branch.id) or not branch.active:
        raise HTTPException(status_code=400, detail="Invalid branch_id.")
    previous_branch = db.get(Branch, enr.branch_id) if enr.branch_id else None
    before_branch = previous_branch.name if previous_branch else "未安排"
    changed = enr.branch_id != payload.branch_id
    enr.branch_id = payload.branch_id
    db.commit()
    if changed:
        _notify_student_course_updated(db, enr, "上課分店", before_branch, branch.name)
    full = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == course_id)
        .first()
    )
    assert full is not None
    return enrollment_to_out(full)


@app.get("/api/coach/courses", response_model=list[CourseOut])
# CF09:CoachCalendarCourses — Bearer：ADMIN／CLERK／COACH；COACH 僅 slug 對應之 coach_id（見 ``_coach_user_may_access_coach_row``）。
def coach_list_courses(
    coach_id: int,
    day: date | None = None,
    from_date: date | None = None,
    to_date: date | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> list[CourseOut]:
    coach_row = db.query(Coach).filter(Coach.id == coach_id).first()
    if not coach_row or _is_deleted(db, "coaches", coach_id):
        raise HTTPException(status_code=404, detail="Coach not found.")
    if not _coach_user_may_access_coach_row(db, user, coach_row):
        raise HTTPException(status_code=403, detail="This coach schedule is not linked to your login.")
    q = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(
            CourseEnrollment.coach_id == coach_id,
            ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()),
        )
    )
    limit_n = 400 if (from_date is not None and to_date is not None or day is not None) else 200
    rows_raw = q.order_by(CourseEnrollment.scheduled_start.asc()).limit(800).all()
    if day:
        rows = [e for e in rows_raw if day in get_lesson_dates_for_enrollment(e)][:limit_n]
    elif from_date is not None and to_date is not None:
        if to_date < from_date:
            raise HTTPException(status_code=400, detail="to_date must be >= from_date.")
        picked: list[CourseEnrollment] = []
        for enr in rows_raw:
            for ld in get_lesson_dates_for_enrollment(enr):
                if from_date <= ld <= to_date:
                    picked.append(enr)
                    break
        rows = picked[:limit_n]
    else:
        rows = rows_raw[:limit_n]
    return [enrollment_to_out(e) for e in rows]


@app.get("/api/coach/schedule", response_model=list[CourseOut])
def coach_list_schedule_alias(
    coach_id: int,
    day: date | None = None,
    from_date: date | None = None,
    to_date: date | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> list[CourseOut]:
    """[F003][S002] Alias for GET /api/coach/courses — coach-isolated calendar refresh."""
    return coach_list_courses(
        coach_id=coach_id,
        day=day,
        from_date=from_date,
        to_date=to_date,
        db=db,
        user=user,
    )


def _coach_enrollments_for_sessions(
    db: Session,
    coach_id: int,
    *,
    day: date | None = None,
    from_date: date | None = None,
    to_date: date | None = None,
) -> list[CourseEnrollment]:
    """[F008][S002] Load enrollments that have sessions in the requested window."""
    deleted_e = _deleted_course_enrollment_ids()
    deleted_s = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    query = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(
            CourseEnrollment.coach_id == coach_id,
            ~CourseEnrollment.id.in_(deleted_e),
            ~CourseEnrollment.student_id.in_(deleted_s),
        )
    )
    # [F008][S002] Filter before LIMIT without losing lessons moved into the requested window.
    window_start, window_end = day or from_date, day or to_date
    if window_start is not None and window_end is not None:
        if window_end < window_start:
            raise HTTPException(status_code=400, detail="to_date must be >= from_date.")
        lower = datetime.combine(window_start, datetime.min.time())
        upper = datetime.combine(window_end + timedelta(days=1), datetime.min.time())
        moved_ids = select(CourseSessionOverride.enrollment_id).where(
            CourseSessionOverride.action.in_(["scheduled", "rescheduled"]),
            CourseSessionOverride.rescheduled_start >= lower,
            CourseSessionOverride.rescheduled_start < upper,
        )
        query = query.filter(or_(
            and_(CourseEnrollment.scheduled_start >= lower, CourseEnrollment.scheduled_start < upper),
            CourseEnrollment.id.in_(moved_ids),
        ))
    rows_raw = query.order_by(CourseEnrollment.scheduled_start.asc()).limit(800).all()
    if day:
        # [F003][S009] Keep all enrollments here: a rescheduled override may move a lesson onto ``day``.
        return rows_raw[:800]
    if from_date is not None and to_date is not None:
        if to_date < from_date:
            raise HTTPException(status_code=400, detail="to_date must be >= from_date.")
        # Filtering happens after session overrides are applied in ``build_coach_session_rows``.
        return rows_raw[:800]
    return rows_raw[:200]


def _parse_category_ids_param(raw: str | None) -> list[int] | None:
    if not raw or not str(raw).strip():
        return None
    out: list[int] = []
    for part in str(raw).split(","):
        part = part.strip()
        if not part:
            continue
        try:
            cid = int(part)
        except ValueError:
            raise HTTPException(status_code=400, detail="category_ids must be comma-separated integers.")
        if cid > 0:
            out.append(cid)
    return sorted(set(out)) if out else None


@app.get("/api/coach/sessions", response_model=list[CoachSessionOut])
def coach_list_sessions(
    coach_id: int | None = None,
    day: date | None = None,
    from_date: date | None = None,
    to_date: date | None = None,
    category_ids: str | None = Query(default=None, description="Comma-separated CourseCategory ids"),
    all_coaches: bool = Query(default=False, description="Staff: merge every coach schedule"),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> list[CoachSessionOut]:
    """[F008][S002] Coach-scoped session rows with optional course-type filter."""
    cat_filter = _parse_category_ids_param(category_ids)
    # [F008][S002] Masteracc 學生上堂：同一畫面睇晒所有教練 schedule.
    if all_coaches:
        if user.role == "COACH":
            raise HTTPException(status_code=403, detail="Coach may only access their own schedule.")
        deleted_c = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "coaches")
        coach_rows = (
            db.query(Coach)
            .filter(~Coach.id.in_(deleted_c))
            .order_by(Coach.full_name.asc())
            .all()
        )
        rows: list[dict] = []
        for coach in coach_rows:
            enrollments = _coach_enrollments_for_sessions(
                db, coach.id, day=day, from_date=from_date, to_date=to_date
            )
            rows.extend(
                build_coach_session_rows(
                    db,
                    enrollments,
                    coach_id=coach.id,
                    day=day,
                    from_date=from_date,
                    to_date=to_date,
                    category_ids=cat_filter,
                )
            )
        rows.sort(key=lambda r: (r["session_date"], r["start_time"], r.get("coach_name") or "", r["student_name"]))
        log_event("coach_sessions_list_all", coach_count=len(coach_rows), count=len(rows))
        return [CoachSessionOut.model_validate(r) for r in rows]

    cid = _resolve_coach_id_param(db, user, coach_id)
    enrollments = _coach_enrollments_for_sessions(
        db, cid, day=day, from_date=from_date, to_date=to_date
    )
    rows = build_coach_session_rows(
        db,
        enrollments,
        coach_id=cid,
        day=day,
        from_date=from_date,
        to_date=to_date,
        category_ids=cat_filter,
    )
    # [F002][S003] COACH must not see student check-in PINs (student / admin only).
    if user.role == "COACH":
        for r in rows:
            r["checkin_pin"] = ""
    log_event("coach_sessions_list", coach_id=cid, count=len(rows))
    return [CoachSessionOut.model_validate(r) for r in rows]


@app.get("/api/coach/sessions/export.xlsx")
def coach_export_sessions_xlsx(
    coach_id: int | None = None,
    day: date | None = None,
    from_date: date | None = None,
    to_date: date | None = None,
    category_ids: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> PlainTextResponse:
    """[F008][S003] Excel-compatible CSV export of filtered coach sessions."""
    cid = _resolve_coach_id_param(db, user, coach_id)
    cat_filter = _parse_category_ids_param(category_ids)
    enrollments = _coach_enrollments_for_sessions(
        db, cid, day=day, from_date=from_date, to_date=to_date
    )
    rows = build_coach_session_rows(
        db,
        enrollments,
        coach_id=cid,
        day=day,
        from_date=from_date,
        to_date=to_date,
        category_ids=cat_filter,
    )
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(
        [
            "學生姓名",
            "電話",
            "課程類型",
            "上堂日期",
            "開始時間",
            "結束時間",
            "分店",
            "課堂PIN",
            "確認狀態",
            "簽到狀態",
            "課程名稱",
        ]
    )
    hide_pin = user.role == "COACH"
    for r in rows:
        w.writerow(
            [
                r["student_name"],
                r["student_phone"],
                r["category_name"],
                r["session_date"],
                r["start_time"],
                r["end_time"],
                r["branch_name"],
                "" if hide_pin else r["checkin_pin"],
                "已確認" if r["coach_time_confirmed"] else "待確認",
                r["attendance_status"],
                r["course_title"],
            ]
        )
    log_event("coach_sessions_export", coach_id=cid, count=len(rows))
    return PlainTextResponse(
        excel_csv_text(buf.getvalue()),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="coach-sessions.csv"'},
    )


def _parse_month_param(month: str | None) -> tuple[str, date, date]:
    """[F008][S004] Parse yyyy-MM → (month, from_date, to_date); default = current HK month."""
    from calendar import monthrange

    raw = (month or "").strip()
    if not raw:
        today = now_hk().date()
        raw = f"{today.year:04d}-{today.month:02d}"
    try:
        year_s, month_s = raw.split("-", 1)
        year_i = int(year_s)
        month_i = int(month_s)
        if month_i < 1 or month_i > 12:
            raise ValueError("month out of range")
        last_day = monthrange(year_i, month_i)[1]
        from_d = date(year_i, month_i, 1)
        to_d = date(year_i, month_i, last_day)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="month must be yyyy-MM.") from exc
    return f"{year_i:04d}-{month_i:02d}", from_d, to_d


@app.get("/api/coach/attendance-report", response_model=CoachAttendanceReportOut)
def coach_attendance_report(
    month: str | None = Query(default=None, description="yyyy-MM; default current month"),
    coach_id: int | None = None,
    category_ids: str | None = Query(default=None, description="Comma-separated CourseCategory ids"),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CoachAttendanceReportOut:
    """[F008][S004] Monthly dashboard: Course Type | Students | 上堂日期."""
    cid = _resolve_coach_id_param(db, user, coach_id)
    month_key, from_d, to_d = _parse_month_param(month)
    cat_filter = _parse_category_ids_param(category_ids)
    enrollments = _coach_enrollments_for_sessions(db, cid, from_date=from_d, to_date=to_d)
    session_rows = build_coach_session_rows(
        db,
        enrollments,
        coach_id=cid,
        from_date=from_d,
        to_date=to_d,
        category_ids=cat_filter,
    )
    report_rows = build_coach_attendance_report_rows(session_rows)
    log_event("coach_attendance_report", coach_id=cid, month=month_key, count=len(report_rows))
    return CoachAttendanceReportOut(
        month=month_key,
        from_date=from_d,
        to_date=to_d,
        rows=[CoachAttendanceReportRowOut.model_validate(r) for r in report_rows],
    )


def _parse_branch_filter(branch: str | None) -> set[str] | None:
    raw = (branch or "").strip()
    if not raw or raw.lower() in {"all", "*"}:
        return None
    names = {part.strip().lower() for part in raw.split(",") if part.strip()}
    return names or None


@app.get("/api/coach/attendance-ledger", response_model=CoachAttendanceLedgerOut)
def coach_attendance_ledger(
    month: str | None = Query(default=None, description="yyyy-MM; default current month"),
    coach_id: int | None = None,
    branch: str | None = Query(default=None, description="Branch name filter: All or comma-separated"),
    branch_id: str | None = Query(default=None, description="Comma-separated branch ids"),
    category_ids: str | None = Query(default=None, description="Comma-separated CourseCategory ids"),
    sort_by: str = Query(default="date", description="branch|coach|date|check_in|status"),
    order: str = Query(default="asc", description="asc|desc"),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CoachAttendanceLedgerOut:
    """[F008][S005] Session-level coach attendance ledger with branch column and sorting."""
    cid = _resolve_coach_id_param(db, user, coach_id)
    month_key, from_d, to_d = _parse_month_param(month)
    cat_filter = _parse_category_ids_param(category_ids)
    branch_names = _parse_branch_filter(branch)
    branch_ids: set[int] | None = None
    if branch_id:
        try:
            branch_ids = {int(x.strip()) for x in branch_id.split(",") if x.strip()}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="branch_id must be comma-separated integers.") from exc

    coach_row = db.query(Coach).filter(Coach.id == cid).first()
    if not coach_row or _is_deleted(db, "coaches", cid):
        raise HTTPException(status_code=404, detail="Coach not found.")
    login_user = _coach_login_user(db, cid)

    enrollments = _coach_enrollments_for_sessions(db, cid, from_date=from_d, to_date=to_d)
    session_rows = build_coach_session_rows(
        db,
        enrollments,
        coach_id=cid,
        from_date=from_d,
        to_date=to_d,
        category_ids=cat_filter,
    )
    ledger_rows = build_coach_attendance_ledger_rows(
        db,
        session_rows,
        coach_id=cid,
        coach_name=coach_row.full_name,
        coach_username=login_user.username if login_user else None,
    )
    # [F008][S005] 本月／累計簽到 counters and per-package lesson counts.
    month_checkins = sum(1 for r in ledger_rows if r.get("check_in_time") not in (None, "", "--:--"))
    month_lessons = len(ledger_rows)
    enr_ids = [enr.id for enr in enrollments]
    # [F008][S005] Package credits differ from the number of attendance rows.
    used_by_course = {enr.id: course_redeemed_credits(db, enr) for enr in enrollments}
    package_rows = [
        CoachAttendanceLedgerPackageOut(
            enrollment_id=enr.id,
            student_name=coach_student_name(enr.student) if enr.student else "",
            course_title=enrollment_display_title(db, enr),
            branch_name=enr.branch.name if enr.branch else None,
            total_lessons=int(enr.total_lessons or 0),
            used_lessons=used_by_course.get(enr.id, 0),
            remaining_lessons=max(0, int(enr.total_lessons or 0) - used_by_course.get(enr.id, 0)),
        )
        for enr in enrollments
    ]
    package_rows.sort(key=lambda p: (p.student_name, p.course_title))

    if branch_ids is not None:
        ledger_rows = [r for r in ledger_rows if r.get("branch_id") in branch_ids]
    if branch_names is not None:
        ledger_rows = [
            r for r in ledger_rows if str(r.get("branch_name") or "").lower() in branch_names
        ]

    ledger_rows = sort_coach_attendance_ledger_rows(
        ledger_rows, sort_by=sort_by.strip().lower() or "date", order=order
    )
    log_event(
        "coach_attendance_ledger",
        coach_id=cid,
        month=month_key,
        count=len(ledger_rows),
        sort_by=sort_by,
        order=order,
    )
    return CoachAttendanceLedgerOut(
        month=month_key,
        from_date=from_d,
        to_date=to_d,
        rows=[CoachAttendanceLedgerRowOut.model_validate(r) for r in ledger_rows],
        summary=CoachAttendanceLedgerSummaryOut(
            month_checkins=month_checkins,
            cumulative_checkins=sum(used_by_course.values()),
            month_lessons=month_lessons,
        ),
        packages=package_rows,
    )


@app.patch("/api/coach/courses/{course_id}", response_model=CourseOut)
# CF09:CoachCalendarReschedule — 與 GET 相同：Bearer ADMIN／CLERK／COACH；COACH 僅可操作 slug 綁定之 coach_id。
def coach_reschedule_course(
    course_id: int,
    coach_id: int,
    payload: CourseReschedule,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CourseOut:
    coach_row = db.query(Coach).filter(Coach.id == coach_id).first()
    if not coach_row or _is_deleted(db, "coaches", coach_id):
        raise HTTPException(status_code=404, detail="Coach not found.")
    if not _coach_user_may_access_coach_row(db, user, coach_row):
        raise HTTPException(status_code=403, detail="This coach schedule is not linked to your login.")
    enr = db.query(CourseEnrollment).filter(CourseEnrollment.id == course_id).first()
    if not enr:
        raise HTTPException(status_code=404, detail="Course not found.")
    if _is_deleted(db, "course_enrollments", enr.id):
        raise HTTPException(status_code=404, detail="Course not found.")
    if enr.coach_id != coach_id:
        raise HTTPException(status_code=403, detail="This class is not assigned to this coach.")
    day = payload.scheduled_start.date()
    _assert_coach_slot_available(
        db,
        coach_id,
        day,
        payload.scheduled_start,
        payload.scheduled_end,
        exclude_enrollment_id=enr.id,
        allow_lesson_overlap=True,
    )
    enr.scheduled_start = payload.scheduled_start
    enr.scheduled_end = payload.scheduled_end
    # [F003][S009] Reschedule notice reuses 開課 booking wording; (已更新) marks 上堂時間.
    send_schedule_booking_whatsapp(
        db,
        log_whatsapp,
        student=enr.student,
        enrollment=enr,
        coach=db.get(Coach, coach_id),
        lesson_start=payload.scheduled_start,
        lesson_updated=True,
    )
    db.commit()
    full = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == course_id)
        .first()
    )
    assert full is not None
    return enrollment_to_out(full)


def _enrollment_has_confirmed_payment(db: Session, enr: CourseEnrollment, student: Student) -> tuple[bool, str]:
    """[F003][S003] True only when a receipt (or paid renewal) exists — not merely open-package ledger."""
    # [F003][S003] Only this package's confirmed snapshot can establish payment status.
    state = course_payment_state(enr)
    if state.get("fully_paid") or (state.get("confirmed") and not enr.segment_pins_json):
        return True, "全數已付"
    if state.get("renewal_id") or state.get("pending_payments"):
        return False, "待補收據"
    return False, "待付款"


def _coach_payment_summary(
    db: Session, enr: CourseEnrollment, student: Student
) -> tuple[str, str, float | None, float | None]:
    """[F003][S003] Derive payment + installment labels for coach finance tab."""
    # [F003][S007] Paper ledger converted for scheduling was paid offline, not a new course sale.
    if course_payment_state(enr).get("legacy_category"):
        return "Paid", "全數已付", None, None
    segments = parse_segment_pins_json(enr.segment_pins_json)
    if len(segments) <= 1:
        if len(segments) == 1 and not segments[0].paid:
            return "Pending", "待付款", None, None
        confirmed, inst_label = _enrollment_has_confirmed_payment(db, enr, student)
        if confirmed:
            return "Paid", "全數已付", None, None
        return "Pending", inst_label, None, None
    paid_n = sum(1 for s in segments if s.paid)
    total_n = len(segments)
    inst = f"第{paid_n}/{total_n}期已付"
    if paid_n >= total_n:
        return "Paid", "全數已付", None, None
    if paid_n == 0:
        return "Pending", inst, None, None
    return "Pending", inst, None, None


def _next_unpaid_installment_meta(enr: CourseEnrollment) -> tuple[int | None, int | None]:
    """[F004][S002] Pick next receipt mapping target for coach/admin upload UI."""
    for seg in parse_segment_pins_json(enr.segment_pins_json):
        if not seg.paid:
            return seg.installment_no, seg.reminder_lesson
    return None, None


def _unpaid_installment_nos(enr: CourseEnrollment) -> list[int]:
    """[F004][S002] Every unpaid installment no (1–3) for coach multi-button upload UI."""
    return [seg.installment_no for seg in parse_segment_pins_json(enr.segment_pins_json) if not seg.paid]


def _coach_installment_periods(enr: CourseEnrollment) -> list[CoachInstallmentPeriodOut]:
    """[F003][S005] Lesson range per installment period — when each tranche of lessons is due."""
    return [
        CoachInstallmentPeriodOut(
            installment_no=seg.installment_no,
            lesson_from=seg.lesson_from,
            lesson_to=seg.lesson_to,
            paid=seg.paid,
            reminder_lesson=seg.reminder_lesson,
        )
        for seg in parse_segment_pins_json(enr.segment_pins_json)
    ]


def _enrollment_receipt_source(db: Session, enr: CourseEnrollment) -> RenewalRecord | None:
    """[F004][S002] Paid renewal backing a fully paid enrollment — the official receipt money source."""
    rid = course_payment_state(enr).get("renewal_id")
    if rid is None:
        return None
    try:
        renewal = db.get(RenewalRecord, int(rid))
    except (TypeError, ValueError):
        return None
    if renewal is None or renewal.amount is None or float(renewal.amount) <= 0:
        return None
    return renewal


@app.get("/api/coach/me", response_model=CoachMeOut)
def coach_me(
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CoachMeOut:
    """[F003][S001] Resolve logged-in COACH to their profile row."""
    if user.role != "COACH":
        raise HTTPException(status_code=400, detail="Only COACH role may call /api/coach/me.")
    row = _coach_row_for_user(db, user)
    if row is None:
        raise HTTPException(status_code=403, detail="Coach login is not linked to a coach profile.")
    loaded = (
        db.query(Coach)
        .options(joinedload(Coach.branch))
        .filter(Coach.id == row.id)
        .first()
    )
    assert loaded is not None
    branch_name = loaded.branch.name if loaded.branch else None
    return CoachMeOut(
        id=loaded.id,
        full_name=loaded.full_name,
        phone=loaded.phone,
        branch_id=loaded.branch_id,
        branch_name=branch_name,
    )


@app.get("/api/coach/pending-students", response_model=list[CoachPendingStudentOut])
def coach_pending_students(
    coach_id: int | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> list[CoachPendingStudentOut]:
    """[F003][S001] Enrollments assigned to this coach awaiting calendar slot."""
    cid = _resolve_coach_id_param(db, user, coach_id)
    deleted_e = _deleted_course_enrollment_ids()
    deleted_s = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    rows = (
        db.query(CourseEnrollment)
        .options(
            joinedload(CourseEnrollment.student),
            joinedload(CourseEnrollment.branch),
        )
        .filter(
            CourseEnrollment.coach_id == cid,
            CourseEnrollment.coach_time_confirmed.is_(False),
            ~CourseEnrollment.id.in_(deleted_e),
            ~CourseEnrollment.student_id.in_(deleted_s),
        )
        .order_by(CourseEnrollment.created_at.asc())
        .all()
    )
    return [
        CoachPendingStudentOut(
            enrollment_id=enr.id,
            course_id=enr.id,
            student_id=enr.student.id,
            student_name=format_student_display_name(
                enr.student,
                _student_home_branch_code(db, enr.student)
                or (enr.branch.code if enr.branch else None),
            ),
            student_phone=enr.student.phone,
            course_title=enrollment_display_title(db, enr),
            branch_name=enr.branch.name,
            total_lessons=enr.total_lessons,
            placeholder_start=enr.scheduled_start,
        )
        for enr in rows
    ]


@app.get("/api/coach/student-payments", response_model=list[CoachStudentPaymentOut])
def coach_student_payments(
    coach_id: int | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> list[CoachStudentPaymentOut]:
    """[F003][S003]/[F004][S002] Payment overview; unpaid_installment_nos for 第N期 upload buttons."""
    from .coach_payment_amounts import course_collection_amounts, category_collection_amounts
    cid = _resolve_coach_id_param(db, user, coach_id)
    deleted_e = _deleted_course_enrollment_ids()
    deleted_s = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    rows = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.student))
        .filter(
            CourseEnrollment.coach_id == cid,
            ~CourseEnrollment.id.in_(deleted_e),
            ~CourseEnrollment.student_id.in_(deleted_s),
        )
        .order_by(CourseEnrollment.student_id.asc(), CourseEnrollment.id.desc())
        .all()
    )
    out: list[CoachStudentPaymentOut] = []
    seen_student_ids: set[int] = set()
    pending_from_enrollment: set[int] = set()
    for enr in rows:
        student = enr.student
        seen_student_ids.add(student.id)
        pay_st, inst_st, paid_amt, total_amt = _coach_payment_summary(db, enr, student)
        if pay_st == "Pending":
            pending_from_enrollment.add(student.id)
        next_inst, next_reminder = _next_unpaid_installment_meta(enr)
        unpaid_nos = _unpaid_installment_nos(enr)
        pending_nos: list[int] = []
        for key in (course_payment_state(enr).get("pending_payments") or {}).keys():
            try:
                pending_nos.append(int(key))
            except (TypeError, ValueError):
                continue
        out.append(
            CoachStudentPaymentOut(
                student_id=student.id,
                student_name=coach_student_name(student),
                student_phone=student.phone,
                course_id=enr.id,
                course_title=enrollment_display_title(db, enr),
                payment_status=pay_st,
                installment_status=inst_st,
                is_installment=len(parse_segment_pins_json(enr.segment_pins_json)) > 1,
                amount_paid=paid_amt,
                amount_total=total_amt,
                **course_collection_amounts(enr),
                next_installment_no=next_inst,
                next_reminder_lesson=next_reminder,
                unpaid_installment_nos=unpaid_nos,
                pending_installment_nos=sorted(pending_nos),
                signature_image_url=_signature_image_for_member(student),
                receipt_available=pay_st == "Paid" and _enrollment_receipt_source(db, enr) is not None,
            )
        )
    # [F004][S002] Category installment plans for students this coach teaches — 第2／第3期 uploads.
    if seen_student_ids:
        category_plans = (
            db.query(InstallmentPlan)
            .options(
                joinedload(InstallmentPlan.payments),
                joinedload(InstallmentPlan.enrollment).joinedload(CategoryEnrollment.course_category),
                joinedload(InstallmentPlan.enrollment).joinedload(CategoryEnrollment.student),
            )
            .filter(
                InstallmentPlan.status == "active",
                InstallmentPlan.enrollment.has(
                    CategoryEnrollment.student_id.in_(seen_student_ids)
                ),
            )
            .all()
        )
        for plan in category_plans:
            enrollment = plan.enrollment
            if enrollment is None or enrollment.student is None:
                continue
            student = enrollment.student
            periods = sorted(plan.payments or [], key=lambda p: p.installment_no)
            if not periods:
                continue
            # [F004][S002] Merge only an explicit same-student ledger link, never matching display names.
            linked = [course for course in rows if course.student_id == student.id
                      and course.legacy_category_enrollment_id == enrollment.id]
            if any(not course_payment_state(course).get("legacy_category") for course in linked):
                continue
            # [F004][S002] Legacy scheduling shells have no sale of their own; retain the plan's upload route.
            linked_ids = {course.id for course in linked}
            out = [row for row in out if row.course_id not in linked_ids]
            paid_periods = [p for p in periods if p.paid_at is not None]
            unpaid_periods = [p for p in periods if p.paid_at is None]
            total_n = len(periods)
            paid_n = len(paid_periods)
            inst_label = "全數已付" if not unpaid_periods else f"第{paid_n}/{total_n}期已付"
            out.append(
                CoachStudentPaymentOut(
                    student_id=student.id,
                    student_name=coach_student_name(student),
                    student_phone=student.phone,
                    course_id=linked[0].id if len(linked) == 1 else 0,
                    course_title=enrollment.course_category.name if enrollment.course_category else '課程種類',
                    is_installment=len(periods) > 1,
                    payment_status="Paid" if not unpaid_periods else "Pending",
                    installment_status=inst_label,
                    amount_paid=round(sum(float(p.amount or 0) for p in paid_periods), 2),
                    amount_total=round(sum(float(p.amount or 0) for p in periods), 2),
                    **category_collection_amounts(plan),
                    next_installment_no=(
                        unpaid_periods[0].installment_no if unpaid_periods else None
                    ),
                    unpaid_installment_nos=[p.installment_no for p in unpaid_periods],
                    pending_installment_nos=[
                        p.installment_no for p in unpaid_periods if p.proof_receipt_id is not None
                    ],
                    installment_plan_id=plan.id,
                    installment_source="category",
                    signature_image_url=_signature_image_for_member(student),
                )
            )
    # [F004][S003] Surface renewals logged under this coach but missing receipt upload.
    missing_receipt_renewals = (
        db.query(RenewalRecord)
        .options(joinedload(RenewalRecord.student))
        .filter(
            RenewalRecord.coach_id == cid,
            RenewalRecord.receipt_id.is_(None),
            RenewalRecord.amount.isnot(None),
            RenewalRecord.amount > 0,
            ~RenewalRecord.student_id.in_(deleted_s),
        )
        .order_by(RenewalRecord.created_at.desc())
        .limit(50)
        .all()
    )
    for rr in missing_receipt_renewals:
        student = rr.student
        if student is None:
            continue
        if student.id in pending_from_enrollment:
            continue
        out.append(
            CoachStudentPaymentOut(
                student_id=student.id,
                student_name=coach_student_name(student),
                student_phone=student.phone,
                course_id=0,
                course_title=f"{rr.lessons} 堂 · 缺收據",
                payment_status="Pending",
                installment_status="待補收據",
                amount_paid=float(rr.amount) if rr.amount is not None else None,
                amount_total=float(rr.amount) if rr.amount is not None else None,
                amount_outstanding=0,
                amount_to_collect=0,
                amount_pending_confirmation=0,
                next_installment_no=None,
                next_reminder_lesson=None,
                signature_image_url=_signature_image_for_member(student),
            )
        )
    return out


@app.get("/api/coach/enrollments/{enrollment_id}/receipt.pdf")
def coach_enrollment_receipt_pdf(
    enrollment_id: int,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> Response:
    """[F004][S002] Coach workbench 已付 — official receipt PDF for a fully paid course enrollment."""
    enr = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.student))
        .filter(
            CourseEnrollment.id == enrollment_id,
            ~CourseEnrollment.id.in_(_deleted_course_enrollment_ids()),
        )
        .first()
    )
    if enr is None or enr.student is None:
        raise HTTPException(status_code=404, detail="Enrollment not found.")
    if user.role == "COACH":
        coach = _coach_row_for_user(db, user)
        if coach is None or enr.coach_id != coach.id:
            raise HTTPException(status_code=403, detail="This receipt is not linked to your login.")
    renewal = _enrollment_receipt_source(db, enr)
    if renewal is None:
        raise HTTPException(status_code=409, detail="未有已確認付款紀錄，未能產生收據。")
    pdf = _build_official_receipt_pdf_bytes(
        date_str=_receipt_pdf_date(renewal.created_at),
        name=enr.student.full_name or "",
        tel=_receipt_pdf_tel(enr.student.phone),
        item=_official_receipt_item(
            lessons=int(enr.total_lessons or 0), ratio=renewal.course_ratio,
            category=extract_renewal_category_label(renewal.remarks),
        ),
        method=(str(renewal.payment_method or "").strip() or None),
        price=float(renewal.amount),
        receipt_no=f"ZE-{enrollment_id:05d}",
    )
    print(f"[F004][S002] Success: Official receipt PDF generated for enrollment {enrollment_id} by {user.username}.")
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="receipt-course-{enrollment_id}.pdf"'},
    )


def _wa_me_link(phone: str, message: str) -> str:
    """[F003][S006] Build wa.me deep link for coach payment reminders."""
    # Prefer DB E.164 digits; do not invent 852 here — phone should already be +852… in DB.
    hk = normalize_whatsapp_phone(phone)
    return f"https://wa.me/{hk}?text={quote(message, safe='')}" if hk else ""


def _installment_reminder_message(db: Session, student: Student, enr: CourseEnrollment) -> str:
    """[F003][S006] Installment-aware WhatsApp copy for unpaid tranches."""
    segments = parse_segment_pins_json(enr.segment_pins_json)
    _pay_st, inst_st, _a, _b = _coach_payment_summary(db, enr, student)
    if len(segments) > 1:
        unpaid = next((s for s in segments if not s.paid), None)
        if unpaid:
            return (
                f"【Zomate Fitness】{student.full_name} 你好，{inst_st}："
                f"課程「{enr.title}」第{unpaid.installment_no}期款項待付，請盡快安排付款。如有疑問請聯絡我們，謝謝！"
            )
    return (
        f"【Zomate Fitness】{student.full_name} 你好，溫馨提醒："
        f"你的課程「{enr.title}」尚有款項待付（{inst_st}），請盡快安排付款。謝謝！"
    )


def _coach_require_student_access(db: Session, user: AppUser, coach_id: int, student_id: int) -> Student:
    """[F003][S005] Ensure coach may view/act on this student."""
    student = db.query(Student).filter(Student.id == student_id).first()
    if not student or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    if user.role == "COACH" and not _coach_teaches_student(db, coach_id, student_id):
        raise HTTPException(status_code=403, detail="This student is not assigned to your coach profile.")
    return student


@app.post("/api/coach/students/{student_id}/receipts")
def coach_upload_student_receipt(
    student_id: int,
    file: UploadFile = File(...),
    amount: float | None = Form(default=None),
    payment_method: str | None = Form(default=None),
    branch_id: int | None = Form(default=None),
    note: str | None = Form(default=None),
    course_enrollment_id: int | None = Form(default=None),
    installment_no: int | None = Form(default=None),
    installment_plan_id: int | None = Form(default=None),
    full_payment: str | None = Form(default="false"),
    send_whatsapp: str | None = Form(default="true"),
    coach_id: int | None = Form(default=None),
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> dict:
    """[F004][S002] Coach uploads a course or category installment proof; Admin confirms payment."""
    cid = _resolve_coach_id_param(db, user, coach_id)
    student = _coach_require_student_access(db, user, cid, student_id)
    if course_enrollment_id is not None and installment_plan_id is not None:
        raise HTTPException(status_code=400, detail="請選擇 Course 或分期計劃其中之一。")
    if course_enrollment_id is not None:
        enr = (
            db.query(CourseEnrollment)
            .filter(
                CourseEnrollment.id == course_enrollment_id,
                CourseEnrollment.student_id == student_id,
                CourseEnrollment.coach_id == cid,
            )
            .first()
        )
        if enr is None or _is_deleted(db, "course_enrollments", course_enrollment_id):
            raise HTTPException(status_code=404, detail="Course enrollment not found for this coach/student.")
    if installment_plan_id is not None:
        plan = db.get(InstallmentPlan, installment_plan_id)
        enrollment = db.get(CategoryEnrollment, plan.enrollment_id) if plan else None
        if plan is None or enrollment is None or enrollment.student_id != student_id:
            raise HTTPException(status_code=404, detail="Installment plan not found for this coach/student.")
        if installment_no is not None and not 1 <= installment_no <= plan.total_installments:
            raise HTTPException(status_code=400, detail="installment_no is outside this installment plan.")
    if installment_no is not None and installment_no < 1:
        raise HTTPException(status_code=400, detail="installment_no must be 1 or above.")
    if installment_no is not None and installment_plan_id is None and installment_no > 5:
        raise HTTPException(status_code=400, detail="installment_no must be between 1 and 5.")
    # [F004][S002] Validate collection metadata before storing evidence; never rewrite student/course branch.
    if installment_no is not None and installment_no >= 2:
        if branch_id is None or not (payment_method or "").strip():
            raise HTTPException(status_code=400, detail="請選擇付款分店及付款方法。")
    if branch_id is not None:
        branch = db.get(Branch, branch_id)
        if branch is None or not branch.active:
            raise HTTPException(status_code=400, detail="請選擇有效付款分店。")
    result = _save_member_receipt_row(
        db,
        student=student,
        file=file,
        member_key=student.hkid or f"student-{student.id}",
        amount=amount,
        payment_method=payment_method,
        note=note,
        context="coach_receipt_upload",
        branch_id=branch_id,
        source="RENEWAL",
        installment_no=installment_no,
        course_enrollment_id=course_enrollment_id,
        installment_plan_id=installment_plan_id,
        full_payment=_form_bool(full_payment, default=False),
        send_whatsapp=_form_bool(send_whatsapp),
        notify_coach=True,
    )
    record_activity(db, student, "coach_receipt_upload", course_enrollment_id or installment_plan_id)
    db.commit()
    return result


def _coach_roster_credit_batch(db: Session, rows: list[CourseEnrollment]) -> tuple[dict, dict]:
    """[F008][S005] Batch ledger/attendance/slots; retain all-coach holds and duo date deduplication."""
    from .enrollment_schedule import confirmed_lesson_slots
    from .lesson_credits import interval_credit_hours

    student_ids = {row.student_id for row in rows}
    if not student_ids:
        return {}, {}
    balances = dict(db.query(LessonLedgerEntry.student_id, func.sum(LessonLedgerEntry.delta_lessons))
        .filter(LessonLedgerEntry.student_id.in_(student_ids)).group_by(LessonLedgerEntry.student_id).all())
    confirmed = db.query(CourseEnrollment).filter(CourseEnrollment.student_id.in_(student_ids),
        CourseEnrollment.coach_time_confirmed.is_(True)).all()
    courses = {row.id: row for row in [*confirmed, *rows]}
    overrides: dict[int, dict] = {cid: {} for cid in courses}
    for override in db.query(CourseSessionOverride).filter(CourseSessionOverride.enrollment_id.in_(courses)).all():
        overrides[override.enrollment_id][override.original_date] = override
    attendance: dict[int, set] = {cid: set() for cid in courses}
    for cid, day in db.query(Attendance.course_id, Attendance.session_calendar_date).filter(Attendance.course_id.in_(courses)).distinct().all():
        attendance[cid].add(day)
    slots = {cid: confirmed_lesson_slots(db, course, overrides=overrides[cid]) for cid, course in courses.items()}
    redeemed = {row.id: course_redeemed_credits(db, row, slots=slots[row.id], attendance_days=attendance[row.id]) for row in rows}
    held = {sid: 0.0 for sid in student_ids}
    today = now_hk().date()
    for course in confirmed:
        for start, end, original in slots[course.id]:
            if start.date() >= today and original not in attendance[course.id] and start.date() not in attendance[course.id]:
                held[course.student_id] += interval_credit_hours(start, end)
    meta = {}
    for sid in student_ids:
        balance = quantize_lesson_credits(float(balances.get(sid) or 0))
        available = quantize_lesson_credits(max(0.0, balance - quantize_lesson_credits(held[sid])))
        meta[sid] = (balance, available, allowed_duration_hours(available))
    return meta, redeemed


@app.get("/api/coach/students", response_model=list[CoachStudentBriefOut])
def coach_list_students(
    coach_id: int | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> list[CoachStudentBriefOut]:
    """[F008][S005] Keep display lookups request-local; never cache balances across requests."""
    from .category_display import category_label_scope
    started = perf_counter()
    with category_label_scope(db):
        result = _coach_list_students(db, user, coach_id)
    log_event("[F008][S005] coach_roster_loaded", students=len(result), elapsed_ms=round((perf_counter() - started) * 1000))
    return result


def _coach_list_students(db: Session, user: AppUser, coach_id: int | None) -> list[CoachStudentBriefOut]:
    """[F003][S005]/[F008][S005] Coach roster — plain names; packages carry branch + usage."""
    cid = _resolve_coach_id_param(db, user, coach_id)
    deleted_e = _deleted_course_enrollment_ids()
    deleted_s = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "students")
    rows = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.student), joinedload(CourseEnrollment.branch))
        .filter(
            CourseEnrollment.coach_id == cid,
            ~CourseEnrollment.id.in_(deleted_e),
            ~CourseEnrollment.student_id.in_(deleted_s),
        )
        .order_by(CourseEnrollment.student_id.asc())
        .all()
    )
    by_student: dict[int, CoachStudentBriefOut] = {}
    # [F008][S005] Hydrate linked category rows once and retain strong references for this projection.
    linked_ids = {row.legacy_category_enrollment_id for row in rows if row.legacy_category_enrollment_id}
    categories = {row.id: row for row in db.query(CategoryEnrollment)
        .options(joinedload(CategoryEnrollment.course_category)).filter(CategoryEnrollment.id.in_(linked_ids)).all()} if linked_ids else {}
    db.info["category_display_scope"]["links"] = categories
    legacy_audits: dict[int, list] = {}
    legacy_cutoffs: dict[int, list] = {}
    if linked_ids:
        for audit in db.query(AuditLog).filter(AuditLog.student_id.in_({row.student_id for row in rows}),
            AuditLog.action.in_(["category_prior_lessons_import", "category_enrollment_create"])).order_by(AuditLog.id).all():
            legacy_audits.setdefault(audit.student_id, []).append(audit)
        for row in db.query(CourseEnrollment.id, CourseEnrollment.created_at, CourseEnrollment.legacy_category_enrollment_id).filter(
            CourseEnrollment.legacy_category_enrollment_id.in_(linked_ids)).all():
            legacy_cutoffs.setdefault(row.legacy_category_enrollment_id, []).append(row)
    # [F003][S007] Legacy packages expose the paper 已上 count alongside the schedulable lessons.
    legacy_prior_by_course: dict[int, int] = {}
    legacy_by_student: dict[int, list[CourseEnrollment]] = {}
    for enr in rows:
        if enr.legacy_category_enrollment_id:
            legacy_by_student.setdefault(enr.student_id, []).append(enr)
    for sid, legacy_rows in legacy_by_student.items():
        student_row = db.get(Student, sid)
        for legacy_enr in legacy_rows:
            cat_id = int(legacy_enr.legacy_category_enrollment_id or 0)
            # [F003][S005] Only the imported shell owns paper usage; linked renewals start fresh.
            facts = legacy_package_facts(db, legacy_enr, category=categories.get(cat_id),
                cutoff_rows=legacy_cutoffs.get(cat_id, []), audit_rows=legacy_audits.get(sid, [])) if course_payment_state(legacy_enr).get("legacy_category") else None
            legacy_prior_by_course[legacy_enr.id] = facts["prior"] if facts else 0
            # [F004][S002] Heal shell totals on roster load so Package 進度 總 matches 帳面.
            if student_row is not None and facts is not None:
                # [F008][S005] Rows already exclude deleted courses; reuse identical legacy facts.
                remaining = max(0, facts["total"] - facts["prior"])
                if cat_id in categories and int(legacy_enr.total_lessons or 0) != remaining:
                    legacy_enr.total_lessons = remaining
    # [F008][S005] Flush repairs once; retain hydrated rows until projection is complete.
    repaired = bool(db.dirty)
    db.flush()
    credit_meta, redeemed_by_course = _coach_roster_credit_batch(db, rows)
    for enr in rows:
        st = enr.student
        pending = not enr.coach_time_confirmed
        # [F003][S005] Student name stays plain; branch lives on each package row.
        total = float(enr.total_lessons or 0)
        redeemed = redeemed_by_course[enr.id]
        pay_status, inst_status, _, _ = _coach_payment_summary(db, enr, st)
        next_no, next_reminder = _next_unpaid_installment_meta(enr)
        # [F003][S005] Resolve money once per package, keeping roster and detail values consistent.
        money_facts = package_money_facts(db, enr)
        package = CoachStudentPackageOut(
            enrollment_id=enr.id,
            course_title=enrollment_display_title(db, enr) or "Course",
            branch_name=enr.branch.name if enr.branch else None,
            branch_code=enr.branch.code if enr.branch else None,
            total_lessons=int(total),
            used_lessons=redeemed,
            remaining_lessons=max(0.0, quantize_lesson_credits(total - redeemed)),
            coach_time_confirmed=bool(enr.coach_time_confirmed),
            payment_status=pay_status,
            installment_status=inst_status,
            installment_periods=_coach_installment_periods(enr),
            next_installment_no=next_no,
            next_reminder_lesson=next_reminder,
            legacy_prior_lessons=legacy_prior_by_course.get(enr.id, 0),
            amount_total=money_facts["amount_total"],
            amount_paid=money_facts["amount_paid"],
        )
        if st.id not in by_student:
            bal, avail, durations = credit_meta[st.id]
            by_student[st.id] = CoachStudentBriefOut(
                student_id=st.id,
                full_name=coach_student_name(st),
                phone=st.phone,
                lesson_balance=bal,
                lesson_credits_available=avail,
                allowed_duration_hours=durations,
                enrollment_count=1,
                pending_schedule=pending,
                packages=[package],
            )
        else:
            cur = by_student[st.id]
            by_student[st.id] = CoachStudentBriefOut(
                student_id=cur.student_id,
                full_name=cur.full_name,
                phone=cur.phone,
                lesson_balance=cur.lesson_balance,
                lesson_credits_available=cur.lesson_credits_available,
                allowed_duration_hours=cur.allowed_duration_hours,
                enrollment_count=cur.enrollment_count + 1,
                pending_schedule=cur.pending_schedule or pending,
                packages=[*cur.packages, package],
            )
    # [F001][S002] New members who selected this coach before any CourseEnrollment exists.
    for st, _cat in students_onboarded_to_coach(db, cid):
        if st.id in by_student:
            continue
        bal, avail, durations = _student_lesson_credit_meta(db, st.id)
        by_student[st.id] = CoachStudentBriefOut(
            student_id=st.id,
            full_name=coach_student_name(st),
            phone=st.phone,
            lesson_balance=bal,
            lesson_credits_available=avail,
            allowed_duration_hours=durations,
            enrollment_count=0,
            pending_schedule=False,
        )
    # [F003][S005] Roster rows also show imported paper ledgers; packages stay course-only.
    roster_ids = list(by_student)
    if roster_ids:
        prior_map = _category_prior_totals_for_students(db, roster_ids)
        cat_rows = (
            db.query(CategoryEnrollment)
            .options(joinedload(CategoryEnrollment.course_category))
            .filter(
                CategoryEnrollment.student_id.in_(roster_ids),
                CategoryEnrollment.total_lessons > 0,
            )
            .order_by(CategoryEnrollment.student_id.asc(), CategoryEnrollment.id.asc())
            .all()
        )
        for cat in cat_rows:
            prior = prior_map.get((cat.student_id, cat.id), 0)
            by_student[cat.student_id].category_packages.append(
                CoachStudentCategoryOut(
                    id=cat.id,
                    category_name=cat.course_category.name,
                    total_lessons=cat.total_lessons,
                    lessons_already_taken=prior,
                    remaining_from_paper=max(0, cat.total_lessons - prior),
                )
            )
    result = sorted(by_student.values(), key=lambda r: (r.full_name.lower(), r.student_id))
    # [F008][S005] Preserve legacy repair persistence without expiring rows inside the loop.
    if repaired:
        db.commit()
    return result


@app.get("/api/coach/students/{student_id}", response_model=CoachStudentRecordOut)
def coach_student_records(
    student_id: int,
    coach_id: int | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CoachStudentRecordOut:
    """[F003][S005] Student class history — check-ins, attendance, enrollments."""
    cid = _resolve_coach_id_param(db, user, coach_id)
    student = _coach_require_student_access(db, user, cid, student_id)
    deleted_e = _deleted_course_enrollment_ids()
    enrollments = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.branch))
        .filter(
            CourseEnrollment.coach_id == cid,
            CourseEnrollment.student_id == student_id,
            ~CourseEnrollment.id.in_(deleted_e),
        )
        .order_by(CourseEnrollment.scheduled_start.desc())
        .all()
    )
    enr_ids = [e.id for e in enrollments]
    checkins = (
        db.query(CheckinLog)
        .filter(CheckinLog.student_id == student_id)
        .order_by(CheckinLog.created_at.desc())
        .limit(50)
        .all()
    )
    att_q = db.query(Attendance).filter(Attendance.student_id == student_id)
    if enr_ids:
        att_q = att_q.filter(or_(Attendance.course_id.in_(enr_ids), Attendance.coach_id == cid))
    else:
        att_q = att_q.filter(Attendance.coach_id == cid)
    attendances = att_q.order_by(Attendance.attended_at.desc()).limit(50).all()
    # [F003][S005] Q4.2 — coaches can re-open every receipt/proof they or the student uploaded.
    deleted_receipt_ids = select(DeletedRecord.entity_id).where(DeletedRecord.entity_type == "receipts")
    receipts = (
        db.query(Receipt)
        .filter(Receipt.student_id == student_id, ~Receipt.id.in_(deleted_receipt_ids))
        .order_by(Receipt.created_at.desc())
        .limit(50)
        .all()
    )
    # [F002][S001] Attendance history and package cards share the current category display name.
    title_by_id = {e.id: enrollment_display_title(db, e) for e in enrollments}
    category_prior = _category_prior_lessons_by_enrollment(db, student.id)
    categories = (
        db.query(CategoryEnrollment)
        .options(joinedload(CategoryEnrollment.course_category))
        .filter(CategoryEnrollment.student_id == student.id, CategoryEnrollment.total_lessons > 0)
        .all()
    )
    # [F003][S007] Tell the coach whether a paper ledger was already converted for scheduling.
    # PIN shells from Admin confirm (coach_time_confirmed=False) are not "scheduled" yet —
    # coach booking must still attach a real slot to that shell.
    # [F003][S007] Live shells (confirmed or not) still hide the ledger from 揀 Package via
    # legacy_category_enrollment_id on enrollments — avoid 兩個 package for one import.
    scheduled_active: dict[int, int] = {}
    scheduled_once: set[int] = set()
    category_by_id = {c.id: c for c in categories}
    category_ids = list(category_by_id)
    if category_ids:
        legacy_rows = (
            db.query(CourseEnrollment)
            .filter(CourseEnrollment.legacy_category_enrollment_id.in_(category_ids))
            .all()
        )
        for row in legacy_rows:
            cat_id = int(row.legacy_category_enrollment_id or 0)
            if _is_deleted(db, "course_enrollments", row.id):
                scheduled_once.add(cat_id)
                continue
            cat_row = category_by_id.get(cat_id)
            if cat_row is not None:
                # [F004][S002] Heal stale shell totals (e.g. 10 kept after 以上 2 → should be 8).
                _sync_legacy_shell_total_lessons(db, row, cat_row, student)
            if row.coach_time_confirmed:
                scheduled_active[cat_id] = row.id
                scheduled_once.add(cat_id)
        db.commit()
    bal, avail, durations = _student_lesson_credit_meta(db, student.id)
    return CoachStudentRecordOut(
        student_id=student.id,
        full_name=coach_student_name(student),
        # [F008][S005] Saved onboarding basics follow the ownership check; only expose the HKID prefix.
        hkid=(student.hkid or "")[:4] or None,
        email=student.email,
        chinese_name=student.chinese_name,
        nickname=student.nickname,
        gender=student.gender,
        health_notes=student.health_notes,
        phone=student.phone,
        lesson_balance=bal,
        lesson_credits_available=avail,
        allowed_duration_hours=durations,
        date_of_birth=student.date_of_birth,
        emergency_contact_name=student.emergency_contact_name,
        emergency_contact_relationship=student.emergency_contact_relationship,
        emergency_contact_phone=student.emergency_contact_phone,
        enrollments=[
            CoachStudentEnrollmentOut(
                enrollment_id=e.id,
                course_title=enrollment_display_title(db, e),
                branch_id=e.branch_id,
                branch_name=e.branch.name if e.branch else None,
                branch_code=e.branch.code if e.branch else None,
                scheduled_start=e.scheduled_start,
                scheduled_end=e.scheduled_end,
                total_lessons=e.total_lessons,
                coach_time_confirmed=bool(e.coach_time_confirmed),
                payment_status=_coach_payment_summary(db, e, student)[0],
                installment_status=_coach_payment_summary(db, e, student)[1],
                next_installment_no=_next_unpaid_installment_meta(e)[0],
                next_reminder_lesson=_next_unpaid_installment_meta(e)[1],
                installment_periods=_coach_installment_periods(e),
                legacy_prior_lessons=(
                    legacy_package_facts(db, e)["prior"]
                    if e.legacy_category_enrollment_id and course_payment_state(e).get("legacy_category")
                    else 0
                ),
                legacy_category_enrollment_id=(
                    int(e.legacy_category_enrollment_id)
                    if e.legacy_category_enrollment_id
                    else None
                ),
                **package_money_facts(db, e),
                remaining_lessons=max(0, e.total_lessons - course_redeemed_credits(db, e)),
                receipt_available=_coach_payment_summary(db, e, student)[0] == "Paid" and _enrollment_receipt_source(db, e) is not None,
            )
            for e in enrollments
        ],
        category_enrollments=[
            CoachStudentCategoryOut(
                id=e.id,
                category_name=e.course_category.name,
                total_lessons=e.total_lessons,
                lessons_already_taken=category_prior.get(e.id, 0),
                remaining_from_paper=max(0, e.total_lessons - category_prior.get(e.id, 0)),
                scheduled_enrollment_id=scheduled_active.get(e.id),
                scheduled_once=e.id in scheduled_once,
            )
            for e in categories
        ],
        checkins=[
            CoachStudentCheckinOut(
                id=c.id, channel=c.channel, remarks=c.remarks, created_at=c.created_at
            )
            for c in checkins
        ],
        attendance=[
            CoachStudentAttendanceOut(
                id=a.id,
                course_id=a.course_id,
                course_title=title_by_id.get(a.course_id) if a.course_id else None,
                session_calendar_date=a.session_calendar_date,
                attended_at=a.attended_at,
            )
            for a in attendances
        ],
        receipts=[
            CoachStudentReceiptOut(
                id=r.id,
                source=r.source,
                amount=float(r.amount) if r.amount is not None else None,
                payment_method=r.payment_method,
                note=r.note,
                file_url=_file_url(r.file_path),
                created_at=r.created_at,
            )
            for r in receipts
        ],
    )


@app.post("/api/coach/students/{student_id}/remind-payment", response_model=CoachRemindPaymentOut)
def coach_remind_payment(
    student_id: int,
    payload: CoachRemindPaymentBody,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CoachRemindPaymentOut:
    """[F003][S006] Log installment payment reminder + return wa.me link."""
    cid = _resolve_coach_id_param(db, user, payload.coach_id)
    student = _coach_require_student_access(db, user, cid, student_id)
    enr = (
        db.query(CourseEnrollment)
        .filter(
            CourseEnrollment.id == payload.course_id,
            CourseEnrollment.student_id == student_id,
            CourseEnrollment.coach_id == cid,
        )
        .first()
    )
    if not enr or _is_deleted(db, "course_enrollments", enr.id):
        raise HTTPException(status_code=404, detail="Course enrollment not found for this student.")
    pay_st, _inst, _, _ = _coach_payment_summary(db, enr, student)
    if pay_st == "Paid":
        raise HTTPException(status_code=400, detail="This course is already fully paid.")
    msg = _installment_reminder_message(db, student, enr)
    log_whatsapp(db, student, student.phone, msg)
    record_activity(db, student, "coach_payment_reminder", enr.id)
    db.commit()
    return CoachRemindPaymentOut(
        ok=True,
        message=msg,
        wa_link=_wa_me_link(student.phone, msg),
        logged=True,
    )



def _book_next_lesson(db: Session, user: AppUser, enr: CourseEnrollment, payload: CoachBookSession, cid: int) -> CourseOut:
    """[F003][S009] Add one assigned-coach appointment without inventing a recurring series."""
    from .enrollment_schedule import confirmed_lesson_slots
    db.query(CourseEnrollment).filter(CourseEnrollment.id == enr.id).with_for_update().one()
    # [F003][S007] Exhausted imports cannot re-enter scheduling through their old PIN shell.
    if course_payment_state(enr).get("legacy_category"):
        category = db.get(CategoryEnrollment, enr.legacy_category_enrollment_id)
        if category:
            _sync_legacy_shell_total_lessons(db, enr, category, enr.student)
    if enr.total_lessons - course_redeemed_credits(db, enr) < payload.duration_hours - 1e-9:
        raise HTTPException(status_code=400, detail="此 package 已完成或剩餘堂數不足，請選擇有效套票。")
    start = datetime.combine(payload.day, time(payload.start_hour, payload.start_minute))
    end = start + timedelta(hours=payload.duration_hours)
    _assert_initial_staff_booking(start, end)
    slots = confirmed_lesson_slots(db, enr)
    if any(a.date() == payload.day for a, _b, _o in slots):
        raise HTTPException(status_code=409, detail="此課程當日已有排程；已簽到課堂已鎖定，請選下一個上堂日期。")
    planned = (
        sum(interval_credit_hours(a, b) for a, b, _o in slots)
        + interval_credit_hours(start, end)
    )
    if planned > float(enr.total_lessons or 0) + 1e-9:
        raise HTTPException(status_code=400, detail="已排滿課程堂數。")
    student = db.get(Student, enr.student_id)
    if student is None:
        raise HTTPException(status_code=404, detail="Student not found.")
    _assert_booking_lesson_credits(db, student, payload.duration_hours)
    _assert_coach_slot_available(db, cid, payload.day, start, end, allow_lesson_overlap=True)
    row = db.query(CourseSessionOverride).filter(CourseSessionOverride.enrollment_id == enr.id,
        CourseSessionOverride.original_date == payload.day).first()
    row = row or CourseSessionOverride(enrollment_id=enr.id, original_date=payload.day)
    row.action = "scheduled"
    row.rescheduled_start, row.rescheduled_end = start, end
    row.created_by_username = user.username
    db.add(row)
    # [F008][S006] Persist the new note in the same booking transaction.
    from .booking_remarks import save_booking_remark
    save_booking_remark(db, enr.id, payload.day, payload.booking_remark, user.username)
    record_activity(db, enr.student, "coach_book_next_lesson", enr.id)
    db.commit()
    # [F005][S003] Booking notice — pass the override slot, not enrollment series start.
    send_schedule_booking_whatsapp(
        db,
        log_whatsapp,
        student=enr.student,
        enrollment=enr,
        notify_coach=True,
        lesson_start=start,
    )
    db.commit()
    return enrollment_to_out(enr)


@app.post("/api/coach/bookings", response_model=CourseOut)
def coach_book_session(
    payload: CoachBookSession,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CourseOut:
    """[F003][S007] Coach books a pending enrollment; confirmed lessons use the one-session API."""
    confirm_payload = CoachScheduleConfirm(
        booking_remark=payload.booking_remark,
        coach_id=payload.coach_id,
        enrollment_id=payload.enrollment_id,
        day=payload.day,
        start_hour=payload.start_hour,
        start_minute=payload.start_minute,
        duration_hours=payload.duration_hours,
    )
    cid = _resolve_coach_id_param(db, user, payload.coach_id)
    # [F003][S007] Lock enrollment only — joinedload+FOR UPDATE breaks Postgres (outer join).
    enr = (
        db.query(CourseEnrollment)
        .filter(CourseEnrollment.id == payload.enrollment_id)
        .with_for_update(of=CourseEnrollment)
        .populate_existing()
        .first()
    )
    if not enr or _is_deleted(db, "course_enrollments", enr.id):
        raise HTTPException(status_code=404, detail="Enrollment not found.")
    if enr.coach_id != cid:
        raise HTTPException(status_code=403, detail="This class is not assigned to this coach.")
    if enr.coach_time_confirmed:
        return _book_next_lesson(db, user, enr, payload, cid)
    start = datetime.combine(payload.day, time(payload.start_hour, payload.start_minute))
    end = start + timedelta(hours=payload.duration_hours)
    _assert_initial_staff_booking(start, end)
    _assert_coach_slot_available(db, cid, payload.day, start, end, exclude_enrollment_id=enr.id, allow_lesson_overlap=True)
    return coach_confirm_enrollment_schedule(
        enrollment_id=payload.enrollment_id,
        payload=confirm_payload,
        db=db,
        user=user,
    )


@app.post("/api/coach/category-bookings", response_model=CourseOut)
def coach_book_category_session(
    payload: CoachCategoryBooking,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CourseOut:
    """[F003][S007] Convert one imported paper ledger into a schedulable course.

    The category import already credited the ledger, so this endpoint posts no lesson
    credit. The course holds only the remaining paper lessons; the paper 已上 count stays
    on the category ledger and both the roster and dossier show the combined 已上／剩.
    """
    cid = _resolve_coach_id_param(db, user, payload.coach_id)
    # [F003][S007] Lock the ledger only — joinedload + FOR UPDATE breaks Postgres (outer join).
    cat = (
        db.query(CategoryEnrollment)
        .filter(CategoryEnrollment.id == payload.category_enrollment_id)
        .with_for_update(of=CategoryEnrollment)
        .populate_existing()
        .first()
    )
    if not cat:
        raise HTTPException(status_code=404, detail="Category enrollment not found.")
    student = db.get(Student, cat.student_id)
    if not student or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    if not _coach_teaches_student(db, cid, student.id):
        raise HTTPException(status_code=403, detail="This student is not assigned to this coach.")
    existing = (
        db.query(CourseEnrollment)
        .filter(CourseEnrollment.legacy_category_enrollment_id == cat.id)
        .first()
    )
    if existing and _is_deleted(db, "course_enrollments", existing.id):
        raise HTTPException(
            status_code=409,
            detail="此舊 package 已排程過而課程已刪除；如需重排，請聯絡 Admin。",
        )
    # [F004][S002] Admin confirm may have created a PIN shell (coach_time_confirmed=False).
    # Attach the real schedule to that shell instead of 409-ing forever.
    if existing and existing.coach_time_confirmed:
        raise HTTPException(status_code=409, detail="此舊 package 已排程。")
    prior = _category_prior_lessons_imported(db, student.id, cat.id)
    total = int(cat.total_lessons or 0)
    remaining = max(0, total - prior)
    if remaining <= 0:
        raise HTTPException(status_code=400, detail="此舊 package 已無剩餘堂數，無需排程。")
    coach = db.get(Coach, cid)
    if coach is None or coach.branch_id is None:
        raise HTTPException(status_code=400, detail="教練未設定分校，請先由 Admin 設定。")
    duration = quantize_lesson_credits(float(payload.duration_hours))
    start = datetime.combine(payload.day, time(payload.start_hour, payload.start_minute))
    end = start + timedelta(hours=duration)
    _assert_initial_staff_booking(start, end)
    _assert_coach_slot_available(
        db, cid, payload.day, start, end, allow_lesson_overlap=True
    )
    if duration > float(remaining) + 1e-9:
        raise HTTPException(
            status_code=400,
            detail=(
                f"此舊 package 只剩 {format_lesson_credits(float(remaining))} 堂，"
                f"唔夠排 {format_lesson_credits(duration)} 小時。"
            ),
        )
    # [F003][S003] Paper import already credited the ledger; hold only this first slot.
    _assert_booking_lesson_credits(db, student, duration)
    session_count = max(1, package_session_count(float(remaining), duration))
    lesson_dates = enumerate_lesson_dates(payload.day, [payload.day.weekday()], session_count)
    if not lesson_dates:
        raise HTTPException(status_code=400, detail="Could not schedule lessons from the given day.")
    title = f"{cat.course_category.name}（舊 package）"
    if existing is not None:
        enr = existing
        enr.title = title
        enr.branch_id = coach.branch_id
        enr.coach_id = cid
        enr.scheduled_start = start
        enr.scheduled_end = end
        # [F003][S007] Only the remaining paper lessons are schedulable; the category ledger
        # keeps the full total and paper 已上 count so check-in windows stay exact.
        enr.total_lessons = remaining
        enr.lesson_weekdays = str(payload.day.weekday())
        enr.series_start_date = payload.day
        enr.series_end_date = lesson_dates[-1]
        # Keep the WhatsApp PIN already issued at Admin confirm when present.
        if not (enr.checkin_pin and str(enr.checkin_pin).isdigit() and len(str(enr.checkin_pin)) == 5):
            enr.checkin_pin = allocate_enrollment_pin(
                db,
                enr.id,
                student.id,
                peer_branch_id=coach.branch_id,
                peer_coach_id=cid,
                peer_title=title,
                peer_series_start=lesson_dates[0],
            )
        if not enr.payment_state_json:
            enr.payment_state_json = json.dumps({"legacy_category": True}, ensure_ascii=False)
        enr.coach_time_confirmed = True
    else:
        pin = allocate_enrollment_pin(
            db,
            None,
            student.id,
            peer_branch_id=coach.branch_id,
            peer_coach_id=cid,
            peer_title=title,
            peer_series_start=lesson_dates[0],
        )
        enr = CourseEnrollment(
            title=title,
            branch_id=coach.branch_id,
            coach_id=cid,
            scheduled_start=start,
            scheduled_end=end,
            # [F003][S007] Only the remaining paper lessons are schedulable; the category ledger
            # keeps the full total and paper 已上 count so check-in windows stay exact.
            total_lessons=remaining,
            lesson_weekdays=str(payload.day.weekday()),
            series_start_date=payload.day,
            series_end_date=lesson_dates[-1],
            student_id=student.id,
            checkin_pin=pin,
            segment_pins_json=None,
            payment_state_json=json.dumps({"legacy_category": True}, ensure_ascii=False),
            coach_time_confirmed=True,
            legacy_category_enrollment_id=cat.id,
        )
        db.add(enr)
    db.flush()
    _set_whatsapp_reminder_opt_in(student, True)
    # [F008][S006] Imported package's first note belongs only to its first booking.
    from .booking_remarks import save_booking_remark
    save_booking_remark(db, enr.id, payload.day, payload.booking_remark, user.username)
    db.add(
        AuditLog(
            action="coach_category_booking",
            student_id=student.id,
            course_id=enr.id,
            coach_id=cid,
            detail=json.dumps(
                {
                    "category_enrollment_id": cat.id,
                    "total_lessons": total,
                    "prior_lessons": prior,
                    "scheduled_lessons": remaining,
                    "attached_pin_shell": existing is not None,
                },
                ensure_ascii=False,
            ),
        )
    )
    record_activity(db, student, "coach_category_booking", enr.id)
    db.commit()
    send_schedule_booking_whatsapp(
        db, log_whatsapp, student=student, enrollment=enr, notify_coach=True
    )
    db.commit()
    full = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == enr.id)
        .first()
    )
    assert full is not None
    return enrollment_to_out(full)


@app.post("/api/coach/enrollments/{enrollment_id}/confirm-schedule", response_model=CourseOut)
def coach_confirm_enrollment_schedule(
    enrollment_id: int,
    payload: CoachScheduleConfirm,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CourseOut:
    """[F003][S002] Coach assigns 0.5–2h slot; blocks double-booking via confirmed enrollments."""
    cid = _resolve_coach_id_param(db, user, payload.coach_id)
    # [F003][S002] Lock enrollment row only — FOR UPDATE + joinedload(branch) → Postgres 500.
    enr = (
        db.query(CourseEnrollment)
        .filter(CourseEnrollment.id == enrollment_id)
        .with_for_update(of=CourseEnrollment)
        .populate_existing()
        .first()
    )
    if not enr:
        raise HTTPException(status_code=404, detail="Enrollment not found.")
    if payload.enrollment_id != enrollment_id:
        raise HTTPException(status_code=400, detail="enrollment_id mismatch.")
    if _is_deleted(db, "course_enrollments", enr.id):
        raise HTTPException(status_code=404, detail="Course not found.")
    if enr.coach_id != cid:
        raise HTTPException(status_code=403, detail="This class is not assigned to this coach.")
    # [F003][S004] Confirmed series must use the scoped, notice-checked reschedule API.
    if enr.coach_time_confirmed:
        raise HTTPException(status_code=400, detail="請喺日曆揀指定一堂改期；系統不會一次改動整個課程。")
    first_day = payload.day
    duration = quantize_lesson_credits(float(payload.duration_hours))
    start = datetime.combine(first_day, time(payload.start_hour, payload.start_minute))
    end = start + timedelta(hours=duration)
    _assert_initial_staff_booking(start, end)
    _assert_coach_slot_available(db, cid, first_day, start, end, exclude_enrollment_id=enr.id, allow_lesson_overlap=True)
    student = db.get(Student, enr.student_id)
    if student is None:
        raise HTTPException(status_code=404, detail="Student not found.")
    package_credits = float(enr.total_lessons or 0)
    if duration > package_credits + 1e-9:
        raise HTTPException(
            status_code=400,
            detail=(
                f"此課程只剩 {format_lesson_credits(package_credits)} 堂，"
                f"唔夠排 {format_lesson_credits(duration)} 小時。"
            ),
        )
    # [F003][S003] First confirm books ONE slot only (1.5h = 1.5 堂). Do not reserve
    # duration × total_lessons; later sessions use 排下一堂 + _assert_booking_lesson_credits.
    _assert_booking_lesson_credits(db, student, duration, exclude_enrollment_id=enr.id)
    # [F003][S002] First booking uses coach-picked calendar day (not legacy placeholder weekday).
    ws_raw = [first_day.weekday()]
    session_count = max(1, package_session_count(package_credits, duration))
    lesson_dates = enumerate_lesson_dates(first_day, ws_raw, session_count)
    if not lesson_dates:
        raise HTTPException(status_code=400, detail="Could not schedule lessons from the given day.")
    enr.lesson_weekdays = ",".join(str(w) for w in ws_raw)
    enr.series_start_date = first_day
    enr.series_end_date = lesson_dates[-1]
    enr.scheduled_start = datetime.combine(first_day, start.time())
    enr.scheduled_end = datetime.combine(first_day, end.time())
    enr.coach_time_confirmed = True
    record_activity(db, enr.student, "coach_confirm_schedule", enr.id)
    # [F008][S006] First booking and its note commit together.
    from .booking_remarks import save_booking_remark
    save_booking_remark(db, enr.id, first_day, payload.booking_remark, user.username)
    db.commit()
    # [F005][S003] First booking uses schedule wording (PIN + 上堂時間 + 教練), not payment copy.
    send_schedule_booking_whatsapp(
        db, log_whatsapp, student=enr.student, enrollment=enr, notify_coach=True,
    )
    db.commit()
    full = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == enr.id)
        .first()
    )
    assert full is not None
    return enrollment_to_out(full)


@app.post("/api/coach/enrollments/{enrollment_id}/cancel")
def coach_cancel_enrollment(
    enrollment_id: int,
    payload: CoachEnrollmentCancelBody,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> dict:
    """[F003][S009] Soft-cancel whole course/package; reverses unused lesson credit.

    Q4/Q4.1: coaches may cancel 待排期 chips and delete their own packages;
    Admin/Clerk keep full access.
    """
    cid = _resolve_coach_id_param(db, user, payload.coach_id)
    enr = (
        db.query(CourseEnrollment)
        .options(joinedload(CourseEnrollment.student), joinedload(CourseEnrollment.branch))
        .filter(CourseEnrollment.id == enrollment_id)
        .first()
    )
    if not enr or _is_deleted(db, "course_enrollments", enr.id):
        raise HTTPException(status_code=404, detail="Enrollment not found.")
    if enr.coach_id != cid:
        raise HTTPException(status_code=403, detail="This class is not assigned to this coach.")
    next_session_start = _next_effective_session_start(db, enr)
    if next_session_start is not None:
        _assert_change_notice(next_session_start)
    attended = count_course_checkins(db, enr.student_id, enr.id) if enr.student else 0
    unused = max(0, int(enr.total_lessons or 0) - int(attended))
    is_legacy = getattr(enr, "legacy_category_enrollment_id", None) is not None
    if enr.student and unused > 0 and not is_legacy:
        # [F007][S002] Reverse remaining package credit so 餘下堂數 updates after cancel.
        apply_lesson_ledger_delta(
            db,
            enr.student,
            -unused,
            "course_cancel_reverse",
            enrollment_id=enr.id,
            created_by_role=user.role.lower(),
        )
    # [F003][S007] Legacy conversion never posted a lesson credit, so nothing to reverse.
    # The category ledger keeps its paper count and blocks re-scheduling after cancel.
    _record_soft_delete(db, "course_enrollments", enr.id, user)
    if enr.student:
        record_activity(db, enr.student, "coach_cancel_enrollment", enr.id)
    db.commit()
    bal = _lesson_balance_sum(db, enr.student_id) if enr.student_id else 0
    return {
        "ok": True,
        "enrollment_id": enr.id,
        "lessons_reversed": 0 if is_legacy else unused,
        "lesson_balance": bal,
    }


@app.patch("/api/coach/enrollments/{enrollment_id}/sessions/{original_date}/remark")
def coach_update_booking_remark(enrollment_id: int, original_date: date, payload: BookingRemarkInput,
                               db: Session = Depends(get_db), user: AppUser = Depends(require_staff_for_coach_routes)) -> dict:
    """[F008][S006] Assigned coach can annotate a real booking, including past/attended lessons."""
    from .booking_remarks import save_booking_remark
    from .enrollment_schedule import confirmed_lesson_slots
    cid = _resolve_coach_id_param(db, user, payload.coach_id)
    enr = db.query(CourseEnrollment).filter_by(id=enrollment_id).with_for_update().first()
    if not enr or _is_deleted(db, "course_enrollments", enrollment_id):
        raise HTTPException(status_code=404, detail="Enrollment not found.")
    if enr.coach_id != cid:
        raise HTTPException(status_code=403, detail="This class is not assigned to this coach.")
    if not any(original == original_date for _, _, original in confirmed_lesson_slots(db, enr)):
        raise HTTPException(status_code=404, detail="Booking not found.")
    row = save_booking_remark(db, enr.id, original_date, payload.booking_remark, user.username)
    db.add(AuditLog(action="booking_remark_update", student_id=enr.student_id, course_id=enr.id,
                    coach_id=cid, detail=json.dumps({"original_date": original_date.isoformat(), "updated_by": user.username})))
    db.commit()
    return {"booking_remark": row.remark}


def _require_enrollment_session(
    db: Session,
    user: AppUser,
    enrollment_id: int,
    original_date: date,
    coach_id: int | None,
) -> tuple[int, CourseEnrollment, CourseSessionOverride | None, datetime, datetime]:
    """[F003][S009] Resolve one immutable series date and its current effective slot."""
    enr = (
        db.query(CourseEnrollment)
        .options(*_enrollment_load_options())
        .filter(CourseEnrollment.id == enrollment_id)
        .first()
    )
    if not enr or _is_deleted(db, "course_enrollments", enrollment_id):
        raise HTTPException(status_code=404, detail="Enrollment not found.")
    # [F003][S009] Staff proxy actions resolve the assigned coach from the persisted booking.
    # Coach identities still resolve from their login; explicit conflicting IDs stay forbidden.
    cid = _resolve_coach_id_param(
        db, user, enr.coach_id if coach_id is None and user.role in {"ADMIN", "MASTER_ADMIN", "CLERK"} else coach_id
    )
    if enr.coach_id != cid:
        raise HTTPException(status_code=403, detail="This class is not assigned to this coach.")
    from .enrollment_schedule import confirmed_lesson_slots
    actual = next(((a, b) for a, b, original in confirmed_lesson_slots(db, enr) if original == original_date), None)
    if actual is None:
        raise HTTPException(status_code=404, detail="Lesson date not found in this course.")
    override = (
        db.query(CourseSessionOverride)
        .filter(
            CourseSessionOverride.enrollment_id == enrollment_id,
            CourseSessionOverride.original_date == original_date,
        )
        .first()
    )
    if override and override.action == "cancelled":
        raise HTTPException(status_code=409, detail="This lesson is already cancelled.")
    start, end = actual
    if db.query(Attendance.id).filter(Attendance.course_id == enr.id,
            Attendance.student_id == enr.student_id, Attendance.session_calendar_date == start.date()).first():
        raise HTTPException(status_code=409, detail="已簽到課堂已鎖定，不能改期或取消。")
    if override and override.action == "rescheduled" and override.rescheduled_start and override.rescheduled_end:
        start = override.rescheduled_start
        end = override.rescheduled_end
    return cid, enr, override, start, end


@app.patch("/api/coach/enrollments/{enrollment_id}/sessions/{original_date}/reschedule")
def coach_reschedule_one_session(
    enrollment_id: int,
    original_date: date,
    payload: CoachSessionRescheduleBody,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> dict:
    """[F003][S009] Reschedule one lesson only; preserve PIN, package and all other dates."""
    cid, enr, override, current_start, _current_end = _require_enrollment_session(
        db, user, enrollment_id, original_date, payload.coach_id
    )
    _assert_change_notice(current_start, actor_role=user.role)
    # [F003][S004] Coach-arranged replacement slots: no 72h minimum (same rule as first booking).
    _assert_initial_staff_booking(payload.scheduled_start, payload.scheduled_end)
    _assert_coach_slot_available(
        db,
        cid,
        payload.scheduled_start.date(),
        payload.scheduled_start,
        payload.scheduled_end,
        exclude_enrollment_id=enrollment_id,
        exclude_original_date=original_date,
    )
    row = override or CourseSessionOverride(enrollment_id=enrollment_id, original_date=original_date)
    row.action = "rescheduled"
    row.rescheduled_start = payload.scheduled_start
    row.rescheduled_end = payload.scheduled_end
    row.reason = (payload.reason or "").strip() or None
    row.created_by_username = user.username
    if override is None:
        db.add(row)
    # [F003][S009] Reschedule notice reuses 開課 booking wording; (已更新) marks 上堂時間.
    send_schedule_booking_whatsapp(
        db,
        log_whatsapp,
        student=enr.student,
        enrollment=enr,
        coach=db.get(Coach, cid),
        lesson_start=payload.scheduled_start,
        lesson_updated=True,
    )
    record_activity(db, enr.student, "coach_reschedule_session", enr.id)
    db.add(
        AuditLog(
            action="coach_reschedule_session",
            student_id=enr.student_id,
            course_id=enr.id,
            coach_id=cid,
            detail=json.dumps(
                {
                    "original_date": original_date.isoformat(),
                    "from": current_start.isoformat(),
                    "to": payload.scheduled_start.isoformat(),
                },
                ensure_ascii=False,
            ),
        )
    )
    db.commit()
    return {"ok": True, "enrollment_id": enr.id, "original_date": original_date, "session_date": payload.scheduled_start.date()}


@app.post("/api/coach/enrollments/{enrollment_id}/sessions/{original_date}/cancel")
def coach_cancel_one_session(
    enrollment_id: int,
    original_date: date,
    payload: CoachSessionCancelBody,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> dict:
    """[F003][S009] Cancel one lesson only; Steven's remaining lesson dates stay on the calendar."""
    cid, enr, override, current_start, _current_end = _require_enrollment_session(
        db, user, enrollment_id, original_date, payload.coach_id
    )
    _assert_change_notice(current_start, actor_role=user.role, cancellation=True)
    row = override or CourseSessionOverride(enrollment_id=enrollment_id, original_date=original_date)
    row.action = "cancelled"
    row.rescheduled_start = None
    row.rescheduled_end = None
    row.reason = (payload.reason or "").strip() or None
    row.created_by_username = user.username
    if override is None:
        db.add(row)
    message = (
        f"【Zomate Fitness】取消課堂確認：{enr.title}\n"
        f"已取消：{current_start.strftime('%Y-%m-%d %H:%M')}\n\n"
        "只取消今堂，其餘已預約課堂及課堂 PIN 不受影響。"
    )
    log_whatsapp(
        db,
        enr.student,
        enr.student.phone,
        message,
        template_key="booking_cancelled",
        template_context={
            "student_name": enr.student.full_name,
            "course_title": enrollment_display_title(db, enr),
            "lesson_datetime": current_start.strftime("%Y-%m-%d %H:%M"),
        },
    )
    record_activity(db, enr.student, "coach_cancel_session", enr.id)
    db.add(
        AuditLog(
            action="coach_cancel_session",
            student_id=enr.student_id,
            course_id=enr.id,
            coach_id=cid,
            detail=json.dumps(
                {"original_date": original_date.isoformat(), "cancelled_slot": current_start.isoformat(),
                 "actor_username": user.username, "actor_role": user.role,
                 "after_start": current_start <= _session_policy_now()},
                ensure_ascii=False,
            ),
        )
    )
    db.commit()
    return {"ok": True, "enrollment_id": enr.id, "original_date": original_date}


def _personal_block_is_all_day(start: datetime, end: datetime) -> bool:
    """True when block is midnight→midnight (exclusive end), i.e. full calendar day(s)."""
    return (
        start.hour == 0
        and start.minute == 0
        and start.second == 0
        and end.hour == 0
        and end.minute == 0
        and end.second == 0
        and end > start
    )


def _personal_block_out(row: CoachPersonalBlock) -> CoachPersonalBlockOut:
    data = CoachPersonalBlockOut.model_validate(row)
    data.all_day = _personal_block_is_all_day(row.start_at, row.end_at)
    return data


def _resolve_personal_block_interval(
    payload: CoachPersonalBlockCreate,
) -> tuple[datetime, datetime]:
    """[F003][S003] Build start/end for same-day, 跨日 timed, or 全天 blocks."""
    end_day = payload.end_day or payload.day
    if end_day < payload.day:
        raise HTTPException(status_code=400, detail="結束日期不可早於開始日期。")
    if (end_day - payload.day).days > 60:
        raise HTTPException(status_code=400, detail="跨日事項最長 60 日。")

    if payload.all_day:
        start = datetime.combine(payload.day, time(0, 0))
        end = datetime.combine(end_day + timedelta(days=1), time(0, 0))
        return start, end

    start = datetime.combine(payload.day, time(payload.start_hour, payload.start_minute))
    if payload.end_day is not None or payload.end_hour is not None or payload.end_minute is not None:
        eh = payload.end_hour if payload.end_hour is not None else payload.start_hour
        em = payload.end_minute if payload.end_minute is not None else payload.start_minute
        end = datetime.combine(end_day, time(eh, em))
        if end <= start:
            raise HTTPException(status_code=400, detail="結束時間必須晚於開始時間。")
        return start, end

    duration = payload.duration_hours if payload.duration_hours is not None else 1.0
    end = start + timedelta(hours=duration)
    return start, end


def _assert_personal_block_range_available(
    db: Session,
    coach_id: int,
    start: datetime,
    end: datetime,
    *,
    exclude_personal_block_id: int | None = None,
) -> None:
    """[F003][S003] Conflict-check every calendar day overlapped by a (possibly 跨日) block."""
    cursor = start.date()
    last = (end - timedelta(microseconds=1)).date() if end > start else start.date()
    while cursor <= last:
        day_start = max(start, datetime.combine(cursor, time(0, 0)))
        day_end = min(end, datetime.combine(cursor + timedelta(days=1), time(0, 0)))
        if day_start < day_end:
            _assert_coach_slot_available(
                db,
                coach_id,
                cursor,
                day_start,
                day_end,
                exclude_personal_block_id=exclude_personal_block_id,
            )
        cursor += timedelta(days=1)


@app.get("/api/coach/personal-blocks", response_model=list[CoachPersonalBlockOut])
def coach_list_personal_blocks(
    coach_id: int | None = None,
    day: date | None = None,
    from_date: date | None = None,
    to_date: date | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> list[CoachPersonalBlockOut]:
    """[F003][S003] List coach private calendar marks（其他事項）."""
    # [F003][S003] Staff may inspect all busy periods; coach access remains owner-scoped.
    cid = _resolve_coach_id_param(db, user, coach_id) if coach_id is not None or user.role == "COACH" else None
    q = db.query(CoachPersonalBlock)
    if cid is not None:
        q = q.filter(CoachPersonalBlock.coach_id == cid)
    if day is not None:
        start = datetime.combine(day, time(0, 0))
        end = datetime.combine(day, time(23, 59, 59))
        q = q.filter(CoachPersonalBlock.start_at <= end, CoachPersonalBlock.end_at >= start)
    else:
        if from_date is not None:
            q = q.filter(CoachPersonalBlock.end_at >= datetime.combine(from_date, time(0, 0)))
        if to_date is not None:
            q = q.filter(CoachPersonalBlock.start_at <= datetime.combine(to_date, time(23, 59, 59)))
    rows = q.order_by(CoachPersonalBlock.start_at.asc()).all()
    # [F003][S003] Redact at the API boundary, not merely in the staff UI.
    result = [_personal_block_out(r) for r in rows]
    if user.role != "COACH":
        for block in result:
            block.notes = None
    return result


@app.post("/api/coach/personal-blocks", response_model=CoachPersonalBlockOut)
def coach_create_personal_block(
    payload: CoachPersonalBlockCreate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> CoachPersonalBlockOut:
    """[F003][S003] Create a private calendar block — 其他事項（可跨日）or 新學生試堂."""
    cid = _resolve_coach_id_param(db, user, payload.coach_id)
    kind = payload.kind if payload.kind in ("personal", "trial") else "personal"
    title = (payload.title or "").strip()
    student_phone = None
    if kind == "trial":
        if payload.all_day or (payload.end_day is not None and payload.end_day != payload.day):
            raise HTTPException(status_code=400, detail="試堂不可跨日，請選單一日期時段。")
        if len(title) < 2:
            raise HTTPException(status_code=400, detail="請輸入試堂學生姓名。")
        digits = "".join(ch for ch in (payload.student_phone or "") if ch.isdigit())
        if len(digits) < 8:
            raise HTTPException(status_code=400, detail="請輸入有效的試堂學生電話。")
        student_phone = digits
    else:
        title = title or "其他事項"
    start, end = _resolve_personal_block_interval(payload)
    _assert_initial_staff_booking(start, end)
    _assert_personal_block_range_available(db, cid, start, end)
    row = CoachPersonalBlock(
        color="red" if payload.kind == "trial" else payload.color,
        coach_id=cid,
        title=title,
        notes=(payload.notes or "").strip() or None,
        kind=kind,
        student_phone=student_phone,
        start_at=start,
        end_at=end,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return _personal_block_out(row)


@app.delete("/api/coach/personal-blocks/{block_id}")
def coach_delete_personal_block(
    block_id: int,
    coach_id: int | None = None,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> dict:
    """[F003][S003] Remove a private calendar block."""
    cid = _resolve_coach_id_param(db, user, coach_id)
    row = db.get(CoachPersonalBlock, block_id)
    if row is None or row.coach_id != cid:
        raise HTTPException(status_code=404, detail="Personal block not found.")
    db.delete(row)
    db.commit()
    return {"ok": True, "id": block_id}


@app.patch("/api/coach/students/{student_id}/signature")
def coach_update_student_signature(
    student_id: int,
    payload: CoachSignatureUpdate,
    db: Session = Depends(get_db),
    user: AppUser = Depends(require_staff_for_coach_routes),
) -> dict:
    """[F003][S004] Coach updates assigned student's digital signature (canvas PNG data URL)."""
    student = db.query(Student).filter(Student.id == student_id).first()
    if not student or _is_deleted(db, "students", student.id):
        raise HTTPException(status_code=404, detail="Student not found.")
    if user.role == "COACH":
        row = _coach_row_for_user(db, user)
        if row is None or not _coach_teaches_student(db, row.id, student_id):
            raise HTTPException(status_code=403, detail="You may only update signatures for your assigned students.")
    _apply_signature_image(student, payload.digital_signature)
    record_activity(db, student, "coach_signature_update", student_id)
    db.commit()
    return {
        "ok": True,
        "student_id": student_id,
        "signature_image_url": _signature_image_for_member(student),
    }
