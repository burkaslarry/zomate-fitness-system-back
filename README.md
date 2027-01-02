# Zomate Fitness Backend

`[F003][S001]` Partner search exposes linked primary names (no primary contact details) for shared-credit labels.
第二位學生搜尋結果提供配對主學生姓名，供共用堂數提示顯示。

`[F002][S003][F003][S001]` Public check-in choices expose each course's remaining
credits, the linked primary student's name, and whether it is shared. Partner search results
flag shared packages instead of treating a zero personal ledger as zero shared credit.
1:2 第二位學生簽到選項使用主學生套餐餘堂；不轉移堂數、不更改共同簽到只扣一次規則。

`[F008][S005]` Coach roster batches ledger balances, booked slots, overrides, attendance and legacy paper facts. Legacy shell repairs flush once and commit after projection only when changed, avoiding per-student ORM expiration. No cross-request balance cache; response and access rules unchanged. 教練名單批次讀取堂數、預約及舊套票資料，避免逐學生 commit 造成重查；不使用跨請求結餘快取，保留原有回傳及權限。Regression: `tests/test_coach_student_payload.py`.

`[F004][S002]` Later coach installment proofs require a valid collection branch and
payment method. Store branch on the receipt (nullable for legacy records), never on
the student/course; payment projections display the proof's collection metadata.
教練提交第二期及之後付款證明須填分店及付款方法；每筆收據獨立保存，舊紀錄兼容。

`[F008][S002]` Schedule query optimization: batch category links/aliases, overrides and
attendance per coach request; reuse confirmed slots and redeemed credits, and calculate
historical package totals once per displayed course. SQL date pruning includes scheduled
and rescheduled overrides moved into the window before applying the existing result cap.
排程以批次查詢分類、改期及出勤，同一請求重用課程堂數；日期篩選保留移入時段的課堂，
不使用跨請求快取或 materialized view，保留即時堂數及雙人單次扣堂規則。

`[F005][S003]` Only explicitly listed payment mutation routes wake the background payment
projection; login, check-in, scheduling and message retries do not. `[F004][S002]`
Payment projections share category labels/links only within their own call, clearing the
lookup scope even on failure. 只由付款相關操作觸發提醒核對；分類查找僅在一次計算內重用，
結束即清除，避免無關操作造成全量付款查詢。

`[F003][S009]` Master-admin single-session cancellations share the admin notice-window
exemption, including past unchecked lessons. Omitted coach IDs resolve from the booking
for Master staff as well. Attendance and coach-ownership locks remain enforced.
Master 帳戶取消過期未簽到課堂不受 24 小時限制；只取消所選一堂，保留簽到及權限保護。

`[F005][S003]` Admin payment alerts: configure `ADMIN_PAYMENT_ALERT_COACH_ID` to the verified Fung Lo coach id; existing WhatsApp credentials/language apply. Successful API mutations wake a background check immediately after the response; startup and a 24-hour idle fallback reconcile missed signals. First run establishes a silent baseline. An increased dashboard pending-confirmation count with previously unclaimed payment ids sends `zomate_admin_await_payment_process` with coach name and current count. Durable claims prevent repeats after removal/resubmission or restarts. Failures require manual review/retry; uncertain sends remain locked. No recipient is guessed. Concurrent writes may coalesce into one notification showing the latest total, not one message per intermediate count.

`[F005][S003]` 成功提交資料後即時背景核對首頁「待 Admin 確認付款」；數字上升且有未通知付款先發送指定範本。每日閒置後備及啟動時亦核對，但不重發已認領付款。首次建立基準不發送；停機期間無法即時通知，恢復時補做比較。同期多筆提交可合併為一則最新總數通知；實際送達由 Meta 決定。
快速開始：設定已核實 Fung Lo 教練 ID 至 `ADMIN_PAYMENT_ALERT_COACH_ID`；沿用 WhatsApp 憑證及語言。每 30 秒監察 dashboard 同一待確認資料，首次只建基準；新增且筆數增加先發送，參數為教練姓名及現時筆數。減少、刷新、重啟不重複；失敗留紀錄供人工核對，未確定結果不自動重發。不會按名稱猜收件人。

`[F007][S001]` Quick start: new staff logins expire 30 days after login (fixed, not sliding). Log in again after this update to receive the longer lifetime; existing sessions retain their expiry. Logout, account disabling and session revocation remain enforced. 快速開始：職員新登入固定有效 30 日，不隨使用續期；更新後重新登入先套用，現有登入到期時間不變。登出、停用及撤銷登入仍然生效。

`[F004][S002]` Coach payment rows suppress category-plan mirrors only via same-student explicit course-ledger links; legacy shells use the plan upload route. `is_installment` drives payment-mode chips. 教練付款按明確課程關聯去重，舊課程保留分期上載；不同報名及無關類別不合併。

`[F003][S009]` Admin rescheduling/cancellation is exempt from the 24-hour notice window, including past unchecked lessons. Attendance locks and assigned-course validation remain. 管理員改期／取消不受提前 24 小時限制；已簽到保護及課程驗證不變。

`[F004][S002]` Coach student payments expose `amount_to_collect`, `amount_pending_confirmation` and `amount_outstanding` per course/category plan. Uploaded evidence stays separate from confirmed payment; unknown periods return null rather than zero. 教練付款 API 按課程／分期計尚欠金額，待確認證明不重複收款；未知金額不當零。

`[F002][S003][F011][S001]` Quick start: deploy the API first. Startup adds `course_ratio` and backfills unset legacy categories from names, aliases and duo links. Name-only create/rename recognizes `1:2` / 一對二 at save time; enrollment reads only the persisted ratio. `1:20` is not paired. Existing enrollment prevents changing a category's ratio; removing paired wording preserves its existing ratio.
快速開始：先部署 API；啟動新增比例，僅為未設定舊種類按名稱、別名及雙人關聯補值。新增／改名含 `1:2` 或「一對二」自動保存比例；報名只讀已存比例，`1:20` 不會誤判。已有報名不可轉換比例；移除雙人字眼仍保留原比例。

`[F007][S002]` CVE-2026-137940: Pillow is pinned to official upstream fix `f1d7ae17507a9131ee5f7599dd045a6ef4d40e08` until a patched stable release is available. Docker installs compiler/JPEG/zlib build dependencies. `tests/test_pillow_security.py` verifies both overflow operations in a child process. Pillow 鎖定官方修補 commit，等待穩定修補版；測試驗證除法及餘數不會令程序崩潰。

`[F002][S001]` Category rename history preserves aliases; startup recovers aliases from explicit same-student package links. Admin payments, installments, student rosters/history and duo cards use current names; seed startup no longer recreates renamed categories. Existing financial records, package titles and sent messages are not rewritten. 類別改名保留別名，啟動時按明確套票關聯補回舊名對照，統一付款、分期、學生及雙人套票顯示；不改交易或已發訊息。

`[F002][S001]` Live coach calendar, package cards, pending bookings, payment overview and attendance history resolve current category names through the persisted category-enrollment link before title/skill fallbacks. Historical stored package titles and sent messages are untouched. 教練日曆、套票、待排程、收費及出勤顯示先按既有類別關聯取最新名稱，不改歷史套票標題或已發訊息。

`[F005][S003]` Payment/course-start dates include `(第X堂)`, where X is displayed
lessons attended plus one; existing Meta templates remain unchanged. Dates awaiting
scheduling remain unchanged. 開課／付款通知日期加上「第 X 堂」（已上堂數＋1），待安排文字不變。

`[F005][S004]` Staff may POST `/api/admin/whatsapp-logs/{id}/resend` for failed logs.
Startup creates the retry table; original payloads, actor, attempt count and Meta acceptance
are retained. Accepted/in-flight/uncertain retries lock against duplicate sends; opt-out wins.
職員可補發失敗通知；啟動建立重送紀錄表，保存原參數、操作者及結果，避免重複並尊重學生通知設定。

`[F003][S003]` Personal calendar blocks persist a validated named colour; trials force red. Startup adds the colour column with slate for existing blocks. 私人事項保存指定色票，試堂固定紅色；啟動時新增顏色欄位，舊事項預設灰色。

`[F004][S002]` First-payment lesson deductions now create dated attendance for explicitly booked, non-future sessions, including 1.5-hour sessions. `[F008][S004]` Coach monthly reports count these without QR; existing check-ins are reused without another debit. General paper-count adjustments remain separate. Historical synthetic dates require reconciliation before any repair.
首期付款扣堂同步建立實際已排日期出勤（支援 1.5 堂），計入教練月結；已簽到不重複扣堂。未上課填 0；舊有手動日期須先核對再補記。

`[F007][S002]` Startup upgrades historical integer lesson ledger storage to numeric(10,1). `[F003][S005]` Course cards, duo mirrors and coach package summaries use duration credits; unbooked capacity subtracts booked hours. `[F004][S002]` `scripts/repair_mandy_fractional_credit.py` appends an audited, idempotent +0.5 correction for proven rounded debit 250.
啟動時將舊整數堂數帳本升級至一位小數；課程卡、一對二同伴、教練總覽按時長計算，待排堂數扣除已排時數。Mandy 修正腳本只補回已證實多扣的 0.5 堂，保留原帳及審計紀錄。

`[F002][S003]` Course installment amounts accept finite non-negative values, including zero; their positive sum must match the supplied course total. Two-period packages use the existing installment/PIN flow.
課程分期接受 $0，拒絕負數或無效金額；各期正數總和須符合課程總額。兩期沿用現有分期及 PIN 流程。

`[F004][S002]` Confirmed renewal payments hide matching category first-period mirrors, not unrelated purchases. `[F002][S003]` Course prior attendance is debited once; category synchronization only records its paper count. `[F003][S003]` Staff may list all coach busy blocks, with private notes redacted by the API; owners retain their notes.
已確認購買紀錄不重複顯示同一課程首期鏡像；開課已上堂數只扣一次，種類同步只保存紀錄。職員可查看所有教練私人事項時段，但 API 不傳回私人備註。

`[F004][S001]` Quick start: authenticated `GET /api/admin/summary` includes `payment_summary` for Hong Kong daily/monthly confirmed funds and all pending amounts. Course payment snapshots and category installments are deduplicated; proof upload alone is excluded. Unknown amounts and undated historical confirmations have separate counts.
快速開始：登入後呼叫摘要接口，`payment_summary` 提供香港時間每日／每月已確認金額及所有待確認總額；課程及種類分期去重，單純收據上傳不算確認；缺金額及歷史確認日期另列筆數。

### [F005][S003] WhatsApp package counts / WhatsApp 按 package 堂數

Payment and booking notifications use the selected package's attendance and balance. Imported prior attendance belongs only to the original legacy shell; a fresh 10-lesson renewal starts at attended 0 / remaining 10 even when linked to the same ledger. Existing message templates are unchanged.
付款及排堂通知只計所選 package；舊帳已上堂數只屬原有舊 package，新續會 10 堂顯示已上 0／餘下 10。沿用現有 message template。

### [F003][S009] Coach single-session cancellation / 教練取消今堂

Staff proxy cancellation resolves a missing coach ID from the stored booking and commits the cancelled override; coach ownership checks remain enforced. 職員代取消可由後端按預約查出教練並儲存取消狀態，毋須依賴前端額外傳送 coach ID；教練所屬權限維持。

Assigned coaches and authorized staff can proxy-cancel an unchecked single lesson before or after its start/end. Ownership, attendance locks, other lesson dates, PIN and payment records are preserved; the audit records actor and whether the lesson had started. Rescheduling rules are unchanged.
所屬教練及有權職員可代取消未簽到單堂，即使已過開始／完結時間；保留所屬權限、簽到鎖定、其他課堂、PIN 及付款，審計記錄操作者及是否過時。改期規則不變。

`[F008][S005]` Coach student records include saved onboarding basics (HKID prefix only, email, Chinese name, nickname, gender, health notes, birthday and emergency contacts) after ownership verification. 教練學生詳情經權限驗證後提供已儲存報名基本資料；身份證只回傳頭 4 碼。

### [F001][S001] English name / 英文名

New member registration accepts an optional English name in the existing `nickname` field. Coach roster, student detail and lesson projections show the English name followed by the parenthesized full name (alan chan + chan tai man → Alan Chan (Chan Tai Man)), without rewriting stored legal names. Blank or omitted English names show the full name alone.

新入會英文名為選填，沿用 `nickname` 欄位；有填時教練學生列表、詳情及課堂顯示英文名（全名），例如 Alan Chan (Chan Tai Man)。原有法定姓名不變，留空則沿用全名。

### [F008][S006] Booking remarks / 預約備註

New booking endpoints accept optional `booking_remark` (max 2,000 characters), saved atomically with that single booking. `PATCH /api/coach/enrollments/{id}/sessions/{original_date}/remark` edits or clears it after validating the assigned coach and actual booking. Session rows return the note by immutable original date, so it follows rescheduling. Notes do not change attendance, credits, payment or send notifications.

新增預約可填備註；教練可在每日課堂卡新增、修改或清空，已上課亦可記錄。備註跟隨該次原始預約，改期不會遺失，亦不套用到其他堂。新資料表由既有啟動建表流程建立，無歷史資料回填。

### [F007][S004] Dual workspace / 同一帳戶切換工作台

`POST /api/auth/workspace` accepts `master` or `coach`. Only a master account with an explicitly verified `workspace_coach_id` can switch. Session mode is persisted server-side; coach mode uses a detached, restricted identity with the original actor ID. Account events use `zomate_fs_workspace_audit`, not student payment logs.

Quick start: deploy the additive schema first, verify Zoe's coach ID, preview `scripts/link_master_workspaces.py --zoe-coach-id ID`, then use `--apply` only after review. This retains funglo's password/profile, disables the old masterfung login without deleting history, and requires fresh login for affected accounts.

快速開始：先部署新增欄位，核對 Zoe 教練 ID，預覽上述指令後才加入 `--apply`。Fung 使用 `funglo` 原有密碼；舊 `masterfung` 停用但保留歷史。教練模式只可存取本人資料，普通教練不可自行提升 Master 權限。

`[F008][S005]` Session lesson_no stays tied to original booking order across date filters and rescheduling. Original imported packages include paper lessons before the scheduled series, so the last lesson remains 10/10.
課堂次序按原有排程順序，切換日期及改期後維持不變；舊 package 計入匯入前堂次，最後一堂顯示 10/10。

`[F003][S005]` Coach package facts expose course total, confirmed received amounts and package-linked payment dates. Unknown historical amounts/dates remain null. Session display totals include original paper lessons without changing redemption capacity; renewal totals stay independent.
教練學生詳情顯示課程總額、已確認收款及 package 付款日期；歷史未有記錄的資料保留空值。課堂顯示總數包含原有紙本已上堂數，扣堂容量及續約總數維持獨立。

`[F003][S005]` Student activity history includes real attendance with course and lesson date; manual corrections are labelled separately.
學生活動紀錄包含實際簽到、課程及上課日期；Master 補登與真實簽到分開標示。

`[F003][S005]` Coach roster package totals and usage include imported prior lessons only for the original legacy shell; a linked 10-lesson renewal stays 10 lessons.
教練「Package 進度」按各 package 計算；舊帳已上堂數只計入原有舊 package，續會 10 堂維持總 10 堂，不加上舊帳 8 堂變成 18。

### [F003][S002] Package-bound check-in / 按課程簽到
Check-in accepts `course_id` and verifies that the PIN belongs to the selected package.
Completed packages are excluded from today's picker. Imported prior attendance belongs only to legacy shells, never renewals.
簽到核對所選課程與 PIN；用完的課程不再提供簽到。舊帳已上堂數只屬舊 package，不套用於續約。

### [F008][S005] Calendar package credits / 日曆剩餘堂數
`GET /api/coach/sessions` returns `remaining_lessons` per package using duration-aware redemption.
日曆按 package 計算餘下堂數，保留半堂數值，不混合新舊 package 餘額。
Attendance ledger: unchecked lessons remain `upcoming` through their scheduled HKT end;
only after that time are they `absent`. 出勤預設未簽到，過了實際下課時間仍未簽到才顯示缺席。

FastAPI + SQLAlchemy 2.x backend for the Zomate Fitness management system. All persistent data goes through PostgreSQL via `DATABASE_URL`.

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
alembic upgrade head
python scripts/seed_phase1.py
uvicorn app.main:app --reload
```

`python run.py` is also available for local development.

### [F004][S002][S007] Payment confirmation and package counts / 付款確認及套餐堂數

[F004][S001] Admin summary exposes `pending_payment_confirmations`, counted from the same `pending_confirmation` payment records as the actionable payment queue (including full payments). Master/Admin see the same count; confirmed payments leave the queue.

後台首頁「待 Admin 確認付款」使用付款紀錄同一待確認狀態計數，涵蓋全額付款；確認後移出清單。

Admin confirmation accepts optional `deduct_lessons` (integer, default `0`, first period only) on `PATCH /api/admin/courses/{id}/installment-paid` (`student_id`, `installment_no`) and `PATCH /api/admin/installment-plans/{id}/payments/{no}/confirm` (`amount` optional). Proof must be an existing, non-deleted receipt owned by the student and explicitly linked through the course, its renewal (first period only), or its category installment period. Confirmation and the optional historical attendance/ledger debit commit together; replay does not debit again.

`PATCH /api/admin/courses/{id}/lesson-counts` is ADMIN-only; body: `attended_lessons` (absolute integer), optional `reason`. It preserves real check-ins, adjusts only tagged historical rows, audits the actor and before/after counts, and posts the matching ledger difference. Response: `ok`, `course_id`, `student_id`, `total_lessons`, `attended_lessons`, `remaining_lessons`, `lesson_balance`. Counts cannot exceed package capacity or consume credit reserved for booked sessions.

`GET /api/admin/payment-records` and its `export.csv`, `export.zip`, `export.fung.csv` endpoints accept `start_date`, `end_date` (inclusive Hong Kong `YYYY-MM-DD`), `coach_id`, and `sort_order=asc|desc` (default newest first), alongside `status`, `q`, and `month`. The chronological field is the existing HKT `created_at` projection (installments use paid/upload/due date).

管理員確認付款可選填首期 `deduct_lessons`（預設 0）；收據必須屬於該學生並明確關聯本課程／首期續會／該期種類付款，確認及扣堂同一交易保存，重試不重扣。管理員可用 `lesson-counts` 修正絕對已上堂數，系統保留真正簽到、記錄稽核及帳簿差額。付款清單及匯出支援香港日期起訖、教練及時間排序。

## Environment

### [F003][S005] Course lesson history / 逐堂記錄

Master-only corrections: course lesson totals and manually entered attendance dates are audited.
`PATCH /api/admin/courses/{id}/lesson-counts` accepts an optional total; manual attendance dates
use `PATCH /api/admin/courses/{id}/attendance/{attendance_id}/date`. Real check-ins remain protected.
只有 Master 可修正總堂／已上堂數及補登簽到日期；普通 Admin 不可直接改堂或於確認付款時扣首堂。
學生頁點擊課程即可操作，修改須填原因；補登日期需核對實際上課日。

`GET /api/admin/students/{student_id}/courses/{course_id}/lessons` is read-only and
requires ADMIN/CLERK authentication. It validates the student's course ownership (including
explicit shared-package partners), returns confirmed bookings, cancellations and course-scoped
attendance, and never creates weekly dates or exposes PINs.

逐堂記錄只供職員查看，必須驗證學生與課程的所屬關係；一對二同伴只可查看已連結共用課程。
已取消及實際簽到日期保留，未排課不推算日期。測試：`.venv/bin/python -m pytest tests/test_course_history.py`。

### [F004][S002] Official receipt PDF / 正式收據

Admin and coach receipt downloads read payment method, amount, purchase type/lesson count,
record date, student name and telephone from the selected database records. The header uses
a centered bold company name and bilingual Tsim Sha Tsui and Morrison Street addresses.
Chinese glyphs are embedded using the bundled SIL-licensed Noto Sans TC font.

收據付款方式、金額、報堂及堂數、日期、姓名、電話均讀取實際記錄，不使用預覽固定值。
公司名稱置中粗體，列出尖沙咀及摩利臣街中英文地址；課程描述不帶教練姓名或內部備註。
中文字型嵌入 PDF，舊檔須重新下載。驗證：`.venv/bin/python -m pytest tests/test_official_receipt_pdf.py`。

- `DATABASE_URL`: PostgreSQL connection string.
- `UPLOADS_DIR`: local storage root for photos and receipts, default `./uploads`.
- `ACTIVE_MEMBER_DAYS`: active badge window, default `30`.
- `FRONTEND_ORIGIN`: comma-separated allowed Next.js origins.
- `PUBLIC_BASE_URL`: public backend URL for keepalive self-ping.
- `KEEPALIVE_ENABLED`: set `true` on Render if the service should self-ping `/api/health`.
- `REGISTER_OTP_MOCK_CODE`: optional fixed registration OTP for local verification.

Uploads are served from `/uploads/**`. WhatsApp/SMS integrations are mocked in dev. The OTP adapter has a `TODO(Twilio)` seam in `app/otp_sms.py` for a future Twilio Verify / SMS provider.

## Database

Schema changes are managed by Alembic under `alembic/versions/`.

```bash
alembic upgrade head
python scripts/seed_phase1.py
```

The seed script is idempotent and populates the Phase-1 course categories:

- 新學生一對一
- 新學生一對二
- 續會學生一對一
- 續會學生一對二
- 自帶學生一對一
- 自帶學生一對二

Course categories use `is_deleted` for soft delete / hide-show. Default is visible (`is_deleted=false`).

## Feature codes (`Features Fxxx:… -- …`)

Module headers and `app/main.py` use block comments linking behavior to shorthand codes:

| Code | Scope |
|------|-------|
| F001 | `app/health_app.py` — liveness payload for `/health` and `/api/health` |
| F002 | `app/logutil.py` — structured JSON-ish log lines + `instance_id` |
| F003 | `app/config.py` — `Settings` from env (.env / Render) |
| F004 | `app/keepalive.py` — optional self-ping to `PUBLIC_BASE_URL` |
| F005 | `app/timezone.py` — Asia/Hong_Kong wall-clock for attendance dates |
| F006 | `app/otp_sms.py` — OTP provider seam (mock; Twilio TODO) |
| F007 | `app/register_public.py`, `app/pin_util.py` — QR/member OTP + hashed PIN |
| F008–F014 | Implemented in `app/main.py` — staff onboarding, courses/PINs, check-in ledger, categories, finance reports |
| F015 | `components/backend-shell.tsx` (frontend repo) — admin chrome / navigation |
| F016 | `scripts/verify_f01_f04.py` — HTTP regression harness for stories F01–F04 |

Product verification stories **F01–F04** (scripts and pytest) intentionally stay separate from the **F001+** engineering codes above.

## API Docs

Swagger UI: `http://localhost:8000/docs`
ReDoc: `http://localhost:8000/redoc`
Health: `GET /api/health`, readiness: `GET /api/health/db`

## Core Feature Verification (F01-F04)

Run these after setting `DATABASE_URL` and applying migrations:

```bash
# Unit and integration slices
pytest tests/ -q

# End-to-end API story against a running backend
python3 ../scripts/verify_f01_f04.py http://127.0.0.1:8000
```

The F01-F04 verifier creates unique test data and checks:

- **F01 onboarding**: `POST /api/v1/students/register`, policy/PAR-Q payload, public student search.
- **F02 trial/course**: `POST /api/trial-purchase`, course creation, class PIN allocation, category enrollment with installments.
- **F03 QR check-in**: `POST /api/checkin` using a **course-specific class PIN** and duplicate check-in rejection.
- **F04 finance**: sales report, expense entry, coach attendance report, session ledger response.

## Operational Notes

- Student account PIN is legacy display only; check-in now uses **one class PIN per course enrollment**.
- Coach/admin trial quota is stored on the student as `coach_trial_quota_remaining` and defaults to `1`.
- Keepalive liveness uses `/api/health`; readiness with DB remains `/api/health/db`.

## [F005][S003] WhatsApp templates / WhatsApp 範本

### [F003][S007] Package isolation / 套票隔離

[F004][S002] `scripts/backfill_payment_timestamps.py` previews confirmed uploaded payments missing `paid_at`. Explicit `--apply` persists the current UTC timestamp once, with an audit entry and `paid_at_source=backfilled_current_timestamp`. Existing dates and payments without matching student proof remain unchanged. No notifications are sent.

按用戶要求，有上傳且已確認付款但缺少 `paid_at` 的紀錄，以補記當刻時間存入一次，附來源及 audit；原有日期及無憑證紀錄保留，不發通知。

Release tag: `prod/1.33` (2026-12-03). Scope: package credit isolation, historical paper attendance, coach receipt attribution and waived-proof payment display. Production data correction was applied once for the verified renewal reset; the repair script is idempotent and is not run by deployment.

版本標籤：`prod/1.33`。舊套票勾選「無需上傳付款證明」後經 Admin 確認，仍屬已付款；豁免狀態獨立顯示，不能借用新套票收據。正式 PDF 只在有該套票付款來源時提供。

Renewals retain the category link for classification only; they never reset the original paper total, imported attendance or installment history. Legacy shells recover pre-renewal paper facts from audit records. Check-in and next-lesson booking enforce the selected package's own remaining credits even when the account has credits from another purchase. Coach detail exposes all packages with scoped payments, remaining credits and official receipt availability.

續約不重設舊套票已上堂數、不退回歷史扣堂；已完成套票不能借新套票餘額繼續簽到／排課。學生詳情保留全部歷史套票，各自列出付款及收據。

Course updates / 課程更新：`app/main.py` notifies students after committed coach/branch changes, total/attended/remaining credit corrections and manual attendance date corrections. Unchanged saves do not notify. `app/whatsapp_business.py` explicitly defaults `student_course_updated` → `zomate_student_course_updated` (`zh_HK`; student_name, course_title, update_item, before_value, after_value, remarks) and `booking_cancelled` → `zomate_booking_cancelled` (`zh_HK`; student_name, course_title, lesson_datetime). Environment mappings override these defaults. Meta names must match the approved templates exactly; no historical messages are replayed.

轉教練／分店、堂數及補登出席日期更正，資料提交後通知學生；無更改不重發。上述兩款範本有明確預設對應，環境設定優先；範本名稱須與 Meta 批准名稱完全一致。預約及改期維持付款範本與「已更新」時間後綴，不補發歷史通知。

Use the root README traceability matrix for this integration. The automated sender is **+852 9756 8105** (Phone Number ID `1292795760587834`, WABA `1623067752857830`). Store the System User token only in server environment variables.

系統通知用 **9756 8105**；人手查詢維持 **6052 9291**。以下四款 `zh_HK` / `UTILITY` 範本於 2026-10-13 獲 Meta 批准：

| Internal key | Meta template | Body variables |
|---|---|---:|
| `payment_student_pending` | `zomate_payment_pending` | 7 |
| `payment_student_installment` | `zomate_payment_installment` | 12 |
| `payment_student_full` | `zomate_payment_full` | 10 |
| `payment_coach` | `zomate_payment_coach` | 11 |

Merge these mappings into `WHATSAPP_TEMPLATE_MAP` and preserve `booking_confirmation`. The root artifact `output/whatsapp-templates/template-map.json` contains the exact ordered context fields. `next_lesson_date` currently means the enrollment start date, so the Meta wording is 課程開始日期. `amount_paid` is labeled 付款記錄金額 because the current receipt context may represent one payment rather than a cumulative total. Empty values render as `—`; multiline notes are flattened for Meta.

Quick check / 快速驗證：log in as `masterzoe`, then POST `/api/admin/whatsapp/test-send` with `phone`, `template_name`, `language_code`, and ordered `body_parameters`. Only username `masterzoe` with role `ADMIN` or `MASTER_ADMIN` may call this test endpoint; other authenticated users receive 403 and anonymous callers receive 401. This restriction applies to test sends; existing business notification permissions remain separate.

Run `python -m pytest tests/ -q` in the project virtual environment. Test database fixtures use isolated SQLite, never production PostgreSQL. Template-send tests verify authentication, recipient normalization, variable order, and whitespace handling without contacting Meta.

### Trigger rules / 實際觸發

`POST /api/renewals`, member/staff receipt upload, and `/api/admin/students/{student_id}/send-payment-reminder` invoke `send_payment_whatsapp_notifications`. Coach receipt upload uses the same helper with `notify_coach=false`. Receipt uploads respect `send_whatsapp`; student consent is checked by `log_whatsapp`.

| Condition | Internal template key |
|---|---|
| `receipt_confirmed=false` | `payment_student_pending` |
| `receipt_confirmed=true`, installment recognized | `payment_student_installment` |
| `receipt_confirmed=true`, no installment recognized | `payment_student_full` |
| Notifications enabled, `notify_coach=true`, matching enrollment/coach/phone present | Additional `payment_coach` |

Receipt upload sets `receipt_confirmed=true` immediately; it does not wait for independent finance approval. The registration wizard calls `/api/renewals` before creating the new enrollment, so initial notifications may use a previous enrollment or lack the new PIN/installment state. Do not treat these four send tests as acceptance of enrollment association or monetary calculations. These templates have no daily/check-in scheduler; installment notes are message text only.

以上係現時程式行為，唔係「會計確認後先發」嘅承諾。上傳收據預設可即時發學生／教練通知；教練自行上傳只發學生版。正式報 Course 流程仍須驗收新課程、PIN、分期及金額。發送測試只限 masterzoe，正常業務通知沿用原權限。

Release `c4368e206466a59729f4d11ed37f409f0f67ab42` was pushed and deployed Live on Render on 2026-10-13. All 50 tests passed and requirements audit was clean. All four test calls returned `ok=true`, `dry_run=false` and message IDs; the user confirmed all four handset deliveries. Synthetic test bodies did not create real payment records. Course title remains a dynamic context parameter, not a fixed test label.

<!--
Repository maintenance: GitHub remotes use the burkaslarry-GitHub SSH alias,
which selects this account's SSH key and connects over port 443.
-->

### [F003][S003] 簽到通知範本選擇（2026-10-13 更新）

使用者已確認使用四款原文：開課、教練確認排課、成功簽到及補收據，按同一課程付款狀態選學生版，再同步教練版。`[F005][S003] app/course_payment_state.py` 保存課程總額／累計付款／收據；`app/payment_notifications.py` 按本課程算尚欠、注入動態資料。`[F003][S003] perform_lesson_checkin` 先提交扣堂及出勤，再通知；重複簽到不重發。`[F002][S001] _create_course_impl` 先保存新課程／PIN 及 linked checkout，再通知。八位香港電話及手動連結均預設 +852。

English: earlier rollout limitations above describe the previous release. This revision requires explicit WhatsApp consent; defers checkout notifications until the new course/PIN exists; scopes money to that course; and notifies both recipients on coach receipt uploads. The fixed four bodies cannot be overridden in the preview editor. 61 tests and an isolated API drill passed (FPS 3 × HKD 3000; two check-ins; duplicate 409; unpaid PIN 403). This revision is prepared for release; production deployment is not yet verified.


### [F003][S002] Latest SOP / 最新流程 - 2026-10-19

首期未付款仍發五位 PIN，僅限首期堂數；第二／三期由 Admin 確認足額後發新 PIN，舊 PIN 不可跨期。學生／教練上傳收據不自行解鎖；Admin 確認會同步原有學生／教練通知，重複確認不換碼、不重發。學生詳情頁提供持續確認入口。

English: first-term credit is distinct from paid status; later PIN issuance is gated by Admin confirmation and the current lesson tranche. Provider-stub regression tests cover these rules. No new live WhatsApp test is implied.

## [F001][S003] Numbers CSV member import / Numbers 會員 CSV 匯入

Upload the original Numbers-exported CSV at Student Management → Import CSV / Excel. Leading blank lines and `Table 1` / `表格 1` title rows are removed before existing Fung/system header mapping. Quoted names containing commas are preserved. Re-import matches normalized HK phone plus name; it does not create duplicate students. Omitted balance/profile columns preserve existing values; an explicitly supplied `lesson_balance=0` remains an intentional balance adjustment.

可直接上傳 Numbers 輸出嘅原始 CSV，唔使人手刪除 `Table 1` 標題。系統按姓名及電話核對新增／更新；同電話不同姓名會略過並顯示原因。名單冇堂數／email 等欄位時，重匯入會保留現有資料。操作及驗證見 [CSV 匯入說明](docs/CSV-IMPORT.zh-Hant.md)。

### [F003][S004] Same-day staff booking / 職員即日排堂 (2026-10-23)
Assigned coaches and authorized staff can make a first booking for today, including a slot already in progress but not ended (Hong Kong time). Open the coach portal, select today and an unexpired slot, then use the student's current PIN for same-day check-in. Past/ended slots, conflicting bookings and edits through first-confirmation are rejected. The 72-hour replacement-slot and 24-hour cancellation/change rules, Today-only PIN, installment payment gates and duplicate attendance protection remain enforced.

獲授權教練／職員首次排堂可選今日，包括已開始但未完結時段（香港時間）。教練首頁選今日、未完堂時段並確認，學生可用當期 PIN 即日簽到。已完堂、撞堂及重複確認整個課程會被拒絕；改期新時段仍須提前 72 小時，改期／取消仍須提前 24 小時。Today-only、後續分期付款及防重複扣堂規則繼續生效。

### [F003][S002][S009] Explicit lessons / 逐堂排程 (2026-10-23)
Coach-approved initial slots may be today or tomorrow. Each next lesson must be explicitly booked using “排下一堂”; inferred weekly dates do not allow check-in. A successful attendance locks that course/day, disappears from the student picker and cannot be rescheduled/cancelled. Concurrent redemption is serialized by a student row lock. The existing one check-in per course per Hong Kong calendar day remains. Legacy first appointments and explicit reschedules are retained; no records are deleted.
教練可安排即日／翌日上堂；往後每一堂須按「排下一堂」獨立確認，系統不再以推算每週日期開放簽到。未排堂拒絕簽到；完成後隱藏及鎖定該堂，不可改期／取消或重複扣堂。保留同一課程每日一次簽到限制，舊首堂及明確改期保留，沒有刪除記錄。

### [F005][S003] 「排下一堂」WhatsApp 上堂時間 / next-lesson booking date (2026-11-30)
`send_schedule_booking_whatsapp` accepts `lesson_start` so 「排下一堂」uses the `CourseSessionOverride` slot in the message (e.g. 12/9), not `enrollment.scheduled_start` (series/first lesson, e.g. 11/30). Calendar was already correct; only the WhatsApp copy was wrong.
「排下一堂」WhatsApp 的「上堂時間」改為傳入剛排的堂次；不再誤用課程系列開始日。Calendar 本來已對，只修通知文案。

### [F005][S003] Student booking delivery / 學生排課通知 (2026-12-02)

Student booking/rescheduling in `app/payment_notifications.py` uses existing payment mappings: no installments + unpaid → `payment_student_pending`; no installments + paid → `payment_student_full`; installments, paid or unpaid → `payment_student_installment`. The selected course supplies money, PIN and counts; the actual booked slot supplies `next_lesson_date`. Coach booking notifications retain `schedule_booking_coach`. The temporary generic booking fallback has been removed. Tests: `tests/test_booking_payment_templates.py`. Historical dry-runs are not automatically retried.

學生上堂通知按付款狀態選現有範本：冇分期未付款用 pending；冇分期已付款用 full；有分期不論付款與否均用 installment。金額／PIN／堂數取自所選課程，上堂時間取實際預約。教練通知不變，移除臨時通用預約 fallback。舊漏發紀錄不會自動重發。

### [F008][S005] Calendar / 教練日曆
Day/week use hourly appointment blocks with overlap lanes; month shows every booked appointment. “今天” and period navigation share the same API and display full details on click.
日／週提供時間軸與並排撞時課堂，月曆列出每一堂；可切換今天、上一段／下一段及完整課堂詳情，已簽到會顯示鎖定。

### [F004][S002] Payment confirmation and package counts / 付款確認及堂數
Admin confirmation resolves uploaded proof from the explicitly linked checkout renewal or category installment. First-period confirmation accepts `deduct_lessons` (default 0) and records the debit atomically once. `GET/PATCH /api/admin/courses/{id}/lesson-counts` exposes authoritative displayed counts and audited ADMIN corrections, preserving real check-ins and imported prior lessons. Payment list and exports accept inclusive HKT `start_date`, `end_date`, `coach_id`, and `sort_order=asc|desc`.
Admin 確認會讀取已關聯續會／分期收據，首期可選扣除首 N 堂（預設 0），同一確認只扣一次。堂數 API 包括舊 package 既有已上堂數；Admin 修正保留實際簽到及審核紀錄。付款列表與匯出支援香港日期範圍、教練及時間排序。

### [F004][S002] Payment edit / 付款詳情編輯
Admin: payment record → details → edit → save. Pending amounts, payment method, Hong Kong date and notes can be corrected (installments: amount/date/due date). Confirmed amounts are locked to preserve payment/PIN gates; metadata remains editable. Changes are audited and do not auto-confirm funds or send notifications.
Admin：付款紀錄 → 詳情 → 編輯付款詳情 → 儲存修改。可改待確認金額、付款方式、香港日期及備註；分期記錄可改未付金額、日期及到期日。已確認金額鎖定以保護付款／PIN 狀態，其他資料仍可編輯。每次修改保留稽核紀錄，不會自動確認付款或發訊息。

### Master proxy check-in / Master 代簽到

`[F003][S010]` Master only: `POST /api/admin/sessions/{enrollment_id}/master-checkin`
with `session_date` (Hong Kong today). Reuses normal attendance, credit deduction,
duplicate protection and notifications; records the Master's username. Coaches and
clerks must ask Master to handle exceptions, including morning bookings attended in the afternoon.
只限 Master 替學生簽到；保留今日已確認預約、正常扣堂及防重複驗證，記錄操作人。
Implementation: `app/main.py`, `app/schemas.py`; regression: `tests/test_master_session_checkin.py`.

### [F002][S003] Shared duo check-in / 一對二共用簽到

Partner lookup includes only the linked payer's package in today's lesson picker and PIN resolution.
Two member attendance rows count as one shared session when calculating used credits.
同伴可搜尋本人並選付款主帳戶的共用課程；兩人同堂出席只計一次用堂。
`[F003][S010]` Insufficient-credit messages show payer balance and the duration-based debit;
Master cannot silently overdraw credits (1 hour = 1 credit).
餘額不足會顯示主帳戶剩餘及預約所需堂數；1.5 小時需 1.5 堂，不會自動補堂。
Regression: `tests/test_duo_checkin_credits.py`; full suite: 284 passed.
