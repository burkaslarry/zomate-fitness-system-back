"""
[F007][S003]
Feature: Access Rights (Excel matrix)
Step: Role × feature permission map from ``zomate pt management system.xlsx``
Logic: MASTER_ADMIN (Masteradmin), COACH (PT), CLERK (clerk).
"""

from __future__ import annotations

from typing import Literal

AccessRole = Literal["MASTER_ADMIN", "CLERK", "COACH"]

MASTER_ADMIN_USERNAMES: frozenset[str] = frozenset({"masterzoe", "masterfung"})

# Source: /Users/larrylo/Downloads/zomate pt management system.xlsx — 工作表1
ACCESS_FEATURES: list[dict] = [
    {
        "key": "register_new_member",
        "label_zh": "加新會員",
        "href": "/register",
        "roles": ("MASTER_ADMIN", "COACH", "CLERK"),
        "remark": "正常都係掃QR Code 入哩頁？",
    },
    {
        "key": "register_course",
        "label_zh": "加會員報堂",
        "href": "/regCourse",
        "roles": ("MASTER_ADMIN", "COACH", "CLERK"),
        "remark": None,
    },
    {
        "key": "student_list",
        "label_zh": "學生名單",
        "href": "/admin/students",
        "roles": ("MASTER_ADMIN", "COACH", "CLERK"),
        "remark": "教練應該淨係睇到自己學生",
    },
    {
        "key": "coaches",
        "label_zh": "教練",
        "href": "/admin/coaches",
        "roles": ("MASTER_ADMIN",),
        "remark": None,
    },
    {
        "key": "branches",
        "label_zh": "分店管理",
        "href": "/admin/branches",
        "roles": ("MASTER_ADMIN",),
        "remark": None,
    },
    {
        "key": "coach_schedule_checkin",
        "label_zh": "教練日程 · 簽到",
        "href": "/coach/calendar",
        "roles": ("MASTER_ADMIN", "COACH", "CLERK"),
        "remark": "教練應該淨係睇到自己CALENDER",
    },
    {
        "key": "coach_sessions",
        "label_zh": "教練課表",
        "href": "/coach",
        "roles": ("MASTER_ADMIN",),
        "remark": None,
    },
    {
        "key": "coach_schedule_board",
        "label_zh": "教練課堂排程",
        "href": "/admin/coach-schedule",
        "roles": ("MASTER_ADMIN", "CLERK"),
        "remark": None,
    },
    {
        "key": "qr_checkin_console",
        "label_zh": "QR 簽到中心",
        "href": "/admin/attendance/qr-console",
        "roles": ("MASTER_ADMIN",),
        "remark": None,
    },
    {
        "key": "session_ledger",
        "label_zh": "Session Ledger · 扣堂原因",
        "href": "/admin/students",
        "roles": ("MASTER_ADMIN",),
        "remark": None,
    },
    {
        "key": "student_portal",
        "label_zh": "學生入口",
        "href": "/student",
        "roles": ("MASTER_ADMIN",),
        "remark": None,
    },
    {
        "key": "finance_payroll",
        "label_zh": "教練出勤收入匯出",
        "href": "/admin/finance/payroll",
        "roles": ("MASTER_ADMIN",),
        "remark": None,
    },
    {
        "key": "whatsapp_settings",
        "label_zh": "Whatsapp 設定",
        "href": "/admin/settings/whatsapp",
        "roles": ("MASTER_ADMIN",),
        "remark": None,
    },
    {
        "key": "system_users",
        "label_zh": "系統帳號 · Access Rights",
        "href": "/admin/system-users",
        "roles": ("MASTER_ADMIN",),
        "remark": "masterzoe / masterfung 專用",
    },
    {
        "key": "admin_dashboard",
        "label_zh": "後台面板",
        "href": "/admin",
        "roles": ("MASTER_ADMIN", "CLERK"),
        "remark": None,
    },
    {
        "key": "payments",
        "label_zh": "付款紀錄",
        "href": "/admin/payments",
        "roles": ("MASTER_ADMIN", "CLERK"),
        "remark": None,
    },
    {
        "key": "installments",
        "label_zh": "分期付款學生",
        "href": "/admin/installments",
        "roles": ("MASTER_ADMIN", "CLERK"),
        "remark": None,
    },
]


def normalize_access_role(raw_role: str | None, username: str | None = None) -> AccessRole:
    """Map DB role + master username list to access role."""
    uname = (username or "").strip().lower()
    # [F007][S004] A server-scoped coach session cannot inherit master rights from its login name.
    if (raw_role or "").strip().upper() == "COACH":
        return "COACH"
    if uname in MASTER_ADMIN_USERNAMES:
        return "MASTER_ADMIN"
    r = (raw_role or "").strip().upper()
    if r == "MASTER_ADMIN":
        return "MASTER_ADMIN"
    if r == "COACH":
        return "COACH"
    return "CLERK"


def is_master_admin(username: str | None, role: str | None = None) -> bool:
    return normalize_access_role(role, username) == "MASTER_ADMIN"


def permissions_for_role(access_role: AccessRole) -> list[str]:
    return [f["key"] for f in ACCESS_FEATURES if access_role in f["roles"]]


PERMISSION_KEYS: frozenset[str] = frozenset(str(f["key"]) for f in ACCESS_FEATURES)
EDITABLE_PERMISSION_KEYS: frozenset[str] = frozenset(k for k in PERMISSION_KEYS if k != "system_users")


def sanitize_custom_permissions(keys: list[str] | None) -> list[str]:
    """Keep only known editable feature keys."""
    if not keys:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for raw in keys:
        key = str(raw).strip()
        if key in EDITABLE_PERMISSION_KEYS and key not in seen:
            seen.add(key)
            out.append(key)
    return out


def effective_permissions_for_user(role: str | None, username: str | None, custom_permissions: list | None) -> list[str]:
    """Role defaults unless master admin or custom_permissions JSON is set."""
    if is_master_admin(username, role):
        return permissions_for_role("MASTER_ADMIN")
    custom = sanitize_custom_permissions(custom_permissions if isinstance(custom_permissions, list) else None)
    if custom:
        return custom
    return permissions_for_role(normalize_access_role(role, username))


def permissions_allow_href(permissions: list[str], href: str) -> bool:
    allowed = {f["href"] for f in ACCESS_FEATURES if f["key"] in permissions}
    return any(href == h or (h != "/admin" and href.startswith(f"{h}/")) for h in allowed)


def allowed_hrefs_for_role(access_role: AccessRole) -> list[str]:
    return [str(f["href"]) for f in ACCESS_FEATURES if access_role in f["roles"]]


def can_access_href(access_role: AccessRole, href: str) -> bool:
    if access_role == "MASTER_ADMIN":
        return True
    allowed = allowed_hrefs_for_role(access_role)
    return any(
        href == h or (h != "/admin" and href.startswith(f"{h}/"))
        for h in allowed
    )


def access_matrix_rows() -> list[dict]:
    """Excel-style matrix for admin UI."""
    roles: tuple[AccessRole, ...] = ("MASTER_ADMIN", "COACH", "CLERK")
    role_labels = {"MASTER_ADMIN": "Masteradmin", "COACH": "PT", "CLERK": "clerk"}
    out: list[dict] = []
    for feat in ACCESS_FEATURES:
        if feat["key"] == "system_users":
            continue
        out.append(
            {
                "key": feat["key"],
                "label_zh": feat["label_zh"],
                "href": feat["href"],
                "remark": feat.get("remark"),
                "matrix": {role_labels[r]: r in feat["roles"] for r in roles},
            }
        )
    return out
