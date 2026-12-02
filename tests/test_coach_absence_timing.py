"""[F008][S005] An unchecked lesson is absent only after its HKT scheduled end."""
from datetime import date, datetime

import pytest

from app.coach_sessions import _derive_ledger_status
from app.timezone import HK


@pytest.mark.parametrize("now,expected", [
    (datetime(2026, 12, 2, 12, 0), "upcoming"),
    (datetime(2026, 12, 2, 13, 0), "upcoming"),
    (datetime(2026, 12, 2, 14, 59), "upcoming"),
    (datetime(2026, 12, 2, 15, 0), "upcoming"),
    (datetime(2026, 12, 2, 15, 0, 1), "absent"),
    (datetime(2026, 12, 3, 0, 0), "absent"),
])
def test_two_hour_lesson_end_boundary(now, expected):
    """[F008][S005] 13:00–15:00 remains unchecked through exactly 15:00 HKT."""
    assert _derive_ledger_status(attended=False, attended_at=None,
        session_date=date(2026, 12, 2), start_time="13:00", end_time="15:00",
        now=now.replace(tzinfo=HK)) == expected


def test_overnight_lesson_and_attended_status():
    """[F008][S005] Midnight crossing and genuine attendance are not marked absent early."""
    args = dict(session_date=date(2026, 12, 2), start_time="23:00", end_time="01:00",
        now=datetime(2026, 12, 3, 0, 30, tzinfo=HK))
    assert _derive_ledger_status(attended=False, attended_at=None, **args) == "upcoming"
    assert _derive_ledger_status(attended=True, attended_at=None, **args) == "normal"
