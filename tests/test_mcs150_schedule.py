"""OVERDUE_MCS150 follows the 49 CFR 390.19(b) biennial schedule (T-067).

Due month from the last USDOT digit (1 = January ... 9 = September, 0 = October), odd or
even years from the next-to-last digit. A carrier is overdue only once its due month has
passed with no filing since the previous due date. "today" is always injected.
"""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest

from app.risk_engine import evaluate_carrier_risk, mcs150_overdue, mcs150_schedule

MONTH_BY_LAST_DIGIT = {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9, 0: 10}


def _record(dot: str, mcs150_date: str | None, **extra: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "dot_number": dot,
        "legal_name": "SCHEDULE TEST CARRIER LLC",
        "status_code": "A",
        "carrier_operation": "A",
        "phy_street": "100 LOGISTICS BLVD",
        "phy_city": "DALLAS",
        "phy_state": "TX",
        "phy_zip": "75201",
        "phone": "2145550100",
        "email_address": f"ops{dot}@schedule-test.com",
        "power_units": "5",
        "total_drivers": "5",
        "mcs150_date": mcs150_date,
        "add_date": "20150601",
        "hm_ind": "N",
    }
    rec.update(extra)
    return rec


def _codes(rec: dict[str, Any], today: date) -> set[str]:
    return {f.code for f in evaluate_carrier_risk(rec, as_of=today).factors}


@pytest.mark.parametrize("last_digit", range(10))
@pytest.mark.parametrize("second_last, odd", [(3, True), (4, False)])
def test_due_month_and_year_parity_for_every_last_digit(
    last_digit: int, second_last: int, odd: bool
) -> None:
    dot = f"10{second_last}{last_digit}"
    month = MONTH_BY_LAST_DIGIT[last_digit]
    sched = mcs150_schedule(dot, date(2026, 12, 15))
    assert sched is not None
    assert sched.filing_month == month
    assert sched.odd_years is odd
    # On 15 Dec 2026 every due month (Jan-Oct) of this year has passed.
    due_year = 2025 if odd else 2026
    assert sched.last_deadline.year == due_year and sched.last_deadline.month == month
    assert sched.next_deadline.year == due_year + 2 and sched.next_deadline.month == month
    assert (sched.cycle_start.year, sched.cycle_start.month) == (
        (due_year - 2, month + 1) if month < 12 else (due_year - 1, 1)
    )
    assert sched.cycle_start.day == 1

    # Filed on the first day of the window: covered. The day before: overdue.
    today = date(2026, 12, 15)
    assert mcs150_overdue(dot, sched.cycle_start, today) is None
    before = date.fromordinal(sched.cycle_start.toordinal() - 1)
    assert mcs150_overdue(dot, before, today) == sched
    assert "OVERDUE_MCS150" not in _codes(_record(dot, sched.cycle_start.strftime("%Y%m%d")), today)
    assert "OVERDUE_MCS150" in _codes(_record(dot, before.strftime("%Y%m%d")), today)


def test_zero_last_digit_is_october_and_deadline_is_month_end() -> None:
    sched = mcs150_schedule("1000010", date(2026, 12, 15))  # ...1 0 -> October, odd years
    assert sched is not None
    assert sched.last_deadline == date(2025, 10, 31)
    assert sched.next_deadline == date(2027, 10, 31)


def test_single_digit_usdot_files_in_even_years() -> None:
    sched = mcs150_schedule("5", date(2026, 12, 15))
    assert sched is not None and not sched.odd_years
    assert sched.last_deadline == date(2026, 5, 31)
    # Leading zeros are not digits of the USDOT number.
    assert mcs150_schedule("0005", date(2026, 12, 15)) == sched


def test_issue_example_usdot_2555_is_not_yet_due() -> None:
    """carriershield-mcp#2: May of odd years; 2024-10-27 covers 2025-05-31; next 2027-05-31."""
    today = date(2026, 12, 13)
    sched = mcs150_schedule("2555", today)
    assert sched is not None
    assert sched.last_deadline == date(2025, 5, 31)
    assert sched.next_deadline == date(2027, 5, 31)
    assert mcs150_overdue("2555", date(2024, 10, 27), today) is None
    rec = _record("2555", "20241027")
    assert "OVERDUE_MCS150" not in _codes(rec, today)
    # The old 24-months-since-filing rule would have flagged it from 2026-10-28.
    assert evaluate_carrier_risk(dict(rec, add_date="20240101"), as_of=today).score == 0


def test_carrier_exactly_in_its_due_month_is_not_overdue_until_month_end() -> None:
    # USDOT 2555 last filed 2024-10-27; due again by 2027-05-31.
    filed = date(2024, 10, 27)
    for today in (date(2027, 5, 1), date(2027, 5, 15), date(2027, 5, 31)):
        sched = mcs150_schedule("2555", today)
        assert sched is not None and sched.next_deadline == date(2027, 5, 31)
        assert mcs150_overdue("2555", filed, today) is None
        assert "OVERDUE_MCS150" not in _codes(_record("2555", "20241027"), today)
    overdue = mcs150_overdue("2555", filed, date(2027, 6, 1))
    assert overdue is not None and overdue.last_deadline == date(2027, 5, 31)
    assert "OVERDUE_MCS150" in _codes(_record("2555", "20241027"), date(2027, 6, 1))


def test_overdue_carrier_scores_18_with_the_missed_due_date() -> None:
    # USDOT 1000004: April of even years. Last update 2022-04-30 covered April 2022 only.
    today = date(2026, 12, 15)
    risk = evaluate_carrier_risk(
        _record("1000004", "20220430", add_date="20250101"), as_of=today
    )
    factor = next(f for f in risk.factors if f.code == "OVERDUE_MCS150")
    assert factor.points == 18
    assert "2026-04-30" in factor.detail and "April" in factor.detail
    assert "even-numbered" in factor.detail
    assert risk.score == 18


def test_window_is_the_24_months_ending_at_the_due_date() -> None:
    # USDOT 3101987: July of even years (next-to-last digit 8). The 2026-07-31 due date is
    # met by any filing from 2024-08-01 on; a filing in July 2024 met the previous one.
    today = date(2026, 12, 15)
    assert mcs150_overdue("3101987", date(2024, 8, 1), today) is None
    assert mcs150_overdue("3101987", date(2024, 7, 31), today) is not None


def test_unknown_or_implausible_dates_are_never_overdue() -> None:
    today = date(2026, 12, 15)
    assert mcs150_overdue("2555", None, today) is None
    assert mcs150_overdue("", date(2010, 1, 1), today) is None
    assert mcs150_overdue(None, date(2010, 1, 1), today) is None
    assert mcs150_overdue("000", date(2010, 1, 1), today) is None
    # A filing date after "today" is a data error, not a reason to flag.
    assert mcs150_overdue("2555", date(2027, 1, 1), today) is None
    # Registered after the due date that passed: not due yet.
    assert mcs150_overdue("2555", date(2010, 1, 1), today, added=date(2025, 6, 2)) is None
    assert mcs150_overdue("2555", date(2010, 1, 1), today, added=date(2025, 5, 31)) is not None
    # Missing filing date keeps the separate MISSING_MCS150 factor and never OVERDUE.
    codes = _codes(_record("2555", None), today)
    assert "MISSING_MCS150" in codes and "OVERDUE_MCS150" not in codes
