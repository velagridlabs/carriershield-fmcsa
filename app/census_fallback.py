"""Census fallback and 429 back-off (T-067).

The FMCSA census (Socrata ``az4n-8mr2``) is the primary carrier record. When it is
rate-limited (HTTP 429) or down, a USDOT lookup falls back to FMCSA's SMS census
(``kjg3-diqy``, "SMS Input - Motor Carrier Census Information"): the registration data of
every *active* interstate and intrastate hazmat carrier, from FMCSA's monthly CSA run.
It is a separate dataset on the same portal, so it keeps answering when ``az4n-8mr2``
is throttled.

It lacks the USDOT status column (every row is an active carrier as of that monthly run),
docket numbers, the safety rating, officers, cargo and prior-revocation fields. A
lookup served from it therefore never gets a LOW verdict (the census check is reported
as missing), is never cached, and is never recorded in the snapshot history or the
shared-contact linkage index.
"""

from __future__ import annotations

import math
import re
import time
from datetime import date, timezone
from email.utils import parsedate_to_datetime
from typing import Any

SMS_CENSUS_DATASET = "kjg3-diqy"
PRIMARY_CENSUS_DATASET = "az4n-8mr2"
# Marker value on a search row served from CarrierShield's own saved records.
SAVED_RECORD_SOURCE = "saved"
# Marker key on a census row that came from the SMS census (never sent upstream).
FALLBACK_SOURCE_KEY = "_census_source"
FALLBACK_SOURCE_LABEL = (
    "US DOT / FMCSA SMS census (data.transportation.gov kjg3-diqy, monthly); "
    "the FMCSA census az4n-8mr2 did not answer"
)

# A Retry-After up to this many seconds is waited out inside a user request; anything
# longer goes straight to the fallback and pauses the dataset for this process.
MAX_INLINE_RETRY_AFTER_SECONDS = 2.0
# Longest pause honoured from an explicit Retry-After header.
MAX_RETRY_AFTER_SECONDS = 3600.0

_MONTHS = {
    m: i
    for i, m in enumerate(
        ("JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"), 1
    )
}
_DMY_RE = re.compile(r"^\s*(\d{1,2})-([A-Za-z]{3})-(\d{2}|\d{4})\s*$")

# kjg3-diqy operation-classification flags -> az4n-8mr2 ``classdef`` labels.
_CLASSDEF_FLAGS = (
    ("authorized_for_hire", "AUTHORIZED FOR HIRE"),
    ("exempt_for_hire", "EXEMPT FOR HIRE"),
    ("private_property", "PRIVATE PROPERTY"),
    ("private_passenger_business", "PRIVATE PASSENGERS (BUSINESS)"),
    ("private_passenger_nonbusiness", "PRIVATE PASSENGERS (NON-BUSINESS)"),
    ("migrant", "MIGRANT"),
    ("us_mail", "U.S. MAIL"),
    ("federal_government", "FEDERAL GOVERNMENT"),
    ("state_government", "STATE GOVERNMENT"),
    ("local_government", "LOCAL GOVERNMENT"),
    ("indian_tribe", "INDIAN TRIBE"),
)
# Same field name in both datasets.
_COPIED = (
    "dot_number", "legal_name", "dba_name", "carrier_operation", "phy_street", "phy_city",
    "phy_state", "phy_zip", "phy_country", "email_address", "fax", "mcs150_mileage",
    "mcs150_mileage_year",
)


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """Seconds from a Retry-After header (delta-seconds or HTTP-date); None if absent/invalid."""
    text = (value or "").strip()
    if not text:
        return None
    if text.isdigit():
        return float(int(text))
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, when.timestamp() - (time.time() if now is None else now))


class SocrataCooldown:
    """Process-wide pause for one Socrata dataset after HTTP 429.

    While paused, requests skip the dataset instead of adding to the throttling. With an
    explicit Retry-After the pause is that long (up to an hour); without one it starts at
    ``base`` seconds and doubles on each consecutive 429, up to ``maximum``. Once a pause
    ends, a single request probes the dataset (the others keep skipping it for up to
    ``probe_seconds``); a success clears the pause.
    """

    def __init__(self, base: float = 30.0, maximum: float = 900.0, probe_seconds: float = 15.0):
        self.base = max(1.0, base)
        self.maximum = max(self.base, maximum)
        self.probe_seconds = max(1.0, probe_seconds)
        self.blocked_until = 0.0
        self.streak = 0

    def acquire(self, now: float | None = None) -> float:
        """0 when a request may go out now, else the seconds left in the pause."""
        now = time.monotonic() if now is None else now
        left = self.blocked_until - now
        if left > 0:
            return left
        if self.streak:
            # Half-open: this request is the probe; hold the others back meanwhile.
            self.blocked_until = now + self.probe_seconds
        return 0.0

    def throttled(self, retry_after: float | None, now: float | None = None) -> float:
        """Record a 429 and return the pause in seconds."""
        now = time.monotonic() if now is None else now
        self.streak += 1
        if retry_after is not None:
            pause = min(MAX_RETRY_AFTER_SECONDS, max(1.0, retry_after))
        else:
            pause = min(self.maximum, self.base * 2 ** (self.streak - 1))
        self.blocked_until = now + pause
        return pause

    def succeeded(self) -> None:
        self.streak = 0
        self.blocked_until = 0.0

    def remaining(self, now: float | None = None) -> float:
        now = time.monotonic() if now is None else now
        return max(0.0, self.blocked_until - now)


def _dmy_to_yyyymmdd(raw: Any, today: date) -> str | None:
    """'30-APR-22' (kjg3-diqy) -> '20220430'; YYYYMMDD passes through; else None."""
    text = str(raw or "").strip()
    if not text:
        return None
    if re.fullmatch(r"\d{8}", text):
        return text
    m = _DMY_RE.match(text)
    if not m or m.group(2).upper() not in _MONTHS:
        return None
    year = int(m.group(3))
    if year < 100:
        # Two-digit years: no FMCSA date is more than a year in the future.
        year += 2000 if year <= (today.year % 100) + 1 else 1900
    try:
        return date(year, _MONTHS[m.group(2).upper()], int(m.group(1))).strftime("%Y%m%d")
    except ValueError:
        return None


def _true(row: dict[str, Any], name: str) -> bool:
    return str(row.get(name) or "").strip().lower() in {"true", "y", "yes", "1", "x"}


def sms_row_to_census(row: dict[str, Any], *, today: date | None = None) -> dict[str, Any]:
    """Map one kjg3-diqy row to the az4n-8mr2 field names the rest of the app reads."""
    today = today or date.today()
    out: dict[str, Any] = {k: row[k] for k in _COPIED if row.get(k) not in (None, "")}
    # The SMS census lists active carriers only (dataset description).
    out["status_code"] = "A"
    for src, dst in (
        ("mailing_street", "carrier_mailing_street"),
        ("mailing_city", "carrier_mailing_city"),
        ("mailing_state", "carrier_mailing_state"),
        ("mailing_zip", "carrier_mailing_zip"),
        ("mailing_country", "carrier_mailing_country"),
        ("telephone", "phone"),
        ("nbr_power_unit", "power_units"),
        ("driver_total", "total_drivers"),
    ):
        if row.get(src) not in (None, ""):
            out[dst] = row[src]
    for name in ("mcs150_date", "add_date"):
        converted = _dmy_to_yyyymmdd(row.get(name), today)
        if converted:
            out[name] = converted
    out["hm_ind"] = "Y" if _true(row, "hm_flag") else "N"
    classes = [label for flag, label in _CLASSDEF_FLAGS if _true(row, flag)]
    if classes:
        out["classdef"] = ";".join(classes)
    out[FALLBACK_SOURCE_KEY] = SMS_CENSUS_DATASET
    return out


def is_fallback_row(raw: dict[str, Any] | None) -> bool:
    return bool(raw) and raw.get(FALLBACK_SOURCE_KEY) == SMS_CENSUS_DATASET  # type: ignore[union-attr]


def mark_saved_row(raw: dict[str, Any]) -> dict[str, Any]:
    return {**raw, FALLBACK_SOURCE_KEY: SAVED_RECORD_SOURCE}


def search_source_note(sources: set[str]) -> str | None:
    """Says where search results came from when the full census did not answer."""
    if SMS_CENSUS_DATASET in sources:
        return (
            "FMCSA's full census (az4n-8mr2) did not answer, so results come from FMCSA's monthly "
            "census of active carriers (kjg3-diqy). Inactive carriers are not in it, and no LOW "
            "verdict is given from it."
        )
    if SAVED_RECORD_SOURCE in sources:
        return (
            "FMCSA's census did not answer, so results come only from records CarrierShield "
            "saved earlier. Other carriers may match too."
        )
    return None


def _wait_phrase(retry_after: float | None) -> str:
    if retry_after is None or retry_after <= 0:
        return "in a few minutes"
    minutes = max(1, math.ceil(retry_after / 60.0))
    return "in about a minute" if minutes == 1 else f"in about {minutes} minutes"


def census_unavailable_message(
    dot_number: str | None,
    retry_after: float | None,
    *,
    fallback: str,
    throttled: bool = True,
) -> str:
    """User-facing text when no census source could answer a lookup.

    ``fallback``: "absent" (the SMS census answered without this USDOT), "failed" (it did
    not answer) or "none" (no fallback applies, e.g. a name or docket search).
    """
    subject = f"USDOT {dot_number}" if dot_number else "this search"
    head = "FMCSA's carrier census on data.transportation.gov " + (
        "is rate-limiting requests right now" if throttled else "is not answering right now"
    )
    if fallback == "absent" and not dot_number:
        return (
            f"{head}. No active carrier in FMCSA's monthly census matches this search; an "
            "inactive carrier would not be listed there, so CarrierShield cannot confirm that "
            f"none exists until the full census answers. Please try again {_wait_phrase(retry_after)}."
        )
    if fallback == "absent":
        return (
            f"{head}. {subject} is not in FMCSA's monthly census of active carriers either, "
            "so it may be inactive or may not exist; CarrierShield cannot confirm which "
            f"until the full census answers. Nothing has been scored. Please try again "
            f"{_wait_phrase(retry_after)}."
        )
    if fallback == "failed":
        return (
            f"{head}, and FMCSA's backup census did not answer either, so {subject} could "
            "not be checked. This does not mean the carrier does not exist. Please try again "
            f"{_wait_phrase(retry_after)}."
        )
    return (
        f"{head}, so {subject} could not be completed. This does not mean the carrier does "
        f"not exist. Please try again {_wait_phrase(retry_after)}."
    )
