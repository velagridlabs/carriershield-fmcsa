"""Deterministic Double-Brokering & Compliance Risk Scoring Engine.

Evaluates public U.S. DOT / FMCSA registration attributes to produce an explainable
0-100 risk score and tier (LOW / MODERATE / HIGH / CRITICAL).
"""

from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

from app.census_fallback import FALLBACK_SOURCE_KEY
from app.models import (
    AuthorityHistorySummary,
    AuthoritySummary,
    CarrierHistory,
    CarrierLinkage,
    CrashSummary,
    InsuranceFiling,
    InsuranceSummary,
    OutOfServiceSummary,
    RevocationSummary,
    RiskAssessment,
    RiskFactor,
)

RISK_DISCLAIMER = (
    "CarrierShield risk scores are computed deterministically from public U.S. DOT / FMCSA "
    "registration records (dataset az4n-8mr2), supplemented where available by FMCSA insurance "
    "filings (c5y8-a4uz), authority suspension orders (wb4f-neki), crash reports (aayw-vxb3), "
    "federal out-of-service orders (p2mt-9ige), operating-authority records (inys-ebih) and "
    "authority grant history (yu5v-wbh6), "
    "as an automated verification aid only. They do not "
    "constitute legal advice, a credit rating, insurance verification, or a definitive finding of "
    "fraud or double-brokering. Always verify active operating authority, BOC-3, and Certificate of "
    "Insurance (COI) directly before tendering freight."
)

FREE_WEBMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "hotmail.com",
        "outlook.com",
        "aol.com",
        "live.com",
        "msn.com",
        "icloud.com",
        "ymail.com",
        "protonmail.com",
        "proton.me",
        "mail.com",
        "gmx.com",
    }
)

PO_BOX_RE = re.compile(
    r"(?i)(?:^|[\s,/#])(?:P\.?\s*O\.?\s*BOX|POST\s+OFFICE\s+BOX|POB\s+\d|PMB\s+\d)(?:\b|$)"
)


def parse_fmcsa_date(raw: Any) -> date | None:
    """Parse FMCSA dates stored as YYYYMMDD or YYYY-MM-DD."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text in {"0", "00000000", "NONE", "NULL"}:
        return None
    digits = re.sub(r"[^0-9]", "", text)
    if len(digits) == 8:
        try:
            year = int(digits[0:4])
            month = int(digits[4:6])
            day = int(digits[6:8])
            if 1900 <= year <= 2100:
                return date(year, month, day)
        except ValueError:
            return None
    return None


MONTH_NAMES = (
    "", "January", "February", "March", "April", "May", "June", "July", "August",
    "September", "October", "November", "December",
)


def _month_end(year: int, month: int) -> date:
    return date(year, month, calendar.monthrange(year, month)[1])


@dataclass(frozen=True)
class MCS150Schedule:
    """The 49 CFR 390.19(b) biennial MCS-150 update schedule of one USDOT number."""

    filing_month: int  # 1-10: last USDOT digit, 0 = October
    odd_years: bool  # next-to-last digit odd = odd-numbered years
    last_deadline: date  # latest due date that has fully passed (strictly before today)
    next_deadline: date  # the coming due date (today or later)
    cycle_start: date  # earliest filing date that satisfies ``last_deadline``

    @property
    def month_name(self) -> str:
        return MONTH_NAMES[self.filing_month]


def mcs150_schedule(dot_number: Any, today: date) -> MCS150Schedule | None:
    """Biennial update schedule under 49 CFR 390.19(b)(2)-(3); None without a USDOT number.

    The update is due by the last day of a month set by the last USDOT digit (1 = January
    ... 9 = September, 0 = October), every other year: odd-numbered years when the
    next-to-last digit is odd, even-numbered years when it is even (a one-digit USDOT
    number has no next-to-last digit and counts as even). Any filing made after the
    previous due date (the 24 months ending at a due date) satisfies that due date.
    """
    digits = re.sub(r"[^0-9]", "", str(dot_number or "")).lstrip("0")
    if not digits:
        return None
    last = int(digits[-1])
    month = 10 if last == 0 else last
    odd_years = len(digits) >= 2 and int(digits[-2]) % 2 == 1
    year = today.year if (today.year % 2 == 1) == odd_years else today.year - 1
    due = _month_end(year, month)
    if due >= today:
        # Still inside (or before) this cycle's due month: not due yet.
        next_deadline, year = due, year - 2
        last_deadline = _month_end(year, month)
    else:
        last_deadline, next_deadline = due, _month_end(year + 2, month)
    cycle_start = _month_end(year - 2, month) + timedelta(days=1)
    return MCS150Schedule(month, odd_years, last_deadline, next_deadline, cycle_start)


def mcs150_overdue(
    dot_number: Any,
    last_filing: date | None,
    today: date,
    *,
    added: date | None = None,
) -> MCS150Schedule | None:
    """The schedule when the latest passed due date went without a filing, else None.

    Conservative: an unknown USDOT number or filing date, a filing dated after today,
    or a carrier registered after that due date is never reported overdue.
    """
    sched = mcs150_schedule(dot_number, today)
    if sched is None or last_filing is None or last_filing > today:
        return None
    if added is not None and added > sched.last_deadline:
        return None
    return sched if last_filing < sched.cycle_start else None


def _safe_int(raw: Any, default: int = 0) -> int:
    if raw is None:
        return default
    text = str(raw).strip().replace(",", "")
    if not text:
        return default
    try:
        return max(0, int(float(text)))
    except ValueError:
        return default


def _extract_email_domain(email: Any) -> str | None:
    if not email:
        return None
    text = str(email).strip().lower()
    if "@" not in text:
        return None
    domain = text.rsplit("@", 1)[-1].strip()
    return domain or None


def _is_po_box(street: str) -> bool:
    return bool(PO_BOX_RE.search(street))


def _score_to_level(score: int) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 45:
        return "HIGH"
    if score >= 25:
        return "MODERATE"
    return "LOW"


def _level_summary(level: str) -> str:
    summaries = {
        "LOW": "Standard FMCSA compliance posture with no elevated double-brokering flags detected.",
        "MODERATE": "Moderate risk signals detected. Verify authority, COI, and dispatch contact before booking.",
        "HIGH": "Elevated compliance or double-brokering risk. Require manual authority, identity, and insurance verification.",
        "CRITICAL": "Critical compliance alert. Do not tender freight without direct manual verification and compliance sign-off.",
    }
    return summaries[level]


# --- Supplemental dataset thresholds (see docs/SOCRATA_SCHEMAS.md) -------------
# 49 CFR 387.9: $750,000 BIPD for for-hire general freight in vehicles >= 10,001 lbs GVWR;
# $300,000 is the lowest federal for-hire property minimum (vehicles < 10,001 lbs).
BIPD_GENERAL_FREIGHT_MIN_USD = 750_000
BIPD_LIGHT_VEHICLE_MIN_USD = 300_000
RECENT_ORDER_DAYS = 365
HISTORICAL_ORDER_DAYS = 730
# Crash-rate heuristics per 100 power units over 24 months. Nationally roughly 6-7
# DOT-recordable crashes and ~0.2 fatal crashes per 100 power units occur in 24 months,
# so these thresholds sit at roughly 2.5x / 4x and 5x that exposure.
CRASH_MIN_SAMPLE = 3
CRASH_RATE_ELEVATED = 25.0
CRASH_RATE_ABOVE_AVG = 15.0
FATAL_RATE_FLAG = 1.0
# Like an inactive status or Unsatisfactory rating, these mean the carrier is not
# currently cleared to haul for-hire freight, so fleet/tenure credits must not offset them.
# An unrescinded federal out-of-service order prohibits the carrier from operating
# commercial motor vehicles, so it alone forces CRITICAL whatever else is on file.
OOS_ORDER_CODE = "FMCSA_OUT_OF_SERVICE_ORDER"
OOS_MIN_SCORE = 85
OOS_SUMMARY = (
    "Federal out-of-service order in effect. The carrier may not operate until FMCSA "
    "rescinds it. Do not tender freight."
)
CREDIT_VOIDING_CODES: frozenset[str] = frozenset(
    {
        "BIPD_INSURANCE_CANCELLED",
        "BIPD_BELOW_FEDERAL_MINIMUM",
        "INVOLUNTARY_SUSPENSION_ACTIVE",
        OOS_ORDER_CODE,
        "OPERATING_AUTHORITY_INACTIVE",
        "OPERATING_AUTHORITY_PENDING",
    }
)


def _is_for_hire(record: dict[str, Any]) -> bool:
    classdef = str(record.get("classdef") or "").upper()
    return "AUTHORIZED FOR HIRE" in classdef


def _needs_operating_authority(record: dict[str, Any]) -> bool:
    classdef = str(record.get("classdef") or "").upper()
    return "AUTHORIZED FOR HIRE" in classdef or "BROKER" in classdef


def _has_active_mc_docket(record: dict[str, Any]) -> bool:
    for n in (1, 2, 3):
        prefix = str(record.get(f"docket{n}prefix") or "").strip().upper()
        status = str(record.get(f"docket{n}_status_code") or "").strip().upper()
        if prefix in {"MC", "MX"} and status == "A":
            return True
    return False


# census ``carship`` lists what the entity registered as, joined by ';': C carrier, B broker,
# F freight forwarder, S shipper, I intermodal equipment provider, T cargo tank facility.
# Only a carrier needs trucks.
NON_CARRIER_ENTITY_CODES: frozenset[str] = frozenset({"B", "F", "S", "I", "T"})


def is_motor_carrier(record: dict[str, Any], authority: AuthoritySummary | None) -> bool:
    """Whether ZERO_POWER_UNITS applies (same predicate as the Actor, T-057 ``isMotorCarrier``).

    An entity is NOT a motor carrier when its ``carship`` is filled with non-carrier codes
    only and the authority file (inys-ebih) shows no active motor carrier authority. A blank
    ``carship`` keeps the carrier treatment; when inys-ebih did not answer, ``carship`` alone
    decides.
    """
    if authority is not None and authority.status == "ok" and authority.carrier_authority == "ACTIVE":
        return True
    codes = [c.strip() for c in str(record.get("carship") or "").upper().split(";")]
    codes = [c for c in codes if c]
    return not codes or any(c not in NON_CARRIER_ENTITY_CODES for c in codes)


NEW_AUTHORITY_DAYS = 90
YOUNG_AUTHORITY_DAYS = 180
ESTABLISHED_DAYS = 1095


def _authority_age_factors(
    record: dict[str, Any],
    history: AuthorityHistorySummary | None,
    today: date,
    *,
    credit_eligible: bool,
) -> list[RiskFactor]:
    """New / young authority, or tenure credit (same rule as the Actor, T-057).

    Two dates count: the USDOT registration (census ``add_date``) and the latest first-time
    authority grant (:func:`app.fmcsa.parse_authority_history_rows`). The younger decides,
    once: <= 90 days NEW, < 180 days YOUNG. Either also withholds the tenure credit. With no
    grant on file, or the history unavailable, the registration date decides alone.
    """
    added = parse_fmcsa_date(record.get("add_date"))
    usable = history if history is not None and history.status == "ok" else None
    granted = parse_fmcsa_date(usable.latest_grant_date) if usable else None
    usdot_age = max(0, (today - added).days) if added else None
    grant_age = max(0, (today - granted).days) if granted else None
    ages = [age for age in (usdot_age, grant_age) if age is not None]
    if not ages:
        return []
    youngest = min(ages)

    def describe(limit: int) -> str:
        """``limit``: oldest age in days that still counts for the rule that fired."""
        by_grant = grant_age is not None and grant_age <= limit
        by_usdot = usdot_age is not None and usdot_age <= limit
        if by_grant and by_usdot:
            trigger = "both the authority grant and the USDOT registration date"
        else:
            trigger = "the authority grant date" if by_grant else "the USDOT registration date"
        parts = [f"Triggered by {trigger}."]
        if usable is not None and granted is not None:
            docket = f", {usable.latest_grant_docket_number}" if usable.latest_grant_docket_number else ""
            parts.append(
                f"Operating authority ({usable.latest_grant_authority_type or 'type not listed'}{docket}) "
                f"granted on {granted.isoformat()} ({grant_age} days ago)."
            )
            if by_grant and usable.held_since and usable.held_since < granted.isoformat():
                held = parse_fmcsa_date(usable.held_since)
                established = held is not None and (today - held).days >= YOUNG_AUTHORITY_DAYS
                parts.append(
                    f"Other operating authority on file since {usable.held_since}"
                    + (": an established entity added a further authority." if established else ".")
                )
        if added is not None:
            parts.append(f"USDOT registration added on {added.isoformat()} ({usdot_age} days ago).")
        return " ".join(parts)

    if youngest <= NEW_AUTHORITY_DAYS:
        return [
            RiskFactor(
                code="NEW_AUTHORITY_90D",
                severity="high",
                points=25,
                label="New Authority or USDOT Registration (90 Days or Less)",
                detail=(
                    f"{describe(NEW_AUTHORITY_DAYS)} The first 90 days carry the highest "
                    "concentration of double-brokering and chameleon schemes."
                ),
            )
        ]
    if youngest < YOUNG_AUTHORITY_DAYS:
        return [
            RiskFactor(
                code="YOUNG_AUTHORITY_180D",
                severity="moderate",
                points=12,
                label="Young Authority or USDOT Registration (< 180 Days)",
                detail=(
                    f"{describe(YOUNG_AUTHORITY_DAYS - 1)} Many freight brokers require 6+ months "
                    "of active operating history before granting credit."
                ),
            )
        ]
    if usdot_age is not None and added is not None and usdot_age > ESTABLISHED_DAYS and credit_eligible:
        return [
            RiskFactor(
                code="ESTABLISHED_AUTHORITY",
                severity="positive",
                points=-8,
                label="Established Operating History (> 3 Years)",
                detail=(
                    f"Active USDOT registered on {added.isoformat()} "
                    f"({usdot_age // 365}+ years on file with FMCSA)."
                ),
            )
        ]
    return []


def _coerce(value: Any, model: type) -> Any:
    if value is None:
        return None
    if isinstance(value, model):
        return value
    if isinstance(value, dict):
        try:
            return model.model_validate(value)
        except ValueError:
            return None
    return None


def _usd(amount: int) -> str:
    return f"${amount:,}"


def _policy_key(policy: str | None) -> str:
    """Policy numbers are typed by hand ('URG-02339' vs 'URG02339'): alphanumerics only."""
    return re.sub(r"[^0-9A-Z]", "", (policy or "").upper())


def _replaces_cancelled_bipd(filing: InsuranceFiling, notice: InsuranceFiling) -> bool:
    """True when BIPD ``filing`` is cover that outlives BMC-35 ``notice``.

    FMCSA often processes a policy and its scheduled cancellation on the same day
    (USDOT 4569371: both transmitted 2026-05-01, cancellation effective 2027-05-01).
    A same-day filing on the cancelled policy that starts no later than the notice takes
    effect is the policy being cancelled, not a replacement for it. Without a policy
    number on both sides the dates alone decide, as in the Actor.
    """
    filed, cancelled = filing.transaction_date or "", notice.transaction_date or ""
    starts, ends = filing.effective_date or "", notice.effective_date or ""
    if filed == cancelled:
        keys = _policy_key(filing.policy_number), _policy_key(notice.policy_number)
        other_policy = all(keys) and keys[0] != keys[1]
        return other_policy or bool(ends and starts > ends)
    return filed > cancelled or bool(ends and starts >= ends)


def unreplaced_bipd_cancellation(insurance: InsuranceSummary) -> InsuranceFiling | None:
    """The latest BMC-35 cancellation notice that no other BIPD filing replaces."""
    coverage = [f for f in insurance.filings if f.category == "bipd"]
    cancellations = [f for f in insurance.filings if f.category == "bipd_cancellation"]
    if not cancellations:
        return None
    latest_cancel = max(
        cancellations,
        key=lambda f: (f.transaction_date or "", f.effective_date or ""),
    )
    replaced = any(_replaces_cancelled_bipd(f, latest_cancel) for f in coverage)
    return None if replaced else latest_cancel


def bipd_policy_status(insurance: InsuranceSummary | None, today: date) -> str | None:
    """active / cancellation_pending / cancelled / unfiled, or None when not checked.

    Same cancellation logic as the BIPD rules, but for every carrier class, so the
    snapshot history can record transitions even where the rules do not score them.
    """
    if insurance is None or insurance.status != "ok":
        return None
    cancel = unreplaced_bipd_cancellation(insurance)
    if cancel is not None:
        eff_dt = parse_fmcsa_date(cancel.effective_date)
        return "cancelled" if eff_dt is None or eff_dt <= today else "cancellation_pending"
    return "active" if any(f.category == "bipd" for f in insurance.filings) else "unfiled"


def _insurance_factors(
    record: dict[str, Any], insurance: InsuranceSummary, today: date
) -> list[RiskFactor]:
    """Insurance rules. Callers guarantee insurance.status == 'ok'."""
    if not _is_for_hire(record):
        # Private / exempt carriers are not required to file BIPD with FMCSA.
        return []
    factors: list[RiskFactor] = []
    coverage = [f for f in insurance.filings if f.category == "bipd"]
    cancellations = [f for f in insurance.filings if f.category == "bipd_cancellation"]

    if cancellations:
        latest_cancel = unreplaced_bipd_cancellation(insurance)
        if latest_cancel is not None:
            cancel_eff = latest_cancel.effective_date or ""
            eff_dt = parse_fmcsa_date(cancel_eff)
            insurer = latest_cancel.insurer_name or "the insurer"
            if eff_dt is None or eff_dt <= today:
                factors.append(
                    RiskFactor(
                        code="BIPD_INSURANCE_CANCELLED",
                        severity="high",
                        points=25,
                        label="BIPD Liability Insurance Cancelled",
                        detail=(
                            f"{insurer} filed a BMC-35 cancellation notice"
                            f"{' effective ' + eff_dt.isoformat() if eff_dt else ''}"
                            " and no replacement BMC-91/91X filing appears after it in FMCSA "
                            "dataset c5y8-a4uz. Confirm a current COI before tendering."
                        ),
                    )
                )
            else:
                factors.append(
                    RiskFactor(
                        code="BIPD_CANCELLATION_PENDING",
                        severity="moderate",
                        points=10,
                        label="BIPD Insurance Cancellation Pending",
                        detail=(
                            f"{insurer} filed a BMC-35 cancellation notice effective "
                            f"{eff_dt.isoformat()} with no replacement filing on record yet."
                        ),
                    )
                )

    amounts = [f.max_coverage_usd for f in coverage if f.max_coverage_usd is not None]
    if amounts:
        best = max(amounts)
        if best < BIPD_LIGHT_VEHICLE_MIN_USD:
            factors.append(
                RiskFactor(
                    code="BIPD_BELOW_FEDERAL_MINIMUM",
                    severity="high",
                    points=20,
                    label="BIPD Coverage Below Any Federal Minimum",
                    detail=(
                        f"Highest BIPD limit on file is {_usd(best)}, below the "
                        f"{_usd(BIPD_LIGHT_VEHICLE_MIN_USD)} floor for for-hire property carriers "
                        "(49 CFR 387.9)."
                    ),
                )
            )
        elif best < BIPD_GENERAL_FREIGHT_MIN_USD:
            factors.append(
                RiskFactor(
                    code="BIPD_BELOW_750K",
                    severity="moderate",
                    points=6,
                    label="BIPD Coverage Below $750K General-Freight Minimum",
                    detail=(
                        f"Highest BIPD limit on file is {_usd(best)}. That only satisfies the "
                        "light-vehicle (< 10,001 lbs GVWR) minimum; general freight in heavier "
                        f"trucks requires {_usd(BIPD_GENERAL_FREIGHT_MIN_USD)}."
                    ),
                )
            )
    elif not cancellations and _has_active_mc_docket(record):
        factors.append(
            RiskFactor(
                code="NO_BIPD_FILING_IN_DATASET",
                severity="info",
                points=0,
                label="No BIPD Filing in Insurance Dataset",
                detail=(
                    "No BMC-91/91X filing for this USDOT appears in FMCSA dataset c5y8-a4uz. "
                    "That dataset covers only part of active carriers (and none of FMCSA "
                    "self-insurers), so this is not scored. Verify insurance in FMCSA L&I."
                ),
            )
        )
    return factors


def _bipd_refiled_after(insurance: InsuranceSummary | None, serve_date: str) -> bool:
    if insurance is None or insurance.status != "ok" or not serve_date:
        return False
    return any(
        f.category == "bipd" and (f.transaction_date or "") >= serve_date
        for f in insurance.filings
    )


def _revocation_factors(
    revocations: RevocationSummary,
    insurance: InsuranceSummary | None,
    today: date,
) -> list[RiskFactor]:
    """Authority suspension rules. Callers guarantee revocations.status == 'ok'."""
    factors: list[RiskFactor] = []
    adverse = [
        o for o in revocations.orders
        if o.kind in {"involuntary", "revocation"} and parse_fmcsa_date(o.serve_date)
    ]
    adverse.sort(key=lambda o: o.serve_date or "", reverse=True)
    if adverse:
        order = adverse[0]
        served = parse_fmcsa_date(order.serve_date)
        assert served is not None
        effective = parse_fmcsa_date(order.effective_date)
        age_days = (today - served).days
        what = (
            f"'{order.order_type}' served {served.isoformat()}"
            + (f", effective {effective.isoformat()}" if effective else "")
            + (f" ({order.docket_number})" if order.docket_number else "")
        )
        if age_days <= HISTORICAL_ORDER_DAYS:
            if _bipd_refiled_after(insurance, served.isoformat()):
                factors.append(
                    RiskFactor(
                        code="INVOLUNTARY_SUSPENSION_REFILED",
                        severity="moderate",
                        points=8,
                        label="Involuntary Suspension Notice, Insurance Refiled",
                        detail=(
                            f"FMCSA order {what}. A BIPD filing was transmitted on or after the "
                            "notice, so authority may have been reinstated; confirm in FMCSA L&I."
                        ),
                    )
                )
            elif age_days > RECENT_ORDER_DAYS:
                factors.append(
                    RiskFactor(
                        code="INVOLUNTARY_SUSPENSION_HISTORICAL",
                        severity="moderate",
                        points=6,
                        label="Involuntary Authority Suspension (12-24 Months Ago)",
                        detail=f"FMCSA order {what}.",
                    )
                )
            elif effective is not None and effective > today:
                factors.append(
                    RiskFactor(
                        code="INVOLUNTARY_SUSPENSION_PENDING",
                        severity="high",
                        points=15,
                        label="Pending Involuntary Authority Suspension",
                        detail=(
                            f"FMCSA order {what}. Authority will be suspended unless the "
                            "carrier cures the deficiency (usually insurance) before that date."
                        ),
                    )
                )
            else:
                factors.append(
                    RiskFactor(
                        code="INVOLUNTARY_SUSPENSION_ACTIVE",
                        severity="high",
                        points=25,
                        label="Recent Involuntary Authority Suspension",
                        detail=(
                            f"FMCSA order {what}. No later BIPD filing is on record, so the "
                            "for-hire operating authority is likely suspended."
                        ),
                    )
                )

    voluntary = [
        o for o in revocations.orders if o.kind == "voluntary" and parse_fmcsa_date(o.serve_date)
    ]
    voluntary.sort(key=lambda o: o.serve_date or "", reverse=True)
    if voluntary:
        order = voluntary[0]
        served = parse_fmcsa_date(order.serve_date)
        assert served is not None
        if (today - served).days <= RECENT_ORDER_DAYS:
            factors.append(
                RiskFactor(
                    code="VOLUNTARY_SUSPENSION_RECENT",
                    severity="low",
                    points=5,
                    label="Voluntary Authority Suspension (Last 12 Months)",
                    detail=(
                        f"FMCSA order '{order.order_type}' served {served.isoformat()}. "
                        "A carrier that suspended its own authority should not be hauling "
                        "interstate for-hire freight until reinstated."
                    ),
                )
            )
    return factors


def _oos_factors(oos: OutOfServiceSummary) -> list[RiskFactor]:
    """Federal out-of-service order rules. Callers guarantee oos.status == 'ok'."""
    factors: list[RiskFactor] = []
    active = [o for o in oos.orders if o.in_effect]
    if oos.in_effect or active:
        active.sort(key=lambda o: o.oos_date or "", reverse=True)
        latest = active[0] if active else None
        date_txt = (latest.oos_date if latest else None) or oos.latest_active_date
        reason = (latest.reason if latest else None) or oos.latest_active_reason or "reason not listed"
        count = max(len(active), oos.active_orders, 1)
        more = f" ({count} unrescinded orders on file)" if count > 1 else ""
        factors.append(
            RiskFactor(
                code="FMCSA_OUT_OF_SERVICE_ORDER",
                severity="critical",
                points=85,  # == OOS_MIN_SCORE; credits are voided, so the score is >= 85
                label="Federal Out-of-Service Order in Effect",
                detail=(
                    f"FMCSA out-of-service order issued {date_txt or 'on an unlisted date'} "
                    f"for '{reason}'{more} has no rescind date in dataset p2mt-9ige. The carrier "
                    "may not operate commercial motor vehicles until FMCSA rescinds it, whatever "
                    "its USDOT status shows. Do not tender freight."
                ),
            )
        )
        return factors
    rescinded = [o for o in oos.orders if not o.in_effect]
    if rescinded:
        rescinded.sort(key=lambda o: (o.rescind_date or "", o.oos_date or ""), reverse=True)
        last = rescinded[0]
        total = max(len(rescinded), oos.rescinded_orders)
        factors.append(
            RiskFactor(
                code="OOS_ORDER_RESCINDED",
                severity="info",
                points=0,
                label="Past Out-of-Service Order (Rescinded)",
                detail=(
                    f"{total} historical FMCSA out-of-service order"
                    f"{'' if total == 1 else 's'} on file, all rescinded. Latest: issued "
                    f"{last.oos_date or 'unlisted date'} for '{last.reason}', rescinded "
                    f"{last.rescind_date or 'on an unlisted date'}. Shown as history, not scored."
                ),
            )
        )
    return factors


def _authority_factors(record: dict[str, Any], authority: AuthoritySummary) -> list[RiskFactor]:
    """Operating-authority rules. Callers guarantee authority.status == 'ok'."""
    if not _needs_operating_authority(record) or not authority.authorities:
        # No row is not proof of anything: inys-ebih covers only part of carriers.
        return []
    listed = "; ".join(
        f"{a.docket_number or 'no docket'} {a.authority_type}: {a.status}"
        for a in authority.authorities[:4]
    )
    if authority.overall == "INACTIVE":
        return [
            RiskFactor(
                code="OPERATING_AUTHORITY_INACTIVE",
                severity="critical",
                points=45,
                label="No Active Operating Authority",
                detail=(
                    "Every operating authority on file in FMCSA dataset inys-ebih is inactive "
                    f"or withdrawn ({listed}). A for-hire carrier or broker without active "
                    "authority may not arrange or haul interstate for-hire freight."
                ),
            )
        ]
    if authority.overall == "PENDING":
        return [
            RiskFactor(
                code="OPERATING_AUTHORITY_PENDING",
                severity="high",
                points=45,
                label="Operating Authority Pending, Not Granted",
                detail=(
                    f"FMCSA dataset inys-ebih lists only pending authority ({listed}). "
                    "Interstate for-hire operation starts only once authority is granted."
                ),
            )
        ]
    return []


def _crash_factors(record: dict[str, Any], crashes: CrashSummary) -> list[RiskFactor]:
    """24-month crash rules. Callers guarantee crashes.status == 'ok'."""
    factors: list[RiskFactor] = []
    power_units = _safe_int(record.get("power_units"), 0)
    basis = max(1, power_units)
    window = f"{crashes.window_months} months"

    if crashes.fatal_crashes > 0:
        fatal_rate = crashes.fatal_crashes * 100.0 / basis
        if fatal_rate >= FATAL_RATE_FLAG:
            factors.append(
                RiskFactor(
                    code="FATAL_CRASH_24M",
                    severity="high",
                    points=15,
                    label="Fatal DOT-Recordable Crash (Last 24 Months)",
                    detail=(
                        f"{crashes.fatal_crashes} fatal crash(es) with {crashes.fatalities} "
                        f"fatalities in the last {window} across {power_units:,} power units "
                        f"({fatal_rate:.1f} per 100 units). Crash reports do not assign fault."
                    ),
                )
            )
        else:
            factors.append(
                RiskFactor(
                    code="FATAL_CRASH_24M_FLEET_ADJUSTED",
                    severity="info",
                    points=0,
                    label="Fatal Crashes Within Fleet-Size Norms",
                    detail=(
                        f"{crashes.fatal_crashes} fatal crash(es) in the last {window} across "
                        f"{power_units:,} power units ({fatal_rate:.2f} per 100 units), below the "
                        f"{FATAL_RATE_FLAG:.1f} per 100 threshold. Not scored."
                    ),
                )
            )

    if crashes.total_crashes >= CRASH_MIN_SAMPLE:
        rate = crashes.total_crashes * 100.0 / basis
        if rate >= CRASH_RATE_ELEVATED:
            code, severity, points, label = (
                "ELEVATED_CRASH_RATE_24M", "high", 12, "Elevated 24-Month Crash Rate"
            )
        elif rate >= CRASH_RATE_ABOVE_AVG:
            code, severity, points, label = (
                "ABOVE_AVERAGE_CRASH_RATE_24M", "moderate", 6, "Above-Average 24-Month Crash Rate"
            )
        else:
            code = ""
        if code:
            factors.append(
                RiskFactor(
                    code=code,
                    severity=severity,
                    points=points,
                    label=label,
                    detail=(
                        f"{crashes.total_crashes} DOT-reportable crashes in the last {window} "
                        f"across {power_units:,} power units = {rate:.1f} per 100 units "
                        f"(threshold {CRASH_RATE_ABOVE_AVG:.0f} / {CRASH_RATE_ELEVATED:.0f})."
                    ),
                )
            )
    return factors


# --- Observed history (T-028) ---------------------------------------------------
# Transitions CarrierShield itself observed between two snapshots of the same USDOT.
# They add to the current-state rules on purpose: a lapse that was observed recently
# is evidence of instability even after the record has been patched up again.
HISTORY_WINDOW_DAYS = 365
CONTACT_CHURN_WINDOW_DAYS = 180
CONTACT_CHURN_MIN_CHANGES = 2
# field -> (code, severity, points, label)
HISTORY_RULES: dict[str, tuple[str, str, int, str]] = {
    "insurance.bipd_status": ("OBSERVED_BIPD_LAPSE", "high", 12, "Observed BIPD Insurance Lapse"),
    "out_of_service.in_effect": ("OBSERVED_OOS_ORDER", "high", 12, "Observed New Out-of-Service Order"),
    "authority.overall": ("OBSERVED_AUTHORITY_LOSS", "high", 12, "Observed Loss of Operating Authority"),
    "census.status_code": ("OBSERVED_USDOT_DEACTIVATION", "high", 12, "Observed USDOT Deactivation"),
    "insurance.bipd_coverage_usd": ("OBSERVED_BIPD_LIMIT_DROP", "moderate", 6, "Observed BIPD Limit Reduction"),
    "census.safety_rating": ("OBSERVED_SAFETY_DOWNGRADE", "moderate", 6, "Observed Safety Rating Downgrade"),
    "orders.latest_involuntary_serve_date": (
        "OBSERVED_NEW_SUSPENSION_ORDER", "moderate", 6, "Observed New Involuntary Suspension Order"
    ),
}


def _observed_day(iso: str | None) -> date | None:
    if not iso:
        return None
    try:
        return date.fromisoformat(iso[:10])
    except ValueError:
        return None


def _history_factors(history: CarrierHistory, today: date) -> list[RiskFactor]:
    """Rules over observed transitions. Callers guarantee history.status == 'ok'."""
    factors: list[RiskFactor] = []
    since = history.observation_window_start[:10] if history.observation_window_start else "the first observation"
    recent = [
        t for t in history.transitions
        if (day := _observed_day(t.observed_at)) is not None
        and 0 <= (today - day).days <= HISTORY_WINDOW_DAYS
    ]
    for field, (code, severity, points, label) in HISTORY_RULES.items():
        hits = [t for t in recent if t.field == field and t.direction == "adverse"]
        if not hits:
            continue
        latest = hits[0]  # transitions are newest first
        window = (
            f"between {latest.previous_observed_at[:10]} and {latest.observed_at[:10]}"
            if latest.previous_observed_at
            else f"by {latest.observed_at[:10]}"
        )
        more = f" ({len(hits)} such transitions in 12 months)" if len(hits) > 1 else ""
        factors.append(
            RiskFactor(
                code=code,
                severity=severity,  # type: ignore[arg-type]
                points=points,
                label=label,
                detail=(
                    f"CarrierShield observed {latest.label} {window}{more}. "
                    f"Based on CarrierShield snapshots since {since}; earlier history is not reconstructed."
                ),
            )
        )
    contact = [
        t for t in recent
        if t.category == "contact"
        and (day := _observed_day(t.observed_at)) is not None
        and (today - day).days <= CONTACT_CHURN_WINDOW_DAYS
    ]
    if len(contact) >= CONTACT_CHURN_MIN_CHANGES:
        changed = sorted({t.label.split(":", 1)[0] for t in contact})
        factors.append(
            RiskFactor(
                code="OBSERVED_CONTACT_CHURN",
                severity="moderate",
                points=5,
                label="Repeated Contact Detail Changes",
                detail=(
                    f"{len(contact)} contact changes observed in the last {CONTACT_CHURN_WINDOW_DAYS} days "
                    f"({', '.join(changed)}). Re-verify the dispatcher through the FMCSA-listed phone."
                ),
            )
        )
    return factors


def _linkage_factors(record: dict[str, Any], linkage: CarrierLinkage) -> list[RiskFactor]:
    """Shared-contact rules. Callers guarantee linkage.status == 'ok'.

    Only phone or exact-email matches score; an address-only match is shown as info.
    Identifiers held by a shared hub (compliance / process agent) never reach here.
    """
    strong = [link for link in linkage.links if link.strong_match]
    subject_added = parse_fmcsa_date(record.get("add_date"))

    def describe(links: list[Any]) -> str:
        shown = "; ".join(
            f"USDOT {link.linked_dot} {link.linked_legal_name} (shared {', '.join(link.matched_on)})"
            for link in links[:3]
        )
        more = f" and {len(links) - 3} more" if len(links) > 3 else ""
        return shown + more

    oos = [link for link in strong if link.linked_oos_in_effect]
    if oos:
        return [
            RiskFactor(
                code="CHAMELEON_LINK_OUT_OF_SERVICE",
                severity="high",
                points=30,
                label="Shares Contact With an Out-of-Service Carrier",
                detail=(
                    f"Shares a normalized phone or email with {describe(oos)}, under an unrescinded "
                    "federal out-of-service order. Shared compliance-agent hubs are excluded. "
                    "Confirm this is not the same operation under a new USDOT."
                ),
            )
        ]
    revoked = [link for link in strong if link.linked_revoked]
    if revoked:
        return [
            RiskFactor(
                code="CHAMELEON_LINK_AUTHORITY_INACTIVE",
                severity="high",
                points=20,
                label="Shares Contact With an Inactive-Authority Carrier",
                detail=(
                    f"Shares a normalized phone or email with {describe(revoked)}, whose operating "
                    "authority is inactive or withdrawn. Shared compliance-agent hubs are excluded."
                ),
            )
        ]
    inactive = []
    for link in strong:
        if link.linked_status_code in ("", "A"):
            continue
        linked_added = parse_fmcsa_date(link.linked_add_date)
        if subject_added and linked_added and linked_added < subject_added:
            inactive.append(link)
    if inactive:
        return [
            RiskFactor(
                code="CHAMELEON_LINK_INACTIVE",
                severity="moderate",
                points=8,
                label="Shares Contact With an Older Inactive USDOT",
                detail=(
                    f"Shares a normalized phone or email with {describe(inactive)}, an inactive USDOT "
                    "registered before this one. Common for re-registrations; verify why the earlier USDOT stopped."
                ),
            )
        ]
    address_only = [link for link in linkage.links if link.adverse and not link.strong_match]
    if address_only:
        return [
            RiskFactor(
                code="CHAMELEON_ADDRESS_ONLY_LINK",
                severity="info",
                points=0,
                label="Shares an Address With an Adverse Carrier",
                detail=(
                    f"Same normalized street address as {describe(address_only)}. Addresses alone are "
                    "shared by office parks and yards, so this is shown but not scored."
                ),
            )
        ]
    return []


def evaluate_carrier_risk(
    record: dict[str, Any],
    *,
    insurance: InsuranceSummary | dict[str, Any] | None = None,
    revocations: RevocationSummary | dict[str, Any] | None = None,
    crashes: CrashSummary | dict[str, Any] | None = None,
    out_of_service: OutOfServiceSummary | dict[str, Any] | None = None,
    authority: AuthoritySummary | dict[str, Any] | None = None,
    authority_history: AuthorityHistorySummary | dict[str, Any] | None = None,
    history: CarrierHistory | dict[str, Any] | None = None,
    linkage: CarrierLinkage | dict[str, Any] | None = None,
    as_of: date | None = None,
) -> RiskAssessment:
    """Compute deterministic Double-Brokering & Compliance Risk Score (0-100).

    Accepts either a raw FMCSA Socrata dictionary or a normalized carrier dict.
    Supplemental datasets are optional: each one only contributes rules when it was
    fetched successfully (status == "ok"), so an unavailable endpoint never penalizes.
    """
    today = as_of or date.today()
    insurance_s = _coerce(insurance, InsuranceSummary)
    revocations_s = _coerce(revocations, RevocationSummary)
    crashes_s = _coerce(crashes, CrashSummary)
    oos_s = _coerce(out_of_service, OutOfServiceSummary)
    authority_s = _coerce(authority, AuthoritySummary)
    history_dates_s = _coerce(authority_history, AuthorityHistorySummary)
    history_s = _coerce(history, CarrierHistory)
    linkage_s = _coerce(linkage, CarrierLinkage)
    factors: list[RiskFactor] = []
    raw_points = 0

    status_code = str(record.get("status_code") or "").strip().upper()
    is_active = status_code == "A"
    is_unsatisfactory = str(record.get("safety_rating") or "").strip().upper() == "U"
    # Stability credits must never offset an inactive or Unsatisfactory-rated registration,
    # nor apply to a SMS census fallback row, which has no safety rating to rule that out.
    credit_eligible = (
        is_active and not is_unsatisfactory and not record.get(FALLBACK_SOURCE_KEY)
    )

    # Rule 1: Inactive / Non-Active FMCSA status (+45, critical)
    if not is_active:
        status_desc = {
            "I": "Inactive (I)",
            "O": "Out of Service (O)",
            "P": "Pending (P)",
            "": "Missing / Unverified",
        }.get(status_code, f"Non-Active ({status_code})")
        factors.append(
            RiskFactor(
                code="INACTIVE_STATUS",
                severity="critical",
                points=45,
                label="Inactive FMCSA Operating Status",
                detail=(
                    f"FMCSA status code is '{status_desc}' instead of Active ('A'). "
                    "Tendering freight to an inactive or out-of-service USDOT carries severe legal and cargo liability."
                ),
            )
        )
        raw_points += 45

    if is_unsatisfactory:
        factors.append(
            RiskFactor(
                code="UNSATISFACTORY_SAFETY_RATING",
                severity="critical",
                points=45,
                label="Unsatisfactory FMCSA Safety Rating",
                detail=(
                    "FMCSA lists an 'Unsatisfactory' safety rating. Under 49 CFR 385.13, carriers with a "
                    "final Unsatisfactory rating are prohibited from operating commercial motor vehicles."
                ),
            )
        )
        raw_points += 45

    # Rule 2: new / young authority from the younger of the USDOT registration date and the
    # latest first-time authority grant; tenure credit from the registration date.
    factors.extend(
        _authority_age_factors(record, history_dates_s, today, credit_eligible=credit_eligible)
    )

    # Rule 3: Fleet anomaly (active motor carrier with 0 power units: +25; drivers > units * 4: +15; >= 10 units active: -6)
    power_units = _safe_int(record.get("power_units"), 0)
    total_drivers = _safe_int(record.get("total_drivers"), 0)

    if power_units == 0 and is_active and is_motor_carrier(record, authority_s):
        factors.append(
            RiskFactor(
                code="ZERO_POWER_UNITS",
                severity="high",
                points=25,
                label="Zero Power Units on Active Carrier",
                detail=(
                    "FMCSA census lists 0 power units on an active motor carrier registration. "
                    "Active carriers with no registered equipment are a primary red flag for unauthorized re-brokering."
                ),
            )
        )
        raw_points += 25
    elif power_units > 0 and total_drivers > power_units * 4:
        ratio = total_drivers / power_units
        factors.append(
            RiskFactor(
                code="DRIVER_UNIT_ANOMALY",
                severity="high",
                points=15,
                label="Abnormal Driver-to-Truck Ratio",
                detail=(
                    f"Carrier reports {total_drivers:,} drivers for {power_units:,} power units "
                    f"({ratio:.1f} drivers per unit, exceeding the 4.0x threshold)."
                ),
            )
        )
        raw_points += 15
    elif power_units >= 10 and credit_eligible:
        factors.append(
            RiskFactor(
                code="LARGE_STABLE_FLEET",
                severity="positive",
                points=-6,
                label="Substantial Active Fleet (10+ Power Units)",
                detail=(
                    f"Carrier operates {power_units:,} registered power units and {total_drivers:,} drivers."
                ),
            )
        )
        raw_points -= 6

    # Rule 4: MCS-150 biennial update compliance under 49 CFR 390.19(b): overdue once the
    # USDOT number's due month has passed with no filing since the previous due date (+18);
    # no filing date on record (+12).
    mcs150_dt = parse_fmcsa_date(record.get("mcs150_date"))
    if mcs150_dt is None:
        factors.append(
            RiskFactor(
                code="MISSING_MCS150",
                severity="moderate",
                points=12,
                label="Missing MCS-150 Biennial Filing Date",
                detail=(
                    "No MCS-150 update date is recorded in FMCSA public census data. "
                    "Carriers must file Form MCS-150 biennially to maintain accurate fleet and safety records."
                ),
            )
        )
        raw_points += 12
    else:
        overdue = mcs150_overdue(
            record.get("dot_number"),
            mcs150_dt,
            today,
            added=parse_fmcsa_date(record.get("add_date")),
        )
        if overdue is not None:
            parity = "odd" if overdue.odd_years else "even"
            factors.append(
                RiskFactor(
                    code="OVERDUE_MCS150",
                    severity="high",
                    points=18,
                    label="Overdue MCS-150 Biennial Update",
                    detail=(
                        f"Last MCS-150 update was {mcs150_dt.isoformat()}. Under 49 CFR 390.19(b) "
                        f"this USDOT number updates by the end of {overdue.month_name} in "
                        f"{parity}-numbered years; no update is on record for the "
                        f"{overdue.last_deadline.isoformat()} due date."
                    ),
                )
            )
            raw_points += 18

    # Rule 5: Free consumer webmail domain on a commercial carrier (+8)
    email_domain = _extract_email_domain(record.get("email_address"))
    if email_domain and email_domain in FREE_WEBMAIL_DOMAINS:
        factors.append(
            RiskFactor(
                code="FREE_WEBMAIL_DOMAIN",
                severity="moderate",
                points=8,
                label="Free Personal Webmail Domain",
                detail=(
                    f"Registered contact uses consumer email provider '@{email_domain}' rather than a "
                    "verified corporate domain, increasing impersonation and credential-spoofing risk."
                ),
            )
        )
        raw_points += 8

    # Rule 6: PO Box / Missing or undeliverable physical address or missing phone (+10)
    phy_street = str(record.get("phy_street") or "").strip()
    phy_city = str(record.get("phy_city") or "").strip()
    phy_state = str(record.get("phy_state") or "").strip()
    phone = str(record.get("phone") or "").strip()
    cell_phone = str(record.get("cell_phone") or "").strip()
    undeliv_raw = record.get("undeliv_phy")
    undeliv_phy = (
        undeliv_raw is True
        or str(undeliv_raw or "").strip().upper() in {"U", "Y", "YES", "TRUE", "1"}
    )

    address_phone_issues: list[str] = []
    if not phy_street or not phy_city or not phy_state:
        address_phone_issues.append("incomplete physical business address")
    elif _is_po_box(phy_street):
        address_phone_issues.append(f"PO Box / mail-drop street address ('{phy_street}')")
    if undeliv_phy:
        address_phone_issues.append("FMCSA-flagged undeliverable physical address")
    if not phone and not cell_phone:
        address_phone_issues.append("no registered telephone number")

    if address_phone_issues:
        factors.append(
            RiskFactor(
                code="ADDRESS_OR_PHONE_GAP",
                severity="moderate",
                points=10,
                label="Physical Address or Contact Phone Anomaly",
                detail=(
                    "Detected " + "; ".join(address_phone_issues) + ". "
                    "FMCSA requires a verifiable physical principal place of business and active contact phone."
                ),
            )
        )
        raw_points += 10

    # Supplemental non-scoring transparency flags from FMCSA data (0 points, informational)
    prior_revoke = record.get("prior_revoke_flag")
    if prior_revoke is True or str(prior_revoke or "").strip().upper() == "Y":
        factors.append(
            RiskFactor(
                code="PRIOR_REVOCATION_HISTORY",
                severity="info",
                points=0,
                label="Prior Revocation Flag on File",
                detail="FMCSA indicates a prior revocation flag associated with this carrier record.",
            )
        )

    docket_statuses = [
        value
        for value in (
            str(record.get(f"docket{n}_status_code") or "").strip().upper() for n in (1, 2, 3)
        )
        if value
    ]
    if is_active and docket_statuses and all(value == "I" for value in docket_statuses):
        factors.append(
            RiskFactor(
                code="DOCKET_AUTHORITY_INACTIVE",
                severity="info",
                points=0,
                label="No Active MC / MX / FF Docket",
                detail=(
                    "The USDOT registration is active, but every docket number on file is marked Inactive. "
                    "Verify for-hire operating authority in FMCSA Licensing & Insurance before tendering freight."
                ),
            )
        )

    supplemental: list[RiskFactor] = []
    if oos_s is not None and oos_s.status == "ok":
        supplemental.extend(_oos_factors(oos_s))
    if authority_s is not None and authority_s.status == "ok":
        supplemental.extend(_authority_factors(record, authority_s))
    if insurance_s is not None and insurance_s.status == "ok":
        supplemental.extend(_insurance_factors(record, insurance_s, today))
    if revocations_s is not None and revocations_s.status == "ok":
        supplemental.extend(_revocation_factors(revocations_s, insurance_s, today))
    if crashes_s is not None and crashes_s.status == "ok":
        supplemental.extend(_crash_factors(record, crashes_s))
    if history_s is not None and history_s.status == "ok":
        supplemental.extend(_history_factors(history_s, today))
    if linkage_s is not None and linkage_s.status == "ok":
        supplemental.extend(_linkage_factors(record, linkage_s))
    factors.extend(supplemental)
    if any(f.code in CREDIT_VOIDING_CODES for f in supplemental):
        factors = [f for f in factors if f.points >= 0]
    raw_points = sum(f.points for f in factors)

    score = max(0, min(100, raw_points))
    if any(f.code == OOS_ORDER_CODE for f in factors):
        # Defensive floor: nothing may pull an active OOS order below CRITICAL.
        score = max(score, OOS_MIN_SCORE)
    level = _score_to_level(score)

    summary = _level_summary(level)
    if any(f.code == OOS_ORDER_CODE for f in factors):
        summary = OOS_SUMMARY
    return RiskAssessment(
        score=score,
        level=level,
        summary=summary,
        factors=factors,
        disclaimer=RISK_DISCLAIMER,
        score_level=level,
    )


def evaluate_without_census(
    *,
    insurance: InsuranceSummary | None = None,
    revocations: RevocationSummary | None = None,
    out_of_service: OutOfServiceSummary | None = None,
    as_of: date | None = None,
) -> RiskAssessment:
    """Score a USDOT whose census record did not answer (batch rows only).

    Only the orders that stand on their own count: an unrescinded out-of-service order and
    authority suspensions. Every other rule reads census fields, and a missing record is not
    a finding. The caller must report the row as incomplete
    (:func:`apply_screening_completeness` with ``census`` unavailable), so it is never LOW.
    """
    today = as_of or date.today()
    factors: list[RiskFactor] = []
    if out_of_service is not None and out_of_service.status == "ok":
        factors.extend(_oos_factors(out_of_service))
    if revocations is not None and revocations.status == "ok":
        factors.extend(_revocation_factors(revocations, insurance, today))
    score = min(100, sum(f.points for f in factors))
    level = _score_to_level(score)
    oos = any(f.code == OOS_ORDER_CODE for f in factors)
    return RiskAssessment(
        score=score,
        level=level,
        summary=OOS_SUMMARY if oos else _level_summary(level),
        factors=factors,
        disclaimer=RISK_DISCLAIMER,
        score_level=level,
    )


CHECK_LABELS: dict[str, str] = {
    "census": "FMCSA census record",
    "insurance": "insurance filings",
    "revocations": "suspensions / revocations",
    "crashes": "crashes",
    "out_of_service": "out-of-service orders",
    "authority": "operating authority",
    "authority_history": "authority grant history",
}
INCOMPLETE_LEVEL = "INCOMPLETE"


def apply_screening_completeness(
    risk: RiskAssessment,
    statuses: dict[str, str],
) -> RiskAssessment:
    """Withhold a LOW verdict unless every check answered.

    ``statuses`` maps each dataset to its fetch status. Anything other
    than "ok" (timed out, unavailable, never queried) is a missing check. A LOW score
    built without it becomes INCOMPLETE; MODERATE / HIGH / CRITICAL stay, because a
    confirmed finding (an active OOS order, cancelled insurance) must still surface
    and missing data can only add findings, never remove them.
    """
    missing = [name for name, status in statuses.items() if status != "ok"]
    score_level = risk.score_level or _score_to_level(risk.score)
    if not missing:
        return risk.model_copy(
            update={"complete": True, "missing_checks": [], "score_level": score_level}
        )
    labels = ", ".join(CHECK_LABELS.get(name, name) for name in missing)
    update: dict[str, Any] = {
        "complete": False,
        "missing_checks": missing,
        "score_level": score_level,
    }
    if risk.level == "LOW":
        update["level"] = INCOMPLETE_LEVEL
        update["summary"] = (
            f"Screening incomplete: {labels} could not be checked, so no LOW verdict is "
            "given. Re-run the check or verify these records with FMCSA before tendering."
        )
    else:
        update["summary"] = (
            f"{risk.summary} Not checked: {labels}; this tier is a floor and could rise."
        )
    return risk.model_copy(update=update)
