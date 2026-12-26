"""Tests for the supplemental FMCSA datasets: Insurance (c5y8-a4uz), Authority
Revocations (wb4f-neki) and Crashes (aayw-vxb3).

Fixture rows mirror the live Socrata shapes verified on 2026-12-08 (see
docs/SOCRATA_SCHEMAS.md): every value is a string, dates are YYYYMMDD, USDOT numbers
are unpadded text, and the live datasets repeat identical rows.
"""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import time
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from app.config import Settings
from app.db import Database
from app.fmcsa import (
    FMCSAClient,
    FMCSAValidationError,
    build_carrier_response,
    load_supplemental,
    merge_supplemental,
    parse_crash_rows,
    parse_insurance_rows,
    parse_revocation_rows,
)
from app.models import (
    CrashSummary,
    InsuranceSummary,
    RevocationSummary,
    SupplementalData,
)
from app.risk_engine import evaluate_carrier_risk
from tests.supplemental_mock import CRASHES_ID, INSURANCE_ID, REVOCATIONS_ID
from tests.test_app import (
    AS_OF,
    SAMPLE_SCHNEIDER,
    _build_test_client,
    _load_live_socrata_token,
    _make_clean_active_record,
)

WINDOW_START = date(2024, 12, 8)

# --- Live-shaped fixture rows -------------------------------------------------


def ins_row(dot: str = "1006607", **overrides: Any) -> dict[str, Any]:
    row = {
        "docket_number": "MC424836",
        "usdot_number": dot,
        "ins_form_code": "BMC-91X",
        "ins_type_code": "1",
        "ins_class_code": "P",
        "max_cov_amount": "1000000.00",
        "underl_lim_amount": "0.00",
        "policy_no": "6000-1625",
        "effective_date": "20260515",
        "insurance_company_name": "Allied World Insurance Company",
        "trans_date": "20260612",
    }
    row.update(overrides)
    return row


def cancel_row(dot: str = "871751", **overrides: Any) -> dict[str, Any]:
    fields = {
        "docket_number": "MC382579",
        "ins_form_code": "BMC-35",
        "max_cov_amount": "750000.00",
        "effective_date": "20260613",
        "trans_date": "20260514",
        "insurance_company_name": "Atlantic Specialty Insurance Company",
    }
    fields.update(overrides)
    return ins_row(dot, **fields)


def rev_row(dot: str = "3336264", **overrides: Any) -> dict[str, Any]:
    row = {
        "docket_number": "MC-1064035",
        "usdot_number": dot,
        "op_auth_type": "Motor Carrier of Property (Except Household Goods)",
        "order1_serve_date": "20260524",
        "order1_type_desc": "Operating Authority Involuntary Suspension Notice",
        "order1_effective_date": "20260623",
    }
    row.update(overrides)
    return row


def voluntary_row(dot: str = "1006607", serve: str = "20260827") -> dict[str, Any]:
    # Live voluntary rows carry no docket, authority type or effective date.
    return {
        "usdot_number": dot,
        "order1_serve_date": serve,
        "order1_type_desc": "Notice Of Operating Authority Voluntary Suspension",
    }


def crash_row(dot: str, crash_id: str, report_date: str, **overrides: Any) -> dict[str, Any]:
    row = {
        "crash_id": crash_id,
        "report_date": report_date,
        "report_state": "MO",
        "report_number": f"MO{crash_id}",
        "city": "KIRKWOOD",
        "location": "IS 270",
        "dot_number": dot,
        "fatalities": "0",
        "injuries": "0",
        "tow_away": "Y",
        "federal_recordable": "Y",
        "hazmat_released": "N",
        "vehicles_in_accident": "2",
    }
    row.update(overrides)
    return row


def group_row(count: int, fatalities: str = "0", injuries: str = "0", tow: str = "Y") -> dict[str, Any]:
    return {
        "fatalities": fatalities,
        "injuries": injuries,
        "tow_away": tow,
        "federal_recordable": "Y",
        "crash_count": str(count),
    }


def ok_insurance(*rows: dict[str, Any], dot: str = "123456") -> InsuranceSummary:
    return parse_insurance_rows(list(rows), dot)


def ok_revocations(*rows: dict[str, Any], dot: str = "123456") -> RevocationSummary:
    return parse_revocation_rows(list(rows), dot)


def ok_crashes(groups: list[dict[str, Any]], dot: str = "123456") -> CrashSummary:
    return parse_crash_rows(groups, [], dot, window_start=WINDOW_START, window_end=AS_OF)


def for_hire(**overrides: Any) -> dict[str, Any]:
    base = _make_clean_active_record(
        dot_number="123456",
        classdef="AUTHORIZED FOR HIRE",
        docket1prefix="MC",
        docket1="999999",
        docket1_status_code="A",
        add_date="20230101",  # 3y+ -> ESTABLISHED_AUTHORITY credit
        power_units="12",  # >= 10 -> LARGE_STABLE_FLEET credit
        total_drivers="12",
    )
    base.update(overrides)
    return base


def codes(record: dict[str, Any], **kwargs: Any) -> dict[str, int]:
    res = evaluate_carrier_risk(record, as_of=AS_OF, **kwargs)
    return {f.code: f.points for f in res.factors}


# =============================================================================
# 1. Live-format parsing
# =============================================================================


class TestParsing:
    def test_insurance_rows_are_deduplicated_and_normalized(self) -> None:
        dup = ins_row("264184", ins_form_code="BMC-34", ins_type_code="2", max_cov_amount="5000.00")
        summary = parse_insurance_rows(
            [dup, dup, dup, ins_row("264184"), cancel_row("264184")], "264184"
        )
        assert summary.status == "ok"
        assert summary.total_filings == 3
        assert summary.bipd_filings == 1
        assert summary.cargo_filings == 1
        assert summary.cancellation_notices == 1
        assert summary.max_bipd_coverage_usd == 1_000_000
        bipd = next(f for f in summary.filings if f.category == "bipd")
        assert bipd.effective_date == "2026-05-15"
        assert bipd.transaction_date == "2026-06-12"
        assert bipd.form_label == "BIPD liability insurance"
        # newest transaction first
        assert summary.filings[0].transaction_date == "2026-06-12"

    def test_insurance_accepts_zero_padded_dot_and_drops_other_carriers(self) -> None:
        rows = [ins_row("00264184"), ins_row(" 264184 "), ins_row("2641840"), ins_row("26418")]
        summary = parse_insurance_rows(rows, "264184")
        # padded + whitespace variants match (and dedupe to one), other DOTs are dropped
        assert summary.total_filings == 1

    def test_insurance_malformed_fields_never_crash(self) -> None:
        rows: list[Any] = [
            ins_row("5", max_cov_amount="abc", effective_date="0", trans_date="2026/13/45"),
            ins_row("5", max_cov_amount="-5", ins_type_code=None, ins_form_code=None),
            ins_row("5", max_cov_amount="NaN"),
            "not-a-dict",
            {},
        ]
        summary = parse_insurance_rows(rows, "5")
        assert summary.status == "ok"
        assert all(f.max_coverage_usd is None for f in summary.filings)
        assert any(f.category == "other" for f in summary.filings)
        assert summary.max_bipd_coverage_usd is None

    def test_insurance_categories_follow_type_codes(self) -> None:
        rows = [
            ins_row("7", ins_form_code="BMC-84", ins_type_code="3", max_cov_amount="75000.00"),
            ins_row("7", ins_form_code="BMC-85", ins_type_code="4", max_cov_amount="75000.00"),
            ins_row("7", ins_form_code="BMC-35", ins_type_code="1"),
        ]
        cats = {f.form_code: f.category for f in parse_insurance_rows(rows, "7").filings}
        assert cats == {"BMC-84": "bond", "BMC-85": "trust_fund", "BMC-35": "bipd_cancellation"}

    def test_revocation_duplicates_collapse_with_counts(self) -> None:
        rows = [rev_row()] * 51 + [voluntary_row("3336264")]
        summary = parse_revocation_rows(rows, "3336264")
        assert summary.total_orders == 2
        assert summary.involuntary_orders == 1
        assert summary.voluntary_orders == 1
        inv = next(o for o in summary.orders if o.kind == "involuntary")
        assert inv.duplicate_rows == 51
        assert inv.serve_date == "2026-05-24"
        assert inv.effective_date == "2026-06-23"
        vol = next(o for o in summary.orders if o.kind == "voluntary")
        assert vol.docket_number is None and vol.effective_date is None
        assert summary.latest_serve_date == "2026-08-27"

    def test_revocation_kinds_and_padding(self) -> None:
        rows = [
            rev_row("0001234", order1_type_desc="Order of Revocation"),
            rev_row("1234", order1_type_desc="Something new", order1_serve_date="20260601"),
            rev_row("99999", order1_type_desc="Operating Authority Involuntary Suspension Notice"),
        ]
        summary = parse_revocation_rows(rows, "1234")
        kinds = sorted(o.kind for o in summary.orders)
        assert kinds == ["other", "revocation"]

    def test_crash_groups_give_exact_totals(self) -> None:
        groups = [
            group_row(468),
            group_row(143, injuries="1"),
            group_row(32, injuries="1", tow="N"),
            group_row(5, fatalities="1"),
            group_row(2, fatalities="2", injuries="1"),
        ]
        recent = [
            crash_row("264184", "5248243", "20261126"),
            crash_row("00264184", "5247432", "20261123", injuries="1"),
            crash_row("264184", "5247432", "20261123"),  # duplicate crash id
            crash_row("999", "1", "20261101"),  # other carrier
            {"crash_id": ""},
        ]
        s = parse_crash_rows(groups, recent, "264184", window_start=WINDOW_START, window_end=AS_OF)
        assert s.total_crashes == 650
        assert s.fatal_crashes == 7
        assert s.fatalities == 9
        assert s.injury_crashes == 177
        assert s.nonfatal_injury_crashes == 175
        assert s.injuries == 143 + 32 + 2
        assert s.tow_away_crashes == 618
        assert [c.crash_id for c in s.recent] == ["5248243", "5247432"]
        assert s.window_start == "2024-12-08" and s.window_end == "2026-12-08"

    def test_crash_malformed_numbers_are_bounded(self) -> None:
        groups = [
            group_row(1, fatalities="970"),  # live data contains implausible 970
            {"fatalities": "x", "injuries": "", "tow_away": None, "crash_count": "abc"},
            group_row(2, fatalities="", injuries="n/a"),
        ]
        s = parse_crash_rows(groups, [], "1", window_start=WINDOW_START, window_end=AS_OF)
        assert s.total_crashes == 3
        assert s.fatalities == 970  # bounded at 999 per crash, never negative/crashing
        assert s.fatal_crashes == 1

    def test_crash_total_never_below_listed_records(self) -> None:
        recent = [crash_row("1", str(i), "20261101") for i in range(4)]
        s = parse_crash_rows([], recent, "1", window_start=WINDOW_START, window_end=AS_OF)
        assert s.total_crashes == 4

    def test_supplemental_cache_json_roundtrip_and_corruption(self) -> None:
        supp = SupplementalData(
            insurance=parse_insurance_rows([ins_row("1")], "1"),
            revocations=parse_revocation_rows([rev_row("1")], "1"),
            crashes=ok_crashes([group_row(2)], "1"),
            fetched_at=123.0,
        )
        restored = load_supplemental(json.loads(json.dumps(supp.model_dump(mode="json"))))
        assert restored == supp
        assert load_supplemental(None) is None
        assert load_supplemental({"insurance": {"status": "bogus"}}) is None

    def test_merge_keeps_previous_ok_when_refresh_fails(self) -> None:
        old = SupplementalData(insurance=ok_insurance(ins_row("123456")), fetched_at=1.0)
        fresh = SupplementalData(
            insurance=InsuranceSummary(status="unavailable"),
            crashes=ok_crashes([group_row(1)]),
            fetched_at=2.0,
        )
        merged = merge_supplemental(old, fresh)
        assert merged.insurance.status == "ok"
        assert merged.crashes.status == "ok"
        assert merged.fetched_at == 2.0


# =============================================================================
# 2. Deterministic risk rules
# =============================================================================


class TestSupplementalRiskRules:
    def test_census_only_calls_are_unchanged(self) -> None:
        for record in (SAMPLE_SCHNEIDER, for_hire(), _make_clean_active_record()):
            base = evaluate_carrier_risk(record, as_of=AS_OF)
            explicit_none = evaluate_carrier_risk(
                record, insurance=None, revocations=None, crashes=None, as_of=AS_OF
            )
            not_queried = evaluate_carrier_risk(
                record,
                insurance=InsuranceSummary(),
                revocations=RevocationSummary(),
                crashes=CrashSummary(),
                as_of=AS_OF,
            )
            assert base == explicit_none == not_queried

    def test_unavailable_datasets_are_never_penalized(self) -> None:
        record = for_hire(power_units="1", total_drivers="1")
        base = evaluate_carrier_risk(record, as_of=AS_OF)
        res = evaluate_carrier_risk(
            record,
            insurance=InsuranceSummary(status="unavailable"),
            revocations=RevocationSummary(status="unavailable"),
            crashes=CrashSummary(status="unavailable", total_crashes=99, fatal_crashes=9),
            as_of=AS_OF,
        )
        assert res == base

    def test_accepts_plain_dicts(self) -> None:
        ins = ok_insurance(cancel_row("123456")).model_dump(mode="json")
        assert "BIPD_INSURANCE_CANCELLED" in codes(for_hire(), insurance=ins)

    # ---- Insurance ----

    def test_cancelled_bipd_without_replacement(self) -> None:
        got = codes(for_hire(), insurance=ok_insurance(cancel_row("123456")))
        assert got["BIPD_INSURANCE_CANCELLED"] == 25
        # cancellation voids stability credits
        assert "ESTABLISHED_AUTHORITY" not in got and "LARGE_STABLE_FLEET" not in got
        res = evaluate_carrier_risk(
            for_hire(), insurance=ok_insurance(cancel_row("123456")), as_of=AS_OF
        )
        assert res.score == 25 and res.level == "MODERATE"
        detail = next(f.detail for f in res.factors if f.code == "BIPD_INSURANCE_CANCELLED")
        assert "2026-06-13" in detail and "Atlantic Specialty" in detail

    def test_cancellation_pending_when_effective_in_future(self) -> None:
        row = cancel_row("123456", effective_date="20270105", trans_date="20261206")
        got = codes(for_hire(), insurance=ok_insurance(row))
        assert got["BIPD_CANCELLATION_PENDING"] == 10
        assert "ESTABLISHED_AUTHORITY" in got  # pending does not void credits

    def test_cancellation_replaced_by_newer_filing_is_clear(self) -> None:
        newer = ins_row("123456", trans_date="20260601", effective_date="20260613")
        got = codes(for_hire(), insurance=ok_insurance(cancel_row("123456"), newer))
        assert not any(c.startswith("BIPD_") for c in got)

    def test_bipd_below_federal_minimum(self) -> None:
        got = codes(for_hire(), insurance=ok_insurance(ins_row("123456", max_cov_amount="75000.00")))
        assert got["BIPD_BELOW_FEDERAL_MINIMUM"] == 20
        assert "LARGE_STABLE_FLEET" not in got

    def test_bipd_light_vehicle_band(self) -> None:
        got = codes(for_hire(), insurance=ok_insurance(ins_row("123456", max_cov_amount="300000.00")))
        assert got["BIPD_BELOW_750K"] == 6
        got = codes(for_hire(), insurance=ok_insurance(ins_row("123456", max_cov_amount="749999.99")))
        assert "BIPD_BELOW_750K" not in got  # rounds to $750,000

    def test_bipd_threshold_uses_highest_layer(self) -> None:
        rows = [
            ins_row("123456", max_cov_amount="300000.00", policy_no="A"),
            ins_row("123456", max_cov_amount="1000000.00", policy_no="B"),
        ]
        got = codes(for_hire(), insurance=ok_insurance(*rows))
        assert not any(c.startswith("BIPD_") for c in got)

    def test_exactly_750k_is_compliant(self) -> None:
        got = codes(for_hire(), insurance=ok_insurance(ins_row("123456", max_cov_amount="750000.00")))
        assert not any(c.startswith("BIPD_") for c in got)

    def test_private_carriers_are_never_penalized_on_insurance(self) -> None:
        private = for_hire(classdef="PRIVATE PROPERTY")
        for insurance in (
            ok_insurance(cancel_row("123456")),
            ok_insurance(ins_row("123456", max_cov_amount="1000.00")),
            ok_insurance(),
        ):
            assert codes(private, insurance=insurance) == codes(private)

    def test_missing_bipd_is_informational_only(self) -> None:
        got = codes(for_hire(), insurance=ok_insurance())
        assert got["NO_BIPD_FILING_IN_DATASET"] == 0
        assert evaluate_carrier_risk(for_hire(), insurance=ok_insurance(), as_of=AS_OF).score == 0
        # no info flag without an active MC/MX docket
        assert "NO_BIPD_FILING_IN_DATASET" not in codes(
            for_hire(docket1_status_code="I"), insurance=ok_insurance()
        )

    # ---- Revocations ----

    def test_active_involuntary_suspension(self) -> None:
        res = evaluate_carrier_risk(
            for_hire(), revocations=ok_revocations(rev_row("123456")), as_of=AS_OF
        )
        got = {f.code: f.points for f in res.factors}
        assert got["INVOLUNTARY_SUSPENSION_ACTIVE"] == 25
        assert "ESTABLISHED_AUTHORITY" not in got
        detail = next(f.detail for f in res.factors if f.code == "INVOLUNTARY_SUSPENSION_ACTIVE")
        assert "2026-05-24" in detail and "2026-06-23" in detail and "MC-1064035" in detail
        assert "Operating Authority Involuntary Suspension Notice" in detail

    def test_pending_involuntary_suspension(self) -> None:
        row = rev_row("123456", order1_serve_date="20261128", order1_effective_date="20261228")
        assert codes(for_hire(), revocations=ok_revocations(row))["INVOLUNTARY_SUSPENSION_PENDING"] == 15

    def test_suspension_with_later_bipd_filing_is_downgraded(self) -> None:
        got = codes(
            for_hire(),
            revocations=ok_revocations(rev_row("123456")),
            insurance=ok_insurance(ins_row("123456", trans_date="20260601")),
        )
        assert got["INVOLUNTARY_SUSPENSION_REFILED"] == 8
        assert "INVOLUNTARY_SUSPENSION_ACTIVE" not in got
        # unavailable insurance cannot be used to downgrade
        got = codes(
            for_hire(),
            revocations=ok_revocations(rev_row("123456")),
            insurance=InsuranceSummary(status="unavailable"),
        )
        assert "INVOLUNTARY_SUSPENSION_ACTIVE" in got

    def test_historical_and_expired_suspensions(self) -> None:
        old = rev_row("123456", order1_serve_date="20250601", order1_effective_date="20250701")
        assert codes(for_hire(), revocations=ok_revocations(old))["INVOLUNTARY_SUSPENSION_HISTORICAL"] == 6
        ancient = rev_row("123456", order1_serve_date="20231201", order1_effective_date="20240101")
        assert not any("SUSPENSION" in c for c in codes(for_hire(), revocations=ok_revocations(ancient)))

    def test_most_recent_involuntary_order_wins(self) -> None:
        rows = [
            rev_row("123456", order1_serve_date="20250601", order1_effective_date="20250701"),
            rev_row("123456"),
        ]
        got = codes(for_hire(), revocations=ok_revocations(*rows))
        assert "INVOLUNTARY_SUSPENSION_ACTIVE" in got
        assert "INVOLUNTARY_SUSPENSION_HISTORICAL" not in got

    def test_voluntary_suspension_scored_lightly(self) -> None:
        got = codes(for_hire(), revocations=ok_revocations(voluntary_row("123456")))
        assert got == {**codes(for_hire()), "VOLUNTARY_SUSPENSION_RECENT": 5}
        old = voluntary_row("123456", serve="20251001")
        assert "VOLUNTARY_SUSPENSION_RECENT" not in codes(for_hire(), revocations=ok_revocations(old))

    def test_no_orders_adds_nothing(self) -> None:
        assert codes(for_hire(), revocations=ok_revocations()) == codes(for_hire())

    # ---- Crashes ----

    def test_fatal_crash_small_fleet(self) -> None:
        record = for_hire(power_units="3", total_drivers="3")
        got = codes(record, crashes=ok_crashes([group_row(1, fatalities="1")]))
        assert got["FATAL_CRASH_24M"] == 15

    def test_fatal_crash_large_fleet_is_rate_adjusted(self) -> None:
        # Schneider-like exposure: 10 fatal crashes on 9,866 units = 0.10 per 100
        crashes = ok_crashes([group_row(687), group_row(10, fatalities="1")])
        got = codes(SAMPLE_SCHNEIDER, crashes=crashes)
        assert got["FATAL_CRASH_24M_FLEET_ADJUSTED"] == 0
        assert "FATAL_CRASH_24M" not in got
        assert evaluate_carrier_risk(SAMPLE_SCHNEIDER, crashes=crashes, as_of=AS_OF).score == 0

    def test_zero_power_units_uses_basis_of_one(self) -> None:
        record = for_hire(power_units="0", total_drivers="1")
        got = codes(record, crashes=ok_crashes([group_row(1, fatalities="1")]))
        assert got["FATAL_CRASH_24M"] == 15

    def test_crash_rate_tiers_and_minimum_sample(self) -> None:
        record = for_hire(power_units="10", total_drivers="10")
        assert codes(record, crashes=ok_crashes([group_row(3)]))  # 30/100 -> elevated
        assert codes(record, crashes=ok_crashes([group_row(3)]))["ELEVATED_CRASH_RATE_24M"] == 12
        assert codes(record, crashes=ok_crashes([group_row(2)])).get("ELEVATED_CRASH_RATE_24M") is None
        record20 = for_hire(power_units="20", total_drivers="20")
        got = codes(record20, crashes=ok_crashes([group_row(3)]))  # 15/100 -> above average
        assert got["ABOVE_AVERAGE_CRASH_RATE_24M"] == 6
        got = codes(for_hire(power_units="21"), crashes=ok_crashes([group_row(3)]))  # 14.3
        assert not any("CRASH" in c for c in got)
        # 2 crashes on 1 truck = 200/100 but below the 3-crash minimum sample
        assert not any("RATE" in c for c in codes(for_hire(power_units="1"), crashes=ok_crashes([group_row(2)])))

    def test_no_crashes_adds_nothing(self) -> None:
        assert codes(for_hire(), crashes=ok_crashes([])) == codes(for_hire())

    def test_score_is_clamped_and_matches_factor_sum(self) -> None:
        worst = _make_clean_active_record(
            status_code="O",
            safety_rating="U",
            classdef="AUTHORIZED FOR HIRE",
            power_units="1",
            add_date="20261201",
        )
        res = evaluate_carrier_risk(
            worst,
            insurance=ok_insurance(cancel_row("123456")),
            revocations=ok_revocations(rev_row("123456")),
            crashes=ok_crashes([group_row(5, fatalities="1")]),
            as_of=AS_OF,
        )
        assert res.score == 100 and res.level == "CRITICAL"
        assert sum(f.points for f in res.factors) > 100
        mild = evaluate_carrier_risk(
            for_hire(), revocations=ok_revocations(voluntary_row("123456")), as_of=AS_OF
        )
        assert mild.score == max(0, min(100, sum(f.points for f in mild.factors)))

    def test_deterministic(self) -> None:
        kwargs = dict(
            insurance=ok_insurance(cancel_row("123456")),
            revocations=ok_revocations(rev_row("123456"), voluntary_row("123456")),
            crashes=ok_crashes([group_row(4, injuries="1")]),
            as_of=AS_OF,
        )
        first = evaluate_carrier_risk(for_hire(power_units="2"), **kwargs)
        assert all(evaluate_carrier_risk(for_hire(power_units="2"), **kwargs) == first for _ in range(5))


# =============================================================================
# 3. Parallel async fetch & graceful fallback
# =============================================================================

TIMEWISE = _make_clean_active_record(
    dot_number="1006607",
    legal_name="TIMEWISE TRUCKING LLC",
    classdef="AUTHORIZED FOR HIRE",
    docket1prefix="MC",
    docket1="424836",
    docket1_status_code="A",
    power_units="1",
    total_drivers="1",
)
AKA = _make_clean_active_record(
    dot_number="3336264",
    legal_name="AKA EXPRESS INC",
    classdef="AUTHORIZED FOR HIRE",
    docket1prefix="MC",
    docket1="1064035",
    docket1_status_code="A",
    power_units="4",
    total_drivers="4",
)
SHOWCASE = _make_clean_active_record(
    dot_number="871751",
    legal_name="SHOWCASE CARRIERS INC",
    classdef="AUTHORIZED FOR HIRE",
    docket1prefix="MC",
    docket1="382579",
    docket1_status_code="A",
    power_units="1",
    total_drivers="1",
)
RECORDS = {"264184": SAMPLE_SCHNEIDER, "1006607": TIMEWISE, "3336264": AKA, "871751": SHOWCASE}
SUPPLEMENTAL = {
    "insurance": {
        "1006607": [ins_row("1006607")],
        "871751": [cancel_row("871751"), cancel_row("871751", max_cov_amount="0.00")],
        "3336264": [],
    },
    "revocations": {
        "1006607": [rev_row("1006607", docket_number="MC-424836", order1_serve_date="20260521",
                            order1_effective_date="20260620"), voluntary_row("1006607")],
        "3336264": [rev_row("3336264")] * 51,
    },
    "crashes": {
        "264184": [crash_row("264184", str(5_000_000 + i), "20261126") for i in range(30)]
        + [crash_row("264184", "4000001", "20220101", fatalities="3")],
        "3336264": [crash_row("3336264", "777", "20261020", fatalities="1", injuries="2")],
    },
}


class TestFetchAndFallback:
    def test_lookup_enriches_with_all_three_datasets(self) -> None:
        client, counter = _build_test_client(RECORDS, supplemental=SUPPLEMENTAL)
        with client:
            data = client.get("/api/v1/carrier/3336264").json()
        assert counter["upstream_calls"] == 1
        # insurance, revocations, 2 crash queries, OOS orders, operating authority,
        # authority grant history (T-055)
        assert counter["supplemental_calls"] == 7
        assert data["datasets"] == {
            "census": "ok", "insurance": "ok", "revocations": "ok", "crashes": "ok",
            "out_of_service": "ok", "authority": "ok", "authority_history": "ok",
        }
        assert data["revocations"]["total_orders"] == 1
        assert data["revocations"]["orders"][0]["duplicate_rows"] == 51
        assert data["crashes"]["total_crashes"] == 1
        assert data["crashes"]["fatal_crashes"] == 1
        assert data["crashes"]["crashes_per_100_power_units"] == 25.0
        got = {f["code"] for f in data["risk"]["factors"]}
        assert {"INVOLUNTARY_SUSPENSION_ACTIVE", "FATAL_CRASH_24M"} <= got
        assert data["supplemental_fetched_at"]

    def test_crash_window_excludes_old_crashes(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPPLEMENTAL)
        with client:
            data = client.get("/api/v1/carrier/264184").json()
        assert data["crashes"]["total_crashes"] == 30
        assert data["crashes"]["fatal_crashes"] == 0
        assert len(data["crashes"]["recent"]) == 25
        assert data["risk"]["score"] == 0

    @pytest.mark.parametrize(
        "failure",
        [
            {"status": {INSURANCE_ID: 503}},
            {"status": {INSURANCE_ID: 429}},
            {"raise": [INSURANCE_ID]},
            {"status": {INSURANCE_ID: 400}},
        ],
    )
    def test_failed_insurance_never_fails_lookup_or_penalizes(self, failure: dict[str, Any]) -> None:
        config = {**SUPPLEMENTAL, **failure}
        client, _ = _build_test_client(RECORDS, supplemental=config)
        with client:
            resp = client.get("/api/v1/carrier/871751")
        assert resp.status_code == 200
        data = resp.json()
        assert data["datasets"]["insurance"] == "unavailable"
        assert data["datasets"]["revocations"] == "ok"
        assert data["insurance"]["filings"] == []
        assert not any(f["code"].startswith("BIPD_") for f in data["risk"]["factors"])
        assert data["risk"]["score"] == evaluate_carrier_risk(SHOWCASE).score

    def test_all_supplemental_down_matches_census_only_score(self) -> None:
        config = {"status": {INSURANCE_ID: 503, REVOCATIONS_ID: 502, CRASHES_ID: 429}}
        client, counter = _build_test_client(RECORDS, supplemental=config)
        with client:
            resp = client.get("/api/v1/carrier/3336264")
            page = client.get("/carrier/3336264")
        assert resp.status_code == 200 and page.status_code == 200
        data = resp.json()
        assert set(data["datasets"].values()) == {"ok", "unavailable"}
        assert data["datasets"]["census"] == "ok"
        census_only = json.loads(evaluate_carrier_risk(AKA).model_dump_json())
        # Same score and rules, but with three checks missing the LOW verdict is withheld.
        assert census_only["level"] == "LOW"
        assert data["risk"]["score"] == census_only["score"]
        assert data["risk"]["factors"] == census_only["factors"]
        assert data["risk"]["level"] == "INCOMPLETE"
        assert data["risk"]["score_level"] == "LOW"
        assert data["risk"]["complete"] is False
        assert data["missing_checks"] == ["insurance", "revocations", "crashes"]
        assert data["screening_status"] == "incomplete"
        assert page.text.count("Temporarily unavailable from FMCSA") == 3
        assert 'data-l="LOW"' not in page.text and 'data-l="INCOMPLETE"' in page.text
        assert counter["upstream_calls"] == 1

    def test_one_crash_query_failing_marks_crashes_unavailable(self) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            if CRASHES_ID in request.url.path and "$group" in parse_qs(request.url.query.decode()):
                return httpx.Response(500)
            calls["n"] += 1
            if INSURANCE_ID in request.url.path or REVOCATIONS_ID in request.url.path or CRASHES_ID in request.url.path:
                return httpx.Response(200, json=[])
            return httpx.Response(200, json=[AKA])

        fmcsa = FMCSAClient(
            Settings(database_path=":memory:", fmcsa_max_retries=1),
            Database(":memory:"),
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )
        resp = asyncio.run(fmcsa.get_carrier("3336264"))
        assert resp.datasets.crashes == "unavailable"
        assert resp.datasets.insurance == "ok"

    def test_census_not_found_cancels_enrichment_cleanly(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPPLEMENTAL)
        with client:
            assert client.get("/api/v1/carrier/424242").status_code == 404
            assert client.get("/carrier/424242").status_code == 404

    def test_supplemental_requests_run_in_parallel_with_census(self) -> None:
        delay = 0.3

        class SlowTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                await asyncio.sleep(delay)
                if any(ds in request.url.path for ds in (INSURANCE_ID, REVOCATIONS_ID, CRASHES_ID)):
                    return httpx.Response(200, json=[])
                return httpx.Response(200, json=[AKA])

        fmcsa = FMCSAClient(
            Settings(database_path=":memory:"),
            Database(":memory:"),
            http_client=httpx.AsyncClient(transport=SlowTransport()),
        )
        started = time.perf_counter()
        resp = asyncio.run(fmcsa.get_carrier("3336264"))
        elapsed = time.perf_counter() - started
        assert resp.datasets.insurance == "ok"
        # 5 sequential requests would take >= 1.5s; parallel completes in ~1 delay.
        assert elapsed < delay * 3

    def test_slow_dataset_times_out_and_lookup_succeeds(self) -> None:
        class HangingInsurance(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                if INSURANCE_ID in request.url.path:
                    await asyncio.sleep(30)
                if any(ds in request.url.path for ds in (INSURANCE_ID, REVOCATIONS_ID, CRASHES_ID)):
                    return httpx.Response(200, json=[])
                return httpx.Response(200, json=[AKA])

        fmcsa = FMCSAClient(
            Settings(database_path=":memory:", supplemental_timeout_seconds=0.5),
            Database(":memory:"),
            http_client=httpx.AsyncClient(transport=HangingInsurance()),
        )
        started = time.perf_counter()
        resp = asyncio.run(fmcsa.get_carrier("3336264"))
        assert time.perf_counter() - started < 5
        assert resp.datasets.insurance == "unavailable"
        assert resp.datasets.revocations == "ok"

    def test_queries_are_digits_only_and_bounded(self) -> None:
        seen: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            if any(ds in request.url.path for ds in (INSURANCE_ID, REVOCATIONS_ID, CRASHES_ID)):
                return httpx.Response(200, json=[])
            return httpx.Response(200, json=[AKA])

        fmcsa = FMCSAClient(
            Settings(database_path=":memory:"),
            Database(":memory:"),
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )
        asyncio.run(fmcsa.get_carrier("003336264"))
        supp = [r for r in seen if "az4n-8mr2" not in r.url.path]
        assert len(supp) == 7
        for req in supp:
            qs = parse_qs(req.url.query.decode())
            dot = (qs.get("usdot_number") or qs.get("dot_number"))[0]
            assert dot == "3336264"  # normalized, unpadded, digits only
            assert 1 <= int(qs["$limit"][0]) <= 500
            if "$where" in qs:
                assert re.fullmatch(
                    r"report_date >= '\d{8}'|op_auth_status in \('Active','Inactive'\)",
                    qs["$where"][0],
                )
        with pytest.raises(FMCSAValidationError):
            asyncio.run(fmcsa.fetch_supplemental("1 OR 1=1"))

    def test_default_client_keeps_redirects_disabled(self) -> None:
        fmcsa = FMCSAClient(Settings(database_path=":memory:"), Database(":memory:"))
        assert fmcsa._client.follow_redirects is False
        asyncio.run(fmcsa.aclose())

    def test_redirect_response_is_unavailable_not_followed(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if INSURANCE_ID in request.url.path:
                return httpx.Response(302, headers={"Location": "http://169.254.169.254/"})
            if any(ds in request.url.path for ds in (REVOCATIONS_ID, CRASHES_ID)):
                return httpx.Response(200, json=[])
            return httpx.Response(200, json=[AKA])

        fmcsa = FMCSAClient(
            Settings(database_path=":memory:"),
            Database(":memory:"),
            http_client=httpx.AsyncClient(
                transport=httpx.MockTransport(handler), follow_redirects=False
            ),
        )
        assert asyncio.run(fmcsa.get_carrier("3336264")).datasets.insurance == "unavailable"

    def test_supplemental_can_be_disabled(self) -> None:
        settings = Settings(database_path=":memory:", supplemental_enabled=False)
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request.url.path)
            return httpx.Response(200, json=[AKA])

        fmcsa = FMCSAClient(settings, Database(":memory:"),
                            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        resp = asyncio.run(fmcsa.get_carrier("3336264"))
        assert len(calls) == 1
        assert resp.datasets.insurance == "not_queried"

    def test_env_urls_must_be_https(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SOCRATA_INSURANCE_URL", "http://evil.example/x.json")
        monkeypatch.setenv("SOCRATA_CRASHES_URL", "https://mirror.example/aayw-vxb3.json")
        monkeypatch.setenv("SUPPLEMENTAL_TIMEOUT_SECONDS", "3.5")
        cfg = Settings.from_env()
        assert cfg.socrata_insurance_url.startswith("https://data.transportation.gov/")
        assert cfg.socrata_crashes_url == "https://mirror.example/aayw-vxb3.json"
        assert cfg.supplemental_timeout_seconds == 3.5


# =============================================================================
# 4. SQLite migration & supplemental cache
# =============================================================================

LEGACY_SCHEMA = """
CREATE TABLE carrier_cache (
    dot_number TEXT PRIMARY KEY,
    raw_json TEXT NOT NULL,
    legal_name TEXT NOT NULL DEFAULT '',
    dba_name TEXT NOT NULL DEFAULT '',
    phy_state TEXT NOT NULL DEFAULT '',
    status_code TEXT NOT NULL DEFAULT '',
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'LOW',
    fetched_at REAL NOT NULL,
    view_count INTEGER NOT NULL DEFAULT 0,
    last_viewed_at REAL
);
"""


def _legacy_db(path: Path, record: dict[str, Any], fetched_at: float) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(LEGACY_SCHEMA)
    conn.execute(
        "INSERT INTO carrier_cache (dot_number, raw_json, legal_name, fetched_at, view_count) "
        "VALUES (?, ?, ?, ?, 7)",
        (record["dot_number"], json.dumps(record), record["legal_name"], fetched_at),
    )
    conn.commit()
    conn.close()


def _client_for(db: Database, config: dict[str, Any], counter: dict[str, int], **settings: Any) -> FMCSAClient:
    from tests.supplemental_mock import SUPPLEMENTAL_DATASET_IDS, supplemental_response

    def handler(request: httpx.Request) -> httpx.Response:
        if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
            counter["supplemental"] = counter.get("supplemental", 0) + 1
            return supplemental_response(request, config)
        counter["census"] = counter.get("census", 0) + 1
        dot = parse_qs(request.url.query.decode()).get("dot_number", [""])[0]
        rec = RECORDS.get(dot)
        return httpx.Response(200, json=[rec] if rec else [])

    return FMCSAClient(
        Settings(database_path=db.db_path, fmcsa_max_retries=1, **settings),
        db,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


class TestSQLiteCache:
    def test_legacy_database_is_migrated_in_place(self, tmp_path: Path) -> None:
        path = tmp_path / "legacy.db"
        _legacy_db(path, AKA, time.time())
        db = Database(str(path))
        cols = {r[1] for r in sqlite3.connect(path).execute("PRAGMA table_info(carrier_cache)")}
        assert {"supplemental_json", "supplemental_fetched_at"} <= cols
        entry = db.get_cached_carrier("3336264", ttl_seconds=3600)
        assert entry is not None and entry.view_count == 7
        assert entry.supplemental is None and entry.supplemental_fetched_at is None
        Database(str(path))  # idempotent re-init
        assert db.health_check() == (True, 1)

    def test_legacy_row_is_hydrated_without_census_refetch(self, tmp_path: Path) -> None:
        path = tmp_path / "legacy.db"
        _legacy_db(path, AKA, time.time())
        db = Database(str(path))
        counter: dict[str, int] = {}
        fmcsa = _client_for(db, SUPPLEMENTAL, counter)
        first = asyncio.run(fmcsa.get_carrier("3336264"))
        assert first.cached is True
        assert counter.get("census", 0) == 0
        assert counter["supplemental"] == 7
        assert first.datasets.revocations == "ok"
        assert any(f.code == "INVOLUNTARY_SUSPENSION_ACTIVE" for f in first.risk.factors)
        row = sqlite3.connect(path).execute(
            "SELECT supplemental_json, risk_score FROM carrier_cache WHERE dot_number='3336264'"
        ).fetchone()
        assert row[0] and row[1] == first.risk.score
        # second view served entirely from cache
        second = asyncio.run(fmcsa.get_carrier("3336264"))
        assert counter["supplemental"] == 7 and counter.get("census", 0) == 0
        assert second.revocations == first.revocations
        assert second.risk == first.risk

    def test_fresh_lookup_roundtrips_supplemental(self) -> None:
        db = Database(":memory:")
        counter: dict[str, int] = {}
        fmcsa = _client_for(db, SUPPLEMENTAL, counter)
        live = asyncio.run(fmcsa.get_carrier("1006607"))
        cached = asyncio.run(fmcsa.get_carrier("1006607"))
        assert live.cached is False and cached.cached is True
        assert counter == {"census": 1, "supplemental": 7}
        assert cached.insurance == live.insurance
        assert cached.revocations == live.revocations
        assert cached.risk == live.risk
        got = {f.code for f in cached.risk.factors}
        assert {"INVOLUNTARY_SUSPENSION_REFILED", "VOLUNTARY_SUSPENSION_RECENT"} <= got

    def test_search_warming_does_not_wipe_enrichment(self) -> None:
        db = Database(":memory:")
        counter: dict[str, int] = {}
        fmcsa = _client_for(db, SUPPLEMENTAL, counter)
        asyncio.run(fmcsa.get_carrier("871751"))
        fmcsa._store_record(SHOWCASE)  # what search_carriers does for each result
        entry = db.get_cached_carrier("871751", ttl_seconds=3600)
        assert entry is not None and entry.supplemental is not None
        resp = asyncio.run(fmcsa.get_carrier("871751"))
        assert resp.datasets.insurance == "ok"
        assert counter["supplemental"] == 7

    def test_corrupt_supplemental_json_is_rehydrated(self) -> None:
        db = Database(":memory:")
        counter: dict[str, int] = {}
        fmcsa = _client_for(db, SUPPLEMENTAL, counter)
        asyncio.run(fmcsa.get_carrier("871751"))
        with db._session() as conn:
            conn.execute("UPDATE carrier_cache SET supplemental_json = '{not json'")
        resp = asyncio.run(fmcsa.get_carrier("871751"))
        assert resp.datasets.insurance == "ok"
        assert counter["supplemental"] == 14

    def test_unavailable_dataset_is_retried_after_window(self) -> None:
        db = Database(":memory:")
        counter: dict[str, int] = {}
        failing = {**SUPPLEMENTAL, "status": {INSURANCE_ID: 503}}
        fmcsa = _client_for(db, failing, counter, supplemental_retry_seconds=3600)
        assert asyncio.run(fmcsa.get_carrier("871751")).datasets.insurance == "unavailable"
        assert asyncio.run(fmcsa.get_carrier("871751")).datasets.insurance == "unavailable"
        # 7 requests + 2 quick repeats of the 503; inside the retry window: no refetch.
        assert counter["supplemental"] == 9

        healed = _client_for(db, SUPPLEMENTAL, counter, supplemental_retry_seconds=0)
        resp = asyncio.run(healed.get_carrier("871751"))
        assert resp.datasets.insurance == "ok"
        assert any(f.code == "BIPD_INSURANCE_CANCELLED" for f in resp.risk.factors)

    def test_refresh_failure_keeps_previous_good_data(self) -> None:
        db = Database(":memory:")
        counter: dict[str, int] = {}
        asyncio.run(_client_for(db, SUPPLEMENTAL, counter).get_carrier("871751"))
        with db._session() as conn:  # age the enrichment past the TTL
            conn.execute("UPDATE carrier_cache SET supplemental_fetched_at = 1")
            conn.execute(
                "UPDATE carrier_cache SET supplemental_json = json_set(supplemental_json, '$.fetched_at', 1)"
            )
        broken = {"status": {INSURANCE_ID: 503, REVOCATIONS_ID: 503, CRASHES_ID: 503}}
        resp = asyncio.run(_client_for(db, broken, counter).get_carrier("871751"))
        assert resp.datasets.insurance == "ok"  # previous good data kept
        assert any(f.code == "BIPD_INSURANCE_CANCELLED" for f in resp.risk.factors)

    def test_stale_census_fallback_serves_cached_enrichment(self) -> None:
        db = Database(":memory:")
        counter: dict[str, int] = {}
        asyncio.run(_client_for(db, SUPPLEMENTAL, counter).get_carrier("871751"))
        with db._session() as conn:
            conn.execute("UPDATE carrier_cache SET fetched_at = ?", (time.time() - 86400 * 2,))

        def down(request: httpx.Request) -> httpx.Response:
            return httpx.Response(503)

        fmcsa = FMCSAClient(
            Settings(database_path=":memory:", fmcsa_max_retries=1),
            db,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(down)),
        )
        resp = asyncio.run(fmcsa.get_carrier("871751"))
        assert resp.stale is True
        assert resp.datasets.insurance == "ok"
        assert any(f.code == "BIPD_INSURANCE_CANCELLED" for f in resp.risk.factors)

    def test_batch_reuses_cached_enrichment_without_fetching(self) -> None:
        client, counter = _build_test_client(RECORDS, supplemental=SUPPLEMENTAL)
        with client:
            client.get("/api/v1/carrier/871751")
            before = counter["supplemental_calls"]
            data = client.post(
                "/api/v1/batch", json={"dot_numbers": ["871751", "3336264"]}
            ).json()
        # 871751 has fresh enrichment from the single lookup and costs nothing. The
        # cold row gets the full suite: OOS, authority and grant history in three bulk
        # queries, then insurance, revocations and the two crash queries (T-034, T-055).
        assert counter["supplemental_calls"] == before + 7
        by_dot = {r["carrier"]["dot_number"]: r for r in data["results"]}
        assert by_dot["871751"]["datasets"]["insurance"] == "ok"
        assert set(by_dot["3336264"]["datasets"].values()) == {"ok"}
        assert by_dot["3336264"]["screening_status"] == "complete"
        assert by_dot["3336264"]["missing_checks"] == []


# =============================================================================
# 5. REST API + SSR rendering
# =============================================================================


class TestAPIAndHTML:
    def test_api_json_is_backward_compatible_and_enriched(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPPLEMENTAL)
        with client:
            data = client.get("/api/v1/carrier/1006607").json()
        for key in ("carrier", "risk", "cached", "stale", "fetched_at", "source"):
            assert key in data
        for key in ("insurance", "revocations", "crashes", "datasets", "supplemental_fetched_at"):
            assert key in data
        assert data["insurance"]["dataset"] == "c5y8-a4uz"
        assert data["revocations"]["dataset"] == "wb4f-neki"
        assert data["crashes"]["dataset"] == "aayw-vxb3"
        assert data["crashes"]["window_months"] == 24
        assert data["insurance"]["filings"][0]["max_coverage_usd"] == 1_000_000

    def test_openapi_documents_new_models(self) -> None:
        client, _ = _build_test_client(RECORDS)
        with client:
            schemas = client.get("/openapi.json").json()["components"]["schemas"]
        for name in ("InsuranceSummary", "RevocationSummary", "CrashSummary", "DatasetFetchStatus"):
            assert name in schemas

    def test_health_lists_supplemental_datasets(self) -> None:
        client, _ = _build_test_client(RECORDS)
        with client:
            fm = client.get("/api/v1/health").json()["fmcsa"]
        assert fm["supplemental_datasets"] == [
            "c5y8-a4uz", "wb4f-neki", "aayw-vxb3", "p2mt-9ige", "inys-ebih", "yu5v-wbh6"
        ]

    def test_carrier_page_renders_panels_with_strict_csp(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPPLEMENTAL)
        with client:
            resp = client.get("/carrier/3336264")
        assert resp.status_code == 200
        html = resp.text
        csp = resp.headers["content-security-policy"]
        assert "script-src 'self'" in csp and "style-src 'self'" in csp
        assert "unsafe-inline" not in csp
        assert not re.search(r"\sstyle\s*=", html, re.I)
        for tag in re.findall(r"<script\b[^>]*>", html):
            assert " src=" in tag or 'type="application/ld+json"' in tag, tag
        assert re.search(r'<link rel="stylesheet" href="/static/styles\.css\?v=[0-9a-f]{10}">', html)
        assert 'id="fmcsa-records"' in html
        for title in ("Insurance filings", "Authority revocations", "DOT crash history"):
            assert title in html
        assert "Suspended" in html and "Fatal crash" in html
        assert "<details class=\"rec-drawer\">" in html
        assert "INVOLUNTARY_SUSPENSION_ACTIVE" in html

    def test_carrier_page_empty_states(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPPLEMENTAL)
        with client:
            html = client.get("/carrier/871751").text
        assert "No active revocation orders on file" in html
        assert "No DOT-reportable crashes in 24 months" in html
        assert "Cancelled" in html and "BMC-35" in html

    def test_carrier_page_escapes_upstream_text(self) -> None:
        evil = {"insurance": {"871751": [cancel_row("871751", insurance_company_name="<script>alert(1)</script>")]}}
        client, _ = _build_test_client(RECORDS, supplemental=evil)
        with client:
            html = client.get("/carrier/871751").text
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html

    def test_build_carrier_response_defaults_to_not_queried(self) -> None:
        resp = build_carrier_response(SAMPLE_SCHNEIDER, cached=True)
        assert resp.datasets.model_dump() == {
            "census": "ok", "insurance": "not_queried", "revocations": "not_queried",
            "crashes": "not_queried", "out_of_service": "not_queried", "authority": "not_queried",
            "authority_history": "not_queried",
        }
        assert resp.supplemental_fetched_at is None


# =============================================================================
# 6. Live integration (skipped without SOCRATA_APP_TOKEN)
# =============================================================================


def test_live_supplemental_datasets_for_schneider() -> None:
    token = _load_live_socrata_token()
    if not token:
        pytest.skip("SOCRATA_APP_TOKEN not available for live FMCSA integration test")
    fmcsa = FMCSAClient(
        Settings(socrata_app_token=token, database_path=":memory:", supplemental_timeout_seconds=15),
        Database(":memory:"),
    )

    async def run() -> SupplementalData:
        try:
            return await fmcsa.fetch_supplemental("264184")
        finally:
            await fmcsa.aclose()

    supp = asyncio.run(run())
    statuses = {supp.insurance.status, supp.revocations.status, supp.crashes.status}
    assert statuses <= {"ok", "unavailable"}
    if supp.crashes.status == "ok":
        # Schneider logs hundreds of DOT-reportable crashes every 24 months.
        assert supp.crashes.total_crashes > 100
        assert supp.crashes.recent and supp.crashes.recent[0].report_date
    if supp.insurance.status == "ok":
        assert supp.insurance.total_filings >= 1
        assert all(f.form_code and f.form_code.startswith("BMC-") for f in supp.insurance.filings)
