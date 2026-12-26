"""T-055 pre-promotion unlock: round-2 parity with the Actor (T-057), the 20 s batch deadline,
search ranking / disambiguation and UI copy.

Fixtures use the live row shapes checked against data.transportation.gov on 2026-12-12:
* USDOT 3891884: registered 2022-05-27, first granted authority 2026-12-08 -> NEW.
* USDOT 1004080: authority granted 2002-05-01, suspended 2026-10-27, "Granted" again
  2026-11-03 -> a reinstatement, not new authority.
* USDOT 2223496: carship B, 0 power units -> broker, no ZERO_POWER_UNITS.
* USDOT 4569371: BMC-35 and BMC-91X on policy PSO-2604081-00, both transmitted 2026-05-01,
  cancellation effective 2027-05-01 -> BIPD_CANCELLATION_PENDING.
"""

from __future__ import annotations

import asyncio
import re
import time
from datetime import date, timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database
from app.fmcsa import (
    AUTHORITY_HISTORY_ROW_LIMIT,
    AUTHORITY_HISTORY_WHERE,
    Deadline,
    FMCSAClient,
    build_carrier_response,
    build_search_params,
    parse_authority_history_rows,
    parse_authority_rows,
    parse_insurance_rows,
    rank_search_rows,
)
from app.field_study import RULES
from app.main import create_app
from app.models import (
    AuthorityHistorySummary,
    AuthoritySummary,
    CrashSummary,
    InsuranceSummary,
    OutOfServiceSummary,
    RevocationSummary,
    SupplementalData,
)
from app.risk_engine import evaluate_carrier_risk, is_motor_carrier
from tests.supplemental_mock import (
    AUTHORITY_HISTORY_ID,
    INSURANCE_ID,
    SUPPLEMENTAL_DATASET_IDS,
    supplemental_response,
)
from tests.test_app import _build_test_client, _make_clean_active_record
from tests.test_oos_authority import INLINE_SCRIPT_RE, INLINE_STYLE_RE, auth_row, oos_row
from tests.test_supplemental import ins_row

AS_OF = date(2026, 12, 12)


def _days_ago(days: int) -> str:
    return (AS_OF - timedelta(days=days)).strftime("%Y%m%d")


def hist_row(
    dot: str = "3891884",
    *,
    day: str = "20261208",
    status: str = "Active",
    reason: str = "GRANTED",
    docket: str = "MC1689283",
    auth_type: str = "COMMON",
) -> dict[str, Any]:
    """One yu5v-wbh6 row, live shape (status_change_date is YYYYMMDD text)."""
    return {
        "usdot_number": dot,
        "docket_number": docket,
        "op_auth_type": auth_type,
        "op_auth_status": status,
        "reason": reason,
        "status_change_date": day,
    }


def history(*rows: dict[str, Any], dot: str = "3891884") -> AuthorityHistorySummary:
    return parse_authority_history_rows(list(rows), dot)


def codes(record: dict[str, Any], **kwargs: Any) -> dict[str, int]:
    res = evaluate_carrier_risk(record, as_of=AS_OF, **kwargs)
    return {f.code: f.points for f in res.factors}


def factor(record: dict[str, Any], code: str, **kwargs: Any):
    res = evaluate_carrier_risk(record, as_of=AS_OF, **kwargs)
    return next(f for f in res.factors if f.code == code)


# =============================================================================
# 1. Broker-only ZERO_POWER_UNITS exemption (T-057 isMotorCarrier parity)
# =============================================================================


def _zero_units(carship: str | None) -> dict[str, Any]:
    rec = _make_clean_active_record(power_units="0", total_drivers="0")
    if carship is not None:
        rec["carship"] = carship
    return rec


def _active_carrier_authority() -> AuthoritySummary:
    return parse_authority_rows(
        [auth_row("123456", op_auth_type="Motor Carrier of Property (Except Household Goods)")],
        "123456",
    )


class TestBrokerExemption:
    @pytest.mark.parametrize("carship", ["B", "F", "S", "I", "T", "S;B", "F;B", "B; F", " b "])
    def test_non_carrier_registrations_are_exempt(self, carship: str) -> None:
        assert "ZERO_POWER_UNITS" not in codes(_zero_units(carship))
        assert is_motor_carrier(_zero_units(carship), None) is False

    @pytest.mark.parametrize("carship", ["C", "C;B", "F;C;S;B", "C;S;B", "", None, "X"])
    def test_motor_carriers_and_blank_keep_the_rule(self, carship: str | None) -> None:
        assert codes(_zero_units(carship))["ZERO_POWER_UNITS"] == 25

    def test_active_carrier_authority_overrides_broker_carship(self) -> None:
        got = codes(_zero_units("B"), authority=_active_carrier_authority())
        assert got["ZERO_POWER_UNITS"] == 25

    def test_broker_authority_only_stays_exempt(self) -> None:
        broker = parse_authority_rows(
            [auth_row("123456", op_auth_type="Broker of Property (Except Household Goods)")],
            "123456",
        )
        assert broker.carrier_authority != "ACTIVE"
        assert "ZERO_POWER_UNITS" not in codes(_zero_units("B"), authority=broker)

    def test_unavailable_authority_lets_carship_decide(self) -> None:
        down = AuthoritySummary(status="unavailable")
        assert "ZERO_POWER_UNITS" not in codes(_zero_units("B"), authority=down)
        assert codes(_zero_units("C"), authority=down)["ZERO_POWER_UNITS"] == 25

    def test_benchmark_broker_2223496_shape(self) -> None:
        rec = _make_clean_active_record(
            dot_number="2223496", power_units="0", total_drivers="0", carship="B",
            classdef="AUTHORIZED FOR HIRE", add_date="20111129",
        )
        hist = history(
            hist_row("2223496", day="20180410", reason="REINSTATED", docket="MC771431",
                     auth_type="BROKER"),
            dot="2223496",
        )
        assert hist.status == "ok" and hist.latest_grant_date is None
        got = codes(rec, authority_history=hist)
        assert "ZERO_POWER_UNITS" not in got
        assert "NEW_AUTHORITY_90D" not in got and "YOUNG_AUTHORITY_180D" not in got


# =============================================================================
# 2. yu5v-wbh6 grant dating (Actor normalizeAuthorityHistory parity)
# =============================================================================


class TestGrantHistoryParsing:
    def test_first_grant_on_an_old_registration(self) -> None:
        got = history(hist_row())
        assert got.status == "ok"
        assert got.latest_grant_date == "2026-12-08"
        assert got.latest_grant_docket_number == "MC1689283"
        assert got.latest_grant_authority_type == "COMMON"
        assert got.held_since == "2026-12-08"

    def test_regrant_after_suspension_is_dated_from_the_first_grant(self) -> None:
        rows = [
            hist_row("1004080", day="20261103", docket="MC384021"),
            hist_row("1004080", day="20261027", status="Inactive",
                     reason="INVOLUNTARY SUSPENSION", docket="MC384021"),
            hist_row("1004080", day="20020501", docket="MC384021"),
        ]
        got = history(*rows, dot="1004080")
        assert got.latest_grant_date == "2002-05-01"
        assert got.held_since == "2002-05-01"

    def test_newest_first_grant_wins_across_authorities(self) -> None:
        rows = [
            hist_row(day="20150301", docket="MC100", auth_type="COMMON"),
            hist_row(day="20261020", docket="MC100", auth_type="BROKER"),
        ]
        got = history(*rows)
        assert got.latest_grant_date == "2026-10-20"
        assert got.latest_grant_authority_type == "BROKER"
        assert got.held_since == "2015-03-01"

    def test_groups_without_a_granted_row_never_date_a_grant(self) -> None:
        rows = [
            hist_row(day="20261201", reason="REINSTATED"),
            hist_row(day="20261130", status="Inactive", reason="REVOKED"),
        ]
        got = history(*rows)
        assert got.status == "ok" and got.latest_grant_date is None
        assert got.held_since == "2026-11-30"

    def test_pending_withdrawn_foreign_and_undated_rows_are_ignored(self) -> None:
        rows = [
            hist_row(day="20261210", status="Pending"),
            hist_row(day="20261210", status="Withdrawn"),
            hist_row("999", day="20261211"),
            hist_row(day=""),
            hist_row(day="20200101"),
            "not a row",  # type: ignore[list-item]
        ]
        assert history(*rows).latest_grant_date == "2020-01-01"

    def test_granted_reason_is_case_insensitive_and_row_order_never_matters(self) -> None:
        rows = [
            hist_row(day="20261101", docket="MC2", reason=" granted "),
            hist_row(day="20261101", docket="MC1", reason="Granted"),
        ]
        a, b = history(*rows), history(*reversed(rows))
        assert a == b and a.latest_grant_docket_number == "MC1"

    def test_missing_docket_and_type_are_kept_as_one_authority(self) -> None:
        row = hist_row(day="20261101")
        row.pop("docket_number")
        row.pop("op_auth_type")
        got = history(row)
        assert got.latest_grant_date == "2026-11-01"
        assert got.latest_grant_docket_number is None
        assert got.latest_grant_authority_type == "Operating authority"

    def test_query_shape(self) -> None:
        assert AUTHORITY_HISTORY_ROW_LIMIT == 500
        assert AUTHORITY_HISTORY_WHERE == "op_auth_status in ('Active','Inactive')"


class TestGrantDatedAuthorityAge:
    def _old(self, **overrides: Any) -> dict[str, Any]:
        return _make_clean_active_record(add_date="20220527", **overrides)

    @pytest.mark.parametrize("age,code,points", [
        (0, "NEW_AUTHORITY_90D", 25),
        (90, "NEW_AUTHORITY_90D", 25),
        (91, "YOUNG_AUTHORITY_180D", 12),
        (179, "YOUNG_AUTHORITY_180D", 12),
    ])
    def test_grant_age_bands(self, age: int, code: str, points: int) -> None:
        got = codes(self._old(), authority_history=history(hist_row(day=_days_ago(age))))
        assert got[code] == points
        other = {"NEW_AUTHORITY_90D", "YOUNG_AUTHORITY_180D"} - {code}
        assert not other & set(got)

    def test_grant_180_days_old_is_not_young(self) -> None:
        got = codes(self._old(), authority_history=history(hist_row(day=_days_ago(180))))
        assert not {"NEW_AUTHORITY_90D", "YOUNG_AUTHORITY_180D"} & set(got)

    def test_3891884_new_grant_on_four_year_old_registration(self) -> None:
        rec = self._old(dot_number="3891884", power_units="12", total_drivers="12")
        f = factor(rec, "NEW_AUTHORITY_90D", authority_history=history(hist_row()))
        assert f.points == 25
        assert f.detail.startswith("Triggered by the authority grant date.")
        assert "granted on 2026-12-08 (4 days ago)" in f.detail
        assert "USDOT registration added on 2022-05-27" in f.detail
        # A new grant also withholds the tenure credit, once.
        got = codes(rec, authority_history=history(hist_row()))
        assert "ESTABLISHED_AUTHORITY" not in got
        assert list(got).count("NEW_AUTHORITY_90D") == 1

    def test_established_entity_adding_an_authority_is_described(self) -> None:
        rows = [
            hist_row(day="20150301", docket="MC100", auth_type="COMMON"),
            hist_row(day=_days_ago(30), docket="MC100", auth_type="BROKER"),
        ]
        f = factor(self._old(), "NEW_AUTHORITY_90D", authority_history=history(*rows))
        assert "Other operating authority on file since 2015-03-01" in f.detail
        assert "established entity added a further authority" in f.detail

    def test_1004080_reinstatement_is_not_new(self) -> None:
        rows = [
            hist_row("1004080", day="20261103"),
            hist_row("1004080", day="20261027", status="Inactive", reason="INVOLUNTARY SUSPENSION"),
            hist_row("1004080", day="20020501"),
        ]
        rec = _make_clean_active_record(dot_number="1004080", add_date="20020301")
        got = codes(rec, authority_history=history(*rows, dot="1004080"))
        assert not {"NEW_AUTHORITY_90D", "YOUNG_AUTHORITY_180D"} & set(got)
        assert got["ESTABLISHED_AUTHORITY"] == -8

    def test_young_registration_with_old_grant_triggers_by_registration(self) -> None:
        rec = _make_clean_active_record(add_date=_days_ago(40))
        f = factor(rec, "NEW_AUTHORITY_90D",
                   authority_history=history(hist_row(day="20190101")))
        assert f.detail.startswith("Triggered by the USDOT registration date.")

    def test_both_young_scores_once_and_says_both(self) -> None:
        rec = _make_clean_active_record(add_date=_days_ago(20))
        f = factor(rec, "NEW_AUTHORITY_90D", authority_history=history(hist_row(day=_days_ago(10))))
        assert f.detail.startswith(
            "Triggered by both the authority grant and the USDOT registration date."
        )
        res = evaluate_carrier_risk(rec, as_of=AS_OF, authority_history=history(hist_row(day=_days_ago(10))))
        assert [x.code for x in res.factors].count("NEW_AUTHORITY_90D") == 1

    @pytest.mark.parametrize("hist", [
        None,
        AuthorityHistorySummary(status="unavailable"),
        AuthorityHistorySummary(status="not_queried"),
        AuthorityHistorySummary(status="ok"),  # no grant on file
    ])
    def test_falls_back_to_add_date(self, hist: AuthorityHistorySummary | None) -> None:
        young = _make_clean_active_record(add_date=_days_ago(100))
        assert codes(young, authority_history=hist)["YOUNG_AUTHORITY_180D"] == 12
        old = _make_clean_active_record(add_date="20200101")
        assert codes(old, authority_history=hist)["ESTABLISHED_AUTHORITY"] == -8

    def test_unavailable_history_never_uses_a_stale_grant(self) -> None:
        stale = AuthorityHistorySummary(status="unavailable", latest_grant_date="2026-12-01")
        assert "NEW_AUTHORITY_90D" not in codes(self._old(), authority_history=stale)


class TestProfileGrantFields:
    def _supp(self, hist: AuthorityHistorySummary) -> SupplementalData:
        return SupplementalData(
            insurance=InsuranceSummary(status="ok"),
            revocations=RevocationSummary(status="ok"),
            crashes=CrashSummary(status="ok"),
            out_of_service=OutOfServiceSummary(status="ok"),
            authority=AuthoritySummary(status="ok"),
            authority_history=hist,
            fetched_at=time.time(),
        )

    def test_grant_fields_are_additive_and_keep_authority_age_days(self) -> None:
        rec = _make_clean_active_record(dot_number="3891884", add_date="20220527")
        resp = build_carrier_response(
            rec, cached=False, supplemental=self._supp(history(hist_row())), as_of=AS_OF
        )
        c = resp.carrier
        assert c.authority_grant_date == "2026-12-08"
        assert c.authority_grant_age_days == 4
        assert c.authority_history_status == "ok"
        assert c.authority_age_days is not None and c.authority_age_days > 1000
        assert resp.authority_history.latest_grant_date == "2026-12-08"
        assert resp.datasets.authority_history == "ok"
        assert resp.checks_status["authority_history"] == "checked"

    def test_no_grant_on_file_counts_as_checked(self) -> None:
        rec = _make_clean_active_record(classdef="PRIVATE PROPERTY")
        resp = build_carrier_response(
            rec, cached=False, supplemental=self._supp(AuthorityHistorySummary(status="ok")),
            as_of=AS_OF,
        )
        assert resp.carrier.authority_history_status == "no_grant_on_file"
        assert resp.carrier.authority_grant_date is None
        assert resp.screening_status == "complete" and resp.risk.level == "LOW"

    def test_unavailable_history_withholds_low(self) -> None:
        rec = _make_clean_active_record(classdef="PRIVATE PROPERTY")
        resp = build_carrier_response(
            rec, cached=False,
            supplemental=self._supp(AuthorityHistorySummary(status="unavailable")), as_of=AS_OF,
        )
        assert resp.carrier.authority_history_status == "unavailable"
        assert resp.risk.level == "INCOMPLETE"
        assert resp.missing_checks == ["authority_history"]

    def test_lookup_queries_yu5v_wbh6_with_the_status_filter(self) -> None:
        seen: list[httpx.Request] = []
        record = _make_clean_active_record(dot_number="3891884", add_date="20220527")

        def handler(request: httpx.Request) -> httpx.Response:
            if AUTHORITY_HISTORY_ID in request.url.path:
                seen.append(request)
                # get_carrier scores against the real date, not AS_OF.
                granted = (date.today() - timedelta(days=4)).strftime("%Y%m%d")
                return httpx.Response(200, json=[hist_row(day=granted)])
            if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
                return httpx.Response(200, json=[])
            return httpx.Response(200, json=[record])

        fmcsa = FMCSAClient(
            Settings(database_path=":memory:"),
            Database(":memory:"),
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )
        resp = asyncio.run(fmcsa.get_carrier("3891884"))
        qs = parse_qs(seen[0].url.query.decode())
        assert qs["usdot_number"] == ["3891884"]
        assert qs["$where"] == ["op_auth_status in ('Active','Inactive')"]
        assert qs["$limit"] == ["500"]
        assert "NEW_AUTHORITY_90D" in {f.code for f in resp.risk.factors}
        assert resp.carrier.authority_grant_age_days == 4


# =============================================================================
# 3. BIPD_CANCELLATION_PENDING with a same-transaction-date filing (USDOT 4569371)
# =============================================================================


def _4569371_rows(**cancel_overrides: Any) -> list[dict[str, Any]]:
    filing = ins_row(
        "4569371", docket_number="MC1785452", ins_form_code="BMC-91X", policy_no="PSO-2604081-00",
        effective_date="20260501", trans_date="20260501", max_cov_amount="750000.00",
        insurance_company_name="Progressive",
    )
    cancel = dict(filing, ins_form_code="BMC-35", effective_date="20270501")
    cancel.update(cancel_overrides)
    return [filing, cancel]


class TestSameDayBipdCancellation:
    rec = _make_clean_active_record(
        dot_number="4569371", classdef="AUTHORIZED FOR HIRE", docket1prefix="MC", docket1="1785452",
        docket1_status_code="A",
    )

    def test_same_policy_same_day_future_cancellation_is_pending(self) -> None:
        ins = parse_insurance_rows(_4569371_rows(), "4569371")
        got = codes(self.rec, insurance=ins)
        assert got["BIPD_CANCELLATION_PENDING"] == 10
        assert "BIPD_INSURANCE_CANCELLED" not in got

    def test_same_policy_same_day_cancellation_in_effect_is_cancelled(self) -> None:
        ins = parse_insurance_rows(_4569371_rows(effective_date="20261201"), "4569371")
        assert codes(self.rec, insurance=ins)["BIPD_INSURANCE_CANCELLED"] == 25

    def test_different_policy_filed_the_same_day_is_a_replacement(self) -> None:
        rows = _4569371_rows()
        rows.append(dict(rows[0], policy_no="NEW-POLICY-1", effective_date="20260501"))
        got = codes(self.rec, insurance=parse_insurance_rows(rows, "4569371"))
        assert not {"BIPD_CANCELLATION_PENDING", "BIPD_INSURANCE_CANCELLED"} & set(got)

    def test_later_filing_still_replaces(self) -> None:
        rows = _4569371_rows()
        rows.append(dict(rows[0], trans_date="20260601", effective_date="20260601"))
        got = codes(self.rec, insurance=parse_insurance_rows(rows, "4569371"))
        assert "BIPD_CANCELLATION_PENDING" not in got


# =============================================================================
# 4. One shared 20 s batch deadline (census + retries + every supplemental lookup)
# =============================================================================

CLEAN = "264184"
OTHER = "3919006"
RECORDS = {
    CLEAN: _make_clean_active_record(dot_number=CLEAN, legal_name="CLEAN FLEET INC",
                                     classdef="PRIVATE PROPERTY"),
    OTHER: _make_clean_active_record(dot_number=OTHER, legal_name="G XPRESS INC",
                                     classdef="PRIVATE PROPERTY"),
}


def _census(request: httpx.Request) -> httpx.Response:
    qs = parse_qs(urlparse(str(request.url)).query)
    where = qs.get("$where", [""])[0]
    if where.startswith("dot_number in ("):
        dots = [d.strip() for d in where[len("dot_number in (") : -1].split(",")]
        return httpx.Response(200, json=[RECORDS[d] for d in dots if d in RECORDS])
    dot = qs.get("dot_number", [""])[0]
    return httpx.Response(200, json=[RECORDS[dot]] if dot in RECORDS else [])


def _client(handler: Any, db: Database | None = None, **settings: Any) -> FMCSAClient:
    db = db or Database(":memory:")
    db.init_db()
    opts: dict[str, Any] = {"database_path": ":memory:"}
    opts.update(settings)
    return FMCSAClient(
        Settings(**opts), db, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )


def _ident(raw: str):
    from app.identifiers import parse_identifier

    ident = parse_identifier(raw)
    assert ident is not None
    return ident


class TestBatchDeadline:
    def test_deadline_helper_clamps_and_shares(self) -> None:
        d = Deadline.after(1.0)
        assert 0.9 < d.remaining() <= 1.0
        assert d.fits(0.5) and not d.fits(1.0)
        assert d.share(0.4).remaining() <= 0.41
        assert Deadline.after(-5).remaining() == 0.0

    def test_hanging_census_and_supplementals_return_not_checked_rows_on_time(self) -> None:
        config = {"out_of_service": {OTHER: [oos_row(OTHER)]}}

        async def handler(request: httpx.Request) -> httpx.Response:
            if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
                if INSURANCE_ID in request.url.path:
                    await asyncio.sleep(60)
                return supplemental_response(request, config)
            await asyncio.sleep(60)  # census never answers
            return _census(request)

        fmcsa = _client(handler, batch_supplemental_deadline_seconds=1.0, fmcsa_max_retries=3)
        started = time.monotonic()
        results, not_found, _, not_checked = asyncio.run(
            fmcsa.screen_batch([_ident(CLEAN), _ident(OTHER)])
        )
        elapsed = time.monotonic() - started
        assert elapsed < 1.6, elapsed
        assert not_found == [] and not_checked == []
        rows = {r.carrier.dot_number: r for r in results}
        assert set(rows) == {CLEAN, OTHER}
        assert all(r.risk.level != "LOW" for r in results)
        clean = rows[CLEAN]
        assert clean.risk.level == "INCOMPLETE"
        assert clean.datasets.census == "unavailable"
        assert clean.checks_status["census"] == "not_checked"
        assert clean.operating_status.code == "NOT_CHECKED"
        assert clean.carrier.status_label == "Not checked"
        assert set(clean.missing_checks) == {"census", "insurance"}
        # A standing OOS order that did answer is still reported.
        oos = rows[OTHER]
        assert oos.risk.level == "CRITICAL"
        assert oos.operating_status.code == "OUT_OF_SERVICE"
        # Nothing unchecked is cached as a carrier.
        assert fmcsa.db.get_cached_carrier(CLEAN, ttl_seconds=3600, allow_stale=True) is None

    def test_census_retries_stop_when_the_budget_cannot_fit_another_attempt(self) -> None:
        calls: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
                return supplemental_response(request, {})
            if "az4n-8mr2" in request.url.path:
                calls.append(time.monotonic())
            # The census and its SMS census fallback (kjg3-diqy) are both down.
            return httpx.Response(503, json={"message": "busy"})

        fmcsa = _client(handler, batch_supplemental_deadline_seconds=1.0, fmcsa_max_retries=6)
        started = time.monotonic()
        results, not_found, _, _ = asyncio.run(fmcsa.screen_batch([_ident(CLEAN)]))
        assert time.monotonic() - started < 1.3
        # 0.8 s backoff fits once inside 1 s; the 1.6 s one never starts.
        assert len(calls) == 2
        assert not_found == [] and results[0].risk.level == "INCOMPLETE"
        assert results[0].datasets.census == "unavailable"

    def test_hanging_docket_lookup_is_not_checked_not_not_found(self) -> None:
        async def handler(request: httpx.Request) -> httpx.Response:
            if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
                return supplemental_response(request, {})
            if "docket1prefix" in str(request.url):
                await asyncio.sleep(60)
            return _census(request)

        fmcsa = _client(handler, batch_supplemental_deadline_seconds=1.0)
        started = time.monotonic()
        results, not_found, resolved, not_checked = asyncio.run(
            fmcsa.screen_batch([_ident("MC-133655"), _ident(CLEAN)])
        )
        assert time.monotonic() - started < 1.3
        assert not_checked == ["MC-133655"] and not_found == [] and resolved == {}
        assert [r.carrier.dot_number for r in results] == [CLEAN]
        assert results[0].screening_status == "complete"

    def test_api_and_html_report_not_checked_rows(self) -> None:
        async def handler(request: httpx.Request) -> httpx.Response:
            if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
                return supplemental_response(request, {})
            await asyncio.sleep(60)
            return _census(request)

        settings = Settings(database_path=":memory:", batch_supplemental_deadline_seconds=1.0)
        db = Database(":memory:")
        fmcsa = FMCSAClient(
            settings, db, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        )
        with TestClient(create_app(settings=settings, db=db, fmcsa_client=fmcsa)) as client:
            started = time.monotonic()
            api = client.post("/api/v1/batch", json={"dot_numbers": [CLEAN]})
            assert time.monotonic() - started < 2.0
            assert api.status_code == 200
            body = api.json()
            assert body["found"] == 0 and body["requested"] == 1 and body["not_found"] == []
            assert body["screening_incomplete"] == 1
            row = body["results"][0]
            assert row["risk"]["level"] == "INCOMPLETE" and row["datasets"]["census"] == "unavailable"
            html = client.post("/batch", data={"dot_numbers": CLEAN}).text
        assert 'data-operating-status="NOT_CHECKED"' in html
        assert 'data-missing-check="census"' in html
        assert 'data-risk-level="LOW"' not in html
        assert not INLINE_STYLE_RE.search(html) and not INLINE_SCRIPT_RE.search(html)

    def test_default_budget_is_twenty_seconds(self) -> None:
        assert Settings().batch_supplemental_deadline_seconds == 20.0
        fmcsa = _client(lambda r: httpx.Response(200, json=[]))
        assert 19.0 <= fmcsa._batch_deadline().remaining() <= 20.0

    def test_single_lookup_keeps_its_upstream_error(self) -> None:
        from app.fmcsa import FMCSAUpstreamError

        fmcsa = _client(
            lambda r: httpx.Response(503), fmcsa_max_retries=1, census_fallback_retry_seconds=0.0
        )
        with pytest.raises(FMCSAUpstreamError):
            asyncio.run(fmcsa.get_carrier(CLEAN))


# =============================================================================
# 5. Search: active-first ranking, bare-number disambiguation
# =============================================================================


def _row(dot: str, name: str, status: str = "A", dba: str | None = None) -> dict[str, Any]:
    rec = _make_clean_active_record(dot_number=dot, legal_name=name, status_code=status)
    if dba:
        rec["dba_name"] = dba
    return rec


class TestRanking:
    def test_rank_order_matches_the_actor(self) -> None:
        rows = [
            _row("9", "ACME TRUCKING LLC", status="I"),
            _row("8", "ACMEX FREIGHT"),
            _row("7", "ACME, INC"),
            _row("6", "ACME"),
            _row("5", "ACME TRUCKING LLC"),
            _row("4", "ACME", status="I"),
            _row("3", "ZED LINES", dba="ACME"),
            _row("10", "ACMEX FREIGHT"),
        ]
        ranked = [r["dot_number"] for r in rank_search_rows(rows, "acme")]
        # Active first; then exact legal/DBA name; then whole-word prefix; then others; then USDOT.
        assert ranked == ["3", "6", "5", "7", "8", "10", "4", "9"]

    def test_server_order_puts_active_and_name_relevance_first(self) -> None:
        params = build_search_params("ACME", None, 20, mode="prefix")
        order = params["$order"]
        assert order.startswith("case(status_code = 'A', 0, true, 1), case(")
        assert "upper(legal_name) = 'ACME' OR upper(dba_name) = 'ACME', 0" in order
        assert "starts_with(upper(legal_name), 'ACME ')" in order
        assert "starts_with(upper(dba_name), 'ACME,')" in order
        assert order.endswith(", 1, true, 2), dot_number")
        quoted = build_search_params("O'NEIL", None, 20, mode="prefix")["$order"]
        assert "'O''NEIL'" in quoted
        assert build_search_params("ACME", None, 20, mode="fulltext")["$order"].startswith(
            "case(status_code = 'A', 0, true, 1)"
        )

    def test_api_search_lists_active_first(self) -> None:
        store = {
            "11": _row("11", "ACME TRUCKING", status="I"),
            "12": _row("12", "ACMEX"),
            "13": _row("13", "ACME TRUCKING"),
        }
        client, _ = _build_test_client(store)
        with client:
            got = client.get("/api/v1/search", params={"q": "ACME"}).json()
        # The mock census answers in insertion order (inactive first); the result is ranked.
        assert [r["dot_number"] for r in got["results"]] == ["13", "12", "11"]


class TestDisambiguation:
    def test_bare_mc_number_gets_did_you_mean_with_a_direct_link(self) -> None:
        store = {"3773418": _make_clean_active_record(
            dot_number="3773418", docket1prefix="MC", docket1="1347993", docket1_status_code="A"
        )}
        client, _ = _build_test_client(store)
        with client:
            web = client.get("/search", params={"q": "1347993"}, follow_redirects=False)
            assert web.status_code == 200  # never auto-opened
            html = web.text
            api = client.get("/api/v1/search", params={"q": "1347993"}).json()
            explicit = client.get("/search", params={"q": "MC-1347993"}, follow_redirects=False)
        text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html))
        assert "No USDOT 1347993; did you mean MC-1347993?" in text
        assert 'href="/carrier/3773418" class="did-you-mean-link"' in html
        assert api["did_you_mean"] == "MC-1347993"
        assert api["match_note"].startswith("No USDOT 1347993; did you mean MC-1347993?")
        assert explicit.status_code == 302 and explicit.headers["location"] == "/carrier/3773418"
        assert not INLINE_STYLE_RE.search(html) and not INLINE_SCRIPT_RE.search(html)

    def test_usdot_hits_and_names_carry_no_did_you_mean(self) -> None:
        client, _ = _build_test_client()
        with client:
            hit = client.get("/api/v1/search", params={"q": "264184"}).json()
            name = client.get("/api/v1/search", params={"q": "SCHNEIDER"}).json()
        assert hit["did_you_mean"] is None
        assert name["did_you_mean"] is None and name["match_note"] is None

    def test_state_filter_never_claims_a_usdot_is_missing(self) -> None:
        store = {
            "3773418": _make_clean_active_record(dot_number="3773418", phy_state="TX"),
            "5000001": _make_clean_active_record(
                dot_number="5000001", phy_state="WI", docket1prefix="MC", docket1="3773418",
                docket1_status_code="A",
            ),
        }
        client, _ = _build_test_client(store)
        with client:
            api = client.get("/api/v1/search", params={"q": "3773418", "state": "WI"}).json()
        assert [r["dot_number"] for r in api["results"]] == ["5000001"]
        assert api["did_you_mean"] is None
        assert "No USDOT" not in (api["match_note"] or "")
        assert api["match_note"].startswith("USDOT 3773418 is registered outside WI.")

    def test_hero_lookup_falls_back_to_search_for_disambiguation(self) -> None:
        js = open("app/static/field.js", encoding="utf-8").read()
        assert 'window.location.href = "/search?q=" + encodeURIComponent(' in js


# =============================================================================
# 6. UI copy, header, docs match the code
# =============================================================================


class TestCopy:
    def test_carrier_page_watchlist_planned_and_grant_history(self) -> None:
        client, _ = _build_test_client()
        with client:
            html = client.get("/carrier/264184").text
        assert ">Watchlist (planned)</a>" in html
        assert "Watch carrier" not in html
        assert "yu5v-wbh6" in html and "USDOT registered" in html
        assert not INLINE_STYLE_RE.search(html) and not INLINE_SCRIPT_RE.search(html)

    def test_rule_descriptions_match_the_engine(self) -> None:
        desc = {code: text for _, code, text, _ in RULES}
        points = {code: pts for _, code, _, pts in RULES}
        assert "first granted" in desc["NEW_AUTHORITY_90D"] and points["NEW_AUTHORITY_90D"] == 25
        assert "91–179" in desc["YOUNG_AUTHORITY_180D"] and points["YOUNG_AUTHORITY_180D"] == 12
        assert "broker" in desc["ZERO_POWER_UNITS"].lower()

    def test_llms_txt_and_readme_describe_the_new_rules(self) -> None:
        client, _ = _build_test_client()
        with client:
            llms = client.get("/llms.txt").text
            home = client.get("/").text
        readme = open("README.md", encoding="utf-8").read()
        for doc in (llms, readme):
            assert "yu5v-wbh6" in doc
            assert "B, F, S, I, T" in doc
            assert "91-179" in doc or "91–179" in doc
        assert "20-second" in llms and "not_checked" in llms
        assert "did_you_mean" in llms
        assert "Seven registries." in home and "yu5v-wbh6" in home
        for banned in ("4.54M", "4,541,497-record linkage", "scheduled snapshot refresh"):
            assert banned not in llms and banned not in home

    def test_mobile_header_budget_in_css(self) -> None:
        css = open("app/static/styles.css", encoding="utf-8").read()
        mobile = css.split("@media (max-width: 640px)", 1)[1]
        assert ".nav-row { height: 40px; }" in mobile
        assert "line-height: 16px; white-space: nowrap" in mobile
        assert ".btn-nav::after" in mobile
