"""T-033 regressions: federal out-of-service orders (p2mt-9ige) and operating
authority (inys-ebih).

Field benchmark 2026-12-09: 10 of 11 carriers under a live federal OOS order were
rated LOW or MODERATE and labelled "Active". Fixture rows mirror the live Socrata
shapes verified on 2026-12-10 (ISO dates, unpadded text USDOTs, ``status`` = the
USDOT number's status, ``rescind_date`` absent while the order is in effect).
"""

from __future__ import annotations

import asyncio
import re
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from app.config import Settings
from app.db import Database
from app.fmcsa import (
    FMCSAClient,
    FMCSAUpstreamError,
    build_carrier_response,
    derive_operating_status,
    normalize_carrier,
    parse_authority_rows,
    parse_oos_rows,
)
from app.models import AuthoritySummary, OutOfServiceSummary, SupplementalData
from app.risk_engine import CREDIT_VOIDING_CODES, OOS_MIN_SCORE, evaluate_carrier_risk
from tests.supplemental_mock import AUTHORITY_ID, OOS_ID, SUPPLEMENTAL_DATASET_IDS, supplemental_response
from tests.test_app import AS_OF, _build_test_client, _load_live_socrata_token, _make_clean_active_record
from tests.test_supplemental import LEGACY_SCHEMA, _legacy_db

# --- Live-shaped rows ----------------------------------------------------------


def oos_row(dot: str = "3919006", **overrides: Any) -> dict[str, Any]:
    row = {
        "dot_number": dot,
        "legal_name": "G XPRESS INC",
        "oos_date": "2026-07-05",
        "oos_reason": "New Entrant Revoked - Refusal of Audit/No Contact",
        "status": "ACTIVE",
    }
    row.update(overrides)
    return {k: v for k, v in row.items() if v is not None}


def rescinded_row(dot: str = "3919006", **overrides: Any) -> dict[str, Any]:
    fields = {"oos_date": "2023-05-20", "rescind_date": "2023-08-01", "oos_reason": "90 day failure to pay fine"}
    fields.update(overrides)
    return oos_row(dot, **fields)


def auth_row(dot: str = "3919006", status: str = "Active", **overrides: Any) -> dict[str, Any]:
    row = {
        "docket_number": "MC1242646",
        "usdot_number": dot,
        "op_auth_type": "Motor Carrier of Property (Except Household Goods)",
        "op_auth_status": status,
        "min_cov_amount": "750000.000000000000000000",
        "bipd_file": "750000.000000000000000000",
        "cargo_req": "N",
        "bond_req": "N",
        "legal_name": "G XPRESS INC",
    }
    row.update(overrides)
    return row


def established_fleet(dot: str = "3919006", **overrides: Any) -> dict[str, Any]:
    """Active, 3y+ old, 12-unit for-hire fleet: earns both stability credits."""
    base = _make_clean_active_record(
        dot_number=dot,
        legal_name="G XPRESS INC",
        classdef="AUTHORIZED FOR HIRE",
        docket1prefix="MC",
        docket1="1242646",
        docket1_status_code="A",
        add_date="20200101",
        power_units="12",
        total_drivers="12",
    )
    base.update(overrides)
    return base


def ok_oos(*rows: dict[str, Any], dot: str = "3919006") -> OutOfServiceSummary:
    return parse_oos_rows(list(rows), dot)


def ok_auth(*rows: dict[str, Any], dot: str = "3919006") -> AuthoritySummary:
    return parse_authority_rows(list(rows), dot)


# =============================================================================
# 1. p2mt-9ige parsing
# =============================================================================


class TestOOSParsing:
    def test_unrescinded_order_is_in_effect(self) -> None:
        s = ok_oos(oos_row())
        assert s.status == "ok" and s.in_effect is True
        assert s.active_orders == 1 and s.rescinded_orders == 0
        assert s.latest_active_date == "2026-07-05"
        assert s.latest_active_reason == "New Entrant Revoked - Refusal of Audit/No Contact"

    def test_rescinded_order_is_history_only(self) -> None:
        s = ok_oos(rescinded_row())
        assert s.in_effect is False
        assert s.active_orders == 0 and s.rescinded_orders == 1
        assert s.latest_rescind_date == "2023-08-01"
        assert s.orders[0].in_effect is False

    def test_usdot_status_column_never_decides_order_state(self) -> None:
        # Data dictionary Rev03: STATUS is the USDOT number's status. An INACTIVE
        # USDOT with no rescind date still has an order in effect, and an ACTIVE
        # USDOT with a rescind date does not.
        live = ok_oos(oos_row(status="INACTIVE"))
        lifted = ok_oos(rescinded_row(status="ACTIVE"))
        assert live.in_effect is True and live.orders[0].usdot_status == "INACTIVE"
        assert lifted.in_effect is False

    def test_mixed_history_new_order_after_rescinded_one(self) -> None:
        s = ok_oos(rescinded_row(), oos_row(oos_date="2026-11-30", oos_reason="Imminent Hazard"))
        assert s.in_effect is True and s.active_orders == 1 and s.rescinded_orders == 1
        assert s.orders[0].in_effect is True  # active orders listed first
        assert s.latest_active_reason == "Imminent Hazard"

    def test_dedupes_identical_rows_and_drops_other_dots(self) -> None:
        s = ok_oos(oos_row(), oos_row(), oos_row(dot="4398351"), oos_row(dot=" 03919006 "))
        assert s.active_orders == 1

    def test_unparseable_rescind_value_still_counts_as_rescinded(self) -> None:
        s = ok_oos(oos_row(rescind_date="N/A"))
        assert s.in_effect is False and s.orders[0].rescind_date is None

    def test_empty_rows_mean_no_order(self) -> None:
        s = ok_oos()
        assert s.status == "ok" and s.in_effect is False and s.orders == []


# =============================================================================
# 2. inys-ebih parsing
# =============================================================================


class TestAuthorityParsing:
    @pytest.mark.parametrize(
        ("statuses", "overall"),
        [
            (["Active", "Inactive"], "ACTIVE"),
            (["Pending", "Inactive"], "PENDING"),
            (["Inactive", "Withdrawn"], "INACTIVE"),
            (["Withdrawn"], "INACTIVE"),
            ([], "NONE_ON_FILE"),
        ],
    )
    def test_rollup(self, statuses: list[str], overall: str) -> None:
        rows = [auth_row(status=s, docket_number=f"MC{i}") for i, s in enumerate(statuses)]
        assert ok_auth(*rows).overall == overall

    def test_categories_and_amounts(self) -> None:
        s = ok_auth(
            auth_row(status="Inactive"),
            auth_row(status="Active", docket_number="MC260810", op_auth_type="Broker of Property (Except Household Goods)",
                     bipd_file="0.000000000000000000", min_cov_amount="0.000000000000000000"),
        )
        assert s.overall == "ACTIVE"
        assert s.carrier_authority == "INACTIVE" and s.broker_authority == "ACTIVE"
        carrier = next(a for a in s.authorities if a.category == "carrier")
        assert carrier.bipd_required_usd == 750_000 and carrier.bipd_on_file_usd == 750_000
        assert s.authorities[0].status == "Active"  # active first

    def test_case_and_duplicates(self) -> None:
        s = ok_auth(auth_row(status="INACTIVE"), auth_row(status="inactive"), auth_row(dot="1"))
        assert len(s.authorities) == 1 and s.authorities[0].status == "Inactive"


# =============================================================================
# 3. Risk engine: forced CRITICAL, credits voided, history transparent
# =============================================================================


class TestOOSRisk:
    def test_benchmark_case_established_fleet_with_live_order_is_critical(self) -> None:
        # USDOT 3919006 in the benchmark: order dated 2026-07-05, shown "ACTIVE, 0/100 LOW".
        before = evaluate_carrier_risk(established_fleet(), as_of=AS_OF)
        assert before.level == "LOW"
        res = evaluate_carrier_risk(established_fleet(), out_of_service=ok_oos(oos_row()), as_of=AS_OF)
        assert res.level == "CRITICAL"
        assert res.score >= OOS_MIN_SCORE == 85
        got = {f.code: f for f in res.factors}
        oos = got["FMCSA_OUT_OF_SERVICE_ORDER"]
        assert oos.severity == "critical" and oos.points == 85
        assert "2026-07-05" in oos.detail and "Refusal of Audit" in oos.detail
        # Stability credits can never offset an OOS order.
        assert "ESTABLISHED_AUTHORITY" not in got and "LARGE_STABLE_FLEET" not in got
        assert all(f.points >= 0 for f in res.factors)
        assert "out-of-service" in res.summary.lower()

    def test_oos_code_voids_credits_in_client_rescore_contract(self) -> None:
        assert "FMCSA_OUT_OF_SERVICE_ORDER" in CREDIT_VOIDING_CODES

    def test_oos_plus_other_flags_clamps_at_100(self) -> None:
        rec = established_fleet(status_code="I", mcs150_date=None, email_address="x@gmail.com")
        res = evaluate_carrier_risk(rec, out_of_service=ok_oos(oos_row()), as_of=AS_OF)
        assert res.score == 100 and res.level == "CRITICAL"

    def test_multiple_active_orders_are_counted_in_detail(self) -> None:
        res = evaluate_carrier_risk(
            established_fleet(),
            out_of_service=ok_oos(oos_row(), oos_row(oos_date="2026-08-01", oos_reason="Denial of Access")),
            as_of=AS_OF,
        )
        detail = next(f.detail for f in res.factors if f.code == "FMCSA_OUT_OF_SERVICE_ORDER")
        assert "2 unrescinded orders" in detail and "2026-08-01" in detail

    def test_rescinded_order_is_reported_but_never_forces_critical(self) -> None:
        res = evaluate_carrier_risk(established_fleet(), out_of_service=ok_oos(rescinded_row()), as_of=AS_OF)
        got = {f.code: f for f in res.factors}
        assert "FMCSA_OUT_OF_SERVICE_ORDER" not in got
        hist = got["OOS_ORDER_RESCINDED"]
        assert hist.points == 0 and hist.severity == "info"
        assert "2023-05-20" in hist.detail and "2023-08-01" in hist.detail
        assert res.level == "LOW"  # credits still apply

    @pytest.mark.parametrize("status", ["unavailable", "not_queried"])
    def test_unchecked_oos_adds_no_points(self, status: str) -> None:
        res = evaluate_carrier_risk(
            established_fleet(), out_of_service=OutOfServiceSummary(status=status, in_effect=True), as_of=AS_OF
        )
        assert not any(f.code.startswith("FMCSA_OUT") for f in res.factors)

    def test_inconsistent_summary_without_orders_still_forces_critical(self) -> None:
        summary = OutOfServiceSummary(status="ok", in_effect=True, active_orders=1, latest_active_date="2026-07-05")
        res = evaluate_carrier_risk(established_fleet(), out_of_service=summary, as_of=AS_OF)
        assert res.level == "CRITICAL" and res.score >= 85


class TestAuthorityRisk:
    def test_all_inactive_for_hire_is_scored_and_voids_credits(self) -> None:
        res = evaluate_carrier_risk(
            established_fleet(), authority=ok_auth(auth_row(status="Inactive")), as_of=AS_OF
        )
        got = {f.code: f.points for f in res.factors}
        assert got["OPERATING_AUTHORITY_INACTIVE"] == 45
        assert "ESTABLISHED_AUTHORITY" not in got and "LARGE_STABLE_FLEET" not in got
        assert res.level in {"HIGH", "CRITICAL"}

    def test_pending_only_for_hire(self) -> None:
        got = {f.code: f.points for f in evaluate_carrier_risk(
            established_fleet(), authority=ok_auth(auth_row(status="Pending")), as_of=AS_OF).factors}
        assert got["OPERATING_AUTHORITY_PENDING"] == 45

    def test_active_authority_adds_nothing(self) -> None:
        res = evaluate_carrier_risk(established_fleet(), authority=ok_auth(auth_row()), as_of=AS_OF)
        assert not any(f.code.startswith("OPERATING_AUTHORITY") for f in res.factors)
        assert res.level == "LOW"

    def test_no_row_is_not_scored(self) -> None:
        res = evaluate_carrier_risk(established_fleet(), authority=ok_auth(), as_of=AS_OF)
        assert not any(f.code.startswith("OPERATING_AUTHORITY") for f in res.factors)

    def test_private_carrier_inactive_authority_is_not_scored(self) -> None:
        rec = established_fleet(classdef="PRIVATE PROPERTY")
        res = evaluate_carrier_risk(rec, authority=ok_auth(auth_row(status="Inactive")), as_of=AS_OF)
        assert not any(f.code.startswith("OPERATING_AUTHORITY") for f in res.factors)


# =============================================================================
# 4. Operating status never says "Active" over an OOS order
# =============================================================================


class TestOperatingStatus:
    def _status(self, record: dict[str, Any], oos: OutOfServiceSummary, auth: AuthoritySummary) -> Any:
        return derive_operating_status(normalize_carrier(record), oos, auth)

    def test_oos_beats_active_usdot(self) -> None:
        st = self._status(established_fleet(), ok_oos(oos_row()), ok_auth(auth_row()))
        assert st.code == "OUT_OF_SERVICE" and st.label == "Out of Service" and st.tone == "critical"
        assert st.usdot_status_label == "Active" and "2026-07-05" in st.detail

    def test_authority_inactive_and_pending(self) -> None:
        assert self._status(established_fleet(), ok_oos(), ok_auth(auth_row(status="Inactive"))).code == "AUTHORITY_INACTIVE"
        assert self._status(established_fleet(), ok_oos(), ok_auth(auth_row(status="Pending"))).code == "AUTHORITY_PENDING"

    def test_unchecked_oos_is_never_plain_active(self) -> None:
        st = self._status(established_fleet(), OutOfServiceSummary(status="unavailable"), ok_auth(auth_row()))
        assert st.code == "ACTIVE_UNVERIFIED" and st.label != "Active"

    def test_clean_active(self) -> None:
        st = self._status(established_fleet(), ok_oos(), ok_auth(auth_row()))
        assert st.code == "ACTIVE" and st.label == "Active"
        assert st.out_of_service_checked and st.authority_checked

    def test_response_overrides_status_label_but_keeps_census_code(self) -> None:
        supp = SupplementalData(out_of_service=ok_oos(oos_row()), authority=ok_auth(auth_row()), fetched_at=time.time())
        resp = build_carrier_response(established_fleet(), cached=True, supplemental=supp, as_of=AS_OF)
        assert resp.carrier.status_code == "A"
        assert resp.carrier.status_label == "Out of Service (federal order)"
        assert resp.carrier.usdot_status_label == "Active"
        assert resp.risk.level == "CRITICAL"
        assert resp.datasets.out_of_service == "ok" and resp.datasets.authority == "ok"


# =============================================================================
# 5. Integration: API, HTML, fallback, batch, search, cache
# =============================================================================

OOS_DOT = "3919006"
RESCINDED_DOT = "3516217"
CLEAN_DOT = "264184"
RECORDS = {
    OOS_DOT: established_fleet(OOS_DOT),
    RESCINDED_DOT: established_fleet(RESCINDED_DOT, legal_name="DYERS WELDING LLC"),
    CLEAN_DOT: established_fleet(CLEAN_DOT, legal_name="CLEAN FLEET INC"),
}
SUPP = {
    "out_of_service": {
        OOS_DOT: [oos_row(OOS_DOT)],
        RESCINDED_DOT: [rescinded_row(RESCINDED_DOT, oos_date="2023-05-20", rescind_date="2026-12-09")],
    },
    "authority": {
        OOS_DOT: [auth_row(OOS_DOT)],
        RESCINDED_DOT: [auth_row(RESCINDED_DOT)],
        CLEAN_DOT: [auth_row(CLEAN_DOT)],
    },
}

INLINE_STYLE_RE = re.compile(r"<[^>]+\sstyle\s*=", re.I)
INLINE_SCRIPT_RE = re.compile(r"<script(?![^>]*\bsrc=)(?![^>]*application/ld\+json)[^>]*>", re.I)


class TestIntegration:
    def test_api_live_oos_order_forces_critical(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPP)
        with client:
            data = client.get(f"/api/v1/carrier/{OOS_DOT}").json()
        assert data["risk"]["level"] == "CRITICAL" and data["risk"]["score"] >= 85
        assert data["carrier"]["status_label"] == "Out of Service (federal order)"
        assert data["carrier"]["status_label"] != "Active"
        assert data["operating_status"]["code"] == "OUT_OF_SERVICE"
        assert data["out_of_service"]["in_effect"] is True
        assert data["out_of_service"]["latest_active_date"] == "2026-07-05"
        assert data["authority"]["overall"] == "ACTIVE"
        assert data["datasets"]["out_of_service"] == "ok" and data["datasets"]["authority"] == "ok"
        codes = [f["code"] for f in data["risk"]["factors"]]
        assert "FMCSA_OUT_OF_SERVICE_ORDER" in codes

    def test_api_rescinded_order_is_history(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPP)
        with client:
            data = client.get(f"/api/v1/carrier/{RESCINDED_DOT}").json()
        assert data["out_of_service"]["in_effect"] is False
        assert data["out_of_service"]["rescinded_orders"] == 1
        assert data["operating_status"]["code"] == "ACTIVE"
        assert data["risk"]["level"] == "LOW"
        assert "OOS_ORDER_RESCINDED" in [f["code"] for f in data["risk"]["factors"]]

    @pytest.mark.parametrize("failure", ["status", "raise"])
    def test_oos_dataset_failure_is_unavailable_not_clear(self, failure: str) -> None:
        cfg: dict[str, Any] = dict(SUPP)
        cfg["status" if failure == "status" else "raise"] = {OOS_ID: 503} if failure == "status" else [OOS_ID]
        client, _ = _build_test_client(RECORDS, supplemental=cfg)
        with client:
            data = client.get(f"/api/v1/carrier/{OOS_DOT}").json()
            html = client.get(f"/carrier/{OOS_DOT}").text
        assert data["datasets"]["out_of_service"] == "unavailable"
        assert data["datasets"]["authority"] == "ok"
        assert data["operating_status"]["code"] == "ACTIVE_UNVERIFIED"
        assert data["carrier"]["status_label"] == "Active"  # census label kept, badge says unverified
        assert "FMCSA Active" not in html
        assert "USDOT Active · OOS not checked" in html
        assert 'data-dataset="out_of_service" data-status="unavailable"' in html

    def test_carrier_page_shows_oos_banner_and_never_active(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPP)
        with client:
            html = client.get(f"/carrier/{OOS_DOT}").text
        assert "data-oos-banner" in html
        assert "Federal out-of-service order in effect" in html
        assert "FMCSA Active" not in html and "badge-active\">FMCSA" not in html
        assert 'data-operating-status="OUT_OF_SERVICE"' in html
        assert 'data-dataset="authority" data-status="ok" data-authority="ACTIVE"' in html
        assert "FMCSA_OUT_OF_SERVICE_ORDER" in html
        assert 'data-l="CRITICAL"' in html
        assert not INLINE_STYLE_RE.search(html)
        assert not INLINE_SCRIPT_RE.search(html)

    def test_clean_carrier_page_still_active(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPP)
        with client:
            html = client.get(f"/carrier/{CLEAN_DOT}").text
        assert "FMCSA Active" in html and "data-oos-banner" not in html
        assert 'data-dataset="out_of_service" data-status="ok"' in html
        assert "No out-of-service order on file" in html

    def test_cold_batch_checks_oos_and_authority_in_two_bulk_queries(self) -> None:
        cfg: dict[str, Any] = {**SUPP}
        client, counter = _build_test_client(RECORDS, supplemental=cfg)
        with client:
            data = client.post("/api/v1/batch", json={"dot_numbers": [OOS_DOT, CLEAN_DOT, RESCINDED_DOT]}).json()
            html = client.post("/batch", data={"dot_numbers": f"{OOS_DOT}\n{CLEAN_DOT}"}).text
        by_dot = {r["carrier"]["dot_number"]: r for r in data["results"]}
        assert by_dot[OOS_DOT]["risk"]["level"] == "CRITICAL"
        assert by_dot[OOS_DOT]["operating_status"]["code"] == "OUT_OF_SERVICE"
        assert by_dot[OOS_DOT]["carrier"]["status_label"] != "Active"
        assert by_dot[CLEAN_DOT]["operating_status"]["code"] == "ACTIVE"
        assert by_dot[RESCINDED_DOT]["out_of_service"]["in_effect"] is False
        bulk = cfg["_bulk_calls"]
        assert {ds for ds, _ in bulk[:2]} == {OOS_ID, AUTHORITY_ID}
        assert all(set(dots) == {OOS_DOT, CLEAN_DOT, RESCINDED_DOT} for _, dots in bulk[:2])
        assert 'data-operating-status="OUT_OF_SERVICE"' in html

    def test_batch_bulk_failure_marks_rows_unverified(self) -> None:
        cfg = {**SUPP, "status": {OOS_ID: 503, AUTHORITY_ID: 429}}
        client, _ = _build_test_client(RECORDS, supplemental=cfg)
        with client:
            data = client.post("/api/v1/batch", json={"dot_numbers": [OOS_DOT]}).json()
        row = data["results"][0]
        assert row["datasets"]["out_of_service"] == "unavailable"
        assert row["datasets"]["authority"] == "unavailable"
        assert row["operating_status"]["code"] == "ACTIVE_UNVERIFIED"

    def test_search_results_carry_oos(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental=SUPP)
        with client:
            data = client.get("/api/v1/search", params={"q": "G XPRESS"}).json()
            html = client.get("/search", params={"q": "G XPRESS"}).text
        row = next(r for r in data["results"] if r["dot_number"] == OOS_DOT)
        assert row["out_of_service"] is True and row["out_of_service_date"] == "2026-07-05"
        assert row["risk_level"] == "CRITICAL"
        assert row["status_label"] == "Out of Service (federal order)"
        assert row["operating_status_label"] == "Out of Service"
        assert row["authority_status"] == "ACTIVE"
        assert "Out of Service" in html

    def test_search_oos_unavailable_is_null_not_false(self) -> None:
        client, _ = _build_test_client(RECORDS, supplemental={**SUPP, "raise": [OOS_ID]})
        with client:
            data = client.get("/api/v1/search", params={"q": "G XPRESS"}).json()
        row = next(r for r in data["results"] if r["dot_number"] == OOS_DOT)
        assert row["out_of_service"] is None
        assert row["operating_status_label"] == "USDOT Active · OOS not checked"


def _client(db: Database, config: dict[str, Any], counter: dict[str, int]) -> FMCSAClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
            counter["supplemental"] = counter.get("supplemental", 0) + 1
            return supplemental_response(request, config)
        counter["census"] = counter.get("census", 0) + 1
        dot = parse_qs(request.url.query.decode()).get("dot_number", [""])[0]
        rec = RECORDS.get(dot)
        return httpx.Response(200, json=[rec] if rec else [])

    return FMCSAClient(
        Settings(database_path=db.db_path, fmcsa_max_retries=1),
        db,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


class TestCache:
    def test_pre_t033_cache_row_is_rehydrated_with_oos(self, tmp_path: Path) -> None:
        # A row cached before T-033 has only insurance/revocations/crashes.
        path = tmp_path / "legacy.db"
        _legacy_db(path, RECORDS[OOS_DOT], time.time())
        db = Database(str(path))
        old = {
            "insurance": {"status": "ok"}, "revocations": {"status": "ok"},
            "crashes": {"status": "ok"}, "fetched_at": time.time(),
        }
        db.update_supplemental(OOS_DOT, supplemental=old, supplemental_fetched_at=time.time(),
                               risk_score=0, risk_level="LOW")
        counter: dict[str, int] = {}
        resp = asyncio.run(_client(db, SUPP, counter).get_carrier(OOS_DOT))
        assert counter.get("census", 0) == 0 and counter["supplemental"] > 0
        assert resp.risk.level == "CRITICAL"
        row = sqlite3.connect(path).execute(
            "SELECT risk_level, supplemental_json FROM carrier_cache WHERE dot_number=?", (OOS_DOT,)
        ).fetchone()
        assert row[0] == "CRITICAL" and '"out_of_service"' in row[1]
        assert LEGACY_SCHEMA  # legacy schema fixture still in use

    def test_search_warming_keeps_oos_tier_in_cache(self) -> None:
        db = Database(":memory:")
        counter: dict[str, int] = {}
        fmcsa = _client(db, SUPP, counter)
        asyncio.run(fmcsa.get_carrier(OOS_DOT))
        fmcsa._store_record(RECORDS[OOS_DOT])  # what search does for each result row
        with db._session() as conn:
            level = conn.execute(
                "SELECT risk_level FROM carrier_cache WHERE dot_number=?", (OOS_DOT,)
            ).fetchone()[0]
        assert level == "CRITICAL"

    def test_cached_lookup_does_not_refetch(self) -> None:
        db = Database(":memory:")
        counter: dict[str, int] = {}
        fmcsa = _client(db, SUPP, counter)
        live = asyncio.run(fmcsa.get_carrier(OOS_DOT))
        cached = asyncio.run(fmcsa.get_carrier(OOS_DOT))
        assert counter == {"census": 1, "supplemental": 7}
        assert cached.out_of_service == live.out_of_service and cached.risk == live.risk

    def test_single_lookup_queries_are_bound_and_bounded(self) -> None:
        seen: list[httpx.Request] = []
        db = Database(":memory:")

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
                return supplemental_response(request, SUPP)
            return httpx.Response(200, json=[RECORDS[OOS_DOT]])

        fmcsa = FMCSAClient(Settings(database_path=":memory:"), db,
                            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        asyncio.run(fmcsa.get_carrier("003919006"))
        oos = [r for r in seen if OOS_ID in r.url.path]
        auth = [r for r in seen if AUTHORITY_ID in r.url.path]
        assert len(oos) == 1 and len(auth) == 1
        q_oos = parse_qs(oos[0].url.query.decode())
        q_auth = parse_qs(auth[0].url.query.decode())
        assert q_oos["dot_number"] == [OOS_DOT] and "$where" not in q_oos
        assert q_auth["usdot_number"] == [OOS_DOT] and "$where" not in q_auth
        assert 1 <= int(q_oos["$limit"][0]) <= 500 and 1 <= int(q_auth["$limit"][0]) <= 500


# =============================================================================
# 6. Live probe (skipped without SOCRATA_APP_TOKEN): benchmark OOS USDOTs
# =============================================================================


def test_live_benchmark_oos_carriers_are_critical() -> None:
    token = _load_live_socrata_token()
    if not token:
        pytest.skip("SOCRATA_APP_TOKEN not available for live FMCSA integration test")
    fmcsa = FMCSAClient(
        Settings(socrata_app_token=token, database_path=":memory:", supplemental_timeout_seconds=15),
        Database(":memory:"),
    )

    async def run() -> list[Any]:
        try:
            return [await fmcsa.get_carrier(dot) for dot in ("3919006", "4398351")]
        finally:
            await fmcsa.aclose()

    try:
        responses = asyncio.run(run())
    except FMCSAUpstreamError as exc:
        # The backup census lists active carriers only, so these two need az4n-8mr2.
        pytest.skip(f"az4n-8mr2 unavailable during live test: {exc}")
    for resp in responses:
        if resp.datasets.out_of_service != "ok":
            pytest.skip("p2mt-9ige unavailable during live test")
        if not resp.out_of_service.in_effect:
            pytest.skip(f"USDOT {resp.carrier.dot_number} order was rescinded since 2026-12-10")
        assert resp.risk.level == "CRITICAL" and resp.risk.score >= 85
        assert resp.operating_status is not None and resp.operating_status.code == "OUT_OF_SERVICE"
        assert resp.carrier.status_label != "Active"


# =============================================================================
# 7. pSEO seeder: state hubs never list a live-OOS carrier as LOW
# =============================================================================


class TestSeederOOS:
    def test_seed_page_scores_live_oos_order_critical(self) -> None:
        from app import seed_pseo

        db = Database(":memory:")
        recs = [established_fleet(OOS_DOT, phy_state="TX"), established_fleet(CLEAN_DOT, phy_state="TX")]
        seen: list[dict[str, str]] = []

        def oos_fetch(params: dict[str, str]) -> list[dict[str, Any]]:
            seen.append(params)
            return [oos_row(OOS_DOT)]

        stats = seed_pseo.seed(fetch=lambda p: list(recs), db=db, limit=2, batch_size=50,
                               pause_seconds=0, oos_fetch=oos_fetch)
        assert stats.oos_in_effect == 1 and stats.oos_pages_unchecked == 0
        rows = {r["dot_number"]: r for r in db.get_state_carriers("TX", limit=10, offset=0)}
        assert rows[OOS_DOT]["risk_level"] == "CRITICAL" and rows[OOS_DOT]["risk_score"] >= 85
        assert rows[CLEAN_DOT]["risk_level"] == "LOW"
        where = seen[0]["$where"]
        assert where.startswith("rescind_date IS NULL AND dot_number in (")
        assert f"'{OOS_DOT}'" in where and f"'{CLEAN_DOT}'" in where
        # The seeder never writes partial enrichment: the carrier page runs the full live check.
        assert db.get_cached_carrier(OOS_DOT, ttl_seconds=3600).supplemental is None

    def test_seed_oos_failure_falls_back_to_census_only(self) -> None:
        from app import seed_pseo

        db = Database(":memory:")
        recs = [established_fleet(OOS_DOT, phy_state="TX")]

        def broken(params: dict[str, str]) -> list[dict[str, Any]]:
            raise seed_pseo.SeedError("FMCSA census returned HTTP 503.")

        stats = seed_pseo.seed(fetch=lambda p: list(recs), db=db, limit=1, batch_size=50,
                               pause_seconds=0, oos_fetch=broken)
        assert stats.upserted == 1 and stats.oos_pages_unchecked == 1

    def test_oos_chunks_stay_small(self) -> None:
        from app import seed_pseo

        calls: list[int] = []

        def fetch(params: dict[str, str]) -> list[dict[str, Any]]:
            calls.append(params["$where"].count("'") // 2)
            return []

        seed_pseo.fetch_active_oos(fetch, [str(n) for n in range(1, 1001)])
        assert len(calls) == 7 and max(calls) <= seed_pseo.OOS_CHUNK
