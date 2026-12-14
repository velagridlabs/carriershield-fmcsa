"""Comprehensive test suite for CarrierShield by VelaGrid.

Covers:
- All deterministic risk_engine rules & boundaries
- Strict SoQL injection defense & input validation
- XSS & JSON-LD breakout escaping
- All REST API v1 endpoints, caching, rate limiting, and stale fallback
- All SSR HTML, pSEO, and SEO/AI discovery routes (/robots.txt, /sitemap.xml, /llms.txt)
- Security headers & CSP
- Live integration test against real FMCSA Socrata API (az4n-8mr2.json)
"""

from __future__ import annotations

import json
import os
import re
import time
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database, TokenBucketRateLimiter
from app.fmcsa import (
    FMCSAClient,
    FMCSAValidationError,
    build_search_params,
    sanitize_search_query,
    validate_dot_number,
)
from app.main import create_app
from app.risk_engine import RISK_DISCLAIMER, evaluate_carrier_risk

AS_OF = date(2026, 12, 8)

SAMPLE_SCHNEIDER: dict[str, Any] = {
    "dot_number": "264184",
    "legal_name": "SCHNEIDER NATIONAL CARRIERS INC",
    "dba_name": "SCHNEIDER",
    "status_code": "A",
    "carrier_operation": "A",
    "classdef": "AUTHORIZED FOR HIRE",
    "business_org_desc": "CORPORATION",
    "docket1prefix": "MC",
    "docket1": "133655",
    "docket1_status_code": "A",
    "phy_street": "3101 S PACKERLAND DR",
    "phy_city": "GREEN BAY",
    "phy_state": "WI",
    "phy_zip": "54313",
    "phy_country": "US",
    "phone": "8005586767",
    "email_address": "compliance@schneider.com",
    "power_units": "9866",
    "truck_units": "9866",
    "bus_units": "0",
    "total_drivers": "11335",
    "total_cdl": "11335",
    "mcs150_date": "20260130",
    "mcs150_mileage": "850000000",
    "mcs150_mileage_year": "2025",
    "add_date": "19850830",
    "company_officer_1": "JONATHAN G. JOHNSON",
    "hm_ind": "Y",
    "safety_rating": "S",
    "safety_rating_date": "20230510",
    "crgo_genfreight": "X",
    "crgo_intermodal": "X",
}

SAMPLE_RISKY_NEW: dict[str, Any] = {
    "dot_number": "5841326",
    "legal_name": "IBRAHIM TRANSPORTATION LLC",
    "status_code": "A",
    "carrier_operation": "A",
    "classdef": "AUTHORIZED FOR HIRE",
    "phy_street": "PO BOX 441",
    "phy_city": "DES MOINES",
    "phy_state": "IA",
    "phy_zip": "50311",
    "phone": "",
    "email_address": "OWNER123@GMAIL.COM",
    "power_units": "0",
    "truck_units": "0",
    "total_drivers": "1",
    "add_date": "20261115",
    "company_officer_1": "ABDIRAHMAN IBRAHIM",
    "hm_ind": "N",
}

SAMPLE_XSS_CARRIER: dict[str, Any] = {
    "dot_number": "777777",
    "legal_name": 'EVIL </script><script>alert("xss")</script> LLC',
    "dba_name": '<img src=x onerror=alert(1)>',
    "status_code": "A",
    "carrier_operation": "A",
    "phy_street": '<svg onload=alert(1)> 123 MAIN ST',
    "phy_city": "AUSTIN",
    "phy_state": "TX",
    "phy_zip": "78701",
    "phone": "5125550199",
    "email_address": "ops@evil-example.com",
    "power_units": "5",
    "total_drivers": "5",
    "mcs150_date": "20260601",
    "add_date": "20240101",
    "company_officer_1": '<b>BAD OFFICER</b>',
    "hm_ind": "N",
}


def _make_clean_active_record(**overrides: Any) -> dict[str, Any]:
    """Return a neutral active baseline carrier (0 points by default)."""
    base: dict[str, Any] = {
        "dot_number": "123456",
        "legal_name": "CLEAN FREIGHT LINES INC",
        "status_code": "A",
        "carrier_operation": "A",
        "phy_street": "100 LOGISTICS BLVD",
        "phy_city": "DALLAS",
        "phy_state": "TX",
        "phy_zip": "75201",
        "phone": "2145550100",
        "email_address": "dispatch@cleanfreight.com",
        "power_units": "5",
        "total_drivers": "5",
        "mcs150_date": "20260115",
        "add_date": "20250601",  # ~1.5 years old: neither <180d nor >3y
        "hm_ind": "N",
    }
    base.update(overrides)
    # Distinct contact details per USDOT (unless a test sets them), so unrelated
    # fixture carriers are never linked by the shared-contact (chameleon) index.
    dot = str(base["dot_number"])
    if "email_address" not in overrides:
        base["email_address"] = f"dispatch{dot}@cleanfreight.com"
    if "phy_street" not in overrides:
        base["phy_street"] = f"{100 + int(dot) % 9000} LOGISTICS BLVD"
    return base


# =============================================================================
# 1. RISK ENGINE TESTS (ALL RULES)
# =============================================================================


class TestRiskEngine:
    def test_neutral_clean_carrier_scores_zero_low(self) -> None:
        res = evaluate_carrier_risk(_make_clean_active_record(), as_of=AS_OF)
        assert res.score == 0
        assert res.level == "LOW"
        assert res.factors == []
        assert res.disclaimer == RISK_DISCLAIMER

    def test_rule1_inactive_status_adds_45_and_withholds_stability_credits(self) -> None:
        rec = _make_clean_active_record(
            status_code="I",
            add_date="19900101",  # >3y should NOT grant -8 when inactive
            power_units="50",     # >=10 should NOT grant -6 when inactive
            total_drivers="50",
        )
        res = evaluate_carrier_risk(rec, as_of=AS_OF)
        codes = {f.code: f for f in res.factors}
        assert "INACTIVE_STATUS" in codes
        assert codes["INACTIVE_STATUS"].points == 45
        assert codes["INACTIVE_STATUS"].severity == "critical"
        assert "ESTABLISHED_AUTHORITY" not in codes
        assert "LARGE_STABLE_FLEET" not in codes
        assert res.score == 45
        assert res.level == "HIGH"

    def test_rule2_authority_age_tiers(self) -> None:
        # < 90 days (+25)
        r_new = evaluate_carrier_risk(
            _make_clean_active_record(add_date="20261101"), as_of=AS_OF
        )
        assert r_new.score == 25
        assert r_new.level == "MODERATE"
        assert any(f.code == "NEW_AUTHORITY_90D" and f.points == 25 for f in r_new.factors)

        # 90..179 days (+12)
        r_young = evaluate_carrier_risk(
            _make_clean_active_record(add_date="20260715"), as_of=AS_OF
        )
        assert r_young.score == 12
        assert r_young.level == "LOW"
        assert any(f.code == "YOUNG_AUTHORITY_180D" and f.points == 12 for f in r_young.factors)

        # > 3 years active (-8, clamped to 0 floor)
        r_est = evaluate_carrier_risk(
            _make_clean_active_record(add_date="20200101"), as_of=AS_OF
        )
        assert r_est.score == 0
        assert any(f.code == "ESTABLISHED_AUTHORITY" and f.points == -8 for f in r_est.factors)

    def test_rule3_fleet_anomalies_and_large_fleet_credit(self) -> None:
        # Zero power units while active (+25)
        r_zero = evaluate_carrier_risk(
            _make_clean_active_record(power_units="0", total_drivers="1"), as_of=AS_OF
        )
        assert r_zero.score == 25
        assert any(f.code == "ZERO_POWER_UNITS" and f.points == 25 for f in r_zero.factors)

        # Drivers > power_units * 4 (+15)
        r_ratio = evaluate_carrier_risk(
            _make_clean_active_record(power_units="2", total_drivers="9"), as_of=AS_OF
        )
        assert r_ratio.score == 15
        assert any(f.code == "DRIVER_UNIT_ANOMALY" and f.points == 15 for f in r_ratio.factors)

        # Exact boundary: drivers == power_units * 4 should NOT trigger anomaly
        r_exact = evaluate_carrier_risk(
            _make_clean_active_record(power_units="2", total_drivers="8"), as_of=AS_OF
        )
        assert r_exact.score == 0
        assert not any(f.code == "DRIVER_UNIT_ANOMALY" for f in r_exact.factors)

        # Large stable fleet (>= 10 units, active) gives -6 credit (reduces another risk)
        r_large = evaluate_carrier_risk(
            _make_clean_active_record(
                power_units="15",
                total_drivers="18",
                email_address="dispatch@gmail.com",  # +8
            ),
            as_of=AS_OF,
        )
        assert r_large.score == 2  # +8 - 6 = 2
        assert any(f.code == "LARGE_STABLE_FLEET" and f.points == -6 for f in r_large.factors)

    def test_rule4_mcs150_overdue_and_missing(self) -> None:
        # Overdue > 24 months (+18)
        r_overdue = evaluate_carrier_risk(
            _make_clean_active_record(mcs150_date="20230101"), as_of=AS_OF
        )
        assert r_overdue.score == 18
        assert any(f.code == "OVERDUE_MCS150" and f.points == 18 for f in r_overdue.factors)

        # Missing (+12)
        r_missing = evaluate_carrier_risk(
            _make_clean_active_record(mcs150_date=None), as_of=AS_OF
        )
        assert r_missing.score == 12
        assert any(f.code == "MISSING_MCS150" and f.points == 12 for f in r_missing.factors)

    @pytest.mark.parametrize(
        "email",
        [
            "carrier@gmail.com",
            "DISPATCH@YAHOO.COM",
            "owner@hotmail.com",
            "ops@outlook.com",
            "truck@aol.com",
        ],
    )
    def test_rule5_free_webmail_domains(self, email: str) -> None:
        res = evaluate_carrier_risk(
            _make_clean_active_record(email_address=email), as_of=AS_OF
        )
        assert res.score == 8
        assert any(f.code == "FREE_WEBMAIL_DOMAIN" and f.points == 8 for f in res.factors)

    def test_rule6_po_box_missing_address_or_phone(self) -> None:
        for override in [
            {"phy_street": "P.O. BOX 992"},
            {"phy_street": "PO BOX 12"},
            {"phy_street": ""},
            {"phone": "", "cell_phone": ""},
            {"undeliv_phy": "Y"},
        ]:
            res = evaluate_carrier_risk(_make_clean_active_record(**override), as_of=AS_OF)
            assert res.score == 10
            assert any(f.code == "ADDRESS_OR_PHONE_GAP" and f.points == 10 for f in res.factors)

    def test_rule7_critical_stack_and_clamping_to_100(self) -> None:
        # Inactive (+45) + New (<90d +25) + Driver anomaly (+15) + Free email (+8) + PO Box (+10)
        # = 103 -> clamped 100. (A USDOT registered after its last MCS-150 due date is never
        # overdue under 49 CFR 390.19, so the 2020 filing date adds nothing here.)
        worst = _make_clean_active_record(
            status_code="I",
            add_date="20261201",
            mcs150_date="20200101",
            total_drivers="50",
            email_address="scam@gmail.com",
            phy_street="PO BOX 1",
            phone="",
            prior_revoke_flag="Y",
        )
        res = evaluate_carrier_risk(worst, as_of=AS_OF)
        assert res.score == 100
        assert res.level == "CRITICAL"
        assert any(f.code == "PRIOR_REVOCATION_HISTORY" and f.points == 0 for f in res.factors)


# =============================================================================
# 2. SOQL INJECTION & INPUT VALIDATION TESTS
# =============================================================================


class TestSoQLSecurity:
    @pytest.mark.parametrize(
        "bad_dot",
        [
            "264184 OR 1=1",
            "264184; DROP TABLE carrier_cache",
            "' OR '1'='1",
            "ABC123",
            "0",
            "0000",
            "",
            "1234567890",  # > 9 digits
            "264-184",
        ],
    )
    def test_validate_dot_rejects_malicious_and_non_digit_inputs(self, bad_dot: str) -> None:
        with pytest.raises(FMCSAValidationError):
            validate_dot_number(bad_dot)

    def test_validate_dot_normalizes_leading_zeros(self) -> None:
        assert validate_dot_number("00264184") == "264184"

    @pytest.mark.parametrize(
        "payload",
        [
            "SCHNEIDER' OR '1'='1",
            "SCHNEIDER' OR true",
            "SCHNEIDER' UNION SELECT * FROM dual",
            "SCHNEIDER; DROP TABLE users",
            "SCHNEIDER -- comment",
            "SCHNEIDER /* bypass */",
            "legal_name=1",
            "SCHNEIDER%",
            "SCHNEIDER(1)",
            'SCHNEIDER"',
            "A",  # too short
        ],
    )
    def test_sanitize_search_query_blocks_soql_injection(self, payload: str) -> None:
        with pytest.raises(FMCSAValidationError):
            sanitize_search_query(payload)

    def test_word_internal_apostrophe_is_escaped_in_soql(self) -> None:
        params = build_search_params("O'Reilly Freight", state="TX", limit=10)
        assert "O''REILLY FREIGHT" in params["$where"]
        assert "phy_state = 'TX'" in params["$where"]


# =============================================================================
# 3. FASTAPI MOCKED APP FIXTURE + REST API, SSR, XSS, SEO, RATE LIMIT TESTS
# =============================================================================


def _build_test_client(
    records: dict[str, dict[str, Any]] | None = None,
    *,
    upstream_status: int = 200,
    rate_limit_leads_rpm: int = 5,
    supplemental: dict[str, Any] | None = None,
) -> tuple[TestClient, dict[str, int]]:
    """Mocked app. Census (az4n-8mr2) calls are counted in ``upstream_calls``; the
    supplemental datasets are routed to ``tests.supplemental_mock`` and counted separately."""
    from tests.supplemental_mock import SUPPLEMENTAL_DATASET_IDS, supplemental_response

    store = records if records is not None else {
        "264184": SAMPLE_SCHNEIDER,
        "5841326": SAMPLE_RISKY_NEW,
        "777777": SAMPLE_XSS_CARRIER,
    }
    call_counter = {"upstream_calls": 0, "supplemental_calls": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
            call_counter["supplemental_calls"] += 1
            return supplemental_response(request, supplemental or {})
        call_counter["upstream_calls"] += 1
        if upstream_status != 200:
            return httpx.Response(upstream_status, json={"message": "upstream failure"})

        qs = parse_qs(urlparse(str(request.url)).query)
        if "dot_number" in qs:
            dot = qs["dot_number"][0]
            rec = store.get(dot)
            return httpx.Response(200, json=[rec] if rec else [])

        if "$where" in qs:
            where = qs["$where"][0]
            if where.startswith("dot_number in ("):
                inside = where[len("dot_number in (") : -1]
                dots = [d.strip() for d in inside.split(",") if d.strip()]
                rows = [store[d] for d in dots if d in store]
                return httpx.Response(200, json=rows)
            if "docket1prefix" in where:
                # Docket resolution: (docketNprefix = 'MC' AND docketN in ('1','000001'))
                wanted = {
                    (int(slot), prefix, value.strip().strip("'"))
                    for slot, prefix, values in re.findall(
                        r"docket(\d)prefix = '([A-Z]+)' AND docket\1 in \(([^)]*)\)", where
                    )
                    for value in values.split(",")
                }
                rows = [
                    rec
                    for rec in store.values()
                    if any(
                        (n, str(rec.get(f"docket{n}prefix") or ""), str(rec.get(f"docket{n}") or ""))
                        in wanted
                        for n in (1, 2, 3)
                    )
                ]
                return httpx.Response(200, json=rows)
            # Name prefix search simulation
            matches = []
            for rec in store.values():
                name = str(rec.get("legal_name") or "").upper()
                dba = str(rec.get("dba_name") or "").upper()
                state = str(rec.get("phy_state") or "").upper()
                if "PHY_STATE = '" in where.upper():
                    req_state = where.upper().split("PHY_STATE = '", 1)[1].split("'", 1)[0]
                    if state != req_state:
                        continue
                # Extract needle from starts_with(upper(legal_name), 'NEEDLE')
                needle = where.split("starts_with(upper(legal_name), '", 1)[1].split("')", 1)[0]
                if name.startswith(needle) or dba.startswith(needle):
                    matches.append(rec)
            return httpx.Response(200, json=matches)

        if "$q" in qs:
            needle = qs["$q"][0].upper()
            matches = [
                rec
                for rec in store.values()
                if needle in str(rec.get("legal_name") or "").upper()
            ]
            return httpx.Response(200, json=matches)

        return httpx.Response(200, json=[])

    settings = Settings(
        socrata_app_token="test-secret-token-never-expose",
        public_base_url="https://carriershield.velagridlabs.com",
        database_path=":memory:",
        cache_ttl_hours=12.0,
        rate_limit_api_rpm=100,
        rate_limit_batch_rpm=30,
        rate_limit_leads_rpm=rate_limit_leads_rpm,
        fmcsa_max_retries=1,
    )
    db = Database(":memory:")
    http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    fmcsa = FMCSAClient(settings, db, http_client=http_client)
    limiter = TokenBucketRateLimiter()
    app = create_app(settings=settings, db=db, fmcsa_client=fmcsa, rate_limiter=limiter)
    return TestClient(app), call_counter


class TestAPIEndpoints:
    def test_health_never_leaks_secret_token(self) -> None:
        client, _ = _build_test_client()
        with client:
            resp = client.get("/api/v1/health")
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "ok"
            assert data["database"]["status"] == "ok"
            assert data["fmcsa"]["socrata_token_configured"] is True
            assert "test-secret-token-never-expose" not in resp.text

    def test_single_carrier_lookup_and_12h_sqlite_cache(self) -> None:
        client, counter = _build_test_client()
        with client:
            r1 = client.get("/api/v1/carrier/264184")
            assert r1.status_code == 200
            body1 = r1.json()
            assert body1["cached"] is False
            assert body1["carrier"]["dot_number"] == "264184"
            assert body1["carrier"]["legal_name"] == "SCHNEIDER NATIONAL CARRIERS INC"
            assert body1["risk"]["level"] == "LOW"
            assert body1["risk"]["score"] == 0
            assert counter["upstream_calls"] == 1

            # Second request must hit SQLite cache (0 extra upstream calls)
            r2 = client.get("/api/v1/carrier/264184")
            assert r2.status_code == 200
            assert r2.json()["cached"] is True
            assert counter["upstream_calls"] == 1

    def test_carrier_not_found_and_validation_errors(self) -> None:
        client, _ = _build_test_client()
        with client:
            assert client.get("/api/v1/carrier/99999999").status_code == 404
            assert client.get("/api/v1/carrier/264184%20OR%201=1").status_code == 422
            assert client.get("/api/v1/search?q=ACME'%20OR%20'1'='1").status_code == 422

    def test_search_api_returns_scored_results(self) -> None:
        client, _ = _build_test_client()
        with client:
            resp = client.get("/api/v1/search", params={"q": "SCHNEIDER", "state": "WI", "limit": 10})
            assert resp.status_code == 200
            data = resp.json()
            assert data["count"] == 1
            assert data["results"][0]["dot_number"] == "264184"
            assert data["results"][0]["risk_level"] == "LOW"

    def test_batch_api_handles_found_not_found_and_enforces_20_limit(self) -> None:
        client, counter = _build_test_client()
        with client:
            resp = client.post(
                "/api/v1/batch",
                json={"dot_numbers": ["264184", "5841326", "99999999"]},
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["requested"] == 3
            assert data["found"] == 2
            assert data["not_found"] == ["99999999"]
            assert [r["carrier"]["dot_number"] for r in data["results"]] == ["264184", "5841326"]
            assert counter["upstream_calls"] == 1

            # Over 20 items rejected
            too_many = client.post(
                "/api/v1/batch",
                json={"dot_numbers": [str(100000 + i) for i in range(21)]},
            )
            assert too_many.status_code == 422

    def test_leads_api_validation_honeypot_waitlist_and_rate_limit(self) -> None:
        client, _ = _build_test_client(rate_limit_leads_rpm=2)
        with client:
            # Invalid email rejected
            bad = client.post("/api/v1/leads", json={"email": "not-an-email"})
            assert bad.status_code == 422

            # Valid lead stored; Pro is a waitlist, so no checkout link is ever returned
            ok = client.post(
                "/api/v1/leads",
                json={
                    "email": "broker@freightco.com",
                    "company": "FreightCo",
                    "fleet_volume": "100-1,000 / mo",
                },
            )
            assert ok.status_code == 200
            body = ok.json()
            assert body["status"] == "ok"
            assert "checkout_url" not in body
            assert "waitlist" in body["message"] and "nothing is billed" in body["message"]
            assert client.app.state.db.count_leads() == 1

            # Third request within 1 minute hits rate limit (rpm=2; bad+ok consumed 2 tokens)
            limited = client.post(
                "/api/v1/leads",
                json={"email": "second@freightco.com"},
            )
            assert limited.status_code == 429
            assert "Retry-After" in limited.headers

        # Separate client to verify honeypot does not insert spam into DB
        client2, _ = _build_test_client(rate_limit_leads_rpm=5)
        with client2:
            bot = client2.post(
                "/api/v1/leads",
                json={"email": "spam@bot.com", "website": "http://spam.example"},
            )
            assert bot.status_code == 200
            assert client2.app.state.db.count_leads() == 0

    def test_stale_cache_fallback_during_upstream_outage(self) -> None:
        client, _ = _build_test_client(upstream_status=503)
        with client:
            # Seed an expired cache row (24h old)
            db: Database = client.app.state.db
            db.upsert_carrier_cache(
                dot_number="264184",
                raw_record=SAMPLE_SCHNEIDER,
                legal_name="SCHNEIDER NATIONAL CARRIERS INC",
                dba_name="SCHNEIDER",
                phy_state="WI",
                status_code="A",
                risk_score=0,
                risk_level="LOW",
                fetched_at=time.time() - 86400,
            )
            resp = client.get("/api/v1/carrier/264184")
            assert resp.status_code == 200
            data = resp.json()
            assert data["cached"] is True
            assert data["stale"] is True


class TestSSRAndSecurity:
    def test_homepage_and_security_headers(self) -> None:
        client, _ = _build_test_client()
        with client:
            resp = client.get("/")
            assert resp.status_code == 200
            html = resp.text
            assert "CarrierShield" in html
            assert "Carrier411" in html
            assert "$49<small>/MO · PLANNED</small>" in html
            assert "/carrier/264184" in html
            assert resp.headers["X-Content-Type-Options"] == "nosniff"
            assert resp.headers["X-Frame-Options"] == "DENY"
            assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
            assert "script-src 'self'" in resp.headers["Content-Security-Policy"]

    def test_public_beta_banner_renders_on_home_and_carrier_pages(self) -> None:
        client, _ = _build_test_client()
        with client:
            for path in ("/", "/carrier/264184"):
                resp = client.get(path)
                assert resp.status_code == 200
                html = resp.text
                assert '<div class="beta-banner" role="status" aria-label="Public Beta notice">' in html
                banner = html.split('class="beta-banner"', 1)[1].split("</div>", 1)[0]
                text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", banner)).replace("&amp;", "&")
                assert (
                    "Public Beta — CarrierShield is actively hardening out-of-service & batch checks. "
                    "Verify FMCSA insurance, authority, and safety status independently before dispatching."
                ) in text
                # Strict CSP: no inline style attributes, no inline scripts.
                assert re.search(r"\sstyle\s*=", html) is None
                for tag in re.findall(r"<script\b[^>]*>", html):
                    assert "src=" in tag or 'type="application/ld+json"' in tag
                assert re.search(r'/static/styles\.css\?v=[0-9a-f]{8,}', html)

    def test_carrier_pseo_page_seo_tags_jsonld_and_dynamic_sitemap(self) -> None:
        client, _ = _build_test_client()
        with client:
            resp = client.get("/carrier/264184")
            assert resp.status_code == 200
            html = resp.text
            assert (
                "<title>USDOT 264184 — SCHNEIDER NATIONAL CARRIERS INC Safety &amp; Double-Brokering Risk Check | CarrierShield</title>"
                in html
            )
            assert '<link rel="canonical" href="https://carriershield.velagridlabs.com/carrier/264184">' in html
            assert 'application/ld+json' in html
            assert '"@type":"Organization"' in html
            assert "Export JSON" in html
            assert "Monitor USDOT 264184" in html

            # Dynamic sitemap now includes the viewed carrier + core pages
            sm = client.get("/sitemap.xml")
            assert sm.status_code == 200
            assert "application/xml" in sm.headers["content-type"]
            assert "<loc>https://carriershield.velagridlabs.com/</loc>" in sm.text
            assert "<loc>https://carriershield.velagridlabs.com/batch</loc>" in sm.text
            assert "<loc>https://carriershield.velagridlabs.com/docs</loc>" in sm.text
            assert "<loc>https://carriershield.velagridlabs.com/llms.txt</loc>" in sm.text
            assert "<loc>https://carriershield.velagridlabs.com/carrier/264184</loc>" in sm.text

    def test_xss_and_jsonld_script_breakout_escaping(self) -> None:
        client, _ = _build_test_client()
        with client:
            resp = client.get("/carrier/777777")
            assert resp.status_code == 200
            html = resp.text
            # Raw unescaped XSS tags MUST NEVER appear in HTML or JSON-LD
            assert '<script>alert("xss")</script>' not in html
            assert "<img src=x onerror=alert(1)>" not in html
            assert "<svg onload=alert(1)>" not in html
            # Escaped forms MUST be present
            assert "&lt;img src=x onerror=alert(1)&gt;" in html
            assert "\\u003c/script\\u003e" in html

    def test_web_search_redirect_batch_legal_and_discovery_routes(self) -> None:
        client, _ = _build_test_client()
        with client:
            # Direct USDOT search redirects cleanly to pSEO page
            redir = client.get("/search?q=USDOT+264184", follow_redirects=False)
            assert redir.status_code == 302
            assert redir.headers["location"] == "/carrier/264184"

            # Name search renders SSR table
            sr = client.get("/search?q=SCHNEIDER")
            assert sr.status_code == 200
            assert "SCHNEIDER NATIONAL CARRIERS INC" in sr.text

            # Batch GET & POST
            assert client.get("/batch").status_code == 200
            bp = client.post("/batch", data={"dot_numbers": "264184\n5841326"})
            assert bp.status_code == 200
            assert "SCHNEIDER NATIONAL CARRIERS INC" in bp.text
            assert "IBRAHIM TRANSPORTATION LLC" in bp.text
            assert "Download CSV" in bp.text

            # Legal, Docs, robots.txt, llms.txt
            assert client.get("/privacy").status_code == 200
            assert client.get("/terms").status_code == 200
            assert client.get("/docs").status_code == 200

            robots = client.get("/robots.txt")
            assert robots.status_code == 200
            assert "Sitemap: https://carriershield.velagridlabs.com/sitemap.xml" in robots.text

            llms = client.get("/llms.txt")
            assert llms.status_code == 200
            assert "/api/v1/carrier/{dot_number}" in llms.text

            # Static assets served cleanly
            assert client.get("/static/styles.css").status_code == 200
            assert client.get("/static/app.js").status_code == 200

            # Leading zeros canonical 301 redirect for pSEO hygiene
            canon = client.get("/carrier/00264184", follow_redirects=False)
            assert canon.status_code == 301
            assert canon.headers["location"] == "/carrier/264184"

    def test_file_backed_sqlite_enables_wal_mode(self, tmp_path: Path) -> None:
        import sqlite3

        db_file = tmp_path / "carriershield.db"
        db = Database(str(db_file))
        ok, count = db.health_check()
        assert ok is True
        assert count == 0
        with sqlite3.connect(str(db_file)) as conn:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"


# =============================================================================
# 4. LIVE INTEGRATION TEST AGAINST REAL FMCSA SOCRATA API
# =============================================================================


def _load_live_socrata_token() -> str:
    token = os.getenv("SOCRATA_APP_TOKEN", "").strip()
    if token:
        return token
    fallback_env = Path("/home/user/orca/projects/niche-catalogs/.env")
    if fallback_env.exists():
        for line in fallback_env.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("SOCRATA_APP_TOKEN="):
                return stripped.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def test_live_fmcsa_socrata_integration() -> None:
    """Single live end-to-end test against https://data.transportation.gov/resource/az4n-8mr2.json."""
    token = _load_live_socrata_token()
    if not token:
        pytest.skip("SOCRATA_APP_TOKEN not available for live FMCSA integration test")

    settings = Settings(
        socrata_app_token=token,
        public_base_url="https://carriershield.velagridlabs.com",
        database_path=":memory:",
        cache_ttl_hours=12.0,
        fmcsa_timeout_seconds=20.0,
        fmcsa_max_retries=3,
    )
    app = create_app(settings=settings)

    with TestClient(app) as client:
        # Live API call for Schneider National Carriers (USDOT 264184)
        api_resp = client.get("/api/v1/carrier/264184")
        assert api_resp.status_code == 200, f"Live FMCSA API failed: {api_resp.text}"
        payload = api_resp.json()
        assert payload["cached"] is False
        assert payload["carrier"]["dot_number"] == "264184"
        assert "SCHNEIDER" in payload["carrier"]["legal_name"].upper()
        assert payload["carrier"]["status_code"] == "A"
        assert payload["carrier"]["power_units"] > 1000
        if payload["datasets"]["census"] != "ok":
            # az4n-8mr2 rate-limited (T-067): served from the SMS census fallback, which is
            # a partial record, so no LOW verdict and nothing is cached.
            assert "kjg3-diqy" in payload["source"]
            assert payload["risk"]["level"] == "INCOMPLETE"
            assert "census" in payload["missing_checks"]
            page_resp = client.get("/carrier/264184")
            assert page_resp.status_code == 200
            assert "SCHNEIDER NATIONAL CARRIERS" in page_resp.text.upper()
            assert "kjg3-diqy" in page_resp.text
            return
        assert payload["risk"]["level"] == "LOW"
        assert payload["risk"]["score"] == 0

        # SSR carrier page uses the freshly cached live record (no second Socrata call)
        page_resp = client.get("/carrier/264184")
        assert page_resp.status_code == 200
        assert "SCHNEIDER NATIONAL CARRIERS" in page_resp.text.upper()

        # Sitemap dynamically exposes the live viewed carrier
        sitemap = client.get("/sitemap.xml")
        assert sitemap.status_code == 200
        assert "https://carriershield.velagridlabs.com/carrier/264184" in sitemap.text
