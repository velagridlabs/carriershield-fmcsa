"""Regression tests for the pre-production security / QA audit."""

from __future__ import annotations

import hashlib
import logging
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database, TokenBucketRateLimiter
from app.fmcsa import (
    FMCSAClient,
    FMCSAValidationError,
    build_search_params,
    normalize_carrier,
    sanitize_search_query,
    validate_dot_number,
)
from app.main import MAX_REQUEST_BODY_BYTES, _parse_batch_textarea, _rate_limit_key, create_app
from app.risk_engine import evaluate_carrier_risk
from tests.test_app import (
    AS_OF,
    SAMPLE_SCHNEIDER,
    _build_test_client,
    _make_clean_active_record,
)

ROOT = Path(__file__).resolve().parent.parent


def _codes(record: dict[str, Any]) -> set[str]:
    return {f.code for f in evaluate_carrier_risk(record, as_of=AS_OF).factors}


# -- Risk engine against real FMCSA values ------------------------------------


def test_undeliverable_flag_uses_real_fmcsa_value_u() -> None:
    record = _make_clean_active_record(undeliv_phy="U")
    assert "ADDRESS_OR_PHONE_GAP" in _codes(record)
    assert normalize_carrier(record).undeliv_phy is True
    assert "ADDRESS_OR_PHONE_GAP" not in _codes(_make_clean_active_record(undeliv_phy="N"))


def test_unsatisfactory_rating_is_high_risk_and_gets_no_stability_credits() -> None:
    record = _make_clean_active_record(
        safety_rating="U", add_date="19740601", power_units="23", total_drivers="23"
    )
    result = evaluate_carrier_risk(record, as_of=AS_OF)
    assert (result.score, result.level) == (45, "HIGH")
    assert _codes(record) == {"UNSATISFACTORY_SAFETY_RATING"}
    for rating in ("S", "C", ""):
        assert "UNSATISFACTORY_SAFETY_RATING" not in _codes(
            _make_clean_active_record(safety_rating=rating)
        )


def test_inactive_docket_is_surfaced_without_changing_score() -> None:
    record = _make_clean_active_record(docket1_status_code="I", docket2_status_code="I")
    result = evaluate_carrier_risk(record, as_of=AS_OF)
    assert result.score == 0
    assert "DOCKET_AUTHORITY_INACTIVE" in _codes(record)
    mixed = _make_clean_active_record(docket1_status_code="A", docket2_status_code="I")
    assert "DOCKET_AUTHORITY_INACTIVE" not in _codes(mixed)


def test_pending_status_has_readable_label() -> None:
    assert normalize_carrier(_make_clean_active_record(status_code="P")).status_label == "Pending"


# -- Input validation ---------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["Union Pacific", "SELECT CARRIERS LLC", "Drop Zone Logistics", "Delete Waste Hauling"],
)
def test_company_names_containing_sql_words_are_searchable(name: str) -> None:
    assert sanitize_search_query(name) == name
    assert f"'{name.upper()}'" in build_search_params(name)["$where"]


def test_typographic_apostrophe_is_normalized_and_escaped() -> None:
    assert "O''REILLY" in build_search_params("O’Reilly")["$where"]
    with pytest.raises(FMCSAValidationError):
        sanitize_search_query("ACME’ OR ’1")


@pytest.mark.parametrize("value", ["٢٦٤", "２６４", "²³"])
def test_non_ascii_digits_rejected(value: str) -> None:
    with pytest.raises(FMCSAValidationError):
        validate_dot_number(value)


def test_batch_textarea_accepts_labelled_numbers() -> None:
    assert _parse_batch_textarea("USDOT# 264184\nDOT 239039, 223009") == [
        "264184",
        "239039",
        "223009",
    ]


# -- Proxy trust and rate limiting --------------------------------------------


def _lead(client: TestClient, headers: Any) -> int:
    return client.post("/api/v1/leads", json={"email": "a@broker.com"}, headers=headers).status_code


def test_spoofed_x_forwarded_for_prefix_does_not_bypass_rate_limit() -> None:
    client, _ = _build_test_client(rate_limit_leads_rpm=2)
    with client:
        statuses = [
            _lead(client, {"X-Forwarded-For": f"9.9.9.{i}, 8.8.8.8", "X-Real-IP": f"7.7.7.{i}"})
            for i in range(4)
        ]
        assert statuses == [200, 200, 429, 429]
        # A different real client (right-most hop) still has its own bucket.
        assert _lead(client, {"X-Forwarded-For": "1.1.1.1"}) == 200


def test_repeated_xff_headers_use_the_proxy_appended_one() -> None:
    client, _ = _build_test_client(rate_limit_leads_rpm=1)
    with client:
        first = [("X-Forwarded-For", "9.9.9.1"), ("X-Forwarded-For", "8.8.8.8")]
        second = [("X-Forwarded-For", "9.9.9.2"), ("X-Forwarded-For", "8.8.8.8")]
        assert _lead(client, first) == 200
        assert _lead(client, second) == 429


def test_ipv6_clients_are_limited_per_slash_64() -> None:
    assert _rate_limit_key("2a01:4f9:c010:1::1") == _rate_limit_key("2a01:4f9:c010:1:ffff::9")
    assert _rate_limit_key("2a01:4f9:c010:1::1") != _rate_limit_key("2a01:4f9:c010:2::1")
    assert _rate_limit_key("::ffff:8.8.8.8") == "8.8.8.8"


def test_key_flood_stays_bounded_and_does_not_reset_active_clients() -> None:
    limiter = TokenBucketRateLimiter(max_entries=100)
    assert limiter.check("b", "attacker", 1)[0] is True
    for i in range(1_000):
        limiter.check("b", f"flood-{i}", 1)
        if i % 50 == 0:
            assert limiter.check("b", "attacker", 1)[0] is False
    assert len(limiter._buckets) <= 100


# -- Resource exhaustion ------------------------------------------------------


@pytest.mark.parametrize("path", ["/api/v1/leads", "/api/v1/batch", "/batch"])
def test_oversized_bodies_are_rejected(path: str) -> None:
    client, counter = _build_test_client()
    with client:
        payload = b"a" * (MAX_REQUEST_BODY_BYTES + 1)
        declared = client.post(path, content=payload)
        assert declared.status_code == 413
        assert declared.headers["X-Content-Type-Options"] == "nosniff"

        def chunks():  # chunked upload without Content-Length
            for _ in range(70):
                yield b"a" * 1024

        assert client.post(path, content=chunks()).status_code == 413
        assert counter["upstream_calls"] == 0


def test_chunked_body_under_limit_is_replayed_to_the_app() -> None:
    client, _ = _build_test_client()
    with client:
        resp = client.post(
            "/api/v1/batch",
            content=iter([b'{"dot_numbers":', b'["264184"]}']),
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 200
        assert resp.json()["found"] == 1


def test_search_cache_is_purged_and_capped() -> None:
    db = Database(":memory:")
    db.upsert_search_cache("old", [])
    with db._session() as conn:
        conn.execute("UPDATE search_cache SET fetched_at = ?", (time.time() - 7200,))
    for i in range(10):
        db.upsert_search_cache(f"k{i}", [], max_age_seconds=3600, max_rows=5)
    with db._session() as conn:
        keys = {row["cache_key"] for row in conn.execute("SELECT cache_key FROM search_cache")}
    assert len(keys) == 5
    assert "old" not in keys and "k9" in keys


# -- Upstream failures --------------------------------------------------------


def _client_with_transport_error() -> tuple[TestClient, Database]:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError("Server disconnected", request=request)

    settings = Settings(
        database_path=":memory:", fmcsa_max_retries=1, census_fallback_retry_seconds=0.0
    )
    db = Database(":memory:")
    fmcsa = FMCSAClient(
        settings, db, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )
    return TestClient(create_app(settings=settings, db=db, fmcsa_client=fmcsa)), db


def _seed_stale_schneider(db: Database) -> None:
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


def test_protocol_errors_return_503_not_500() -> None:
    client, _ = _client_with_transport_error()
    with client:
        assert client.get("/api/v1/carrier/264184").status_code == 503


def test_batch_census_outage_serves_stale_cache_and_never_reports_not_found() -> None:
    client, db = _client_with_transport_error()
    _seed_stale_schneider(db)
    with client:
        ok = client.post("/api/v1/batch", json={"dot_numbers": ["264184"]})
        assert ok.status_code == 200
        assert ok.json()["results"][0]["stale"] is True
        # T-055: an uncached USDOT whose census did not answer is a fast "not checked" row
        # (INCOMPLETE, never LOW), not a 503 for the whole batch and never "not found".
        partial = client.post("/api/v1/batch", json={"dot_numbers": ["264184", "999"]})
        assert partial.status_code == 200
        body = partial.json()
        assert body["not_found"] == [] and body["found"] == 1 and body["requested"] == 2
        unchecked = body["results"][1]
        assert unchecked["carrier"]["dot_number"] == "999"
        assert unchecked["datasets"]["census"] == "unavailable"
        assert unchecked["checks_status"]["census"] == "not_checked"
        assert unchecked["operating_status"]["code"] == "NOT_CHECKED"
        assert unchecked["risk"]["level"] == "INCOMPLETE"
        assert "census" in unchecked["missing_checks"]


# -- Deployment, secrets, front-end -------------------------------------------


def test_degraded_database_fails_the_healthcheck() -> None:
    client, _ = _build_test_client()
    client.app.state.db.health_check = lambda: (False, 0)
    with client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 503
        assert resp.json()["status"] == "degraded"


def test_secrets_are_not_in_settings_repr() -> None:
    text = repr(Settings(socrata_app_token="tok-secret-123", ip_hash_salt="salt-secret-456"))
    assert "tok-secret-123" not in text and "salt-secret-456" not in text


def test_default_ip_salt_logs_warning_without_printing_it(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="app.main"):
        create_app(settings=Settings(database_path=":memory:"), db=Database(":memory:"))
    assert "IP_HASH_SALT" in caplog.text
    assert Settings().ip_hash_salt not in caplog.text


def test_favicon_and_docs_do_not_trigger_console_errors() -> None:
    client, _ = _build_test_client()
    with client:
        assert re.search(r'href="/static/favicon\.svg\?v=[0-9a-f]{10}"', client.get("/").text)
        assert client.get("/static/favicon.svg").status_code == 200
        assert client.get("/favicon.ico").status_code == 200
        assert '"validatorUrl": null' in client.get("/docs").text
        csp = client.get("/redoc").headers["Content-Security-Policy"]
        assert "worker-src 'self' blob:" in csp and "https://fonts.googleapis.com" in csp
        xml_csp = client.get("/sitemap.xml").headers["Content-Security-Policy"]
        assert "default-src 'none'" in xml_csp and "script-src" not in xml_csp


def test_static_asset_cache_busting_and_cache_control() -> None:
    immutable = "public, max-age=31536000, immutable"
    client, _ = _build_test_client()
    with client:
        html = client.get("/").text
        hashes = {}
        for name in ("styles.css", "app.js", "favicon.svg"):
            content = (ROOT / "app" / "static" / name).read_bytes()
            hashes[name] = hashlib.sha256(content).hexdigest()[:10]
            assert f'"/static/{name}?v={hashes[name]}"' in html

        versioned = client.get(f"/static/styles.css?v={hashes['styles.css']}")
        assert versioned.status_code == 200
        assert versioned.headers["Cache-Control"] == immutable

        bare = client.get("/static/styles.css")
        assert bare.status_code == 200
        assert bare.headers["Cache-Control"] == "public, max-age=300"

        font = client.get("/static/fonts/archivo-latin-wdth-wght.woff2")
        assert font.status_code == 200
        assert "immutable" in font.headers["Cache-Control"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is required to run app.js")
def test_csv_cells_are_quoted_and_formulas_neutralized() -> None:
    script = r"""
const src = require('fs').readFileSync(process.argv[1], 'utf8');
const fn = src.match(/function sanitizeCsvCell[\s\S]*?\n  }/)[0];
const clean = new Function(fn + '; return sanitizeCsvCell;')();
console.log(JSON.stringify(['=1+1', 'A;=1+1', 'A\r=1+1', ' \t@x', 'say "hi"'].map(clean)));
"""
    out = subprocess.run(
        ["node", "-e", script, str(ROOT / "app" / "static" / "app.js")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert out == r'''["\"'=1+1\"","\"A;=1+1\"","\"A =1+1\"","\"'@x\"","\"say \"\"hi\"\"\""]'''
