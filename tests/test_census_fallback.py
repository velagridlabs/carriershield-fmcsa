"""Lookups survive FMCSA census (az4n-8mr2) 429s (T-067).

az4n-8mr2 is mocked to answer HTTP 429. Lookups for USDOT 1000004 and 3101987 (uncached in
production during the 14 Dec outage) must come back from the SMS census fallback
(kjg3-diqy, rows in the exact live shape read on 2026-12-15), or with a clear message and
Retry-After, never a bare 503. The census is paused after a 429 instead of retried.
"""

from __future__ import annotations

import asyncio
import time
from email.utils import format_datetime
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from app.census_fallback import (
    SocrataCooldown,
    is_fallback_row,
    parse_retry_after,
    sms_row_to_census,
)
from app.config import Settings
from app.db import Database, TokenBucketRateLimiter
from app.fmcsa import (
    FMCSACensusUnavailableError,
    FMCSAClient,
    validate_dot_number,
)
from app.identifiers import parse_identifier
from app.main import create_app
from tests.supplemental_mock import SUPPLEMENTAL_DATASET_IDS, supplemental_response

# Live kjg3-diqy rows (data.transportation.gov, read 2026-12-15).
SMS_1000004 = {
    "dot_number": "1000004", "legal_name": "RAY TRUCKING LLC", "carrier_operation": "C",
    "hm_flag": "false", "pc_flag": "false", "phy_street": "218 PEACHTREE ST",
    "phy_city": "WARWICK", "phy_state": "GA", "phy_zip": "31796", "phy_country": "US",
    "mailing_street": "PO BOX 281", "mailing_city": "WARWICK", "mailing_state": "GA",
    "mailing_zip": "31796", "mailing_country": "US", "telephone": "(229) 535-4140",
    "email_address": "MONTOYARAY@YMAIL.COM", "mcs150_date": "30-APR-22",
    "mcs150_mileage": "100", "mcs150_mileage_year": "2022", "add_date": "22-JAN-02",
    "oic_state": "GA", "nbr_power_unit": "2", "driver_total": "1", "recent_mileage": "0",
    "recent_mileage_year": "0", "private_only": "false", "authorized_for_hire": "true",
    "exempt_for_hire": "false", "private_property": "false",
    "private_passenger_business": "false", "private_passenger_nonbusiness": "false",
    "migrant": "false", "us_mail": "false", "federal_government": "false",
    "state_government": "false", "local_government": "false", "indian_tribe": "false",
    "op_other": "N",
}
SMS_3101987 = {
    "dot_number": "3101987", "legal_name": "EASTERN VIRGINIA NURSERY LLC",
    "dba_name": "CROOKHORN NURSERY", "carrier_operation": "A", "hm_flag": "false",
    "pc_flag": "false", "phy_street": "2178 CROOKHORN RD", "phy_city": "MONTROSS",
    "phy_state": "VA", "phy_zip": "22520-2817", "phy_country": "US",
    "mailing_street": "2178 CROOKHORN RD", "mailing_city": "MONTROSS", "mailing_state": "VA",
    "mailing_zip": "22520-2817", "mailing_country": "US", "telephone": "(804) 493-8236",
    "email_address": "CHANDLERLF@HOTMAIL.COM", "mcs150_date": "06-MAY-24",
    "mcs150_mileage": "10400", "mcs150_mileage_year": "2019", "add_date": "26-FEB-18",
    "oic_state": "VA", "nbr_power_unit": "3", "driver_total": "2", "recent_mileage": "10400",
    "recent_mileage_year": "2019", "vmt_source_id": "1", "private_only": "true",
    "authorized_for_hire": "false", "exempt_for_hire": "false", "private_property": "true",
    "private_passenger_business": "false", "private_passenger_nonbusiness": "false",
    "migrant": "false", "us_mail": "false", "federal_government": "false",
    "state_government": "false", "local_government": "false", "indian_tribe": "false",
    "op_other": "N",
}
SMS_ROWS = {"1000004": SMS_1000004, "3101987": SMS_3101987}
CENSUS_2555 = {
    "dot_number": "2555", "legal_name": "AUTOMATIC EQUIPMENT MANUFACTURING",
    "status_code": "A", "carrier_operation": "A", "phy_street": "ONE MILL ROAD",
    "phy_city": "PENDER", "phy_state": "NE", "phy_zip": "68047", "phone": "4023859579",
    "email_address": "ronwilliams@blueox.com", "power_units": "1", "total_drivers": "5",
    "mcs150_date": "20241027", "add_date": "19740601", "classdef": "PRIVATE PROPERTY",
}


class Upstream:
    """Mock data.transportation.gov: az4n-8mr2, kjg3-diqy and the supplemental datasets."""

    def __init__(
        self,
        *,
        census_status: int = 429,
        census_headers: dict[str, str] | None = None,
        census_rows: dict[str, dict[str, Any]] | None = None,
        sms_status: int = 200,
        sms_rows: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.census_status = census_status
        self.census_headers = census_headers or {}
        self.census_rows = census_rows or {}
        self.sms_status = sms_status
        self.sms_rows = SMS_ROWS if sms_rows is None else sms_rows
        self.census_calls: list[float] = []
        self.sms_calls: list[dict[str, list[str]]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        qs = parse_qs(urlparse(str(request.url)).query)
        if any(ds in path for ds in SUPPLEMENTAL_DATASET_IDS):
            return supplemental_response(request, {})
        if "kjg3-diqy" in path:
            self.sms_calls.append(qs)
            if self.sms_status != 200:
                return httpx.Response(self.sms_status, json={"message": "Too many requests"})
            return httpx.Response(200, json=[self.sms_rows[d] for d in _dots(qs) if d in self.sms_rows])
        assert "az4n-8mr2" in path, path
        self.census_calls.append(time.monotonic())
        if self.census_status != 200:
            return httpx.Response(
                self.census_status,
                headers=self.census_headers,
                json={"message": "Too many requests", "errorCode": "too-many-requests", "data": {}},
            )
        return httpx.Response(
            200, json=[self.census_rows[d] for d in _dots(qs) if d in self.census_rows]
        )


def _dots(qs: dict[str, list[str]]) -> list[str]:
    if "dot_number" in qs:
        return [qs["dot_number"][0]]
    where = qs.get("$where", [""])[0]
    if where.startswith("dot_number in ("):
        inside = where[len("dot_number in (") : where.index(")")]
        return [d.strip().strip("'") for d in inside.split(",")]
    return []


def _fmcsa(upstream: Upstream, **overrides: Any) -> tuple[FMCSAClient, Database]:
    settings = Settings(database_path=":memory:", fmcsa_max_retries=3, **overrides)
    db = Database(":memory:")
    client = FMCSAClient(
        settings, db, http_client=httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    )
    return client, db


def _app(upstream: Upstream) -> tuple[TestClient, FMCSAClient, Database]:
    settings = Settings(
        database_path=":memory:", fmcsa_max_retries=3, rate_limit_api_rpm=1000,
        rate_limit_batch_rpm=1000,
    )
    db = Database(":memory:")
    fmcsa = FMCSAClient(
        settings, db, http_client=httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    )
    app = create_app(
        settings=settings, db=db, fmcsa_client=fmcsa, rate_limiter=TokenBucketRateLimiter()
    )
    return TestClient(app), fmcsa, db


# --------------------------------------------------------------------------- helpers


def test_parse_retry_after_seconds_http_date_and_garbage() -> None:
    assert parse_retry_after("120") == 120.0
    assert parse_retry_after(" 0 ") == 0.0
    assert parse_retry_after(None) is None
    assert parse_retry_after("") is None
    assert parse_retry_after("soon") is None
    now = time.time()
    when = datetime.fromtimestamp(now, tz=timezone.utc) + timedelta(seconds=90)
    assert parse_retry_after(format_datetime(when, usegmt=True), now=now) == pytest.approx(90, abs=1)
    past = datetime.fromtimestamp(now, tz=timezone.utc) - timedelta(seconds=90)
    assert parse_retry_after(format_datetime(past, usegmt=True), now=now) == 0.0


def test_cooldown_doubles_without_retry_after_and_honours_it_when_given() -> None:
    gate = SocrataCooldown(base=30, maximum=100, probe_seconds=5)
    assert gate.acquire(now=0) == 0
    assert gate.throttled(None, now=0) == 30
    assert gate.acquire(now=10) == pytest.approx(20)
    assert gate.throttled(None, now=30) == 60
    assert gate.throttled(None, now=90) == 100  # capped at maximum
    assert gate.throttled(600, now=190) == 600  # explicit Retry-After beyond the cap is honoured
    assert gate.throttled(10 ** 6, now=790) == 3600  # ...up to an hour
    gate.succeeded()
    assert gate.acquire(now=800) == 0 and gate.streak == 0


def test_cooldown_lets_one_probe_through_after_the_pause() -> None:
    gate = SocrataCooldown(base=30, maximum=900, probe_seconds=5)
    gate.throttled(None, now=0)
    assert gate.acquire(now=31) == 0  # the probe
    assert gate.acquire(now=32) == pytest.approx(4)  # others wait while it runs
    gate.succeeded()
    assert gate.acquire(now=33) == 0


def test_sms_row_maps_to_census_field_names() -> None:
    raw = sms_row_to_census(SMS_1000004, today=datetime(2026, 12, 15).date())
    assert is_fallback_row(raw)
    assert raw["status_code"] == "A"
    assert raw["mcs150_date"] == "20220430"
    assert raw["add_date"] == "20020122"
    assert raw["phone"] == "(229) 535-4140"
    assert raw["power_units"] == "2" and raw["total_drivers"] == "1"
    assert raw["carrier_mailing_street"] == "PO BOX 281"
    assert raw["classdef"] == "AUTHORIZED FOR HIRE"
    assert raw["hm_ind"] == "N"
    old = sms_row_to_census(dict(SMS_1000004, add_date="01-JUN-74"))
    assert old["add_date"] == "19740601"
    private = sms_row_to_census(SMS_3101987)
    assert private["classdef"] == "PRIVATE PROPERTY"
    assert private["dba_name"] == "CROOKHORN NURSERY"
    assert sms_row_to_census(dict(SMS_1000004, mcs150_date="garbage")).get("mcs150_date") is None


# --------------------------------------------------------------------------- lookups


@pytest.mark.parametrize("dot", ["1000004", "3101987"])
def test_uncached_lookup_during_429_is_served_from_the_sms_census(dot: str) -> None:
    upstream = Upstream()
    fmcsa, db = _fmcsa(upstream)
    resp = asyncio.run(fmcsa.get_carrier(dot))
    assert resp.carrier.dot_number == dot
    assert resp.carrier.legal_name == SMS_ROWS[dot]["legal_name"]
    assert resp.carrier.status_code == "A"
    assert "kjg3-diqy" in resp.source
    assert resp.datasets.census == "unavailable"
    assert resp.checks_status["census"] == "not_checked"
    assert "census" in resp.missing_checks
    assert resp.screening_status == "incomplete"
    assert resp.risk.level != "LOW"
    assert "kjg3-diqy" in (resp.operating_status.detail if resp.operating_status else "")
    # No stability credit: the fallback has no safety rating to rule out Unsatisfactory.
    assert all(f.points >= 0 for f in resp.risk.factors)
    # No Retry-After: one census request, no hammering inside the request.
    assert len(upstream.census_calls) == 1
    # Never cached, never recorded in history or the linkage index.
    assert db.get_cached_carrier(dot, ttl_seconds=3600, allow_stale=True) is None
    assert resp.history.status != "ok"


def test_fallback_scores_mcs150_on_the_390_19_schedule() -> None:
    fmcsa, _ = _fmcsa(Upstream())
    r1 = asyncio.run(fmcsa.get_carrier("1000004"))  # April, even years; last filed 2022-04-30
    assert "OVERDUE_MCS150" in {f.code for f in r1.risk.factors}
    r2 = asyncio.run(fmcsa.get_carrier("3101987"))  # July, even years; filed 2024-05-06
    assert r2.carrier.mcs150_date == "2024-05-06"


def test_census_is_paused_after_429_and_answers_are_memoised() -> None:
    upstream = Upstream()
    fmcsa, _ = _fmcsa(upstream)

    async def run() -> None:
        await fmcsa.get_carrier("1000004")
        await fmcsa.get_carrier("3101987")
        await fmcsa.get_carrier("1000004")

    asyncio.run(run())
    # The 429 paused az4n-8mr2: the later lookups did not call it at all.
    assert len(upstream.census_calls) == 1
    # The repeat lookup of 1000004 came from the in-memory memo.
    assert len(upstream.sms_calls) == 2


def test_short_retry_after_is_waited_out_once_then_succeeds() -> None:
    upstream = Upstream(census_headers={"Retry-After": "1"}, census_rows={"2555": CENSUS_2555})

    def flip(request: httpx.Request) -> httpx.Response:
        resp = upstream(request)
        if "az4n-8mr2" in request.url.path:
            upstream.census_status = 200
        return resp

    settings = Settings(database_path=":memory:", fmcsa_max_retries=3)
    db = Database(":memory:")
    fmcsa = FMCSAClient(settings, db, http_client=httpx.AsyncClient(transport=httpx.MockTransport(flip)))
    started = time.monotonic()
    resp = asyncio.run(fmcsa.get_carrier("2555"))
    assert 0.9 <= time.monotonic() - started < 3
    assert len(upstream.census_calls) == 2
    assert resp.datasets.census == "ok" and "kjg3-diqy" not in resp.source
    assert db.get_cached_carrier("2555", ttl_seconds=3600) is not None
    assert fmcsa._census_pause.streak == 0  # the success cleared the pause


def test_long_retry_after_is_not_waited_inside_the_request() -> None:
    upstream = Upstream(census_headers={"Retry-After": "120"})
    fmcsa, _ = _fmcsa(upstream)
    started = time.monotonic()
    resp = asyncio.run(fmcsa.get_carrier("1000004"))
    assert time.monotonic() - started < 1.0
    assert len(upstream.census_calls) == 1
    assert "kjg3-diqy" in resp.source
    assert fmcsa._census_pause.remaining() == pytest.approx(120, abs=2)


def test_census_answers_again_after_the_pause() -> None:
    upstream = Upstream(census_rows={"2555": CENSUS_2555})
    fmcsa, db = _fmcsa(upstream)

    async def run() -> None:
        with pytest.raises(FMCSACensusUnavailableError):
            await fmcsa.get_carrier("2555")  # 429, and 2555 is not in the mocked SMS rows
        upstream.census_status = 200
        fmcsa._census_pause.blocked_until = 0.0  # the pause has run out
        resp = await fmcsa.get_carrier("2555")
        assert resp.datasets.census == "ok"
        assert "OVERDUE_MCS150" not in {f.code for f in resp.risk.factors}

    asyncio.run(run())
    assert db.get_cached_carrier("2555", ttl_seconds=3600) is not None


def test_stale_cache_is_preferred_over_the_fallback() -> None:
    upstream = Upstream(census_status=200, census_rows={"1000004": dict(CENSUS_2555, dot_number="1000004", legal_name="FULL RECORD LLC")})
    fmcsa, db = _fmcsa(upstream, cache_ttl_hours=0.0)

    async def run() -> None:
        await fmcsa.get_carrier("1000004")  # cached (TTL clamps to 60 s)
        with db.session() as conn:
            conn.execute("UPDATE carrier_cache SET fetched_at = fetched_at - 3600")
        upstream.census_status = 429
        resp = await fmcsa.get_carrier("1000004")
        assert resp.stale and resp.carrier.legal_name == "FULL RECORD LLC"

    asyncio.run(run())
    assert upstream.sms_calls == []


# --------------------------------------------------------------------------- no source


def test_api_says_clearly_when_the_carrier_is_not_in_the_fallback() -> None:
    upstream = Upstream(census_headers={"Retry-After": "300"}, sms_rows={})
    client, _, _ = _app(upstream)
    resp = client.get("/api/v1/carrier/1000004")
    assert resp.status_code == 503
    assert int(resp.headers["Retry-After"]) >= 299
    detail = resp.json()["detail"]
    assert "USDOT 1000004" in detail
    assert "rate-limiting" in detail
    assert "monthly census of active carriers" in detail
    assert "about 5 minutes" in detail
    assert "HTTP 429" not in detail


def test_api_says_clearly_when_the_fallback_is_also_down() -> None:
    upstream = Upstream(sms_status=429)
    client, fmcsa, _ = _app(upstream)
    resp = client.get("/api/v1/carrier/3101987")
    assert resp.status_code == 503
    assert "Retry-After" in resp.headers
    detail = resp.json()["detail"]
    assert "backup census did not answer either" in detail
    assert "does not mean the carrier does not exist" in detail
    # The fallback is paused as well: a second lookup sends nothing upstream.
    before = (len(upstream.census_calls), len(upstream.sms_calls))
    assert client.get("/api/v1/carrier/3101987").status_code == 503
    assert (len(upstream.census_calls), len(upstream.sms_calls)) == before
    assert fmcsa._fallback_pause.remaining() > 0


def test_carrier_page_serves_fallback_and_clear_error() -> None:
    client, _, _ = _app(Upstream())
    page = client.get("/carrier/1000004")
    assert page.status_code == 200
    assert "RAY TRUCKING LLC" in page.text
    assert "kjg3-diqy" in page.text

    client2, _, _ = _app(Upstream(sms_rows={}))
    err = client2.get("/carrier/1000004")
    assert err.status_code == 503
    assert "Retry-After" in err.headers
    assert "monthly census of active carriers" in err.text


def test_api_lookup_for_both_outage_carriers() -> None:
    client, _, _ = _app(Upstream())
    for dot, name in (("1000004", "RAY TRUCKING LLC"), ("3101987", "EASTERN VIRGINIA NURSERY LLC")):
        resp = client.get(f"/api/v1/carrier/{dot}")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["carrier"]["legal_name"] == name
        assert body["datasets"]["census"] == "unavailable"
        assert body["risk"]["level"] != "LOW"


def test_search_during_pause_gives_a_clear_message() -> None:
    client, _, _ = _app(Upstream())
    assert client.get("/api/v1/carrier/1000004").status_code == 200  # opens the pause
    resp = client.get("/api/v1/search", params={"q": "RAY TRUCKING"})
    assert resp.status_code == 503
    assert "Retry-After" in resp.headers
    assert "rate-limiting" in resp.json()["detail"]


# --------------------------------------------------------------------------- batch


def test_batch_uses_the_fallback_and_never_reports_not_found() -> None:
    upstream = Upstream()
    fmcsa, db = _fmcsa(upstream)
    idents = [parse_identifier(d) for d in ("1000004", "3101987", "9999991")]
    results, not_found, _, _ = asyncio.run(fmcsa.screen_batch(idents))  # type: ignore[arg-type]
    by_dot = {r.carrier.dot_number: r for r in results}
    assert not_found == []
    assert by_dot["1000004"].carrier.legal_name == "RAY TRUCKING LLC"
    assert by_dot["3101987"].datasets.census == "unavailable"
    assert all(r.risk.level != "LOW" for r in results)
    # Not in the active-carrier census: not checked, never "not found".
    assert by_dot["9999991"].operating_status.code == "NOT_CHECKED"  # type: ignore[union-attr]
    # One IN-list query for the fallback, nothing cached.
    assert len(upstream.sms_calls) == 1
    for dot in ("1000004", "3101987"):
        assert db.get_cached_carrier(validate_dot_number(dot), ttl_seconds=3600, allow_stale=True) is None
