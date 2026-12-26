"""Regression tests for the 2026-12-26 outage: 503 on /search and on uncached USDOT lookups.

What production showed: az4n-8mr2 answered 429 to everyone, the portal answered 503 to more
than half of the other requests, name search had no fallback at all, the backup census was
tried only once, and crawlers (99.9% of lookups) turned every expired record into up to seven
FMCSA requests.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.crawlers import is_crawler
from app.db import Database, TokenBucketRateLimiter
from app.fmcsa import FMCSAClient, build_sms_search_params
from app.main import create_app
from tests.supplemental_mock import SUPPLEMENTAL_DATASET_IDS, supplemental_response
from tests.test_census_fallback import CENSUS_2555, SMS_1000004, SMS_3101987

APPLEBOT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)"
)
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:148.0) Gecko/20100101 Firefox/148.0"
CRAWLERS = [
    APPLEBOT,
    "Mozilla/5.0 (compatible; SERankingBacklinksBot/1.0; +https://seranking.com/backlinks-crawler)",
    "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
    "Mozilla/5.0 (compatible; MJ12bot/v2.0.2; http://mj12bot.com/)",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
    "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
    "facebookexternalhit/1.1",
]
PEOPLE = [
    BROWSER,
    "curl/8.18.0",
    "python-requests/2.32.3",
    "",
    None,
    "Mozilla/5.0 (Linux; Android 11; CUBOT_X50) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36",
    "Mozilla/5.0; compatible; ChatGPT-User/1.0; +https://openai.com/bot",
    "Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
]


class Portal:
    """data.transportation.gov during the outage: az4n-8mr2 is 429, kjg3-diqy fails in bursts."""

    def __init__(
        self,
        *,
        census_status: int = 429,
        sms_failures: list[int] | None = None,
        sms_down: bool = False,
        sms_rows: list[dict[str, Any]] | None = None,
        supplemental: dict[str, Any] | None = None,
        supplemental_failures: int = 0,
    ) -> None:
        self.census_status = census_status
        self.sms_failures = list(sms_failures or [])
        self.sms_down = sms_down
        self.sms_rows = [SMS_1000004, SMS_3101987] if sms_rows is None else sms_rows
        self.supplemental = supplemental or {}
        self.supplemental_failures = supplemental_failures
        self.calls: list[tuple[str, dict[str, str]]] = []

    def count(self, dataset: str) -> int:
        return sum(1 for path, _ in self.calls if dataset in path)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, params = request.url.path, dict(request.url.params)
        self.calls.append((path, params))
        if any(ds in path for ds in SUPPLEMENTAL_DATASET_IDS):
            if self.supplemental_failures > 0:
                self.supplemental_failures -= 1
                return httpx.Response(503, json={"errorCode": "service-unavailable"})
            if "docket_number in" in params.get("$where", ""):
                table = self.supplemental.get("dockets", {})
                return httpx.Response(
                    200, json=[r for d, rows in table.items() if f"'{d}'" in params["$where"] for r in rows]
                )
            return supplemental_response(request, self.supplemental)
        if "kjg3-diqy" in path:
            if self.sms_down:
                return httpx.Response(503, json={"errorCode": "service-unavailable"})
            if self.sms_failures:
                return httpx.Response(self.sms_failures.pop(0), json={"errorCode": "burst"})
            return httpx.Response(200, json=self._sms(params))
        assert "az4n-8mr2" in path, path
        if self.census_status != 200:
            return httpx.Response(self.census_status, json={"errorCode": "too-many-requests"})
        return httpx.Response(200, json=[CENSUS_2555] if params.get("dot_number") == "2555" else [])

    def _sms(self, params: dict[str, str]) -> list[dict[str, Any]]:
        if "dot_number" in params:
            return [r for r in self.sms_rows if r["dot_number"] == params["dot_number"]]
        if "$q" in params:
            words = params["$q"].upper().split()
            return [r for r in self.sms_rows if all(w in r["legal_name"] for w in words)]
        where = params["$where"]
        assert "status_code" not in where + params.get("$order", "")  # kjg3-diqy has no such column
        prefix = where.split("'")[1]
        return [
            r for r in self.sms_rows
            if r["legal_name"].startswith(prefix) or r.get("dba_name", "").startswith(prefix)
        ]


def _site(portal: Portal, **overrides: Any) -> tuple[TestClient, Database]:
    settings = Settings(
        database_path=":memory:", rate_limit_api_rpm=1000, rate_limit_batch_rpm=1000,
        **{"census_fallback_retry_seconds": 0.0, **overrides},
    )
    db = Database(":memory:")
    fmcsa = FMCSAClient(
        settings, db, http_client=httpx.AsyncClient(transport=httpx.MockTransport(portal))
    )
    app = create_app(settings=settings, db=db, fmcsa_client=fmcsa, rate_limiter=TokenBucketRateLimiter())
    return TestClient(app, headers={"User-Agent": BROWSER}, follow_redirects=False), db


def _save(db: Database, raw: dict[str, Any], *, age_hours: float = 72.0) -> None:
    db.upsert_carrier_cache(
        dot_number=raw["dot_number"], raw_record=raw, legal_name=raw["legal_name"],
        dba_name=raw.get("dba_name", ""), phy_state=raw["phy_state"], status_code="A",
        risk_score=0, risk_level="LOW", fetched_at=time.time() - age_hours * 3600,
    )


# --------------------------------------------------------------------------- name search


@pytest.mark.parametrize("query", ["RAY TRUCKING", "eastern virginia", "Crookhorn", "NURSERY LLC"])
def test_search_answers_from_the_backup_census_while_the_census_is_429(query: str) -> None:
    client, db = _site(Portal())
    page = client.get("/search", params={"q": query})
    assert page.status_code == 200, page.text
    assert "data-source-note" in page.text and "monthly census of active carriers" in page.text
    body = client.get("/api/v1/search", params={"q": query}).json()
    assert body["count"] == 1
    assert "kjg3-diqy" in body["source_note"]
    row = body["results"][0]
    assert row["source"] == "kjg3-diqy" and row["risk_level"] != "LOW"
    # A partial record is never saved.
    assert db.get_cached_carrier(row["dot_number"], ttl_seconds=1, allow_stale=True) is None


def test_search_survives_a_burst_of_503s_from_the_backup_census() -> None:
    portal = Portal(sms_failures=[503, 503, 500, 503])
    client, _ = _site(portal)
    assert client.get("/search", params={"q": "RAY TRUCKING"}).status_code == 200
    assert portal.count("kjg3-diqy") == 5


def test_search_uses_saved_records_when_both_censuses_are_down() -> None:
    client, db = _site(Portal(sms_down=True))
    _save(db, CENSUS_2555)
    body = client.get("/api/v1/search", params={"q": "automatic equip"}).json()
    assert [r["dot_number"] for r in body["results"]] == ["2555"]
    assert body["results"][0]["source"] == "saved" and "saved earlier" in body["source_note"]
    # LIKE wildcards and other states do not match.
    assert db.search_saved_carriers("AUTOMATIC%MANU") == []
    assert db.search_saved_carriers("AUTOMATIC", state="TX") == []


def test_search_never_reports_no_match_when_the_census_was_not_checked() -> None:
    client, _ = _site(Portal())
    resp = client.get("/api/v1/search", params={"q": "NO SUCH CARRIER"})
    assert resp.status_code == 503 and "Retry-After" in resp.headers
    assert "inactive carrier would not be listed" in resp.json()["detail"]


def test_healthy_search_has_no_source_note() -> None:
    client, _ = _site(Portal(census_status=200))
    body = client.get("/api/v1/search", params={"q": "2555"}).json()
    assert body["count"] == 1 and body["source_note"] is None and body["results"][0]["source"] is None


def test_backup_search_query_uses_only_columns_the_backup_census_has() -> None:
    for mode in ("prefix", "fulltext"):
        params = build_sms_search_params("O'NEIL", "TX", 5, mode=mode)
        assert "status_code" not in " ".join(params.values())
        assert params["$order"].endswith("dot_number::number")
    assert "O''NEIL" in build_sms_search_params("O'NEIL")["$where"]


# --------------------------------------------------------------------------- identifiers


@pytest.mark.parametrize("path", ["/carrier/1000004", "/api/v1/carrier/1000004"])
def test_uncached_lookup_survives_a_burst_of_503s(path: str) -> None:
    portal = Portal(sms_failures=[503, 503, 503])
    client, _ = _site(portal)
    resp = client.get(path)
    assert resp.status_code == 200 and "RAY TRUCKING LLC" in resp.text
    assert portal.count("az4n-8mr2") == 1  # the 429 is still not hammered


def test_fallback_retries_stop_at_the_deadline() -> None:
    client, _ = _site(
        Portal(sms_down=True), census_fallback_retry_seconds=0.2, census_fallback_deadline_seconds=0.7
    )
    started = time.monotonic()
    assert client.get("/api/v1/carrier/1000004").status_code == 503
    assert time.monotonic() - started < 2.5


def test_usdot_and_docket_searches_answer_while_the_census_is_429() -> None:
    authority = [
        {"docket_number": "MC424836", "usdot_number": "3101987", "op_auth_status": "Inactive"},
        {"docket_number": "MC424836", "usdot_number": "1000004", "op_auth_status": "Active"},
    ]
    client, _ = _site(Portal(supplemental={"dockets": {"MC424836": authority}}))
    body = client.get("/api/v1/search", params={"q": "1000004"}).json()
    assert body["results"][0]["matched_on"] == "USDOT 1000004"
    # Active authority first, like the census ranking.
    body = client.get("/api/v1/search", params={"q": "MC-424836"}).json()
    assert [r["dot_number"] for r in body["results"]] == ["1000004", "3101987"]
    assert client.get("/carrier/MC-424836").headers["location"] == "/carrier/1000004"
    # Not in the authority file is "not checked", never "not found".
    assert client.get("/api/v1/carrier/MC-999").status_code == 503


def test_state_filter_does_not_call_a_backup_usdot_missing() -> None:
    authority = [{"docket_number": "MC1000004", "usdot_number": "3101987", "op_auth_status": "Active"}]
    client, _ = _site(Portal(supplemental={"dockets": {"MC1000004": authority}}))
    body = client.get("/api/v1/search", params={"q": "1000004", "state": "VA"}).json()
    assert [r["dot_number"] for r in body["results"]] == ["3101987"]
    assert "registered outside VA" in body["match_note"] and body["did_you_mean"] is None


def test_supplemental_check_is_retried_after_a_503() -> None:
    client, _ = _site(Portal(supplemental_failures=7))
    body = client.get("/api/v1/carrier/1000004").json()
    assert body["missing_checks"] == ["census"]


# --------------------------------------------------------------------------- crawlers


@pytest.mark.parametrize("agent", CRAWLERS)
def test_crawlers_are_recognised(agent: str) -> None:
    assert is_crawler(agent)


@pytest.mark.parametrize("agent", PEOPLE)
def test_people_api_clients_and_assistants_are_not_crawlers(agent: str | None) -> None:
    assert not is_crawler(agent)


@pytest.mark.parametrize("census_status", [200, 429])
def test_crawler_never_causes_an_upstream_request(census_status: int) -> None:
    portal = Portal(census_status=census_status)
    client, db = _site(portal)
    _save(db, CENSUS_2555)
    bot = {"User-Agent": APPLEBOT}

    # Saved record, long expired: served as it is, labelled stale.
    page = client.get("/carrier/2555", headers=bot)
    assert page.status_code == 200 and "Stale fallback" in page.text
    body = client.get("/api/v1/carrier/2555", headers=bot).json()
    assert body["cached"] and body["stale"]
    assert client.get("/api/v1/search", params={"q": "2555"}, headers=bot).json()["count"] == 1

    # Nothing saved: a clear 503 with Retry-After, on every route that reaches FMCSA.
    for path in (
        "/carrier/1000004", "/carrier/MC-133655", "/search?q=RAY+TRUCKING", "/search?q=MC-133655",
        "/api/v1/carrier/1000004", "/api/v1/carrier/MC-133655", "/api/v1/search?q=RAY+TRUCKING",
        "/api/v1/search?q=1000004",
    ):
        resp = client.get(path, headers=bot)
        assert resp.status_code == 503, path
        assert "saved records only" in resp.text, path
    assert client.get("/api/v1/carrier/1000004", headers=bot).headers["Retry-After"] == "86400"
    assert client.post("/api/v1/batch", json={"dot_numbers": ["2555"]}, headers=bot).status_code == 503
    assert client.post("/batch", data={"dot_numbers": "2555"}, headers=bot).status_code == 503
    assert portal.calls == []
    # Serving a crawler leaves the saved record as it was.
    saved = db.get_cached_carrier("2555", ttl_seconds=1, allow_stale=True)
    assert saved is not None and saved.supplemental is None

    # The same expired record is still refreshed for a person.
    assert client.get("/carrier/2555").status_code == 200
    assert portal.count("az4n-8mr2") == 1


def test_crawler_reuses_a_saved_search() -> None:
    portal = Portal()
    client, db = _site(portal)
    db.upsert_search_cache("AUTOMATIC||20", [CENSUS_2555])
    resp = client.get("/search", params={"q": "automatic"}, headers={"User-Agent": APPLEBOT})
    assert resp.status_code == 200 and "AUTOMATIC EQUIPMENT" in resp.text
    assert portal.calls == []


def test_robots_keeps_crawlers_out_of_search_and_the_api() -> None:
    client, _ = _site(Portal())
    groups = client.get("/robots.txt").text.split("\n\n")
    everyone = groups[0].splitlines()
    assert everyone[0] == "User-agent: *"
    assert {"Allow: /", "Disallow: /search", "Disallow: /api/"} <= set(everyone)
    # llms.txt points assistants at the API, so they keep it.
    assistants = groups[1].splitlines()
    assert "User-agent: Claude-User" in assistants and "Disallow: /api/" not in assistants
    assert "Disallow: /search" in assistants


def test_new_markup_keeps_the_strict_csp() -> None:
    client, _ = _site(Portal())
    page = client.get("/search", params={"q": "RAY TRUCKING"})
    assert "'unsafe-inline'" not in page.headers["Content-Security-Policy"]
    assert "style=" not in page.text and "onclick=" not in page.text
