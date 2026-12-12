"""T-004: hashed API keys, per-key limits, the 500-carrier batch and the purchase link."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import io
import re
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from app import api_keys as api_keys_module
from app.api_keys import RAW_KEY_RE, ApiKeyError, ApiKeyStore
from app.config import Settings, get_settings
from app.db import Database
from app.fmcsa import FMCSAClient
from app.main import create_app
from tests.supplemental_mock import SUPPLEMENTAL_DATASET_IDS, supplemental_response
from tests.test_app import SAMPLE_SCHNEIDER, _make_clean_active_record
from tests.test_positioning_honesty import BANNED_OVERCLAIMS, BANNED_WRAPPER_PHRASES, _visible_text

PEPPER = "unit-test-pepper-0123456789"
BUY_URL = "https://pay.example.com/carriershield-pro?plan=pro&src=site"


def make_app(
    records: dict[str, dict[str, Any]] | None = None, *, delay: float = 0.0, **overrides: Any
) -> tuple[TestClient, Any, dict[str, Any]]:
    store = records if records is not None else {"264184": SAMPLE_SCHNEIDER}
    seen: dict[str, Any] = {"census_lists": []}

    async def handler(request: httpx.Request) -> httpx.Response:
        if delay:
            await asyncio.sleep(delay)
        if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
            return supplemental_response(request, {})
        qs = parse_qs(urlparse(str(request.url)).query)
        if "dot_number" in qs:
            rec = store.get(qs["dot_number"][0])
            return httpx.Response(200, json=[rec] if rec else [])
        where = qs.get("$where", [""])[0]
        if where.startswith("dot_number in ("):
            dots = where[len("dot_number in ("): -1].split(",")
            seen["census_lists"].append(dots)
            return httpx.Response(200, json=[store[d] for d in dots if d in store])
        if "docket1prefix" in where:
            return httpx.Response(
                200, json=[r for r in store.values() if f"'{r.get('docket1')}'" in where]
            )
        return httpx.Response(200, json=[])

    settings = Settings(
        **{
            "database_path": ":memory:",
            "fmcsa_max_retries": 1,
            "api_key_pepper": PEPPER,
            **overrides,
        }
    )
    db = Database(":memory:")
    client = FMCSAClient(
        settings, db, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )
    app = create_app(settings=settings, db=db, fmcsa_client=client)
    return TestClient(app), app, seen


def issue(app: Any, **kwargs: Any) -> tuple[dict[str, str], str]:
    issued = app.state.api_keys.issue(**kwargs)
    return {"X-API-Key": issued.raw_key}, issued.key_id


# ------------------------------------------------------------------------------- storage


def test_only_a_salted_peppered_hash_is_stored() -> None:
    db = Database(":memory:")
    store = ApiKeyStore(db, PEPPER)
    one, two = store.issue(label="One", alert_email="Ops@Acme.example"), store.issue(label="Two")
    secret = RAW_KEY_RE.fullmatch(one.raw_key).group(2)
    with db.session() as conn:
        dump = "\n".join(conn.iterdump())
        rows = {r["key_id"]: r for r in conn.execute("SELECT * FROM api_keys")}
    assert secret not in dump and one.raw_key not in dump
    assert one.webhook_secret not in dump and PEPPER not in dump
    # Not an unsalted or unpeppered digest either.
    salt = rows[one.key_id]["salt"]
    for guess in (secret, one.raw_key, f"{salt}:{secret}", f"{salt}{secret}"):
        assert hashlib.sha256(guess.encode()).hexdigest() not in dump
    assert rows[one.key_id]["salt"] != rows[two.key_id]["salt"]
    assert one.record.alert_email == "ops@acme.example"
    assert secret not in repr(store.list())


def test_verify_accepts_only_the_exact_active_key() -> None:
    db = Database(":memory:")
    store = ApiKeyStore(db, PEPPER)
    issued, other = store.issue(), store.issue()
    assert store.verify(issued.raw_key).key_id == issued.key_id
    flipped = issued.raw_key[:-2] + ("AA" if issued.raw_key[-2:] != "AA" else "BB")
    swapped = f"csk_{other.key_id}_{RAW_KEY_RE.fullmatch(issued.raw_key).group(2)}"
    for bad in (None, "", "csk_", "nonsense", flipped, swapped, issued.raw_key + "x", "csk_é" * 9,
                issued.raw_key.upper(), "x" * 100_000):
        assert store.verify(bad) is None
    assert ApiKeyStore(db, "another-pepper-of-enough-length").verify(issued.raw_key) is None
    assert ApiKeyStore(db, "").verify(issued.raw_key) is None
    assert store.revoke(issued.key_id) and not store.revoke(issued.key_id)
    assert store.verify(issued.raw_key) is None
    assert store.verify(other.raw_key) is not None


def test_every_verification_is_a_constant_time_compare(monkeypatch: pytest.MonkeyPatch) -> None:
    store = ApiKeyStore(Database(":memory:"), PEPPER)
    known = store.issue().raw_key
    unknown = "csk_" + "0" * 12 + "_" + "A" * 43
    calls: list[tuple[str, str]] = []
    real = api_keys_module.hmac.compare_digest
    monkeypatch.setattr(
        api_keys_module.hmac, "compare_digest", lambda a, b: calls.append((a, b)) or real(a, b)
    )
    store.verify(known), store.verify(unknown), store.verify("garbage")
    assert len(calls) == 3 and all(len(a) == len(b) == 64 for a, b in calls)


def test_issue_needs_a_real_pepper_and_a_valid_email() -> None:
    for pepper in ("", "short"):
        with pytest.raises(ApiKeyError):
            ApiKeyStore(Database(":memory:"), pepper).issue()
    for email in ("nope", "a@b", "x@y.com\nBcc: z@y.com", "a b@y.com"):
        with pytest.raises(ApiKeyError):
            ApiKeyStore(Database(":memory:"), PEPPER).issue(alert_email=email)


def test_cli_shows_the_raw_key_once(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # no local .env
    path = str(tmp_path / "keys.db")

    def run(*argv: str) -> tuple[int, str]:
        out = io.StringIO()
        return api_keys_module.main(["--db-path", path, *argv], out=out), out.getvalue()

    monkeypatch.delenv("API_KEY_PEPPER", raising=False)
    assert run("issue")[0] == 2
    monkeypatch.setenv("API_KEY_PEPPER", PEPPER)
    try:
        code, text = run("issue", "--label", "Acme", "--email", "ops@acme.example")
        raw = re.search(r"csk_\S+", text).group(0)
        key_id = RAW_KEY_RE.fullmatch(raw).group(1)
        assert code == 0
        code, listing = run("list")
        assert code == 0 and key_id in listing and "Acme" in listing
        assert raw not in listing and "acme.example" not in listing
        assert run("webhook-secret", key_id)[1].strip() in text
        assert run("set-email", key_id, "bad")[0] == 2
        assert run("revoke", key_id) == (0, "Revoked.\n")
        assert run("revoke", "0" * 12)[0] == 1
        assert run("revoke", "../x")[0] == 2
    finally:
        get_settings.cache_clear()


# ------------------------------------------------------------------------ authentication


def test_bad_revoked_and_disabled_keys_are_401_not_free_tier() -> None:
    client, app, _ = make_app()
    headers, key_id = issue(app)
    assert client.get("/api/v1/carrier/264184", headers=headers).status_code == 200
    assert client.get("/api/v1/carrier/264184").status_code == 200  # free tier untouched
    for path in ("/api/v1/carrier/264184", "/api/v1/search?q=schneider", "/api/v1/account"):
        assert client.get(path, headers={"X-API-Key": "csk_wrong"}).status_code == 401
    app.state.api_keys.revoke(key_id)
    assert client.get("/api/v1/carrier/264184", headers=headers).status_code == 401

    off, off_app, _ = make_app(api_key_pepper="")
    assert off.get("/api/v1/carrier/264184", headers=headers).status_code == 401
    assert "watchlist" not in off.get("/openapi.json").text
    assert "/api/v1/watchlist" in client.get("/openapi.json").json()["paths"]


def test_key_guessing_is_rate_limited_per_ip() -> None:
    client, _, _ = make_app(rate_limit_api_rpm=3)
    codes = [
        client.get("/api/v1/account", headers={"X-API-Key": f"csk_{n}"}).status_code
        for n in range(5)
    ]
    assert codes == [401, 401, 401, 429, 429]


def test_key_holders_get_their_own_higher_limits() -> None:
    client, app, _ = make_app(
        rate_limit_api_rpm=2, rate_limit_pro_api_rpm=5,
        rate_limit_batch_rpm=1, rate_limit_pro_batch_rpm=3,
    )
    first, _ = issue(app)
    second, _ = issue(app)

    def carrier(headers: dict[str, str] | None) -> list[int]:
        return [client.get("/api/v1/carrier/264184", headers=headers).status_code for _ in range(6)]

    def batch(headers: dict[str, str] | None) -> list[int]:
        body = {"dot_numbers": ["264184"]}
        return [client.post("/api/v1/batch", json=body, headers=headers).status_code for _ in range(4)]

    assert carrier(None) == [200] * 2 + [429] * 4
    # Same IP, already exhausted: keys have buckets of their own, one per key.
    assert carrier(first) == [200] * 5 + [429]
    assert carrier(second) == [200] * 5 + [429]
    assert batch(None) == [200] + [429] * 3
    assert batch(first) == [200] * 3 + [429]


def test_default_limits_favour_key_holders() -> None:
    s = Settings()
    assert s.rate_limit_pro_api_rpm > s.rate_limit_api_rpm
    assert s.rate_limit_pro_batch_rpm > s.rate_limit_batch_rpm
    assert s.pro_batch_max_carriers == 500


# ------------------------------------------------------------------------ 500-carrier batch


def _fleet(n: int) -> dict[str, dict[str, Any]]:
    return {
        str(d): _make_clean_active_record(dot_number=str(d), legal_name=f"FLEET {d} INC")
        for d in range(1_000_001, 1_000_001 + n)
    }


def test_500_carrier_batch_needs_a_key() -> None:
    records = _fleet(499)  # one of the 500 is not on file
    client, app, seen = make_app(records)
    headers, _ = issue(app)
    dots = list(records) + ["999999999"]

    free = client.post("/api/v1/batch", json={"dot_numbers": dots})
    assert free.status_code == 422 and "limited to 20" in free.json()["detail"]
    assert client.post("/api/v1/batch", json={"dot_numbers": dots[:21]}).status_code == 422
    assert seen["census_lists"] == []

    resp = client.post("/api/v1/batch", json={"dot_numbers": dots}, headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["requested"] == 500 and body["found"] == 499
    assert body["not_found"] == ["999999999"]
    assert [r["carrier"]["dot_number"] for r in body["results"]] == list(records)  # input order
    assert body["screening_complete"] == 499 and body["screening_incomplete"] == 0
    # Never more than 20 carriers in one upstream census query, none asked twice.
    asked = [d for chunk in seen["census_lists"] for d in chunk]
    assert max(map(len, seen["census_lists"])) == 20 and sorted(asked) == sorted(dots)

    over = client.post("/api/v1/batch", json={"text": "\n".join(dots + ["77"])}, headers=headers)
    assert over.status_code == 422 and "limited to 500" in over.json()["detail"]
    assert "Free" not in over.json()["detail"]


def test_large_batch_links_rows_across_chunks_in_both_directions() -> None:
    records = _fleet(45)
    first, last = list(records)[0], list(records)[-1]
    for dot in (first, last):
        records[dot]["phone"] = "3125550142".replace("555", "867")
    client, app, _ = make_app(records)
    headers, _ = issue(app)
    rows = client.post(
        "/api/v1/batch", json={"dot_numbers": list(records)}, headers=headers
    ).json()["results"]
    links = {
        r["carrier"]["dot_number"]: [x["linked_dot"] for x in r["linkage"]["links"]] for r in rows
    }
    assert links[first] == [last] and links[last] == [first]


def test_large_batch_merges_a_docket_and_its_usdot_across_chunks() -> None:
    records = {"264184": SAMPLE_SCHNEIDER, **_fleet(40)}
    client, app, _ = make_app(records)
    headers, _ = issue(app)
    body = client.post(
        "/api/v1/batch", json={"dot_numbers": [*records, "MC-133655"]}, headers=headers
    ).json()
    dots = [r["carrier"]["dot_number"] for r in body["results"]]
    assert dots == list(records) and body["resolved_dockets"] == {"MC-133655": "264184"}


def test_large_batch_past_its_budget_reports_rows_as_not_checked() -> None:
    records = _fleet(100)
    client, app, _ = make_app(
        records, delay=0.3, pro_batch_deadline_seconds=1.0, pro_batch_chunk_concurrency=1
    )
    headers, _ = issue(app)
    started = time.monotonic()
    body = client.post("/api/v1/batch", json={"dot_numbers": list(records)}, headers=headers).json()
    assert time.monotonic() - started < 4
    assert len(body["results"]) == 100 and body["not_found"] == []  # late is not "not found"
    assert body["screening_incomplete"] >= 60
    last = body["results"][-1]
    assert last["carrier"]["dot_number"] == list(records)[-1]
    assert last["datasets"]["census"] == "unavailable" and last["risk"]["level"] == "INCOMPLETE"


def test_one_large_batch_per_key_at_a_time() -> None:
    records = _fleet(25)
    _, app, _ = make_app(records, delay=0.2)
    (first, _), (second, _) = issue(app), issue(app)

    async def go() -> list[int]:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as http:
            def post(headers: dict[str, str], n: int) -> Any:
                return http.post("/api/v1/batch", json={"dot_numbers": list(records)[:n]}, headers=headers)

            running = asyncio.create_task(post(first, 25))
            await asyncio.sleep(0.05)
            others = await asyncio.gather(post(first, 25), post(first, 20), post(second, 25))
            done = await running
            again = await post(first, 25)
        return [done.status_code, *(r.status_code for r in others), again.status_code]

    assert asyncio.run(go()) == [200, 429, 200, 200, 200]


def test_larger_body_is_allowed_only_for_keyed_batches() -> None:
    client, app, _ = make_app()
    headers, _ = issue(app)
    # 100 KB of pasted rows for two carriers.
    text = "dot_number,notes\n" + "\n".join(f"264184,{'n' * 90}" for _ in range(1000))
    assert client.post("/api/v1/batch", json={"text": text}).status_code == 413
    assert client.post("/api/v1/batch", json={"text": text}, headers=headers).status_code == 200
    assert client.post("/api/v1/leads", json={"x": text}, headers=headers).status_code == 413
    assert client.post("/api/v1/batch", json={"text": text * 3}, headers=headers).status_code == 413


# --------------------------------------------------------------------------- purchase link


PAGES = ("/", "/carrier/264184", "/batch", "/privacy", "/terms", "/llms.txt")


@pytest.mark.parametrize(
    "overrides", [{}, {"pro_checkout_url": BUY_URL, "api_key_pepper": ""}], ids=["unset", "no-pepper"]
)
def test_without_url_or_pepper_pro_stays_a_waitlist(overrides: dict[str, str]) -> None:
    client, _, _ = make_app(**overrides)
    for path in PAGES:
        html = client.get(path).text
        assert BUY_URL not in html and "pay.example.com" not in html and "data-pro-buy" not in html
        assert "Get Pro" not in html
    home = client.get("/").text
    assert "Join the Pro waitlist" in home and "Pro · planned · waitlist" in home


def test_with_url_and_pepper_pro_is_live_and_nothing_still_says_planned() -> None:
    client, _, _ = make_app(pro_checkout_url=BUY_URL)
    pages = {p: client.get(p) for p in PAGES}
    home = pages["/"].text
    assert f'href="{BUY_URL.replace("&", "&amp;")}" rel="noopener noreferrer"' in home
    for path, resp in pages.items():
        raw = resp.text
        text = raw if path.endswith(".txt") else _visible_text(raw)
        for stale in ("planned", "not live yet", "not built", "nothing billed"):
            if path != "/privacy":  # describes how past waitlist entries are stored
                assert stale not in text.lower(), (path, stale)
        # The SLA was never built: it must not go on sale with the rest.
        assert "with an SLA" not in text
        for phrase in BANNED_WRAPPER_PHRASES + BANNED_OVERCLAIMS:
            assert phrase not in raw.lower(), (path, phrase)
        assert "nightly" not in text.lower() and "4.54" not in text
        assert "script-src 'self'" in resp.headers["content-security-policy"]
        assert " style=" not in raw and not re.search(r"<script(?![^>]*(src=|ld\+json))", raw)
    assert "There is no SLA." in pages["/llms.txt"].text
    lead = client.post("/api/v1/leads", json={"email": "ops@freightco.com"}).json()["message"]
    assert "planned" not in lead.lower()


def test_purchase_url_must_be_plain_https(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEY_PEPPER", PEPPER)
    for bad in ("", "http://pay.example.com/x", "javascript:alert(1)", "https://", 'https://x.com/"onx', "https://a b.com"):
        monkeypatch.setenv("PRO_CHECKOUT_URL", bad)
        assert Settings.from_env().pro_checkout_url == "" and not Settings.from_env().pro_live
    monkeypatch.setenv("PRO_CHECKOUT_URL", BUY_URL)
    assert Settings.from_env().pro_live


def test_secrets_stay_out_of_settings_repr_and_health() -> None:
    settings = Settings(api_key_pepper=PEPPER, resend_api_key="re_secret_value")
    assert PEPPER not in repr(settings) and "re_secret_value" not in repr(settings)
    client, _, _ = make_app(resend_api_key="re_secret_value")
    health = client.get("/api/v1/health").text
    assert PEPPER not in health and "re_secret_value" not in health
    assert dataclasses.is_dataclass(settings)
