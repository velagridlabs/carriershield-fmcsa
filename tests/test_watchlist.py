"""T-004: watchlist change detection and alert delivery, on simulated FMCSA changes.

Every HTTP call goes to a MockTransport and every DNS lookup to a fake resolver: nothing
here can reach Resend or a real webhook.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from app import watchlist_check
from app.alerts import (
    ResendSender,
    WebhookSender,
    WebhookURLError,
    is_public_address,
    validate_webhook_url,
)
from app.api_keys import ApiKeyStore, IssuedKey
from app.config import Settings, get_settings
from app.db import Database
from app.history import HistoryStore
from app.watchlist import WatchlistStore
from tests.supplemental_mock import SUPPLEMENTAL_DATASET_IDS, supplemental_response
from tests.test_app import _make_clean_active_record
from tests.test_supplemental import ins_row
from tests.test_pro_access import PEPPER, issue, make_app

HOOK = "https://hooks.acme.example/cs?token=hook-url-token"
EMAIL = "ops@acme.example"
PUBLIC_IP = "93.184.216.34"
DOT = "123456"


class World:
    """A watchlist deployment whose FMCSA data, webhook receiver and mail API are fakes."""

    def __init__(self, db: Database | None = None) -> None:
        self.db = db or Database(":memory:")
        self.settings = Settings(
            database_path=":memory:", fmcsa_max_retries=1, api_key_pepper=PEPPER,
            resend_api_key="re_test_key",
        )
        self.records = {DOT: _make_clean_active_record(dot_number=DOT)}
        self.supplemental: dict[str, Any] = {}
        self.census_status = 200
        self.hook_status = self.mail_status = 200
        self.hooks: list[httpx.Request] = []
        self.mails: list[httpx.Request] = []
        self.resolved = [PUBLIC_IP]
        self.keys = ApiKeyStore(self.db, PEPPER)
        self.watch = WatchlistStore(self.db)

    def _fmcsa(self, request: httpx.Request) -> httpx.Response:
        if any(ds in request.url.path for ds in SUPPLEMENTAL_DATASET_IDS):
            return supplemental_response(request, self.supplemental)
        if self.census_status != 200:
            return httpx.Response(self.census_status, json={})
        where = parse_qs(urlparse(str(request.url)).query)["$where"][0]
        dots = where[len("dot_number in ("): -1].split(",")
        return httpx.Response(200, json=[self.records[d] for d in dots if d in self.records])

    def _alerts(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.resend.com":
            self.mails.append(request)
            return httpx.Response(self.mail_status, json={"id": "fake", "message": f"bad {EMAIL}"})
        self.hooks.append(request)
        headers = {"Location": "https://169.254.169.254/"} if self.hook_status in (301, 307) else {}
        return httpx.Response(self.hook_status, headers=headers)

    async def _resolve(self, host: str, port: int) -> list[str]:
        assert host == "hooks.acme.example"
        return self.resolved

    def key(self, *, webhook: bool = True, email: bool = True, dots: tuple[str, ...] = (DOT,)) -> IssuedKey:
        issued = self.keys.issue(alert_email=EMAIL if email else "")
        if webhook:
            self.keys.set_webhook_url(issued.key_id, HOOK)
        self.watch.add(issued.key_id, list(dots), limit=500)
        return issued

    def run(self, **kwargs: Any) -> watchlist_check.CheckStats:
        async def go() -> watchlist_check.CheckStats:
            async with (
                httpx.AsyncClient(transport=httpx.MockTransport(self._fmcsa)) as fmcsa,
                httpx.AsyncClient(transport=httpx.MockTransport(self._alerts)) as alerts,
            ):
                return await watchlist_check.run_check(
                    self.settings, self.db, fmcsa_http=fmcsa, alert_http=alerts,
                    resolver=self._resolve, pause_seconds=0, **kwargs,
                )
        time.sleep(0.002)  # observations are ordered by wall clock
        return asyncio.run(go())

    def sent_changes(self, n: int = -1) -> list[dict[str, Any]]:
        return json.loads(self.hooks[n].content)["changes"]

    def deliveries(self) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM watchlist_deliveries ORDER BY id")]


@pytest.fixture
def world() -> World:
    return World()


def _insured(*extra: dict[str, Any]) -> dict[str, Any]:
    return {"insurance": {DOT: [ins_row(DOT), *extra]}}


# ------------------------------------------------------------------------------ detection


def test_first_run_is_a_silent_baseline_and_no_change_means_no_alert(world: World) -> None:
    world.key()
    for _ in range(3):
        stats = world.run()
        assert stats.carriers == 1 and stats.failed == 0 and stats.delivered == 0
    assert world.hooks == [] and world.mails == [] and world.deliveries() == []


@pytest.mark.parametrize(
    ("census", "supplemental", "field", "direction"),
    [
        ({"status_code": "I"}, {}, "census.status_code", "adverse"),
        ({"mcs150_date": "20261201"}, {}, "census.mcs150_date", "improved"),
        ({"phone": "3128670142"}, {}, "contact.phone", "neutral"),
        ({"email_address": "new@elsewhere.com"}, {}, "contact.email", "neutral"),
        ({"phy_street": "9 OTHER RD"}, {}, "contact.phy_address", "neutral"),
        ({"safety_rating": "U"}, {}, "census.safety_rating", "adverse"),
        ({}, _insured(), "insurance.bipd_status", "improved"),
        (
            {},
            {"out_of_service": {DOT: [{"dot_number": DOT, "oos_date": "20261210",
                                       "oos_reason": "IMMINENT HAZARD", "status": "ACTIVE"}]}},
            "out_of_service.in_effect", "adverse",
        ),
        (
            {},
            {"authority": {DOT: [{"usdot_number": DOT, "docket_number": "MC1",
                                  "authority_type": "MOTOR CARRIER OF PROPERTY",
                                  "original_action_desc": "GRANTED", "disp_action_desc": "REVOKED",
                                  "authority_status": "Inactive", "op_auth_type": "COMMON",
                                  "op_auth_status": "Inactive"}]}},
            "authority.overall", None,
        ),
    ],
    ids=["status", "mcs150", "phone", "email", "address", "rating", "insurance", "oos", "authority"],
)
def test_each_kind_of_change_alerts_once(
    world: World, census: dict[str, str], supplemental: dict[str, Any], field: str, direction: str | None
) -> None:
    world.key()
    world.run()
    world.records[DOT].update(census)
    world.supplemental = supplemental
    stats = world.run()
    assert stats.delivered == 2 and stats.failed == 0
    change = next(c for c in world.sent_changes() if c["field"] == field)
    assert change["dot_number"] == DOT and change["old_value"] != change["new_value"]
    assert change["previous_observed_at"] and change["observed_at"]
    if direction:
        assert change["direction"] == direction
    world.run()
    assert len(world.hooks) == len(world.mails) == 1


def test_insurance_lapse_is_an_adverse_alert(world: World) -> None:
    world.supplemental = _insured()
    world.key()
    world.run()
    world.supplemental = {"insurance": {DOT: []}}
    world.run()
    by_field = {c["field"]: c for c in world.sent_changes()}
    assert by_field["insurance.bipd_status"]["direction"] == "adverse"
    assert by_field["insurance.bipd_status"]["old_value"] == "active"
    assert by_field["insurance.bipd_coverage_usd"]["new_value"] == "0"


def test_outage_and_fleet_size_are_not_alerts(world: World) -> None:
    world.supplemental = _insured()
    world.key()
    world.run()
    assert HistoryStore(world.db).summary(DOT).snapshot_count == 1
    world.supplemental = {"status": {ds: 503 for ds in SUPPLEMENTAL_DATASET_IDS}}
    world.records[DOT].update(power_units="6", total_drivers="7")
    world.run()
    assert world.hooks == [] and world.mails == []


def test_a_watch_ignores_changes_recorded_before_it_started(world: World) -> None:
    store = HistoryStore(world.db)
    store.observe(DOT, {"contact.phone": "1"}, time.time() - 100)
    store.observe(DOT, {"contact.phone": "2"}, time.time() - 50)
    issued = world.key()
    world.run(refresh_first=False)
    assert world.hooks == []
    store.observe(DOT, {"contact.phone": "3"}, time.time())
    world.run(refresh_first=False)
    assert [c["new_value"] for c in world.sent_changes()] == ["3"]
    # Removing and re-adding starts over.
    store.observe(DOT, {"contact.phone": "4"}, time.time() + 1)
    assert world.watch.remove(issued.key_id, DOT)
    world.watch.add(issued.key_id, [DOT], limit=5)
    world.run(refresh_first=False)
    assert len(world.hooks) == 1


def test_a_channel_switched_on_later_gets_no_backlog(world: World) -> None:
    issued = world.key(webhook=False)
    world.run()
    world.records[DOT]["phone"] = "3128670142"
    world.run()
    assert len(world.mails) == 1
    world.keys.set_webhook_url(issued.key_id, HOOK)
    world.run()
    assert world.hooks == []
    world.records[DOT]["phone"] = "3128670143"
    world.run()
    assert len(world.hooks) == 1 and len(world.mails) == 2


def test_keys_see_only_their_own_carriers_and_revoked_keys_nothing(world: World) -> None:
    world.records["222"] = _make_clean_active_record(dot_number="222", legal_name="OTHER CO")
    world.key(email=False)
    world.key(webhook=False, dots=("222",))
    revoked = world.key(email=False, dots=("222",))
    world.keys.revoke(revoked.key_id)
    assert world.watch.watched_dots() == ["222", DOT]
    world.run()
    for rec in world.records.values():
        rec["status_code"] = "I"
    world.run()
    assert {c["dot_number"] for c in world.sent_changes()} == {DOT} and len(world.hooks) == 1
    mail = json.loads(world.mails[0].content)
    assert "OTHER CO" in mail["text"] and DOT not in mail["text"]


# ------------------------------------------------------------------------------- delivery


def test_webhook_is_signed_over_the_exact_body(world: World) -> None:
    issued = world.key(email=False)
    world.run()
    world.records[DOT]["status_code"] = "I"
    world.run()
    req = world.hooks[0]
    stamp = req.headers["X-CarrierShield-Timestamp"]
    expected = hmac.new(
        issued.webhook_secret.encode(), f"{stamp}.".encode() + req.content, hashlib.sha256
    ).hexdigest()
    assert req.headers["X-CarrierShield-Signature"] == f"sha256={expected}"
    assert abs(time.time() - int(stamp)) < 10
    body = json.loads(req.content)
    assert body["type"] == "watchlist.changes"
    assert body["delivery_id"] == req.headers["X-CarrierShield-Delivery"]
    assert body["changes"][0]["carrier_url"].endswith(f"/carrier/{DOT}")
    # Connected to the checked address, with the original name for TLS and the Host header.
    assert req.url.host == PUBLIC_IP and req.headers["Host"] == "hooks.acme.example"
    assert req.extensions["sni_hostname"] == "hooks.acme.example"
    assert req.url.query == b"token=hook-url-token"


def test_a_failed_channel_retries_alone_with_the_same_delivery_id(world: World) -> None:
    world.key()
    world.run()
    world.records[DOT]["status_code"] = "I"
    world.hook_status = 500
    stats = world.run()
    assert (stats.delivered, stats.failed) == (1, 1) and len(world.mails) == 1
    world.hook_status = 204
    stats = world.run()
    assert (stats.delivered, stats.failed) == (1, 0)
    assert len(world.mails) == 1, "email must not repeat because the webhook failed"
    first, second = (json.loads(r.content) for r in world.hooks)
    assert first["changes"] == second["changes"] and first["delivery_id"] == second["delivery_id"]
    assert [d["status"] for d in world.deliveries() if d["channel"] == "webhook"] == ["failed", "delivered"]
    world.run()
    assert len(world.hooks) == 2


def test_resend_email_request(world: World) -> None:
    world.records[DOT]["legal_name"] = 'EVIL <img src=x onerror=alert(1)>\nBcc: x@y.com'
    world.key(webhook=False)
    world.run()
    world.records[DOT]["status_code"] = "I"
    world.run()
    req = world.mails[0]
    assert str(req.url) == "https://api.resend.com/emails" and req.method == "POST"
    assert req.headers["Authorization"] == "Bearer re_test_key"
    assert req.headers["Idempotency-Key"].startswith("cs-watch-")
    mail = json.loads(req.content)
    assert mail["from"] == "CarrierShield by VelaGrid <hello@velagridlabs.com>"
    assert mail["to"] == [EMAIL]
    assert mail["subject"] == "CarrierShield: 1 change on 1 watched carrier (1 adverse)"
    assert "USDOT status: Active → Inactive" in mail["text"]
    assert "<img" not in mail["html"] and "&lt;IMG" in mail["html"].upper().replace("&LT;", "&lt;")
    assert "\nBcc" not in mail["text"] and "\nBCC" not in mail["text"]
    assert "Reply to this email to stop." in mail["text"]


def test_email_failures_are_retried_and_never_log_the_address(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    world.key()
    world.run()
    world.records[DOT]["status_code"] = "I"
    world.mail_status, world.hook_status = 422, 503
    assert world.run().failed == 2
    stored = json.dumps(world.deliveries())
    logs = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith("httpx"))
    for secret in (EMAIL, "hook-url-token", "re_test_key", PEPPER):
        assert secret not in stored and secret not in logs
    key = world.mails[0].headers["Idempotency-Key"]
    world.mail_status = 200
    world.run()
    assert world.mails[1].headers["Idempotency-Key"] == key  # same content, same key


def test_sender_domain_and_key_are_required() -> None:
    async def go() -> None:
        def refuse(request: httpx.Request) -> httpx.Response:
            raise AssertionError("must not send")

        async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as http:
            for api_key, sender in (("", "hello@velagridlabs.com"), ("re_x", "ceo@other.com"),
                                    ("re_x", "x@evil-velagridlabs.com")):
                mail = ResendSender(http, api_key=api_key, from_email=sender)
                result = await mail.send(EMAIL, subject="s", text="t", html="h")
                assert not result.ok and result.http_status is None

    asyncio.run(go())


def test_long_backlog_is_delivered_in_pages_without_loss(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.key(email=False)
    store = HistoryStore(world.db)
    base = time.time()
    for n in range(7):
        store.observe(DOT, {"contact.phone": str(n)}, base + n)
    real = WatchlistStore.pending
    monkeypatch.setattr(WatchlistStore, "pending", lambda self, k, c: real(self, k, c, limit=4))
    world.run(refresh_first=False)
    assert json.loads(world.hooks[0].content)["more_pending"] is True
    world.run(refresh_first=False)
    assert json.loads(world.hooks[1].content)["more_pending"] is False
    values = [c["new_value"] for i in (0, 1) for c in world.sent_changes(i)]
    assert values == ["1", "2", "3", "4", "5", "6"]


def test_census_outage_still_delivers_recorded_changes(world: World) -> None:
    world.key(email=False)
    world.run()
    world.hook_status = 500
    world.records[DOT]["status_code"] = "I"
    world.run()
    world.hook_status, world.census_status = 200, 503
    stats = world.run()
    assert stats.refresh_failed and stats.delivered == 1


def test_dry_run_changes_nothing(world: World) -> None:
    world.key()
    world.run()
    world.hook_status = world.mail_status = 500
    world.records[DOT]["status_code"] = "I"
    world.run()
    before = (len(world.hooks), len(world.mails), world.deliveries())
    stats = world.run(dry_run=True)
    assert stats.delivered == stats.failed == 0
    assert (len(world.hooks), len(world.mails), world.deliveries()) == before


# ---------------------------------------------------------------------------- webhook SSRF


@pytest.mark.parametrize("url", [
    "", "http://hooks.acme.example/x", "ftp://hooks.acme.example", "https://localhost/x",
    "https://127.0.0.1/x", "https://[::1]/x", "https://169.254.169.254/latest", "https://10.0.0.5/",
    "https://2130706433/", "https://0x7f.1/", "https://intranet/x", "https://db.internal/x",
    "https://printer.local/", "https://user:pw@hooks.acme.example/", "https://hooks.acme.example/#f",
    "https://hooks.acme.example:99999/", "https://hooks.acme.example/a b", "https://hooks.acme.example/\r\nX: y",
    "https://hooks.acme.example@127.0.0.1/", "https://hooks.acme.example\\@evil.example/",
    "https://hooks.acme.example/" + "a" * 600, "https://xn--é.example/",
])
def test_webhook_urls_that_are_refused(url: str) -> None:
    with pytest.raises(WebhookURLError):
        validate_webhook_url(url)


def test_public_address_check() -> None:
    assert is_public_address(PUBLIC_IP) and is_public_address("2606:4700::1111")
    for bad in ("127.0.0.1", "10.1.2.3", "172.18.0.2", "192.168.1.1", "169.254.169.254", "0.0.0.0",
                "100.64.0.1", "224.0.0.1", "::1", "fe80::1%eth0", "fd00::1", "::ffff:10.0.0.1",
                "64:ff9b::a00:1", "2002:a00:1::", "junk"):
        assert not is_public_address(bad), bad


@pytest.mark.parametrize("addresses", [["10.0.0.5"], [PUBLIC_IP, "127.0.0.1"], []])
def test_nothing_is_sent_to_a_host_that_resolves_inside(world: World, addresses: list[str]) -> None:
    world.key(email=False)
    world.run()
    world.records[DOT]["status_code"] = "I"
    world.resolved = addresses
    assert world.run().failed == 1 and world.hooks == []


def test_redirects_are_not_followed(world: World) -> None:
    world.key(email=False)
    world.run()
    world.records[DOT]["status_code"] = "I"
    world.hook_status = 307
    assert world.run().failed == 1 and len(world.hooks) == 1


def test_slow_receiver_times_out() -> None:
    async def go() -> None:
        async def slow(request: httpx.Request) -> httpx.Response:
            await asyncio.sleep(5)
            return httpx.Response(200)

        async def resolve(host: str, port: int) -> list[str]:
            return [PUBLIC_IP]

        async with httpx.AsyncClient(transport=httpx.MockTransport(slow)) as http:
            sender = WebhookSender(http, resolver=resolve, timeout_seconds=0.05)
            result = await sender.send(HOOK, "s", {}, delivery_id="d")
            assert not result.ok and result.error == "timeout"

    asyncio.run(go())


# ------------------------------------------------------------------------------------ API


def test_watchlist_api_round_trip() -> None:
    client, app, _ = make_app()
    headers, _ = issue(app, label="Acme", alert_email=EMAIL)
    other, _ = issue(app)
    for method, path in (("GET", "/api/v1/watchlist"), ("GET", "/api/v1/account"),
                         ("DELETE", "/api/v1/watchlist/1"), ("POST", "/api/v1/watchlist"),
                         ("PUT", "/api/v1/account/webhook")):
        resp = client.request(method, path, json={"dot_numbers": ["1"], "url": None} if method != "GET" else None)
        assert resp.status_code == 401, path

    body = client.post(
        "/api/v1/watchlist", headers=headers,
        json={"dot_numbers": ["MC-133655", "USDOT# 239039", 264184, "MC-999", "??"]},
    ).json()
    assert body["added"] == ["264184", "239039"] and body["resolved_dockets"] == {"MC-133655": "264184"}
    assert body["not_found"] == ["MC-999"] and body["invalid"] == ["??"] and body["count"] == 2
    again = client.post("/api/v1/watchlist", headers=headers, json={"dot_numbers": ["264184"]}).json()
    assert again["added"] == [] and again["already_watched"] == ["264184"]

    listed = client.get("/api/v1/watchlist", headers=headers)
    assert [c["dot_number"] for c in listed.json()["carriers"]] == ["239039", "264184"]
    assert listed.json()["carriers"][0]["last_checked_at"] is None
    assert listed.headers["cache-control"] == "no-store"
    assert client.get("/api/v1/watchlist", headers=other).json()["count"] == 0
    assert client.delete("/api/v1/watchlist/264184", headers=other).status_code == 404
    assert client.delete("/api/v1/watchlist/264184", headers=headers).status_code == 204
    assert client.delete("/api/v1/watchlist/abc", headers=headers).status_code == 422

    bad = client.put("/api/v1/account/webhook", headers=headers, json={"url": "https://127.0.0.1/"})
    assert bad.status_code == 422
    account = client.put("/api/v1/account/webhook", headers=headers, json={"url": HOOK}).json()
    assert account["webhook_url"] == HOOK and account["alert_email"] == EMAIL
    assert account["batch_max_carriers"] == 500 and account["watchlist_count"] == 1
    assert "whsec" not in json.dumps(account)
    off = client.put("/api/v1/account/webhook", headers=headers, json={"url": None}).json()
    assert off["webhook_url"] is None


def test_watchlist_limit_is_all_or_nothing() -> None:
    client, app, _ = make_app(watchlist_max_per_key=3)
    headers, _ = issue(app)
    add = lambda dots: client.post("/api/v1/watchlist", headers=headers, json={"dot_numbers": dots})  # noqa: E731
    assert add(["1", "2"]).status_code == 200
    over = add(["2", "3", "4"])
    assert over.status_code == 422 and "can watch 3 carriers" in over.json()["detail"]
    assert client.get("/api/v1/watchlist", headers=headers).json()["count"] == 2
    assert add(["2", "3"]).json()["added"] == ["3"]


# ------------------------------------------------------------------------------------ CLI


def test_cli_end_to_end_and_overlap_lock(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    path = str(tmp_path / "w.db")
    world = World(Database(path))
    world.key(email=False)

    def run(*argv: str) -> int:
        time.sleep(0.002)
        return watchlist_check.main(
            ["--db-path", path, "--pause", "0", *argv],
            fmcsa_http=httpx.AsyncClient(transport=httpx.MockTransport(world._fmcsa)),
            alert_http=httpx.AsyncClient(transport=httpx.MockTransport(world._alerts)),
            resolver=world._resolve,
        )

    try:
        monkeypatch.delenv("API_KEY_PEPPER", raising=False)
        assert run() == 2
        monkeypatch.setenv("API_KEY_PEPPER", PEPPER)
        monkeypatch.setenv("FMCSA_MAX_RETRIES", "1")
        assert run() == 0 and world.hooks == []
        world.records[DOT]["status_code"] = "I"
        with watchlist_check.run_lock(world.db):
            assert run() == 3
        assert world.hooks == []
        world.hook_status = 500
        assert run() == 1
        world.hook_status = 200
        assert run("--no-refresh") == 0 and len(world.hooks) == 2
    finally:
        get_settings.cache_clear()


def test_existing_database_gains_the_tables_in_place(tmp_path: Any) -> None:
    path = str(tmp_path / "old.db")
    db = Database(path)
    db.insert_pro_lead(email="a@b.com", company="", fleet_volume="", source="x", dot_number="", ip_hash="h")
    with db.session() as conn:
        for table in ("api_keys", "watchlist_entries", "watchlist_channel_cursor", "watchlist_deliveries"):
            conn.execute(f"DROP TABLE {table}")
    reopened = Database(path)
    assert reopened.count_leads() == 1
    assert ApiKeyStore(reopened, PEPPER).issue().key_id
