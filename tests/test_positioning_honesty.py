"""T-042 (benchmark fix #10): Pro claims stay honest and wrapper language stays out.

What is live in Public Beta: instant USDOT/MC lookup, the 20-row batch with full
supplemental screening, the free public REST API and the open-source MCP server.
Pro (500-carrier batches, automated watchlist alerts, paid API keys) is built (T-004) but
not on sale, so by default every mention must be framed as Waitlist / Planned and nothing
may offer checkout or promise access. The live copy needs PRO_CHECKOUT_URL and
API_KEY_PEPPER together (tests/test_pro_access.py). See docs/VALUE_AND_POSITIONING.md (niche-catalogs).
"""

from __future__ import annotations

import html as html_lib
import re
from pathlib import Path

import pytest

from tests.test_app import _build_test_client

ROOT = Path(__file__).resolve().parent.parent

PAGES = (
    "/",
    "/carrier/264184",
    "/search?q=schneider",
    "/batch",
    "/carriers",
    "/privacy",
    "/terms",
    "/carrier/999999999",  # error page
)

# docs/VALUE_AND_POSITIONING.md §3: never advertise how trivial the backend is.
BANNED_WRAPPER_PHRASES = (
    "reads live from",
    "free open api",
    "official open api",
    "free/official open api",
    "open api for free",
    "no browser",
    "no proxies",
    "lightweight wrapper",
    "thin wrapper",
    "simple wrapper",
    "wrapper around",
)

# Copy that would sell or promise Pro as if it existed today.
BANNED_OVERCLAIMS = (
    "checkout",
    "upgrade now",
    "request pro access",
    "pro api credentials",
    "activation details",
    "early access request received",
    "cancel anytime",
    "flat pricing",
    "provision service access",
    "onboarding by request",
)

# Any mention of an unbuilt Pro feature or its price.
PRO_FEATURE = re.compile(
    r"500[- ](?:carrier|row)|500\s*/\s*run|\bpro watchlist\b|watchlist (?:alert|monitor)"
    r"|automated (?:watchlist|monitoring)|api keys|\bsla\b|\$49",
    re.I,
)
HONEST_MARKER = re.compile(r"planned|waitlist|not live|not built|nothing is billed", re.I)
WINDOW = 160


def _visible_text(markup: str) -> str:
    text = re.sub(r"<(script|template)\b.*?</\1>", " ", markup, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html_lib.unescape(text))


def _assert_honest(text: str, where: str) -> None:
    lowered = text.lower()
    for phrase in BANNED_WRAPPER_PHRASES + BANNED_OVERCLAIMS:
        assert phrase not in lowered, f"{where}: banned phrase {phrase!r}"
    for match in PRO_FEATURE.finditer(text):
        window = text[max(0, match.start() - WINDOW): match.end() + WINDOW]
        assert HONEST_MARKER.search(window), (
            f"{where}: Pro claim {match.group(0)!r} not framed as Waitlist/Planned: …{window}…"
        )


def _without_purchase_setting(source: str) -> str:
    """Drop the setting's own name; any other use of the banned word still fails."""
    return re.sub(r"pro_checkout_url", "", source, flags=re.I)


def _get_all() -> dict[str, str]:
    client, _ = _build_test_client()
    with client:
        out = {}
        for path in PAGES:
            resp = client.get(path)
            assert resp.status_code in (200, 404), (path, resp.status_code)
            out[path] = resp.text
        llms = client.get("/llms.txt")
        assert llms.status_code == 200
        out["/llms.txt"] = llms.text
    return out


@pytest.fixture(scope="module")
def rendered() -> dict[str, str]:
    return _get_all()


@pytest.mark.parametrize("path", PAGES + ("/llms.txt",))
def test_no_wrapper_language_and_pro_is_planned(rendered: dict[str, str], path: str) -> None:
    raw = rendered[path]
    lowered = raw.lower()
    # Raw markup too (attributes, meta descriptions, link targets).
    for phrase in BANNED_WRAPPER_PHRASES + BANNED_OVERCLAIMS:
        assert phrase not in lowered, f"{path}: banned phrase {phrase!r} in markup"
    _assert_honest(raw if path.endswith(".txt") else _visible_text(raw), path)


def test_homepage_separates_live_beta_from_planned_pro(rendered: dict[str, str]) -> None:
    text = _visible_text(rendered["/"])
    assert "Public Beta · live now" in text
    for live in (
        "Instant USDOT / MC lookup",
        "20-row batch, full screening, CSV",
        "Free public REST API",
        "Open-source MCP server",
    ):
        assert live in text, live
    assert "Pro · planned · waitlist" in text
    for planned in (
        "Planned: 500-carrier batches",
        "Planned: automated watchlist alerts",
        "Planned: Pro API keys with an SLA",
    ):
        assert planned in text, planned
    assert "Join the Pro waitlist" in text and "nothing billed" in text
    # Nav CTA is a waitlist, not a purchase.
    assert '<a href="/#pro-access" class="btn btn-solid btn-nav">Pro waitlist</a>' in rendered["/"]


def test_batch_and_carrier_pages_label_pro_as_planned(rendered: dict[str, str]) -> None:
    batch = _visible_text(rendered["/batch"])
    assert "Free · 20 /run" in batch and "Pro 500 /run · planned" in batch
    carrier = _visible_text(rendered["/carrier/264184"])
    assert "Pro watchlist · planned" in carrier and "Not live yet · nothing billed" in carrier


def test_llms_txt_lists_live_and_planned_separately(rendered: dict[str, str]) -> None:
    txt = rendered["/llms.txt"]
    live, _, planned = txt.partition("Planned (Pro waitlist; not live yet and nothing is billed):")
    assert planned, "llms.txt must have a Planned section"
    live = live.split("## Availability (Public Beta)", 1)[1]
    for item in ("USDOT / MC carrier lookup", "up to 20 carriers", "Free public REST API", "Open-source MCP server"):
        assert item in live, item
    planned_block = planned.split("\n## ", 1)[0]
    for item in ("500-carrier batches", "watchlist monitoring", "Pro API keys with an SLA"):
        assert item in planned_block, item
        assert item not in live, f"{item} listed as live"


def test_lead_api_is_a_waitlist_without_checkout() -> None:
    client, _ = _build_test_client()
    with client:
        general = client.post("/api/v1/leads", json={"email": "ops@freightco.com"})
        watch = client.post("/api/v1/leads", json={"email": "ops2@freightco.com", "dot_number": "264184"})
    for resp in (general, watch):
        assert resp.status_code == 200
        body = resp.json()
        assert set(body) == {"status", "message"}
        msg = body["message"].lower()
        assert "waitlist" in msg and "not live yet" in msg and "nothing is billed" in msg
        assert "credential" not in msg and "activation" not in msg
    assert "usdot 264184" in watch.json()["message"].lower()


def test_static_sources_and_readme_are_honest() -> None:
    readme = (ROOT / "README.md").read_text()
    _assert_honest(_without_purchase_setting(readme), "README.md")
    assert "| Live now (Public Beta, free) | Planned (Pro waitlist, not live, not billed) |" in readme
    for rel in ("app/static/app.js", "app/main.py", "app/config.py", "app/models.py"):
        src = _without_purchase_setting((ROOT / rel).read_text()).lower()
        assert "checkout" not in src, rel
        for phrase in BANNED_WRAPPER_PHRASES:
            assert phrase not in src, (rel, phrase)
    for tpl in sorted((ROOT / "app" / "templates").glob("*.html")):
        src = _without_purchase_setting(tpl.read_text()).lower()
        assert "checkout" not in src, tpl.name
        for phrase in BANNED_WRAPPER_PHRASES + BANNED_OVERCLAIMS:
            assert phrase not in src, (tpl.name, phrase)
