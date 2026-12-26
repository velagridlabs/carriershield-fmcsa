"""Known crawlers get saved records only; they never trigger a live FMCSA request.

On 2026-12-26 crawlers made 99.9% of carrier lookups on the hosted site (Applebot alone 26,000
in 2.5 days). Every saved record was past its TTL while the census was down, so each of those
hits sent up to seven requests to data.transportation.gov.
"""

from __future__ import annotations

import re

# "Cubot" is an Android phone brand, not a crawler.
_CRAWLER_RE = re.compile(
    r"(?<!cu)bot|crawl|spider|slurp|scrapy|archiver|externalagent|externalhit|"
    r"mediapartners|bingpreview",
    re.IGNORECASE,
)
# Fetches a person asked an assistant for. Their user agents may carry a ".../bot" info URL.
ASSISTANT_AGENTS = ("ChatGPT-User", "Claude-User", "Perplexity-User", "MistralAI-User")
_ASSISTANT_RE = re.compile("|".join(map(re.escape, ASSISTANT_AGENTS)), re.IGNORECASE)


def is_crawler(user_agent: str | None) -> bool:
    """True for a self-declared crawler. Browsers, HTTP libraries and assistants are not."""
    text = user_agent or ""
    return bool(_CRAWLER_RE.search(text)) and not _ASSISTANT_RE.search(text)
