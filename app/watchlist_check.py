"""Check every watched carrier and send change alerts (run from cron or a systemd timer).

    python -m app.watchlist_check [--no-refresh] [--dry-run] [--pause 1.0] [--db-path PATH]

1. Re-checks each watched USDOT against FMCSA through the snapshot refresh, which appends
   change events for the values that differ from the last observation. ``--no-refresh``
   skips this and only delivers changes that are already recorded.
2. For each active key, sends the undelivered changes of its carriers to its webhook
   and / or alert email. A failed delivery is logged and retried on the next run.

``--dry-run`` prints what is pending and sends, refreshes and records nothing. A lock file
next to the database stops two runs from overlapping (and alerting twice). Exit code: 0 ok,
1 when the refresh or a delivery failed, 2 when not configured, 3 when already running.
"""

from __future__ import annotations

import argparse
import asyncio
import fcntl
import logging
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
from typing import Any

import httpx

from app.alerts import DeliveryResult, ResendSender, WebhookSender, resolve_host
from app.api_keys import ApiKeyRecord, ApiKeyStore
from app.config import Settings, get_settings, load_env_file
from app.db import Database
from app.fmcsa import FMCSAClient
from app.snapshot_refresh import MAX_CHUNK, refresh
from app.watchlist import CHANNELS, WatchlistStore

logger = logging.getLogger("carriershield.watchlist_check")

EVENT_TYPE = "watchlist.changes"
_DELIVERY_NAMESPACE = uuid.UUID("5f6c1c0e-6f0b-4d53-9a53-0f4f1d1f7a04")


@dataclass
class CheckStats:
    carriers: int = 0
    refresh_failed: bool = False
    delivered: int = 0
    failed: int = 0
    changes_sent: int = 0


class AlreadyRunningError(RuntimeError):
    pass


@contextmanager
def run_lock(db: Database) -> Iterator[None]:
    if db.is_memory:
        yield
        return
    with open(f"{db.db_path}.watchlist.lock", "w", encoding="ascii") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise AlreadyRunningError from exc
        yield  # released when the file closes, also after a crash


# ------------------------------------------------------------------------- message bodies


def delivery_id_for(key_id: str, channel: str, changes: list[dict[str, Any]]) -> str:
    """Same events, same id: a receiver can drop a retry it has already processed."""
    name = f"{key_id}:{channel}:{','.join(str(c['event_id']) for c in changes)}"
    return str(uuid.uuid5(_DELIVERY_NAMESPACE, name))


def build_webhook_payload(
    changes: list[dict[str, Any]], *, delivery_id: str, base_url: str, more: bool
) -> dict[str, Any]:
    return {
        "type": EVENT_TYPE,
        "delivery_id": delivery_id,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "more_pending": more,
        "changes": [{**c, "carrier_url": f"{base_url}/carrier/{c['dot_number']}"} for c in changes],
    }


def _one_line(value: Any) -> str:
    return " ".join(str(value or "").split())


def build_email(changes: list[dict[str, Any]], *, base_url: str, more: bool) -> tuple[str, str, str]:
    """(subject, text, html). FMCSA text is untrusted: one line in text, escaped in HTML."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for change in changes:
        groups.setdefault(change["dot_number"], []).append(change)
    n, m = len(changes), len(groups)
    adverse = sum(1 for c in changes if c["direction"] == "adverse")
    subject = f"CarrierShield: {n} change{'' if n == 1 else 's'} on {m} watched carrier{'' if m == 1 else 's'}"
    if adverse:
        subject += f" ({adverse} adverse)"
    text: list[str] = []
    html: list[str] = ["<div style=\"font-family:Arial,sans-serif;font-size:14px;color:#1a1a18\">"]
    for dot, items in groups.items():
        name = _one_line(items[0]["legal_name"]) or "Name not on file"
        url = f"{base_url}/carrier/{dot}"
        text += [f"{name} (USDOT {dot})", url]
        html.append(
            f"<h3 style=\"margin:20px 0 6px\"><a href=\"{escape(url)}\">{escape(name)} (USDOT {escape(dot)})</a></h3><ul>"
        )
        for c in items:
            flag = "ADVERSE: " if c["direction"] == "adverse" else ""
            label = _one_line(c["label"])
            before = (c["previous_observed_at"] or "")[:10]
            after = (c["observed_at"] or "")[:10]
            seen = f"observed between {before} and {after}" if before else f"observed {after}"
            text.append(f"  - {flag}{label} ({seen})")
            html.append(
                f"<li>{'<strong>ADVERSE</strong> ' if flag else ''}{escape(label)} "
                f"<span style=\"color:#666\">({escape(seen)})</span></li>"
            )
        text.append("")
        html.append("</ul>")
    footer = [
        "Changes are differences between two CarrierShield checks of FMCSA records. "
        "Verify them with FMCSA before acting.",
        "You receive this because a CarrierShield API key lists this address for alerts. "
        "Reply to this email to stop.",
    ]
    if more:
        footer.insert(0, "More changes are waiting and will arrive in the next alert.")
    text += footer
    html += [f"<p style=\"color:#666;font-size:12px\">{escape(line)}</p>" for line in footer]
    html.append("</div>")
    return subject, "\n".join(text), "".join(html)


# ------------------------------------------------------------------------------- delivery


async def deliver_pending(
    db: Database,
    keys: ApiKeyStore,
    webhook: WebhookSender,
    mail: ResendSender,
    *,
    base_url: str,
    dry_run: bool = False,
) -> CheckStats:
    stats = CheckStats()
    store = WatchlistStore(db)
    for key in keys.list(include_revoked=False):
        for channel in CHANNELS:
            if not (key.webhook_url if channel == "webhook" else key.alert_email):
                continue
            changes, more = store.pending(key.key_id, channel)
            if not changes:
                continue
            if dry_run:
                logger.info("Key %s: %d change(s) pending for %s.", key.key_id, len(changes), channel)
                continue
            delivery_id = delivery_id_for(key.key_id, channel, changes)
            result = await _deliver(
                key, keys, channel, changes, more, delivery_id, webhook, mail, base_url
            )
            store.record_delivery(key, channel, delivery_id, changes, result)
            if result.ok:
                stats.delivered += 1
                stats.changes_sent += len(changes)
                logger.info("Key %s: %d change(s) sent by %s.", key.key_id, len(changes), channel)
            else:
                stats.failed += 1
                logger.warning(
                    "Key %s: %s delivery failed (%s); retrying on the next run.",
                    key.key_id, channel, result.error,
                )
    return stats


async def _deliver(
    key: ApiKeyRecord,
    keys: ApiKeyStore,
    channel: str,
    changes: list[dict[str, Any]],
    more: bool,
    delivery_id: str,
    webhook: WebhookSender,
    mail: ResendSender,
    base_url: str,
) -> DeliveryResult:
    if channel == "webhook":
        payload = build_webhook_payload(changes, delivery_id=delivery_id, base_url=base_url, more=more)
        return await webhook.send(
            key.webhook_url, keys.webhook_secret(key.key_id), payload, delivery_id=delivery_id
        )
    subject, text, html = build_email(changes, base_url=base_url, more=more)
    return await mail.send(key.alert_email, subject=subject, text=text, html=html)


async def run_check(
    settings: Settings,
    db: Database,
    *,
    refresh_first: bool = True,
    dry_run: bool = False,
    pause_seconds: float = 1.0,
    fmcsa_http: httpx.AsyncClient | None = None,
    alert_http: httpx.AsyncClient | None = None,
    resolver: Any = resolve_host,
) -> CheckStats:
    dots = WatchlistStore(db).watched_dots()
    refresh_failed = False
    if refresh_first and not dry_run and dots:
        client = FMCSAClient(settings, db, http_client=fmcsa_http)
        try:
            result = await refresh(client, dots, chunk=MAX_CHUNK, pause_seconds=pause_seconds)
            refresh_failed = result.failed_chunks > 0
            logger.info(
                "Checked %d watched carriers: %d transition(s), %d not found, %d failed chunk(s).",
                result.carriers, result.transitions, result.not_found, result.failed_chunks,
            )
        except Exception:  # alerts already recorded must still go out
            logger.exception("Refresh of watched carriers stopped early")
            refresh_failed = True
        finally:
            await client.aclose()
    # trust_env off: an ambient proxy would do its own DNS and bypass the address check.
    http = alert_http or httpx.AsyncClient(trust_env=False)
    try:
        stats = await deliver_pending(
            db,
            ApiKeyStore(db, settings.api_key_pepper),
            WebhookSender(http, resolver=resolver, timeout_seconds=settings.webhook_timeout_seconds),
            ResendSender.from_settings(http, settings),
            base_url=settings.public_base_url,
            dry_run=dry_run,
        )
    finally:
        if alert_http is None:
            await http.aclose()
    stats.carriers = len(dots)
    stats.refresh_failed = refresh_failed
    return stats


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.watchlist_check",
        description="Check watched carriers and send change alerts.",
    )
    parser.add_argument("--no-refresh", action="store_true", help="only deliver changes already recorded")
    parser.add_argument("--dry-run", action="store_true", help="show what is pending; change nothing")
    parser.add_argument("--pause", type=float, default=1.0, help="seconds between 20-carrier chunks (default 1.0)")
    parser.add_argument("--db-path", default=None, help="SQLite file (default: DATABASE_PATH)")
    return parser


def main(argv: list[str] | None = None, **clients: Any) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # httpx logs full request URLs at INFO; a webhook URL often embeds its own token.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    load_env_file()
    get_settings.cache_clear()
    settings = get_settings()
    if not settings.api_keys_enabled:
        logger.error("API_KEY_PEPPER is not set; there are no usable keys or watchlists.")
        return 2
    if not settings.history_enabled and not args.no_refresh:
        logger.error("HISTORY_ENABLED is off; changes cannot be detected.")
        return 2
    db = Database(args.db_path or settings.database_path)
    try:
        with run_lock(db):
            stats = asyncio.run(
                run_check(
                    settings,
                    db,
                    refresh_first=not args.no_refresh,
                    dry_run=args.dry_run,
                    pause_seconds=max(0.0, args.pause),
                    **clients,
                )
            )
    except AlreadyRunningError:
        logger.error("Another watchlist check is still running.")
        return 3
    finally:
        db.close()
    logger.info(
        "Done: %d watched carriers, %d alert(s) with %d change(s) sent, %d failed.",
        stats.carriers, stats.delivered, stats.changes_sent, stats.failed,
    )
    return 1 if stats.failed or stats.refresh_failed else 0


if __name__ == "__main__":
    sys.exit(main())
