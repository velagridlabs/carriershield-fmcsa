"""Per-key watchlists over the T-028 change history.

A watch is (key_id, USDOT). Changes are the rows ``app.history`` appends to
``carrier_change_events``; nothing is diffed twice. Two event-id marks decide what a key
still has to be told:

* ``watchlist_entries.start_event_id``: newest event when the carrier was added, so a watch
  never reports changes observed before it existed.
* ``watchlist_channel_cursor``: last event delivered per key and channel. Webhook and email
  advance independently, so one failing channel never repeats or loses alerts on the other.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from app.alerts import DeliveryResult
from app.api_keys import ApiKeyRecord
from app.db import Database
from app.history import FIELDS, _iso, _loaded, transition_label

CHANNELS = ("webhook", "email")
# Everything history tracks except fleet size, which moves with every routine MCS-150.
ALERT_FIELDS: tuple[str, ...] = tuple(f for f, (cat, _) in FIELDS.items() if cat != "fleet")
MAX_EVENTS_PER_ALERT = 200


class WatchlistFullError(ValueError):
    """Adding these carriers would exceed the per-key limit."""


@dataclass(frozen=True)
class WatchEntry:
    dot_number: str
    added_at: str
    legal_name: str | None
    # None until the first observation: there is no baseline to compare against yet.
    last_checked_at: str | None


class WatchlistStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    # -------------------------------------------------------------- management

    def add(self, key_id: str, dots: list[str], *, limit: int) -> list[str]:
        """Add validated USDOTs; returns the ones that are new. All or nothing on the limit."""
        wanted = list(dict.fromkeys(dots))
        with self.db.session() as conn:
            if not self.db.is_memory:
                conn.execute("BEGIN IMMEDIATE")
            have = {
                str(r["dot_number"])
                for r in conn.execute(
                    "SELECT dot_number FROM watchlist_entries WHERE key_id = ?", (key_id,)
                )
            }
            new = [d for d in wanted if d not in have]
            if len(have) + len(new) > limit:
                raise WatchlistFullError(
                    f"This key can watch {limit} carriers; {len(have)} are already on the list."
                )
            now = time.time()
            conn.executemany(
                "INSERT INTO watchlist_entries (key_id, dot_number, added_at, start_event_id) "
                "VALUES (?, ?, ?, (SELECT COALESCE(MAX(id), 0) FROM carrier_change_events))",
                [(key_id, d, now) for d in new],
            )
        return new

    def remove(self, key_id: str, dot: str) -> bool:
        with self.db.session() as conn:
            cur = conn.execute(
                "DELETE FROM watchlist_entries WHERE key_id = ? AND dot_number = ?", (key_id, dot)
            )
            return cur.rowcount > 0

    def count(self, key_id: str) -> int:
        with self.db.session() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM watchlist_entries WHERE key_id = ?", (key_id,)
            ).fetchone()
        return int(row["n"])

    def entries(self, key_id: str) -> list[WatchEntry]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT w.dot_number, w.added_at, c.legal_name, o.latest_observed_at "
                "FROM watchlist_entries w "
                "LEFT JOIN carrier_cache c ON c.dot_number = w.dot_number "
                "LEFT JOIN carrier_observation o ON o.dot_number = w.dot_number "
                "WHERE w.key_id = ? ORDER BY CAST(w.dot_number AS INTEGER)",
                (key_id,),
            ).fetchall()
        return [
            WatchEntry(
                dot_number=str(r["dot_number"]),
                added_at=_iso(r["added_at"]) or "",
                legal_name=r["legal_name"] or None,
                last_checked_at=_iso(r["latest_observed_at"]),
            )
            for r in rows
        ]

    def watched_dots(self) -> list[str]:
        """Distinct USDOTs watched by any active key, in numeric order."""
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT DISTINCT w.dot_number FROM watchlist_entries w "
                "JOIN api_keys k ON k.key_id = w.key_id AND k.revoked_at IS NULL "
                "ORDER BY CAST(w.dot_number AS INTEGER)"
            ).fetchall()
        return [str(r["dot_number"]) for r in rows]

    # ------------------------------------------------------------------ alerts

    def pending(
        self, key_id: str, channel: str, *, limit: int = MAX_EVENTS_PER_ALERT
    ) -> tuple[list[dict[str, Any]], bool]:
        """Undelivered changes for one key and channel, oldest first, and whether more wait."""
        marks = ",".join("?" for _ in ALERT_FIELDS)
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT e.*, c.legal_name FROM watchlist_entries w "
                "JOIN carrier_change_events e ON e.dot_number = w.dot_number "
                "LEFT JOIN carrier_cache c ON c.dot_number = w.dot_number "
                "WHERE w.key_id = ? AND e.id > w.start_event_id "
                "AND e.id > COALESCE((SELECT cursor_event_id FROM watchlist_channel_cursor "
                "WHERE key_id = ? AND channel = ?), 0) "
                f"AND e.field IN ({marks}) ORDER BY e.id LIMIT ?",
                (key_id, key_id, channel, *ALERT_FIELDS, limit + 1),
            ).fetchall()
        return [_change(r) for r in rows[:limit]], len(rows) > limit

    def record_delivery(
        self,
        key: ApiKeyRecord,
        channel: str,
        delivery_id: str,
        changes: list[dict[str, Any]],
        result: DeliveryResult,
    ) -> None:
        """Log one attempt; only a success moves the channel cursor."""
        first, last = changes[0]["event_id"], changes[-1]["event_id"]
        now = time.time()
        with self.db.session() as conn:
            conn.execute(
                "INSERT INTO watchlist_deliveries (delivery_id, key_id, channel, created_at, status, "
                "http_status, event_count, first_event_id, last_event_id, error) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    delivery_id, key.key_id, channel, now, "delivered" if result.ok else "failed",
                    result.http_status, len(changes), first, last, result.error[:200],
                ),
            )
            if result.ok:
                conn.execute(
                    "INSERT INTO watchlist_channel_cursor (key_id, channel, cursor_event_id, updated_at) "
                    "VALUES (?, ?, ?, ?) ON CONFLICT (key_id, channel) DO UPDATE SET "
                    "cursor_event_id = MAX(cursor_event_id, excluded.cursor_event_id), "
                    "updated_at = excluded.updated_at",
                    (key.key_id, channel, last, now),
                )


def _change(row: Any) -> dict[str, Any]:
    field = str(row["field"])
    old, new = row["old_value"], row["new_value"]
    return {
        "event_id": int(row["id"]),
        "dot_number": str(row["dot_number"]),
        "legal_name": row["legal_name"] or None,
        "field": field,
        "category": str(row["category"]),
        "direction": str(row["direction"]),
        "label": transition_label(field, _loaded(field, old), _loaded(field, new)),
        "old_value": old,
        "new_value": new,
        # The change happened somewhere between these two observations.
        "previous_observed_at": _iso(row["previous_observed_at"]),
        "observed_at": _iso(row["observed_at"]),
    }
