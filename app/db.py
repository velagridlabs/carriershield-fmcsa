"""SQLite storage layer (WAL mode) and in-memory token-bucket rate limiter."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


@dataclass(frozen=True)
class CachedCarrier:
    dot_number: str
    raw_record: dict[str, Any]
    fetched_at: float
    view_count: int
    stale: bool
    # Supplemental enrichment JSON (None for rows cached before the migration or
    # warmed by search results, which only carry census data).
    supplemental: dict[str, Any] | None = None
    supplemental_fetched_at: float | None = None


# Columns added after the first production release. ALTER TABLE ... ADD COLUMN keeps
# every pre-existing cached row readable; the new columns are simply NULL there.
_CARRIER_CACHE_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("supplemental_json", "TEXT"),
    ("supplemental_fetched_at", "REAL"),
    # pSEO columns (T-005): derived from raw_json so state hubs and sitemap shards
    # can be served from indexes without decoding JSON per row.
    ("power_units", "INTEGER NOT NULL DEFAULT 0"),
    ("phy_city", "TEXT NOT NULL DEFAULT ''"),
    ("carrier_operation", "TEXT NOT NULL DEFAULT ''"),
    ("dot_int", "INTEGER"),
)

_PSEO_COLUMNS = frozenset({"power_units", "phy_city", "carrier_operation", "dot_int"})

# Created after the migrations above, because they reference the new columns.
_CARRIER_CACHE_INDEXES: tuple[str, ...] = (
    # Deterministic numeric ordering for /sitemaps/carriers-{page}.xml.
    "CREATE INDEX IF NOT EXISTS idx_carrier_cache_dot_int ON carrier_cache (dot_int)",
    # /carriers counts and /carriers/{state} pages: state + status prefix, then the
    # exact sort order of the hub listing, so pagination never sorts in memory.
    "CREATE INDEX IF NOT EXISTS idx_carrier_cache_state_hub "
    "ON carrier_cache (phy_state, status_code, power_units DESC, dot_int)",
)

_BACKFILL_CHUNK = 500

# T-028: longitudinal history + shared-contact linkage index. Every statement is
# CREATE ... IF NOT EXISTS, so an existing database gains the tables on first start
# and no existing row is touched.
_MOAT_SCHEMA = """
-- One row per stored snapshot. A snapshot is written only when an observed value
-- differs from the last known one; identical re-observations only bump the counters
-- in carrier_observation. Never updated or deleted (see triggers below).
CREATE TABLE IF NOT EXISTS carrier_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dot_number TEXT NOT NULL,
    observed_at REAL NOT NULL,
    fingerprint TEXT NOT NULL,
    state_json TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'lookup'
);
CREATE INDEX IF NOT EXISTS idx_carrier_snapshots_dot
    ON carrier_snapshots (dot_number, observed_at);

-- One row per field transition between two consecutive snapshots.
CREATE TABLE IF NOT EXISTS carrier_change_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dot_number TEXT NOT NULL,
    observed_at REAL NOT NULL,
    previous_observed_at REAL,
    from_snapshot_id INTEGER,
    to_snapshot_id INTEGER NOT NULL,
    field TEXT NOT NULL,
    category TEXT NOT NULL,
    direction TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT
);
CREATE INDEX IF NOT EXISTS idx_carrier_change_events_dot
    ON carrier_change_events (dot_number, observed_at);

-- Per-USDOT observation window (the only mutable history table).
CREATE TABLE IF NOT EXISTS carrier_observation (
    dot_number TEXT PRIMARY KEY,
    observation_window_start REAL NOT NULL,
    latest_observed_at REAL NOT NULL,
    snapshot_count INTEGER NOT NULL DEFAULT 0,
    observation_count INTEGER NOT NULL DEFAULT 0,
    last_snapshot_id INTEGER,
    last_known_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_carrier_observation_latest
    ON carrier_observation (latest_observed_at);

CREATE TRIGGER IF NOT EXISTS carrier_snapshots_no_update
    BEFORE UPDATE ON carrier_snapshots
    BEGIN SELECT RAISE(ABORT, 'carrier_snapshots is append-only'); END;
CREATE TRIGGER IF NOT EXISTS carrier_snapshots_no_delete
    BEFORE DELETE ON carrier_snapshots
    BEGIN SELECT RAISE(ABORT, 'carrier_snapshots is append-only'); END;
CREATE TRIGGER IF NOT EXISTS carrier_change_events_no_update
    BEFORE UPDATE ON carrier_change_events
    BEGIN SELECT RAISE(ABORT, 'carrier_change_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS carrier_change_events_no_delete
    BEFORE DELETE ON carrier_change_events
    BEGIN SELECT RAISE(ABORT, 'carrier_change_events is append-only'); END;

-- Linkage index: one entity per USDOT, one key per normalized identifier.
CREATE TABLE IF NOT EXISTS linkage_entities (
    dot_number TEXT PRIMARY KEY,
    legal_name TEXT NOT NULL DEFAULT '',
    status_code TEXT NOT NULL DEFAULT '',
    add_date TEXT,
    oos_in_effect INTEGER,
    revoked INTEGER,
    source TEXT NOT NULL DEFAULT '',
    indexed_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS linkage_keys (
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    dot_number TEXT NOT NULL,
    field TEXT NOT NULL,
    PRIMARY KEY (kind, value, dot_number, field)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_linkage_keys_dot ON linkage_keys (dot_number);
"""

# T-004: Pro API keys and the watchlist. Same in-place migration rule as above.
_PRO_SCHEMA = """
-- Only a salted, peppered HMAC of each key's secret is stored. key_id is the public,
-- non-secret lookup handle embedded in the key itself (csk_<key_id>_<secret>).
CREATE TABLE IF NOT EXISTS api_keys (
    key_id TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT '',
    tier TEXT NOT NULL DEFAULT 'pro',
    salt TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    alert_email TEXT NOT NULL DEFAULT '',
    webhook_url TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    revoked_at REAL,
    last_used_at REAL
);

-- start_event_id: the highest carrier_change_events.id at the time the carrier was
-- added, so a watch never alerts on changes observed before it started.
CREATE TABLE IF NOT EXISTS watchlist_entries (
    key_id TEXT NOT NULL,
    dot_number TEXT NOT NULL,
    added_at REAL NOT NULL,
    start_event_id INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (key_id, dot_number)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_watchlist_entries_dot ON watchlist_entries (dot_number);

-- Last change event delivered per key and channel (webhook / email). A failed
-- delivery leaves it in place, so the next run retries the same events.
CREATE TABLE IF NOT EXISTS watchlist_channel_cursor (
    key_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    cursor_event_id INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL,
    PRIMARY KEY (key_id, channel)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS watchlist_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    created_at REAL NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    event_count INTEGER NOT NULL DEFAULT 0,
    first_event_id INTEGER,
    last_event_id INTEGER,
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_watchlist_deliveries_key
    ON watchlist_deliveries (key_id, created_at);
"""


def _clean_text(raw: Any) -> str:
    return str(raw).strip() if raw is not None else ""


def _derived_columns(raw_record: dict[str, Any]) -> tuple[int, str, str, int | None]:
    """(power_units, phy_city, carrier_operation, dot_int) for a raw census record."""
    units_text = _clean_text(raw_record.get("power_units")).replace(",", "")
    try:
        power_units = max(0, int(float(units_text))) if units_text else 0
    except ValueError:
        power_units = 0
    dot_text = _clean_text(raw_record.get("dot_number"))
    dot_int = int(dot_text) if dot_text.isascii() and dot_text.isdigit() else None
    return (
        power_units,
        _clean_text(raw_record.get("phy_city")).upper(),
        _clean_text(raw_record.get("carrier_operation")).upper(),
        dot_int,
    )


def _decode_supplemental(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        decoded = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return decoded if isinstance(decoded, dict) else None


class Database:
    """Thread-safe SQLite store with WAL mode for carrier cache, views, search cache, and leads."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._is_memory = db_path == ":memory:"
        self._lock = threading.Lock()
        self._mem_conn: sqlite3.Connection | None = None
        # Bumped on every carrier write so cached aggregates (state counts) refresh.
        self._write_generation = 0
        self._state_counts_cache: tuple[int, float, dict[str, dict[str, int]]] | None = None
        if not self._is_memory:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        if self._is_memory:
            if self._mem_conn is None:
                self._mem_conn = sqlite3.connect(
                    ":memory:",
                    timeout=5.0,
                    check_same_thread=False,
                )
                self._mem_conn.row_factory = sqlite3.Row
            return self._mem_conn
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        if self._is_memory:
            with self._lock:
                conn = self._connect()
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        else:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_db(self) -> None:
        with self._session() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS carrier_cache (
                    dot_number TEXT PRIMARY KEY,
                    raw_json TEXT NOT NULL,
                    legal_name TEXT NOT NULL DEFAULT '',
                    dba_name TEXT NOT NULL DEFAULT '',
                    phy_state TEXT NOT NULL DEFAULT '',
                    status_code TEXT NOT NULL DEFAULT '',
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    risk_level TEXT NOT NULL DEFAULT 'LOW',
                    fetched_at REAL NOT NULL,
                    view_count INTEGER NOT NULL DEFAULT 0,
                    last_viewed_at REAL
                );

                CREATE INDEX IF NOT EXISTS idx_carrier_cache_sitemap
                    ON carrier_cache (view_count DESC, fetched_at DESC);

                CREATE TABLE IF NOT EXISTS search_cache (
                    cache_key TEXT PRIMARY KEY,
                    results_json TEXT NOT NULL,
                    fetched_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS pro_leads (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL,
                    company TEXT NOT NULL DEFAULT '',
                    fleet_volume TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'homepage',
                    dot_number TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    ip_hash TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_pro_leads_created
                    ON pro_leads (created_at DESC);
                """
            )
            existing = {
                str(row["name"]) for row in conn.execute("PRAGMA table_info(carrier_cache)")
            }
            added: set[str] = set()
            for column, col_type in _CARRIER_CACHE_MIGRATIONS:
                if column not in existing:
                    # Names come from the constant tuple above, never from input.
                    conn.execute(f"ALTER TABLE carrier_cache ADD COLUMN {column} {col_type}")
                    added.add(column)
            if added & _PSEO_COLUMNS:
                self._backfill_pseo_columns(conn)
            for statement in _CARRIER_CACHE_INDEXES:
                conn.execute(statement)
            conn.executescript(_MOAT_SCHEMA)
            conn.executescript(_PRO_SCHEMA)

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        """One connection + transaction (committed on success) for the history and
        linkage modules, which keep their SQL next to their own logic."""
        with self._session() as conn:
            yield conn

    @property
    def is_memory(self) -> bool:
        return self._is_memory

    @staticmethod
    def _backfill_pseo_columns(conn: sqlite3.Connection) -> None:
        """Fill the derived pSEO columns of rows cached before they existed.

        Walks the table by rowid in small chunks so a large legacy cache never has
        to be held in memory at once.
        """
        last_rowid = 0
        while True:
            rows = conn.execute(
                "SELECT rowid, raw_json, phy_state FROM carrier_cache "
                "WHERE rowid > ? ORDER BY rowid LIMIT ?",
                (last_rowid, _BACKFILL_CHUNK),
            ).fetchall()
            if not rows:
                return
            updates = []
            for row in rows:
                try:
                    raw = json.loads(row["raw_json"])
                except (TypeError, ValueError):
                    raw = {}
                if not isinstance(raw, dict):
                    raw = {}
                power_units, phy_city, operation, dot_int = _derived_columns(raw)
                state = (row["phy_state"] or _clean_text(raw.get("phy_state"))).upper()
                updates.append((power_units, phy_city, operation, dot_int, state, row["rowid"]))
            conn.executemany(
                "UPDATE carrier_cache SET power_units = ?, phy_city = ?, "
                "carrier_operation = ?, dot_int = ?, phy_state = ? WHERE rowid = ?",
                updates,
            )
            last_rowid = int(rows[-1]["rowid"])

    def close(self) -> None:
        with self._lock:
            if self._mem_conn is not None:
                self._mem_conn.close()
                self._mem_conn = None

    def get_cached_carrier(
        self,
        dot_number: str,
        *,
        ttl_seconds: float,
        allow_stale: bool = False,
    ) -> CachedCarrier | None:
        now = time.time()
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT dot_number, raw_json, fetched_at, view_count,
                       supplemental_json, supplemental_fetched_at
                FROM carrier_cache
                WHERE dot_number = ?
                """,
                (dot_number,),
            ).fetchone()
        if row is None:
            return None
        fetched_at = float(row["fetched_at"])
        is_stale = (now - fetched_at) > ttl_seconds
        if is_stale and not allow_stale:
            return None
        return CachedCarrier(
            dot_number=row["dot_number"],
            raw_record=json.loads(row["raw_json"]),
            fetched_at=fetched_at,
            view_count=int(row["view_count"]),
            stale=is_stale,
            supplemental=_decode_supplemental(row["supplemental_json"]),
            supplemental_fetched_at=(
                float(row["supplemental_fetched_at"])
                if row["supplemental_fetched_at"] is not None
                else None
            ),
        )

    def get_cached_carriers_bulk(
        self,
        dot_numbers: list[str],
        *,
        ttl_seconds: float,
    ) -> dict[str, CachedCarrier]:
        if not dot_numbers:
            return {}
        now = time.time()
        placeholders = ",".join("?" for _ in dot_numbers)
        with self._session() as conn:
            rows = conn.execute(
                f"""
                SELECT dot_number, raw_json, fetched_at, view_count,
                       supplemental_json, supplemental_fetched_at
                FROM carrier_cache
                WHERE dot_number IN ({placeholders})
                """,
                tuple(dot_numbers),
            ).fetchall()
        results: dict[str, CachedCarrier] = {}
        for row in rows:
            fetched_at = float(row["fetched_at"])
            is_stale = (now - fetched_at) > ttl_seconds
            if not is_stale:
                results[row["dot_number"]] = CachedCarrier(
                    dot_number=row["dot_number"],
                    raw_record=json.loads(row["raw_json"]),
                    fetched_at=fetched_at,
                    view_count=int(row["view_count"]),
                    stale=False,
                    supplemental=_decode_supplemental(row["supplemental_json"]),
                    supplemental_fetched_at=(
                        float(row["supplemental_fetched_at"])
                        if row["supplemental_fetched_at"] is not None
                        else None
                    ),
                )
        return results

    def upsert_carrier_cache(
        self,
        *,
        dot_number: str,
        raw_record: dict[str, Any],
        legal_name: str,
        dba_name: str,
        phy_state: str,
        status_code: str,
        risk_score: int,
        risk_level: str,
        fetched_at: float | None = None,
        supplemental: dict[str, Any] | None = None,
        supplemental_fetched_at: float | None = None,
    ) -> float:
        """Insert or refresh a census row.

        Passing ``supplemental=None`` (search warming, batch) keeps whatever enrichment
        is already cached for the carrier instead of wiping it.
        """
        ts = fetched_at if fetched_at is not None else time.time()
        raw_json = json.dumps(raw_record, separators=(",", ":"), ensure_ascii=True)
        supp_json = (
            json.dumps(supplemental, separators=(",", ":"), ensure_ascii=True)
            if supplemental is not None
            else None
        )
        supp_ts = (
            (supplemental_fetched_at if supplemental_fetched_at is not None else ts)
            if supplemental is not None
            else None
        )
        power_units, phy_city, operation, dot_int = _derived_columns(raw_record)
        with self._session() as conn:
            conn.execute(
                _UPSERT_CARRIER_SQL,
                (
                    dot_number,
                    raw_json,
                    legal_name,
                    dba_name,
                    (phy_state or "").strip().upper(),
                    status_code,
                    risk_score,
                    risk_level,
                    ts,
                    supp_json,
                    supp_ts,
                    power_units,
                    phy_city,
                    operation,
                    dot_int,
                ),
            )
        self._write_generation += 1
        return ts

    def upsert_carriers_bulk(self, rows: list[dict[str, Any]], *, fetched_at: float | None = None) -> int:
        """Upsert one bounded batch of census rows inside a single transaction.

        Each row carries ``dot_number``, ``raw_record``, ``legal_name``, ``dba_name``,
        ``phy_state``, ``status_code``, ``risk_score`` and ``risk_level``. Supplemental
        enrichment, view counts and last-viewed timestamps already cached for a carrier
        are never touched.
        """
        if not rows:
            return 0
        ts = fetched_at if fetched_at is not None else time.time()
        params = []
        for row in rows:
            raw_record = row["raw_record"]
            power_units, phy_city, operation, dot_int = _derived_columns(raw_record)
            params.append(
                (
                    row["dot_number"],
                    json.dumps(raw_record, separators=(",", ":"), ensure_ascii=True),
                    row["legal_name"],
                    row.get("dba_name") or "",
                    (row.get("phy_state") or "").strip().upper(),
                    row.get("status_code") or "",
                    int(row["risk_score"]),
                    row["risk_level"],
                    ts,
                    None,
                    None,
                    power_units,
                    phy_city,
                    operation,
                    dot_int,
                )
            )
        with self._session() as conn:
            conn.executemany(_UPSERT_CARRIER_SQL, params)
        self._write_generation += 1
        return len(params)

    def get_supplemental_bulk(self, dot_numbers: list[str]) -> dict[str, dict[str, Any]]:
        """Cached enrichment JSON for the given carriers (only rows that have it)."""
        if not dot_numbers:
            return {}
        placeholders = ",".join("?" for _ in dot_numbers)
        with self._session() as conn:
            rows = conn.execute(
                f"""
                SELECT dot_number, supplemental_json FROM carrier_cache
                WHERE dot_number IN ({placeholders}) AND supplemental_json IS NOT NULL
                """,
                tuple(dot_numbers),
            ).fetchall()
        found: dict[str, dict[str, Any]] = {}
        for row in rows:
            decoded = _decode_supplemental(row["supplemental_json"])
            if decoded is not None:
                found[row["dot_number"]] = decoded
        return found

    def update_supplemental(
        self,
        dot_number: str,
        *,
        supplemental: dict[str, Any],
        supplemental_fetched_at: float,
        risk_score: int | None = None,
        risk_level: str | None = None,
    ) -> None:
        """Attach enrichment to an existing cached row without touching census freshness."""
        supp_json = json.dumps(supplemental, separators=(",", ":"), ensure_ascii=True)
        with self._session() as conn:
            conn.execute(
                """
                UPDATE carrier_cache
                SET supplemental_json = ?,
                    supplemental_fetched_at = ?,
                    risk_score = COALESCE(?, risk_score),
                    risk_level = COALESCE(?, risk_level)
                WHERE dot_number = ?
                """,
                (supp_json, supplemental_fetched_at, risk_score, risk_level, dot_number),
            )

    def record_carrier_view(self, dot_number: str) -> None:
        now = time.time()
        with self._session() as conn:
            conn.execute(
                """
                UPDATE carrier_cache
                SET view_count = view_count + 1, last_viewed_at = ?
                WHERE dot_number = ?
                """,
                (now, dot_number),
            )

    def get_sitemap_carriers(self, limit: int = 5000) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT dot_number, fetched_at, last_viewed_at, view_count
                FROM carrier_cache
                ORDER BY view_count DESC, fetched_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "dot_number": row["dot_number"],
                "fetched_at": float(row["fetched_at"]),
                "last_viewed_at": float(row["last_viewed_at"])
                if row["last_viewed_at"] is not None
                else None,
                "view_count": int(row["view_count"]),
            }
            for row in rows
        ]

    # ------------------------------------------------------------------
    # pSEO: sitemap shards and state hubs
    # ------------------------------------------------------------------

    def count_sitemap_carriers(self) -> int:
        with self._session() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM carrier_cache WHERE dot_int IS NOT NULL"
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def get_sitemap_shard(self, page: int, shard_size: int) -> list[tuple[str, float]]:
        """(dot_number, lastmod_ts) for shard ``page`` (1-based), ordered by USDOT number.

        Bounded by ``shard_size`` and served straight from idx_carrier_cache_dot_int.
        """
        if page < 1 or shard_size < 1:
            return []
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT dot_number, COALESCE(last_viewed_at, fetched_at) AS lastmod
                FROM carrier_cache
                WHERE dot_int IS NOT NULL
                ORDER BY dot_int
                LIMIT ? OFFSET ?
                """,
                (shard_size, (page - 1) * shard_size),
            ).fetchall()
        return [(row["dot_number"], float(row["lastmod"])) for row in rows]

    def get_sitemap_shard_lastmods(self, shard_size: int) -> list[float]:
        """Newest lastmod timestamp of every shard, in shard order (one indexed scan)."""
        if shard_size < 1:
            return []
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT shard, MAX(lastmod) AS lastmod FROM (
                    SELECT (ROW_NUMBER() OVER (ORDER BY dot_int) - 1) / ? AS shard,
                           COALESCE(last_viewed_at, fetched_at) AS lastmod
                    FROM carrier_cache
                    WHERE dot_int IS NOT NULL
                )
                GROUP BY shard
                ORDER BY shard
                """,
                (shard_size,),
            ).fetchall()
        return [float(row["lastmod"]) for row in rows]

    def get_state_counts(self, *, max_age_seconds: float = 300.0) -> dict[str, dict[str, int]]:
        """Active cached carriers per physical state: {"TX": {"active": n, "interstate": m}}.

        Memoized until the next carrier write in this process or ``max_age_seconds``
        (other processes such as the seeder write to the same file).
        """
        now = time.monotonic()
        cached = self._state_counts_cache
        if (
            cached is not None
            and cached[0] == self._write_generation
            and now - cached[1] < max_age_seconds
        ):
            return cached[2]
        generation = self._write_generation
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT phy_state,
                       COUNT(*) AS active,
                       SUM(CASE WHEN carrier_operation = 'A' THEN 1 ELSE 0 END) AS interstate
                FROM carrier_cache
                WHERE status_code = 'A' AND phy_state != ''
                GROUP BY phy_state
                """
            ).fetchall()
        counts = {
            str(row["phy_state"]): {
                "active": int(row["active"]),
                "interstate": int(row["interstate"] or 0),
            }
            for row in rows
        }
        self._state_counts_cache = (generation, now, counts)
        return counts

    def get_state_summary(self, state: str) -> dict[str, Any]:
        """Fleet total, largest fleet and risk-tier mix of a state's active carriers."""
        with self._session() as conn:
            totals = conn.execute(
                """
                SELECT COUNT(*) AS active,
                       COALESCE(SUM(power_units), 0) AS units,
                       COALESCE(MAX(power_units), 0) AS max_units
                FROM carrier_cache
                WHERE phy_state = ? AND status_code = 'A'
                """,
                (state,),
            ).fetchone()
            tiers = conn.execute(
                """
                SELECT risk_level, COUNT(*) AS cnt FROM carrier_cache
                WHERE phy_state = ? AND status_code = 'A'
                GROUP BY risk_level
                """,
                (state,),
            ).fetchall()
        return {
            "active": int(totals["active"]),
            "power_units": int(totals["units"]),
            "max_power_units": int(totals["max_units"]),
            "risk_mix": {str(row["risk_level"]): int(row["cnt"]) for row in tiers},
        }

    def get_state_carriers(self, state: str, *, limit: int, offset: int) -> list[dict[str, Any]]:
        """One page of a state's active carriers, largest fleets first, then USDOT."""
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT dot_number, legal_name, dba_name, phy_city, phy_state, power_units,
                       carrier_operation, status_code, risk_score, risk_level
                FROM carrier_cache
                WHERE phy_state = ? AND status_code = 'A'
                ORDER BY power_units DESC, dot_int
                LIMIT ? OFFSET ?
                """,
                (state, max(1, limit), max(0, offset)),
            ).fetchall()
        return [dict(row) for row in rows]

    def iter_carrier_dots(self, *, limit: int, batch_size: int = 1000) -> Iterator[str]:
        """Yield cached USDOT numbers in numeric order using keyset pagination."""
        remaining = max(0, limit)
        after = -1
        while remaining > 0:
            with self._session() as conn:
                rows = conn.execute(
                    "SELECT dot_number, dot_int FROM carrier_cache "
                    "WHERE dot_int > ? ORDER BY dot_int LIMIT ?",
                    (after, min(batch_size, remaining)),
                ).fetchall()
            if not rows:
                return
            for row in rows:
                yield row["dot_number"]
            remaining -= len(rows)
            after = int(rows[-1]["dot_int"])

    def get_cached_search(
        self,
        cache_key: str,
        *,
        ttl_seconds: float,
    ) -> list[dict[str, Any]] | None:
        now = time.time()
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT results_json, fetched_at
                FROM search_cache
                WHERE cache_key = ?
                """,
                (cache_key,),
            ).fetchone()
        if row is None:
            return None
        if (now - float(row["fetched_at"])) > ttl_seconds:
            return None
        return json.loads(row["results_json"])

    def search_saved_carriers(
        self, name_prefix: str, *, state: str | None = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        """Saved census rows of any age whose legal or DBA name starts with ``name_prefix``."""
        escaped = re.sub(r"([\\%_])", r"\\\1", name_prefix)
        sql = (
            "SELECT raw_json FROM carrier_cache "
            "WHERE (legal_name LIKE ? ESCAPE '\\' OR dba_name LIKE ? ESCAPE '\\')"
        )
        args: list[Any] = [f"{escaped}%", f"{escaped}%"]
        if state:
            sql += " AND phy_state = ?"
            args.append(state)
        with self._session() as conn:
            rows = conn.execute(f"{sql} LIMIT ?", (*args, limit)).fetchall()
        return [json.loads(row["raw_json"]) for row in rows]

    def upsert_search_cache(
        self,
        cache_key: str,
        results: list[dict[str, Any]],
        *,
        max_age_seconds: float = 3600.0,
        max_rows: int = 2000,
    ) -> None:
        now = time.time()
        payload = json.dumps(results, separators=(",", ":"), ensure_ascii=True)
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO search_cache (cache_key, results_json, fetched_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    results_json = excluded.results_json,
                    fetched_at = excluded.fetched_at
                """,
                (cache_key, payload, now),
            )
            # Keys come from arbitrary user input, so bound the table on disk.
            conn.execute(
                "DELETE FROM search_cache WHERE fetched_at < ?",
                (now - max_age_seconds,),
            )
            conn.execute(
                """
                DELETE FROM search_cache WHERE cache_key IN (
                    SELECT cache_key FROM search_cache
                    ORDER BY fetched_at DESC LIMIT -1 OFFSET ?
                )
                """,
                (max_rows,),
            )

    def insert_pro_lead(
        self,
        *,
        email: str,
        company: str,
        fleet_volume: str,
        source: str,
        dot_number: str,
        ip_hash: str,
    ) -> int:
        created_at = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO pro_leads (
                    email, company, fleet_volume, source, dot_number, created_at, ip_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (email, company, fleet_volume, source, dot_number, created_at, ip_hash),
            )
            return int(cur.lastrowid)

    def count_leads(self) -> int:
        with self._session() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM pro_leads").fetchone()
            return int(row["cnt"]) if row else 0

    def health_check(self) -> tuple[bool, int]:
        try:
            with self._session() as conn:
                row = conn.execute("SELECT COUNT(*) AS cnt FROM carrier_cache").fetchone()
                return True, int(row["cnt"]) if row else 0
        except sqlite3.Error:
            return False, 0


_UPSERT_CARRIER_SQL = """
INSERT INTO carrier_cache (
    dot_number, raw_json, legal_name, dba_name, phy_state,
    status_code, risk_score, risk_level, fetched_at,
    supplemental_json, supplemental_fetched_at,
    power_units, phy_city, carrier_operation, dot_int
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(dot_number) DO UPDATE SET
    raw_json = excluded.raw_json,
    legal_name = excluded.legal_name,
    dba_name = excluded.dba_name,
    phy_state = excluded.phy_state,
    status_code = excluded.status_code,
    risk_score = excluded.risk_score,
    risk_level = excluded.risk_level,
    fetched_at = excluded.fetched_at,
    supplemental_json = COALESCE(
        excluded.supplemental_json, carrier_cache.supplemental_json
    ),
    supplemental_fetched_at = COALESCE(
        excluded.supplemental_fetched_at, carrier_cache.supplemental_fetched_at
    ),
    power_units = excluded.power_units,
    phy_city = excluded.phy_city,
    carrier_operation = excluded.carrier_operation,
    dot_int = excluded.dot_int
"""


def hash_ip(ip: str, salt: str) -> str:
    """Return a non-reversible salted SHA-256 hex digest of a client IP."""
    digest = hashlib.sha256(f"{salt}:{ip}".encode("utf-8")).hexdigest()
    return digest[:32]


class TokenBucketRateLimiter:
    """Thread-safe in-memory token bucket rate limiter with bounded key growth."""

    def __init__(self, max_entries: int = 10_000) -> None:
        self._max_entries = max_entries
        self._buckets: OrderedDict[tuple[str, str], tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def check(self, bucket: str, client_key: str, rpm: int) -> tuple[bool, int, int]:
        """Consume 1 token if available.

        Returns (allowed, remaining_tokens, retry_after_seconds).
        """
        capacity = max(1, rpm)
        refill_per_sec = capacity / 60.0
        now = time.monotonic()
        key = (bucket, client_key)

        with self._lock:
            # LRU eviction: O(1), hard memory bound, and a flood of new keys can
            # never reset the buckets of clients that are still active.
            if key in self._buckets:
                self._buckets.move_to_end(key)
            else:
                while len(self._buckets) >= self._max_entries:
                    self._buckets.popitem(last=False)

            tokens, last_ts = self._buckets.get(key, (float(capacity), now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(float(capacity), tokens + elapsed * refill_per_sec)

            if tokens >= 1.0:
                tokens -= 1.0
                self._buckets[key] = (tokens, now)
                return True, int(tokens), 0

            needed = 1.0 - tokens
            retry_after = max(1, int(needed / refill_per_sec) + 1)
            self._buckets[key] = (tokens, now)
            return False, 0, retry_after

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
