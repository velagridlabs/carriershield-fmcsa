"""Pro API keys: issuance, hashed storage and constant-time validation.

A key looks like ``csk_<key_id>_<secret>``:

* ``key_id`` (12 lowercase hex) is a public lookup handle, also shown in listings and logs.
* ``secret`` (43 URL-safe characters, 256 bits) is never stored. The database keeps a
  random per-key ``salt`` and ``HMAC-SHA256(API_KEY_PEPPER, salt ":" secret)``. The pepper
  lives only in the server environment, so a copy of the SQLite file alone cannot be used
  to test guesses offline.
* Validation always computes one HMAC (against a dummy record when the key_id is
  unknown) and compares with ``hmac.compare_digest``, so timing does not reveal whether a
  key_id exists.
* The raw key is returned once, by :meth:`ApiKeyStore.issue`; it cannot be shown again.

Webhook signing secrets are derived, not stored: ``HMAC-SHA256(pepper, "webhook:" key_id)``.

CLI (operator only, on the server)::

    python -m app.api_keys issue --label "Acme Logistics" --email ops@acme.example
    python -m app.api_keys list
    python -m app.api_keys revoke <key_id>
    python -m app.api_keys webhook-secret <key_id>
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import re
import secrets
import sqlite3
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any

from app.db import Database

KEY_PREFIX = "csk_"
KEY_ID_RE = re.compile(r"^[0-9a-f]{12}$")
RAW_KEY_RE = re.compile(r"^csk_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$")
TIERS = frozenset({"pro"})
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
# last_used_at is a hint for the operator, so write it at most this often per key.
TOUCH_INTERVAL_SECONDS = 60.0
MIN_PEPPER_LENGTH = 16


class ApiKeyError(ValueError):
    """Invalid issuance input or a store that is not configured."""


@dataclass(frozen=True)
class ApiKeyRecord:
    key_id: str
    label: str
    tier: str
    alert_email: str
    webhook_url: str
    created_at: float
    revoked_at: float | None
    last_used_at: float | None

    @property
    def active(self) -> bool:
        return self.revoked_at is None


@dataclass(frozen=True)
class IssuedKey:
    raw_key: str  # shown once, never stored
    key_id: str
    webhook_secret: str
    record: ApiKeyRecord


def normalize_email(raw: str | None) -> str:
    value = (raw or "").strip().lower()
    if not value:
        return ""
    if not EMAIL_RE.fullmatch(value) or ".." in value:
        raise ApiKeyError("alert email is not a valid address")
    return value


def _hash(pepper: str, salt: str, secret: str) -> str:
    return hmac.new(
        pepper.encode("utf-8"), f"{salt}:{secret}".encode("utf-8"), hashlib.sha256
    ).hexdigest()


def webhook_secret_for(pepper: str, key_id: str) -> str:
    """Per-key webhook signing secret (derived, so the database never holds it)."""
    digest = hmac.new(
        pepper.encode("utf-8"), f"webhook:{key_id}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return f"whsec_{digest}"


def _record(row: sqlite3.Row) -> ApiKeyRecord:
    return ApiKeyRecord(
        key_id=str(row["key_id"]),
        label=str(row["label"] or ""),
        tier=str(row["tier"] or "pro"),
        alert_email=str(row["alert_email"] or ""),
        webhook_url=str(row["webhook_url"] or ""),
        created_at=float(row["created_at"]),
        revoked_at=float(row["revoked_at"]) if row["revoked_at"] is not None else None,
        last_used_at=float(row["last_used_at"]) if row["last_used_at"] is not None else None,
    )


class ApiKeyStore:
    def __init__(self, db: Database, pepper: str) -> None:
        self.db = db
        self._pepper = pepper or ""
        self._touched: dict[str, float] = {}
        self._touch_lock = threading.Lock()
        # Compared against when the key_id is unknown, so a miss costs the same HMAC.
        self._dummy_salt = secrets.token_hex(16)
        self._dummy_hash = _hash(self._pepper or "x" * MIN_PEPPER_LENGTH, self._dummy_salt, "")

    @property
    def enabled(self) -> bool:
        return len(self._pepper) >= MIN_PEPPER_LENGTH

    def _require_enabled(self) -> None:
        if not self.enabled:
            raise ApiKeyError(
                f"API_KEY_PEPPER is not set (needs at least {MIN_PEPPER_LENGTH} characters)."
            )

    # ------------------------------------------------------------------ issuance

    def issue(self, *, label: str = "", tier: str = "pro", alert_email: str = "") -> IssuedKey:
        self._require_enabled()
        if tier not in TIERS:
            raise ApiKeyError(f"unknown tier {tier!r}")
        clean_label = " ".join(str(label or "").split())[:120]
        email = normalize_email(alert_email)
        salt = secrets.token_hex(16)
        secret = secrets.token_urlsafe(32)
        now = time.time()
        with self.db.session() as conn:
            for _ in range(5):
                key_id = secrets.token_hex(6)
                try:
                    conn.execute(
                        "INSERT INTO api_keys (key_id, label, tier, salt, key_hash, alert_email, "
                        "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (key_id, clean_label, tier, salt, _hash(self._pepper, salt, secret), email, now),
                    )
                    break
                except sqlite3.IntegrityError:
                    continue
            else:  # pragma: no cover - 48-bit ids colliding five times in a row
                raise ApiKeyError("could not allocate a key id")
            row = conn.execute("SELECT * FROM api_keys WHERE key_id = ?", (key_id,)).fetchone()
        return IssuedKey(
            raw_key=f"{KEY_PREFIX}{key_id}_{secret}",
            key_id=key_id,
            webhook_secret=webhook_secret_for(self._pepper, key_id),
            record=_record(row),
        )

    # ---------------------------------------------------------------- validation

    def verify(self, raw_key: str | None) -> ApiKeyRecord | None:
        """The active key record for ``raw_key``, or None. Never raises on bad input."""
        if not self.enabled:
            return None
        match = RAW_KEY_RE.fullmatch((raw_key or "").strip())
        key_id, secret = (match.group(1), match.group(2)) if match else ("", "")
        row = None
        if match:
            with self.db.session() as conn:
                row = conn.execute("SELECT * FROM api_keys WHERE key_id = ?", (key_id,)).fetchone()
        salt = str(row["salt"]) if row is not None else self._dummy_salt
        expected = str(row["key_hash"]) if row is not None else self._dummy_hash
        ok = hmac.compare_digest(_hash(self._pepper, salt, secret), expected)
        if not (ok and row is not None and match is not None):
            return None
        record = _record(row)
        if not record.active:
            return None
        self._touch(key_id)
        return record

    def _touch(self, key_id: str) -> None:
        now = time.time()
        with self._touch_lock:
            if now - self._touched.get(key_id, 0.0) < TOUCH_INTERVAL_SECONDS:
                return
            self._touched[key_id] = now
        try:
            with self.db.session() as conn:
                conn.execute("UPDATE api_keys SET last_used_at = ? WHERE key_id = ?", (now, key_id))
        except sqlite3.Error:
            pass  # a busy database must never fail an authenticated request

    # ---------------------------------------------------------------- management

    def get(self, key_id: str) -> ApiKeyRecord | None:
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM api_keys WHERE key_id = ?", (key_id,)).fetchone()
        return _record(row) if row is not None else None

    def list(self, *, include_revoked: bool = True) -> list[ApiKeyRecord]:
        sql = "SELECT * FROM api_keys"
        if not include_revoked:
            sql += " WHERE revoked_at IS NULL"
        with self.db.session() as conn:
            return [_record(r) for r in conn.execute(sql + " ORDER BY created_at, key_id")]

    def revoke(self, key_id: str) -> bool:
        with self.db.session() as conn:
            cur = conn.execute(
                "UPDATE api_keys SET revoked_at = ? WHERE key_id = ? AND revoked_at IS NULL",
                (time.time(), key_id),
            )
        return cur.rowcount > 0

    def set_webhook_url(self, key_id: str, url: str) -> None:
        self._set_channel(key_id, "webhook", "webhook_url", url)

    def set_alert_email(self, key_id: str, email: str) -> None:
        self._set_channel(key_id, "email", "alert_email", normalize_email(email))

    def _set_channel(self, key_id: str, channel: str, column: str, value: str) -> None:
        """``column`` is one of two literals above. Switching a channel on starts it at the
        newest change event, so it never receives a backlog from while it was off."""
        with self.db.session() as conn:
            row = conn.execute(f"SELECT {column} FROM api_keys WHERE key_id = ?", (key_id,)).fetchone()
            if row is None:
                return
            conn.execute(f"UPDATE api_keys SET {column} = ? WHERE key_id = ?", (value, key_id))
            if value and not row[0]:
                conn.execute(
                    "INSERT INTO watchlist_channel_cursor (key_id, channel, cursor_event_id, updated_at) "
                    "VALUES (?, ?, (SELECT COALESCE(MAX(id), 0) FROM carrier_change_events), ?) "
                    "ON CONFLICT (key_id, channel) DO UPDATE SET "
                    "cursor_event_id = excluded.cursor_event_id, updated_at = excluded.updated_at",
                    (key_id, channel, time.time()),
                )

    def webhook_secret(self, key_id: str) -> str:
        self._require_enabled()
        return webhook_secret_for(self._pepper, key_id)


# ------------------------------------------------------------------------------ CLI


def _fmt_ts(ts: float | None) -> str:
    if ts is None:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(ts))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.api_keys", description="Manage Pro API keys.")
    parser.add_argument("--db-path", default=None, help="SQLite file (default: DATABASE_PATH)")
    sub = parser.add_subparsers(dest="command", required=True)
    issue = sub.add_parser("issue", help="issue a key (the raw key is printed once)")
    issue.add_argument("--label", default="", help="customer or purpose (shown in listings)")
    issue.add_argument("--email", default="", help="watchlist alert email (optional)")
    sub.add_parser("list", help="list keys (never prints secrets)")
    revoke = sub.add_parser("revoke", help="revoke a key")
    revoke.add_argument("key_id")
    email = sub.add_parser("set-email", help="set or clear the alert email of a key")
    email.add_argument("key_id")
    email.add_argument("email", nargs="?", default="")
    whsec = sub.add_parser("webhook-secret", help="print the webhook signing secret of a key")
    whsec.add_argument("key_id")
    return parser


def main(argv: list[str] | None = None, *, out: Any = None) -> int:
    from app.config import get_settings, load_env_file

    args = build_arg_parser().parse_args(argv)
    write = (out or sys.stdout).write
    load_env_file()
    get_settings.cache_clear()
    settings = get_settings()
    db = Database(args.db_path or settings.database_path)
    store = ApiKeyStore(db, settings.api_key_pepper)
    try:
        if args.command in {"issue", "webhook-secret"} and not store.enabled:
            write(f"API_KEY_PEPPER is not set (needs at least {MIN_PEPPER_LENGTH} characters).\n")
            return 2
        if args.command in {"revoke", "set-email", "webhook-secret"} and not KEY_ID_RE.fullmatch(args.key_id):
            write("key_id must be 12 lowercase hex characters.\n")
            return 2
        if args.command == "issue":
            try:
                issued = store.issue(label=args.label, alert_email=args.email)
            except ApiKeyError as exc:
                write(f"{exc}\n")
                return 2
            write(
                f"key_id:          {issued.key_id}\n"
                f"api_key:         {issued.raw_key}\n"
                f"webhook_secret:  {issued.webhook_secret}\n"
                "The api_key is shown only now; only its salted, peppered hash is stored.\n"
            )
            return 0
        if args.command == "list":
            for rec in store.list():
                state = "revoked " + _fmt_ts(rec.revoked_at) if rec.revoked_at else "active"
                write(
                    f"{rec.key_id}  {rec.tier}  {state:<24} created {_fmt_ts(rec.created_at)}  "
                    f"last used {_fmt_ts(rec.last_used_at)}  email {'set' if rec.alert_email else '-'}  "
                    f"webhook {'set' if rec.webhook_url else '-'}  {rec.label}\n"
                )
            return 0
        if store.get(args.key_id) is None:
            write("No such key.\n")
            return 1
        if args.command == "revoke":
            write("Revoked.\n" if store.revoke(args.key_id) else "Already revoked.\n")
            return 0
        if args.command == "set-email":
            try:
                store.set_alert_email(args.key_id, args.email)
            except ApiKeyError as exc:
                write(f"{exc}\n")
                return 2
            write("Alert email updated.\n")
            return 0
        write(f"{store.webhook_secret(args.key_id)}\n")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
