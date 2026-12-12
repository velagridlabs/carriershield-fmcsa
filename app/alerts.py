"""Watchlist alert delivery: HMAC-signed webhooks and Resend email.

Webhook requests carry::

    X-CarrierShield-Delivery:  <uuid>
    X-CarrierShield-Timestamp: <unix seconds>
    X-CarrierShield-Signature: sha256=<hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>

A receiver recomputes the HMAC over the raw body, compares in constant time and rejects
old timestamps. The URL is supplied by the key holder, so it must be https on a public
host: every address it resolves to is checked, the connection goes to the address that was
checked (no second DNS lookup to rebind), and redirects are never followed.

Email goes through the Resend REST API (``POST /emails``), from the studio domain only.
Secrets and recipient addresses are never logged and never stored in delivery errors.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import re
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config import Settings

RESEND_EMAILS_URL = "https://api.resend.com/emails"
SENDER_DOMAIN = "velagridlabs.com"
SENDER_NAME = "CarrierShield by VelaGrid"
USER_AGENT = "CarrierShield-Watchlist/1.0 (+https://carriershield.velagridlabs.com)"
MAX_WEBHOOK_URL_LENGTH = 500
_HOST_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
_PRIVATE_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home", ".corp", ".home.arpa")
# 64:ff9b::/96 (NAT64) and 2002::/16 (6to4) embed an IPv4 address that may be internal.
_EMBEDDED_V4_NETS = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("2002::/16"))

# host, port -> every IP address it resolves to
Resolver = Callable[[str, int], Awaitable[list[str]]]


class WebhookURLError(ValueError):
    """The webhook URL is malformed or does not point at a public https host."""


@dataclass(frozen=True)
class DeliveryResult:
    ok: bool
    http_status: int | None = None
    error: str = ""


def is_public_address(raw: str) -> bool:
    try:
        address = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return is_public_address(str(address.ipv4_mapped))
        if any(address in net for net in _EMBEDDED_V4_NETS):
            return False
    return address.is_global and not address.is_multicast and not address.is_reserved


def validate_webhook_url(raw: str) -> str:
    """Static checks at registration time (the addresses are checked on every send)."""
    url = (raw or "").strip()
    if not url or len(url) > MAX_WEBHOOK_URL_LENGTH or not url.isascii():
        raise WebhookURLError("Webhook URL must be an https URL of at most 500 ASCII characters.")
    if any(ch.isspace() or ord(ch) < 33 or ch in "<>\"'`\\" for ch in url):
        raise WebhookURLError("Webhook URL contains characters that are not allowed.")
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        _ = parts.port
    except ValueError as exc:
        raise WebhookURLError("Webhook URL is not valid.") from exc
    if parts.scheme.lower() != "https":
        raise WebhookURLError("Webhook URL must use https.")
    if parts.username is not None or parts.password is not None:
        raise WebhookURLError("Webhook URL must not contain credentials.")
    if parts.fragment:
        raise WebhookURLError("Webhook URL must not contain a fragment.")
    if not _HOST_RE.fullmatch(host) or host.endswith(_PRIVATE_SUFFIXES):
        raise WebhookURLError("Webhook URL must use a public host name.")
    return url


async def resolve_host(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    found = dict.fromkeys(str(info[4][0]) for info in infos)
    return sorted(found, key=lambda a: ":" in a)  # IPv4 first: containers often lack IPv6


def sign(secret: str, timestamp: int, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode("ascii") + body, hashlib.sha256)
    return f"sha256={mac.hexdigest()}"


class WebhookSender:
    def __init__(
        self,
        http_client: httpx.AsyncClient,
        *,
        resolver: Resolver = resolve_host,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._http = http_client
        self._resolve = resolver
        self._timeout = timeout_seconds

    async def send(
        self, url: str, secret: str, payload: dict[str, Any], *, delivery_id: str
    ) -> DeliveryResult:
        try:
            return await asyncio.wait_for(
                self._send(url, secret, payload, delivery_id), self._timeout
            )
        except (asyncio.TimeoutError, httpx.TimeoutException):
            return DeliveryResult(False, error="timeout")
        except WebhookURLError as exc:
            return DeliveryResult(False, error=str(exc))
        except (httpx.HTTPError, httpx.InvalidURL, OSError, UnicodeError) as exc:
            return DeliveryResult(False, error=type(exc).__name__)

    async def _send(
        self, url: str, secret: str, payload: dict[str, Any], delivery_id: str
    ) -> DeliveryResult:
        target = httpx.URL(validate_webhook_url(url))
        host = target.host
        addresses = await self._resolve(host, target.port or 443)
        # One internal address is enough to refuse: the client could be steered to it.
        if not addresses or not all(is_public_address(a) for a in addresses):
            raise WebhookURLError("Webhook host does not resolve to a public address.")
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        timestamp = int(time.time())
        request = self._http.build_request(
            "POST",
            # Connect to the address that was just checked; TLS still verifies the host name.
            target.copy_with(host=addresses[0]),
            content=body,
            headers={
                "Host": host if target.port is None else f"{host}:{target.port}",
                "Content-Type": "application/json",
                "User-Agent": USER_AGENT,
                "X-CarrierShield-Delivery": delivery_id,
                "X-CarrierShield-Timestamp": str(timestamp),
                "X-CarrierShield-Signature": sign(secret, timestamp, body),
            },
            extensions={"sni_hostname": host},
            timeout=self._timeout,
        )
        # Streamed and closed unread: the receiver's body is not needed and may be huge.
        response = await self._http.send(request, stream=True, follow_redirects=False)
        await response.aclose()
        status = response.status_code
        if 200 <= status < 300:
            return DeliveryResult(True, http_status=status)
        return DeliveryResult(False, http_status=status, error=f"HTTP {status}")


class ResendSender:
    """Same request shape as the studio's verified Resend client (src/studio/mail_client.py)."""

    def __init__(
        self,
        http_client: httpx.AsyncClient,
        *,
        api_key: str,
        from_email: str,
        timeout_seconds: float = 20.0,
    ) -> None:
        self._http = http_client
        self._api_key = api_key
        self._from = from_email.strip().lower()
        self._timeout = timeout_seconds

    @classmethod
    def from_settings(cls, http_client: httpx.AsyncClient, settings: Settings) -> "ResendSender":
        return cls(http_client, api_key=settings.resend_api_key, from_email=settings.studio_email)

    @property
    def configured(self) -> bool:
        return bool(self._api_key)

    async def send(
        self, to: str, *, subject: str, text: str, html: str
    ) -> DeliveryResult:
        if not self._api_key:
            return DeliveryResult(False, error="RESEND_API_KEY is not set")
        if not self._from.endswith(f"@{SENDER_DOMAIN}"):
            return DeliveryResult(False, error=f"STUDIO_EMAIL must be an @{SENDER_DOMAIN} address")
        # Same content = same key: a retry after a lost response does not mail twice, and a
        # retry that gained newer changes is a different email.
        content = json.dumps([to, subject, text, html]).encode("ascii")
        idempotency_key = f"cs-watch-{hashlib.sha256(content).hexdigest()}"
        try:
            response = await self._http.post(
                RESEND_EMAILS_URL,
                headers={
                    "Authorization": f"Bearer {self._api_key}",
                    "Accept": "application/json",
                    "User-Agent": USER_AGENT,
                    "Idempotency-Key": idempotency_key,
                },
                json={
                    "from": f"{SENDER_NAME} <{self._from}>",
                    "to": [to],
                    "subject": subject,
                    "text": text,
                    "html": html,
                    "reply_to": self._from,
                },
                timeout=self._timeout,
                follow_redirects=False,
            )
        except httpx.TimeoutException:
            return DeliveryResult(False, error="timeout")
        except httpx.HTTPError as exc:
            return DeliveryResult(False, error=type(exc).__name__)
        if 200 <= response.status_code < 300:
            return DeliveryResult(True, http_status=response.status_code)
        return DeliveryResult(
            False, http_status=response.status_code, error=f"Resend HTTP {response.status_code}"
        )
