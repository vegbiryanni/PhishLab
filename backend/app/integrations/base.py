"""Threat-intelligence provider abstraction.

Providers only contact fixed, allowlisted HTTPS endpoints with explicit timeouts
and response-size limits. No indicator value is ever passed to a URL outside the
provider's API path/query contract, and redirects are either disabled or (for
RDAP) followed once after validating the destination.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

USER_AGENT = "PhishLab/1.0 (threat-intelligence enrichment)"
DEFAULT_TIMEOUT = 8.0
DEFAULT_MAX_BYTES = 750_000


class ProviderRateLimited(Exception):
    def __init__(self, provider: str, retry_after: float):
        super().__init__(f"{provider} minimum request interval not elapsed")
        self.provider = provider
        self.retry_after = max(1, int(retry_after + 0.999))


@dataclass
class ProviderResult:
    provider: str
    status: str = "success"  # success | not_configured | error | unsupported | rate_limited
    verdict: str = "unknown"  # malicious | suspicious | clean | unknown
    summary: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    cached: bool = False


class _IntervalLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last: dict[str, float] = {}

    def reserve(self, provider: str, min_interval: float) -> None:
        if min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            last = self._last.get(provider)
            if last is not None and now - last < min_interval:
                raise ProviderRateLimited(provider, min_interval - (now - last))
            self._last[provider] = now


limiter = _IntervalLimiter()


class ThreatIntelProvider:
    name = "base"
    supported_types: set[str] = set()
    cache_ttl_seconds = 86_400

    def is_configured(self) -> bool:
        return True

    def lookup(self, indicator_type: str, value: str) -> ProviderResult:  # pragma: no cover - interface
        raise NotImplementedError


def fetch_json(
    url: str,
    *,
    provider: str,
    allowed_hosts: set[str],
    method: str = "GET",
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    data: dict[str, Any] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    allow_rdap_redirect: bool = False,
) -> tuple[int, dict[str, Any] | None, str]:
    """Fetch JSON from an allowlisted HTTPS endpoint with bounded size.

    Returns ``(status_code, parsed_json_or_none, error_text_or_empty)``.
    """
    request_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        request_headers.update(headers)

    def validated(url_value: str, redirect_step: int) -> str:
        from urllib.parse import urlsplit

        parts = urlsplit(url_value)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
            raise ValueError("Provider URL must be https without embedded credentials")
        try:
            port = parts.port
        except ValueError as exc:
            raise ValueError("Provider URL has an invalid port") from exc
        if port not in (None, 443):
            raise ValueError("Provider URL must use port 443")
        host = parts.hostname.lower().rstrip(".")
        if redirect_step == 0:
            if host not in allowed_hosts:
                raise ValueError(f"Host {host} is not allowlisted for {provider}")
            return url_value
        if not allow_rdap_redirect:
            raise ValueError("Redirects are not allowed for this provider")
        if not _is_public_hostname(host):
            raise ValueError("Redirect target is not a public internet host")
        return url_value

    def read_bounded(response: httpx.Response) -> bytes:
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_bytes():
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("Provider response exceeded size limit")
            chunks.append(chunk)
        return b"".join(chunks)

    try:
        current_url = validated(url, 0)
    except ValueError as exc:
        return 0, None, str(exc)[:200]
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, headers=request_headers) as client:
            for redirect_step in range(2):
                with client.stream(
                    method, current_url, params=params if redirect_step == 0 else None, data=data
                ) as response:
                    if response.status_code in {301, 302, 303, 307, 308}:
                        if not allow_rdap_redirect or redirect_step >= 1:
                            return response.status_code, None, f"Unexpected redirect (HTTP {response.status_code})"
                        location = response.headers.get("location", "")
                        if not location:
                            return response.status_code, None, "Redirect without Location header"
                        next_url = str(response.url.join(location))
                        current_url = validated(next_url, redirect_step + 1)
                        continue
                    body = read_bounded(response)
                    if response.status_code >= 400:
                        return response.status_code, None, f"Provider returned HTTP {response.status_code}"
                    if not body:
                        return response.status_code, {}, ""
                    import json

                    try:
                        parsed = json.loads(body.decode("utf-8", errors="replace"))
                    except ValueError:
                        return response.status_code, None, "Provider returned a non-JSON response"
                    if not isinstance(parsed, dict):
                        return response.status_code, None, "Provider returned an unexpected JSON structure"
                    return response.status_code, parsed, ""
    except ProviderRateLimited:
        raise
    except httpx.TimeoutException:
        return 0, None, "Provider request timed out"
    except httpx.HTTPError as exc:
        return 0, None, f"Provider connection error ({type(exc).__name__})"
    except (ValueError, OSError) as exc:
        return 0, None, str(exc)[:200]
    return 0, None, "Provider request failed"


def _is_public_hostname(host: str) -> bool:
    if (
        not host
        or host in {"localhost", "localhost.localdomain"}
        or host.endswith((".local", ".internal", ".localhost"))
    ):
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False  # redirect targets must be hostnames, never IP literals
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except (ValueError, IndexError):
            return False
        if (
            not address.is_global
            or address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
        ):
            return False
    return True


def sanitize_provider_text(value: Any, limit: int = 240) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
