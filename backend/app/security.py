"""Security utilities: strict URL validation, canonicalization, domain grouping, and rate limiting.

This module inspects URLs strictly as strings using ``urllib.parse`` and an
offline Public Suffix List snapshot. It never fetches, opens, or resolves URLs.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Final, Literal
from urllib.parse import urlsplit, urlunsplit

import tldextract

from .features import MAX_URL_LENGTH, parse_canonical_ip

SUPPORTED_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})

_TLD_EXTRACTOR: Final[tldextract.TLDExtract] = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
)

_DOMAIN_INPUT_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$",
    re.IGNORECASE,
)


class URLValidationError(ValueError):
    """Raised when a submitted URL fails syntactic or safety validation."""


@dataclass(frozen=True)
class ValidatedURL:
    """Normalized representation of a validated HTTP(S) URL."""

    submitted_url: str
    normalized_url: str
    hostname: str
    group_domain: str
    is_non_public_ip: bool


def is_non_public_ip_hostname(hostname: str) -> bool:
    """Return ``True`` if ``hostname`` is a private, loopback, link-local, or reserved IP.

    Uses :func:`backend.app.features.parse_canonical_ip` so equivalent IPv4
    encodings (``127.0.0.1``, ``127.1``, ``2130706433``, ``0x7f000001``,
    ``0177.0.0.1``) are classified identically.
    """
    ip_obj = parse_canonical_ip(hostname)
    if ip_obj is None:
        return False
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def extract_registrable_domain(hostname: str) -> str:
    """Extract a conservative grouping domain (registrable domain or canonical IP)."""
    clean_host = hostname.strip().lower().rstrip(".")
    if not clean_host:
        return ""

    ip_obj = parse_canonical_ip(clean_host)
    if ip_obj is not None:
        return f"ip:{ip_obj.compressed}"

    extracted = _TLD_EXTRACTOR(clean_host)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain.lower()}.{extracted.suffix.lower()}"
    if extracted.domain:
        # Avoid collapsing malformed all-numeric dotted strings (e.g., 999.999.999.999
        # or 08.0.0.1) onto their trailing numeric label.
        if not extracted.suffix and all(
            part.isascii() and part.isdigit() for part in clean_host.split(".")
        ):
            return clean_host
        domain_lower = extracted.domain.lower()
        if domain_lower in {"example", "test", "invalid"} and extracted.subdomain:
            last_label = extracted.subdomain.rsplit(".", 1)[-1].lower()
            return f"{last_label}.{domain_lower}"
        return domain_lower
    return clean_host


def validate_and_normalize_url(
    raw_url: str,
    *,
    max_length: int = MAX_URL_LENGTH,
    allow_private_ip_urls: bool = True,
) -> ValidatedURL:
    """Validate and canonicalize an HTTP(S) URL without synthesizing a scheme.

    Raises:
        URLValidationError: If the URL is empty, too long, contains control
            characters or embedded whitespace, lacks an ``http``/``https``
            scheme, or has an invalid hostname or port.
    """
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise URLValidationError("URL must not be empty.")
    if len(cleaned) > max_length:
        raise URLValidationError(
            f"URL exceeds maximum allowed length of {max_length} characters."
        )
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise URLValidationError(
            "URL must not contain whitespace or control characters."
        )
    if "://" not in cleaned:
        raise URLValidationError(
            "URL must include an explicit http:// or https:// scheme."
        )

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise URLValidationError(f"Malformed URL syntax: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise URLValidationError(
            f"Unsupported URL scheme {scheme!r}; only http and https are allowed."
        )

    raw_host = parsed.hostname
    if not raw_host:
        raise URLValidationError("URL must contain a valid hostname.")

    hostname = raw_host.lower().rstrip(".")
    if not hostname:
        raise URLValidationError("URL hostname cannot be empty.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError(f"Invalid URL port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError(f"URL port out of range: {port}")

    non_public_ip = is_non_public_ip_hostname(hostname)
    if non_public_ip and not allow_private_ip_urls:
        raise URLValidationError(
            "Private, loopback, or reserved IP addresses are disabled by policy."
        )

    userinfo = ""
    if parsed.username is not None:
        userinfo = parsed.username
        if parsed.password is not None:
            userinfo = f"{userinfo}:{parsed.password}"
        userinfo = f"{userinfo}@"

    host_display = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{userinfo}{host_display}:{port}"
    else:
        netloc = f"{userinfo}{host_display}"

    path = parsed.path if parsed.path else "/"
    normalized = urlunsplit((scheme, netloc, path, parsed.query, parsed.fragment))
    group_domain = extract_registrable_domain(hostname)

    return ValidatedURL(
        submitted_url=cleaned,
        normalized_url=normalized,
        hostname=hostname,
        group_domain=group_domain,
        is_non_public_ip=non_public_ip,
    )


def normalize_list_entry(
    value: str,
    match_type: Literal["domain", "url"],
    *,
    max_length: int = MAX_URL_LENGTH,
) -> str:
    """Normalize an allowlist or blocklist entry consistently before storage."""
    if not isinstance(value, str) or not value.strip():
        raise URLValidationError("List entry value must not be empty.")

    cleaned = value.strip()
    if match_type == "url":
        validated = validate_and_normalize_url(
            cleaned, max_length=max_length, allow_private_ip_urls=True
        )
        return validated.normalized_url

    # Domain entry: normalize lowercase, strip trailing dot, accept IP or domain.
    candidate = cleaned.lower().rstrip(".")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise URLValidationError("Domain entry contains invalid whitespace/control chars.")
    if "://" in candidate or "/" in candidate or "@" in candidate:
        raise URLValidationError(
            "Domain list entries must be bare domains or IP addresses (not full URLs)."
        )

    ip_obj = parse_canonical_ip(candidate)
    if ip_obj is not None:
        return f"ip:{ip_obj.compressed}"

    if not _DOMAIN_INPUT_RE.match(candidate):
        raise URLValidationError(f"Invalid domain entry format: {value!r}")
    return extract_registrable_domain(candidate)


def _parse_trusted_networks(
    trusted_proxies: tuple[str, ...],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in trusted_proxies:
        cleaned = entry.strip()
        if cleaned:
            networks.append(ipaddress.ip_network(cleaned, strict=False))
    return tuple(networks)


def _is_ip_in_networks(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    return any(addr in net for net in networks)


def resolve_client_ip(
    direct_host: str | None,
    x_forwarded_for: str | None = None,
    trusted_proxies: tuple[str, ...] = (),
) -> str:
    """Resolve the client IP without trusting arbitrary ``X-Forwarded-For`` headers.

    ``X-Forwarded-For`` is consulted only when ``direct_host`` is a valid IP
    inside ``trusted_proxies``. The header is walked right-to-left so spoofed
    leftmost entries injected by untrusted clients are ignored.
    """
    raw_direct = (direct_host or "").strip()
    if not raw_direct:
        return "unknown"
    if not trusted_proxies or not x_forwarded_for:
        return raw_direct

    try:
        direct_ip = ipaddress.ip_address(raw_direct)
    except ValueError:
        return raw_direct

    networks = _parse_trusted_networks(trusted_proxies)
    if not _is_ip_in_networks(direct_ip, networks):
        return raw_direct

    parsed_hops: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for part in reversed(x_forwarded_for.split(",")):
        hop = part.strip()
        if not hop:
            continue
        try:
            hop_ip = ipaddress.ip_address(hop)
        except ValueError:
            # Stop on malformed entry rather than trusting attacker-controlled text.
            break
        if not _is_ip_in_networks(hop_ip, networks):
            return hop_ip.compressed
        parsed_hops.append(hop_ip)

    if parsed_hops:
        return parsed_hops[-1].compressed
    return raw_direct


class SlidingWindowRateLimiter:
    """In-memory per-client sliding-window rate limiter with stale bucket cleanup."""

    def __init__(
        self,
        max_requests_per_minute: int = 120,
        *,
        clock: Callable[[], float] | None = None,
        prune_interval_seconds: float = 60.0,
    ) -> None:
        self.max_requests_per_minute = max_requests_per_minute
        self._clock: Callable[[], float] = clock or time.monotonic
        self._prune_interval_seconds = max(0.0, prune_interval_seconds)
        self._buckets: dict[str, deque[float]] = {}
        self._last_prune: float = self._clock()
        self._lock = threading.Lock()

    @property
    def active_client_count(self) -> int:
        """Return the number of currently tracked client buckets."""
        with self._lock:
            return len(self._buckets)

    def _prune_expired_unlocked(self, now: float) -> int:
        cutoff = now - 60.0
        removed = 0
        stale_keys: list[str] = []
        for key, bucket in self._buckets.items():
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if not bucket:
                stale_keys.append(key)
        for key in stale_keys:
            del self._buckets[key]
            removed += 1
        self._last_prune = now
        return removed

    def prune_expired(self, now: float | None = None) -> int:
        """Remove expired timestamps and delete empty client buckets."""
        current = self._clock() if now is None else now
        with self._lock:
            return self._prune_expired_unlocked(current)

    def allow(self, client_key: str) -> bool:
        """Return ``True`` if ``client_key`` is within the per-minute limit."""
        if self.max_requests_per_minute <= 0:
            return True

        now = self._clock()
        cutoff = now - 60.0
        with self._lock:
            if (
                self._prune_interval_seconds == 0.0
                or (now - self._last_prune) >= self._prune_interval_seconds
            ):
                self._prune_expired_unlocked(now)

            bucket = self._buckets.get(client_key)
            if bucket is None:
                bucket = deque()
                self._buckets[client_key] = bucket
            else:
                while bucket and bucket[0] < cutoff:
                    bucket.popleft()

            if len(bucket) >= self.max_requests_per_minute:
                return False
            bucket.append(now)
            return True
