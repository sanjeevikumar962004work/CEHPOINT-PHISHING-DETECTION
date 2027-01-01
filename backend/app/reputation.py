"""Independent URL reputation / threat-intelligence providers with fail-safe handling.

Providers query external threat-intelligence APIs or local synced threat-feed
files strictly using the URL string. This module never visits, fetches, or
opens the submitted target URL itself, and never fabricates threat-intel results.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Protocol

import httpx

from .config import Settings
from .security import URLValidationError, validate_and_normalize_url

ReputationStatus = Literal[
    "clean",
    "malicious",
    "not_configured",
    "unavailable",
    "timeout",
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class ReputationCheck:
    """Result from an independent threat-intelligence lookup."""

    status: ReputationStatus
    provider: str | None = None
    threat_type: str | None = None
    checked_at: str | None = None
    note: str | None = None


class ReputationProvider(Protocol):
    """Protocol for independent URL reputation checkers."""

    def check_url(self, normalized_url: str, group_domain: str) -> ReputationCheck:
        """Check a normalized URL against threat intelligence."""


class NotConfiguredReputationProvider:
    """Honest provider returned when no external API or threat feed is configured."""

    def check_url(self, normalized_url: str, group_domain: str) -> ReputationCheck:
        return ReputationCheck(
            status="not_configured",
            provider=None,
            threat_type=None,
            checked_at=_utc_now_iso(),
            note=(
                "No real threat-intelligence API key or local threat feed is configured; "
                "reputation verification was not performed."
            ),
        )


class LocalThreatFeedProvider:
    """Offline reputation lookup against a locally downloaded threat feed file."""

    def __init__(self, feed_path: Path, provider_name: str = "local_threat_feed") -> None:
        self.feed_path = feed_path
        self.provider_name = provider_name
        self._urls: set[str] | None = None
        self._load_error: str | None = None
        self._load_feed()

    def _load_feed(self) -> None:
        if not self.feed_path.is_file():
            self._load_error = f"Local threat feed not found: {self.feed_path}"
            return
        loaded: set[str] = set()
        try:
            with self.feed_path.open("r", encoding="utf-8-sig", newline="") as handle:
                first_line = ""
                for line in handle:
                    s = line.strip()
                    if s and not s.startswith("#"):
                        first_line = s
                        break
                handle.seek(0)
                if self.feed_path.suffix.lower() == ".csv" and "url" in first_line.lower():
                    reader = csv.DictReader(
                        line for line in handle if line.strip() and not line.strip().startswith("#")
                    )
                    if reader.fieldnames:
                        url_col = next(
                            (c for c in reader.fieldnames if c.strip().lower() == "url"),
                            None,
                        )
                        if url_col:
                            for row in reader:
                                raw = (row.get(url_col) or "").strip()
                                if raw:
                                    try:
                                        loaded.add(
                                            validate_and_normalize_url(raw).normalized_url
                                        )
                                    except URLValidationError:
                                        continue
                else:
                    for line in handle:
                        raw = line.strip()
                        if not raw or raw.startswith("#"):
                            continue
                        try:
                            loaded.add(validate_and_normalize_url(raw).normalized_url)
                        except URLValidationError:
                            continue
        except OSError as exc:
            self._load_error = f"Failed to read local threat feed: {exc}"
            return
        self._urls = loaded

    def check_url(self, normalized_url: str, group_domain: str) -> ReputationCheck:
        if self._urls is None:
            return ReputationCheck(
                status="unavailable",
                provider=self.provider_name,
                checked_at=_utc_now_iso(),
                note=self._load_error or "Local threat feed unavailable.",
            )
        if normalized_url in self._urls:
            return ReputationCheck(
                status="malicious",
                provider=self.provider_name,
                threat_type="FEED_LISTED_PHISHING_OR_MALWARE",
                checked_at=_utc_now_iso(),
                note="Exact normalized URL matched locally synced threat feed.",
            )
        return ReputationCheck(
            status="clean",
            provider=self.provider_name,
            checked_at=_utc_now_iso(),
            note="Not present in locally synced threat feed.",
        )


class GoogleSafeBrowsingProvider:
    """Fail-safe Google Safe Browsing API v4 lookup client (never fetches target URLs)."""

    ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

    def __init__(
        self,
        api_key: str,
        timeout_seconds: float = 1.5,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def check_url(self, normalized_url: str, group_domain: str) -> ReputationCheck:
        payload = {
            "client": {"clientId": "cehpoint-phishing-detection", "clientVersion": "0.1.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": normalized_url}],
            },
        }
        try:
            with httpx.Client(timeout=self.timeout_seconds, transport=self._transport) as client:
                response = client.post(
                    self.ENDPOINT,
                    params={"key": self.api_key},
                    json=payload,
                )
                response.raise_for_status()
                body = response.json()
        except httpx.TimeoutException:
            return ReputationCheck(
                status="timeout",
                provider="google_safe_browsing",
                checked_at=_utc_now_iso(),
                note=f"Reputation lookup timed out after {self.timeout_seconds:.2f}s.",
            )
        except (httpx.HTTPError, ValueError) as exc:
            return ReputationCheck(
                status="unavailable",
                provider="google_safe_browsing",
                checked_at=_utc_now_iso(),
                note=f"Reputation service unavailable: {exc}",
            )

        matches = body.get("matches") if isinstance(body, dict) else None
        if matches:
            threat_type = str(matches[0].get("threatType", "MALICIOUS"))
            return ReputationCheck(
                status="malicious",
                provider="google_safe_browsing",
                threat_type=threat_type,
                checked_at=_utc_now_iso(),
                note="Confirmed malicious by Google Safe Browsing API.",
            )
        return ReputationCheck(
            status="clean",
            provider="google_safe_browsing",
            checked_at=_utc_now_iso(),
            note="No matches returned by Google Safe Browsing API.",
        )


class CompositeReputationProvider:
    """Queries configured reputation providers in sequence, stopping on malicious hits."""

    def __init__(self, providers: list[ReputationProvider]) -> None:
        self.providers = providers

    def check_url(self, normalized_url: str, group_domain: str) -> ReputationCheck:
        last_clean: ReputationCheck | None = None
        last_degraded: ReputationCheck | None = None
        for provider in self.providers:
            res = provider.check_url(normalized_url, group_domain)
            if res.status == "malicious":
                return res
            if res.status == "clean":
                last_clean = res
            elif res.status in {"timeout", "unavailable"}:
                last_degraded = res

        if last_clean is not None and last_degraded is None:
            return last_clean
        if last_degraded is not None:
            return last_degraded
        return NotConfiguredReputationProvider().check_url(normalized_url, group_domain)


def build_reputation_provider(settings: Settings) -> ReputationProvider:
    """Construct the configured reputation provider without fabricating results."""
    providers: list[ReputationProvider] = []
    if settings.reputation_feed_path is not None:
        providers.append(LocalThreatFeedProvider(settings.reputation_feed_path))
    if settings.safe_browsing_api_key:
        providers.append(
            GoogleSafeBrowsingProvider(
                api_key=settings.safe_browsing_api_key,
                timeout_seconds=settings.reputation_timeout_seconds,
            )
        )
    if not providers:
        return NotConfiguredReputationProvider()
    if len(providers) == 1:
        return providers[0]
    return CompositeReputationProvider(providers)
