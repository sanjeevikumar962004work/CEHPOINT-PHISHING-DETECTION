"""Offline phishing URL dataset preparation pipeline.

Imports URL strings from local CSV or plain-text feeds, normalizes and
deduplicates URLs, extracts the 18 canonical features via
``backend.app.features.extract_url_features``, groups URLs by registrable
domain to prevent train/test leakage, and writes reproducible train/test
splits plus metadata JSON.

Safety guarantees:
- Strictly offline: this module never imports HTTP/network clients and never
  visits, fetches, resolves, or opens any URL. URLs are handled as strings.
- Conflicting labels across duplicate normalized URLs are dropped and counted
  rather than silently overwritten.
- Split leakage is prevented using domain-grouped splitting and verified with
  an explicit disjointness check between train and test domains.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import math
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Final, Iterable, Literal
from urllib.parse import urlsplit, urlunsplit

import pandas as pd
import tldextract
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold

# Allow running directly as ``python datasets/prepare_dataset.py`` from any cwd.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.app.features import (  # noqa: E402
    FEATURE_NAMES,
    FRAGMENT_POLICY_PRESERVE,
    FRAGMENT_POLICY_STRIP,
    MAX_URL_LENGTH,
    build_preprocessing_contract,
    extract_url_features,
    parse_canonical_ip,
)

# Offline Public Suffix List snapshot extractors (zero network / cache writes).
# - ICANN/registered-domain extractor groups all ``*.web.app`` under ``web.app``
#   (conservative platform-level isolation).
# - Private-suffix extractor separates tenants like ``a.web.app`` vs ``b.web.app``
#   when the hosting suffix appears in Mozilla's bundled PSL private section.
_TLD_EXTRACTOR: Final[tldextract.TLDExtract] = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=False,
)
_PRIVATE_TLD_EXTRACTOR: Final[tldextract.TLDExtract] = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True,
)

SUPPORTED_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})

# Candidate URL column names (checked case-insensitively when auto-detecting).
_URL_COLUMN_CANDIDATES: Final[tuple[str, ...]] = (
    "url",
    "phish_url",
    "phishing_url",
    "link",
    "uri",
)
_LABEL_COLUMN_CANDIDATES: Final[tuple[str, ...]] = (
    "label",
    "class",
    "target",
    "is_phishing",
    "result",
    "status",
    "type",
)
_TIMESTAMP_COLUMN_CANDIDATES: Final[tuple[str, ...]] = (
    "observation_time",
    "submission_time",
    "verification_time",
    "dateadded",
    "date_added",
    "timestamp",
    "date",
    "collected_at",
)
_COLLECTION_TIMESTAMP_COLUMNS: Final[frozenset[str]] = frozenset({"collected_at"})
_NUMERIC_PATH_SEGMENT_RE: Final[re.Pattern[str]] = re.compile(r"/\d+(?:/|$)")
_ALPHA_VERSION_PATH_SEGMENT_RE: Final[re.Pattern[str]] = re.compile(
    r"/v\d+(?:\.\d+)*(?:/|$)", re.IGNORECASE
)
# Empirically observed multi-tenant platforms absent from the bundled offline
# Mozilla Public Suffix List private section (Phase 3.1 audit). When present,
# effective-scope grouping falls back to the ICANN registered domain and must
# be surfaced explicitly as uncertain/incomplete PSL isolation.
KNOWN_PSL_PRIVATE_SUFFIX_GAPS: Final[frozenset[str]] = frozenset(
    {
        "weeblysite.com",
        "ipfs.io",
        "wordpress.com",
        "sites.google.com",
        "docs.google.com",
        "surge.sh",
        "forms.gle",
    }
)
_MODERN_TARGET_TLDS: Final[tuple[str, ...]] = ("app", "dev", "io", "co")
_PRIMARY_TIE_BREAK_RULE: Final[str] = (
    "earliest_valid_observation_or_collection_utc_timestamp_then_source_then_collected_at_then_raw_url"
)
VALID_TIMESTAMP_KINDS: Final[frozenset[str]] = frozenset(
    {
        "phishing_submission",
        "phishing_verification",
        "phishing_first_seen",
        "benign_crawl",
        "feed_snapshot",
        "import_timestamp",
        "synthetic_test",
        "unknown",
    }
)
_NON_EVENT_TIMESTAMP_KINDS: Final[frozenset[str]] = frozenset(
    {"feed_snapshot", "import_timestamp", "unknown"}
)
_SOURCE_COLUMN_CANDIDATES: Final[tuple[str, ...]] = ("source", "feed")
_SYNTHETIC_COLUMN_CANDIDATES: Final[tuple[str, ...]] = ("is_synthetic", "synthetic")

# Strictly unambiguous default label sets (F-07). Broad or multi-threat terms
# such as "malicious", "malware", "bad", "good", "ham", "benign", "safe",
# "true", or "false" are intentionally rejected unless handled explicitly by an
# audited dataset schema mapping.
_DEFAULT_LEGIT_LABELS: Final[frozenset[str]] = frozenset(
    {"0", "legitimate", "legit"}
)
_DEFAULT_PHISH_LABELS: Final[frozenset[str]] = frozenset(
    {"1", "phishing", "phish"}
)
_ALLOWED_SOURCE_OVERRIDE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "source_url",
        "license",
        "attribution",
        "redistribution",
        "academic_only",
        "timestamp_kind",
    }
)

_DOMAIN_ONLY_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$",
    re.IGNORECASE,
)

InputFormat = Literal["auto", "csv", "txt", "domains", "labeled_csv"]

METADATA_COLUMNS: Final[tuple[str, ...]] = (
    "url",
    "label",
    "source",
    "collected_at",
    "is_synthetic",
    "group_domain",
)
OUTPUT_COLUMNS: Final[tuple[str, ...]] = METADATA_COLUMNS + FEATURE_NAMES
PROVENANCE_COLUMNS: Final[tuple[str, ...]] = (
    "url",
    "label",
    "source",
    "source_url",
    "collected_at",
    "observation_time",
    "timestamp_kind",
    "license",
    "attribution",
    "redistribution",
    "is_synthetic",
    "scheme_synthesized",
    "occurrences",
    "is_primary",
    "status",
)

DomainScope = Literal["registered", "effective"]


@dataclass(frozen=True)
class ExcludedDomains:
    """Separates whole-platform exclusions from single-tenant PSL exclusions."""

    platform_domains: frozenset[str]
    tenant_domains: frozenset[str]

    def __len__(self) -> int:
        return len(self.platform_domains) + len(self.tenant_domains)

    def __bool__(self) -> bool:
        return bool(self.platform_domains or self.tenant_domains)


@dataclass(frozen=True)
class SourceSpec:
    """Specification for a single local dataset input file."""

    path: Path
    source_name: str
    collected_at: str
    label: int | None = None
    input_format: InputFormat = "auto"
    is_synthetic: bool = False
    url_column: str | None = None
    label_column: str | None = None
    timestamp_column: str | None = None
    source_column: str | None = None
    synthetic_column: str | None = None
    invert_labels: bool = False
    source_url: str | None = None
    license: str | None = None
    attribution: str | None = None
    redistribution: str | None = None
    academic_only: bool | None = None
    timestamp_kind: str | None = None
    source_metadata_overrides: dict[str, dict[str, Any]] | None = None
    allow_parent_license_inheritance: bool = False


@dataclass(frozen=True)
class RawRecord:
    """Single un-normalized URL string entry loaded from a local source."""

    raw_url: str
    label: int
    source: str
    collected_at: str
    is_synthetic: bool
    scheme_synthesized: bool = False
    observation_time: str | None = None
    timestamp_kind: str | None = None
    source_url: str | None = None
    license: str | None = None
    attribution: str | None = None
    redistribution: str | None = None


@dataclass(frozen=True)
class DatasetBuildResult:
    """Outputs of provenance-preserving offline normalization and dedup."""

    dataframe: pd.DataFrame
    provenance_df: pd.DataFrame
    conflicts_report: dict[str, Any]
    stats: dict[str, int]


def utc_now_iso() -> str:
    """Return the current UTC timestamp as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_utc_timestamp(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime, or None."""
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _timestamp_sort_key(rec: RawRecord) -> tuple[int, float]:
    """Sort key preferring earliest valid observation_time, then collected_at."""
    obs_dt = parse_utc_timestamp(rec.observation_time)
    if obs_dt is not None:
        return (0, obs_dt.timestamp())
    col_dt = parse_utc_timestamp(rec.collected_at)
    if col_dt is not None:
        return (1, col_dt.timestamp())
    return (2, 0.0)


def _effective_record_timestamp(rec: RawRecord) -> str | None:
    """Return observation_time when valid ISO-8601, else collected_at when valid."""
    if parse_utc_timestamp(rec.observation_time) is not None:
        return rec.observation_time
    if parse_utc_timestamp(rec.collected_at) is not None:
        return rec.collected_at
    return None


def file_sha256(path: Path) -> str:
    """Return hex SHA-256 checksum of a file on disk."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_url(
    raw_url: str,
    *,
    strip_fragment: bool = False,
    max_length: int = MAX_URL_LENGTH,
) -> tuple[str | None, str | None]:
    """Normalize a URL string for deterministic deduplication and feature extraction.

    Normalization rules:
    - Trims leading/trailing whitespace; rejects non-strings, empty strings,
      control characters, embedded whitespace, and URLs exceeding ``max_length``
      (default: shared API limit ``MAX_URL_LENGTH = 8192``; never truncated).
    - Lowercases scheme and hostname; strips trailing dot from hostname.
    - Drops default ports (``:80`` for http, ``:443`` for https).
    - Preserves path and query case (tokens may be case-sensitive); preserves
      non-empty fragment unless ``strip_fragment=True``.
    - Normalizes an empty path to ``/`` and drops empty ``#``.
    - Restricts schemes to ``http`` and ``https``.

    Returns:
        ``(normalized_url, None)`` on success, or ``(None, drop_reason)`` on
        rejection where ``drop_reason`` is one of ``"empty"``, ``"invalid"``,
        ``"too_long"``, or ``"unsupported_scheme"``.
    """
    if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < 16:
        raise ValueError(
            f"max_length must be an integer >= 16; got {max_length!r}."
        )
    if not isinstance(raw_url, str):
        return None, "empty"

    cleaned = raw_url.strip()
    if not cleaned:
        return None, "empty"

    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None, "invalid"

    if len(cleaned) > max_length:
        return None, "too_long"

    if "://" not in cleaned:
        return None, "unsupported_scheme"

    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return None, "invalid"

    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        return None, "unsupported_scheme"

    raw_host = parsed.hostname
    if not raw_host:
        return None, "invalid"

    hostname = raw_host.lower().rstrip(".")
    if not hostname:
        return None, "invalid"

    try:
        port = parsed.port
    except ValueError:
        return None, "invalid"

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
    fragment = "" if strip_fragment else parsed.fragment

    normalized = urlunsplit((scheme, netloc, path, parsed.query, fragment))
    return normalized, None


def _extract_domain_with_extractor(
    url: str,
    extractor: tldextract.TLDExtract,
) -> str:
    try:
        parsed = urlsplit(url)
        raw_host = parsed.hostname
    except ValueError:
        raw_host = None

    if not raw_host:
        digest = hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()[:12]
        return f"__invalid__:{digest}"

    hostname = raw_host.lower().rstrip(".")
    if not hostname:
        digest = hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()[:12]
        return f"__invalid__:{digest}"

    ip_obj = parse_canonical_ip(hostname)
    if ip_obj is not None:
        return f"ip:{ip_obj.compressed}"

    extracted = extractor(hostname)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain.lower()}.{extracted.suffix.lower()}"
    if extracted.domain:
        # Avoid collapsing malformed all-numeric dotted strings (e.g., 999.999.999.999
        # or 08.0.0.1) onto their trailing numeric label.
        if not extracted.suffix and all(
            part.isascii() and part.isdigit() for part in hostname.split(".")
        ):
            return hostname
        # RFC 2606 reserved TLDs (.example, .test, .invalid) are omitted from
        # Mozilla's Public Suffix List; preserve one label below them so
        # synthetic/local test domains do not collapse into a single group.
        domain_lower = extracted.domain.lower()
        if domain_lower in {"example", "test", "invalid"} and extracted.subdomain:
            last_label = extracted.subdomain.rsplit(".", 1)[-1].lower()
            return f"{last_label}.{domain_lower}"
        return domain_lower
    return hostname


def extract_group_domain(url: str) -> str:
    """Extract conservative ICANN registrable domain (or IP) for split grouping.

    Uses ``include_psl_private_domains=False``, so multi-tenant subdomains such
    as ``a.web.app`` and ``b.web.app`` map together to ``web.app``.
    """
    return _extract_domain_with_extractor(url, _TLD_EXTRACTOR)


def extract_registered_domain(url: str) -> str:
    """Alias for :func:`extract_group_domain` (ICANN/eTLD+1 registered domain)."""
    return _extract_domain_with_extractor(url, _TLD_EXTRACTOR)


def assess_psl_resolution(urls: Iterable[str]) -> dict[str, Any]:
    """Audit offline Public Suffix List resolution quality without network access.

    Flags hosts whose suffix is absent from the bundled snapshot (excluding IPs
    and RFC 2606 reserved TLDs) and hosts matching ``KNOWN_PSL_PRIVATE_SUFFIX_GAPS``
    where multi-tenant isolation silently collapses to the parent domain.
    """
    unknown_suffix_hosts = 0
    gap_hits: Counter[str] = Counter()
    total_checked = 0
    for raw_url in urls:
        total_checked += 1
        try:
            raw_host = urlsplit(str(raw_url)).hostname
        except ValueError:
            raw_host = None
        if not raw_host:
            continue
        hostname = raw_host.lower().rstrip(".")
        if not hostname or parse_canonical_ip(hostname) is not None:
            continue
        for gap_host in KNOWN_PSL_PRIVATE_SUFFIX_GAPS:
            if hostname == gap_host or hostname.endswith(f".{gap_host}"):
                gap_hits[gap_host] += 1
                break
        extracted = _TLD_EXTRACTOR(hostname)
        if not extracted.suffix:
            domain_lower = extracted.domain.lower() if extracted.domain else hostname
            if domain_lower not in {"example", "test", "invalid", "localhost"}:
                unknown_suffix_hosts += 1
    return {
        "psl_mode": "bundled_offline_snapshot",
        "network_fetch_disabled": True,
        "urls_checked": total_checked,
        "unknown_suffix_host_count": unknown_suffix_hosts,
        "known_private_suffix_gap_hits": dict(sorted(gap_hits.items())),
        "resolution_reliable": bool(unknown_suffix_hosts == 0 and not gap_hits),
    }


@lru_cache(maxsize=262_144)
def _extract_effective_domain_from_hostname(hostname: str) -> str:
    """Bounded hostname-keyed LRU cache backing :func:`extract_effective_domain`."""
    ip_obj = parse_canonical_ip(hostname)
    if ip_obj is not None:
        return f"ip:{ip_obj.compressed}"
    extracted = _PRIVATE_TLD_EXTRACTOR(hostname)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain.lower()}.{extracted.suffix.lower()}"
    if extracted.domain:
        if not extracted.suffix and all(
            part.isascii() and part.isdigit() for part in hostname.split(".")
        ):
            return hostname
        domain_lower = extracted.domain.lower()
        if domain_lower in {"example", "test", "invalid"} and extracted.subdomain:
            last_label = extracted.subdomain.rsplit(".", 1)[-1].lower()
            return f"{last_label}.{domain_lower}"
        return domain_lower
    return hostname


@lru_cache(maxsize=262_144)
def extract_effective_domain(url: str) -> str:
    """Extract tenant-aware registrable domain honoring PSL private suffixes.

    Results are cached in a bounded in-memory LRU cache (``maxsize=262_144``),
    backed by a hostname-keyed cache so unique paths on shared hosts do not
    thrash PSL lookups. Use ``extract_effective_domain.cache_info()`` or
    ``extract_effective_domain.cache_clear()`` to inspect or reset the cache.

    Multi-tenant hosting domains listed in Mozilla's bundled PSL private section
    (e.g., ``web.app``, ``firebaseapp.com``, ``github.io``, ``repl.co``,
    ``netlify.app``, ``pages.dev``, ``workers.dev``) resolve per tenant:
    ``sub.tenant.web.app`` -> ``tenant.web.app``. Hosting platforms absent from
    the bundled snapshot (e.g., ``weeblysite.com``, ``ipfs.io``) fall back to
    their ICANN registered domain.
    """
    try:
        raw_host = urlsplit(url).hostname
    except ValueError:
        raw_host = None
    if not raw_host:
        digest = hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()[:12]
        return f"__invalid__:{digest}"
    hostname = raw_host.lower().rstrip(".")
    if not hostname:
        digest = hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()[:12]
        return f"__invalid__:{digest}"
    return _extract_effective_domain_from_hostname(hostname)


def extract_domain_for_scope(url: str, scope: DomainScope) -> str:
    """Return ``registered`` or ``effective`` (PSL-private-aware) domain key."""
    if scope == "registered":
        return extract_registered_domain(url)
    if scope == "effective":
        return extract_effective_domain(url)
    raise ValueError(
        f"Invalid domain scope {scope!r}. Expected 'registered' or 'effective'."
    )


def extract_url_tld(url: str) -> str:
    """Extract lowercase ICANN public suffix (TLD) or ``ip`` / ``unknown``."""
    try:
        raw_host = urlsplit(url).hostname
    except ValueError:
        raw_host = None
    if not raw_host:
        return "unknown"
    hostname = raw_host.lower().rstrip(".")
    if parse_canonical_ip(hostname) is not None:
        return "ip"
    extracted = _TLD_EXTRACTOR(hostname)
    if extracted.suffix:
        return extracted.suffix.lower().rsplit(".", 1)[-1]
    if "." in hostname:
        return hostname.rsplit(".", 1)[-1]
    return "none"


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "y"}:
        return True
    if lowered in {"0", "false", "no", "n"}:
        return False
    raise ValueError(f"Invalid boolean value: {value!r}")


def _parse_label(
    value: Any,
    invert_labels: bool = False,
    *,
    source_context: str | None = None,
) -> int:
    if not isinstance(value, str):
        ctx = f" in {source_context}" if source_context else ""
        raise ValueError(
            f"Unrecognized or non-string label value {value!r}{ctx}. "
            "Accepted unambiguous labels: 0/legitimate/legit or 1/phishing/phish."
        )
    lowered = value.strip().lower()
    if not lowered:
        ctx = f" in {source_context}" if source_context else ""
        raise ValueError(
            f"Empty label value {value!r}{ctx}. "
            "Accepted unambiguous labels: 0/legitimate/legit or 1/phishing/phish."
        )
    if lowered in _DEFAULT_PHISH_LABELS:
        parsed = 1
    elif lowered in _DEFAULT_LEGIT_LABELS:
        parsed = 0
    else:
        ctx = f" in {source_context}" if source_context else ""
        raise ValueError(
            f"Unrecognized or ambiguous label value {value!r}{ctx}. "
            "Accepted unambiguous labels: 0/legitimate/legit or 1/phishing/phish. "
            "Broad or multi-threat labels (e.g., 'malicious', 'malware', 'bad', "
            "'good', 'ham', 'benign', 'safe', 'true', 'false') are rejected by default."
        )
    return 1 - parsed if invert_labels else parsed


def _find_column(
    fieldnames: list[str],
    explicit: str | None,
    candidates: tuple[str, ...],
    required: bool,
    role: str,
    path: Path,
) -> str | None:
    lower_map = {name.strip().lower(): name for name in fieldnames}
    if explicit is not None:
        key = explicit.strip().lower()
        if key not in lower_map:
            raise ValueError(
                f"Required {role} column {explicit!r} not found in {path}. "
                f"Available columns: {fieldnames}"
            )
        return lower_map[key]

    for candidate in candidates:
        if candidate in lower_map:
            return lower_map[candidate]

    if required:
        raise ValueError(
            f"Could not auto-detect {role} column in {path}. "
            f"Available columns: {fieldnames}"
        )
    return None


def _domain_to_https_url(raw_domain: str) -> tuple[str | None, str | None]:
    """Convert a domain-only entry (e.g., Tranco row) to ``https://<domain>/``."""
    cleaned = raw_domain.strip().lower().rstrip(".")
    if not cleaned:
        return None, "empty"
    if _DOMAIN_ONLY_RE.match(cleaned):
        return f"https://{cleaned}/", None
    return None, "invalid"


def _iter_non_comment_stream(handle: Iterable[str]) -> Iterable[str]:
    """Yield non-empty, non-comment lines lazily from a text file stream."""
    for line in handle:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        yield line


def _iter_non_comment_lines(path: Path) -> list[str]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return [line.strip() for line in _iter_non_comment_stream(handle)]


def _detect_domain_rank_csv(rows: list[list[str]]) -> bool:
    """Detect headerless ``rank,domain`` format such as Tranco top-1M CSV."""
    if not rows:
        return False
    first = rows[0]
    if len(first) != 2:
        return False
    rank_val, domain_val = first[0].strip(), first[1].strip().rstrip(".")
    return rank_val.isdigit() and bool(_DOMAIN_ONLY_RE.match(domain_val))


def _load_text_source(spec: SourceSpec) -> tuple[list[RawRecord], dict[str, int]]:
    assert spec.label is not None
    records: list[RawRecord] = []
    stats = {"raw_rows": 0, "dropped_empty": 0, "dropped_invalid": 0}
    with spec.path.open("r", encoding="utf-8-sig") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            stats["raw_rows"] += 1
            if not stripped:
                stats["dropped_empty"] += 1
                continue
            records.append(
                RawRecord(
                    raw_url=stripped,
                    label=spec.label,
                    source=spec.source_name,
                    collected_at=spec.collected_at,
                    is_synthetic=spec.is_synthetic,
                    source_url=spec.source_url,
                    license=spec.license,
                    attribution=spec.attribution,
                    redistribution=spec.redistribution,
                )
            )
    return records, stats


def _load_domains_source(spec: SourceSpec) -> tuple[list[RawRecord], dict[str, int]]:
    assert spec.label is not None
    records: list[RawRecord] = []
    stats = {"raw_rows": 0, "dropped_empty": 0, "dropped_invalid": 0}

    non_comment = _iter_non_comment_lines(spec.path)
    if not non_comment:
        return records, stats

    parsed_rows = list(csv.reader(non_comment))
    header = [col.strip().lower() for col in parsed_rows[0]]

    if _detect_domain_rank_csv(parsed_rows):
        for row in parsed_rows:
            stats["raw_rows"] += 1
            if len(row) < 2:
                stats["dropped_invalid"] += 1
                continue
            synthesized, err = _domain_to_https_url(row[1])
            if err is not None or synthesized is None:
                stats[f"dropped_{err or 'invalid'}"] += 1
                continue
            records.append(
                RawRecord(
                    raw_url=synthesized,
                    label=spec.label,
                    source=spec.source_name,
                    collected_at=spec.collected_at,
                    is_synthetic=spec.is_synthetic,
                    scheme_synthesized=True,
                    source_url=spec.source_url,
                    license=spec.license,
                    attribution=spec.attribution,
                    redistribution=spec.redistribution,
                )
            )
        return records, stats

    if "domain" in header or (spec.url_column and spec.url_column.lower() in header):
        dict_reader = csv.DictReader(non_comment)
        fieldnames = list(dict_reader.fieldnames or [])
        domain_col = _find_column(
            fieldnames,
            spec.url_column,
            ("domain", "hostname", "host", "site", "url"),
            required=True,
            role="domain",
            path=spec.path,
        )
        assert domain_col is not None
        for row in dict_reader:
            stats["raw_rows"] += 1
            raw_val = row.get(domain_col) or ""
            synthesized, err = _domain_to_https_url(raw_val)
            if err is not None or synthesized is None:
                stats[f"dropped_{err or 'invalid'}"] += 1
                continue
            records.append(
                RawRecord(
                    raw_url=synthesized,
                    label=spec.label,
                    source=spec.source_name,
                    collected_at=spec.collected_at,
                    is_synthetic=spec.is_synthetic,
                    scheme_synthesized=True,
                    source_url=spec.source_url,
                    license=spec.license,
                    attribution=spec.attribution,
                    redistribution=spec.redistribution,
                )
            )
        return records, stats

    for line in non_comment:
        stats["raw_rows"] += 1
        synthesized, err = _domain_to_https_url(line)
        if err is not None or synthesized is None:
            stats[f"dropped_{err or 'invalid'}"] += 1
            continue
        records.append(
            RawRecord(
                raw_url=synthesized,
                label=spec.label,
                source=spec.source_name,
                collected_at=spec.collected_at,
                is_synthetic=spec.is_synthetic,
                scheme_synthesized=True,
                source_url=spec.source_url,
                license=spec.license,
                attribution=spec.attribution,
                redistribution=spec.redistribution,
            )
        )
    return records, stats


def _validate_source_metadata_overrides(
    overrides: Any,
    parent_source_name: str,
    parent_meta: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Validate explicit per-source metadata overrides and reject parent conflicts."""
    if not isinstance(overrides, dict):
        raise ValueError(
            f"source_metadata_overrides for source {parent_source_name!r} must be a dict."
        )
    validated: dict[str, dict[str, Any]] = {}
    for raw_key, raw_entry in overrides.items():
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise ValueError(
                f"source_metadata_overrides keys for {parent_source_name!r} "
                "must be non-empty strings."
            )
        src_key = raw_key.strip()
        if not isinstance(raw_entry, dict):
            raise ValueError(
                f"source_metadata_overrides[{src_key!r}] must be a dict."
            )
        unknown_keys = set(raw_entry) - _ALLOWED_SOURCE_OVERRIDE_KEYS
        if unknown_keys:
            raise ValueError(
                f"source_metadata_overrides[{src_key!r}] contains unsupported "
                f"keys: {sorted(unknown_keys)}. Allowed: {sorted(_ALLOWED_SOURCE_OVERRIDE_KEYS)}."
            )
        if "academic_only" in raw_entry and raw_entry["academic_only"] is not None:
            if not isinstance(raw_entry["academic_only"], bool):
                raise ValueError(
                    f"source_metadata_overrides[{src_key!r}].academic_only must be boolean or null."
                )
        if "timestamp_kind" in raw_entry and raw_entry["timestamp_kind"] is not None:
            if raw_entry["timestamp_kind"] not in VALID_TIMESTAMP_KINDS:
                raise ValueError(
                    f"source_metadata_overrides[{src_key!r}].timestamp_kind "
                    f"{raw_entry['timestamp_kind']!r} is invalid."
                )
        for str_key in ("source_url", "license", "attribution", "redistribution"):
            if str_key in raw_entry and raw_entry[str_key] is not None:
                if not isinstance(raw_entry[str_key], str):
                    raise ValueError(
                        f"source_metadata_overrides[{src_key!r}].{str_key} must be a string or null."
                    )
        # Reject conflicting metadata when an override targets the parent source itself.
        if src_key == parent_source_name:
            for field in ("source_url", "license", "attribution", "redistribution", "academic_only", "timestamp_kind"):
                if field in raw_entry and parent_meta.get(field) is not None:
                    if raw_entry[field] != parent_meta[field]:
                        raise ValueError(
                            f"Conflicting metadata override for parent source {parent_source_name!r}: "
                            f"field {field!r} has parent={parent_meta[field]!r} vs "
                            f"override={raw_entry[field]!r}."
                        )
        validated[src_key] = dict(raw_entry)
    return validated


def _load_csv_source(
    spec: SourceSpec,
    labeled: bool,
) -> tuple[list[RawRecord], dict[str, Any]]:
    stats: dict[str, Any] = {"raw_rows": 0, "dropped_empty": 0, "dropped_invalid": 0}
    parent_meta = {
        "source_url": spec.source_url,
        "license": spec.license,
        "attribution": spec.attribution,
        "redistribution": spec.redistribution,
        "academic_only": spec.academic_only,
        "timestamp_kind": spec.timestamp_kind,
    }
    has_parent_licensing = any(
        parent_meta[k] is not None
        for k in ("source_url", "license", "attribution", "redistribution")
    )
    validated_overrides = (
        _validate_source_metadata_overrides(
            spec.source_metadata_overrides,
            spec.source_name,
            parent_meta,
        )
        if spec.source_metadata_overrides is not None
        else {}
    )
    observed_source_values: set[str] = set()
    overrides_applied: set[str] = set()
    parent_inherited_for: set[str] = set()

    with spec.path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(_iter_non_comment_stream(handle))
        first_row = next(reader, None)
        if first_row is None:
            return [], stats

        if not labeled and _detect_domain_rank_csv([first_row]):
            return _load_domains_source(spec)

        fieldnames = [col.strip() for col in first_row]
        if not any(fieldnames):
            raise ValueError(f"CSV file {spec.path} has no header row.")

        col_indices = {name: idx for idx, name in enumerate(fieldnames)}

        url_col = _find_column(
            fieldnames,
            spec.url_column,
            _URL_COLUMN_CANDIDATES,
            required=True,
            role="URL",
            path=spec.path,
        )
        assert url_col is not None
        url_idx = col_indices[url_col]

        label_idx: int | None = None
        if labeled:
            label_col = _find_column(
                fieldnames,
                spec.label_column,
                _LABEL_COLUMN_CANDIDATES,
                required=True,
                role="label",
                path=spec.path,
            )
            assert label_col is not None
            label_idx = col_indices[label_col]

        ts_col = _find_column(
            fieldnames,
            spec.timestamp_column,
            _TIMESTAMP_COLUMN_CANDIDATES,
            required=False,
            role="timestamp",
            path=spec.path,
        )
        ts_idx = col_indices[ts_col] if ts_col is not None else None

        src_col = _find_column(
            fieldnames,
            spec.source_column,
            _SOURCE_COLUMN_CANDIDATES,
            required=False,
            role="source",
            path=spec.path,
        )
        src_idx = col_indices[src_col] if src_col is not None else None

        syn_col = _find_column(
            fieldnames,
            spec.synthetic_column,
            _SYNTHETIC_COLUMN_CANDIDATES,
            required=False,
            role="is_synthetic",
            path=spec.path,
        )
        syn_idx = col_indices[syn_col] if syn_col is not None else None

        records: list[RawRecord] = []
        for row in reader:
            stats["raw_rows"] += 1
            raw_url = row[url_idx].strip() if url_idx < len(row) else ""
            if not raw_url:
                stats["dropped_empty"] += 1
                continue

            if labeled:
                assert label_idx is not None
                raw_label = row[label_idx] if label_idx < len(row) else ""
                if not str(raw_label).strip():
                    stats["dropped_invalid"] += 1
                    continue
                row_label = _parse_label(
                    str(raw_label),
                    invert_labels=spec.invert_labels,
                    source_context=f"source={spec.source_name!r} path={spec.path}",
                )
            else:
                assert spec.label is not None
                row_label = spec.label

            row_ts = row[ts_idx].strip() if (ts_idx is not None and ts_idx < len(row)) else ""
            if ts_col is not None and ts_col.strip().lower() in _COLLECTION_TIMESTAMP_COLUMNS:
                collected_at = row_ts if row_ts else spec.collected_at
                observation_time = None
                inferred_ts_kind = "import_timestamp"
            else:
                collected_at = spec.collected_at
                observation_time = row_ts if row_ts else None
                lower_ts_col = (ts_col or "").strip().lower()
                if not observation_time:
                    inferred_ts_kind = "import_timestamp"
                elif lower_ts_col == "submission_time":
                    inferred_ts_kind = "phishing_submission"
                elif lower_ts_col == "verification_time":
                    inferred_ts_kind = "phishing_verification"
                elif lower_ts_col in {"dateadded", "date_added"}:
                    inferred_ts_kind = "phishing_first_seen"
                else:
                    inferred_ts_kind = "unknown"

            row_src = row[src_idx].strip() if (src_idx is not None and src_idx < len(row)) else ""
            source_name = row_src if row_src else spec.source_name
            if row_src:
                observed_source_values.add(row_src)

            if row_src and row_src != spec.source_name:
                if row_src in validated_overrides:
                    ov = validated_overrides[row_src]
                    overrides_applied.add(row_src)
                    rec_source_url = ov.get("source_url")
                    rec_license = ov.get("license")
                    rec_attribution = ov.get("attribution")
                    rec_redistribution = ov.get("redistribution")
                    effective_ts_kind = ov.get("timestamp_kind") or inferred_ts_kind
                elif spec.allow_parent_license_inheritance:
                    parent_inherited_for.add(row_src)
                    rec_source_url = spec.source_url
                    rec_license = spec.license
                    rec_attribution = spec.attribution
                    rec_redistribution = spec.redistribution
                    effective_ts_kind = spec.timestamp_kind or inferred_ts_kind
                elif has_parent_licensing:
                    raise ValueError(
                        f"Ambiguous source provenance in {spec.path}: column {src_col!r} "
                        f"contains value {row_src!r} differing from parent source_name "
                        f"{spec.source_name!r}, while parent licensing/attribution metadata "
                        "is set. Refusing to blindly inherit parent metadata; provide "
                        "source_metadata_overrides, split into separate manifest entries, "
                        "or set allow_parent_license_inheritance=True only if verified."
                    )
                else:
                    rec_source_url = None
                    rec_license = None
                    rec_attribution = None
                    rec_redistribution = None
                    effective_ts_kind = inferred_ts_kind
            else:
                rec_source_url = spec.source_url
                rec_license = spec.license
                rec_attribution = spec.attribution
                rec_redistribution = spec.redistribution
                effective_ts_kind = spec.timestamp_kind or inferred_ts_kind

            raw_syn = row[syn_idx] if (syn_idx is not None and syn_idx < len(row)) else None
            row_syn = _parse_bool(raw_syn, default=spec.is_synthetic) if syn_idx is not None else spec.is_synthetic

            records.append(
                RawRecord(
                    raw_url=raw_url,
                    label=row_label,
                    source=source_name,
                    collected_at=collected_at,
                    is_synthetic=row_syn,
                    observation_time=observation_time,
                    timestamp_kind=effective_ts_kind,
                    source_url=rec_source_url,
                    license=rec_license,
                    attribution=rec_attribution,
                    redistribution=rec_redistribution,
                )
            )
    stats["source_column_provenance"] = {
        "parent_source_name": spec.source_name,
        "selected_source_column": src_col,
        "observed_source_values": sorted(observed_source_values),
        "explicit_overrides_applied": sorted(overrides_applied),
        "parent_license_inherited_for": sorted(parent_inherited_for),
        "allow_parent_license_inheritance": bool(spec.allow_parent_license_inheritance),
    }
    return records, stats


def load_source(spec: SourceSpec) -> tuple[list[RawRecord], dict[str, int]]:
    """Load raw URL records from a single local CSV or text source."""
    if not spec.path.is_file():
        raise FileNotFoundError(f"Dataset source file not found: {spec.path}")

    if spec.input_format == "labeled_csv":
        return _load_csv_source(spec, labeled=True)
    if spec.input_format == "domains":
        if spec.label is None:
            raise ValueError("Domain-only source requires an explicit label (0 or 1).")
        return _load_domains_source(spec)
    if spec.input_format == "txt":
        if spec.label is None:
            raise ValueError("Text source requires an explicit label (0 or 1).")
        return _load_text_source(spec)
    if spec.input_format == "csv":
        if spec.label is None:
            return _load_csv_source(spec, labeled=True)
        return _load_csv_source(spec, labeled=False)

    # Auto-detect format based on extension and presence of label column.
    suffix = spec.path.suffix.lower()
    if suffix in {".txt", ".list"}:
        if spec.label is None:
            raise ValueError(
                f"Plain-text source {spec.path} requires an explicit label."
            )
        return _load_text_source(spec)
    return _load_csv_source(spec, labeled=(spec.label is None))


def _count_series_stats(values: list[int]) -> dict[str, Any]:
    if not values:
        return {
            "min": None,
            "median": None,
            "mean": None,
            "p90": None,
            "p95": None,
            "p99": None,
            "max": None,
            "buckets": {
                "lt_30": 0,
                "30_to_59": 0,
                "60_to_119": 0,
                "120_to_249": 0,
                "250_plus": 0,
            },
        }
    s = pd.Series(values, dtype="float64")
    buckets = {
        "lt_30": sum(1 for v in values if v < 30),
        "30_to_59": sum(1 for v in values if 30 <= v < 60),
        "60_to_119": sum(1 for v in values if 60 <= v < 120),
        "120_to_249": sum(1 for v in values if 120 <= v < 250),
        "250_plus": sum(1 for v in values if v >= 250),
    }
    return {
        "min": int(s.min()),
        "median": round(float(s.median()), 2),
        "mean": round(float(s.mean()), 2),
        "p90": round(float(s.quantile(0.90)), 2),
        "p95": round(float(s.quantile(0.95)), 2),
        "p99": round(float(s.quantile(0.99)), 2),
        "max": int(s.max()),
        "buckets": buckets,
    }


def _single_scope_concentration(
    domains: list[str],
    top_n: int = 15,
) -> dict[str, Any]:
    total = len(domains)
    if total == 0:
        return {
            "row_count": 0,
            "unique_domains": 0,
            "multi_url_domains": 0,
            "max_domain_count": 0,
            "max_domain_share": 0.0,
            "top_10_domain_share": 0.0,
            "top_50_domain_share": 0.0,
            "hhi": 0.0,
            "top_domains": [],
        }
    counts = Counter(domains)
    ranked = counts.most_common()
    top_10_sum = sum(c for _, c in ranked[:10])
    top_50_sum = sum(c for _, c in ranked[:50])
    hhi = sum((c / total) ** 2 for _, c in ranked)
    return {
        "row_count": total,
        "unique_domains": len(counts),
        "multi_url_domains": sum(1 for _, c in ranked if c > 1),
        "max_domain_count": ranked[0][1],
        "max_domain_share": round(ranked[0][1] / total, 6),
        "top_10_domain_share": round(top_10_sum / total, 6),
        "top_50_domain_share": round(top_50_sum / total, 6),
        "hhi": round(hhi, 6),
        "top_domains": [
            {"domain": d, "count": c, "share": round(c / total, 6)}
            for d, c in ranked[:top_n]
        ],
    }


def _private_suffix_platform_summary(
    registered_domains: list[str],
    effective_domains: list[str],
    top_n: int = 15,
) -> dict[str, Any]:
    tenants_by_platform: dict[str, set[str]] = defaultdict(set)
    rows_by_platform: Counter[str] = Counter()
    for reg, eff in zip(registered_domains, effective_domains):
        if eff != reg:
            tenants_by_platform[reg].add(eff)
            rows_by_platform[reg] += 1
    ranked = rows_by_platform.most_common(top_n)
    return {
        "platform_count": len(tenants_by_platform),
        "rows_on_private_suffix_platforms": sum(rows_by_platform.values()),
        "top_platforms": [
            {
                "registered_domain": plat,
                "row_count": cnt,
                "unique_tenants": len(tenants_by_platform[plat]),
            }
            for plat, cnt in ranked
        ],
        "psl_note": (
            "Uses offline Mozilla PSL private-suffix snapshot via tldextract. "
            "Hosts present in the bundled snapshot (e.g., web.app, firebaseapp.com, "
            "github.io, repl.co, netlify.app, pages.dev, workers.dev) resolve per "
            "tenant; platforms absent from the snapshot (e.g., weeblysite.com, "
            "ipfs.io) fall back to their ICANN registered domain."
        ),
    }


def compute_domain_concentration(
    df: pd.DataFrame,
    *,
    top_n: int = 15,
) -> dict[str, Any]:
    """Compute domain concentration metrics across both registered & effective scopes."""
    if df.empty:
        empty_scope = _single_scope_concentration([], top_n=top_n)
        return {
            "overall": {
                "registered": empty_scope,
                "effective": empty_scope,
                "private_suffix_platforms": _private_suffix_platform_summary(
                    [], [], top_n=top_n
                ),
            },
            "legitimate_0": {"registered": empty_scope, "effective": empty_scope},
            "phishing_1": {"registered": empty_scope, "effective": empty_scope},
        }

    urls = df["url"].astype(str).tolist()
    reg_domains = (
        df["group_domain"].astype(str).tolist()
        if "group_domain" in df.columns
        else [extract_registered_domain(u) for u in urls]
    )
    eff_domains = [extract_effective_domain(u) for u in urls]
    labels = df["label"].astype(int).tolist()

    def _subset(target_label: int) -> dict[str, Any]:
        sub_reg = [r for r, y in zip(reg_domains, labels) if y == target_label]
        sub_eff = [e for e, y in zip(eff_domains, labels) if y == target_label]
        return {
            "registered": _single_scope_concentration(sub_reg, top_n=top_n),
            "effective": _single_scope_concentration(sub_eff, top_n=top_n),
        }

    return {
        "overall": {
            "registered": _single_scope_concentration(reg_domains, top_n=top_n),
            "effective": _single_scope_concentration(eff_domains, top_n=top_n),
            "private_suffix_platforms": _private_suffix_platform_summary(
                reg_domains, eff_domains, top_n=top_n
            ),
        },
        "legitimate_0": _subset(0),
        "phishing_1": _subset(1),
    }


def _compute_cramers_v(contingency: dict[str, dict[int, int]]) -> float | None:
    """Compute Cramér's V for a source x binary-label contingency table."""
    if len(contingency) < 2:
        return None
    row_totals = {src: sum(counts.values()) for src, counts in contingency.items()}
    total = sum(row_totals.values())
    if total == 0:
        return None
    col_totals = {
        0: sum(counts.get(0, 0) for counts in contingency.values()),
        1: sum(counts.get(1, 0) for counts in contingency.values()),
    }
    if col_totals[0] == 0 or col_totals[1] == 0:
        return None
    chi2 = 0.0
    for src, counts in contingency.items():
        rt = row_totals[src]
        for label in (0, 1):
            expected = (rt * col_totals[label]) / total
            if expected > 0:
                observed = counts.get(label, 0)
                chi2 += ((observed - expected) ** 2) / expected
    return round(math.sqrt(chi2 / total), 6)


def _deterministic_url_rank(url: str, seed: int) -> str:
    return hashlib.sha256(f"{seed}:{url}".encode("utf-8", errors="replace")).hexdigest()


def apply_domain_caps(
    df: pd.DataFrame,
    *,
    max_per_domain: int | None = None,
    cap_scope: DomainScope = "effective",
    max_per_platform_domain: int | None = None,
    random_state: int = 42,
) -> tuple[pd.DataFrame, set[str], dict[str, Any]]:
    """Apply deterministic per-(domain, label) URL caps with before/after reporting.

    When ``cap_scope="effective"`` (default), PSL-private-suffix tenants such as
    ``evil1.web.app`` and ``evil2.web.app`` are capped independently; pairing it
    with ``max_per_platform_domain`` additionally limits the combined ICANN
    platform domain (e.g., ``web.app``) so multi-tenant hosts cannot dominate a
    class. Capping uses seeded SHA-256 URL ordering to avoid alphabetical path
    bias. Never alters URL strings or fabricates samples.
    """
    if cap_scope not in ("registered", "effective"):
        raise ValueError(
            f"Invalid domain cap scope {cap_scope!r}. Expected 'registered' or 'effective'."
        )
    if max_per_domain is not None and (
        isinstance(max_per_domain, bool) or not isinstance(max_per_domain, int) or max_per_domain < 1
    ):
        raise ValueError(f"max_per_domain must be an integer >= 1; got {max_per_domain!r}.")
    if max_per_platform_domain is not None and (
        isinstance(max_per_platform_domain, bool)
        or not isinstance(max_per_platform_domain, int)
        or max_per_platform_domain < 1
    ):
        raise ValueError(
            f"max_per_platform_domain must be an integer >= 1; got {max_per_platform_domain!r}."
        )

    before_conc = compute_domain_concentration(df)
    if max_per_domain is None and max_per_platform_domain is None:
        return (
            df.copy(),
            set(),
            {
                "enabled": False,
                "cap_scope": cap_scope,
                "max_per_domain": None,
                "max_per_platform_domain": None,
                "random_state": random_state,
                "selection_rule": "none",
                "rows_before": len(df),
                "rows_after": len(df),
                "dropped_rows": 0,
                "dropped_by_primary_cap": 0,
                "dropped_by_platform_cap": 0,
                "before_concentration": before_conc,
                "after_concentration": before_conc,
            },
        )

    records = df.to_dict(orient="records")
    # Sort deterministically by seeded SHA-256 hash so capping samples evenly
    # across paths/queries instead of preferring alphabetically earliest URLs.
    ranked_indices = sorted(
        range(len(records)),
        key=lambda i: (
            _deterministic_url_rank(str(records[i]["url"]), random_state),
            str(records[i]["url"]),
        ),
    )

    primary_counts: Counter[tuple[str, int]] = Counter()
    primary_kept: list[int] = []
    dropped_urls: set[str] = set()
    dropped_primary = 0
    dropped_platform = 0

    for idx in ranked_indices:
        row = records[idx]
        url = str(row["url"])
        label = int(row["label"])
        reg_domain = str(row.get("group_domain") or extract_registered_domain(url))
        cap_domain = (
            reg_domain if cap_scope == "registered" else extract_effective_domain(url)
        )

        if max_per_domain is not None and primary_counts[(cap_domain, label)] >= max_per_domain:
            dropped_primary += 1
            dropped_urls.add(url)
            continue

        primary_counts[(cap_domain, label)] += 1
        primary_kept.append(idx)

    platform_counts: Counter[tuple[str, int]] = Counter()
    keep_indices: set[int] = set()
    for idx in primary_kept:
        row = records[idx]
        url = str(row["url"])
        label = int(row["label"])
        reg_domain = str(row.get("group_domain") or extract_registered_domain(url))

        if (
            max_per_platform_domain is not None
            and platform_counts[(reg_domain, label)] >= max_per_platform_domain
        ):
            dropped_platform += 1
            dropped_urls.add(url)
            continue

        platform_counts[(reg_domain, label)] += 1
        keep_indices.add(idx)

    capped_df = df.iloc[sorted(keep_indices)].reset_index(drop=True)
    after_conc = compute_domain_concentration(capped_df)
    return (
        capped_df,
        dropped_urls,
        {
            "enabled": True,
            "cap_scope": cap_scope,
            "max_per_domain": max_per_domain,
            "max_per_platform_domain": max_per_platform_domain,
            "random_state": random_state,
            "selection_rule": (
                "per_(domain,label)_seeded_sha256_uniform_order_"
                "no_url_modification"
            ),
            "rows_before": len(df),
            "rows_after": len(capped_df),
            "dropped_rows": len(dropped_urls),
            "dropped_by_primary_cap": dropped_primary,
            "dropped_by_platform_cap": dropped_platform,
            "before_concentration": before_conc,
            "after_concentration": after_conc,
        },
    )


def build_dataset_with_provenance(
    records: Iterable[RawRecord],
    *,
    strip_fragment: bool = False,
    max_url_length: int = MAX_URL_LENGTH,
    max_conflict_examples: int = 500,
) -> DatasetBuildResult:
    """Normalize, deduplicate, preserve all corroborating provenance, and report conflicts.

    Guarantees:
    - Conflicting-label normalized URLs are dropped completely (all occurrences)
      and never resolved by alphabetical source ordering.
    - URLs exceeding ``max_url_length`` (default: API limit ``8192``) are never
      silently truncated; they are dropped with provenance status ``dropped_too_long``.
    - Agreeing multi-source observations retain a single canonical row in
      ``dataframe`` (exact ``OUTPUT_COLUMNS``) chosen deterministically by
      earliest valid observation/collection timestamp, then source/collected_at/raw_url,
      while ALL distinct source provenance records are preserved in ``provenance_df``.
    """
    if (
        isinstance(max_url_length, bool)
        or not isinstance(max_url_length, int)
        or max_url_length < 16
    ):
        raise ValueError(
            f"max_url_length must be an integer >= 16; got {max_url_length!r}."
        )

    stats = {
        "input_records": 0,
        "dropped_empty": 0,
        "dropped_invalid": 0,
        "dropped_too_long": 0,
        "dropped_unsupported_scheme": 0,
        "dropped_duplicate": 0,
        "dropped_conflicting_label": 0,
        "dropped_conflicting_fragment_variant": 0,
        "scheme_synthesized_rows": 0,
        "multi_source_urls": 0,
        "corroborating_provenance_rows": 0,
    }

    normalized_by_url: dict[str, list[RawRecord]] = defaultdict(list)
    canonical_labels: dict[str, set[int]] = defaultdict(set)
    canonical_to_urls: dict[str, set[str]] = defaultdict(set)
    rejected_provenance_rows: list[dict[str, object]] = []
    for rec in records:
        stats["input_records"] += 1
        norm_url, drop_reason = normalize_url(
            rec.raw_url,
            strip_fragment=strip_fragment,
            max_length=max_url_length,
        )
        if drop_reason is not None or norm_url is None:
            key = f"dropped_{drop_reason or 'invalid'}"
            stats[key] = stats.get(key, 0) + 1
            if drop_reason == "too_long":
                rejected_provenance_rows.append(
                    {
                        "url": rec.raw_url.strip() if isinstance(rec.raw_url, str) else "",
                        "label": int(rec.label),
                        "source": rec.source,
                        "source_url": rec.source_url or "",
                        "collected_at": rec.collected_at,
                        "observation_time": rec.observation_time or "",
                        "timestamp_kind": rec.timestamp_kind
                        or ("import_timestamp" if not rec.observation_time else "unknown"),
                        "license": rec.license or "",
                        "attribution": rec.attribution or "",
                        "redistribution": rec.redistribution or "",
                        "is_synthetic": bool(rec.is_synthetic),
                        "scheme_synthesized": bool(rec.scheme_synthesized),
                        "occurrences": 1,
                        "is_primary": False,
                        "status": "dropped_too_long",
                    }
                )
            continue
        normalized_by_url[norm_url].append(rec)
        # Always compute fragment-stripped canonical identity for conflict detection
        # because HTTP servers never receive URL fragments.
        canon_url, _ = normalize_url(
            norm_url, strip_fragment=True, max_length=max_url_length
        )
        canon_key = canon_url or norm_url
        canonical_labels[canon_key].add(int(rec.label))
        canonical_to_urls[canon_key].add(norm_url)

    conflicting_canonical_keys = {
        canon_key for canon_key, labels in canonical_labels.items() if len(labels) > 1
    }

    rows: list[dict[str, object]] = []
    provenance_rows: list[dict[str, object]] = []
    url_conflict_examples: list[dict[str, Any]] = []
    unique_conflicting_urls = 0
    unique_fragment_variant_urls = 0
    within_source_url_conflicts = 0
    cross_source_url_conflicts = 0
    within_source_fragment_groups: set[str] = set()
    cross_source_fragment_groups: set[str] = set()
    fragment_variant_sources: dict[str, dict[str, set[str]]] = defaultdict(
        lambda: {"0": set(), "1": set()}
    )
    for canon_key in conflicting_canonical_keys:
        if len(canonical_to_urls[canon_key]) > 1:
            for member_url in canonical_to_urls[canon_key]:
                for r in normalized_by_url[member_url]:
                    fragment_variant_sources[canon_key][str(int(r.label))].add(r.source)
            if (
                fragment_variant_sources[canon_key]["0"]
                & fragment_variant_sources[canon_key]["1"]
            ):
                within_source_fragment_groups.add(canon_key)
            else:
                cross_source_fragment_groups.add(canon_key)

    for norm_url in sorted(normalized_by_url):
        entries = sorted(
            normalized_by_url[norm_url],
            key=lambda r: (
                _timestamp_sort_key(r),
                r.source,
                r.collected_at,
                r.raw_url,
                r.label,
            ),
        )
        label_set = {r.label for r in entries}
        occurrences = len(entries)
        canon_url, _ = normalize_url(norm_url, strip_fragment=True)
        canon_key = canon_url or norm_url
        is_exact_conflict = len(label_set) > 1
        is_fragment_variant_conflict = (
            not is_exact_conflict and canon_key in conflicting_canonical_keys
        )

        # Group identical provenance tuples so repeated identical rows collapse
        # to an occurrence count without losing any distinct source metadata.
        prov_counts: Counter[tuple[Any, ...]] = Counter()
        for r in entries:
            prov_key = (
                int(r.label),
                r.source,
                r.source_url or "",
                r.collected_at,
                r.observation_time or "",
                r.timestamp_kind or ("import_timestamp" if not r.observation_time else "unknown"),
                r.license or "",
                r.attribution or "",
                r.redistribution or "",
                bool(r.is_synthetic),
                bool(r.scheme_synthesized),
            )
            prov_counts[prov_key] += 1

        if is_exact_conflict or is_fragment_variant_conflict:
            unique_conflicting_urls += 1
            stats["dropped_conflicting_label"] += occurrences
            sources_by_label: dict[str, set[str]] = {"0": set(), "1": set()}
            occ_by_label: dict[str, int] = {"0": 0, "1": 0}
            if is_exact_conflict:
                for r in entries:
                    sources_by_label[str(r.label)].add(r.source)
                    occ_by_label[str(r.label)] += 1
                if sources_by_label["0"] & sources_by_label["1"]:
                    within_source_url_conflicts += 1
                else:
                    cross_source_url_conflicts += 1
                conflict_type = "exact_url"
                prov_status = "dropped_conflicting_label"
                variant_urls = [norm_url]
                labels_seen = sorted(int(v) for v in label_set)
            else:
                unique_fragment_variant_urls += 1
                stats["dropped_conflicting_fragment_variant"] += occurrences
                sources_by_label = fragment_variant_sources[canon_key]
                for r in entries:
                    occ_by_label[str(r.label)] += 1
                conflict_type = "fragment_variant"
                prov_status = "dropped_conflicting_fragment_variant"
                variant_urls = sorted(canonical_to_urls[canon_key])
                labels_seen = sorted(int(v) for v in canonical_labels[canon_key])

            if len(url_conflict_examples) < max_conflict_examples:
                url_conflict_examples.append(
                    {
                        "url": norm_url,
                        "canonical_url": canon_key,
                        "conflict_type": conflict_type,
                        "variant_urls": variant_urls,
                        "group_domain": extract_registered_domain(norm_url),
                        "effective_domain": extract_effective_domain(norm_url),
                        "labels_seen": labels_seen,
                        "occurrences_by_label": occ_by_label,
                        "sources_by_label": {
                            k: sorted(v) for k, v in sources_by_label.items()
                        },
                        "resolution": "dropped_all_occurrences",
                    }
                )
            for prov_key in sorted(prov_counts):
                provenance_rows.append(
                    {
                        "url": norm_url,
                        "label": prov_key[0],
                        "source": prov_key[1],
                        "source_url": prov_key[2],
                        "collected_at": prov_key[3],
                        "observation_time": prov_key[4],
                        "timestamp_kind": prov_key[5],
                        "license": prov_key[6],
                        "attribution": prov_key[7],
                        "redistribution": prov_key[8],
                        "is_synthetic": prov_key[9],
                        "scheme_synthesized": prov_key[10],
                        "occurrences": prov_counts[prov_key],
                        "is_primary": False,
                        "status": prov_status,
                    }
                )
            continue

        if occurrences > 1:
            stats["dropped_duplicate"] += occurrences - 1

        primary = entries[0]
        primary_key = (
            int(primary.label),
            primary.source,
            primary.source_url or "",
            primary.collected_at,
            primary.observation_time or "",
            primary.timestamp_kind
            or ("import_timestamp" if not primary.observation_time else "unknown"),
            primary.license or "",
            primary.attribution or "",
            primary.redistribution or "",
            bool(primary.is_synthetic),
            bool(primary.scheme_synthesized),
        )
        distinct_sources = {r.source for r in entries}
        if len(distinct_sources) > 1:
            stats["multi_source_urls"] += 1

        for prov_key in sorted(prov_counts):
            is_primary = prov_key == primary_key
            if not is_primary:
                stats["corroborating_provenance_rows"] += 1
            provenance_rows.append(
                {
                    "url": norm_url,
                    "label": prov_key[0],
                    "source": prov_key[1],
                    "source_url": prov_key[2],
                    "collected_at": prov_key[3],
                    "observation_time": prov_key[4],
                    "timestamp_kind": prov_key[5],
                    "license": prov_key[6],
                    "attribution": prov_key[7],
                    "redistribution": prov_key[8],
                    "is_synthetic": prov_key[9],
                    "scheme_synthesized": prov_key[10],
                    "occurrences": prov_counts[prov_key],
                    "is_primary": is_primary,
                    "status": "retained" if is_primary else "corroborating",
                }
            )

        if primary.scheme_synthesized:
            stats["scheme_synthesized_rows"] += 1

        features = extract_url_features(norm_url)
        # Enforce strict alignment with canonical FEATURE_NAMES.
        if tuple(features.keys()) != FEATURE_NAMES:
            raise ValueError(
                "extract_url_features keys do not match canonical FEATURE_NAMES: "
                f"{tuple(features.keys())} != {FEATURE_NAMES}"
            )

        row: dict[str, object] = {
            "url": norm_url,
            "label": int(primary.label),
            "source": primary.source,
            "collected_at": primary.collected_at,
            "is_synthetic": bool(primary.is_synthetic),
            "group_domain": extract_group_domain(norm_url),
        }
        row.update(features)
        rows.append(row)

    if rejected_provenance_rows:
        provenance_rows.extend(rejected_provenance_rows)

    df = pd.DataFrame(rows, columns=list(OUTPUT_COLUMNS))
    provenance_df = pd.DataFrame(provenance_rows, columns=list(PROVENANCE_COLUMNS))
    conflicts_report = build_domain_conflicts_report(
        df,
        url_conflict_summary={
            "unique_urls_dropped": unique_conflicting_urls,
            "total_rows_dropped": stats["dropped_conflicting_label"],
            "fragment_variant_unique_urls_dropped": unique_fragment_variant_urls,
            "fragment_variant_rows_dropped": stats["dropped_conflicting_fragment_variant"],
            "fragment_variant_groups_dropped": len(
                within_source_fragment_groups | cross_source_fragment_groups
            ),
            "within_source_conflicts": within_source_url_conflicts
            + len(within_source_fragment_groups),
            "cross_source_conflicts": cross_source_url_conflicts
            + len(cross_source_fragment_groups),
            "resolution_policy": (
                "dropped_all_occurrences_never_resolved_by_source_order"
            ),
            "truncated": unique_conflicting_urls > max_conflict_examples,
            "examples": url_conflict_examples,
        },
        max_examples=max_conflict_examples,
    )
    return DatasetBuildResult(
        dataframe=df,
        provenance_df=provenance_df,
        conflicts_report=conflicts_report,
        stats=stats,
    )


def build_dataset_dataframe(
    records: Iterable[RawRecord],
) -> tuple[pd.DataFrame, dict[str, int]]:
    """Backward-compatible wrapper returning ``(dataset_df, prep_stats)``."""
    result = build_dataset_with_provenance(records)
    return result.dataframe, result.stats


def build_domain_conflicts_report(
    df: pd.DataFrame,
    *,
    url_conflict_summary: dict[str, Any] | None = None,
    max_examples: int = 500,
) -> dict[str, Any]:
    """Report domains containing both legitimate (0) and phishing (1) labels."""
    def _collect_conflicts(domain_values: list[str], is_registered: bool) -> dict[str, Any]:
        by_domain: dict[str, dict[str, Any]] = defaultdict(
            lambda: {
                "legit": 0,
                "phish": 0,
                "legit_sources": set(),
                "phish_sources": set(),
                "effective_tenants": set(),
            }
        )
        urls = df["url"].astype(str).tolist()
        labels = df["label"].astype(int).tolist()
        sources = df["source"].astype(str).tolist()
        eff_domains = [extract_effective_domain(u) for u in urls]
        for dom, eff, y, src in zip(domain_values, eff_domains, labels, sources):
            bucket = by_domain[dom]
            if y == 0:
                bucket["legit"] += 1
                bucket["legit_sources"].add(src)
            else:
                bucket["phish"] += 1
                bucket["phish_sources"].add(src)
            if is_registered and eff != dom:
                bucket["effective_tenants"].add(eff)

        conflicts: list[dict[str, Any]] = []
        for dom, info in by_domain.items():
            if info["legit"] > 0 and info["phish"] > 0:
                entry: dict[str, Any] = {
                    "domain": dom,
                    "legitimate_count": info["legit"],
                    "phishing_count": info["phish"],
                    "total_count": info["legit"] + info["phish"],
                    "legitimate_sources": sorted(info["legit_sources"]),
                    "phishing_sources": sorted(info["phish_sources"]),
                    "split_handling": "kept_in_single_split_by_split_group_domain",
                }
                if is_registered:
                    entry["is_private_suffix_platform"] = bool(info["effective_tenants"])
                    entry["distinct_private_suffix_tenants"] = len(
                        info["effective_tenants"]
                    )
                conflicts.append(entry)

        conflicts.sort(key=lambda item: (-item["total_count"], item["domain"]))
        return {
            "conflicting_domain_count": len(conflicts),
            "total_rows_in_conflicting_domains": sum(
                item["total_count"] for item in conflicts
            ),
            "truncated": len(conflicts) > max_examples,
            "domains": conflicts[:max_examples],
        }

    if df.empty:
        reg_conflicts = _collect_conflicts([], is_registered=True)
        eff_conflicts = _collect_conflicts([], is_registered=False)
    else:
        urls = df["url"].astype(str).tolist()
        reg_vals = (
            df["group_domain"].astype(str).tolist()
            if "group_domain" in df.columns
            else [extract_registered_domain(u) for u in urls]
        )
        eff_vals = [extract_effective_domain(u) for u in urls]
        reg_conflicts = _collect_conflicts(reg_vals, is_registered=True)
        eff_conflicts = _collect_conflicts(eff_vals, is_registered=False)

    return {
        "schema_version": "1.0.0",
        "generated_at": utc_now_iso(),
        "url_level_conflicts": url_conflict_summary
        or {
            "unique_urls_dropped": 0,
            "total_rows_dropped": 0,
            "within_source_conflicts": 0,
            "cross_source_conflicts": 0,
            "resolution_policy": (
                "dropped_all_occurrences_never_resolved_by_source_order"
            ),
            "truncated": False,
            "examples": [],
        },
        "domain_level_conflicts": {
            "registered_domain": reg_conflicts,
            "effective_domain": eff_conflicts,
            "note": (
                "Shared domains can arise from multi-tenant hosting platforms "
                "(e.g., github.io, web.app) or compromised legitimate websites. "
                "URLs with identical normalized strings and conflicting labels "
                "are dropped prior to this report."
            ),
        },
    }


def compute_dataset_structure_audit(
    df: pd.DataFrame,
    *,
    pre_cap_df: pd.DataFrame | None = None,
    scheme_synthesized_rows: int = 0,
    top_n: int = 15,
) -> dict[str, Any]:
    """Compute structural, TLD, source-correlation, and shortcut-bias audit metrics."""
    def _pct(count: int, total: int) -> float:
        return round((count / total) * 100.0, 2) if total > 0 else 0.0

    source_contingency: dict[str, dict[int, int]] = defaultdict(lambda: {0: 0, 1: 0})
    for src, y in zip(df["source"].astype(str).tolist(), df["label"].astype(int).tolist()):
        source_contingency[src][y] += 1

    per_source_summary: dict[str, dict[str, Any]] = {}
    for src in sorted(source_contingency):
        c0 = source_contingency[src].get(0, 0)
        c1 = source_contingency[src].get(1, 0)
        tot = c0 + c1
        majority = max(c0, c1)
        per_source_summary[src] = {
            "total": tot,
            "legitimate_0": c0,
            "phishing_1": c1,
            "purity": round(majority / tot, 4) if tot else 0.0,
            "dominant_label": 0 if c0 >= c1 else 1,
        }

    cramers_v = _compute_cramers_v(source_contingency)
    class_blocks: dict[str, dict[str, Any]] = {}
    for cls_val, cls_key in ((0, "legitimate_0"), (1, "phishing_1")):
        sub = df.loc[df["label"] == cls_val]
        n = len(sub)
        urls = sub["url"].astype(str).tolist()
        tlds = [extract_url_tld(u) for u in urls]
        tld_counts = Counter(tlds)
        https_count = int((sub["has_https"] == 1).sum()) if n else 0
        http_count = n - https_count
        root_only = (
            int(((sub["path_length"] <= 1) & (sub["query_length"] == 0)).sum())
            if n
            else 0
        )
        non_root_no_q = (
            int(((sub["path_length"] > 1) & (sub["query_length"] == 0)).sum())
            if n
            else 0
        )
        has_query = int((sub["query_length"] > 0).sum()) if n else 0
        diff_9 = (
            int(((sub["url_length"] - sub["hostname_length"]) == 9).sum()) if n else 0
        )
        diff_8 = (
            int(((sub["url_length"] - sub["hostname_length"]) == 8).sum()) if n else 0
        )
        num_path = sum(1 for u in urls if _NUMERIC_PATH_SEGMENT_RE.search(urlsplit(u).path))
        alpha_ver_path = sum(
            1 for u in urls if _ALPHA_VERSION_PATH_SEGMENT_RE.search(urlsplit(u).path)
        )
        src_counts = Counter(sub["source"].astype(str).tolist())
        max_src_share = round(max(src_counts.values()) / n, 4) if (n and src_counts) else 0.0

        class_blocks[cls_key] = {
            "count": n,
            "share_pct": _pct(n, len(df)),
            "sources": dict(sorted(src_counts.items())),
            "max_single_source_share": max_src_share,
            "schemes": {
                "https": https_count,
                "https_pct": _pct(https_count, n),
                "http": http_count,
                "http_pct": _pct(http_count, n),
            },
            "structure": {
                "root_only": root_only,
                "root_only_pct": _pct(root_only, n),
                "non_root_path_no_query": non_root_no_q,
                "non_root_path_no_query_pct": _pct(non_root_no_q, n),
                "has_query": has_query,
                "has_query_pct": _pct(has_query, n),
                "url_len_minus_host_len_eq_9": diff_9,
                "url_len_minus_host_len_eq_9_pct": _pct(diff_9, n),
                "url_len_minus_host_len_eq_8": diff_8,
                "url_len_minus_host_len_eq_8_pct": _pct(diff_8, n),
                "numeric_path_segment": num_path,
                "numeric_path_segment_pct": _pct(num_path, n),
                "alphanumeric_version_path_segment": alpha_ver_path,
                "alphanumeric_version_path_segment_pct": _pct(alpha_ver_path, n),
                "subdomain_ge_3": int((sub["subdomain_count"] >= 3).sum()) if n else 0,
                "has_ip_address": int((sub["has_ip_address"] == 1).sum()) if n else 0,
                "has_punycode": int((sub["has_punycode"] == 1).sum()) if n else 0,
                "at_symbol_gt_0": int((sub["at_symbol_count"] > 0).sum()) if n else 0,
                "suspicious_keyword_gt_0": (
                    int((sub["suspicious_keyword_count"] > 0).sum()) if n else 0
                ),
                "suspicious_tld": int((sub["suspicious_tld"] == 1).sum()) if n else 0,
                "brand_impersonation_indicator": (
                    int((sub["brand_impersonation_indicator"] == 1).sum()) if n else 0
                ),
            },
            "url_length_stats": _count_series_stats(
                sub["url_length"].astype(int).tolist() if n else []
            ),
            "tlds": {
                "unique_tlds": len(tld_counts),
                "top_tlds": [
                    {"tld": t, "count": c, "pct": _pct(c, n)}
                    for t, c in tld_counts.most_common(top_n)
                ],
                "modern_target_tlds": {
                    t: {
                        "count": tld_counts.get(t, 0),
                        "pct": _pct(tld_counts.get(t, 0), n),
                    }
                    for t in _MODERN_TARGET_TLDS
                },
            },
        }

    final_conc = compute_domain_concentration(df, top_n=top_n)
    pre_cap_conc = (
        compute_domain_concentration(pre_cap_df, top_n=top_n)
        if pre_cap_df is not None
        else None
    )

    warnings: list[dict[str, Any]] = []
    leg = class_blocks["legitimate_0"]
    phi = class_blocks["phishing_1"]
    if leg["count"] > 0 and phi["count"] > 0:
        https_gap = abs(leg["schemes"]["https_pct"] - phi["schemes"]["https_pct"])
        if https_gap >= 40.0 or leg["schemes"]["http"] == 0 or phi["schemes"]["http"] == 0:
            warnings.append(
                {
                    "code": "scheme_shortcut_risk",
                    "severity": "high",
                    "detail": (
                        f"HTTPS share differs sharply: legit={leg['schemes']['https_pct']}%, "
                        f"phish={phi['schemes']['https_pct']}% (gap={https_gap:.2f} pp)."
                    ),
                }
            )
        root_gap = abs(leg["structure"]["root_only_pct"] - phi["structure"]["root_only_pct"])
        if (
            leg["structure"]["root_only_pct"] >= 95.0
            or phi["structure"]["root_only_pct"] >= 95.0
            or root_gap >= 30.0
        ):
            warnings.append(
                {
                    "code": "root_only_structural_bias",
                    "severity": "high",
                    "detail": (
                        f"Root-only share: legit={leg['structure']['root_only_pct']}%, "
                        f"phish={phi['structure']['root_only_pct']}% (gap={root_gap:.2f} pp)."
                    ),
                }
            )
        q_leg = leg["structure"]["has_query_pct"]
        q_phi = phi["structure"]["has_query_pct"]
        if (q_leg <= 0.5 and q_phi >= 3.0) or (q_phi <= 0.5 and q_leg >= 3.0):
            warnings.append(
                {
                    "code": "query_parameter_shortcut_risk",
                    "severity": "high",
                    "detail": (
                        f"Query-string URL share: legit={q_leg}%, phish={q_phi}%."
                    ),
                }
            )
        if cramers_v is not None and cramers_v >= 0.7:
            warnings.append(
                {
                    "code": "source_label_correlation_high",
                    "severity": "high",
                    "detail": (
                        f"Source-label Cramér's V={cramers_v:.4f} (>= 0.70); model may "
                        "learn collection-source artifacts instead of phishing cues."
                    ),
                }
            )
        for cls_key, block in (("legitimate_0", leg), ("phishing_1", phi)):
            top_10_share = final_conc[cls_key]["registered"]["top_10_domain_share"]
            if top_10_share >= 0.10:
                warnings.append(
                    {
                        "code": "domain_concentration_high",
                        "severity": "medium",
                        "detail": (
                            f"Top 10 registered domains hold {top_10_share * 100:.2f}% "
                            f"of {cls_key} rows."
                        ),
                    }
                )
    if scheme_synthesized_rows > 0:
        warnings.append(
            {
                "code": "scheme_synthesized_rows_present",
                "severity": "high",
                "detail": (
                    f"{scheme_synthesized_rows} row(s) came from domain-only lists "
                    "with synthesized 'https://' + '/'."
                ),
            }
        )

    return {
        "schema_version": "1.0.0",
        "generated_at": utc_now_iso(),
        "row_count": len(df),
        "class_distribution": {
            "legitimate_0": leg["count"],
            "phishing_1": phi["count"],
            "legitimate_pct": leg["share_pct"],
            "phishing_pct": phi["share_pct"],
        },
        "source_distribution": {
            "source_count": len(per_source_summary),
            "cramers_v_source_label": cramers_v,
            "by_source": per_source_summary,
        },
        "by_class": class_blocks,
        "domain_concentration": {
            "before_capping": pre_cap_conc,
            "final": final_conc,
        },
        "shortcut_warnings": warnings,
    }


def load_excluded_domains_file(path: Path) -> ExcludedDomains:
    """Load domain exclusions separating whole-platform vs PSL-tenant entries.

    A specific tenant on a PSL private suffix (e.g., ``evil.web.app``) is placed
    in ``tenant_domains`` so excluding it does NOT wipe out sibling tenants such
    as ``innocent.web.app``. Bare/ICANN domains (e.g., ``web.app`` or
    ``example.com``) are placed in ``platform_domains``.
    """
    if not path.is_file():
        raise FileNotFoundError(f"Excluded domains file not found: {path}")
    platform_domains: set[str] = set()
    tenant_domains: set[str] = set()

    def _record_entry(raw_val: str) -> None:
        cleaned = raw_val.strip()
        if not cleaned:
            return
        target = cleaned if "://" in cleaned else f"https://{cleaned}/"
        reg = extract_registered_domain(target)
        eff = extract_effective_domain(target)
        if eff != reg:
            tenant_domains.add(eff)
        else:
            platform_domains.add(reg)

    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(_iter_non_comment_stream(handle))
            fieldnames = list(reader.fieldnames or [])
            col = _find_column(
                fieldnames,
                None,
                ("group_domain", "domain", "hostname", "url"),
                required=True,
                role="domain",
                path=path,
            )
            assert col is not None
            for row in reader:
                _record_entry(row.get(col) or "")
    else:
        for line in _iter_non_comment_lines(path):
            _record_entry(line)
    return ExcludedDomains(
        platform_domains=frozenset(platform_domains),
        tenant_domains=frozenset(tenant_domains),
    )


def apply_domain_exclusions(
    df: pd.DataFrame,
    excluded_domains: ExcludedDomains | set[str],
) -> tuple[pd.DataFrame, set[str], dict[str, Any]]:
    """Drop rows matching ``excluded_domains`` without tenant-to-platform collateral damage."""
    if isinstance(excluded_domains, ExcludedDomains):
        platform_set = excluded_domains.platform_domains
        tenant_set = excluded_domains.tenant_domains
    else:
        platform_domains_tmp: set[str] = set()
        tenant_domains_tmp: set[str] = set()
        for entry in excluded_domains:
            target = entry if "://" in entry else f"https://{entry}/"
            reg = extract_registered_domain(target)
            eff = extract_effective_domain(target)
            if eff != reg:
                tenant_domains_tmp.add(eff)
            else:
                platform_domains_tmp.add(reg)
        platform_set = frozenset(platform_domains_tmp)
        tenant_set = frozenset(tenant_domains_tmp)

    if (not platform_set and not tenant_set) or df.empty:
        return (
            df.copy(),
            set(),
            {
                "enabled": bool(platform_set or tenant_set),
                "excluded_platform_entries": len(platform_set),
                "excluded_tenant_entries": len(tenant_set),
                "excluded_domain_entries": len(platform_set) + len(tenant_set),
                "dropped_rows": 0,
                "matched_domains": 0,
            },
        )
    keep_mask: list[bool] = []
    dropped_urls: set[str] = set()
    matched: set[str] = set()
    for url, reg in zip(df["url"].astype(str).tolist(), df["group_domain"].astype(str).tolist()):
        eff = extract_effective_domain(url)
        if eff in tenant_set:
            hit: str | None = eff
        elif reg in platform_set or eff in platform_set:
            hit = reg if reg in platform_set else eff
        else:
            hit = None
        if hit is not None:
            keep_mask.append(False)
            dropped_urls.add(url)
            matched.add(hit)
        else:
            keep_mask.append(True)
    filtered_df = df.loc[keep_mask].reset_index(drop=True)
    return (
        filtered_df,
        dropped_urls,
        {
            "enabled": True,
            "excluded_platform_entries": len(platform_set),
            "excluded_tenant_entries": len(tenant_set),
            "excluded_domain_entries": len(platform_set) + len(tenant_set),
            "dropped_rows": len(dropped_urls),
            "matched_domains": len(matched),
        },
    )


def _update_provenance_statuses(
    provenance_df: pd.DataFrame,
    dropped_urls: set[str],
    status: str,
) -> pd.DataFrame:
    if not dropped_urls or provenance_df.empty:
        return provenance_df
    updated = provenance_df.copy()
    mask = updated["url"].isin(dropped_urls) & updated["status"].isin(
        {"retained", "corroborating"}
    )
    updated.loc[mask, "status"] = status
    updated.loc[mask, "is_primary"] = False
    return updated


def _validate_split_input_dataframe(
    df: pd.DataFrame,
    *,
    group_scope: DomainScope,
    require_collected_at: bool = False,
) -> tuple[list[str], list[str]]:
    """Enforce grouping, duplicate, and conflict integrity at split API boundaries."""
    if group_scope not in ("registered", "effective"):
        raise ValueError(
            f"Invalid split group_scope {group_scope!r}. Expected 'registered' or 'effective'."
        )
    if df.empty:
        raise ValueError("Cannot split an empty dataset.")

    required_cols = ["url", "label"]
    if group_scope == "registered":
        required_cols.append("group_domain")
    if require_collected_at:
        required_cols.append("collected_at")
    missing_cols = [col for col in required_cols if col not in df.columns]
    if missing_cols:
        raise ValueError(
            f"Dataset is missing required column(s) for split integrity: {missing_cols}."
        )

    if df["label"].isna().any():
        raise ValueError("Dataset contains NaN label values.")
    unique_labels = set(df["label"].unique().tolist())
    if not unique_labels.issubset({0, 1}):
        raise ValueError(
            f"Dataset must contain only binary labels 0/1; got {sorted(unique_labels)}."
        )

    raw_urls = df["url"].tolist()
    if any(not isinstance(u, str) or not u.strip() for u in raw_urls):
        raise ValueError("Dataset contains missing or empty URL values.")

    if group_scope == "registered":
        raw_groups = df["group_domain"].tolist()
        if any(not isinstance(g, str) or not g.strip() for g in raw_groups):
            raise ValueError("Dataset contains missing or empty group_domain values.")

    # Reject exact duplicates, canonically equivalent normalized URL duplicates,
    # and conflicting labels across fragment-stripped canonical identities.
    seen_exact: set[str] = set()
    seen_canonical_full: set[str] = set()
    canon_stripped_labels: dict[str, set[int]] = defaultdict(set)
    canon_stripped_list: list[str] = []
    labels = [int(v) for v in df["label"].tolist()]
    for u, y in zip(raw_urls, labels):
        if u in seen_exact:
            raise ValueError(
                f"Duplicate URL detected in split input: {u!r}. Deduplicate before splitting."
            )
        seen_exact.add(u)
        norm_full, err = normalize_url(u, strip_fragment=False)
        if err is not None or norm_full is None:
            raise ValueError(
                f"Invalid URL detected in split input ({err}): {u!r}."
            )
        if norm_full in seen_canonical_full:
            raise ValueError(
                f"Canonically duplicate URL detected in split input: {u!r} -> {norm_full!r}. "
                "Normalize and deduplicate before splitting."
            )
        seen_canonical_full.add(norm_full)
        norm_stripped, _ = normalize_url(norm_full, strip_fragment=True)
        canon_key = norm_stripped or norm_full
        canon_stripped_labels[canon_key].add(y)
        canon_stripped_list.append(canon_key)

    conflicting = sorted(k for k, v in canon_stripped_labels.items() if len(v) > 1)
    if conflicting:
        raise ValueError(
            "Conflicting labels detected across canonical URL identity before splitting: "
            f"{conflicting[:5]}"
        )
    return [str(u) for u in raw_urls], canon_stripped_list


def _verify_post_split_integrity(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    train_domains: set[str],
    test_domains: set[str],
) -> None:
    """Verify zero domain, exact-URL, and canonical fragment-stripped URL overlap."""
    domain_overlap = train_domains & test_domains
    if domain_overlap:
        raise RuntimeError(
            f"Domain leakage detected between train and test splits: {sorted(domain_overlap)[:5]}"
        )
    exact_overlap = set(train_df["url"].astype(str)) & set(test_df["url"].astype(str))
    if exact_overlap:
        raise RuntimeError(
            f"Exact URL leakage detected between train and test splits: {sorted(exact_overlap)[:5]}"
        )
    train_canon = {
        normalize_url(u, strip_fragment=True)[0] or u
        for u in train_df["url"].astype(str)
    }
    test_canon = {
        normalize_url(u, strip_fragment=True)[0] or u
        for u in test_df["url"].astype(str)
    }
    canon_overlap = train_canon & test_canon
    if canon_overlap:
        raise RuntimeError(
            "Canonical URL leakage detected between train and test splits: "
            f"{sorted(canon_overlap)[:5]}"
        )


def split_by_domain_group(
    df: pd.DataFrame,
    test_size: float = 0.2,
    random_state: int = 42,
    *,
    group_scope: DomainScope = "registered",
) -> tuple[pd.DataFrame, pd.DataFrame, str]:
    """Perform a reproducible, leak-free train/test split grouped by domain.

    Uses ``StratifiedGroupKFold`` when ``test_size`` corresponds closely to
    ``1 / k`` and every class has at least ``k`` distinct domains; falls back
    cleanly to ``GroupShuffleSplit`` otherwise. Always verifies zero domain
    overlap and zero exact/canonical URL overlap post-split.
    """
    if not (0.0 < test_size < 0.5):
        raise ValueError(f"test_size must be in (0, 0.5); got {test_size}.")
    _validate_split_input_dataframe(df, group_scope=group_scope)

    classes = sorted(df["label"].unique().tolist())
    if len(classes) < 2:
        raise ValueError(
            f"Dataset must contain both classes (0 and 1) to split; found {classes}."
        )

    groups = (
        df["group_domain"].astype(str)
        if group_scope == "registered"
        else pd.Series(
            [extract_effective_domain(u) for u in df["url"].astype(str).tolist()],
            index=df.index,
        )
    )
    min_groups_per_class = min(
        groups.loc[df["label"] == cls].nunique() for cls in classes
    )
    if min_groups_per_class < 2:
        raise ValueError(
            "Leak-free split requires at least 2 distinct domains per "
            f"class; found minimum {min_groups_per_class}."
        )

    labels = df["label"]
    ideal_splits = round(1.0 / test_size)
    use_stratified = (
        ideal_splits >= 2
        and abs((1.0 / ideal_splits) - test_size) <= 0.03
        and min_groups_per_class >= ideal_splits
    )

    if use_stratified:
        splitter = StratifiedGroupKFold(
            n_splits=ideal_splits,
            shuffle=True,
            random_state=random_state,
        )
        train_idx, test_idx = next(splitter.split(df, labels, groups))
        strategy = (
            f"StratifiedGroupKFold(n_splits={ideal_splits}, fold=0, "
            f"group_scope={group_scope})"
            if group_scope != "registered"
            else f"StratifiedGroupKFold(n_splits={ideal_splits}, fold=0)"
        )
    else:
        splitter = GroupShuffleSplit(
            n_splits=1,
            test_size=test_size,
            random_state=random_state,
        )
        train_idx, test_idx = next(splitter.split(df, labels, groups))
        strategy = (
            f"GroupShuffleSplit(test_size={test_size}, group_scope={group_scope})"
            if group_scope != "registered"
            else f"GroupShuffleSplit(test_size={test_size})"
        )

    train_df = df.iloc[train_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)

    train_domains = set(groups.iloc[train_idx].astype(str))
    test_domains = set(groups.iloc[test_idx].astype(str))
    _verify_post_split_integrity(train_df, test_df, train_domains, test_domains)

    if train_df["label"].nunique() < 2 or test_df["label"].nunique() < 2:
        raise ValueError(
            "Split produced a single-class train or test partition. "
            "Provide more distinct registrable domains per class or adjust test_size."
        )

    return train_df, test_df, strategy


def split_temporal_and_domain_isolated(
    df: pd.DataFrame,
    provenance_df: pd.DataFrame,
    cutoff_iso: str,
    *,
    group_scope: DomainScope = "registered",
    drop_overlapping_test_domains: bool = True,
    allow_collected_at_fallback: bool = False,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Split strictly by time (``train < cutoff <= test``) and isolate unseen domains.

    Uses ``observation_time`` from primary provenance rows when valid ISO-8601.
    Refuses silent fallback to local ``collected_at`` import timestamps unless
    ``allow_collected_at_fallback=True`` is passed explicitly, preventing old
    historical URLs imported today from leaking into future test windows.
    Emits explicit warnings when timestamp semantics differ across classes or
    use non-event timestamps (``import_timestamp``, ``feed_snapshot``, ``unknown``).
    """
    cutoff_dt = parse_utc_timestamp(cutoff_iso)
    if cutoff_dt is None:
        raise ValueError(f"Invalid ISO-8601 --temporal-cutoff timestamp: {cutoff_iso!r}")
    _validate_split_input_dataframe(
        df, group_scope=group_scope, require_collected_at=True
    )

    obs_by_url: dict[str, str] = {}
    kind_by_url: dict[str, str] = {}
    if not provenance_df.empty:
        primary_prov = provenance_df.loc[provenance_df["is_primary"].astype(bool)]
        has_kind_col = "timestamp_kind" in primary_prov.columns
        kinds = (
            primary_prov["timestamp_kind"].astype(str).tolist()
            if has_kind_col
            else ["unknown"] * len(primary_prov)
        )
        for url, obs, kind in zip(
            primary_prov["url"].astype(str).tolist(),
            primary_prov["observation_time"].astype(str).tolist(),
            kinds,
        ):
            if obs and obs != "nan":
                obs_by_url[url] = obs
            if kind and kind != "nan":
                kind_by_url[url] = kind

    train_idx: list[int] = []
    test_idx: list[int] = []
    undated_urls: list[str] = []
    used_observation_time = 0
    used_collected_at_fallback = 0
    missing_obs_no_fallback = 0
    row_timestamps: dict[int, datetime] = {}
    row_ts_kinds: dict[int, str] = {}

    for idx, (url, collected_at) in enumerate(
        zip(df["url"].astype(str).tolist(), df["collected_at"].astype(str).tolist())
    ):
        obs_dt = parse_utc_timestamp(obs_by_url.get(url))
        if obs_dt is not None:
            ts_dt = obs_dt
            used_observation_time += 1
            row_ts_kinds[idx] = kind_by_url.get(url, "unknown")
        elif allow_collected_at_fallback:
            col_dt = parse_utc_timestamp(collected_at)
            if col_dt is None:
                undated_urls.append(url)
                continue
            ts_dt = col_dt
            used_collected_at_fallback += 1
            row_ts_kinds[idx] = "import_timestamp"
        else:
            missing_obs_no_fallback += 1
            undated_urls.append(url)
            continue
        row_timestamps[idx] = ts_dt
        if ts_dt < cutoff_dt:
            train_idx.append(idx)
        else:
            test_idx.append(idx)

    if not train_idx or not test_idx:
        fallback_hint = (
            " Pass allow_collected_at_fallback=True (or "
            "--allow-collected-at-temporal-fallback) only if snapshot timestamps "
            "are genuinely comparable."
            if missing_obs_no_fallback > 0 and not allow_collected_at_fallback
            else ""
        )
        raise ValueError(
            f"Temporal cutoff {cutoff_dt.isoformat()} produced empty partition "
            f"(train={len(train_idx)}, test={len(test_idx)}, "
            f"undated_or_missing_observation_time={len(undated_urls)})."
            f"{fallback_hint}"
        )

    def _dom(idx: int) -> str:
        url = str(df.iloc[idx]["url"])
        return (
            str(df.iloc[idx]["group_domain"])
            if group_scope == "registered"
            else extract_effective_domain(url)
        )

    train_domains = {_dom(i) for i in train_idx}
    test_overlap_idx = [i for i in test_idx if _dom(i) in train_domains]
    dropped_overlap_domains = sorted({_dom(i) for i in test_overlap_idx})
    dropped_overlap_urls = [str(df.iloc[i]["url"]) for i in test_overlap_idx]

    if drop_overlapping_test_domains:
        isolated_test_idx = [i for i in test_idx if _dom(i) not in train_domains]
    else:
        raise ValueError(
            f"Temporal test split shares {len(dropped_overlap_domains)} domain(s) with "
            "train and drop_overlapping_test_domains=False."
        )

    if not isolated_test_idx:
        raise ValueError(
            "All temporal test rows overlapped with training domains; no unseen-domain "
            "future evaluation rows remain."
        )

    train_df = df.iloc[train_idx].reset_index(drop=True)
    test_df = df.iloc[isolated_test_idx].reset_index(drop=True)
    _verify_post_split_integrity(
        train_df,
        test_df,
        {_dom(i) for i in train_idx},
        {_dom(i) for i in isolated_test_idx},
    )

    if train_df["label"].nunique() < 2 or test_df["label"].nunique() < 2:
        fallback_hint = (
            f" ({missing_obs_no_fallback} row(s) lacked observation_time and "
            "allow_collected_at_fallback=False refused silent collected_at fallback.)"
            if missing_obs_no_fallback > 0 and not allow_collected_at_fallback
            else ""
        )
        raise ValueError(
            "Temporal split produced a single-class train or test partition "
            f"(train_classes={sorted(train_df['label'].unique().tolist())}, "
            f"test_classes={sorted(test_df['label'].unique().tolist())})."
            f"{fallback_hint}"
        )

    max_train_dt = max(row_timestamps[i] for i in train_idx)
    min_test_dt = min(row_timestamps[i] for i in isolated_test_idx)
    assert max_train_dt < min_test_dt

    train_kinds = sorted({row_ts_kinds[i] for i in train_idx})
    test_kinds = sorted({row_ts_kinds[i] for i in isolated_test_idx})
    kinds_by_class: dict[str, list[str]] = {"legitimate_0": [], "phishing_1": []}
    all_kept = train_idx + isolated_test_idx
    legit_kinds = sorted({row_ts_kinds[i] for i in all_kept if int(df.iloc[i]["label"]) == 0})
    phish_kinds = sorted({row_ts_kinds[i] for i in all_kept if int(df.iloc[i]["label"]) == 1})
    kinds_by_class["legitimate_0"] = legit_kinds
    kinds_by_class["phishing_1"] = phish_kinds

    comparability_warnings: list[str] = []
    if used_collected_at_fallback > 0:
        comparability_warnings.append(
            f"{used_collected_at_fallback} row(s) fell back to collected_at; "
            "download/import dates may not reflect actual URL creation or sighting time."
        )
    non_event_used = sorted(
        {k for k in (train_kinds + test_kinds) if k in _NON_EVENT_TIMESTAMP_KINDS}
    )
    if non_event_used:
        comparability_warnings.append(
            f"Non-event or unknown timestamp semantics present: {non_event_used}."
        )
    if legit_kinds and phish_kinds and set(legit_kinds) != set(phish_kinds):
        comparability_warnings.append(
            f"Timestamp semantics differ across classes (legitimate={legit_kinds}, "
            f"phishing={phish_kinds}); submission/verification latency vs benign crawl "
            "timing can bias temporal evaluation."
        )

    report = {
        "mode": "temporal_and_unseen_domain",
        "cutoff_utc": cutoff_dt.isoformat(),
        "group_scope": group_scope,
        "allow_collected_at_fallback": allow_collected_at_fallback,
        "used_observation_time_rows": used_observation_time,
        "used_collected_at_fallback_rows": used_collected_at_fallback,
        "dropped_missing_observation_time_rows": missing_obs_no_fallback,
        "dropped_undated_rows": len(undated_urls),
        "dropped_undated_urls": sorted(undated_urls),
        "dropped_test_overlapping_domain_rows": len(test_overlap_idx),
        "dropped_test_overlapping_domains": len(dropped_overlap_domains),
        "dropped_test_overlapping_urls": sorted(dropped_overlap_urls),
        "timestamp_kinds_in_train": train_kinds,
        "timestamp_kinds_in_test": test_kinds,
        "timestamp_kinds_by_class": kinds_by_class,
        "timestamp_comparability_warnings": comparability_warnings,
        "max_train_timestamp_utc": max_train_dt.isoformat(),
        "min_test_timestamp_utc": min_test_dt.isoformat(),
        "strict_temporal_order_verified": max_train_dt < min_test_dt,
    }
    return train_df, test_df, report


def _class_summary(df: pd.DataFrame) -> dict[str, object]:
    counts = Counter(int(v) for v in df["label"].tolist())
    legit = counts.get(0, 0)
    phish = counts.get(1, 0)
    total = legit + phish
    minority = min(legit, phish)
    majority = max(legit, phish)
    ratio = round(majority / minority, 4) if minority > 0 else None
    return {
        "total": total,
        "legitimate_0": legit,
        "phishing_1": phish,
        "phishing_rate": round(phish / total, 4) if total else 0.0,
        "majority_to_minority_ratio": ratio,
        "unique_group_domains": int(df["group_domain"].nunique()) if total else 0,
    }


def load_source_manifest(manifest_path: Path) -> list[SourceSpec]:
    """Load per-source ingestion & licensing specs from a JSON manifest file.

    Accepts either a top-level JSON array or ``{"sources": [...]}``. Relative
    ``path`` entries are resolved relative to the manifest file's directory.
    """
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Source manifest not found: {manifest_path}")
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw_entries = payload["sources"] if isinstance(payload, dict) and "sources" in payload else payload
    if not isinstance(raw_entries, list) or not raw_entries:
        raise ValueError("Manifest must be a non-empty JSON list or {'sources': [...]}.")

    valid_formats = {"auto", "csv", "txt", "domains", "labeled_csv"}
    specs: list[SourceSpec] = []
    for idx, entry in enumerate(raw_entries):
        if not isinstance(entry, dict):
            raise ValueError(f"Manifest entry #{idx} must be a JSON object.")
        for required_key in ("path", "source_name", "collected_at"):
            if not entry.get(required_key) or not isinstance(entry[required_key], str):
                raise ValueError(
                    f"Manifest entry #{idx} is missing required string key {required_key!r}."
                )
        raw_path = Path(entry["path"])
        resolved_path = raw_path if raw_path.is_absolute() else (manifest_path.parent / raw_path)
        input_format = entry.get("input_format", "auto")
        if input_format not in valid_formats:
            raise ValueError(
                f"Manifest entry #{idx} has invalid input_format {input_format!r}."
            )
        label_val = entry.get("label")
        if label_val is not None:
            if label_val not in (0, 1) or isinstance(label_val, bool):
                raise ValueError(
                    f"Manifest entry #{idx} label must be 0, 1, or null; got {label_val!r}."
                )
        academic_only = entry.get("academic_only")
        if academic_only is not None and not isinstance(academic_only, bool):
            raise ValueError(f"Manifest entry #{idx} academic_only must be boolean or null.")
        timestamp_kind = entry.get("timestamp_kind")
        if timestamp_kind is not None and timestamp_kind not in VALID_TIMESTAMP_KINDS:
            raise ValueError(
                f"Manifest entry #{idx} has invalid timestamp_kind {timestamp_kind!r}. "
                f"Expected one of {sorted(VALID_TIMESTAMP_KINDS)}."
            )
        allow_inherit = entry.get("allow_parent_license_inheritance", False)
        if not isinstance(allow_inherit, bool):
            raise ValueError(
                f"Manifest entry #{idx} allow_parent_license_inheritance must be boolean."
            )
        raw_overrides = entry.get("source_metadata_overrides")
        validated_overrides = None
        if raw_overrides is not None:
            validated_overrides = _validate_source_metadata_overrides(
                raw_overrides,
                entry["source_name"].strip(),
                {
                    "source_url": entry.get("source_url"),
                    "license": entry.get("license"),
                    "attribution": entry.get("attribution"),
                    "redistribution": entry.get("redistribution"),
                    "academic_only": academic_only,
                    "timestamp_kind": timestamp_kind,
                },
            )
        specs.append(
            SourceSpec(
                path=resolved_path,
                source_name=entry["source_name"].strip(),
                collected_at=entry["collected_at"].strip(),
                label=label_val,
                input_format=input_format,
                is_synthetic=bool(entry.get("is_synthetic", False)),
                url_column=entry.get("url_column"),
                label_column=entry.get("label_column"),
                timestamp_column=entry.get("timestamp_column"),
                source_column=entry.get("source_column"),
                synthetic_column=entry.get("synthetic_column"),
                invert_labels=bool(entry.get("invert_labels", False)),
                source_url=entry.get("source_url"),
                license=entry.get("license"),
                attribution=entry.get("attribution"),
                redistribution=entry.get("redistribution"),
                academic_only=academic_only,
                timestamp_kind=timestamp_kind,
                source_metadata_overrides=validated_overrides,
                allow_parent_license_inheritance=allow_inherit,
            )
        )
    return specs


def _parse_source_arg(
    raw_arg: str,
    default_label: int | None,
    input_format: InputFormat,
    default_synthetic: bool,
    invert_labels: bool = False,
    url_column: str | None = None,
    label_column: str | None = None,
) -> SourceSpec:
    """Parse ``PATH[::SOURCE_NAME[::COLLECTED_AT]]`` without breaking Windows drive letters."""
    parts = raw_arg.split("::")
    if len(parts) > 3:
        raise ValueError(
            f"Invalid source spec {raw_arg!r}. "
            "Expected PATH, PATH::SOURCE_NAME, or PATH::SOURCE_NAME::ISO_TIMESTAMP."
        )
    path = Path(parts[0])
    source_name = parts[1].strip() if len(parts) >= 2 and parts[1].strip() else path.stem
    collected_at = (
        parts[2].strip() if len(parts) == 3 and parts[2].strip() else utc_now_iso()
    )
    return SourceSpec(
        path=path,
        source_name=source_name,
        collected_at=collected_at,
        label=default_label,
        input_format=input_format,
        is_synthetic=default_synthetic,
        url_column=url_column,
        label_column=label_column,
        invert_labels=invert_labels,
    )


def prepare_dataset(
    sources: list[SourceSpec],
    output_dir: Path,
    test_size: float = 0.2,
    random_state: int = 42,
    *,
    max_per_domain: int | None = None,
    domain_cap_scope: DomainScope = "effective",
    max_per_platform_domain: int | None = None,
    allow_unbounded_domains: bool = False,
    max_url_length: int = MAX_URL_LENGTH,
    split_group_scope: DomainScope = "registered",
    temporal_cutoff: str | None = None,
    allow_collected_at_temporal_fallback: bool = False,
    exclude_domains_file: Path | None = None,
    strip_fragments: bool = False,
) -> dict[str, object]:
    """Run the full offline dataset preparation workflow and save artifacts."""
    if not sources:
        raise ValueError("At least one dataset source must be provided.")
    if not isinstance(allow_unbounded_domains, bool):
        raise ValueError("allow_unbounded_domains must be a boolean.")
    if max_per_domain is not None and (
        isinstance(max_per_domain, bool) or not isinstance(max_per_domain, int) or max_per_domain < 1
    ):
        raise ValueError(f"max_per_domain must be an integer >= 1; got {max_per_domain!r}.")
    if max_per_platform_domain is not None and (
        isinstance(max_per_platform_domain, bool)
        or not isinstance(max_per_platform_domain, int)
        or max_per_platform_domain < 1
    ):
        raise ValueError(
            f"max_per_platform_domain must be an integer >= 1; got {max_per_platform_domain!r}."
        )
    if allow_unbounded_domains and max_per_domain is not None:
        raise ValueError(
            "Conflicting domain concentration options: cannot specify both "
            "max_per_domain and allow_unbounded_domains=True."
        )
    if max_per_domain is None and max_per_platform_domain is None and not allow_unbounded_domains:
        raise ValueError(
            "Refusing accidental unbounded single-domain concentration. Pass "
            "max_per_domain (>= 1) / --max-per-domain, max_per_platform_domain (>= 1), "
            "or explicitly opt in via allow_unbounded_domains=True / "
            "--allow-unbounded-domains."
        )
    if (
        isinstance(max_url_length, bool)
        or not isinstance(max_url_length, int)
        or max_url_length < 16
    ):
        raise ValueError(f"max_url_length must be an integer >= 16; got {max_url_length!r}.")

    all_records: list[RawRecord] = []
    source_summaries: list[dict[str, object]] = []
    loader_dropped_empty = 0
    loader_dropped_invalid = 0

    for spec in sources:
        loaded, load_stats = load_source(spec)
        loader_dropped_empty += int(load_stats.get("dropped_empty", 0))
        loader_dropped_invalid += int(load_stats.get("dropped_invalid", 0))
        src_col_prov = load_stats.pop("source_column_provenance", None)
        all_records.extend(loaded)
        source_summaries.append(
            {
                "path": str(spec.path),
                "sha256": file_sha256(spec.path),
                "source_name": spec.source_name,
                "source_url": spec.source_url,
                "collected_at": spec.collected_at,
                "license": spec.license,
                "attribution": spec.attribution,
                "redistribution": spec.redistribution,
                "academic_only": spec.academic_only,
                "timestamp_kind": spec.timestamp_kind,
                "source_column": spec.source_column,
                "source_column_provenance": src_col_prov,
                "source_metadata_overrides": spec.source_metadata_overrides,
                "allow_parent_license_inheritance": spec.allow_parent_license_inheritance,
                "input_format": spec.input_format,
                "default_label": spec.label,
                "invert_labels": spec.invert_labels,
                "is_synthetic_flag": spec.is_synthetic,
                "loaded_rows": len(loaded),
                "loader_stats": load_stats,
            }
        )

    build_result = build_dataset_with_provenance(
        all_records,
        strip_fragment=strip_fragments,
        max_url_length=max_url_length,
    )
    pre_cap_df = build_result.dataframe
    provenance_df = build_result.provenance_df
    prep_stats = dict(build_result.stats)
    prep_stats["dropped_empty"] += loader_dropped_empty
    prep_stats["dropped_invalid"] += loader_dropped_invalid

    if pre_cap_df.empty:
        raise ValueError("No valid URLs remained after normalization and filtering.")

    exclusion_report: dict[str, Any] = {
        "enabled": False,
        "excluded_domain_entries": 0,
        "dropped_rows": 0,
        "matched_domains": 0,
    }
    working_df = pre_cap_df
    if exclude_domains_file is not None:
        excluded_set = load_excluded_domains_file(exclude_domains_file)
        working_df, excl_dropped_urls, exclusion_report = apply_domain_exclusions(
            working_df, excluded_set
        )
        provenance_df = _update_provenance_statuses(
            provenance_df, excl_dropped_urls, "dropped_excluded_domain"
        )
        prep_stats["dropped_excluded_domain"] = exclusion_report["dropped_rows"]
        if working_df.empty:
            raise ValueError("No valid URLs remained after excluded-domain filtering.")

    dataset_df, cap_dropped_urls, domain_cap_report = apply_domain_caps(
        working_df,
        max_per_domain=max_per_domain,
        cap_scope=domain_cap_scope,
        max_per_platform_domain=max_per_platform_domain,
        random_state=random_state,
    )
    domain_cap_report["allow_unbounded_domains"] = allow_unbounded_domains
    domain_cap_report["concentration_policy"] = (
        "bounded"
        if (max_per_domain is not None or max_per_platform_domain is not None)
        else "explicit_unbounded_opt_in"
    )
    provenance_df = _update_provenance_statuses(
        provenance_df, cap_dropped_urls, "dropped_domain_cap"
    )
    prep_stats["dropped_domain_cap"] = domain_cap_report["dropped_rows"]

    if dataset_df.empty:
        raise ValueError("No valid URLs remained after domain capping.")

    conflicts_report = build_domain_conflicts_report(
        dataset_df,
        url_conflict_summary=build_result.conflicts_report["url_level_conflicts"],
    )

    # Recompute retained provenance counts after exclusions/capping (before temporal drop).
    temporal_report: dict[str, Any] | None = None
    if temporal_cutoff:
        train_df, test_df, temporal_report_raw = split_temporal_and_domain_isolated(
            dataset_df,
            provenance_df,
            temporal_cutoff,
            group_scope=split_group_scope,
            allow_collected_at_fallback=allow_collected_at_temporal_fallback,
        )
        dropped_undated = set(temporal_report_raw.pop("dropped_undated_urls"))
        dropped_overlap = set(temporal_report_raw.pop("dropped_test_overlapping_urls"))
        provenance_df = _update_provenance_statuses(
            provenance_df, dropped_undated, "dropped_temporal_undated"
        )
        provenance_df = _update_provenance_statuses(
            provenance_df, dropped_overlap, "dropped_temporal_domain_overlap"
        )
        temporal_report = temporal_report_raw
        split_strategy = (
            f"TemporalCutoff(cutoff={temporal_report['cutoff_utc']}, "
            f"group_scope={split_group_scope})"
        )
    else:
        train_df, test_df, split_strategy = split_by_domain_group(
            dataset_df,
            test_size=test_size,
            random_state=random_state,
            group_scope=split_group_scope,
        )

    pre_filter_multi_source = prep_stats["multi_source_urls"]
    pre_filter_corroborating = prep_stats["corroborating_provenance_rows"]
    active_prov = provenance_df.loc[
        provenance_df["status"].isin({"retained", "corroborating"})
    ]
    retained_multi_source = (
        int((active_prov.groupby("url")["source"].nunique() > 1).sum())
        if not active_prov.empty
        else 0
    )
    retained_corroborating = int((provenance_df["status"] == "corroborating").sum())
    retained_scheme_synthesized = int(
        (
            (provenance_df["status"] == "retained")
            & (provenance_df["scheme_synthesized"].astype(bool))
        ).sum()
    )
    prep_stats["multi_source_urls"] = retained_multi_source
    prep_stats["corroborating_provenance_rows"] = retained_corroborating
    prep_stats["scheme_synthesized_rows"] = retained_scheme_synthesized

    structure_audit = compute_dataset_structure_audit(
        dataset_df,
        pre_cap_df=working_df if domain_cap_report["enabled"] else None,
        scheme_synthesized_rows=retained_scheme_synthesized,
    )
    structure_audit["scope"] = (
        "curated_pre_temporal_split_dataset"
        if temporal_report is not None
        else "final_full_dataset"
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    full_csv = output_dir / "urls_dataset.csv"
    train_csv = output_dir / "train.csv"
    test_csv = output_dir / "test.csv"
    provenance_csv = output_dir / "url_provenance.csv"
    conflicts_json = output_dir / "domain_conflicts_report.json"
    structure_json = output_dir / "dataset_structure_audit.json"
    metadata_path = output_dir / "dataset_metadata.json"

    dataset_df.to_csv(full_csv, index=False)
    train_df.to_csv(train_csv, index=False)
    test_df.to_csv(test_csv, index=False)
    provenance_df.to_csv(provenance_csv, index=False)
    with conflicts_json.open("w", encoding="utf-8") as handle:
        json.dump(conflicts_report, handle, indent=2)
    with structure_json.open("w", encoding="utf-8") as handle:
        json.dump(structure_audit, handle, indent=2)

    is_synthetic = bool(dataset_df["is_synthetic"].any())
    source_counts = Counter(dataset_df["source"].tolist())
    timestamps = sorted({str(ts) for ts in dataset_df["collected_at"].tolist()})

    if split_group_scope == "registered":
        train_domains = set(train_df["group_domain"].astype(str))
        test_domains = set(test_df["group_domain"].astype(str))
    else:
        train_domains = {extract_effective_domain(u) for u in train_df["url"].astype(str)}
        test_domains = {extract_effective_domain(u) for u in test_df["url"].astype(str)}
    overlap_count = len(train_domains & test_domains)
    reg_overlap_count = len(
        set(train_df["group_domain"].astype(str))
        & set(test_df["group_domain"].astype(str))
    )
    psl_resolution = assess_psl_resolution(dataset_df["url"].astype(str).tolist())
    scope_warning = (
        "Split used effective-domain grouping (PSL private suffixes); registered "
        f"domains still overlap ({reg_overlap_count} domain(s)). Do NOT claim "
        "registered-domain isolation or promote to production."
        if split_group_scope == "effective"
        else None
    )

    metadata: dict[str, object] = {
        "schema_version": "1.1.0",
        "generated_at": utc_now_iso(),
        "label_convention": {"0": "legitimate", "1": "phishing"},
        "is_synthetic": is_synthetic,
        "synthetic_warning": (
            "Dataset contains synthetic smoke-test records. Do NOT use these "
            "records or resulting metrics to claim real-world performance."
            if is_synthetic
            else None
        ),
        "feature_names": list(FEATURE_NAMES),
        "feature_count": len(FEATURE_NAMES),
        "preprocessing_contract": build_preprocessing_contract(
            fragment_policy=(
                FRAGMENT_POLICY_STRIP if strip_fragments else FRAGMENT_POLICY_PRESERVE
            )
        ),
        "max_url_length": max_url_length,
        "normalization_notes": [
            "Scheme and hostname lowercased; trailing hostname dot removed.",
            "Default ports (:80 http, :443 https) removed; non-default ports kept.",
            (
                "Path and query case preserved; fragments stripped prior to dedup; empty path -> '/'."
                if strip_fragments
                else "Path, query, and non-empty fragment case preserved; empty path -> '/'."
            ),
            "Only http and https URLs retained; conflicting-label duplicates dropped.",
            "All URLs processed strictly offline as strings (never fetched/opened).",
            "Corroborating multi-source provenance preserved in url_provenance.csv.",
        ],
        "scheme_synthesis_warning": (
            "Some rows came from domain-only lists and had 'https://' and '/' "
            "synthesized. Mixing bare HTTPS homepages with full HTTP phishing "
            "paths can introduce shortcut bias; evaluate carefully."
            if prep_stats["scheme_synthesized_rows"] > 0
            else None
        ),
        "sources": source_summaries,
        "retained_rows_by_source": dict(sorted(source_counts.items())),
        "collection_timestamps": timestamps,
        "preparation_stats": prep_stats,
        "provenance_summary": {
            "primary_tie_break_rule": _PRIMARY_TIE_BREAK_RULE,
            "pre_filter_multi_source_urls": pre_filter_multi_source,
            "pre_filter_corroborating_provenance_rows": pre_filter_corroborating,
            "multi_source_urls": retained_multi_source,
            "corroborating_provenance_rows": retained_corroborating,
            "total_provenance_rows": len(provenance_df),
        },
        "domain_capping": domain_cap_report,
        "conflict_summary": {
            "url_level_unique_urls_dropped": conflicts_report["url_level_conflicts"][
                "unique_urls_dropped"
            ],
            "url_level_rows_dropped": conflicts_report["url_level_conflicts"][
                "total_rows_dropped"
            ],
            "registered_conflicting_domains": conflicts_report["domain_level_conflicts"][
                "registered_domain"
            ]["conflicting_domain_count"],
            "effective_conflicting_domains": conflicts_report["domain_level_conflicts"][
                "effective_domain"
            ]["conflicting_domain_count"],
        },
        "structure_audit_summary": {
            "cramers_v_source_label": structure_audit["source_distribution"][
                "cramers_v_source_label"
            ],
            "shortcut_warnings": structure_audit["shortcut_warnings"],
        },
        "evaluation_isolation": {
            "mode": (
                "temporal_and_unseen_domain"
                if temporal_report is not None
                else "unseen_domain_grouped"
            ),
            "split_group_scope": split_group_scope,
            "excluded_domains": exclusion_report,
            "temporal_split": temporal_report,
        },
        "class_distribution": {
            "full": _class_summary(dataset_df),
            "train": _class_summary(train_df),
            "test": _class_summary(test_df),
        },
        "split": {
            "strategy": split_strategy,
            "requested_test_size": test_size,
            "full_dataset_rows": len(dataset_df),
            "split_total_rows": len(train_df) + len(test_df),
            "excluded_from_split_rows": len(dataset_df) - (len(train_df) + len(test_df)),
            "actual_test_fraction": round(
                len(test_df) / max(1, len(train_df) + len(test_df)), 4
            ),
            "random_state": random_state,
            "group_column": "group_domain",
            "group_scope": split_group_scope,
            "train_test_domain_overlap": overlap_count,
            "train_test_registered_domain_overlap": reg_overlap_count,
            "registered_domain_isolated": reg_overlap_count == 0,
            "scope_warning": scope_warning,
            "leakage_free_verified": overlap_count == 0,
        },
        "psl_resolution": psl_resolution,
        "artifacts": {
            "full_dataset_csv": {"path": str(full_csv), "sha256": file_sha256(full_csv)},
            "train_csv": {"path": str(train_csv), "sha256": file_sha256(train_csv)},
            "test_csv": {"path": str(test_csv), "sha256": file_sha256(test_csv)},
            "url_provenance_csv": {
                "path": str(provenance_csv),
                "sha256": file_sha256(provenance_csv),
            },
            "domain_conflicts_report_json": {
                "path": str(conflicts_json),
                "sha256": file_sha256(conflicts_json),
            },
            "dataset_structure_audit_json": {
                "path": str(structure_json),
                "sha256": file_sha256(structure_json),
            },
        },
    }

    with metadata_path.open("w", encoding="utf-8") as handle:
        json.dump(metadata, handle, indent=2)

    return metadata


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Prepare deduplicated, domain-grouped phishing URL datasets offline "
            "using backend.app.features.extract_url_features."
        )
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=(
            "Path to a JSON source manifest specifying per-source paths, columns, "
            "label inversion, source_url, license, attribution, and redistribution terms."
        ),
    )
    parser.add_argument(
        "--phishing-source",
        action="append",
        default=[],
        metavar="PATH[::NAME[::TIMESTAMP]]",
        help="Local CSV or plain-text feed of phishing URLs (label=1). Repeatable.",
    )
    parser.add_argument(
        "--legitimate-source",
        action="append",
        default=[],
        metavar="PATH[::NAME[::TIMESTAMP]]",
        help=(
            "Local CSV, domain-list (e.g., Tranco), or plain-text list of "
            "legitimate URLs (label=0). Repeatable."
        ),
    )
    parser.add_argument(
        "--legitimate-format",
        choices=("auto", "csv", "txt", "domains"),
        default="auto",
        help="Force input format for --legitimate-source entries.",
    )
    parser.add_argument(
        "--labeled-csv",
        action="append",
        default=[],
        metavar="PATH[::NAME[::TIMESTAMP]]",
        help="Local pre-labeled CSV containing URL and label columns. Repeatable.",
    )
    parser.add_argument(
        "--invert-labeled-csv",
        action="store_true",
        help=(
            "Invert 0/1 labels in --labeled-csv inputs (needed for datasets like "
            "UCI PhiUSIIL where 1=legitimate and 0=phishing)."
        ),
    )
    parser.add_argument(
        "--url-column",
        default=None,
        help="Optional explicit URL column name for CSV inputs (auto-detected if omitted).",
    )
    parser.add_argument(
        "--label-column",
        default=None,
        help="Optional explicit label column name for labeled CSV inputs (auto-detected if omitted).",
    )
    parser.add_argument(
        "--synthetic",
        action="store_true",
        help="Mark imported records as synthetic smoke-test data.",
    )
    parser.add_argument(
        "--strip-fragments",
        action="store_true",
        help="Strip URL #fragments during normalization before deduplication.",
    )
    parser.add_argument(
        "--max-per-domain",
        type=int,
        default=None,
        help="Optional maximum retained URLs per (domain, label) pair.",
    )
    parser.add_argument(
        "--domain-cap-scope",
        choices=("effective", "registered"),
        default="effective",
        help=(
            "Scope for --max-per-domain: 'effective' honors PSL private suffixes "
            "(e.g., tenant.web.app), 'registered' caps the whole ICANN domain (web.app)."
        ),
    )
    parser.add_argument(
        "--max-per-platform-domain",
        type=int,
        default=None,
        help=(
            "Optional secondary cap per ICANN (registered_domain, label) pair to "
            "limit multi-tenant platforms (e.g., web.app) across all tenants."
        ),
    )
    parser.add_argument(
        "--allow-unbounded-domains",
        action="store_true",
        help=(
            "Explicitly allow unbounded URLs per domain when neither "
            "--max-per-domain nor --max-per-platform-domain is specified. "
            "Without this opt-in, unbounded runs are refused."
        ),
    )
    parser.add_argument(
        "--max-url-length",
        type=int,
        default=MAX_URL_LENGTH,
        help=(
            f"Maximum allowed URL length before rejection without truncation "
            f"(default: shared API limit {MAX_URL_LENGTH})."
        ),
    )
    parser.add_argument(
        "--split-group-scope",
        choices=("registered", "effective"),
        default="registered",
        help=(
            "Grouping scope for train/test split isolation (default: 'registered' "
            "for conservative platform-level isolation)."
        ),
    )
    parser.add_argument(
        "--temporal-cutoff",
        default=None,
        help=(
            "Optional ISO-8601 UTC cutoff enabling temporal holdout splitting "
            "(train < cutoff <= test) with overlapping train domains dropped from test."
        ),
    )
    parser.add_argument(
        "--allow-collected-at-temporal-fallback",
        action="store_true",
        help=(
            "Explicitly allow temporal splitting to fall back to collected_at "
            "when observation_time is missing (emits warning; disabled by default "
            "to avoid import-date leakage)."
        ),
    )
    parser.add_argument(
        "--exclude-domains-file",
        type=Path,
        default=None,
        help=(
            "Optional plain-text or CSV file of domains/URLs to exclude (e.g., "
            "for disjoint external evaluation)."
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("datasets/processed"),
        help="Directory to write processed CSVs, provenance, audits, and metadata.",
    )
    parser.add_argument(
        "--test-size",
        type=float,
        default=0.2,
        help="Target fraction of rows for the held-out test split (default: 0.2).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Fixed random seed for reproducible grouped splitting and capping (default: 42).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    sources: list[SourceSpec] = []
    if args.manifest is not None:
        sources.extend(load_source_manifest(args.manifest))
    for raw in args.phishing_source:
        sources.append(
            _parse_source_arg(
                raw,
                default_label=1,
                input_format="auto",
                default_synthetic=args.synthetic,
                url_column=args.url_column,
            )
        )
    for raw in args.legitimate_source:
        sources.append(
            _parse_source_arg(
                raw,
                default_label=0,
                input_format=args.legitimate_format,
                default_synthetic=args.synthetic,
                url_column=args.url_column,
            )
        )
    for raw in args.labeled_csv:
        sources.append(
            _parse_source_arg(
                raw,
                default_label=None,
                input_format="labeled_csv",
                default_synthetic=args.synthetic,
                invert_labels=args.invert_labeled_csv,
                url_column=args.url_column,
                label_column=args.label_column,
            )
        )

    if not sources:
        parser.error(
            "Provide --manifest or at least one --phishing-source, "
            "--legitimate-source, or --labeled-csv."
        )

    metadata = prepare_dataset(
        sources=sources,
        output_dir=args.output_dir,
        test_size=args.test_size,
        random_state=args.seed,
        max_per_domain=args.max_per_domain,
        domain_cap_scope=args.domain_cap_scope,
        max_per_platform_domain=args.max_per_platform_domain,
        allow_unbounded_domains=args.allow_unbounded_domains,
        max_url_length=args.max_url_length,
        split_group_scope=args.split_group_scope,
        temporal_cutoff=args.temporal_cutoff,
        allow_collected_at_temporal_fallback=args.allow_collected_at_temporal_fallback,
        exclude_domains_file=args.exclude_domains_file,
        strip_fragments=args.strip_fragments,
    )
    print(json.dumps(metadata, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
