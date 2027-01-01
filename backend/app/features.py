"""Lexical and structural URL feature extraction module.

This module extracts 18 deterministic numerical features from a URL string
strictly offline using local parsing and heuristics. It never visits, fetches,
resolves, or opens submitted URLs.

Notes and limitations:
- Extracted features are objective numerical signals for downstream modeling;
  this module does not classify URLs or produce phishing verdicts.
- ``brand_impersonation_indicator`` checks only a limited, static list of
  commonly targeted brands (``MONITORED_BRANDS``) with basic leetspeak,
  IDNA/homoglyph, hyphen-join, and limited typo matching. It does not detect
  every brand impersonation attempt, and unknown or regional legitimate domains
  outside ``MONITORED_BRANDS`` may occasionally trigger a match.
- ``suspicious_tld`` and ``suspicious_keyword_count`` are weak heuristic
  features based on fixed, documented lists.
"""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from collections import Counter
from typing import Any, Final
from urllib.parse import SplitResult, parse_qsl, unquote, urlsplit, urlunsplit

import tldextract

# Ordered canonical list of the 18 numerical features returned by
# ``extract_url_features``.
FEATURE_NAMES: Final[tuple[str, ...]] = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "at_symbol_count",
    "digit_count",
    "subdomain_count",
    "has_https",
    "has_ip_address",
    "suspicious_keyword_count",
    "url_entropy",
    "has_punycode",
    "suspicious_tld",
    "query_parameter_count",
    "special_character_count",
    "brand_impersonation_indicator",
)

# Authoritative maximum URL length shared across API validation, runtime
# configuration, and offline dataset preparation (never silently truncated).
MAX_URL_LENGTH: Final[int] = 8192

# Versioned preprocessing contract shared across dataset prep, training,
# lifecycle promotion checks, and live ML inference.
PREPROCESSING_CONTRACT_VERSION: Final[str] = "1.0.0"
SUPPORTED_PREPROCESSING_CONTRACT_VERSIONS: Final[frozenset[str]] = frozenset(
    {PREPROCESSING_CONTRACT_VERSION}
)
LEGACY_PREPROCESSING_CONTRACT_VERSION: Final[str] = "0.0.0-legacy"
FRAGMENT_POLICY_PRESERVE: Final[str] = "preserve"
FRAGMENT_POLICY_STRIP: Final[str] = "strip"
VALID_FRAGMENT_POLICIES: Final[frozenset[str]] = frozenset(
    {FRAGMENT_POLICY_PRESERVE, FRAGMENT_POLICY_STRIP}
)


def build_preprocessing_contract(
    *,
    fragment_policy: str = FRAGMENT_POLICY_PRESERVE,
    contract_version: str = PREPROCESSING_CONTRACT_VERSION,
) -> dict[str, str]:
    """Build a validated, versioned URL preprocessing contract mapping."""
    if contract_version not in SUPPORTED_PREPROCESSING_CONTRACT_VERSIONS:
        raise ValueError(
            f"Unsupported preprocessing contract version {contract_version!r}. "
            f"Supported: {sorted(SUPPORTED_PREPROCESSING_CONTRACT_VERSIONS)}."
        )
    if fragment_policy not in VALID_FRAGMENT_POLICIES:
        raise ValueError(
            f"Invalid fragment_policy {fragment_policy!r}. "
            f"Expected one of {sorted(VALID_FRAGMENT_POLICIES)}."
        )
    return {
        "version": contract_version,
        "fragment_policy": fragment_policy,
    }


def _infer_note_fragment_policy(metadata: dict[str, Any] | None) -> str | None:
    """Inspect optional ``normalization_notes`` for explicit fragment-handling claims."""
    if not isinstance(metadata, dict):
        return None
    notes = metadata.get("normalization_notes")
    if not isinstance(notes, list):
        return None
    claims_strip = False
    claims_preserve = False
    for item in notes:
        if not isinstance(item, str):
            continue
        lowered = item.lower()
        if "fragments stripped" in lowered:
            claims_strip = True
        if "fragment case preserved" in lowered:
            claims_preserve = True
    if claims_strip and claims_preserve:
        raise ValueError(
            "Ambiguous normalization_notes: claims both stripped and preserved fragments."
        )
    if claims_strip:
        return FRAGMENT_POLICY_STRIP
    if claims_preserve:
        return FRAGMENT_POLICY_PRESERVE
    return None


def resolve_and_validate_preprocessing_contract(
    metadata: dict[str, Any] | None,
    *,
    allow_legacy_missing: bool = True,
) -> dict[str, str]:
    """Validate and return a model/dataset preprocessing contract.

    Legacy artifacts that predate this contract (key absent) resolve to
    ``{"version": "0.0.0-legacy", "fragment_policy": "preserve"}`` strictly
    when ``allow_legacy_missing=True`` AND no contradictory
    ``normalization_notes`` exist, so existing models such as ``exp_a_full_18``
    keep identical runtime behavior. Whenever the key is present, malformed
    dicts, unknown versions, invalid policies, or contradictions against
    ``normalization_notes`` fail closed with ``ValueError``.
    """
    note_policy = _infer_note_fragment_policy(metadata)

    if metadata is None or "preprocessing_contract" not in metadata:
        if allow_legacy_missing:
            if note_policy == FRAGMENT_POLICY_STRIP:
                raise ValueError(
                    "Metadata is missing 'preprocessing_contract' while "
                    "normalization_notes claim fragments were stripped; refusing "
                    "to fall back to legacy 'preserve' policy."
                )
            return {
                "version": LEGACY_PREPROCESSING_CONTRACT_VERSION,
                "fragment_policy": FRAGMENT_POLICY_PRESERVE,
            }
        raise ValueError(
            "Metadata is missing required explicit 'preprocessing_contract'."
        )

    raw_contract = metadata.get("preprocessing_contract")
    if not isinstance(raw_contract, dict):
        raise ValueError(
            f"Invalid preprocessing_contract type: expected dict, got {type(raw_contract).__name__}."
        )
    version = raw_contract.get("version")
    fragment_policy = raw_contract.get("fragment_policy")
    if not isinstance(version, str) or version not in SUPPORTED_PREPROCESSING_CONTRACT_VERSIONS:
        raise ValueError(
            f"Unsupported preprocessing_contract.version {version!r}. "
            f"Supported: {sorted(SUPPORTED_PREPROCESSING_CONTRACT_VERSIONS)}."
        )
    if not isinstance(fragment_policy, str) or fragment_policy not in VALID_FRAGMENT_POLICIES:
        raise ValueError(
            f"Invalid preprocessing_contract.fragment_policy {fragment_policy!r}. "
            f"Expected one of {sorted(VALID_FRAGMENT_POLICIES)}."
        )
    if note_policy is not None and note_policy != fragment_policy:
        raise ValueError(
            f"Contradictory preprocessing metadata: preprocessing_contract declares "
            f"fragment_policy={fragment_policy!r}, but normalization_notes claim "
            f"{note_policy!r}."
        )
    return {
        "version": version,
        "fragment_policy": fragment_policy,
    }


def apply_fragment_policy(url: str, fragment_policy: str) -> str:
    """Apply an explicit fragment policy solely for ML feature extraction.

    Does not validate or weaken security URL checks and must never overwrite the
    original destination URL used for browser navigation.
    """
    if fragment_policy == FRAGMENT_POLICY_PRESERVE:
        return url
    if fragment_policy != FRAGMENT_POLICY_STRIP:
        raise ValueError(
            f"Invalid fragment_policy {fragment_policy!r}. "
            f"Expected one of {sorted(VALID_FRAGMENT_POLICIES)}."
        )
    if "#" not in url:
        return url
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url
    if not parsed.fragment and not url.endswith("#"):
        return url
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))

# Strictly offline extractor: disables remote PSL fetches and disk cache writes.
_TLD_EXTRACTOR: Final[tldextract.TLDExtract] = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
)

# Strict pattern for schemeless host-like URLs (e.g., "www.example.com/login"
# or "192.168.1.1/admin"). Prevents arbitrary malformed strings such as
# "not-a-url" or "://broken" from being promoted into fake hostnames.
_SCHEMELESS_URL_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})"
    r"|(?:\d{1,3}\.){3}\d{1,3})"
    r"(?::\d{1,5})?(?:[/?#].*)?$",
    re.IGNORECASE,
)

# Numeric literal formats accepted in inet_aton-style obfuscated IPv4 hosts.
_IPV4_PART_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:0[xX][0-9a-fA-F]+|0[0-7]+|[0-9]+)$"
)

_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9]+")

# Common phishing-associated lexical keywords (matched on lowercased
# alphanumeric tokens; multi-word phrases are normalized separately).
SUSPICIOUS_KEYWORDS: Final[frozenset[str]] = frozenset(
    {
        "account",
        "alert",
        "auth",
        "authenticate",
        "bank",
        "banking",
        "billing",
        "bonus",
        "claim",
        "cmd",
        "confirm",
        "credential",
        "credentials",
        "expire",
        "expired",
        "helpdesk",
        "invoice",
        "kyc",
        "login",
        "logon",
        "otp",
        "passwd",
        "password",
        "payment",
        "recover",
        "recovery",
        "refund",
        "restore",
        "secure",
        "security",
        "signin",
        "support",
        "suspend",
        "suspended",
        "unlock",
        "update",
        "urgent",
        "validation",
        "verification",
        "verify",
        "wallet",
        "webscr",
    }
)

# Adjacent token pairs treated as equivalent to single suspicious keywords
# (e.g., "sign-in" -> "signin", "log-in" -> "login").
_SUSPICIOUS_BIGRAMS: Final[dict[tuple[str, str], str]] = {
    ("sign", "in"): "signin",
    ("log", "in"): "login",
    ("log", "on"): "logon",
    ("pass", "word"): "password",
}

# TLDs historically associated with elevated spam/phishing abuse rates.
# Presence here is only a weak heuristic signal, not proof of maliciousness.
SUSPICIOUS_TLDS: Final[frozenset[str]] = frozenset(
    {
        "accountant",
        "bid",
        "buzz",
        "cam",
        "cf",
        "cfd",
        "click",
        "club",
        "cricket",
        "date",
        "download",
        "faith",
        "ga",
        "gq",
        "icu",
        "link",
        "loan",
        "ml",
        "monster",
        "mov",
        "party",
        "pw",
        "racing",
        "rest",
        "review",
        "sbs",
        "science",
        "stream",
        "support",
        "tk",
        "top",
        "trade",
        "win",
        "work",
        "xyz",
        "zip",
    }
)

# Limited, static list of commonly targeted brands mapped to a representative
# set of legitimate registrable domains. This intentionally covers only a small
# subset of brands and does not detect every possible brand impersonation.
MONITORED_BRANDS: Final[dict[str, tuple[str, ...]]] = {
    "amazon": (
        "amazon.com",
        "amazon.co.uk",
        "amazon.in",
        "amazon.de",
        "amazon.fr",
        "amazon.ca",
        "amazon.co.jp",
        "amazon.com.au",
    ),
    "apple": ("apple.com", "icloud.com"),
    "chase": ("chase.com",),
    "coinbase": ("coinbase.com",),
    "dhl": ("dhl.com",),
    "dropbox": ("dropbox.com",),
    "facebook": ("facebook.com", "meta.com"),
    "fedex": ("fedex.com",),
    "github": ("github.com", "github.io"),
    "gmail": ("gmail.com", "google.com"),
    "google": (
        "google.com",
        "google.co.uk",
        "google.co.in",
        "google.de",
        "google.fr",
        "google.ca",
        "google.co.jp",
        "googleapis.com",
    ),
    "icloud": ("icloud.com", "apple.com"),
    "instagram": ("instagram.com", "meta.com"),
    "linkedin": ("linkedin.com",),
    "microsoft": (
        "microsoft.com",
        "microsoftonline.com",
        "live.com",
        "outlook.com",
        "office.com",
    ),
    "netflix": ("netflix.com",),
    "paypal": ("paypal.com", "paypal.me", "paypal.co.uk"),
    "whatsapp": ("whatsapp.com", "meta.com"),
}

# Small, explicit map of frequent Cyrillic/Greek/Latin visual confusables used
# in homograph lookalike labels after IDNA decoding.
_CONFUSABLE_CHARS: Final[str] = (
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0455\u04cf\u04bb"
    "\u03b1\u03b5\u03bf\u03c1\u03c5\u03b9\u03ba\u03bd\u0261"
)
_CONFUSABLE_TARGETS: Final[str] = "aeopcyxislh" "aeopvikng"
_CONFUSABLE_TABLE: Final[dict[int, str]] = str.maketrans(
    _CONFUSABLE_CHARS,
    _CONFUSABLE_TARGETS,
)

# Digit/character folding table for basic leetspeak normalization.
_LEET_TABLE: Final[dict[int, str]] = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "l": "i",
        "3": "e",
        "4": "a",
        "5": "s",
    }
)

# Brands whose edit-distance-1 neighborhood includes common unrelated words
# (e.g., "cloud" is distance 1 from "icloud").
_NO_EDIT_DISTANCE_BRANDS: Final[frozenset[str]] = frozenset({"icloud"})


def _default_features() -> dict[str, int | float]:
    """Return a zeroed feature dictionary matching ``FEATURE_NAMES``."""
    return {
        "url_length": 0,
        "hostname_length": 0,
        "path_length": 0,
        "query_length": 0,
        "dot_count": 0,
        "hyphen_count": 0,
        "at_symbol_count": 0,
        "digit_count": 0,
        "subdomain_count": 0,
        "has_https": 0,
        "has_ip_address": 0,
        "suspicious_keyword_count": 0,
        "url_entropy": 0.0,
        "has_punycode": 0,
        "suspicious_tld": 0,
        "query_parameter_count": 0,
        "special_character_count": 0,
        "brand_impersonation_indicator": 0,
    }


def _parse_url(raw_url: str) -> SplitResult | None:
    """Safely split ``raw_url`` using ``urllib.parse.urlsplit``.

    For unambiguous schemeless host-like inputs (e.g., ``www.example.com/a``),
    a temporary ``http://`` prefix is used only for component extraction; the
    caller retains the original string for length, entropy, and scheme checks.
    Returns ``None`` if parsing raises ``ValueError``.
    """
    candidate = raw_url
    if (
        "://" not in candidate
        and not candidate.startswith("//")
        and not any(ch.isspace() for ch in candidate)
        and _SCHEMELESS_URL_RE.match(candidate)
    ):
        candidate = f"http://{candidate}"

    try:
        return urlsplit(candidate)
    except ValueError:
        return None


def _normalize_hostname(parsed: SplitResult | None) -> str:
    """Return a normalized lowercase hostname, or ``''`` if absent/invalid."""
    if parsed is None or not parsed.hostname:
        return ""

    hostname = parsed.hostname.strip().lower().rstrip(".")
    if not hostname:
        return ""

    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in hostname):
        return ""

    return hostname


def _parse_obfuscated_ipv4(
    hostname: str,
) -> ipaddress.IPv4Address | None:
    """Parse decimal, hex, octal, or shortened ``inet_aton``-style IPv4 hosts.

    Returns the canonical :class:`ipaddress.IPv4Address`, or ``None`` if
    ``hostname`` is not a valid IPv4 literal.
    """
    parts = hostname.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    values: list[int] = []
    has_hex_prefix = False
    for part in parts:
        if not _IPV4_PART_RE.match(part):
            return None
        lowered = part.lower()
        try:
            if lowered.startswith("0x"):
                has_hex_prefix = True
                value = int(lowered, 16)
            elif len(lowered) > 1 and lowered.startswith("0"):
                value = int(lowered, 8)
            else:
                value = int(lowered, 10)
        except ValueError:
            return None
        values.append(value)

    if len(values) == 1:
        # Treat single-label integers as IPv4 only when hex-prefixed, zero,
        # or in the >= 1.0.0.0 32-bit range to avoid flagging short numbers.
        if not (
            0 <= values[0] <= 0xFFFFFFFF
            and (has_hex_prefix or values[0] == 0 or values[0] >= 0x01000000)
        ):
            return None
        packed = values[0]
    elif len(values) == 2:
        if not (0 <= values[0] <= 255 and 0 <= values[1] <= 0xFFFFFF):
            return None
        packed = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if not (
            0 <= values[0] <= 255
            and 0 <= values[1] <= 255
            and 0 <= values[2] <= 0xFFFF
        ):
            return None
        packed = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if not all(0 <= value <= 255 for value in values):
            return None
        packed = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]

    return ipaddress.IPv4Address(packed)


def parse_canonical_ip(
    hostname: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Canonicalize standard or obfuscated IPv4/IPv6 host strings.

    Maps equivalent IPv4 representations (e.g., ``127.0.0.1``, ``127.1``,
    ``2130706433``, ``0x7f000001``, ``0177.0.0.1``) to the same canonical
    ``IPv4Address('127.0.0.1')`` object. Returns ``None`` for domain names and
    invalid/malformed numeric strings (e.g., ``999.999.999.999``, ``08.0.0.1``).
    """
    if not isinstance(hostname, str):
        return None
    candidate = hostname.strip().lower().rstrip(".")
    if not candidate:
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        return None
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if ":" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    return _parse_obfuscated_ipv4(candidate)


def _is_obfuscated_ipv4(hostname: str) -> bool:
    """Detect decimal, hex, octal, or shortened ``inet_aton``-style IPv4 hosts."""
    return _parse_obfuscated_ipv4(hostname) is not None


def _is_ip_address(hostname: str) -> bool:
    """Return ``True`` if ``hostname`` is a literal IPv4/IPv6 (or obfuscated IPv4)."""
    return parse_canonical_ip(hostname) is not None


def _extract_domain_parts(hostname: str, is_ip: bool) -> tuple[str, str, str]:
    """Return ``(subdomain, domain, suffix)`` using the offline PSL snapshot."""
    if not hostname or is_ip:
        return "", "", ""

    result = _TLD_EXTRACTOR(hostname)
    return (
        result.subdomain.lower(),
        result.domain.lower(),
        result.suffix.lower(),
    )


def _count_subdomains(subdomain: str, domain: str, suffix: str, is_ip: bool) -> int:
    """Count non-empty subdomain labels for non-IP hostnames."""
    if is_ip or not subdomain:
        return 0
    # Top-level DNS labels cannot be all-numeric (e.g., invalid "999.999.999.999").
    if not suffix and domain.isascii() and domain.isdigit():
        return 0
    return sum(1 for label in subdomain.split(".") if label)


def _has_punycode_label(hostname: str) -> bool:
    """Return ``True`` if any hostname label uses the RFC 5890 ``xn--`` prefix."""
    if not hostname:
        return False
    return any(label.startswith("xn--") for label in hostname.split("."))


def _is_suspicious_tld(suffix: str, is_ip: bool) -> bool:
    """Return ``True`` if the extracted public suffix matches ``SUSPICIOUS_TLDS``."""
    if is_ip or not suffix:
        return False
    top_label = suffix.rsplit(".", 1)[-1]
    return suffix in SUSPICIOUS_TLDS or top_label in SUSPICIOUS_TLDS


def _count_suspicious_keywords(
    parsed: SplitResult | None,
    raw_url: str,
    hostname: str,
) -> int:
    """Count distinct phishing-associated keywords in URL components."""
    if parsed is not None:
        surface = " ".join((hostname, parsed.path, parsed.query, parsed.fragment))
    else:
        surface = raw_url

    decoded = unquote(surface).lower()
    tokens = _TOKEN_RE.findall(decoded)
    matched: set[str] = {token for token in tokens if token in SUSPICIOUS_KEYWORDS}

    for left, right in zip(tokens, tokens[1:]):
        canonical = _SUSPICIOUS_BIGRAMS.get((left, right))
        if canonical is not None:
            matched.add(canonical)

    return len(matched)


def _calculate_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character for ``text``."""
    length = len(text)
    if length == 0:
        return 0.0

    counts = Counter(text)
    entropy = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return 0.0 if entropy <= 0.0 else float(entropy)


def _count_query_parameters(query: str) -> int:
    """Count parsed query parameter pairs, preserving bare flag parameters."""
    if not query:
        return 0
    return len(parse_qsl(query, keep_blank_values=True))


def _count_special_characters(text: str) -> int:
    """Count characters that are neither ASCII alphanumeric nor whitespace."""
    return sum(
        1 for ch in text if not (ch.isascii() and ch.isalnum()) and not ch.isspace()
    )


def _decode_idna_label(label: str) -> str:
    """Decode an ASCII ``xn--`` label to Unicode, falling back safely on error."""
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna").lower()
    except (UnicodeError, ValueError):
        return label


def _fold_confusables(text: str) -> str:
    """Normalize accents and a small set of Cyrillic/Greek visual confusables."""
    decomposed = unicodedata.normalize("NFKD", text)
    without_marks = "".join(
        ch for ch in decomposed if unicodedata.category(ch) != "Mn"
    )
    return without_marks.lower().translate(_CONFUSABLE_TABLE)


def _skeletonize(text: str) -> str:
    """Produce a basic ASCII visual skeleton for simple leetspeak checks."""
    folded = _fold_confusables(text)
    folded = folded.replace("rn", "m").replace("vv", "w")
    return folded.translate(_LEET_TABLE)


def _damerau_levenshtein_le_one(left: str, right: str) -> bool:
    """Return ``True`` if Damerau-Levenshtein distance between strings is <= 1."""
    if left == right:
        return True

    len_left = len(left)
    len_right = len(right)
    if abs(len_left - len_right) > 1:
        return False

    if len_left == len_right:
        diffs = [i for i in range(len_left) if left[i] != right[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and left[i] == right[j] and left[j] == right[i]
        return False

    if len_left < len_right:
        shorter, longer = left, right
    else:
        shorter, longer = right, left

    i = j = 0
    skipped = False
    while i < len(shorter) and j < len(longer):
        if shorter[i] == longer[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def _label_matches_brand(label: str, brand: str) -> bool:
    """Check whether a single decoded DNS/userinfo label resembles ``brand``."""
    # Guard against pathological label lengths; valid DNS labels are <= 63 chars.
    if not label or len(label) > 128:
        return False

    folded_label = _fold_confusables(label)
    brand_skeleton = _skeletonize(brand)
    raw_tokens = [tok for tok in re.split(r"[^a-z0-9]+", folded_label) if tok]
    if not raw_tokens:
        return False

    # 1. Exact token match (also catches confusable/IDNA-decoded brands).
    if brand in raw_tokens:
        return True

    # 2. Hyphen- or separator-split brand evasion (e.g., "pay-pal").
    joined_label = "".join(raw_tokens)
    if joined_label == brand:
        return True
    if len(raw_tokens) > 1:
        for start in range(len(raw_tokens)):
            combined = ""
            for end in range(start, len(raw_tokens)):
                combined += raw_tokens[end]
                if combined == brand:
                    return True
                if len(combined) >= len(brand):
                    break

    # 3. For longer brands (>= 6 chars), check substring match inside a label
    #    (e.g., "myamazonlogin") and single-edit typo variants (e.g., "googel").
    if len(brand) >= 6 and brand in joined_label:
        return True

    for token in raw_tokens:
        if len(token) > 64:
            continue
        if _skeletonize(token) == brand_skeleton:
            return True
        if (
            len(brand) >= 6
            and brand not in _NO_EDIT_DISTANCE_BRANDS
            and _damerau_levenshtein_le_one(token, brand)
        ):
            return True

    return False


def _detect_brand_impersonation(
    subdomain: str,
    domain: str,
    suffix: str,
    username: str | None,
    is_ip: bool,
) -> bool:
    """Heuristic lookalike check against the limited ``MONITORED_BRANDS`` list."""
    registrable_domain = f"{domain}.{suffix}" if domain and suffix else domain

    labels: list[str] = []
    if not is_ip:
        if subdomain:
            labels.extend(
                _decode_idna_label(lbl) for lbl in subdomain.split(".") if lbl
            )
        if domain:
            labels.append(_decode_idna_label(domain))

    if username:
        decoded_user = unquote(username).lower()
        labels.extend(
            _decode_idna_label(lbl) for lbl in decoded_user.split(".") if lbl
        )

    if not labels:
        return False

    for brand, allowed_domains in MONITORED_BRANDS.items():
        if registrable_domain and registrable_domain in allowed_domains:
            continue
        if any(_label_matches_brand(label, brand) for label in labels):
            return True

    return False


def extract_url_features(url: str) -> dict[str, int | float]:
    """Extract 18 deterministic numerical lexical features from a URL string.

    This function performs purely offline syntactic analysis using
    ``urllib.parse`` and a bundled offline Public Suffix List snapshot. It does
    not visit, fetch, resolve, or open the supplied URL, and it never returns
    a phishing verdict or prediction.

    Args:
        url: Raw URL input string. Non-string, empty, whitespace-only, or
            malformed inputs are handled safely without raising exceptions and
            return consistent zeroed defaults where components cannot be parsed.

    Returns:
        Dictionary containing the 18 numerical features listed in
        ``FEATURE_NAMES``. All counts and binary indicators are ``int``;
        ``url_entropy`` is a ``float``.
    """
    if not isinstance(url, str):
        return _default_features()

    cleaned_url = url.strip()
    if not cleaned_url:
        return _default_features()

    parsed = _parse_url(cleaned_url)
    hostname = _normalize_hostname(parsed)
    has_ip = _is_ip_address(hostname)
    subdomain, domain, suffix = _extract_domain_parts(hostname, has_ip)

    path = parsed.path if parsed is not None else ""
    query = parsed.query if parsed is not None else ""
    scheme = parsed.scheme if parsed is not None else ""
    has_https = 1 if scheme == "https" else 0
    username = parsed.username if parsed is not None else None

    # Only report scheme=https when the original URL actually carried it.
    if has_https and "://" not in cleaned_url:
        has_https = 0

    return {
        "url_length": int(len(cleaned_url)),
        "hostname_length": int(len(hostname)),
        "path_length": int(len(path)),
        "query_length": int(len(query)),
        "dot_count": int(cleaned_url.count(".")),
        "hyphen_count": int(cleaned_url.count("-")),
        "at_symbol_count": int(cleaned_url.count("@")),
        "digit_count": int(sum(1 for ch in cleaned_url if ch.isascii() and ch.isdigit())),
        "subdomain_count": int(_count_subdomains(subdomain, domain, suffix, has_ip)),
        "has_https": int(has_https),
        "has_ip_address": int(1 if has_ip else 0),
        "suspicious_keyword_count": int(
            _count_suspicious_keywords(parsed, cleaned_url, hostname)
        ),
        "url_entropy": _calculate_shannon_entropy(cleaned_url),
        "has_punycode": int(1 if _has_punycode_label(hostname) else 0),
        "suspicious_tld": int(1 if _is_suspicious_tld(suffix, has_ip) else 0),
        "query_parameter_count": int(_count_query_parameters(query)),
        "special_character_count": int(_count_special_characters(cleaned_url)),
        "brand_impersonation_indicator": int(
            1
            if _detect_brand_impersonation(
                subdomain=subdomain,
                domain=domain,
                suffix=suffix,
                username=username,
                is_ip=has_ip,
            )
            else 0
        ),
    }
