"""Application configuration loaded from environment variables with safe defaults."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .features import MAX_URL_LENGTH

_REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent.parent


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean environment value: {value!r}")


def _parse_float(value: str | None, default: float, name: str) -> float:
    if value is None or not value.strip():
        return default
    try:
        return float(value)
    except ValueError as exc:
        raise ValueError(f"Invalid float for {name}: {value!r}") from exc


def _parse_int(value: str | None, default: int, name: str) -> int:
    if value is None or not value.strip():
        return default
    try:
        return int(value)
    except ValueError as exc:
        raise ValueError(f"Invalid integer for {name}: {value!r}") from exc


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for the phishing detection backend."""

    model_dir: Path = _REPO_ROOT / "models"
    require_production_model: bool = True
    enable_experimental_model: bool = False
    experimental_model_id: str = "exp_a_full_18"
    database_path: Path = _REPO_ROOT / "backend" / "phishing_detection.db"
    high_risk_threshold: float = 0.80
    low_risk_threshold: float = 0.35
    reputation_timeout_seconds: float = 1.5
    reputation_feed_path: Path | None = None
    safe_browsing_api_key: str | None = None
    max_url_length: int = MAX_URL_LENGTH
    allow_private_ip_urls: bool = True
    rate_limit_requests_per_minute: int = 120
    cors_allowed_origins: tuple[str, ...] = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    )
    cache_ttl_seconds: float = 300.0
    cache_max_entries: int = 10000
    admin_api_key: str | None = None
    require_admin_auth: bool = False
    trusted_proxies: tuple[str, ...] = ()
    feedback_rate_limit_requests_per_minute: int = 30
    experiments_dir: Path = _REPO_ROOT / "models" / "experiments"

    def __post_init__(self) -> None:
        if not (0.0 < self.low_risk_threshold < self.high_risk_threshold < 1.0):
            raise ValueError(
                "Thresholds must satisfy 0.0 < low_risk_threshold < high_risk_threshold < 1.0; "
                f"got low={self.low_risk_threshold}, high={self.high_risk_threshold}."
            )
        if self.reputation_timeout_seconds <= 0.0:
            raise ValueError("reputation_timeout_seconds must be > 0.")
        if self.max_url_length < 16:
            raise ValueError("max_url_length must be >= 16.")
        if self.rate_limit_requests_per_minute < 0:
            raise ValueError("rate_limit_requests_per_minute must be >= 0.")
        if self.feedback_rate_limit_requests_per_minute < 0:
            raise ValueError("feedback_rate_limit_requests_per_minute must be >= 0.")
        if self.cache_ttl_seconds < 0.0:
            raise ValueError("cache_ttl_seconds must be >= 0.")
        if self.cache_max_entries < 0:
            raise ValueError("cache_max_entries must be >= 0.")
        if self.require_admin_auth and not (self.admin_api_key and self.admin_api_key.strip()):
            raise ValueError(
                "CEHPOINT_ADMIN_API_KEY must be set when CEHPOINT_REQUIRE_ADMIN_AUTH is enabled."
            )
        for proxy_entry in self.trusted_proxies:
            try:
                ipaddress.ip_network(proxy_entry, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid trusted proxy IP/CIDR entry: {proxy_entry!r}"
                ) from exc


def load_settings_from_env() -> Settings:
    """Build ``Settings`` from ``CEHPOINT_*`` environment variables."""
    model_dir_raw = os.getenv("CEHPOINT_MODEL_DIR")
    db_path_raw = os.getenv("CEHPOINT_DB_PATH")
    feed_path_raw = os.getenv("CEHPOINT_REPUTATION_FEED_PATH")
    gsb_key = os.getenv("CEHPOINT_SAFE_BROWSING_API_KEY")
    cors_raw = os.getenv("CEHPOINT_CORS_ORIGINS")
    if cors_raw is None:
        cors_origins: tuple[str, ...] = (
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        )
    else:
        cors_origins = tuple(
            origin.strip() for origin in cors_raw.split(",") if origin.strip()
        )
    admin_key_raw = os.getenv("CEHPOINT_ADMIN_API_KEY")
    experimental_model_id_raw = os.getenv("CEHPOINT_EXPERIMENTAL_MODEL_ID")
    trusted_proxies_raw = os.getenv("CEHPOINT_TRUSTED_PROXIES")
    trusted_proxies = (
        tuple(item.strip() for item in trusted_proxies_raw.split(",") if item.strip())
        if trusted_proxies_raw
        else ()
    )
    exp_dir_raw = os.getenv("CEHPOINT_EXPERIMENTS_DIR")

    return Settings(
        model_dir=Path(model_dir_raw) if model_dir_raw else (_REPO_ROOT / "models"),
        require_production_model=_parse_bool(
            os.getenv("CEHPOINT_REQUIRE_PRODUCTION_MODEL"), True
        ),
        enable_experimental_model=_parse_bool(
            os.getenv("CEHPOINT_ENABLE_EXPERIMENTAL_MODEL"), False
        ),
        experimental_model_id=(
            experimental_model_id_raw.strip()
            if experimental_model_id_raw and experimental_model_id_raw.strip()
            else "exp_a_full_18"
        ),
        database_path=(
            Path(db_path_raw)
            if db_path_raw
            else (_REPO_ROOT / "backend" / "phishing_detection.db")
        ),
        high_risk_threshold=_parse_float(
            os.getenv("CEHPOINT_HIGH_RISK_THRESHOLD"),
            0.80,
            "CEHPOINT_HIGH_RISK_THRESHOLD",
        ),
        low_risk_threshold=_parse_float(
            os.getenv("CEHPOINT_LOW_RISK_THRESHOLD"),
            0.35,
            "CEHPOINT_LOW_RISK_THRESHOLD",
        ),
        reputation_timeout_seconds=_parse_float(
            os.getenv("CEHPOINT_REPUTATION_TIMEOUT_SECONDS"),
            1.5,
            "CEHPOINT_REPUTATION_TIMEOUT_SECONDS",
        ),
        reputation_feed_path=Path(feed_path_raw) if feed_path_raw else None,
        safe_browsing_api_key=gsb_key.strip() if gsb_key and gsb_key.strip() else None,
        max_url_length=_parse_int(
            os.getenv("CEHPOINT_MAX_URL_LENGTH"), 8192, "CEHPOINT_MAX_URL_LENGTH"
        ),
        allow_private_ip_urls=_parse_bool(
            os.getenv("CEHPOINT_ALLOW_PRIVATE_IP_URLS"), True
        ),
        rate_limit_requests_per_minute=_parse_int(
            os.getenv("CEHPOINT_RATE_LIMIT_RPM"), 120, "CEHPOINT_RATE_LIMIT_RPM"
        ),
        cors_allowed_origins=cors_origins,
        cache_ttl_seconds=_parse_float(
            os.getenv("CEHPOINT_CACHE_TTL_SECONDS"),
            300.0,
            "CEHPOINT_CACHE_TTL_SECONDS",
        ),
        cache_max_entries=_parse_int(
            os.getenv("CEHPOINT_CACHE_MAX_ENTRIES"),
            10000,
            "CEHPOINT_CACHE_MAX_ENTRIES",
        ),
        admin_api_key=(
            admin_key_raw.strip() if admin_key_raw and admin_key_raw.strip() else None
        ),
        require_admin_auth=_parse_bool(
            os.getenv("CEHPOINT_REQUIRE_ADMIN_AUTH"), False
        ),
        trusted_proxies=trusted_proxies,
        feedback_rate_limit_requests_per_minute=_parse_int(
            os.getenv("CEHPOINT_FEEDBACK_RATE_LIMIT_RPM"),
            30,
            "CEHPOINT_FEEDBACK_RATE_LIMIT_RPM",
        ),
        experiments_dir=(
            Path(exp_dir_raw)
            if exp_dir_raw
            else (_REPO_ROOT / "models" / "experiments")
        ),
    )
