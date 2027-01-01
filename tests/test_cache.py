"""Tests for URL scan caching: hits, misses, TTL expiry, normalization, and invalidation."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.database import DetectionDatabase
from backend.app.decision import evaluate_url
from backend.app.main import create_app
from backend.app.model import try_load_production_model
from backend.app.reputation import ReputationCheck
from backend.app.security import validate_and_normalize_url


class _CountingReputationProvider:
    def __init__(self, status: str = "clean", provider: str = "counting_ti") -> None:
        self.cache_id = f"counting:{provider}:{status}"
        self.status = status
        self.provider = provider
        self.calls = 0

    def check_url(self, normalized_url: str, group_domain: str) -> ReputationCheck:
        self.calls += 1
        return ReputationCheck(
            status=self.status,  # type: ignore[arg-type]
            provider=self.provider,
            note=f"status={self.status}",
        )


def test_cache_hit_miss_normalization_and_expiry(tmp_path: Path) -> None:
    db = DetectionDatabase(tmp_path / "cache.db")
    settings = Settings(
        model_dir=tmp_path / "no_model",
        database_path=tmp_path / "cache.db",
        cache_ttl_seconds=0.15,
    )
    model_state = try_load_production_model(settings.model_dir)
    rep = _CountingReputationProvider(status="clean")

    # 1. Miss on first scan.
    r1 = evaluate_url(
        validate_and_normalize_url("https://Example.COM:443/Docs?a=1"),
        db=db,
        reputation_provider=rep,
        model_state=model_state,
        settings=settings,
    )
    assert r1["cached"] is False
    assert r1["cache_age_seconds"] is None
    assert r1["cache_ttl_seconds"] == 0.15
    assert rep.calls == 1

    # 2. Hit on equivalent normalized URL (lowercase scheme/host, default port stripped).
    r2 = evaluate_url(
        validate_and_normalize_url("HTTPS://example.com/Docs?a=1"),
        db=db,
        reputation_provider=rep,
        model_state=model_state,
        settings=settings,
    )
    assert r2["cached"] is True
    assert r2["cache_age_seconds"] is not None
    assert r2["scan_id"] != r1["scan_id"]
    assert rep.calls == 1  # Reputation provider not called again on hit.

    # 3. After TTL expires, entry is evicted and re-evaluated.
    time.sleep(0.20)
    r3 = evaluate_url(
        validate_and_normalize_url("https://example.com/Docs?a=1"),
        db=db,
        reputation_provider=rep,
        model_state=model_state,
        settings=settings,
    )
    assert r3["cached"] is False
    assert rep.calls == 2

    # History recorded all 3 scan events and marks cached flag accurately.
    items, total = db.get_scan_history(limit=10)
    assert total == 3
    assert sum(1 for it in items if it["cached"]) == 1
    db.close()


def test_transient_reputation_errors_are_never_cached(tmp_path: Path) -> None:
    db = DetectionDatabase(tmp_path / "transient.db")
    settings = Settings(
        model_dir=tmp_path / "no_model",
        database_path=tmp_path / "transient.db",
        cache_ttl_seconds=60.0,
    )
    model_state = try_load_production_model(settings.model_dir)

    for bad_status in ("timeout", "unavailable"):
        rep = _CountingReputationProvider(status=bad_status, provider=f"p_{bad_status}")
        r1 = evaluate_url(
            validate_and_normalize_url(f"https://{bad_status}.example/"),
            db=db,
            reputation_provider=rep,
            model_state=model_state,
            settings=settings,
        )
        r2 = evaluate_url(
            validate_and_normalize_url(f"https://{bad_status}.example/"),
            db=db,
            reputation_provider=rep,
            model_state=model_state,
            settings=settings,
        )
        assert r1["cached"] is False
        assert r2["cached"] is False
        assert rep.calls == 2
    db.close()


def test_allowlist_and_blocklist_mutations_invalidate_affected_cache_only(
    tmp_path: Path,
) -> None:
    rep = _CountingReputationProvider(status="clean")
    settings = Settings(
        model_dir=tmp_path / "no_model",
        database_path=tmp_path / "invalidate.db",
        cache_ttl_seconds=300.0,
    )
    app = create_app(settings, reputation_provider=rep)
    with TestClient(app) as client:
        # Warm cache for two distinct domains.
        s1 = client.post("/api/v1/scan", json={"url": "https://sub.target.example/login"}).json()
        s2 = client.post("/api/v1/scan", json={"url": "https://other.example/home"}).json()
        assert s1["cached"] is False and s2["cached"] is False

        # Confirm both hit cache.
        assert client.post("/api/v1/scan", json={"url": "https://sub.target.example/login"}).json()["cached"] is True
        assert client.post("/api/v1/scan", json={"url": "https://other.example/home"}).json()["cached"] is True

        # Add blocklist entry for registrable domain target.example.
        added = client.post(
            "/api/v1/lists/blocklist",
            json={"value": "target.example", "match_type": "domain", "reason": "Confirmed bad"},
        )
        assert added.status_code == 201
        entry_id = added.json()["entry_id"]

        # Affected subdomain MUST miss cache and immediately reflect blocklist override.
        after_block = client.post(
            "/api/v1/scan", json={"url": "https://sub.target.example/login"}
        ).json()
        assert after_block["cached"] is False
        assert after_block["verdict"] == "high_risk"
        assert after_block["decision_source"] == "blocklist_override"

        # Unrelated domain remains cached.
        other_after = client.post("/api/v1/scan", json={"url": "https://other.example/home"}).json()
        assert other_after["cached"] is True

        # Removing the blocklist entry invalidates target.example again.
        assert client.delete(f"/api/v1/lists/blocklist/{entry_id}").status_code == 204
        after_delete = client.post(
            "/api/v1/scan", json={"url": "https://sub.target.example/login"}
        ).json()
        assert after_delete["cached"] is False
        assert after_delete["decision_source"] == "policy_fallback"
