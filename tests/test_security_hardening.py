"""Day 4 Phase 2 tests: auth fail-closed, trusted proxy, rate limiter cleanup,
security headers, SQLite WAL lifecycle, cache cleanup, and SSRF regression.
"""

from __future__ import annotations

import socket
import sqlite3
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings, load_settings_from_env
from backend.app.database import DetectionDatabase
from backend.app.main import create_app
from backend.app.security import SlidingWindowRateLimiter, resolve_client_ip


def test_require_admin_auth_fails_closed_without_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="CEHPOINT_ADMIN_API_KEY"):
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "auth1.db",
            require_admin_auth=True,
            admin_api_key=None,
        )

    monkeypatch.setenv("CEHPOINT_REQUIRE_ADMIN_AUTH", "true")
    monkeypatch.delenv("CEHPOINT_ADMIN_API_KEY", raising=False)
    with pytest.raises(ValueError, match="CEHPOINT_ADMIN_API_KEY"):
        load_settings_from_env()

    # Defense-in-depth: even if state.settings is replaced at runtime with missing key,
    # require_admin_api_key must fail closed (503) rather than allow open access.
    app = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "auth2.db",
            require_admin_auth=True,
            admin_api_key="initial-secret-key",
        )
    )
    with TestClient(app) as client:
        assert client.get("/api/v1/stats").status_code == 401
        assert (
            client.get("/api/v1/stats", headers={"X-API-Key": "wrong"}).status_code
            == 401
        )
        assert (
            client.get(
                "/api/v1/stats", headers={"X-API-Key": "initial-secret-key"}
            ).status_code
            == 200
        )

        # Simulate misconfigured runtime override without key.
        object.__setattr__(app.state.settings, "admin_api_key", None)
        for path in (
            "/api/v1/stats",
            "/api/v1/history",
            "/api/v1/lists/allowlist",
            "/api/v1/feedback",
        ):
            res = client.get(path)
            assert res.status_code == 503, f"Expected fail-closed 503 on {path}"


def test_local_dev_mode_preserved_when_strict_auth_disabled(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "dev.db",
            require_admin_auth=False,
            admin_api_key=None,
        )
    )
    with TestClient(app) as client:
        assert client.get("/api/v1/stats").status_code == 200
        assert client.get("/api/v1/history").status_code == 200
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["admin_auth_enabled"] is False


def test_trusted_proxy_resolution_and_validation(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Invalid trusted proxy"):
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "bad_proxy.db",
            trusted_proxies=("not-an-ip",),
        )

    # No trusted proxies -> always ignore X-Forwarded-For.
    assert (
        resolve_client_ip("203.0.113.10", "198.51.100.7", ()) == "203.0.113.10"
    )
    # Direct sender not in trusted proxies -> ignore spoofed X-Forwarded-For.
    assert (
        resolve_client_ip("203.0.113.10", "198.51.100.7", ("127.0.0.1", "10.0.0.0/8"))
        == "203.0.113.10"
    )
    # Direct sender IS trusted proxy -> walk right-to-left, ignore spoofed leftmost IP.
    assert (
        resolve_client_ip(
            "10.0.0.5",
            "1.2.3.4, 198.51.100.42",
            ("10.0.0.0/8",),
        )
        == "198.51.100.42"
    )
    # Multi-hop trusted proxies: skip internal hops and return first untrusted client IP.
    assert (
        resolve_client_ip(
            "172.18.0.2",
            "1.2.3.4, 203.0.113.55, 10.1.0.3",
            ("172.16.0.0/12", "10.0.0.0/8"),
        )
        == "203.0.113.55"
    )
    # Malformed hop stops parsing safely without accepting attacker string.
    assert (
        resolve_client_ip(
            "127.0.0.1",
            "198.51.100.9, garbage-value",
            ("127.0.0.1",),
        )
        == "127.0.0.1"
    )
    # All hops trusted -> leftmost valid trusted hop.
    assert (
        resolve_client_ip(
            "10.0.0.2",
            "10.0.0.9, 10.0.0.5",
            ("10.0.0.0/8",),
        )
        == "10.0.0.9"
    )


def test_api_rate_limit_honors_only_configured_trusted_proxies(tmp_path: Path) -> None:
    # Untrusted scenario: spoofed X-Forwarded-For must NOT bypass rate limit.
    app_untrusted = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "rl_untrusted.db",
            rate_limit_requests_per_minute=2,
            trusted_proxies=(),
        )
    )
    with TestClient(app_untrusted, client=("203.0.113.8", 50000)) as client:
        assert (
            client.post(
                "/api/v1/scan",
                json={"url": "https://a.example/"},
                headers={"X-Forwarded-For": "198.51.100.1"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/scan",
                json={"url": "https://b.example/"},
                headers={"X-Forwarded-For": "198.51.100.2"},
            ).status_code
            == 200
        )
        blocked = client.post(
            "/api/v1/scan",
            json={"url": "https://c.example/"},
            headers={"X-Forwarded-For": "198.51.100.3"},
        )
        assert blocked.status_code == 429

    # Trusted proxy scenario: distinct forwarded client IPs get independent buckets.
    app_trusted = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "rl_trusted.db",
            rate_limit_requests_per_minute=1,
            trusted_proxies=("10.0.0.0/8",),
        )
    )
    with TestClient(app_trusted, client=("10.0.0.2", 50000)) as client:
        assert (
            client.post(
                "/api/v1/scan",
                json={"url": "https://a.example/"},
                headers={"X-Forwarded-For": "198.51.100.10"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/scan",
                json={"url": "https://b.example/"},
                headers={"X-Forwarded-For": "198.51.100.20"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/scan",
                json={"url": "https://c.example/"},
                headers={"X-Forwarded-For": "198.51.100.10"},
            ).status_code
            == 429
        )


def test_rate_limiter_prunes_stale_buckets_without_breaking_active_limits() -> None:
    now = [100.0]
    limiter = SlidingWindowRateLimiter(
        max_requests_per_minute=2,
        clock=lambda: now[0],
        prune_interval_seconds=30.0,
    )

    # Stale client makes 2 requests at t=100.
    assert limiter.allow("stale-client") is True
    assert limiter.allow("stale-client") is True
    assert limiter.allow("stale-client") is False
    assert limiter.active_client_count == 1

    # Active client makes 2 requests at t=140.
    now[0] = 140.0
    assert limiter.allow("active-client") is True
    assert limiter.allow("active-client") is True
    assert limiter.allow("active-client") is False
    assert limiter.active_client_count == 2

    # At t=175: stale-client (t=100 < 115) is pruned, active-client (t=140 >= 115) stays capped!
    now[0] = 175.0
    removed = limiter.prune_expired()
    assert removed == 1
    assert limiter.active_client_count == 1
    assert limiter.allow("active-client") is False

    # Automatic pruning on allow() also cleans up expired clients.
    assert limiter.allow("new-client") is True
    assert limiter.active_client_count == 2
    now[0] = 210.0  # active-client expired (140 < 150); new-client (175 >= 150) remains.
    assert limiter.allow("new-client") is True
    assert limiter.active_client_count == 1


def test_security_headers_and_cors_preserved(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "headers.db",
            admin_api_key="hdr-secret",
            cors_allowed_origins=("http://localhost:5173",),
        )
    )
    with TestClient(app) as client:
        # Public endpoint gets baseline security headers.
        health = client.get("/health", headers={"Origin": "http://localhost:5173"})
        assert health.status_code == 200
        assert health.headers["x-content-type-options"] == "nosniff"
        assert health.headers["referrer-policy"] == "no-referrer"
        assert health.headers["access-control-allow-origin"] == "http://localhost:5173"

        # Unauthorized admin response still carries no-store & security headers.
        unauth = client.get("/api/v1/history")
        assert unauth.status_code == 401
        assert unauth.headers["x-content-type-options"] == "nosniff"
        assert unauth.headers["referrer-policy"] == "no-referrer"
        assert unauth.headers["cache-control"] == "no-store"
        assert unauth.headers["pragma"] == "no-cache"

        # Authorized admin endpoints carry no-store.
        hdrs = {"X-API-Key": "hdr-secret"}
        for path in (
            "/api/v1/stats",
            "/api/v1/history",
            "/api/v1/lists/allowlist",
            "/api/v1/feedback",
        ):
            res = client.get(path, headers=hdrs)
            assert res.status_code == 200
            assert res.headers["cache-control"] == "no-store"
            assert res.headers["x-content-type-options"] == "nosniff"

        # CORS preflight works cleanly.
        preflight = client.options(
            "/api/v1/scan",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type, X-API-Key",
            },
        )
        assert preflight.status_code == 200
        assert (
            preflight.headers["access-control-allow-origin"]
            == "http://localhost:5173"
        )


def test_sqlite_lifespan_shutdown_wal_checkpoint_and_reopen(tmp_path: Path) -> None:
    db_path = tmp_path / "lifecycle.db"
    settings = Settings(
        model_dir=tmp_path / "no_model",
        database_path=db_path,
        admin_api_key="life-key",
    )
    app = create_app(settings)

    with TestClient(app) as client:
        scan = client.post("/api/v1/scan", json={"url": "https://persist.example/path"})
        assert scan.status_code == 200
        scan_id = scan.json()["scan_id"]
        rule = client.post(
            "/api/v1/lists/blocklist",
            headers={"X-API-Key": "life-key"},
            json={"value": "bad.example", "match_type": "domain", "reason": "test"},
        )
        assert rule.status_code == 201

    # After lifespan exit, DB handle is cleared and WAL checkpointed.
    assert app.state.db is None
    assert app.state.initialized is False

    # Reopening via a fresh app instance preserves all records cleanly.
    reopened_app = create_app(settings)
    with TestClient(reopened_app) as client:
        detail = client.get(
            f"/api/v1/history/{scan_id}",
            headers={"X-API-Key": "life-key"},
        )
        assert detail.status_code == 200
        assert detail.json()["normalized_url"] == "https://persist.example/path"
        entries = client.get(
            "/api/v1/lists/blocklist",
            headers={"X-API-Key": "life-key"},
        )
        assert entries.status_code == 200
        assert len(entries.json()) == 1

    # Direct DetectionDatabase close() is idempotent and validates WAL mode.
    db = DetectionDatabase(db_path)
    with pytest.raises(ValueError, match="Unsupported WAL checkpoint mode"):
        db.checkpoint_wal("INVALID")
    result = db.checkpoint_wal("TRUNCATE")
    assert result is not None
    db.close()
    db.close()  # Idempotent second close must not raise.

    # Raw sqlite3 read confirms main DB file is self-consistent post-checkpoint.
    conn = sqlite3.connect(str(db_path))
    try:
        count = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        assert count == 1
    finally:
        conn.close()


def test_expired_cache_cleanup_on_explicit_purge_and_startup(tmp_path: Path) -> None:
    db_path = tmp_path / "cache_purge.db"
    now = [1_000.0]
    db = DetectionDatabase(db_path, clock=lambda: now[0])

    db.put_cached_verdict(
        "expired-key-1",
        normalized_url="https://old1.example/",
        hostname="old1.example",
        group_domain="old1.example",
        payload={"verdict": "uncertain"},
        ttl_seconds=10.0,
        max_entries=100,
    )
    db.put_cached_verdict(
        "fresh-key",
        normalized_url="https://fresh.example/",
        hostname="fresh.example",
        group_domain="fresh.example",
        payload={"verdict": "low_risk"},
        ttl_seconds=120.0,
        max_entries=100,
    )

    now[0] = 1_050.0
    removed = db.purge_expired_cache()
    assert removed == 1
    assert db.get_cached_verdict("expired-key-1") is None
    assert db.get_cached_verdict("fresh-key") is not None

    # Insert one more entry that will expire before reopening.
    db.put_cached_verdict(
        "expired-before-reopen",
        normalized_url="https://old2.example/",
        hostname="old2.example",
        group_domain="old2.example",
        payload={"verdict": "uncertain"},
        ttl_seconds=5.0,
        max_entries=100,
    )
    db.close()

    # Reopen at t=1100: startup purge deletes expired-before-reopen while keeping fresh-key.
    now[0] = 1_100.0
    db2 = DetectionDatabase(db_path, clock=lambda: now[0])
    try:
        assert db2.get_cached_verdict("expired-before-reopen") is None
        assert db2.get_cached_verdict("fresh-key") is not None
    finally:
        db2.close()


def test_scan_endpoint_performs_no_outbound_network_or_ssrf_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_network(*args, **kwargs):
        raise AssertionError(f"Unexpected outbound network call: {args} {kwargs}")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    try:
        import requests  # type: ignore[import-untyped]
    except ImportError:
        requests = None
    if requests is not None:
        monkeypatch.setattr(requests, "request", _forbid_network)
        monkeypatch.setattr(requests, "get", _forbid_network)

    app = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "ssrf.db",
        )
    )
    with TestClient(app) as client:
        for target_url in (
            "https://example.org/login?verify=1",
            "http://127.0.0.1:9999/internal-admin",
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "http://redirect-trap.invalid/302",
        ):
            res = client.post("/api/v1/scan", json={"url": target_url})
            assert res.status_code == 200, f"Failed for {target_url}: {res.text}"
            body = res.json()
            assert body["verdict"] == "uncertain"
            assert body["is_verified_threat_intel"] is False
