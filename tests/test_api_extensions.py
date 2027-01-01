"""Tests for Day 3 backend extensions: feedback, stats, metrics, scan detail, auth, CORS."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.main import create_app


def test_feedback_crud_validation_and_no_auto_allowlist(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "fb.db",
            admin_api_key="super-secret-test-key",
        )
    )
    headers = {"X-API-Key": "super-secret-test-key"}
    with TestClient(app) as client:
        scan = client.post(
            "/api/v1/scan",
            json={"url": "https://Docs.Example.ORG:443/guide", "client_source": "extension"},
        )
        assert scan.status_code == 200
        scan_id = scan.json()["scan_id"]

        # Invalid URL / bad reason / nonexistent scan_id rejected.
        assert (
            client.post(
                "/api/v1/feedback",
                json={"url": "javascript:alert(1)", "reason": "other"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/v1/feedback",
                json={"url": "https://ok.example/", "reason": "not_a_reason"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/v1/feedback",
                json={
                    "url": "https://ok.example/",
                    "scan_id": "nonexistent-id",
                    "reason": "other",
                },
            ).status_code
            == 404
        )

        # Public feedback creation succeeds without admin key.
        fb1 = client.post(
            "/api/v1/feedback",
            json={
                "url": "https://Docs.Example.ORG:443/guide",
                "scan_id": scan_id,
                "reason": "safe_documentation_or_app",
                "description": "Official project docs.",
                "client_source": "extension",
            },
        )
        assert fb1.status_code == 201
        fb1_body = fb1.json()
        assert fb1_body["status"] == "pending"
        assert fb1_body["normalized_url"] == "https://docs.example.org/guide"
        fb1_id = fb1_body["feedback_id"]

        fb2 = client.post(
            "/api/v1/feedback",
            json={"url": "https://another.example/app", "reason": "legitimate_site_flagged"},
        )
        assert fb2.status_code == 201

        # Reporting feedback must NEVER auto-add URLs to allowlist!
        allowlist = client.get("/api/v1/lists/allowlist", headers=headers).json()
        assert allowlist == []

        # Admin pagination & status filtering.
        page = client.get("/api/v1/feedback?limit=1&offset=0", headers=headers).json()
        assert page["total"] == 2
        assert len(page["items"]) == 1

        # Update status via PATCH (still must NOT auto-allowlist).
        upd = client.patch(
            f"/api/v1/feedback/{fb1_id}",
            headers=headers,
            json={"status": "confirmed_false_positive", "admin_notes": "Verified manually"},
        )
        assert upd.status_code == 200
        assert upd.json()["status"] == "confirmed_false_positive"
        assert upd.json()["admin_notes"] == "Verified manually"
        assert client.get("/api/v1/lists/allowlist", headers=headers).json() == []

        filtered = client.get(
            "/api/v1/feedback?status=confirmed_false_positive", headers=headers
        ).json()
        assert filtered["total"] == 1
        assert filtered["items"][0]["feedback_id"] == fb1_id

        # Unknown feedback ID -> 404.
        assert (
            client.patch(
                "/api/v1/feedback/missing-id",
                headers=headers,
                json={"status": "dismissed"},
            ).status_code
            == 404
        )


def test_dashboard_stats_and_scan_detail(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "stats.db",
            cache_ttl_seconds=300.0,
        )
    )
    with TestClient(app) as client:
        # Empty DB stats are honest zeros / None hit_rate.
        empty_stats = client.get("/api/v1/stats").json()
        assert empty_stats["total_scans"] == 0
        assert empty_stats["cache_stats"]["hit_rate"] is None
        assert empty_stats["feedback"]["pending"] == 0
        assert empty_stats["recent_activity"] == []

        # Perform 3 scans (2 unique; 1 cache hit) + 1 blocklist override + 1 feedback.
        s1 = client.post(
            "/api/v1/scan",
            json={"url": "https://site-a.example/", "client_source": "extension"},
        ).json()
        s2 = client.post(
            "/api/v1/scan",
            json={"url": "https://SITE-A.EXAMPLE:443/", "client_source": "extension"},
        ).json()
        assert s1["cached"] is False and s2["cached"] is True

        client.post(
            "/api/v1/lists/blocklist",
            json={"value": "bad.example", "match_type": "domain", "reason": "Test block"},
        )
        s3 = client.post(
            "/api/v1/scan",
            json={"url": "https://bad.example/login", "client_source": "admin_console"},
        ).json()
        assert s3["verdict"] == "high_risk"

        client.post(
            "/api/v1/feedback",
            json={"url": "https://site-a.example/", "scan_id": s1["scan_id"], "reason": "other"},
        )

        # Verify GET /api/v1/history/{scan_id} success & 404.
        detail = client.get(f"/api/v1/history/{s3['scan_id']}")
        assert detail.status_code == 200
        assert detail.json()["scan_id"] == s3["scan_id"]
        assert detail.json()["decision_source"] == "blocklist_override"
        assert detail.json()["explanation_summary"] is not None
        assert client.get("/api/v1/history/does-not-exist").status_code == 404

        # Verify genuine aggregate stats.
        stats = client.get("/api/v1/stats?recent_limit=2").json()
        assert stats["total_scans"] == 3
        assert stats["by_verdict"] == {"uncertain": 2, "high_risk": 1}
        assert stats["by_decision_source"] == {"policy_fallback": 2, "blocklist_override": 1}
        assert stats["by_client_source"] == {"extension": 2, "admin_console": 1}
        assert stats["cache_stats"]["hits"] == 1
        assert stats["cache_stats"]["misses"] == 2
        assert stats["cache_stats"]["hit_rate"] == pytest.approx(round(1 / 3, 4))
        assert stats["feedback"]["total"] == 1
        assert stats["feedback"]["pending"] == 1
        assert len(stats["recent_activity"]) == 2


def test_model_metrics_available_and_unavailable_without_loading_experiments(
    tmp_path: Path,
) -> None:
    # 1. Real repository experiments dir -> read-only metadata, never live inference!
    app_avail = create_app(
        Settings(
            model_dir=tmp_path / "no_prod_model",
            database_path=tmp_path / "m_avail.db",
            experiments_dir=Path("models/experiments"),
        )
    )
    with TestClient(app_avail) as client:
        assert client.get("/api/v1/model/status").json()["available"] is False
        metrics = client.get("/api/v1/model/metrics").json()
        assert metrics["status"] == "available"
        assert metrics["benchmark_only"] is True
        assert metrics["production_ready"] is False
        assert "shortcut" in metrics["shortcut_bias_warning"].lower()
        exp_ids = [e["model_id"] for e in metrics["experiments"]]
        assert "exp_a_full_18" in exp_ids
        assert "exp_b_no_https_17" in exp_ids
        assert "exp_c_no_shortcuts_15" in exp_ids
        exp_a = next(e for e in metrics["experiments"] if e["model_id"] == "exp_a_full_18")
        assert exp_a["production_ready"] is False
        assert exp_a["metrics"]["f1"] is not None
        assert exp_a["metrics"]["roc_auc"] is not None
        assert exp_a["metrics"]["confusion_matrix"] is not None

    # 2. Empty experiments dir -> unavailable (zero fabricated values).
    empty_dir = tmp_path / "empty_exps"
    empty_dir.mkdir()
    app_unavail = create_app(
        Settings(
            model_dir=tmp_path / "no_prod_model",
            database_path=tmp_path / "m_unavail.db",
            experiments_dir=empty_dir,
        )
    )
    with TestClient(app_unavail) as client:
        metrics = client.get("/api/v1/model/metrics").json()
        assert metrics["status"] == "unavailable"
        assert metrics["benchmark_only"] is True
        assert metrics["active_model"] is None
        assert metrics["experiments"] == []


def test_admin_auth_enforcement_warning_public_routes_and_cors(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    secret = "test-admin-secret-value-xyz"
    app = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "auth.db",
            admin_api_key=secret,
        )
    )
    with TestClient(app) as client:
        # Public routes remain accessible without X-API-Key and never leak secret.
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["admin_auth_enabled"] is True
        assert secret not in health.text
        assert client.get("/api/v1/model/status").status_code == 200
        assert client.get("/api/v1/model/metrics").status_code == 200
        assert client.post("/api/v1/scan", json={"url": "https://pub.example/"}).status_code == 200
        assert (
            client.post(
                "/api/v1/feedback",
                json={"url": "https://pub.example/", "reason": "other"},
            ).status_code
            == 201
        )

        # Protected admin routes reject missing AND wrong keys with 401.
        admin_requests = [
            ("GET", "/api/v1/history", None),
            ("GET", "/api/v1/history/any-id", None),
            ("GET", "/api/v1/stats", None),
            ("GET", "/api/v1/lists/allowlist", None),
            ("POST", "/api/v1/lists/allowlist", {"value": "ok.example", "match_type": "domain", "reason": "r"}),
            ("DELETE", "/api/v1/lists/allowlist/any-id", None),
            ("GET", "/api/v1/feedback", None),
            ("PATCH", "/api/v1/feedback/any-id", {"status": "dismissed"}),
        ]
        for method, path, payload in admin_requests:
            r_missing = client.request(method, path, json=payload)
            assert r_missing.status_code == 401, f"{method} {path} missing key"
            r_wrong = client.request(method, path, json=payload, headers={"X-API-Key": "wrong"})
            assert r_wrong.status_code == 401, f"{method} {path} wrong key"

        # Valid X-API-Key succeeds.
        ok_headers = {"X-API-Key": secret}
        assert client.get("/api/v1/history", headers=ok_headers).status_code == 200
        assert client.get("/api/v1/stats", headers=ok_headers).status_code == 200
        assert client.get("/api/v1/feedback", headers=ok_headers).status_code == 200

        # CORS preflight supports Vite dev origin, PATCH, and X-API-Key without credentials.
        preflight = client.options(
            "/api/v1/feedback/test-id",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "PATCH",
                "Access-Control-Request-Headers": "Content-Type,X-API-Key",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == "http://localhost:5173"
        assert "PATCH" in preflight.headers.get("access-control-allow-methods", "")
        assert "x-api-key" in preflight.headers.get("access-control-allow-headers", "").lower()
        assert preflight.headers.get("access-control-allow-credentials") != "true"

    # Unconfigured admin key logs clear warning and reports admin_auth_enabled=False.
    with caplog.at_level(logging.WARNING, logger="backend.app.main"):
        unprotected_app = create_app(
            Settings(model_dir=tmp_path / "no_model", database_path=tmp_path / "noauth.db")
        )
        with TestClient(unprotected_app) as client:
            assert client.get("/health").json()["admin_auth_enabled"] is False
    assert any("UNPROTECTED" in rec.message for rec in caplog.records)


def test_feedback_rate_limit_is_independent_from_scan_rate_limit(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "rl.db",
            feedback_rate_limit_requests_per_minute=2,
            rate_limit_requests_per_minute=5,
        )
    )
    with TestClient(app) as client:
        for _ in range(2):
            r = client.post(
                "/api/v1/feedback",
                json={"url": "https://site.example/", "reason": "other"},
            )
            assert r.status_code == 201
        assert (
            client.post(
                "/api/v1/feedback",
                json={"url": "https://site.example/", "reason": "other"},
            ).status_code
            == 429
        )
        # Scan endpoint still works with its own independent limiter.
        assert client.post("/api/v1/scan", json={"url": "https://site.example/"}).status_code == 200


def test_stats_and_history_remain_strictly_consistent_with_clean_url_fields(
    tmp_path: Path,
) -> None:
    """Regression test for Issue 1 (URL/domain fields) and Issue 2 (stats vs history)."""
    app = create_app(
        Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / "consistency.db",
            cache_ttl_seconds=300.0,
        )
    )
    with TestClient(app) as client:
        r1 = client.post(
            "/api/v1/scan",
            json={"url": "https://example.org/login/verify-account", "client_source": "api"},
        )
        r2 = client.post(
            "/api/v1/scan",
            json={"url": "https://example.com", "client_source": "api"},
        )
        assert r1.status_code == 200 and r2.status_code == 200

        hist = client.get("/api/v1/history?limit=10").json()
        stats = client.get("/api/v1/stats").json()

        assert hist["total"] == 2
        assert stats["total_scans"] == hist["total"] == 2

        by_url = {item["normalized_url"]: item for item in hist["items"]}
        assert by_url["https://example.org/login/verify-account"]["group_domain"] == "example.org"
        assert by_url["https://example.com/"]["submitted_url"] == "https://example.com"
        assert by_url["https://example.com/"]["group_domain"] == "example.com"

        # Repeat scan (cache hit) still increments both stats and history identically.
        r3 = client.post(
            "/api/v1/scan",
            json={"url": "https://example.com", "client_source": "extension"},
        )
        assert r3.status_code == 200 and r3.json()["cached"] is True

        hist2 = client.get("/api/v1/history?limit=10").json()
        stats2 = client.get("/api/v1/stats").json()
        assert hist2["total"] == 3
        assert stats2["total_scans"] == 3
        assert stats2["cache_stats"]["hits"] == 1
        assert stats2["cache_stats"]["misses"] == 2
