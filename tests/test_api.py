"""FastAPI integration tests for scanning, overrides, reputation failure, and history."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.main import app as default_app, create_app
from backend.app.reputation import ReputationCheck
from tests.test_decision_architecture import _build_temp_approved_model


class _MockReputation:
    def __init__(self, check: ReputationCheck) -> None:
        self._check = check

    def check_url(self, normalized_url: str, group_domain: str) -> ReputationCheck:
        return self._check


def test_default_app_boots_honestly_in_model_unavailable_state(tmp_path: Path) -> None:
    # Default repo has no production_ready=True model in root models/.
    test_app = create_app(Settings(database_path=tmp_path / "default_test.db"))
    with TestClient(test_app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["model_status"] == "model_unavailable"

        m_status = client.get("/api/v1/model/status")
        assert m_status.status_code == 200
        status_body = m_status.json()
        assert status_body["available"] is False
        assert status_body["status"] == "model_unavailable"
        assert status_body["is_experimental"] is False
        reason_lower = (status_body["reason"] or "").lower()
        assert "no production-approved ml model" in reason_lower
        assert "random_forest.joblib" not in reason_lower
        assert "trained model file not found" not in reason_lower

        scan = client.post("/api/v1/scan", json={"url": "https://docs.python.org/3/"})
        assert scan.status_code == 200
        body = scan.json()
        assert body["verdict"] == "uncertain"
        assert body["display_verdict"] == "UNVERIFIED"
        assert body["recommended_action"] == "caution"
        assert body["decision_source"] == "policy_fallback"
        assert body["ml_assessment"]["available"] is False
        assert body["ml_assessment"]["ml_risk_score"] is None
        assert body["reputation"]["status"] == "not_configured"
        assert body["is_verified_threat_intel"] is False
        model_ev = [e for e in body["evidence"] if e["code"] == "model_unavailable"]
        assert len(model_ev) == 1
        assert "no production-approved ml model" in model_ev[0]["detail"].lower()
        assert "random_forest.joblib" not in model_ev[0]["detail"].lower()

        history = client.get("/api/v1/history?limit=10")
        assert history.status_code == 200
        hist_body = history.json()
        assert hist_body["total"] == 1
        assert hist_body["items"][0]["verdict"] == "uncertain"

        stats = client.get("/api/v1/stats?recent_limit=10")
        assert stats.status_code == 200
        stats_body = stats.json()
        assert stats_body["total_scans"] == 1
        assert stats_body["by_verdict"]["uncertain"] == 1

    assert default_app is not None


def test_experimental_model_directory_stays_model_unavailable_in_api(tmp_path: Path) -> None:
    exp_dir = Path("models/experiments/exp_a_full_18")
    test_app = create_app(
        Settings(
            model_dir=exp_dir,
            database_path=tmp_path / "exp_test.db",
            require_production_model=True,
        )
    )
    with TestClient(test_app) as client:
        m_status = client.get("/api/v1/model/status").json()
        assert m_status["available"] is False
        assert m_status["status"] == "model_unavailable"
        assert "non-production" in (m_status["reason"] or "").lower()


def test_allowlist_blocklist_crud_threat_intel_conflict_and_history(tmp_path: Path) -> None:
    approved_dir = _build_temp_approved_model(tmp_path / "approved_model")
    settings = Settings(
        model_dir=approved_dir,
        database_path=tmp_path / "api_test.db",
        require_production_model=True,
        high_risk_threshold=0.80,
        low_risk_threshold=0.35,
    )

    # First test normal approved model + allowlist/blocklist + history.
    app_clean = create_app(
        settings,
        reputation_provider=_MockReputation(ReputationCheck(status="clean", provider="mock_ti")),
    )
    with TestClient(app_clean) as client:
        assert client.get("/api/v1/model/status").json()["available"] is True

        # Add blocklist entry (normalized from uppercase/trailing dot).
        blk = client.post(
            "/api/v1/lists/blocklist",
            json={"value": "Evil-Test.Example.", "match_type": "domain", "reason": "Confirmed phish"},
        )
        assert blk.status_code == 201
        blk_id = blk.json()["entry_id"]
        assert blk.json()["entry_value"] == "evil-test.example"

        # Add allowlist entry.
        alw = client.post(
            "/api/v1/lists/allowlist",
            json={"value": "trusted-site.example", "match_type": "domain", "reason": "Verified partner"},
        )
        assert alw.status_code == 201

        # Scanning subdomain of blocklist -> high_risk blocklist_override.
        r1 = client.post("/api/v1/scan", json={"url": "https://login.evil-test.example/"})
        assert r1.status_code == 200
        assert r1.json()["verdict"] == "high_risk"
        assert r1.json()["decision_source"] == "blocklist_override"
        assert r1.json()["is_verified_threat_intel"] is False

        # Scanning allowlisted domain -> low_risk allowlist_override.
        r2 = client.post("/api/v1/scan", json={"url": "https://trusted-site.example/login"})
        assert r2.status_code == 200
        assert r2.json()["verdict"] == "low_risk"
        assert r2.json()["decision_source"] == "allowlist_override"

        # Scanning un-listed URL uses approved ML + reputation.
        r3 = client.post(
            "/api/v1/scan",
            json={"url": "https://safe-0.example/docs?p=0", "client_source": "extension"},
        )
        assert r3.status_code == 200
        assert r3.json()["ml_assessment"]["available"] is True
        assert r3.json()["ml_assessment"]["ml_risk_score"] is not None
        assert r3.json()["decision_source"] == "ml_plus_reputation"
        assert r3.json()["is_verified_threat_intel"] is False
        assert "not proof" in r3.json()["safety_disclaimer"].lower()

        # Verify history filters and provenance.
        hist_all = client.get("/api/v1/history").json()
        assert hist_all["total"] == 3
        hist_blk = client.get("/api/v1/history?decision_source=blocklist_override").json()
        assert hist_blk["total"] == 1
        assert hist_blk["items"][0]["verdict"] == "high_risk"

        # Delete blocklist entry.
        assert client.delete(f"/api/v1/lists/blocklist/{blk_id}").status_code == 204
        assert client.delete(f"/api/v1/lists/blocklist/{blk_id}").status_code == 404

    # Re-open same DB with malicious threat intel -> MUST override allowlist!
    app_mal = create_app(
        settings,
        reputation_provider=_MockReputation(
            ReputationCheck(status="malicious", provider="mock_ti", threat_type="SOCIAL_ENGINEERING")
        ),
    )
    with TestClient(app_mal) as client:
        r_override = client.post("/api/v1/scan", json={"url": "https://trusted-site.example/login"})
        assert r_override.status_code == 200
        body = r_override.json()
        assert body["verdict"] == "high_risk"
        assert body["recommended_action"] == "block"
        assert body["decision_source"] == "threat_intelligence"
        assert body["is_verified_threat_intel"] is True


def test_api_validation_errors_reputation_timeout_and_rate_limit(tmp_path: Path) -> None:
    settings = Settings(
        model_dir=tmp_path / "no_model",
        database_path=tmp_path / "errors.db",
        rate_limit_requests_per_minute=5,
    )
    test_app = create_app(
        settings,
        reputation_provider=_MockReputation(
            ReputationCheck(status="timeout", provider="mock_ti", note="Timed out")
        ),
    )
    with TestClient(test_app) as client:
        # Bad URL schemes / malformed input rejected with 422.
        assert client.post("/api/v1/scan", json={"url": "javascript:alert(1)"}).status_code == 422
        assert client.post("/api/v1/scan", json={"url": "not-a-url"}).status_code == 422
        assert client.post("/api/v1/lists/allowlist", json={
            "value": "https://full-url.example/", "match_type": "domain", "reason": "bad"
        }).status_code == 422

        # Reputation timeout degrades safely (never 500).
        for _ in range(3):
            ok = client.post("/api/v1/scan", json={"url": "https://example.com/"})
            assert ok.status_code == 200
            assert ok.json()["reputation"]["status"] == "timeout"
            assert ok.json()["verdict"] == "uncertain"

        # 4th scan within 1 minute triggers rate limit 429.
        limited = client.post("/api/v1/scan", json={"url": "https://example.com/"})
        assert limited.status_code == 429
