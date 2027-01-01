"""Phase 2 & 3 tests: explicit experimental ML inference (exp_a_full_18),
Pure Advisory Option 1 policy, synthetic/tamper rejection, authoritative
overrides (threat intel, blocklist, allowlist), explanations, and caching.
"""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.database import DetectionDatabase
from backend.app.decision import evaluate_url
from backend.app.features import FEATURE_NAMES
from backend.app.main import create_app
from backend.app.model import (
    METADATA_FILENAME,
    MODEL_FILENAME,
    ProductionModelState,
    load_model_artifacts,
    try_load_experimental_model,
    try_load_production_model,
)
from backend.app.reputation import NotConfiguredReputationProvider, ReputationCheck
from backend.app.security import validate_and_normalize_url

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPERIMENTS_DIR = REPO_ROOT / "models" / "experiments"
EXP_A_DIR = EXPERIMENTS_DIR / "exp_a_full_18"


class _StubThreatIntelProvider:
    def __init__(self, status: str, threat_type: str | None = None) -> None:
        self.cache_id = f"stub:{status}:{threat_type or 'none'}"
        self.status = status
        self.threat_type = threat_type

    def check_url(self, normalized_url: str, group_domain: str) -> ReputationCheck:
        return ReputationCheck(
            status=self.status,  # type: ignore[arg-type]
            provider="stub_ti",
            threat_type=self.threat_type,
            note=f"stub={self.status}",
        )


def test_experimental_loader_rejects_synthetic_non_allowlisted_and_tampered(
    tmp_path: Path,
) -> None:
    # 1. Default production config never loads exp_a_full_18.
    default_state = try_load_production_model(
        REPO_ROOT / "models",
        require_production_ready=True,
        enable_experimental_model=False,
        experiments_dir=EXPERIMENTS_DIR,
    )
    assert default_state.available is False
    assert default_state.status == "model_unavailable"

    # 2. Non-allowlisted IDs (including ablation 17/15 models and synthetic) refused.
    for bad_id in (
        "synthetic_smoke_test",
        "exp_b_no_https_17",
        "exp_c_no_shortcuts_15",
        "../synthetic_smoke_test",
        "unknown_model",
    ):
        state = try_load_experimental_model(EXPERIMENTS_DIR, bad_id)
        assert state.available is False, f"{bad_id} must be rejected"
        assert state.status == "model_unavailable"

    # 3. Synthetic artifact masquerading inside exp_a_full_18 dir is ALWAYS rejected.
    fake_root = tmp_path / "exp_synth"
    fake_a = fake_root / "exp_a_full_18"
    shutil.copytree(REPO_ROOT / "models" / "synthetic_smoke_test", fake_a)
    assert try_load_experimental_model(fake_root, "exp_a_full_18").available is False
    with pytest.raises(ValueError, match="synthetic"):
        load_model_artifacts(fake_a, require_production_ready=False, reject_synthetic=True)

    # 4. Tampered SHA-256 or missing SHA-256 rejected unconditionally.
    tamper_root = tmp_path / "exp_tamper"
    tamper_a = tamper_root / "exp_a_full_18"
    tamper_a.mkdir(parents=True)
    meta = json.loads((EXP_A_DIR / METADATA_FILENAME).read_text(encoding="utf-8"))
    (tamper_a / MODEL_FILENAME).write_bytes(b"corrupted-model")
    (tamper_a / METADATA_FILENAME).write_text(json.dumps(meta), encoding="utf-8")
    tamper_state = try_load_experimental_model(tamper_root, "exp_a_full_18")
    assert tamper_state.available is False
    assert "SHA-256" in (tamper_state.reason or "")

    no_sha_root = tmp_path / "exp_no_sha"
    no_sha_a = no_sha_root / "exp_a_full_18"
    no_sha_a.mkdir(parents=True)
    meta_no_sha = json.loads((EXP_A_DIR / METADATA_FILENAME).read_text(encoding="utf-8"))
    meta_no_sha["model_artifact"].pop("sha256", None)
    (no_sha_a / MODEL_FILENAME).write_bytes(b"dummy")
    (no_sha_a / METADATA_FILENAME).write_text(json.dumps(meta_no_sha), encoding="utf-8")
    no_sha_state = try_load_experimental_model(no_sha_root, "exp_a_full_18")
    assert no_sha_state.available is False
    assert "sha256" in (no_sha_state.reason or "")


@pytest.fixture(scope="module")
def experimental_app_state(tmp_path_factory: pytest.TempPathFactory):
    if not (EXP_A_DIR / MODEL_FILENAME).is_file():
        pytest.skip("exp_a_full_18 artifact not present")
    db_path = tmp_path_factory.mktemp("exp_api") / "exp.db"
    settings = Settings(
        model_dir=REPO_ROOT / "models",
        experiments_dir=EXPERIMENTS_DIR,
        require_production_model=True,
        enable_experimental_model=True,
        experimental_model_id="exp_a_full_18",
        database_path=db_path,
        admin_api_key="exp-test-key",
    )
    t0 = time.perf_counter()
    app = create_app(settings)
    with TestClient(app) as client:
        load_ms = (time.perf_counter() - t0) * 1000.0
        yield client, app, load_ms


def test_advisory_policy_for_legit_docs_bare_https_suspicious_and_overrides(
    experimental_app_state,
) -> None:
    client, _app, _load_ms = experimental_app_state
    expected_meta = json.loads((EXP_A_DIR / METADATA_FILENAME).read_text(encoding="utf-8"))
    expected_sha = expected_meta["model_artifact"]["sha256"]

    # /health, /api/v1/model/status, /api/v1/model/metrics report experimental mode honestly.
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["model_status"] == "experimental_ready"

    status_res = client.get("/api/v1/model/status").json()
    assert status_res["available"] is True
    assert status_res["status"] == "experimental_ready"
    assert status_res["is_experimental"] is True
    assert status_res["production_ready"] is False
    assert status_res["model_id"] == "exp_a_full_18"
    assert status_res["model_version"] == "exp_a_full_18"
    assert status_res["model_sha256"] == expected_sha

    metrics_res = client.get("/api/v1/model/metrics").json()
    assert metrics_res["benchmark_only"] is True
    assert metrics_res["production_ready"] is False

    # 1. Legitimate documentation & query URLs: raw score >= 0.80 preserved,
    #    explanation reconciled, verdict MUST be advisory uncertain/caution (NOT high_risk!).
    for doc_url in (
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API",
        "https://stackoverflow.com/questions/tagged/python?tab=Votes",
        "https://example.org/about",
        "https://example.org/docs/guide?page=2&lang=en",
    ):
        res = client.post("/api/v1/scan", json={"url": doc_url, "client_source": "extension"})
        assert res.status_code == 200, doc_url
        body = res.json()
        assert body["verdict"] == "uncertain", doc_url
        assert body["recommended_action"] == "caution", doc_url
        assert body["decision_source"] == "policy_fallback", doc_url
        assert body["ml_assessment"]["available"] is True
        assert body["ml_assessment"]["status"] == "experimental_ready"
        assert body["ml_assessment"]["is_experimental"] is True
        assert body["ml_assessment"]["production_ready"] is False
        assert body["ml_assessment"]["model_sha256"] == expected_sha
        assert body["ml_assessment"]["ml_risk_score"] >= 0.80
        assert body["ml_explanation"] is not None
        assert body["ml_explanation"]["reconciliation_error"] <= 1e-6
        assert body["explanation_summary"].startswith("[EXPERIMENTAL / NOT PRODUCTION-READY]")
        assert body["explanation_summary"].count("EXPERIMENTAL / NOT PRODUCTION-READY") == 1
        assert body["safety_disclaimer"].startswith("EXPERIMENTAL / NOT PRODUCTION-READY:")
        assert any(ev["code"] == "experimental_model_active" for ev in body["evidence"])
        adv = [ev for ev in body["evidence"] if ev["code"] == "experimental_ml_advisory_signal"]
        assert len(adv) == 1
        assert adv[0]["value"] == body["ml_assessment"]["ml_risk_score"]
        assert "high_risk_band" in adv[0]["detail"]

    # 2. Repeat docs URL hits cache preserving identical score, verdict, and model checksum.
    docs_url = "https://docs.python.org/3/library/urllib.parse.html"
    cached_res = client.post("/api/v1/scan", json={"url": docs_url, "client_source": "extension"}).json()
    assert cached_res["cached"] is True
    assert cached_res["verdict"] == "uncertain"
    assert cached_res["ml_assessment"]["ml_risk_score"] == 1.0
    assert cached_res["ml_assessment"]["model_sha256"] == expected_sha

    # 3. Bare HTTPS URL with low raw score (< 0.35) MUST NOT be silently allowed!
    bare_body = client.post("/api/v1/scan", json={"url": "https://www.wikipedia.org/"}).json()
    assert bare_body["ml_assessment"]["ml_risk_score"] < 0.35
    assert bare_body["verdict"] == "uncertain"
    assert bare_body["recommended_action"] == "caution"
    assert bare_body["decision_source"] == "policy_fallback"
    adv_bare = [ev for ev in bare_body["evidence"] if ev["code"] == "experimental_ml_advisory_signal"]
    assert len(adv_bare) == 1
    assert adv_bare[0]["value"] == bare_body["ml_assessment"]["ml_risk_score"]
    assert "low_risk_band" in adv_bare[0]["detail"]

    # 4. Suspicious lexical pattern without TI/list match stays advisory uncertain under Option 1
    #    while preserving all lexical red-flag evidence and raw ML score/explanation.
    susp_body = client.post(
        "/api/v1/scan", json={"url": "http://192.0.2.1/paypal/login?verify=1"}
    ).json()
    assert susp_body["verdict"] == "uncertain"
    assert susp_body["recommended_action"] == "caution"
    assert susp_body["decision_source"] == "policy_fallback"
    assert susp_body["ml_assessment"]["ml_risk_score"] >= 0.80
    ev_codes = {ev["code"] for ev in susp_body["evidence"]}
    assert {"ip_literal_host", "suspicious_keywords", "non_public_ip_host"}.issubset(ev_codes)

    # 5. Authoritative blocklist & allowlist overrides remain intact.
    headers = {"X-API-Key": "exp-test-key"}
    client.post(
        "/api/v1/lists/blocklist",
        headers=headers,
        json={"value": "www.wikipedia.org", "match_type": "domain", "reason": "test block"},
    )
    blocked = client.post("/api/v1/scan", json={"url": "https://www.wikipedia.org/"}).json()
    assert blocked["verdict"] == "high_risk"
    assert blocked["decision_source"] == "blocklist_override"
    assert blocked["recommended_action"] == "block"

    client.post(
        "/api/v1/lists/allowlist",
        headers=headers,
        json={"value": "docs.python.org", "match_type": "domain", "reason": "admin allow"},
    )
    allowed = client.post("/api/v1/scan", json={"url": docs_url}).json()
    assert allowed["verdict"] == "low_risk"
    assert allowed["decision_source"] == "allowlist_override"
    assert allowed["recommended_action"] == "allow"
    assert allowed["ml_assessment"]["production_ready"] is False


def test_threat_intel_overrides_allowlist_and_experimental_ml(tmp_path: Path) -> None:
    if not (EXP_A_DIR / MODEL_FILENAME).is_file():
        pytest.skip("exp_a_full_18 artifact not present")
    app = create_app(
        Settings(
            model_dir=REPO_ROOT / "models",
            experiments_dir=EXPERIMENTS_DIR,
            enable_experimental_model=True,
            experimental_model_id="exp_a_full_18",
            database_path=tmp_path / "ti_exp.db",
            admin_api_key="ti-key",
        ),
        reputation_provider=_StubThreatIntelProvider("malicious", "SOCIAL_ENGINEERING"),
    )
    with TestClient(app) as client:
        # Even with an explicit allowlist rule + low bare-HTTPS experimental score,
        # confirmed malicious threat intelligence MUST win and hard-block.
        client.post(
            "/api/v1/lists/allowlist",
            headers={"X-API-Key": "ti-key"},
            json={"value": "www.wikipedia.org", "match_type": "domain", "reason": "admin allow"},
        )
        res = client.post("/api/v1/scan", json={"url": "https://www.wikipedia.org/"})
        assert res.status_code == 200
        body = res.json()
        assert body["verdict"] == "high_risk"
        assert body["recommended_action"] == "block"
        assert body["decision_source"] == "threat_intelligence"
        assert body["is_verified_threat_intel"] is True
        assert body["ml_assessment"]["is_experimental"] is True
        assert body["ml_assessment"]["production_ready"] is False
        ev_codes = {ev["code"] for ev in body["evidence"]}
        assert "threat_intel_malicious" in ev_codes
        assert "allowlist_overridden_by_threat_intel" in ev_codes
        assert "experimental_model_active" in ev_codes


class _FixedProbaModel:
    """Deterministic binary probability stub for boundary/band regression testing."""

    classes_ = [0, 1]

    def __init__(self, score: float) -> None:
        self._score = score

    def predict_proba(self, x_df: object) -> list[list[float]]:
        return [[1.0 - self._score, self._score]]


@pytest.mark.parametrize("score", [0.35, 0.55123456789, 0.799999])
def test_experimental_uncertain_band_preserves_exact_score(
    tmp_path: Path, score: float
) -> None:
    db = DetectionDatabase(tmp_path / f"unc_{score}.db")
    try:
        settings = Settings(
            model_dir=tmp_path / "no_model",
            database_path=tmp_path / f"unc_{score}.db",
            high_risk_threshold=0.80,
            low_risk_threshold=0.35,
        )
        model_state = ProductionModelState(
            available=True,
            status="experimental_ready",
            reason="experimental test stub",
            model=_FixedProbaModel(score),  # type: ignore[arg-type]
            metadata={
                "feature_names": list(FEATURE_NAMES),
                "production_ready": False,
            },
            model_id="exp_a_full_18",
            model_sha256="deadbeef",
            active_version="exp_a_full_18",
            is_experimental=True,
        )
        validated = validate_and_normalize_url("https://example.org/docs/check")
        result = evaluate_url(
            validated,
            db=db,
            reputation_provider=NotConfiguredReputationProvider(),
            model_state=model_state,
            settings=settings,
        )
        assert result["verdict"] == "uncertain"
        assert result["recommended_action"] == "caution"
        assert result["decision_source"] == "policy_fallback"
        assert result["ml_assessment"]["ml_risk_score"] == score
        assert result["ml_assessment"]["production_ready"] is False
        assert result["ml_assessment"]["is_experimental"] is True
        adv = [
            ev
            for ev in result["evidence"]
            if ev["code"] == "experimental_ml_advisory_signal"
        ]
        assert len(adv) == 1
        assert adv[0]["value"] == score
        assert "uncertain_band" in adv[0]["detail"]
    finally:
        db.close()
