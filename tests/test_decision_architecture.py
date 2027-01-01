"""Unit tests for model integrity guards, reputation providers, security, and decision logic."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import httpx
import pytest
from sklearn.ensemble import RandomForestClassifier

from backend.app.config import Settings, load_settings_from_env
from backend.app.database import DetectionDatabase
from backend.app.decision import evaluate_url
from backend.app.features import FEATURE_NAMES, build_preprocessing_contract
from backend.app.model import (
    load_model_artifacts,
    save_model_artifacts,
    train_and_evaluate,
    try_load_production_model,
)
from backend.app.reputation import (
    GoogleSafeBrowsingProvider,
    LocalThreatFeedProvider,
    NotConfiguredReputationProvider,
    ReputationCheck,
)
from backend.app.security import (
    URLValidationError,
    normalize_list_entry,
    validate_and_normalize_url,
)
from datasets.prepare_dataset import RawRecord, build_dataset_dataframe, split_by_domain_group

REPO_ROOT = Path(__file__).resolve().parent.parent


class _StubReputationProvider:
    def __init__(self, check: ReputationCheck) -> None:
        self._check = check

    def check_url(self, normalized_url: str, group_domain: str) -> ReputationCheck:
        return self._check


class _ConstantProbaModel:
    """Test-only sklearn-like stub returning a fixed phishing probability."""

    classes_ = [0, 1]

    def __init__(self, phish_prob: float) -> None:
        self._p = phish_prob

    def predict_proba(self, x_df: object) -> list[list[float]]:
        return [[1.0 - self._p, self._p]]


def _build_temp_approved_model(target_dir: Path) -> Path:
    """Train a tiny valid 18-feature model ONLY inside ``tmp_path`` for unit tests."""
    ts = "2026-12-30T00:00:00+00:00"
    legit = [f"https://safe-{i}.example/docs?p={i}" for i in range(6)]
    phish = [f"http://192.0.2.{10 + i}/paypal/login?id={i}" for i in range(6)]
    records = [RawRecord(u, 0, "unit_test", ts, is_synthetic=False) for u in legit]
    records.extend(RawRecord(u, 1, "unit_test", ts, is_synthetic=False) for u in phish)
    df, _ = build_dataset_dataframe(records)
    train_df, test_df, _ = split_by_domain_group(df, test_size=0.33, random_state=42)
    model, metadata = train_and_evaluate(
        train_df,
        test_df,
        random_state=42,
        n_estimators=10,
        is_synthetic=False,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )
    metadata["production_ready"] = True
    save_model_artifacts(model, metadata, target_dir)
    return target_dir


def test_production_loader_rejects_experiments_synthetic_missing_and_tampered(
    tmp_path: Path,
) -> None:
    # 1. Root models/ has no approved production model -> model_unavailable.
    root_state = try_load_production_model(REPO_ROOT / "models", require_production_ready=True)
    assert root_state.available is False
    assert root_state.status == "model_unavailable"

    # 2. Existing synthetic smoke-test model must be rejected.
    synth_dir = REPO_ROOT / "models" / "synthetic_smoke_test"
    with pytest.raises(ValueError, match="synthetic"):
        load_model_artifacts(synth_dir, require_production_ready=True)
    assert try_load_production_model(synth_dir).available is False

    # 3. Existing experimental models (even 18-feature exp_a_full_18!) must be rejected.
    for exp_name in ("exp_a_full_18", "exp_b_no_https_17", "exp_c_no_shortcuts_15"):
        exp_dir = REPO_ROOT / "models" / "experiments" / exp_name
        if exp_dir.exists():
            state = try_load_production_model(exp_dir, require_production_ready=True)
            assert state.available is False
            assert state.status == "model_unavailable"

    # 4. Tampered model binary fails SHA-256 verification.
    approved_dir = _build_temp_approved_model(tmp_path / "approved_model")
    approved_state = try_load_production_model(approved_dir, require_production_ready=True)
    assert approved_state.available is True
    assert approved_state.status == "ready"
    assert approved_state.model_sha256 is not None

    tampered_dir = tmp_path / "tampered_model"
    shutil.copytree(approved_dir, tampered_dir)
    (tampered_dir / "random_forest.joblib").write_bytes(b"corrupted-model-bytes")
    with pytest.raises(ValueError, match="SHA-256"):
        load_model_artifacts(tampered_dir, require_production_ready=True)
    assert try_load_production_model(tampered_dir).available is False

    # 5. Missing SHA-256 in metadata fails when require_production_ready=True.
    no_sha_dir = tmp_path / "no_sha_model"
    shutil.copytree(approved_dir, no_sha_dir)
    meta = json.loads((no_sha_dir / "model_metadata.json").read_text(encoding="utf-8"))
    meta["model_artifact"].pop("sha256", None)
    (no_sha_dir / "model_metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(ValueError, match="sha256"):
        load_model_artifacts(no_sha_dir, require_production_ready=True)


def test_settings_threshold_validation_and_env_loading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="Thresholds"):
        Settings(low_risk_threshold=0.80, high_risk_threshold=0.80)
    with pytest.raises(ValueError, match="Thresholds"):
        Settings(low_risk_threshold=0.0, high_risk_threshold=0.80)
    with pytest.raises(ValueError, match="Thresholds"):
        Settings(low_risk_threshold=0.35, high_risk_threshold=1.0)

    monkeypatch.setenv("CEHPOINT_HIGH_RISK_THRESHOLD", "0.75")
    monkeypatch.setenv("CEHPOINT_LOW_RISK_THRESHOLD", "0.25")
    monkeypatch.setenv("CEHPOINT_REPUTATION_TIMEOUT_SECONDS", "2.0")
    monkeypatch.setenv("CEHPOINT_ALLOW_PRIVATE_IP_URLS", "false")
    cfg = load_settings_from_env()
    assert cfg.high_risk_threshold == 0.75
    assert cfg.low_risk_threshold == 0.25
    assert cfg.reputation_timeout_seconds == 2.0
    assert cfg.allow_private_ip_urls is False


def test_url_validation_and_list_normalization() -> None:
    ok = validate_and_normalize_url("HTTPS://Example.COM:443/Path?A=1")
    assert ok.normalized_url == "https://example.com/Path?A=1"
    assert ok.group_domain == "example.com"

    assert normalize_list_entry("WWW.Example.CO.UK.", "domain") == "example.co.uk"
    assert normalize_list_entry("http://Example.COM:80", "url") == "http://example.com/"

    for bad in (
        "",
        "   ",
        "example.com/no-scheme",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://exa mple.com/",
        "http://[invalid",
    ):
        with pytest.raises(URLValidationError):
            validate_and_normalize_url(bad)

    with pytest.raises(URLValidationError):
        validate_and_normalize_url("http://127.0.0.1/admin", allow_private_ip_urls=False)


def test_reputation_providers_fail_safe_without_fabrication(tmp_path: Path) -> None:
    # 1. Default provider reports not_configured.
    nc = NotConfiguredReputationProvider().check_url("https://example.com/", "example.com")
    assert nc.status == "not_configured"

    # 2. Local threat feed provider reads offline file.
    feed_file = tmp_path / "feed.txt"
    feed_file.write_text(
        "# comment\nhttp://Phish.Example.Test:80/login\n",
        encoding="utf-8",
    )
    local_prov = LocalThreatFeedProvider(feed_file)
    hit = local_prov.check_url("http://phish.example.test/login", "example.test")
    miss = local_prov.check_url("https://safe.example/", "safe.example")
    assert hit.status == "malicious"
    assert miss.status == "clean"

    missing_prov = LocalThreatFeedProvider(tmp_path / "does_not_exist.txt")
    assert missing_prov.check_url("https://example.com/", "example.com").status == "unavailable"

    # 3. GoogleSafeBrowsingProvider handles malicious, clean, timeout, and HTTP errors.
    def _malicious_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})

    def _clean_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={})

    def _timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    def _error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Service Unavailable")

    assert (
        GoogleSafeBrowsingProvider("k", transport=httpx.MockTransport(_malicious_handler))
        .check_url("http://evil.example/", "evil.example")
        .status
        == "malicious"
    )
    assert (
        GoogleSafeBrowsingProvider("k", transport=httpx.MockTransport(_clean_handler))
        .check_url("https://ok.example/", "ok.example")
        .status
        == "clean"
    )
    assert (
        GoogleSafeBrowsingProvider("k", transport=httpx.MockTransport(_timeout_handler))
        .check_url("https://ok.example/", "ok.example")
        .status
        == "timeout"
    )
    assert (
        GoogleSafeBrowsingProvider("k", transport=httpx.MockTransport(_error_handler))
        .check_url("https://ok.example/", "ok.example")
        .status
        == "unavailable"
    )


def test_decision_precedence_conflicts_and_low_ml_disclaimer(tmp_path: Path) -> None:
    db = DetectionDatabase(tmp_path / "decision.db")
    settings = Settings(database_path=tmp_path / "decision.db")
    fake_meta = {"feature_names": list(FEATURE_NAMES), "production_ready": True}
    low_model = type("State", (), {
        "available": True,
        "status": "ready",
        "reason": None,
        "model": _ConstantProbaModel(0.05),
        "metadata": fake_meta,
        "model_id": "unit_model",
        "model_sha256": "abc123",
    })()

    # 1. Confirmed malicious threat intel MUST override allowlist AND low ML score!
    db.add_list_entry("allowlist", "domain", "trusted.example", "Admin trusted", "tester")
    validated = validate_and_normalize_url("https://trusted.example/login")
    res_conflict = evaluate_url(
        validated,
        db=db,
        reputation_provider=_StubReputationProvider(
            ReputationCheck(status="malicious", provider="gsb", threat_type="SOCIAL_ENGINEERING")
        ),
        model_state=low_model,  # type: ignore[arg-type]
        settings=settings,
    )
    assert res_conflict["verdict"] == "high_risk"
    assert res_conflict["recommended_action"] == "block"
    assert res_conflict["decision_source"] == "threat_intelligence"
    assert res_conflict["is_verified_threat_intel"] is True
    assert any(
        item["code"] == "allowlist_overridden_by_threat_intel"
        for item in res_conflict["evidence"]
    )

    # 2. Blocklist overrides low ML score when reputation is not_configured.
    db.add_list_entry("blocklist", "domain", "blocked.example", "Known bad", "tester")
    res_block = evaluate_url(
        validate_and_normalize_url("https://sub.blocked.example/"),
        db=db,
        reputation_provider=NotConfiguredReputationProvider(),
        model_state=low_model,  # type: ignore[arg-type]
        settings=settings,
    )
    assert res_block["verdict"] == "high_risk"
    assert res_block["decision_source"] == "blocklist_override"
    assert res_block["is_verified_threat_intel"] is False

    # 3. Low ML score with clean reputation never claims proof of safety.
    res_low = evaluate_url(
        validate_and_normalize_url("https://normal-site.example/docs"),
        db=db,
        reputation_provider=_StubReputationProvider(
            ReputationCheck(status="clean", provider="gsb")
        ),
        model_state=low_model,  # type: ignore[arg-type]
        settings=settings,
    )
    assert res_low["verdict"] == "low_risk"
    assert res_low["is_verified_threat_intel"] is False
    assert "not proof" in res_low["safety_disclaimer"].lower()

    # 4. Low ML score with unverified reputation + high-severity lexical flag -> uncertain.
    res_escalated = evaluate_url(
        validate_and_normalize_url("http://192.0.2.5/login"),
        db=db,
        reputation_provider=NotConfiguredReputationProvider(),
        model_state=low_model,  # type: ignore[arg-type]
        settings=settings,
    )
    assert res_escalated["verdict"] == "uncertain"
    assert res_escalated["decision_source"] == "policy_fallback"

    # 5. Missing/unavailable model -> honest uncertain fallback without fabricated score.
    unavail_state = try_load_production_model(tmp_path / "missing_dir")
    res_unavail = evaluate_url(
        validate_and_normalize_url("https://another-site.example/"),
        db=db,
        reputation_provider=NotConfiguredReputationProvider(),
        model_state=unavail_state,
        settings=settings,
    )
    assert res_unavail["verdict"] == "uncertain"
    assert res_unavail["ml_assessment"]["available"] is False
    assert res_unavail["ml_assessment"]["status"] == "model_unavailable"
    assert res_unavail["ml_assessment"]["ml_risk_score"] is None

    # 6. High ML score (>=0.80) -> high_risk warn (not verified threat intel);
    #    Moderate ML score (0.35..0.80) -> uncertain caution.
    high_model = type("State", (), {
        "available": True,
        "status": "ready",
        "reason": None,
        "model": _ConstantProbaModel(0.91),
        "metadata": fake_meta,
        "model_id": "unit_model",
        "model_sha256": "abc123",
    })()
    mid_model = type("State", (), {
        "available": True,
        "status": "ready",
        "reason": None,
        "model": _ConstantProbaModel(0.55),
        "metadata": fake_meta,
        "model_id": "unit_model",
        "model_sha256": "abc123",
    })()

    res_high_ml = evaluate_url(
        validate_and_normalize_url("https://suspicious-ml.example/path"),
        db=db,
        reputation_provider=NotConfiguredReputationProvider(),
        model_state=high_model,  # type: ignore[arg-type]
        settings=settings,
    )
    assert res_high_ml["verdict"] == "high_risk"
    assert res_high_ml["recommended_action"] == "warn"
    assert res_high_ml["decision_source"] == "ml_model"
    assert res_high_ml["is_verified_threat_intel"] is False

    res_mid_ml = evaluate_url(
        validate_and_normalize_url("https://uncertain-ml.example/path"),
        db=db,
        reputation_provider=NotConfiguredReputationProvider(),
        model_state=mid_model,  # type: ignore[arg-type]
        settings=settings,
    )
    assert res_mid_ml["verdict"] == "uncertain"
    assert res_mid_ml["recommended_action"] == "caution"
    assert res_mid_ml["decision_source"] == "ml_model"
    db.close()
