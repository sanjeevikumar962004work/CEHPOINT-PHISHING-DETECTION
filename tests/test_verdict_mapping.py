"""Regression tests for ML phishing probability -> CEHPOINT verdict mapping."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import pytest

from backend.app.config import Settings
from backend.app.database import DetectionDatabase
from backend.app.decision import (
    ML_HIGH_RISK_THRESHOLD,
    ML_LOW_RISK_THRESHOLD,
    classify_ml_probability,
    evaluate_url,
)
from backend.app.features import FEATURE_NAMES, extract_url_features
from backend.app.model import (
    MODEL_FILENAME,
    ProductionModelState,
    score_url_features,
    try_load_experimental_model,
)
from backend.app.reputation import NotConfiguredReputationProvider, ReputationCheck
from backend.app.security import validate_and_normalize_url

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPERIMENTS_DIR = REPO_ROOT / "models" / "experiments"


class _StubModel:
    def __init__(self, proba_row: list[Any], classes: list[int] | None = None) -> None:
        self._row = proba_row
        self.classes_ = [0, 1] if classes is None else classes

    def predict_proba(self, _x: Any) -> list[list[Any]]:
        return [self._row]


class _StubReputation:
    def __init__(self, status: str, threat_type: str | None = None) -> None:
        self.cache_id = f"rep:{status}:{threat_type or ''}"
        self.status = status
        self.threat_type = threat_type

    def check_url(self, _url: str, _domain: str) -> ReputationCheck:
        return ReputationCheck(
            status=self.status,  # type: ignore[arg-type]
            provider="stub_ti",
            threat_type=self.threat_type,
            note=f"status={self.status}",
        )


def _prod_state(model: Any) -> ProductionModelState:
    return ProductionModelState(
        available=True,
        status="ready",
        reason=None,
        model=model,
        metadata={"feature_names": list(FEATURE_NAMES), "production_ready": True},
        model_id="stub_prod",
        model_sha256="sha-stub",
        active_version="stub-v1",
        is_experimental=False,
    )


@pytest.mark.parametrize(
    ("probability", "expected"),
    [
        (0.96, "HIGH RISK"),
        (0.90, "HIGH RISK"),
        (0.8999, "MODERATE"),
        (0.65, "MODERATE"),
        (0.25, "MODERATE"),
        (0.1001, "MODERATE"),
        (0.10, "LOW RISK"),
        (0.04, "LOW RISK"),
        (0.0, "LOW RISK"),
        (1.0, "HIGH RISK"),
    ],
)
def test_classify_ml_probability_exact_thresholds(probability: float, expected: str) -> None:
    assert ML_HIGH_RISK_THRESHOLD == 0.90
    assert ML_LOW_RISK_THRESHOLD == 0.10
    assert classify_ml_probability(probability) == expected


@pytest.mark.parametrize(
    "bad_prob",
    [None, float("nan"), float("inf"), float("-inf"), -0.01, 1.01, True, False, "0.5"],
)
def test_classify_ml_probability_invalid_values_return_unverified(bad_prob: Any) -> None:
    assert classify_ml_probability(bad_prob) == "UNVERIFIED"


def test_score_url_features_uses_phishing_class_one_orientation_and_rejects_invalid() -> None:
    feats = extract_url_features("https://example.org/docs")
    meta = {"feature_names": list(FEATURE_NAMES)}

    # Standard order [0, 1]: index 1 is phishing (0.96).
    assert score_url_features(feats, _StubModel([0.04, 0.96], [0, 1]), meta) == pytest.approx(0.96)
    # Reversed order [1, 0]: index 0 is phishing (0.96), NOT 0.04!
    assert score_url_features(feats, _StubModel([0.96, 0.04], [1, 0]), meta) == pytest.approx(0.96)
    # Missing class 1 rejected.
    with pytest.raises(ValueError, match="positive class 1"):
        score_url_features(feats, _StubModel([1.0], [0]), meta)

    for bad in (float("nan"), float("inf"), float("-inf"), -0.05, 1.05, True, "0.7"):
        with pytest.raises(ValueError, match="Invalid"):
            score_url_features(feats, _StubModel([0.0, bad], [0, 1]), meta)


@pytest.mark.parametrize(
    ("phish_prob", "expected_pct", "expected_display"),
    [
        (0.96, 96.0, "HIGH RISK"),
        (0.90, 90.0, "HIGH RISK"),
        (0.65, 65.0, "MODERATE"),
        (0.25, 25.0, "MODERATE"),
        (0.10, 10.0, "LOW RISK"),
        (0.04, 4.0, "LOW RISK"),
    ],
)
def test_evaluate_url_maps_probability_examples_end_to_end(
    tmp_path: Path,
    phish_prob: float,
    expected_pct: float,
    expected_display: str,
) -> None:
    db = DetectionDatabase(tmp_path / "map.db")
    try:
        res = evaluate_url(
            validate_and_normalize_url("https://example.org/"),
            db=db,
            reputation_provider=NotConfiguredReputationProvider(),
            model_state=_prod_state(_StubModel([1.0 - phish_prob, phish_prob])),
            settings=Settings(database_path=tmp_path / "map.db"),
        )
    finally:
        db.close()

    assert res["display_verdict"] == expected_display
    assert res["ml_assessment"]["ml_verdict"] == expected_display
    assert res["ml_assessment"]["phishing_probability"] == pytest.approx(phish_prob)
    assert res["ml_assessment"]["phishing_probability_percent"] == pytest.approx(expected_pct)
    assert res["ml_assessment"]["probability_orientation"] == "phishing_class_1"
    assert res["ml_assessment"]["invalid_probability"] is False
    assert res["override_applied"] is False


def test_critical_rule_and_authoritative_overrides_beat_low_risk_ml(tmp_path: Path) -> None:
    db = DetectionDatabase(tmp_path / "ovr.db")
    settings = Settings(database_path=tmp_path / "ovr.db")
    low_model = _prod_state(_StubModel([0.96, 0.04]))
    try:
        # Critical lexical rule (IP literal host) overrides ML 4% LOW RISK even if TI is clean!
        ip_res = evaluate_url(
            validate_and_normalize_url("http://192.0.2.5/login"),
            db=db,
            reputation_provider=_StubReputation("clean"),
            model_state=low_model,
            settings=settings,
        )
        assert ip_res["ml_assessment"]["ml_verdict"] == "LOW RISK"
        assert ip_res["display_verdict"] == "MODERATE"
        assert ip_res["override_applied"] is True
        assert ip_res["verdict_source_category"] == "ml_and_rules"

        # Confirmed malicious threat intel overrides ML 4% LOW RISK -> HIGH RISK.
        ti_res = evaluate_url(
            validate_and_normalize_url("https://trusted.example/"),
            db=db,
            reputation_provider=_StubReputation("malicious", threat_type="PHISHING"),
            model_state=low_model,
            settings=settings,
        )
        assert ti_res["display_verdict"] == "HIGH RISK"
        assert ti_res["override_applied"] is True
        assert ti_res["verdict_source_category"] == "ml_and_rules"

        # Explicit blocklist overrides ML 4% LOW RISK -> HIGH RISK.
        db.add_list_entry("blocklist", "domain", "blocked.example", "manual block", "admin")
        bl_res = evaluate_url(
            validate_and_normalize_url("https://blocked.example/"),
            db=db,
            reputation_provider=NotConfiguredReputationProvider(),
            model_state=low_model,
            settings=settings,
        )
        assert bl_res["display_verdict"] == "HIGH RISK"
        assert bl_res["override_applied"] is True
    finally:
        db.close()


def test_missing_model_and_invalid_probability_return_unverified(tmp_path: Path) -> None:
    db = DetectionDatabase(tmp_path / "unv.db")
    settings = Settings(database_path=tmp_path / "unv.db")
    try:
        unavail_state = ProductionModelState(
            available=False, status="model_unavailable", reason="No approved model."
        )
        r_missing = evaluate_url(
            validate_and_normalize_url("https://example.org/"),
            db=db,
            reputation_provider=NotConfiguredReputationProvider(),
            model_state=unavail_state,
            settings=settings,
        )
        assert r_missing["display_verdict"] == "UNVERIFIED"
        assert r_missing["ml_assessment"]["ml_verdict"] == "UNVERIFIED"
        assert r_missing["ml_assessment"]["phishing_probability_percent"] is None
        assert r_missing["verdict_source_category"] == "unavailable"

        for bad_prob in (float("nan"), float("inf"), float("-inf"), -0.2, 1.5):
            r_bad = evaluate_url(
                validate_and_normalize_url("https://example.org/"),
                db=db,
                reputation_provider=NotConfiguredReputationProvider(),
                model_state=_prod_state(_StubModel([0.0, bad_prob])),
                settings=settings,
            )
            assert r_bad["display_verdict"] == "UNVERIFIED"
            assert r_bad["ml_assessment"]["invalid_probability"] is True
            assert r_bad["ml_assessment"]["ml_verdict"] == "UNVERIFIED"
            assert r_bad["ml_assessment"]["phishing_probability"] is None
            assert any(ev["code"] == "invalid_ml_probability" for ev in r_bad["evidence"])
    finally:
        db.close()


def test_critical_rule_and_authoritative_overrides_beat_experimental_low_risk_ml(
    tmp_path: Path,
) -> None:
    db = DetectionDatabase(tmp_path / "exp_ovr.db")
    settings = Settings(database_path=tmp_path / "exp_ovr.db")
    exp_low_model = ProductionModelState(
        available=True,
        status="experimental_ready",
        reason="experimental",
        model=_StubModel([0.993, 0.007]),
        metadata={"feature_names": list(FEATURE_NAMES), "production_ready": False},
        model_id="exp_stub",
        model_sha256="sha-exp",
        active_version="exp-v1",
        is_experimental=True,
    )
    try:
        # Critical lexical rule (IP literal host) overrides experimental 0.7% LOW RISK -> MODERATE.
        ip_res = evaluate_url(
            validate_and_normalize_url("http://192.0.2.5/login"),
            db=db,
            reputation_provider=_StubReputation("clean"),
            model_state=exp_low_model,
            settings=settings,
        )
        assert ip_res["ml_assessment"]["ml_verdict"] == "LOW RISK"
        assert ip_res["ml_assessment"]["phishing_probability_percent"] == pytest.approx(0.7)
        assert ip_res["ml_assessment"]["is_experimental"] is True
        assert ip_res["display_verdict"] == "MODERATE"
        assert ip_res["override_applied"] is True
        assert ip_res["verdict_source_category"] == "ml_and_rules"

        # Confirmed malicious threat intel overrides experimental 0.7% LOW RISK -> HIGH RISK.
        ti_res = evaluate_url(
            validate_and_normalize_url("https://trusted.example/"),
            db=db,
            reputation_provider=_StubReputation("malicious", threat_type="PHISHING"),
            model_state=exp_low_model,
            settings=settings,
        )
        assert ti_res["display_verdict"] == "HIGH RISK"
        assert ti_res["override_applied"] is True
    finally:
        db.close()


def test_real_experimental_model_preserves_status_and_maps_actual_probability(
    tmp_path: Path,
) -> None:
    if not (EXPERIMENTS_DIR / "exp_a_full_18" / MODEL_FILENAME).is_file():
        pytest.skip("exp_a_full_18 artifact not present")
    exp_state = try_load_experimental_model(EXPERIMENTS_DIR, "exp_a_full_18")
    assert exp_state.available is True
    assert exp_state.is_experimental is True

    db = DetectionDatabase(tmp_path / "exp_map.db")
    settings = Settings(database_path=tmp_path / "exp_map.db")
    try:
        # Real URL with 100.0% experimental phishing probability:
        # ML band is HIGH RISK, overall security assessment stays UNVERIFIED / CAUTION.
        res_doc = evaluate_url(
            validate_and_normalize_url("https://docs.python.org/3/library/urllib.parse.html"),
            db=db,
            reputation_provider=NotConfiguredReputationProvider(),
            model_state=exp_state,
            settings=settings,
        )
        assert res_doc["verdict"] == "uncertain"
        assert res_doc["recommended_action"] == "caution"
        assert res_doc["decision_source"] == "policy_fallback"
        assert res_doc["display_verdict"] == "UNVERIFIED"
        assert res_doc["override_applied"] is False
        assert res_doc["ml_assessment"]["is_experimental"] is True
        assert res_doc["ml_assessment"]["production_ready"] is False
        assert res_doc["ml_assessment"]["probability_orientation"] == "phishing_class_1"
        assert res_doc["ml_assessment"]["phishing_probability_percent"] == pytest.approx(100.0)
        assert res_doc["ml_assessment"]["ml_verdict"] == "HIGH RISK"

        # Real URL with ~0.7% experimental phishing probability:
        # ML band is LOW RISK, overall security assessment stays UNVERIFIED / CAUTION.
        res_wiki = evaluate_url(
            validate_and_normalize_url("https://www.wikipedia.org/"),
            db=db,
            reputation_provider=NotConfiguredReputationProvider(),
            model_state=exp_state,
            settings=settings,
        )
        assert res_wiki["verdict"] == "uncertain"
        assert res_wiki["recommended_action"] == "caution"
        assert res_wiki["decision_source"] == "policy_fallback"
        assert res_wiki["display_verdict"] == "UNVERIFIED"
        assert res_wiki["override_applied"] is False
        assert res_wiki["ml_assessment"]["is_experimental"] is True
        assert res_wiki["ml_assessment"]["production_ready"] is False
        assert res_wiki["ml_assessment"]["probability_orientation"] == "phishing_class_1"
        assert res_wiki["ml_assessment"]["phishing_probability_percent"] == pytest.approx(0.7)
        assert res_wiki["ml_assessment"]["ml_verdict"] == "LOW RISK"
    finally:
        db.close()
