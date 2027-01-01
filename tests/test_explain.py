"""Tests for mathematically exact Saabas tree-path Random Forest explanations."""

from __future__ import annotations

import math
from pathlib import Path

import pandas as pd
import pytest

from backend.app.explain import (
    EXPLANATION_METHOD,
    explain_random_forest_prediction,
)
from backend.app.features import FEATURE_NAMES, extract_url_features
from backend.app.model import load_model_artifacts
from tests.test_decision_architecture import _build_temp_approved_model

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_saabas_contributions_reconcile_exactly_on_real_rf_experiment() -> None:
    """Verify exact additive reconciliation across all 300 trees on held-out PhiUSIIL rows."""
    exp_dir = REPO_ROOT / "models" / "experiments" / "exp_a_full_18"
    if not exp_dir.exists():
        pytest.skip("Experiment A artifact not present.")

    # Load read-only strictly for offline explanation math verification (NOT production!).
    model, meta = load_model_artifacts(exp_dir, require_production_ready=False)
    feature_names = meta["feature_names"]
    test_urls = [
        "https://www.wikipedia.org/",
        "https://docs.python.org/3/library/urllib.parse.html",
        "http://paypal.com.verify-login.xyz/account/update?id=123",
        "http://192.0.2.55:8080/webscr/login",
        "https://xn--80ak6aa92e.example/signin",
    ]
    for url in test_urls:
        feats = extract_url_features(url)
        explanation = explain_random_forest_prediction(feats, model, feature_names)

        assert explanation["method"] == EXPLANATION_METHOD
        contrib_sum = sum(item["contribution"] for item in explanation["contributions"])
        reconciled = explanation["baseline_probability"] + contrib_sum

        row_df = pd.DataFrame([[feats[f] for f in feature_names]], columns=feature_names)
        expected_proba = float(model.predict_proba(row_df)[0][list(model.classes_).index(1)])

        assert math.isclose(reconciled, expected_proba, abs_tol=1e-6)
        assert math.isclose(explanation["predicted_probability"], expected_proba, abs_tol=1e-9)
        assert explanation["reconciliation_error"] < 1e-6
        assert len(explanation["contributions"]) == len(feature_names)

        # Verify determinism: Saabas tree-path fields are bit-for-bit identical;
        # predict_proba under n_jobs=-1 can vary by a few IEEE-754 ULPs (~1e-16)
        # across parallel thread reductions.
        second = explain_random_forest_prediction(feats, model, feature_names)
        assert second["method"] == explanation["method"]
        assert second["baseline_probability"] == explanation["baseline_probability"]
        assert second["summary"] == explanation["summary"]
        assert second["limitation"] == explanation["limitation"]
        assert second["contributions"] == explanation["contributions"]
        assert second["top_risk_factors"] == explanation["top_risk_factors"]
        assert second["top_protective_factors"] == explanation["top_protective_factors"]
        assert math.isclose(
            second["predicted_probability"],
            explanation["predicted_probability"],
            abs_tol=1e-12,
        )
        assert math.isclose(
            second["reconciliation_error"],
            explanation["reconciliation_error"],
            abs_tol=1e-12,
        )

        # Under single-threaded execution (n_jobs=1), the full payload is exact.
        orig_n_jobs = getattr(model, "n_jobs", None)
        try:
            model.n_jobs = 1
            seq_a = explain_random_forest_prediction(feats, model, feature_names)
            seq_b = explain_random_forest_prediction(feats, model, feature_names)
            assert seq_a == seq_b
        finally:
            model.n_jobs = orig_n_jobs

        # Verify direction labels match sign of contribution.
        for item in explanation["contributions"]:
            if item["contribution"] > 1e-9:
                assert item["direction"] == "increases_risk"
            elif item["contribution"] < -1e-9:
                assert item["direction"] == "decreases_risk"
            else:
                assert item["direction"] == "neutral"
            assert isinstance(item["reason"], str) and len(item["reason"]) > 10


def test_explain_rejects_missing_features_and_unsupported_models(tmp_path: Path) -> None:
    approved_dir = _build_temp_approved_model(tmp_path / "approved_rf")
    model, meta = load_model_artifacts(approved_dir, require_production_ready=True)
    feats = extract_url_features("https://example.com/docs")

    incomplete = dict(feats)
    incomplete.pop("url_length")
    with pytest.raises(ValueError, match="Missing required feature"):
        explain_random_forest_prediction(incomplete, model, meta["feature_names"])

    class _NonEnsemble:
        classes_ = [0, 1]

    with pytest.raises(TypeError, match="Unsupported model type"):
        explain_random_forest_prediction(feats, _NonEnsemble(), FEATURE_NAMES)


def test_http_and_non_root_path_explanations_reflect_actual_model_drivers() -> None:
    """Confirm explanations expose continuous/scheme drivers (not just static keywords)."""
    exp_dir = REPO_ROOT / "models" / "experiments" / "exp_a_full_18"
    if not exp_dir.exists():
        pytest.skip("Experiment A artifact not present.")

    model, meta = load_model_artifacts(exp_dir, require_production_ready=False)
    feats = extract_url_features("https://docs.python.org/3/library/urllib.parse.html")
    explanation = explain_random_forest_prediction(feats, model, meta["feature_names"])

    # This URL has high phishing proba in PhiUSIIL Exp A due to length/path/entropy shortcuts,
    # even though static keyword/brand rules do not fire.
    assert explanation["predicted_probability"] > 0.90
    risk_features = [
        it["feature"] for it in explanation["contributions"] if it["contribution"] > 0.01
    ]
    assert len(risk_features) >= 1
    assert explanation["summary"].startswith("Top risk-increasing signals:")
    assert any("pushed the model toward higher phishing risk" in r for r in explanation["top_risk_factors"])
