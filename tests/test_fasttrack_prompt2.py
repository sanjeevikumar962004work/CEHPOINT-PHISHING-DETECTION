"""Fast-Track Prompt 2 regression tests: F-04, F-05, and F-06."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from backend.app.config import Settings
from backend.app.features import (
    FEATURE_NAMES,
    build_preprocessing_contract,
    extract_url_features,
)
from backend.app.model import (
    DEFAULT_HIGH_RISK_THRESHOLD,
    DEFAULT_LOW_RISK_THRESHOLD,
    _validate_split_dataframe,
    evaluate_scores_at_thresholds,
    train_and_evaluate,
)
from backend.app.model_lifecycle import (
    MAX_COUNTERFACTUAL_FLIP_RATE,
    evaluate_promotion_checks,
    retrain_versioned_release,
    run_shortcut_bias_audit,
)
from datasets.prepare_dataset import (
    RawRecord,
    build_dataset_with_provenance,
    split_by_domain_group,
)


def _make_valid_split(n_per_class: int = 8) -> tuple[pd.DataFrame, pd.DataFrame]:
    ts = "2027-01-01T00:00:00+00:00"
    records: list[RawRecord] = []
    for i in range(n_per_class):
        records.append(RawRecord(f"https://safe-{i}.example/docs", 0, "lg", ts, True))
        records.append(
            RawRecord(f"http://paypal-verify-{i}.test/login?id={i}", 1, "ph", ts, True)
        )
    built = build_dataset_with_provenance(records)
    train_df, test_df, _ = split_by_domain_group(
        built.dataframe, test_size=0.35, random_state=42
    )
    return train_df, test_df


# ---------------------------------------------------------------------------
# Part A — F-04: Evaluation Threshold Consistency (0.35 / 0.80 / abstention)
# ---------------------------------------------------------------------------


def test_threshold_evaluation_exact_boundaries_at_035_and_080() -> None:
    defaults = Settings()
    assert DEFAULT_LOW_RISK_THRESHOLD == defaults.low_risk_threshold == 0.35
    assert DEFAULT_HIGH_RISK_THRESHOLD == defaults.high_risk_threshold == 0.80

    # Craft exact boundary probabilities matching runtime semantics:
    # - 0.3499 -> low_risk (0)
    # - 0.35   -> uncertain (abstain; positive at low_threshold, negative at high_threshold)
    # - 0.7999 -> uncertain (abstain)
    # - 0.80   -> high_risk (1; positive at both thresholds)
    y_true = np.array([0, 1, 0, 1, 0, 1], dtype=int)
    scores = np.array([0.10, 0.3499, 0.35, 0.7999, 0.80, 0.95], dtype=float)

    ev = evaluate_scores_at_thresholds(
        y_true, scores, low_risk_threshold=0.35, high_risk_threshold=0.80
    )

    assert ev["thresholds"] == {
        "low_risk_threshold": 0.35,
        "high_risk_threshold": 0.80,
    }

    # At low_threshold=0.35: preds = [0, 0, 1, 1, 1, 1] vs [0, 1, 0, 1, 0, 1]
    # tn=1, fp=2, fn=1, tp=2
    low_cm = ev["low_threshold"]["confusion_matrix"]
    assert (low_cm["tn"], low_cm["fp"], low_cm["fn"], low_cm["tp"]) == (1, 2, 1, 2)
    assert ev["low_threshold"]["precision"] == pytest.approx(0.5)
    assert ev["low_threshold"]["recall"] == pytest.approx(2 / 3)
    assert ev["low_threshold"]["false_positive_rate"] == pytest.approx(2 / 3)

    # At high_threshold=0.80: preds = [0, 0, 0, 0, 1, 1] vs [0, 1, 0, 1, 0, 1]
    # tn=2, fp=1, fn=2, tp=1
    high_cm = ev["high_threshold"]["confusion_matrix"]
    assert (high_cm["tn"], high_cm["fp"], high_cm["fn"], high_cm["tp"]) == (2, 1, 2, 1)
    assert ev["high_threshold"]["precision"] == pytest.approx(0.5)
    assert ev["high_threshold"]["recall"] == pytest.approx(1 / 3)
    assert ev["high_threshold"]["false_positive_rate"] == pytest.approx(1 / 3)

    # Abstention region [0.35, 0.80): rows 2 (0.35, y=0) and 3 (0.7999, y=1)
    abs_reg = ev["abstention_region"]
    assert abs_reg["total_samples"] == 6
    assert abs_reg["low_risk_count"] == 2
    assert abs_reg["uncertain_count"] == 2
    assert abs_reg["high_risk_count"] == 2
    assert abs_reg["decisive_count"] == 4
    assert abs_reg["abstention_rate"] == pytest.approx(2 / 6)
    assert abs_reg["coverage"] == pytest.approx(4 / 6)
    assert abs_reg["uncertain_legitimate_count"] == 1
    assert abs_reg["uncertain_phishing_count"] == 1
    assert abs_reg["end_to_end_high_risk_caught_rate"] == pytest.approx(1 / 3)
    assert abs_reg["end_to_end_legit_flagged_high_risk_rate"] == pytest.approx(1 / 3)
    assert abs_reg["end_to_end_phish_missed_as_low_risk_rate"] == pytest.approx(1 / 3)

    # Decisive rows only: indices [0, 1, 4, 5] -> y=[0,1,0,1], pred=[0,0,1,1]
    dec = abs_reg["decisive_metrics"]
    assert dec is not None
    assert dec["sample_count"] == 4
    dcm = dec["confusion_matrix"]
    assert (dcm["tn"], dcm["fp"], dcm["fn"], dcm["tp"]) == (1, 1, 1, 1)
    assert dec["precision"] == pytest.approx(0.5)
    assert dec["recall"] == pytest.approx(0.5)

    # Brier score matches exact MSE
    expected_brier = float(np.mean((scores - y_true) ** 2))
    assert ev["brier_score"] == pytest.approx(expected_brier)


def test_threshold_evaluation_all_abstained_and_invalid_thresholds() -> None:
    y_true = np.array([0, 1, 0, 1], dtype=int)
    scores = np.array([0.35, 0.50, 0.60, 0.7999], dtype=float)
    ev = evaluate_scores_at_thresholds(y_true, scores)
    assert ev["abstention_region"]["abstention_rate"] == 1.0
    assert ev["abstention_region"]["coverage"] == 0.0
    assert ev["abstention_region"]["decisive_metrics"] is None

    for low, high in [
        (0.0, 0.80),
        (0.35, 1.0),
        (0.80, 0.35),
        (0.50, 0.50),
        (float("nan"), 0.80),
        (0.35, float("inf")),
        (True, 0.80),
    ]:
        with pytest.raises(ValueError):
            evaluate_scores_at_thresholds(
                y_true, scores, low_risk_threshold=low, high_risk_threshold=high
            )


def test_train_and_evaluate_reports_runtime_threshold_metrics() -> None:
    train_df, test_df = _make_valid_split(n_per_class=12)
    _, meta = train_and_evaluate(
        train_df,
        test_df,
        n_estimators=10,
        random_state=42,
        is_synthetic=True,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        low_risk_threshold=0.35,
        high_risk_threshold=0.80,
    )
    assert meta["evaluation_thresholds"] == {
        "legacy_binary_threshold": 0.50,
        "low_risk_threshold": 0.35,
        "high_risk_threshold": 0.80,
    }
    for block in (
        meta["metrics"],
        meta["baselines"]["dummy_most_frequent"],
        meta["baselines"]["logistic_regression"],
    ):
        assert block["decision_threshold"] == 0.50
        te = block["threshold_evaluation"]
        assert te is not None
        assert "low_threshold" in te
        assert "high_threshold" in te
        assert "abstention_region" in te
        assert 0.0 <= te["brier_score"] <= 1.0
        assert 0.0 <= te["abstention_region"]["abstention_rate"] <= 1.0


def test_shortcut_bias_audit_uses_runtime_thresholds_and_catches_sub_050_flips() -> None:
    """A model jumping from 0.20 (low_risk) to 0.40 (uncertain) must fail at 0.35."""

    class _Sub050ShiftModel:
        classes_ = [0, 1]

        def predict_proba(self, x_df: pd.DataFrame) -> np.ndarray:
            # Bare HTTPS URLs have path_length == 1 and has_https == 1 -> score 0.20.
            # Any perturbed URL (/about, /docs, query, http) -> score 0.40 (uncertain!).
            probs = []
            for row in x_df.to_dict(orient="records"):
                is_bare_https = (
                    row["has_https"] == 1
                    and row["path_length"] <= 1
                    and row["query_length"] == 0
                )
                p = 0.20 if is_bare_https else 0.40
                probs.append([1.0 - p, p])
            return np.asarray(probs, dtype=float)

    rows = [
        {"url": f"https://site-{i}.example/", "label": 0}
        for i in range(12)
    ]
    df = pd.DataFrame(rows)
    audit = run_shortcut_bias_audit(
        _Sub050ShiftModel(),
        df,
        FEATURE_NAMES,
        threshold=0.50,
        low_risk_threshold=0.35,
        high_risk_threshold=0.80,
        max_flip_rate=MAX_COUNTERFACTUAL_FLIP_RATE,
        min_samples=5,
    )
    # Legacy 0.50 and high 0.80 see 0% flips, but runtime low=0.35 sees 100% flips!
    assert audit["threshold_flip_rates"]["legacy_threshold"] == 0.0
    assert audit["threshold_flip_rates"]["high_risk_threshold"] == 0.0
    assert audit["threshold_flip_rates"]["low_risk_threshold"] == 1.0
    assert audit["max_observed_flip_rate"] == 1.0
    assert audit["passed"] is False
    assert audit["status"] == "failed"

    # Promotion gate remains strictly enforced.
    gate = evaluate_promotion_checks(
        {
            "is_synthetic": False,
            "feature_names": list(FEATURE_NAMES),
            "preprocessing_contract": build_preprocessing_contract(),
            "leakage_check": {"checked": True, "domain_overlap": 0},
            "metrics": {"f1": 0.96, "false_positive_rate": 0.01},
            "baseline_comparison": {
                "f1_gain_over_dummy": 0.4,
                "f1_gain_over_logistic_regression": 0.05,
            },
            "shortcut_bias_audit": audit,
        }
    )
    assert gate["checks"]["shortcut_bias_audit_passed"] is False
    assert gate["all_passed"] is False


def test_retrain_threads_thresholds_without_weakening_promotion(tmp_path) -> None:
    train_df, test_df = _make_valid_split(n_per_class=12)
    _ver, _rel_dir, meta = retrain_versioned_release(
        train_df=train_df,
        test_df=test_df,
        model_dir=tmp_path / "models",
        version="rf-f04-check",
        n_estimators=10,
        min_audit_samples=2,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        low_risk_threshold=0.30,
        high_risk_threshold=0.85,
    )
    assert meta["evaluation_thresholds"] == {
        "legacy_binary_threshold": 0.50,
        "low_risk_threshold": 0.30,
        "high_risk_threshold": 0.85,
    }
    assert meta["metrics"]["threshold_evaluation"]["thresholds"] == {
        "low_risk_threshold": 0.30,
        "high_risk_threshold": 0.85,
    }
    assert meta["shortcut_bias_audit"]["decision_thresholds"] == {
        "legacy_threshold": 0.50,
        "low_risk_threshold": 0.30,
        "high_risk_threshold": 0.85,
    }
    assert meta["promotion_checks"]["thresholds"]["max_counterfactual_flip_rate"] == (
        MAX_COUNTERFACTUAL_FLIP_RATE
    )


# ---------------------------------------------------------------------------
# Part B — F-05: Fragment-Variant Label Conflicts
# ---------------------------------------------------------------------------


def test_fragment_variant_label_conflicts_dropped_with_provenance() -> None:
    ts = "2027-01-01T00:00:00+00:00"
    records = [
        # 1. Exact duplicate URL with agreeing labels -> keep 1
        RawRecord("https://dup.example/page", 0, "src_a", ts, is_synthetic=True),
        RawRecord("https://DUP.EXAMPLE:443/page", 0, "src_b", ts, is_synthetic=True),
        # 2. Exact URL with conflicting labels -> drop both (exact_url)
        RawRecord("https://exact.test/login", 1, "src_p", ts, is_synthetic=True),
        RawRecord("https://exact.test/login", 0, "src_l", ts, is_synthetic=True),
        # 3. Fragment-variant conflict (no fragment vs #harmless) -> drop ALL variants
        RawRecord("https://evil.test/login", 1, "src_p", ts, is_synthetic=True),
        RawRecord("https://evil.test/login#harmless", 0, "src_l", ts, is_synthetic=True),
        # 4. Fragment-variant conflict (#a vs #b vs empty #) -> drop ALL 3 variants
        RawRecord("https://frag.test/verify#", 1, "src_p", ts, is_synthetic=True),
        RawRecord("https://frag.test/verify#a", 0, "src_l", ts, is_synthetic=True),
        RawRecord("https://frag.test/verify#b", 1, "src_p", ts, is_synthetic=True),
        # 5. Non-conflicting fragment variants (same label=0) -> both retained as-is
        RawRecord("https://docs.example/guide", 0, "src_l", ts, is_synthetic=True),
        RawRecord("https://docs.example/guide#section-2", 0, "src_l", ts, is_synthetic=True),
        # 6. Empty fragment matches bare URL with same label -> deduplicated
        RawRecord("https://bare.example/info#", 0, "src_l", ts, is_synthetic=True),
        RawRecord("https://bare.example/info", 0, "src_l", ts, is_synthetic=True),
    ]

    result = build_dataset_with_provenance(records, strip_fragment=False)
    retained_urls = set(result.dataframe["url"].tolist())
    assert retained_urls == {
        "https://dup.example/page",
        "https://docs.example/guide",
        "https://docs.example/guide#section-2",
        "https://bare.example/info",
    }
    # Conflicting URLs must never survive in any fragment variant.
    assert not any(
        u.startswith(("https://exact.test/", "https://evil.test/", "https://frag.test/"))
        for u in retained_urls
    )

    assert result.stats["dropped_duplicate"] == 2
    assert result.stats["dropped_conflicting_label"] == 7
    assert result.stats["dropped_conflicting_fragment_variant"] == 5

    # Provenance preserves original normalized URLs and explicit conflict statuses.
    prov = result.provenance_df
    evil_prov = prov.loc[prov["url"].str.startswith("https://evil.test/")]
    assert set(evil_prov["url"]) == {
        "https://evil.test/login",
        "https://evil.test/login#harmless",
    }
    assert set(evil_prov["status"]) == {"dropped_conflicting_fragment_variant"}

    frag_prov = prov.loc[prov["url"].str.startswith("https://frag.test/")]
    assert set(frag_prov["url"]) == {
        "https://frag.test/verify",
        "https://frag.test/verify#a",
        "https://frag.test/verify#b",
    }
    assert set(frag_prov["status"]) == {"dropped_conflicting_fragment_variant"}

    exact_prov = prov.loc[prov["url"] == "https://exact.test/login"]
    assert set(exact_prov["status"]) == {"dropped_conflicting_label"}

    url_conflicts = result.conflicts_report["url_level_conflicts"]
    assert url_conflicts["fragment_variant_groups_dropped"] == 2
    assert url_conflicts["fragment_variant_unique_urls_dropped"] == 5
    assert url_conflicts["fragment_variant_rows_dropped"] == 5
    assert any(
        ex["conflict_type"] == "fragment_variant"
        and ex["canonical_url"] == "https://evil.test/login"
        and ex["variant_urls"]
        == ["https://evil.test/login", "https://evil.test/login#harmless"]
        for ex in url_conflicts["examples"]
    )


def test_fragment_conflicts_with_strip_fragments_true_drop_as_exact() -> None:
    ts = "2027-01-01T00:00:00+00:00"
    records = [
        RawRecord("https://evil.test/login", 1, "src_p", ts, is_synthetic=True),
        RawRecord("https://evil.test/login#harmless", 0, "src_l", ts, is_synthetic=True),
        RawRecord("https://docs.example/guide#s1", 0, "src_l", ts, is_synthetic=True),
        RawRecord("https://docs.example/guide#s2", 0, "src_l", ts, is_synthetic=True),
    ]
    result = build_dataset_with_provenance(records, strip_fragment=True)
    assert result.dataframe["url"].tolist() == ["https://docs.example/guide"]
    assert result.stats["dropped_duplicate"] == 1
    assert result.stats["dropped_conflicting_label"] == 2
    assert result.stats["dropped_conflicting_fragment_variant"] == 0


# ---------------------------------------------------------------------------
# Part C — F-06: Non-finite Feature Validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("split_name", ["train", "test"])
@pytest.mark.parametrize(
    "bad_value,expected_match",
    [
        (float("nan"), "NaN"),
        (np.nan, "NaN"),
        (float("inf"), "non-finite"),
        (float("-inf"), "non-finite"),
        (np.inf, "non-finite"),
        (-np.inf, "non-finite"),
    ],
)
def test_validate_split_dataframe_rejects_nan_and_infinities(
    split_name: str,
    bad_value: float,
    expected_match: str,
) -> None:
    train_df, test_df = _make_valid_split(n_per_class=6)
    target = (train_df if split_name == "train" else test_df).copy()
    target["url_entropy"] = target["url_entropy"].astype(float)
    target.iloc[0, target.columns.get_loc("url_entropy")] = bad_value

    with pytest.raises(ValueError, match=expected_match) as exc_info:
        _validate_split_dataframe(target, split_name, FEATURE_NAMES)
    assert "url_entropy" in str(exc_info.value)


def test_validate_split_dataframe_accepts_large_finite_and_rejects_string_inf() -> None:
    train_df, test_df = _make_valid_split(n_per_class=6)
    # Non-feature metadata column containing NaN/inf must not interfere with validation.
    ok_df = train_df.copy()
    ok_df["url_entropy"] = ok_df["url_entropy"].astype(float)
    ok_df.iloc[0, ok_df.columns.get_loc("url_entropy")] = 0.0
    ok_df.iloc[1, ok_df.columns.get_loc("url_entropy")] = 1e308
    ok_df["extra_metadata"] = float("nan")
    x_df, y_arr = _validate_split_dataframe(ok_df, "train", FEATURE_NAMES)
    assert x_df.shape[0] == len(ok_df)
    assert y_arr.shape[0] == len(ok_df)
    assert np.isfinite(x_df.to_numpy(dtype=np.float64)).all()

    # String "inf" converted by pd.to_numeric must also be rejected without silent replacement.
    bad_str_df = test_df.copy()
    bad_str_df["url_length"] = bad_str_df["url_length"].astype(object)
    bad_str_df.iloc[0, bad_str_df.columns.get_loc("url_length")] = "inf"
    with pytest.raises(ValueError, match="non-finite") as exc_info:
        _validate_split_dataframe(bad_str_df, "test", FEATURE_NAMES)
    assert "url_length" in str(exc_info.value)

    # End-to-end train_and_evaluate rejects +inf in test split and -inf in train split.
    bad_train = train_df.copy()
    bad_train["url_entropy"] = bad_train["url_entropy"].astype(float)
    bad_train.iloc[0, bad_train.columns.get_loc("url_entropy")] = float("-inf")
    with pytest.raises(ValueError, match="url_entropy"):
        train_and_evaluate(
            bad_train,
            test_df,
            n_estimators=5,
            is_synthetic=True,
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        )

    bad_test = test_df.copy()
    bad_test["dot_count"] = bad_test["dot_count"].astype(float)
    bad_test.iloc[0, bad_test.columns.get_loc("dot_count")] = float("inf")
    with pytest.raises(ValueError, match="dot_count"):
        train_and_evaluate(
            train_df,
            bad_test,
            n_estimators=5,
            is_synthetic=True,
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        )
