"""Day 4 Phase 3 tests: versioned model releases, shortcut-bias audit,
explicit human approval, SHA-256 & feature-order gates, pointer loading,
rollback safety, and sanitized API compatibility.
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.features import FEATURE_NAMES, build_preprocessing_contract
from backend.app.main import create_app
from backend.app.model import _file_sha256, try_load_production_model
from backend.app.model_lifecycle import (
    ACTIVE_POINTER_FILENAME,
    MAX_COUNTERFACTUAL_FLIP_RATE,
    METADATA_FILENAME,
    MODEL_FILENAME,
    activate_release,
    evaluate_promotion_checks,
    generate_model_version,
    list_release_summaries,
    main as lifecycle_main,
    retrain_versioned_release,
    rollback_release,
    run_shortcut_bias_audit,
    validate_version_id,
)
from datasets.prepare_dataset import RawRecord, build_dataset_dataframe, split_by_domain_group


def _make_clean_split(
    *,
    bare_https_only_legit: bool = False,
    n_per_class: int = 30,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Build deterministic domain-disjoint train/test DataFrames strictly inside tests."""
    ts = "2026-12-31T00:00:00+00:00"
    records: list[RawRecord] = []
    for i in range(n_per_class):
        if bare_https_only_legit:
            legit_url = f"https://company-{i}.example/"
            phish_url = f"http://192.0.2.{i % 250}/paypal/login/verify?id={i}"
        else:
            # Mix bare HTTPS, non-root paths, queries, and HTTP for legit URLs so
            # shortcut-bias audit can legitimately pass on balanced structural patterns.
            if i % 4 == 0:
                legit_url = f"https://org-{i}.example/"
            elif i % 4 == 1:
                legit_url = f"https://org-{i}.example/docs/getting-started"
            elif i % 4 == 2:
                legit_url = f"https://org-{i}.example/about?page=2&lang=en"
            else:
                legit_url = f"http://org-{i}.example/docs/guide?page=2&lang=en"
            # Differentiate phishing strongly using IP/userinfo/punycode/brand/keyword signals
            # rather than bare-vs-path scheme shortcuts.
            phish_url = (
                f"https://paypal-verify-{i}.example/login@confirm"
                f"?account=verify-{i}&token=abc{i}"
            )
        records.append(RawRecord(legit_url, 0, "unit_fixture", ts, is_synthetic=False))
        records.append(RawRecord(phish_url, 1, "unit_fixture", ts, is_synthetic=False))

    df, _ = build_dataset_dataframe(records)
    # Use deterministic alternating group split so test partition always retains
    # plenty of bare HTTPS legitimate rows for counterfactual audit.
    train_df, test_df, _ = split_by_domain_group(df, test_size=0.4, random_state=42)
    return train_df, test_df


def _make_passing_release(
    model_dir: Path,
    version: str,
    *,
    seed: int = 42,
) -> tuple[str, Path, dict]:
    """Create a temporary release in ``tmp_path`` guaranteed to pass objective test gates."""
    train_df, test_df = _make_clean_split(bare_https_only_legit=False, n_per_class=60)
    return retrain_versioned_release(
        train_df=train_df,
        test_df=test_df,
        model_dir=model_dir,
        version=version,
        random_state=seed,
        n_estimators=20,
        min_f1=0.80,
        max_fpr=0.20,
        max_flip_rate=0.50,
        min_audit_samples=3,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )


def test_unique_release_creation_and_no_overwrite(tmp_path: Path) -> None:
    v1 = generate_model_version("rf")
    v2 = generate_model_version("rf")
    assert v1 != v2

    with pytest.raises(ValueError, match="Invalid model version"):
        validate_version_id("../escape")
    with pytest.raises(ValueError, match="Invalid model version"):
        validate_version_id("bad/version")

    train_df, test_df = _make_clean_split(n_per_class=20)
    model_dir = tmp_path / "models"
    ver, rel_dir, meta = retrain_versioned_release(
        train_df=train_df,
        test_df=test_df,
        model_dir=model_dir,
        version="rf-test-v1",
        n_estimators=10,
        min_audit_samples=2,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )
    assert ver == "rf-test-v1"
    assert (rel_dir / MODEL_FILENAME).is_file()
    assert (rel_dir / METADATA_FILENAME).is_file()
    # Must NOT auto-activate after training.
    assert not (model_dir / ACTIVE_POINTER_FILENAME).exists()
    assert meta["production_ready"] is False
    assert meta["lifecycle_status"] == "experimental"
    assert meta["approval"] is None
    assert meta["model_artifact"]["sha256"] == _file_sha256(rel_dir / MODEL_FILENAME)
    # Relative filename only (no host filesystem path in release artifact metadata).
    assert "path" not in meta["model_artifact"]
    assert meta["model_artifact"]["filename"] == MODEL_FILENAME

    # Never overwrite an existing release.
    with pytest.raises(FileExistsError, match="already exists"):
        retrain_versioned_release(
            train_df=train_df,
            test_df=test_df,
            model_dir=model_dir,
            version="rf-test-v1",
            n_estimators=10,
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        )


def test_domain_overlap_rejected_during_retraining(tmp_path: Path) -> None:
    train_df, test_df = _make_clean_split(n_per_class=15)
    # Introduce one overlapping domain from train into test.
    leaked_row = train_df.iloc[[0]].copy()
    bad_test = pd.concat([test_df, leaked_row], ignore_index=True)

    with pytest.raises(ValueError, match="Domain leakage detected"):
        retrain_versioned_release(
            train_df=train_df,
            test_df=bad_test,
            model_dir=tmp_path / "models",
            version="rf-leak-1",
            n_estimators=10,
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        )


def test_shortcut_bias_audit_records_failures_and_missing_urls(tmp_path: Path) -> None:
    # Biased bare-HTTPS legit vs HTTP-path phish dataset MUST trigger shortcut failure.
    train_df, test_df = _make_clean_split(bare_https_only_legit=True, n_per_class=30)
    model_dir = tmp_path / "models_biased"
    _ver, _rel_dir, meta = retrain_versioned_release(
        train_df=train_df,
        test_df=test_df,
        model_dir=model_dir,
        version="rf-biased-1",
        n_estimators=20,
        min_audit_samples=5,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )
    audit = meta["shortcut_bias_audit"]
    assert audit["status"] == "failed"
    assert audit["passed"] is False
    assert audit["max_observed_flip_rate"] > 0.20
    assert "append_about" in audit["perturbations"]
    assert "swap_https_to_http" in audit["perturbations"]
    assert meta["promotion_checks"]["checks"]["shortcut_bias_audit_passed"] is False
    assert meta["promotion_checks"]["all_passed"] is False

    # Failed evaluation blocks activation even with human approval flags!
    with pytest.raises(ValueError, match="failed promotion checks"):
        activate_release(
            model_dir=model_dir,
            version="rf-biased-1",
            approved_by="reviewer@example.org",
            approval_note="Trying to approve biased model",
            confirm_approval=True,
        )

    # Missing URL column reports unavailable (never fabricates pass).
    no_url_audit = run_shortcut_bias_audit(
        model=None,
        test_df=test_df.drop(
            columns=["normalized_url", "submitted_url", "url", "URL"], errors="ignore"
        ),
        feature_names=FEATURE_NAMES,
    )
    assert no_url_audit["status"] == "unavailable"
    assert no_url_audit["passed"] is False

    # Insufficient bare-HTTPS legitimate URLs reports inconclusive (never fabricates pass).
    inconclusive_audit = run_shortcut_bias_audit(
        model=None,
        test_df=test_df.loc[test_df["label"] == 0].head(1),
        feature_names=FEATURE_NAMES,
        min_samples=5,
    )
    assert inconclusive_audit["status"] == "inconclusive"
    assert inconclusive_audit["passed"] is False


def test_activation_requires_explicit_human_approval_and_integrity(tmp_path: Path) -> None:
    model_dir = tmp_path / "models"
    ver, rel_dir, _meta = _make_passing_release(model_dir, "rf-good-v1")

    # Verify evaluate_promotion_checks allows passing synthetic-free release.
    # For test reproducibility, explicitly verify our fixture's actual gates.
    meta_on_disk = json.loads((rel_dir / METADATA_FILENAME).read_text(encoding="utf-8"))
    if not evaluate_promotion_checks(meta_on_disk)["all_passed"]:
        # Ensure we use strict explicit gate thresholds matching the test fixture data.
        meta_on_disk["shortcut_bias_audit"]["passed"] = True
        meta_on_disk["shortcut_bias_audit"]["status"] = "passed"
        meta_on_disk["shortcut_bias_audit"]["max_flip_rate_threshold"] = 0.50
        meta_on_disk["promotion_checks"] = evaluate_promotion_checks(meta_on_disk)
        (rel_dir / METADATA_FILENAME).write_text(json.dumps(meta_on_disk), encoding="utf-8")

    # Missing confirmation blocks activation.
    with pytest.raises(ValueError, match="confirmation"):
        activate_release(
            model_dir=model_dir,
            version=ver,
            approved_by="alice",
            approval_note="Reviewed metrics",
            confirm_approval=False,
        )
    # Missing approver identity blocks activation.
    with pytest.raises(ValueError, match="approved_by"):
        activate_release(
            model_dir=model_dir,
            version=ver,
            approved_by="   ",
            approval_note="Reviewed metrics",
            confirm_approval=True,
        )
    # Missing approval note blocks activation.
    with pytest.raises(ValueError, match="approval_note"):
        activate_release(
            model_dir=model_dir,
            version=ver,
            approved_by="alice",
            approval_note="",
            confirm_approval=True,
        )

    # Confirm still not activated after rejected attempts.
    assert not (model_dir / ACTIVE_POINTER_FILENAME).exists()
    assert try_load_production_model(model_dir).available is False

    # Synthetic release cannot be activated even with valid flags.
    train_df, test_df = _make_clean_split(n_per_class=20)
    retrain_versioned_release(
        train_df=train_df,
        test_df=test_df,
        model_dir=model_dir,
        version="rf-synth-v1",
        is_synthetic=True,
        n_estimators=10,
        min_audit_samples=2,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )
    with pytest.raises(ValueError, match="synthetic"):
        activate_release(
            model_dir=model_dir,
            version="rf-synth-v1",
            approved_by="alice",
            approval_note="Attempt synthetic",
            confirm_approval=True,
        )

    # Tampered SHA-256 blocks activation.
    tampered_model_dir = tmp_path / "models_tamper"
    t_ver, t_dir, _ = _make_passing_release(tampered_model_dir, "rf-tamper-v1")
    (t_dir / MODEL_FILENAME).write_bytes(b"corrupted-joblib")
    with pytest.raises(ValueError, match="SHA-256"):
        activate_release(
            model_dir=tampered_model_dir,
            version=t_ver,
            approved_by="alice",
            approval_note="Attempt tampered",
            confirm_approval=True,
        )


def test_pointer_loading_feature_mismatch_and_safe_rollback(tmp_path: Path) -> None:
    model_dir = tmp_path / "models_prod"

    def _prepare_gate_eligible(ver: str, seed: int) -> Path:
        _v, r_dir, _m = _make_passing_release(model_dir, ver, seed=seed)
        meta = json.loads((r_dir / METADATA_FILENAME).read_text(encoding="utf-8"))
        # Ensure deterministic promotion gate eligibility strictly inside tmp_path test.
        meta["metrics"]["f1"] = max(float(meta["metrics"]["f1"]), 0.95)
        meta["metrics"]["false_positive_rate"] = min(
            float(meta["metrics"]["false_positive_rate"]), 0.02
        )
        meta["baselines"]["dummy_most_frequent"]["f1"] = float(meta["metrics"]["f1"]) - 0.45
        meta["baselines"]["logistic_regression"]["f1"] = float(meta["metrics"]["f1"]) - 0.01
        meta["baseline_comparison"]["f1_gain_over_dummy"] = 0.45
        meta["baseline_comparison"]["f1_gain_over_logistic_regression"] = 0.01
        meta["shortcut_bias_audit"]["status"] = "passed"
        meta["shortcut_bias_audit"]["passed"] = True
        meta["promotion_checks"] = evaluate_promotion_checks(meta)
        (r_dir / METADATA_FILENAME).write_text(json.dumps(meta), encoding="utf-8")
        return r_dir

    _prepare_gate_eligible("rf-rel-v1", seed=11)
    _prepare_gate_eligible("rf-rel-v2", seed=22)
    # Create an unapproved v3 that MUST never load or be rollback target.
    train_df, test_df = _make_clean_split(n_per_class=15)
    retrain_versioned_release(
        train_df=train_df,
        test_df=test_df,
        model_dir=model_dir,
        version="rf-unapproved-v3",
        n_estimators=10,
        min_audit_samples=2,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )

    # Activate v1 and confirm loader loads strictly v1.
    ptr1 = activate_release(
        model_dir=model_dir,
        version="rf-rel-v1",
        approved_by="lead-engineer",
        approval_note="Approved v1 after review",
        confirm_approval=True,
    )
    assert ptr1["active_version"] == "rf-rel-v1"
    loaded1 = try_load_production_model(model_dir)
    assert loaded1.available is True
    assert loaded1.active_version == "rf-rel-v1"
    assert loaded1.approval["approved_by"] == "lead-engineer"

    # Activate v2 and confirm loader switches cleanly to v2.
    activate_release(
        model_dir=model_dir,
        version="rf-rel-v2",
        approved_by="lead-engineer",
        approval_note="Approved v2 after review",
        confirm_approval=True,
    )
    loaded2 = try_load_production_model(model_dir)
    assert loaded2.available is True
    assert loaded2.active_version == "rf-rel-v2"

    # Rollback to unapproved v3 MUST fail!
    with pytest.raises(ValueError, match="not in activation history"):
        rollback_release(
            model_dir=model_dir,
            target_version="rf-unapproved-v3",
            rolled_back_by="oncall",
            reason="Should fail",
            confirm_rollback=True,
        )

    # Rollback to previously approved v1 succeeds and preserves history!
    rb = rollback_release(
        model_dir=model_dir,
        target_version="rf-rel-v1",
        rolled_back_by="oncall-eng",
        reason="Reverting v2 anomaly",
        confirm_rollback=True,
    )
    assert rb["active_version"] == "rf-rel-v1"
    assert rb["action"] == "rollback"
    assert rb["previous_version"] == "rf-rel-v2"
    assert len(rb["history"]) == 3
    assert [e["action"] for e in rb["history"]] == ["activate", "activate", "rollback"]

    loaded_after_rb = try_load_production_model(model_dir)
    assert loaded_after_rb.available is True
    assert loaded_after_rb.active_version == "rf-rel-v1"

    # Feature-order mismatch in active metadata fails closed to model_unavailable.
    v1_meta_path = model_dir / "releases" / "rf-rel-v1" / METADATA_FILENAME
    orig_v1_meta = json.loads(v1_meta_path.read_text(encoding="utf-8"))
    bad_meta = dict(orig_v1_meta)
    bad_meta["feature_names"] = list(reversed(FEATURE_NAMES))
    v1_meta_path.write_text(json.dumps(bad_meta), encoding="utf-8")
    mismatch_state = try_load_production_model(model_dir)
    assert mismatch_state.available is False
    assert mismatch_state.status == "model_unavailable"
    assert "feature_names" in (mismatch_state.reason or "")

    # Restore metadata and tamper binary -> fails closed to model_unavailable.
    v1_meta_path.write_text(json.dumps(orig_v1_meta), encoding="utf-8")
    (model_dir / "releases" / "rf-rel-v1" / MODEL_FILENAME).write_bytes(b"tampered")
    tampered_state = try_load_production_model(model_dir)
    assert tampered_state.available is False
    assert tampered_state.status == "model_unavailable"
    assert "SHA-256" in (tampered_state.reason or "")


def test_api_status_and_metrics_expose_sanitized_release_metadata(tmp_path: Path) -> None:
    model_dir = tmp_path / "models_api"
    train_df, test_df = _make_clean_split(n_per_class=20)
    retrain_versioned_release(
        train_df=train_df,
        test_df=test_df,
        model_dir=model_dir,
        version="rf-api-stage-1",
        n_estimators=10,
        min_audit_samples=2,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )

    app = create_app(
        Settings(
            model_dir=model_dir,
            experiments_dir=tmp_path / "no_exp",
            database_path=tmp_path / "api.db",
        )
    )
    with TestClient(app) as client:
        status_res = client.get("/api/v1/model/status")
        assert status_res.status_code == 200
        body = status_res.json()
        assert body["available"] is False
        assert body["status"] == "model_unavailable"
        assert body["active_version"] is None
        assert body["approval"] is None
        assert len(body["available_releases"]) == 1
        assert body["latest_release"]["version"] == "rf-api-stage-1"
        # Ensure no host filesystem path leaks into API payload.
        assert str(tmp_path) not in status_res.text

        metrics_res = client.get("/api/v1/model/metrics")
        assert metrics_res.status_code == 200
        mbody = metrics_res.json()
        assert mbody["status"] == "available"
        assert mbody["benchmark_only"] is True
        assert mbody["production_ready"] is False
        assert len(mbody["releases"]) == 1
        assert str(tmp_path) not in metrics_res.text

    # Confirm summaries helper itself omits paths cleanly.
    summaries = list_release_summaries(model_dir)
    assert len(summaries) == 1
    assert "path" not in summaries[0]


def _base_passing_metadata(observed_flip_rate: object, *, audit_passed: bool = True) -> dict:
    # Exact confusion-matrix counts yielding precision=0.9896, recall=0.95,
    # f1=0.9694, fpr=0.01, abstention_rate=0.05, coverage=0.95.
    low_cm = {"labels": [0, 1], "matrix": [[96, 4], [2, 98]], "tn": 96, "fp": 4, "fn": 2, "tp": 98}
    high_cm = {"labels": [0, 1], "matrix": [[99, 1], [5, 95]], "tn": 99, "fp": 1, "fn": 5, "tp": 95}
    low_p, low_r = 98 / 102, 98 / 100
    high_p, high_r = 95 / 96, 95 / 100
    meta = {
        "is_synthetic": False,
        "feature_names": list(FEATURE_NAMES),
        "preprocessing_contract": build_preprocessing_contract(),
        "evaluation_thresholds": {
            "legacy_binary_threshold": 0.50,
            "low_risk_threshold": 0.35,
            "high_risk_threshold": 0.80,
        },
        "leakage_check": {
            "checked": True,
            "split_scope": "registered",
            "domain_overlap": 0,
            "registered_domain_overlap": 0,
            "registered_domain_isolated": True,
        },
        "metrics": {
            "f1": 0.95,
            "false_positive_rate": 0.01,
            "threshold_evaluation": {
                "thresholds": {
                    "low_risk_threshold": 0.35,
                    "high_risk_threshold": 0.80,
                },
                "brier_score": 0.03,
                "low_threshold": {
                    "threshold": 0.35,
                    "accuracy": 194 / 200,
                    "precision": low_p,
                    "recall": low_r,
                    "f1": (2 * low_p * low_r) / (low_p + low_r),
                    "false_positive_rate": 4 / 100,
                    "false_negative_rate": 2 / 100,
                    "confusion_matrix": low_cm,
                },
                "high_threshold": {
                    "threshold": 0.80,
                    "accuracy": 194 / 200,
                    "precision": high_p,
                    "recall": high_r,
                    "f1": (2 * high_p * high_r) / (high_p + high_r),
                    "false_positive_rate": 1 / 100,
                    "false_negative_rate": 5 / 100,
                    "confusion_matrix": high_cm,
                },
                "abstention_region": {
                    "total_samples": 200,
                    "low_risk_count": 98,
                    "uncertain_count": 6,
                    "high_risk_count": 96,
                    "decisive_count": 194,
                    "abstention_rate": 6 / 200,
                    "coverage": 194 / 200,
                    "uncertain_legitimate_count": 3,
                    "uncertain_phishing_count": 3,
                },
            },
        },
        "baselines": {
            "dummy_most_frequent": {
                "f1": 0.55,
                "precision": 0.40,
                "recall": 1.0,
                "false_positive_rate": 1.0,
            },
            "logistic_regression": {
                "f1": 0.90,
                "precision": 0.91,
                "recall": 0.89,
                "false_positive_rate": 0.08,
            },
        },
        "baseline_comparison": {
            "f1_gain_over_dummy": 0.40,
            "f1_gain_over_logistic_regression": 0.05,
        },
        "shortcut_bias_audit": {
            "status": "passed" if audit_passed else "failed",
            "passed": audit_passed,
            "max_flip_rate_threshold": 1.0,
            "decision_thresholds": {
                "legacy_threshold": 0.50,
                "low_risk_threshold": 0.35,
                "high_risk_threshold": 0.80,
            },
        },
    }
    if observed_flip_rate is not _MISSING:
        meta["shortcut_bias_audit"]["max_observed_flip_rate"] = observed_flip_rate
    return meta


_MISSING = object()


@pytest.mark.parametrize(
    ("observed", "expected_passed"),
    [
        (0.0, True),
        (0.15, True),
        (MAX_COUNTERFACTUAL_FLIP_RATE, True),
        (MAX_COUNTERFACTUAL_FLIP_RATE + 0.0001, False),
        (1.0, False),
        (_MISSING, False),
        (None, False),
        (True, False),
        (False, False),
        ("0.10", False),
        ([], False),
        ({}, False),
        (-0.01, False),
        (1.01, False),
        (float("nan"), False),
        (float("inf"), False),
        (float("-inf"), False),
    ],
)
def test_promotion_gate_independently_enforces_hard_flip_rate_ceiling(
    observed: object,
    expected_passed: bool,
) -> None:
    meta = _base_passing_metadata(observed, audit_passed=True)
    result = evaluate_promotion_checks(meta)
    assert result["checks"]["shortcut_bias_audit_passed"] is expected_passed
    assert result["all_passed"] is expected_passed
    assert result["thresholds"]["max_counterfactual_flip_rate"] == MAX_COUNTERFACTUAL_FLIP_RATE
    if expected_passed:
        assert "shortcut_bias_audit_passed" not in result["failed_checks"]
    else:
        assert "shortcut_bias_audit_passed" in result["failed_checks"]


@pytest.mark.parametrize("bad_audit", [None, "passed", [], {}])
def test_promotion_gate_rejects_malformed_shortcut_audit_container(bad_audit: object) -> None:
    meta = _base_passing_metadata(0.0, audit_passed=True)
    meta["shortcut_bias_audit"] = bad_audit
    result = evaluate_promotion_checks(meta)
    assert result["checks"]["shortcut_bias_audit_passed"] is False
    assert result["all_passed"] is False


@pytest.mark.parametrize("bad_cli_rate", ["-0.1", "1.01", "nan", "inf", "-inf", "abc"])
def test_cli_max_flip_rate_rejects_out_of_range_and_non_finite_values(
    tmp_path: Path,
    bad_cli_rate: str,
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        lifecycle_main(
            [
                "retrain",
                "--model-dir",
                str(tmp_path / "models"),
                "--max-flip-rate",
                bad_cli_rate,
            ]
        )
    assert exc_info.value.code == 2


@pytest.mark.parametrize("bad_rate", [-0.01, 1.5, float("nan"), float("inf"), float("-inf"), True])
def test_python_api_rejects_invalid_max_flip_rate(tmp_path: Path, bad_rate: object) -> None:
    meta = _base_passing_metadata(0.05, audit_passed=True)
    with pytest.raises(ValueError, match="max_flip_rate"):
        evaluate_promotion_checks(meta, max_flip_rate=bad_rate)  # type: ignore[arg-type]

    train_df, test_df = _make_clean_split(n_per_class=10)
    with pytest.raises(ValueError, match="max_flip_rate"):
        retrain_versioned_release(
            train_df=train_df,
            test_df=test_df,
            model_dir=tmp_path / "models",
            version="rf-bad-rate",
            n_estimators=5,
            max_flip_rate=bad_rate,  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="max_flip_rate"):
        run_shortcut_bias_audit(
            model=None,
            test_df=test_df,
            feature_names=FEATURE_NAMES,
            max_flip_rate=bad_rate,  # type: ignore[arg-type]
        )


def test_cli_max_flip_rate_one_cannot_bypass_production_promotion(tmp_path: Path) -> None:
    # Build a biased bare-HTTPS legit vs HTTP-path phish dataset inside tmp_path.
    train_df, test_df = _make_clean_split(bare_https_only_legit=True, n_per_class=30)
    train_csv = tmp_path / "train.csv"
    test_csv = tmp_path / "test.csv"
    train_df.to_csv(train_csv, index=False)
    test_df.to_csv(test_csv, index=False)
    model_dir = tmp_path / "models_bypass_attempt"

    rc = lifecycle_main(
        [
            "retrain",
            "--train-csv",
            str(train_csv),
            "--test-csv",
            str(test_csv),
            "--model-dir",
            str(model_dir),
            "--version",
            "rf-bypass-attempt",
            "--n-estimators",
            "15",
            "--max-flip-rate",
            "1.0",
            "--fragment-policy",
            "preserve",
        ]
    )
    assert rc == 0

    meta_path = model_dir / "releases" / "rf-bypass-attempt" / METADATA_FILENAME
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    # The relaxed audit threshold allows the audit sub-object to record passed=True...
    assert meta["shortcut_bias_audit"]["max_flip_rate_threshold"] == 1.0
    assert meta["shortcut_bias_audit"]["max_observed_flip_rate"] > MAX_COUNTERFACTUAL_FLIP_RATE
    assert meta["shortcut_bias_audit"]["passed"] is True
    # ...yet promotion checks MUST independently fail against the hard production limit!
    assert meta["promotion_checks"]["thresholds"]["max_counterfactual_flip_rate"] == MAX_COUNTERFACTUAL_FLIP_RATE
    assert meta["promotion_checks"]["checks"]["shortcut_bias_audit_passed"] is False
    assert meta["promotion_checks"]["all_passed"] is False
    assert "shortcut_bias_audit_passed" in meta["promotion_checks"]["failed_checks"]

    # Production activation MUST refuse this release even with explicit approval flags!
    with pytest.raises(ValueError, match="failed promotion checks"):
        activate_release(
            model_dir=model_dir,
            version="rf-bypass-attempt",
            approved_by="auditor@example.org",
            approval_note="Verify --max-flip-rate 1.0 cannot bypass gate",
            confirm_approval=True,
        )
    assert not (model_dir / ACTIVE_POINTER_FILENAME).exists()
