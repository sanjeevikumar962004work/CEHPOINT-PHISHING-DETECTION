"""Fast-Track Prompt 4 regression tests: F-11, F-12, F-13, and trust boundaries."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from backend.app.config import Settings
from backend.app.database import DetectionDatabase
from backend.app.decision import build_scan_cache_key
from backend.app.features import (
    FEATURE_NAMES,
    build_preprocessing_contract,
    extract_url_features,
)
from backend.app.model import (
    METADATA_FILENAME,
    MODEL_FILENAME,
    ProductionModelState,
    _dump_joblib_atomic,
    _validate_n_jobs,
    _verify_no_domain_leakage,
    read_model_metrics,
    save_model_artifacts,
    train_and_evaluate,
)
from backend.app.model_lifecycle import (
    ACTIVE_POINTER_FILENAME,
    MAX_COUNTERFACTUAL_FLIP_RATE,
    activate_release,
    evaluate_promotion_checks,
    retrain_versioned_release,
)
from backend.app.reputation import NotConfiguredReputationProvider
from backend.app.security import validate_and_normalize_url
from datasets.prepare_dataset import (
    KNOWN_PSL_PRIVATE_SUFFIX_GAPS,
    RawRecord,
    assess_psl_resolution,
    build_dataset_with_provenance,
    compute_dataset_structure_audit,
    extract_effective_domain,
    extract_registered_domain,
    split_by_domain_group,
)


def _make_split(n_per_class: int = 8) -> tuple[pd.DataFrame, pd.DataFrame]:
    ts = "2027-01-01T00:00:00+00:00"
    records: list[RawRecord] = []
    for i in range(n_per_class):
        records.append(RawRecord(f"https://safe-{i}.example/docs", 0, "lg", ts, True))
        records.append(
            RawRecord(f"http://paypal-verify-{i}.test/login?id={i}", 1, "ph", ts, True)
        )
    built = build_dataset_with_provenance(records)
    tr, te, _ = split_by_domain_group(built.dataframe, test_size=0.35, random_state=42)
    return tr, te


def _passing_meta() -> dict[str, Any]:
    low_cm = {"labels": [0, 1], "matrix": [[96, 4], [2, 98]], "tn": 96, "fp": 4, "fn": 2, "tp": 98}
    high_cm = {"labels": [0, 1], "matrix": [[99, 1], [5, 95]], "tn": 99, "fp": 1, "fn": 5, "tp": 95}
    lp, lr = 98 / 102, 98 / 100
    hp, hr = 95 / 96, 95 / 100
    return {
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
            "f1": 0.96,
            "false_positive_rate": 0.01,
            "threshold_evaluation": {
                "thresholds": {"low_risk_threshold": 0.35, "high_risk_threshold": 0.80},
                "brier_score": 0.03,
                "low_threshold": {
                    "threshold": 0.35,
                    "accuracy": 194 / 200,
                    "precision": lp,
                    "recall": lr,
                    "f1": (2 * lp * lr) / (lp + lr),
                    "false_positive_rate": 4 / 100,
                    "false_negative_rate": 2 / 100,
                    "confusion_matrix": low_cm,
                },
                "high_threshold": {
                    "threshold": 0.80,
                    "accuracy": 194 / 200,
                    "precision": hp,
                    "recall": hr,
                    "f1": (2 * hp * hr) / (hp + hr),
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
                "f1": 0.56,
                "precision": 0.40,
                "recall": 1.0,
                "false_positive_rate": 1.0,
            },
            "logistic_regression": {
                "f1": 0.91,
                "precision": 0.92,
                "recall": 0.90,
                "false_positive_rate": 0.07,
            },
        },
        "baseline_comparison": {
            "f1_gain_over_dummy": 0.40,
            "f1_gain_over_logistic_regression": 0.05,
        },
        "shortcut_bias_audit": {
            "status": "passed",
            "passed": True,
            "max_flip_rate_threshold": MAX_COUNTERFACTUAL_FLIP_RATE,
            "max_observed_flip_rate": 0.05,
            "threshold_flip_rates": {
                "legacy_threshold": 0.02,
                "low_risk_threshold": 0.05,
                "high_risk_threshold": 0.01,
            },
            "decision_thresholds": {
                "legacy_threshold": 0.50,
                "low_risk_threshold": 0.35,
                "high_risk_threshold": 0.80,
            },
        },
    }


# ---------------------------------------------------------------------------
# Part A — F-11: Split Scope & PSL Reliability
# ---------------------------------------------------------------------------


def test_f11_split_scope_compatibility_and_mismatch_rejection() -> None:
    # Missing split_scope rejected.
    m_missing = _passing_meta()
    del m_missing["leakage_check"]["split_scope"]
    r_missing = evaluate_promotion_checks(m_missing)
    assert r_missing["checks"]["split_scope_compatible"] is False
    assert r_missing["all_passed"] is False

    # Effective-scope split cannot pass production promotion.
    m_eff = _passing_meta()
    m_eff["leakage_check"]["split_scope"] = "effective"
    m_eff["leakage_check"]["registered_domain_isolated"] = False
    r_eff = evaluate_promotion_checks(m_eff)
    assert r_eff["checks"]["split_scope_compatible"] is False
    assert r_eff["all_passed"] is False

    # Dataset metadata claiming effective scope while leakage_check claims registered -> reject.
    m_mismatch = _passing_meta()
    m_mismatch["dataset_summary"] = {"split": {"group_scope": "effective"}}
    r_mismatch = evaluate_promotion_checks(m_mismatch)
    assert r_mismatch["checks"]["split_scope_compatible"] is False
    assert r_mismatch["all_passed"] is False

    # Training rejects explicit split_group_scope contradicting dataset_metadata.
    tr, te = _make_split()
    with pytest.raises(ValueError, match="Mismatched split scope"):
        train_and_evaluate(
            tr,
            te,
            dataset_metadata={"split": {"group_scope": "effective"}},
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
            split_group_scope="registered",
            n_estimators=5,
            is_synthetic=True,
        )

    # Registered vs effective scope disagreement on shared private-suffix host.
    ts = "2027-01-01T00:00:00+00:00"
    b = build_dataset_with_provenance(
        [
            RawRecord("https://tenant-a.web.app/1", 0, "lg", ts, True),
            RawRecord("https://tenant-b.web.app/2", 1, "ph", ts, True),
        ]
    )
    eff_info = _verify_no_domain_leakage(
        b.dataframe.iloc[[0]], b.dataframe.iloc[[1]], split_scope="effective"
    )
    assert eff_info["split_scope"] == "effective"
    assert eff_info["registered_domain_overlap"] == 1
    assert eff_info["registered_domain_isolated"] is False

    with pytest.raises(ValueError, match="Domain leakage"):
        _verify_no_domain_leakage(
            b.dataframe.iloc[[0]], b.dataframe.iloc[[1]], split_scope="registered"
        )


def test_f11_psl_offline_gap_detection_and_multi_label_suffixes() -> None:
    assert "weeblysite.com" in KNOWN_PSL_PRIVATE_SUFFIX_GAPS
    assert extract_registered_domain("https://sub.brand.co.uk/path") == "brand.co.uk"
    assert extract_effective_domain("https://sub.tenant.web.app/path") == "tenant.web.app"

    # Multi-tenant PSL gap host and unknown suffix flagged honestly without network fetch.
    psl = assess_psl_resolution(
        [
            "https://evil.weeblysite.com/login",
            "https://sub.wordpress.com/blog",
            "https://intranet.internalonly/page",
            "http://127.0.0.1/admin",
            "https://safe.example/home",
        ]
    )
    assert psl["psl_mode"] == "bundled_offline_snapshot"
    assert psl["network_fetch_disabled"] is True
    assert psl["known_private_suffix_gap_hits"] == {
        "weeblysite.com": 1,
        "wordpress.com": 1,
    }
    assert psl["unknown_suffix_host_count"] == 1
    assert psl["resolution_reliable"] is False

    clean_psl = assess_psl_resolution(["https://docs.python.org/3/", "https://example.co.uk/"])
    assert clean_psl["resolution_reliable"] is True


# ---------------------------------------------------------------------------
# Part B — F-12: Baseline Integrity, Atomic Writes & Determinism
# ---------------------------------------------------------------------------


def test_f12_baselines_validation_and_active_model_metrics_summary() -> None:
    # Empty baselines rejected.
    m_empty = _passing_meta()
    m_empty["baselines"] = {}
    r_empty = evaluate_promotion_checks(m_empty)
    assert r_empty["checks"]["baselines_valid"] is False
    assert r_empty["checks"]["beats_baselines"] is False
    assert r_empty["all_passed"] is False

    # Invalid / non-finite / bool baseline metric rejected.
    for bad in (float("nan"), float("inf"), True, -0.1, 1.5, "0.5"):
        m_bad = _passing_meta()
        m_bad["baselines"]["dummy_most_frequent"]["f1"] = bad
        r_bad = evaluate_promotion_checks(m_bad)
        assert r_bad["checks"]["baselines_valid"] is False
        assert r_bad["all_passed"] is False

    # Tampered baseline_comparison gain mismatch rejected.
    m_tamper = _passing_meta()
    m_tamper["baseline_comparison"]["f1_gain_over_logistic_regression"] = 0.25
    r_tamper = evaluate_promotion_checks(m_tamper)
    assert r_tamper["checks"]["baselines_valid"] is False
    assert "baseline_comparison_gain_mismatch" in r_tamper["governing_metrics"]["baseline_validation_errors"]

    # read_model_metrics() MUST populate baselines for active_model (no hardcoded {}).
    state = ProductionModelState(
        available=True,
        status="ready",
        reason=None,
        model=None,
        metadata=_passing_meta(),
        model_id="rel-1",
        model_sha256="abc",
    )
    out = read_model_metrics(state, experiments_dir=None, model_dir=None)
    assert out["active_model"] is not None
    assert set(out["active_model"]["baselines"].keys()) == {
        "dummy_most_frequent",
        "logistic_regression",
    }


def test_f12_atomic_writes_and_failure_injection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tr, te = _make_split()
    model, meta = train_and_evaluate(
        tr,
        te,
        n_estimators=5,
        n_jobs=1,
        random_state=42,
        is_synthetic=True,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )
    assert meta["hyperparameters"]["deterministic_single_thread"] is True

    # Invalid n_jobs values rejected.
    for bad_jobs in (0, -2, True, "1"):
        with pytest.raises(ValueError, match="n_jobs"):
            _validate_n_jobs(bad_jobs)

    # Atomic joblib failure leaves no partial target file or stray temp file.
    target = tmp_path / "atomic.joblib"
    def _boom_dump(*args: Any, **kwargs: Any) -> None:
        raise OSError("injected disk failure")

    monkeypatch.setattr("backend.app.model.joblib.dump", _boom_dump)
    with pytest.raises(OSError, match="injected disk failure"):
        _dump_joblib_atomic(model, target)
    assert not target.exists()
    assert list(tmp_path.glob("*.tmp")) == []

    # Undo patch and verify retrain stages cleanly (no partial release dir on failure).
    monkeypatch.undo()
    model_dir = tmp_path / "models_atomic"
    monkeypatch.setattr("backend.app.model_lifecycle._dump_joblib_atomic", _boom_dump)
    with pytest.raises(OSError, match="injected disk failure"):
        retrain_versioned_release(
            train_df=tr,
            test_df=te,
            model_dir=model_dir,
            version="rf-fail-stage",
            n_estimators=5,
            min_audit_samples=2,
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        )
    assert not (model_dir / "releases" / "rf-fail-stage").exists()

    # Failure writing active_model.json during activate_release MUST roll back metadata!
    monkeypatch.undo()
    ver, rel_dir, _ = retrain_versioned_release(
        train_df=tr,
        test_df=te,
        model_dir=model_dir,
        version="rf-rollback-test",
        n_estimators=5,
        min_audit_samples=2,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )
    meta_path = rel_dir / METADATA_FILENAME
    ready_meta = copy.deepcopy(_passing_meta())
    ready_meta["model_version"] = ver
    ready_meta["model_artifact"] = json.loads(meta_path.read_text(encoding="utf-8"))["model_artifact"]
    ready_meta["lifecycle_status"] = "experimental"
    ready_meta["production_ready"] = False
    meta_path.write_text(json.dumps(ready_meta), encoding="utf-8")

    orig_write = __import__("backend.app.model_lifecycle", fromlist=["_write_json_atomic"])._write_json_atomic

    def _fail_on_pointer(path: Path, payload: dict[str, Any]) -> None:
        if path.name == ACTIVE_POINTER_FILENAME:
            raise OSError("injected pointer swap failure")
        orig_write(path, payload)

    monkeypatch.setattr("backend.app.model_lifecycle._write_json_atomic", _fail_on_pointer)
    with pytest.raises(OSError, match="injected pointer swap failure"):
        activate_release(
            model_dir=model_dir,
            version=ver,
            approved_by="auditor",
            approval_note="Failure injection test",
            confirm_approval=True,
        )
    after_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert after_meta["production_ready"] is False
    assert after_meta["lifecycle_status"] == "experimental"
    assert not (model_dir / ACTIVE_POINTER_FILENAME).exists()


def test_f12_n_jobs_determinism_warning() -> None:
    tr, te = _make_split()
    with pytest.warns(UserWarning, match="n_jobs=-1"):
        _, meta = train_and_evaluate(
            tr,
            te,
            n_estimators=5,
            n_jobs=-1,
            random_state=42,
            is_synthetic=True,
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        )
    assert meta["hyperparameters"]["deterministic_single_thread"] is False


# ---------------------------------------------------------------------------
# Part C — F-13: Numeric Path Audit, Cache Key Isolation & Eviction
# ---------------------------------------------------------------------------


def test_f13_alpha_version_path_audit_and_raw_vs_normalized_contract() -> None:
    ts = "2027-01-01T00:00:00+00:00"
    built = build_dataset_with_provenance(
        [
            RawRecord("https://api.example/v2/users", 0, "lg", ts, True),
            RawRecord("https://api.example/v1.0/docs", 0, "lg", ts, True),
            RawRecord("https://news.example/2026/report", 0, "lg", ts, True),
            RawRecord("http://phish.test/login", 1, "ph", ts, True),
        ]
    )
    audit = compute_dataset_structure_audit(built.dataframe)
    leg_struct = audit["by_class"]["legitimate_0"]["structure"]
    # Existing purely-numeric metric stays exact; new additive metric catches /v2/ & /v1.0/.
    assert leg_struct["numeric_path_segment"] == 1
    assert leg_struct["alphanumeric_version_path_segment"] == 2

    # Equivalent normalized URLs produce identical 18 features while raw URL stays intact.
    v1 = validate_and_normalize_url("HTTPS://EXAMPLE.COM:443/a")
    v2 = validate_and_normalize_url("https://example.com/a")
    assert v1.submitted_url == "HTTPS://EXAMPLE.COM:443/a"
    assert v1.normalized_url == v2.normalized_url == "https://example.com/a"
    assert extract_url_features(v1.normalized_url) == extract_url_features(v2.normalized_url)


def test_f13_cache_key_isolates_experimental_and_bounded_eviction(tmp_path: Path) -> None:
    settings = Settings(database_path=tmp_path / "cache.db")
    provider = NotConfiguredReputationProvider()
    s_prod = ProductionModelState(
        available=True,
        status="ready",
        reason=None,
        model=None,
        metadata={"preprocessing_contract": build_preprocessing_contract(fragment_policy="preserve")},
        model_id="m",
        model_sha256="sha1",
        is_experimental=False,
    )
    s_exp = ProductionModelState(
        available=True,
        status="ready",
        reason=None,
        model=None,
        metadata={"preprocessing_contract": build_preprocessing_contract(fragment_policy="preserve")},
        model_id="m",
        model_sha256="sha1",
        is_experimental=True,
    )
    assert build_scan_cache_key("https://a.example/", s_prod, settings, provider) != (
        build_scan_cache_key("https://a.example/", s_exp, settings, provider)
    )

    # Verify bounded FIFO eviction inside SQLite scan_cache.
    db = DetectionDatabase(tmp_path / "cache.db")
    try:
        for i in range(5):
            db.put_cached_verdict(
                f"k{i}",
                normalized_url=f"https://d{i}.example/",
                hostname=f"d{i}.example",
                group_domain=f"d{i}.example",
                payload={"verdict": "uncertain"},
                ttl_seconds=300.0,
                max_entries=3,
            )
        remaining = [k for k in (f"k{i}" for i in range(5)) if db.get_cached_verdict(k) is not None]
        assert len(remaining) == 3
    finally:
        db.close()
