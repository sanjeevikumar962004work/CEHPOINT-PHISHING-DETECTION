"""Fast-Track Prompt 3 regression tests: F-04 closure, F-07, F-08, F-09, and F-10."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from backend.app.config import Settings
from backend.app.features import (
    FEATURE_NAMES,
    MAX_URL_LENGTH,
    build_preprocessing_contract,
)
from backend.app.model import (
    DEFAULT_HIGH_RISK_THRESHOLD,
    DEFAULT_LOW_RISK_THRESHOLD,
)
from backend.app.model_lifecycle import (
    MAX_COUNTERFACTUAL_FLIP_RATE,
    activate_release,
    evaluate_promotion_checks,
)
from backend.app.security import URLValidationError, validate_and_normalize_url
from datasets.prepare_dataset import (
    RawRecord,
    SourceSpec,
    _parse_label,
    apply_domain_caps,
    build_dataset_with_provenance,
    load_source,
    load_source_manifest,
    main as prepare_main,
    normalize_url,
    prepare_dataset,
    split_by_domain_group,
    split_temporal_and_domain_isolated,
)


def _valid_runtime_metadata(
    *,
    low_tn: int = 96,
    low_fp: int = 4,
    low_fn: int = 2,
    low_tp: int = 98,
    high_tn: int = 99,
    high_fp: int = 1,
    high_fn: int = 5,
    high_tp: int = 95,
    legacy_f1: float = 0.96,
    legacy_fpr: float = 0.01,
    low_thresh: float = 0.35,
    high_thresh: float = 0.80,
) -> dict[str, Any]:
    def _block(t: float, tn: int, fp: int, fn: int, tp: int) -> dict[str, Any]:
        total = tn + fp + fn + tp
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        fnr = fn / (fn + tp) if (fn + tp) else 0.0
        return {
            "threshold": t,
            "accuracy": (tn + tp) / total,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "false_positive_rate": fpr,
            "false_negative_rate": fnr,
            "confusion_matrix": {
                "labels": [0, 1],
                "matrix": [[tn, fp], [fn, tp]],
                "tn": tn,
                "fp": fp,
                "fn": fn,
                "tp": tp,
            },
        }

    total = low_tn + low_fp + low_fn + low_tp
    high_c = high_fp + high_tp
    low_pos = low_fp + low_tp
    unc_c = low_pos - high_c
    low_c = total - low_pos
    unc_l = max(0, low_fp - high_fp)
    unc_p = max(0, high_fn - low_fn)
    dec_c = low_c + high_c
    return {
        "is_synthetic": False,
        "feature_names": list(FEATURE_NAMES),
        "preprocessing_contract": build_preprocessing_contract(),
        "evaluation_thresholds": {
            "legacy_binary_threshold": 0.50,
            "low_risk_threshold": low_thresh,
            "high_risk_threshold": high_thresh,
        },
        "leakage_check": {
            "checked": True,
            "split_scope": "registered",
            "domain_overlap": 0,
            "registered_domain_overlap": 0,
            "registered_domain_isolated": True,
        },
        "metrics": {
            "f1": legacy_f1,
            "false_positive_rate": legacy_fpr,
            "threshold_evaluation": {
                "thresholds": {
                    "low_risk_threshold": low_thresh,
                    "high_risk_threshold": high_thresh,
                },
                "brier_score": 0.03,
                "low_threshold": _block(low_thresh, low_tn, low_fp, low_fn, low_tp),
                "high_threshold": _block(high_thresh, high_tn, high_fp, high_fn, high_tp),
                "abstention_region": {
                    "total_samples": total,
                    "low_risk_count": low_c,
                    "uncertain_count": unc_c,
                    "high_risk_count": high_c,
                    "decisive_count": dec_c,
                    "abstention_rate": unc_c / total,
                    "coverage": dec_c / total,
                    "uncertain_legitimate_count": unc_l,
                    "uncertain_phishing_count": unc_p,
                },
            },
        },
        "baselines": {
            "dummy_most_frequent": {
                "f1": legacy_f1 - 0.40,
                "precision": 0.40,
                "recall": 1.0,
                "false_positive_rate": 1.0,
            },
            "logistic_regression": {
                "f1": legacy_f1 - 0.05,
                "precision": 0.91,
                "recall": 0.90,
                "false_positive_rate": 0.06,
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
                "low_risk_threshold": low_thresh,
                "high_risk_threshold": high_thresh,
            },
        },
    }


# ---------------------------------------------------------------------------
# Part A — F-04: Production Threshold Gate Closure
# ---------------------------------------------------------------------------


def test_f04_legacy_050_passing_cannot_override_failing_runtime_metrics() -> None:
    # Legacy 0.50 looks stellar (f1=0.98, fpr=0.01), but high_threshold (0.80)
    # has f1=0.80 (< 0.92) and fpr=0.10 (> 0.05)!
    meta = _valid_runtime_metadata(
        high_tn=90,
        high_fp=10,
        high_fn=28,
        high_tp=72,
        low_tn=85,
        low_fp=15,
        low_fn=5,
        low_tp=95,
        legacy_f1=0.98,
        legacy_fpr=0.01,
    )
    res = evaluate_promotion_checks(meta)
    assert res["checks"]["runtime_threshold_evaluation_valid"] is True
    assert res["checks"]["meets_target_f1"] is False
    assert res["checks"]["max_fpr_ok"] is False
    assert res["all_passed"] is False
    assert "meets_target_f1" in res["failed_checks"]
    assert "max_fpr_ok" in res["failed_checks"]


def test_f04_runtime_aligned_metrics_pass_when_all_gates_pass() -> None:
    meta = _valid_runtime_metadata()
    res = evaluate_promotion_checks(meta)
    assert res["checks"]["runtime_threshold_evaluation_valid"] is True
    assert res["checks"]["meets_target_f1"] is True
    assert res["checks"]["max_fpr_ok"] is True
    assert res["checks"]["shortcut_bias_audit_passed"] is True
    assert res["all_passed"] is True
    assert res["failed_checks"] == []
    assert (
        res["governing_metrics"]["source"]
        == "metrics.threshold_evaluation.high_threshold"
    )
    assert res["governing_metrics"]["abstention_limit_policy"] == (
        "no_arbitrary_cutoff_validated_only"
    )


def test_f04_missing_or_mismatched_thresholds_fail_closed() -> None:
    base = _valid_runtime_metadata()

    # Missing evaluation_thresholds
    m1 = copy.deepcopy(base)
    del m1["evaluation_thresholds"]
    r1 = evaluate_promotion_checks(m1)
    assert r1["checks"]["runtime_threshold_evaluation_valid"] is False
    assert r1["all_passed"] is False

    # Missing threshold_evaluation
    m2 = copy.deepcopy(base)
    del m2["metrics"]["threshold_evaluation"]
    r2 = evaluate_promotion_checks(m2)
    assert r2["checks"]["runtime_threshold_evaluation_valid"] is False
    assert r2["checks"]["meets_target_f1"] is False
    assert r2["checks"]["max_fpr_ok"] is False
    assert r2["all_passed"] is False

    # Metadata thresholds (0.30 / 0.85) differ from expected runtime (0.35 / 0.80)
    m3 = _valid_runtime_metadata(low_thresh=0.30, high_thresh=0.85)
    r3 = evaluate_promotion_checks(
        m3,
        expected_low_risk_threshold=DEFAULT_LOW_RISK_THRESHOLD,
        expected_high_risk_threshold=DEFAULT_HIGH_RISK_THRESHOLD,
    )
    assert r3["checks"]["runtime_threshold_evaluation_valid"] is False
    assert "evaluation_threshold_mismatch" in r3["governing_metrics"]["validation_errors"]
    assert r3["all_passed"] is False

    # Stale shortcut_bias_audit decision thresholds mismatch
    m4 = copy.deepcopy(base)
    m4["shortcut_bias_audit"]["decision_thresholds"]["high_risk_threshold"] = 0.70
    r4 = evaluate_promotion_checks(m4)
    assert r4["checks"]["runtime_threshold_evaluation_valid"] is False
    assert (
        "shortcut_decision_threshold_mismatch"
        in r4["governing_metrics"]["validation_errors"]
    )
    assert r4["all_passed"] is False


@pytest.mark.parametrize(
    "bad_val",
    [float("nan"), float("inf"), float("-inf"), True, False, "0.95", -0.1, 1.2, None],
)
def test_f04_malformed_or_non_finite_metrics_fail_closed(bad_val: Any) -> None:
    meta = _valid_runtime_metadata()
    meta["metrics"]["threshold_evaluation"]["high_threshold"]["f1"] = bad_val
    res = evaluate_promotion_checks(meta)
    assert res["checks"]["runtime_threshold_evaluation_valid"] is False
    assert res["checks"]["meets_target_f1"] is False
    assert res["all_passed"] is False


def test_f04_tampered_summary_floats_and_passed_flags_rejected() -> None:
    # Tamper high_threshold.f1 up while leaving confusion matrix failing -> must reject.
    meta = _valid_runtime_metadata(high_tn=90, high_fp=10, high_fn=28, high_tp=72)
    meta["metrics"]["threshold_evaluation"]["high_threshold"]["f1"] = 0.99
    meta["metrics"]["threshold_evaluation"]["high_threshold"]["false_positive_rate"] = 0.01
    meta["promotion_checks"] = {"all_passed": True, "checks": {"meets_target_f1": True}}
    res = evaluate_promotion_checks(meta)
    assert res["checks"]["runtime_threshold_evaluation_valid"] is False
    assert res["all_passed"] is False

    # Tamper max_observed_flip_rate down while threshold_flip_rates.low_risk_threshold=0.90 -> reject.
    meta2 = _valid_runtime_metadata()
    meta2["shortcut_bias_audit"]["passed"] = True
    meta2["shortcut_bias_audit"]["max_observed_flip_rate"] = 0.01
    meta2["shortcut_bias_audit"]["threshold_flip_rates"]["low_risk_threshold"] = 0.90
    res2 = evaluate_promotion_checks(meta2)
    assert res2["checks"]["shortcut_bias_audit_passed"] is False
    assert res2["all_passed"] is False

    # Tamper abstention_rate inconsistent with counts -> reject.
    meta3 = _valid_runtime_metadata()
    meta3["metrics"]["threshold_evaluation"]["abstention_region"]["abstention_rate"] = 0.99
    res3 = evaluate_promotion_checks(meta3)
    assert res3["checks"]["runtime_threshold_evaluation_valid"] is False
    assert res3["all_passed"] is False


# ---------------------------------------------------------------------------
# Part B — F-07: Strict Label Normalization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0", 0),
        (" 0 ", 0),
        ("legitimate", 0),
        ("LEGITIMATE", 0),
        ("  legit  ", 0),
        ("1", 1),
        (" 1 ", 1),
        ("phishing", 1),
        ("Phishing", 1),
        ("  PHISH ", 1),
    ],
)
def test_f07_accepted_unambiguous_labels(raw: str, expected: int) -> None:
    assert _parse_label(raw) == expected
    assert _parse_label(raw, invert_labels=True) == 1 - expected


@pytest.mark.parametrize(
    "rejected",
    [
        "malicious",
        "malware",
        "bad",
        "good",
        "ham",
        "benign",
        "safe",
        "true",
        "false",
        "suspicious",
        "unknown",
        "",
        "   ",
        "2",
        "-1",
        "0.0",
        "1.0",
        "0.5",
        None,
        1,
    ],
)
def test_f07_rejected_ambiguous_and_malformed_labels_include_context(
    rejected: Any,
) -> None:
    with pytest.raises(ValueError) as exc_info:
        _parse_label(rejected, source_context="source='feed_abc' path=sample.csv")
    msg = str(exc_info.value)
    assert "feed_abc" in msg
    assert "sample.csv" in msg


# ---------------------------------------------------------------------------
# Part C — F-08: Shared MAX_URL_LENGTH & Explicit Domain Concentration Policy
# ---------------------------------------------------------------------------


def test_f08_shared_max_url_length_enforced_without_truncation() -> None:
    assert Settings().max_url_length == MAX_URL_LENGTH == 8192
    prefix = "https://example.com/"
    at_limit = prefix + "a" * (MAX_URL_LENGTH - len(prefix))
    over_limit = at_limit + "b"
    assert len(at_limit) == MAX_URL_LENGTH
    assert len(over_limit) == MAX_URL_LENGTH + 1

    # API validator & dataset normalizer agree exactly at boundary.
    assert validate_and_normalize_url(at_limit).normalized_url == at_limit
    with pytest.raises(URLValidationError):
        validate_and_normalize_url(over_limit)

    assert normalize_url(at_limit) == (at_limit, None)
    assert normalize_url(over_limit) == (None, "too_long")
    assert normalize_url("   ") == (None, "empty")
    assert normalize_url("http://bad host.example/") == (None, "invalid")

    # Provenance records dropped_too_long without silent truncation.
    ts = "2027-01-01T00:00:00+00:00"
    res = build_dataset_with_provenance(
        [
            RawRecord(at_limit, 0, "lg", ts, True),
            RawRecord(over_limit, 1, "ph", ts, True),
        ]
    )
    assert res.stats["dropped_too_long"] == 1
    assert res.dataframe["url"].tolist() == [at_limit]
    dropped = res.provenance_df.loc[res.provenance_df["status"] == "dropped_too_long"]
    assert len(dropped) == 1
    assert dropped.iloc[0]["url"] == over_limit

    # Invalid max_length rejected.
    for bad_len in (0, 10, True, "8192"):
        with pytest.raises(ValueError):
            normalize_url("https://example.com/", max_length=bad_len)  # type: ignore[arg-type]


def test_f08_domain_concentration_policy_python_and_cli(tmp_path: Path) -> None:
    csv_path = tmp_path / "data.csv"
    rows = [
        (f"https://safe-{i}.example/p", 0) for i in range(6)
    ] + [
        (f"http://phish-{i}.test/login", 1) for i in range(6)
    ]
    pd.DataFrame(rows, columns=["url", "label"]).to_csv(csv_path, index=False)
    spec = SourceSpec(csv_path, "src", "2027-01-01T00:00:00Z", input_format="labeled_csv", is_synthetic=True)

    # Default unbounded refused in Python API and CLI.
    with pytest.raises(ValueError, match="unbounded"):
        prepare_dataset([spec], tmp_path / "out_refused")
    with pytest.raises(ValueError, match="unbounded"):
        prepare_main(
            ["--labeled-csv", f"{csv_path}::src::2027-01-01T00:00:00Z", "--synthetic", "--output-dir", str(tmp_path / "cli_refused")]
        )

    # Conflicting options refused.
    with pytest.raises(ValueError, match="Conflicting"):
        prepare_dataset([spec], tmp_path / "out_conflict", max_per_domain=5, allow_unbounded_domains=True)

    # Invalid limits refused.
    for bad_cap in (0, -2, True):
        with pytest.raises(ValueError):
            apply_domain_caps(pd.DataFrame(columns=["url", "label", "group_domain"]), max_per_domain=bad_cap)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            prepare_dataset([spec], tmp_path / "out_bad", max_per_domain=bad_cap)  # type: ignore[arg-type]

    # Explicit bounded mode succeeds.
    m_bounded = prepare_dataset([spec], tmp_path / "out_bounded", max_per_domain=2, test_size=0.33, random_state=42)
    assert m_bounded["domain_capping"]["concentration_policy"] == "bounded"
    assert m_bounded["domain_capping"]["max_per_domain"] == 2
    assert m_bounded["max_url_length"] == MAX_URL_LENGTH

    # Explicit unbounded opt-in succeeds and records policy honestly.
    m_unbounded = prepare_dataset([spec], tmp_path / "out_unbounded", allow_unbounded_domains=True, test_size=0.33, random_state=42)
    assert m_unbounded["domain_capping"]["concentration_policy"] == "explicit_unbounded_opt_in"
    assert m_unbounded["domain_capping"]["allow_unbounded_domains"] is True


# ---------------------------------------------------------------------------
# Part D — F-09: Split Integrity at Every API Boundary
# ---------------------------------------------------------------------------


def test_f09_direct_split_apis_enforce_grouping_duplicates_and_conflicts() -> None:
    ts = "2027-01-01T00:00:00+00:00"
    records = [
        RawRecord(f"https://safe-{i}.example/a", 0, "lg", ts, True, observation_time="2027-01-01T00:00:00Z" if i < 2 else "2027-01-15T00:00:00Z")
        for i in range(4)
    ] + [
        RawRecord(f"http://phish-{i}.test/b", 1, "ph", ts, True, observation_time="2027-01-01T00:00:00Z" if i < 2 else "2027-01-15T00:00:00Z")
        for i in range(4)
    ]
    built = build_dataset_with_provenance(records)

    # Missing group_domain fails loudly for registered scope.
    no_dom = built.dataframe.drop(columns=["group_domain"])
    with pytest.raises(ValueError, match="group_domain"):
        split_by_domain_group(no_dom, group_scope="registered")
    with pytest.raises(ValueError, match="group_domain"):
        split_temporal_and_domain_isolated(no_dom, built.provenance_df, "2027-01-10T00:00:00Z")

    # Invalid group_scope rejected.
    with pytest.raises(ValueError, match="group_scope"):
        split_by_domain_group(built.dataframe, group_scope="invalid")  # type: ignore[arg-type]

    # Exact duplicate URL rejected in both split APIs.
    dup_df = pd.concat([built.dataframe, built.dataframe.iloc[[0]]], ignore_index=True)
    with pytest.raises(ValueError, match="Duplicate URL"):
        split_by_domain_group(dup_df)
    with pytest.raises(ValueError, match="Duplicate URL"):
        split_temporal_and_domain_isolated(dup_df, built.provenance_df, "2027-01-10T00:00:00Z")

    # Canonically equivalent URL rejected.
    canon_dup_row = built.dataframe.iloc[[0]].copy()
    canon_dup_row["url"] = "HTTPS://SAFE-0.EXAMPLE:443/a"
    canon_df = pd.concat([built.dataframe, canon_dup_row], ignore_index=True)
    with pytest.raises(ValueError, match="Canonically duplicate URL"):
        split_by_domain_group(canon_df)
    with pytest.raises(ValueError, match="Canonically duplicate URL"):
        split_temporal_and_domain_isolated(canon_df, built.provenance_df, "2027-01-10T00:00:00Z")

    # Fragment-variant conflicting labels rejected before splitting.
    frag_conflict = built.dataframe.iloc[[0]].copy()
    frag_conflict["url"] = "https://safe-0.example/a#evil"
    frag_conflict["label"] = 1
    conf_df = pd.concat([built.dataframe, frag_conflict], ignore_index=True)
    with pytest.raises(ValueError, match="Conflicting labels"):
        split_by_domain_group(conf_df)
    with pytest.raises(ValueError, match="Conflicting labels"):
        split_temporal_and_domain_isolated(conf_df, built.provenance_df, "2027-01-10T00:00:00Z")

    # Repeated identical valid inputs produce deterministic identical splits.
    tr1, te1, _ = split_by_domain_group(built.dataframe, test_size=0.5 - 0.01, random_state=42)
    tr2, te2, _ = split_by_domain_group(built.dataframe, test_size=0.5 - 0.01, random_state=42)
    assert tr1["url"].tolist() == tr2["url"].tolist()
    assert te1["url"].tolist() == te2["url"].tolist()
    assert set(tr1["group_domain"]).isdisjoint(set(te1["group_domain"]))


# ---------------------------------------------------------------------------
# Part E — F-10: Source-Column Provenance & Licensing Metadata
# ---------------------------------------------------------------------------


def test_f10_source_column_licensing_override_and_fail_closed(tmp_path: Path) -> None:
    csv_path = tmp_path / "merged.csv"
    csv_path.write_text(
        "url,label,source\n"
        "https://a.example/1,0,parent_src\n"
        "http://b.test/2,1,other_src\n",
        encoding="utf-8",
    )

    # Ambiguous: row has 'other_src' != 'parent_src' while parent sets license -> MUST fail closed.
    ambig_spec = SourceSpec(
        path=csv_path,
        source_name="parent_src",
        collected_at="2027-01-01T00:00:00Z",
        input_format="labeled_csv",
        source_url="https://parent.example/data",
        license="CC BY 4.0",
        attribution="Parent Org",
        redistribution="allowed",
    )
    with pytest.raises(ValueError, match="Ambiguous source provenance"):
        load_source(ambig_spec)

    # Explicit per-source override attaches ONLY explicit override metadata (no parent leakage).
    ov_spec = SourceSpec(
        path=csv_path,
        source_name="parent_src",
        collected_at="2027-01-01T00:00:00Z",
        input_format="labeled_csv",
        source_url="https://parent.example/data",
        license="CC BY 4.0",
        attribution="Parent Org",
        redistribution="allowed",
        source_metadata_overrides={
            "other_src": {
                "source_url": "https://other.example/feed",
                "license": "academic_only",
                "attribution": "Other Org",
                "redistribution": "prohibited",
            }
        },
    )
    recs, stats = load_source(ov_spec)
    by_src = {r.source: r for r in recs}
    assert by_src["parent_src"].license == "CC BY 4.0"
    assert by_src["other_src"].license == "academic_only"
    assert by_src["other_src"].attribution == "Other Org"
    assert by_src["other_src"].redistribution == "prohibited"
    assert stats["source_column_provenance"]["selected_source_column"] == "source"
    assert stats["source_column_provenance"]["explicit_overrides_applied"] == ["other_src"]

    # Explicit opt-in inheritance records inherited source honestly.
    inherit_spec = SourceSpec(
        path=csv_path,
        source_name="parent_src",
        collected_at="2027-01-01T00:00:00Z",
        input_format="labeled_csv",
        license="CC BY 4.0",
        allow_parent_license_inheritance=True,
    )
    recs_inh, stats_inh = load_source(inherit_spec)
    assert all(r.license == "CC BY 4.0" for r in recs_inh)
    assert stats_inh["source_column_provenance"]["parent_license_inherited_for"] == ["other_src"]

    # No parent licensing set -> never fabricates licensing for other_src.
    unlicensed_spec = SourceSpec(
        path=csv_path,
        source_name="parent_src",
        collected_at="2027-01-01T00:00:00Z",
        input_format="labeled_csv",
    )
    recs_un, _ = load_source(unlicensed_spec)
    by_src_un = {r.source: r for r in recs_un}
    assert by_src_un["other_src"].license is None
    assert by_src_un["other_src"].attribution is None

    # Conflicting override targeting parent_src via manifest MUST fail loudly.
    manifest = tmp_path / "conflict_manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "sources": [
                    {
                        "path": "merged.csv",
                        "source_name": "parent_src",
                        "collected_at": "2027-01-01T00:00:00Z",
                        "input_format": "labeled_csv",
                        "license": "CC BY 4.0",
                        "source_metadata_overrides": {
                            "parent_src": {"license": "PROPRIETARY"}
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Conflicting metadata override"):
        load_source_manifest(manifest)
