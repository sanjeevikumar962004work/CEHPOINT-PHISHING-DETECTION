"""Random Forest training, evaluation, baseline comparison, and artifact persistence.

This module trains a ``RandomForestClassifier`` exclusively on the 18 canonical
features produced by ``backend.app.features.extract_url_features`` and defined
in ``backend.app.features.FEATURE_NAMES``.

Integrity safeguards:
- No placeholder predictions or hardcoded phishing verdicts exist here.
- Evaluation runs strictly on the held-out, domain-grouped test partition.
- Synthetic smoke-test datasets are clearly flagged (``is_synthetic=True``,
  ``production_ready=False``) and are blocked from overwriting the root
  ``models/`` artifact directory unless an explicit opt-in flag or separate
  subdirectory is used.
- Loading a saved model verifies exact ``FEATURE_NAMES`` order alignment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import numbers
import os
import platform
import sys
import tempfile
import warnings
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.app.features import (  # noqa: E402
    FEATURE_NAMES,
    build_preprocessing_contract,
    resolve_and_validate_preprocessing_contract,
)

TARGET_F1_SCORE: Final[float] = 0.92
DEFAULT_LOW_RISK_THRESHOLD: Final[float] = 0.35
DEFAULT_HIGH_RISK_THRESHOLD: Final[float] = 0.80
DEFAULT_MODEL_DIR: Final[Path] = _REPO_ROOT / "models"
MODEL_FILENAME: Final[str] = "random_forest.joblib"
METADATA_FILENAME: Final[str] = "model_metadata.json"
CLASS_NAMES: Final[tuple[str, str]] = ("legitimate", "phishing")
ALLOWED_EXPERIMENTAL_MODELS: Final[frozenset[str]] = frozenset({"exp_a_full_18"})
EXPERIMENTAL_MODEL_WARNING: Final[str] = (
    "EXPERIMENTAL / NOT PRODUCTION-READY: Using offline PhiUSIIL benchmark model "
    "exp_a_full_18 (production_ready=false). Known bare-HTTPS-homepage shortcut bias "
    "(100% counterfactual flip rate on harmless /about, /docs, query, and http:// edits). "
    "Do NOT treat these scores as verified phishing protection or proof of safety."
)
NO_APPROVED_MODEL_REASON: Final[str] = (
    "No production-approved ML model is currently deployed. "
    "Scans evaluate allowlist/blocklist overrides and configured threat intelligence only; "
    "unmatched URLs return uncertain (not verified safe or phishing). "
    "Experimental models remain disabled in production until all approval gates pass."
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def analyze_class_imbalance(y_train: np.ndarray, y_test: np.ndarray) -> dict[str, Any]:
    """Compute class counts, imbalance ratios, and a plain-language explanation."""
    train_counts = Counter(int(v) for v in y_train.tolist())
    test_counts = Counter(int(v) for v in y_test.tolist())

    train_legit, train_phish = train_counts.get(0, 0), train_counts.get(1, 0)
    test_legit, test_phish = test_counts.get(0, 0), test_counts.get(1, 0)
    total_legit, total_phish = train_legit + test_legit, train_phish + test_phish
    total = total_legit + total_phish

    minority = min(total_legit, total_phish)
    majority = max(total_legit, total_phish)
    ratio = round(majority / minority, 4) if minority > 0 else None

    if ratio is None:
        severity = "degenerate_single_class"
    elif ratio <= 1.25:
        severity = "balanced"
    elif ratio <= 2.0:
        severity = "mild"
    elif ratio <= 5.0:
        severity = "moderate"
    else:
        severity = "severe"

    majority_label = "legitimate (0)" if total_legit >= total_phish else "phishing (1)"
    explanation = (
        f"Overall distribution is {total_legit} legitimate (0) vs {total_phish} "
        f"phishing (1) (ratio {ratio}:1, severity='{severity}', majority={majority_label}). "
        "Under class imbalance, raw accuracy can look high even when a model misses "
        "minority-class URLs (as shown by the most-frequent DummyClassifier baseline). "
        "Phishing detection therefore prioritizes held-out phishing precision (limiting "
        "false alarms on safe sites), recall (catching actual phishing URLs), F1-score "
        "(harmonic mean), and PR-AUC. Passing class_weight='balanced' up-weights the "
        "minority class during training without fabricating or duplicating test rows."
    )

    return {
        "train": {
            "legitimate_0": train_legit,
            "phishing_1": train_phish,
            "total": train_legit + train_phish,
            "phishing_rate": round(train_phish / max(1, train_legit + train_phish), 4),
        },
        "test": {
            "legitimate_0": test_legit,
            "phishing_1": test_phish,
            "total": test_legit + test_phish,
            "phishing_rate": round(test_phish / max(1, test_legit + test_phish), 4),
        },
        "overall": {
            "legitimate_0": total_legit,
            "phishing_1": total_phish,
            "total": total,
            "phishing_rate": round(total_phish / max(1, total), 4),
            "majority_to_minority_ratio": ratio,
            "severity": severity,
        },
        "explanation": explanation,
    }


def _validate_decision_thresholds(
    low_risk_threshold: float,
    high_risk_threshold: float,
) -> tuple[float, float]:
    """Validate runtime decision thresholds satisfy ``0.0 < low < high < 1.0``."""
    for name, value in (
        ("low_risk_threshold", low_risk_threshold),
        ("high_risk_threshold", high_risk_threshold),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(
                f"{name} must be a finite number in (0.0, 1.0); got {value!r}."
            )
        if not math.isfinite(float(value)):
            raise ValueError(
                f"{name} must be a finite number in (0.0, 1.0); got {value!r}."
            )
    low = float(low_risk_threshold)
    high = float(high_risk_threshold)
    if not (0.0 < low < high < 1.0):
        raise ValueError(
            "Thresholds must satisfy 0.0 < low_risk_threshold < high_risk_threshold < 1.0; "
            f"got low={low}, high={high}."
        )
    return low, high


def _binary_metrics_at_threshold(
    y_true: np.ndarray,
    y_scores: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    """Compute binary metrics using runtime boundary semantics (``score >= threshold``)."""
    y_pred = (y_scores >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "confusion_matrix": {
            "labels": [0, 1],
            "matrix": cm.tolist(),
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
    }


def evaluate_scores_at_thresholds(
    y_true: np.ndarray,
    pos_scores: np.ndarray,
    *,
    low_risk_threshold: float = DEFAULT_LOW_RISK_THRESHOLD,
    high_risk_threshold: float = DEFAULT_HIGH_RISK_THRESHOLD,
) -> dict[str, Any]:
    """Evaluate probability scores under the runtime tri-state decision policy.

    Exact boundary semantics match ``backend.app.decision.evaluate_url``:
    - ``score >= high_risk_threshold`` -> ``high_risk`` (positive / warn)
    - ``low_risk_threshold <= score < high_risk_threshold`` -> ``uncertain`` (abstain / caution)
    - ``score < low_risk_threshold`` -> ``low_risk`` (negative / allow)
    """
    low, high = _validate_decision_thresholds(low_risk_threshold, high_risk_threshold)
    y_arr = np.asarray(y_true, dtype=int)
    s_arr = np.asarray(pos_scores, dtype=float)
    total = int(len(y_arr))
    if total == 0 or len(s_arr) != total:
        raise ValueError("y_true and pos_scores must be non-empty arrays of equal length.")
    if not np.isfinite(s_arr).all():
        raise ValueError("pos_scores must contain only finite probabilities.")

    high_mask = s_arr >= high
    low_mask = s_arr < low
    uncertain_mask = (~high_mask) & (~low_mask)
    decisive_mask = ~uncertain_mask

    low_count = int(np.sum(low_mask))
    uncertain_count = int(np.sum(uncertain_mask))
    high_count = int(np.sum(high_mask))
    decisive_count = int(np.sum(decisive_mask))
    uncertain_legit = int(np.sum(uncertain_mask & (y_arr == 0)))
    uncertain_phish = int(np.sum(uncertain_mask & (y_arr == 1)))

    actual_legit = int(np.sum(y_arr == 0))
    actual_phish = int(np.sum(y_arr == 1))
    high_tp = int(np.sum(high_mask & (y_arr == 1)))
    high_fp = int(np.sum(high_mask & (y_arr == 0)))
    low_fn = int(np.sum(low_mask & (y_arr == 1)))

    decisive_metrics: dict[str, Any] | None
    if decisive_count > 0:
        y_dec = y_arr[decisive_mask]
        pred_dec = high_mask[decisive_mask].astype(int)
        dcm = confusion_matrix(y_dec, pred_dec, labels=[0, 1])
        dtn, dfp, dfn, dtp = (
            int(dcm[0, 0]),
            int(dcm[0, 1]),
            int(dcm[1, 0]),
            int(dcm[1, 1]),
        )
        decisive_metrics = {
            "sample_count": decisive_count,
            "precision": float(precision_score(y_dec, pred_dec, pos_label=1, zero_division=0)),
            "recall": float(recall_score(y_dec, pred_dec, pos_label=1, zero_division=0)),
            "f1": float(f1_score(y_dec, pred_dec, pos_label=1, zero_division=0)),
            "false_positive_rate": float(dfp / (dfp + dtn)) if (dfp + dtn) > 0 else 0.0,
            "false_negative_rate": float(dfn / (dfn + dtp)) if (dfn + dtp) > 0 else 0.0,
            "confusion_matrix": {
                "labels": [0, 1],
                "matrix": dcm.tolist(),
                "tn": dtn,
                "fp": dfp,
                "fn": dfn,
                "tp": dtp,
            },
        }
    else:
        decisive_metrics = None

    brier_score = float(np.mean((s_arr - y_arr.astype(float)) ** 2))
    return {
        "thresholds": {
            "low_risk_threshold": low,
            "high_risk_threshold": high,
        },
        "boundary_rule": (
            "score >= high_risk_threshold -> high_risk (1); "
            "low_risk_threshold <= score < high_risk_threshold -> uncertain (abstain); "
            "score < low_risk_threshold -> low_risk (0)"
        ),
        "brier_score": brier_score,
        "low_threshold": _binary_metrics_at_threshold(y_arr, s_arr, low),
        "high_threshold": _binary_metrics_at_threshold(y_arr, s_arr, high),
        "abstention_region": {
            "total_samples": total,
            "low_risk_count": low_count,
            "uncertain_count": uncertain_count,
            "high_risk_count": high_count,
            "abstention_rate": float(uncertain_count / total),
            "coverage": float(decisive_count / total),
            "decisive_count": decisive_count,
            "uncertain_legitimate_count": uncertain_legit,
            "uncertain_phishing_count": uncertain_phish,
            "end_to_end_high_risk_caught_rate": (
                float(high_tp / actual_phish) if actual_phish > 0 else None
            ),
            "end_to_end_legit_flagged_high_risk_rate": (
                float(high_fp / actual_legit) if actual_legit > 0 else None
            ),
            "end_to_end_phish_missed_as_low_risk_rate": (
                float(low_fn / actual_phish) if actual_phish > 0 else None
            ),
            "decisive_metrics": decisive_metrics,
        },
    }


def _evaluate_estimator(
    name: str,
    estimator: Any,
    x_test: pd.DataFrame,
    y_test: np.ndarray,
    *,
    low_risk_threshold: float = DEFAULT_LOW_RISK_THRESHOLD,
    high_risk_threshold: float = DEFAULT_HIGH_RISK_THRESHOLD,
) -> dict[str, Any]:
    y_pred = estimator.predict(x_test)
    has_both_classes = len(np.unique(y_test)) == 2

    roc_auc: float | None = None
    pr_auc: float | None = None
    threshold_evaluation: dict[str, Any] | None = None
    if hasattr(estimator, "predict_proba"):
        proba = estimator.predict_proba(x_test)
        classes_list = list(estimator.classes_)
        if 1 in classes_list:
            pos_scores = np.asarray(proba[:, classes_list.index(1)], dtype=float)
            threshold_evaluation = evaluate_scores_at_thresholds(
                y_test,
                pos_scores,
                low_risk_threshold=low_risk_threshold,
                high_risk_threshold=high_risk_threshold,
            )
            if has_both_classes:
                roc_auc = float(roc_auc_score(y_test, pos_scores))
                pr_auc = float(average_precision_score(y_test, pos_scores))

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    false_positive_rate = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    false_negative_rate = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    report_dict = classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=list(CLASS_NAMES),
        output_dict=True,
        zero_division=0,
    )
    report_text = classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=list(CLASS_NAMES),
        zero_division=0,
    )

    return {
        "model": name,
        "decision_threshold": 0.50,
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, pos_label=1, zero_division=0)),
        "recall": float(recall_score(y_test, y_pred, pos_label=1, zero_division=0)),
        "f1": float(f1_score(y_test, y_pred, pos_label=1, zero_division=0)),
        "macro_f1": float(f1_score(y_test, y_pred, average="macro", zero_division=0)),
        "false_positive_rate": false_positive_rate,
        "false_negative_rate": false_negative_rate,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "confusion_matrix": {
            "labels": [0, 1],
            "matrix": cm.tolist(),
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "classification_report": report_dict,
        "classification_report_text": report_text,
        "threshold_evaluation": threshold_evaluation,
    }


def resolve_feature_names(
    drop_features: list[str] | tuple[str, ...] | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return ``(selected_features, dropped_features)`` in canonical order."""
    if not drop_features:
        return FEATURE_NAMES, ()

    cleaned = [name.strip() for name in drop_features if name and name.strip()]
    unknown = [name for name in cleaned if name not in FEATURE_NAMES]
    if unknown:
        raise ValueError(
            f"Unknown feature name(s) in drop_features: {unknown}. "
            f"Valid features: {list(FEATURE_NAMES)}"
        )

    dropped_set = set(cleaned)
    selected = tuple(name for name in FEATURE_NAMES if name not in dropped_set)
    dropped = tuple(name for name in FEATURE_NAMES if name in dropped_set)
    if not selected:
        raise ValueError("Cannot drop all features; at least one feature must remain.")
    return selected, dropped


def _validate_split_dataframe(
    df: pd.DataFrame,
    split_name: str,
    feature_names: tuple[str, ...] = FEATURE_NAMES,
) -> tuple[pd.DataFrame, np.ndarray]:
    missing_features = [col for col in feature_names if col not in df.columns]
    if missing_features:
        raise ValueError(
            f"{split_name} dataframe is missing required feature columns: {missing_features}"
        )
    if "label" not in df.columns:
        raise ValueError(f"{split_name} dataframe is missing required 'label' column.")
    if df.empty:
        raise ValueError(f"{split_name} dataframe is empty.")

    x_df = df.loc[:, list(feature_names)].copy()
    if x_df.isna().any().any():
        bad_cols = [col for col in feature_names if x_df[col].isna().any()]
        raise ValueError(f"{split_name} dataframe contains NaN values in columns: {bad_cols}")

    y_series = df["label"]
    if y_series.isna().any():
        raise ValueError(f"{split_name} dataframe contains NaN labels.")

    unique_labels = set(y_series.unique().tolist())
    if not unique_labels.issubset({0, 1}):
        raise ValueError(
            f"{split_name} dataframe must contain only binary labels 0/1; got {sorted(unique_labels)}"
        )

    for col in feature_names:
        x_df[col] = pd.to_numeric(x_df[col], errors="raise")

    non_finite_cols: list[str] = []
    for col in feature_names:
        numeric_vals = x_df[col].to_numpy(dtype=np.float64)
        if not np.isfinite(numeric_vals).all():
            non_finite_cols.append(col)
    if non_finite_cols:
        raise ValueError(
            f"{split_name} dataframe contains non-finite (NaN/inf/-inf) values "
            f"in columns: {non_finite_cols}"
        )

    return x_df, y_series.astype(int).to_numpy()


def _validate_n_jobs(n_jobs: Any) -> int:
    """Validate scikit-learn ``n_jobs`` parameter (reject bool, 0, < -1)."""
    if isinstance(n_jobs, bool) or not isinstance(n_jobs, int):
        raise ValueError(f"n_jobs must be an integer (-1 or >= 1); got {n_jobs!r}.")
    if n_jobs == 0 or n_jobs < -1:
        raise ValueError(
            f"n_jobs must be -1 or a positive integer (>= 1); got {n_jobs!r}."
        )
    return n_jobs


def _dump_joblib_atomic(model: Any, target: Path) -> None:
    """Serialize a joblib artifact atomically via sibling temp file + flush + fsync + replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            joblib.dump(model, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _write_json_atomic(target: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON via sibling temp file + flush + fsync + replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _verify_no_domain_leakage(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    *,
    split_scope: str = "registered",
) -> dict[str, Any]:
    if split_scope not in ("registered", "effective", "unspecified"):
        raise ValueError(
            f"Invalid split_scope {split_scope!r}. Expected 'registered', 'effective', or 'unspecified'."
        )
    if "group_domain" not in train_df.columns or "group_domain" not in test_df.columns:
        return {
            "checked": False,
            "split_scope": split_scope,
            "domain_overlap": None,
            "registered_domain_overlap": None,
            "registered_domain_isolated": None,
            "leakage_free_verified": None,
        }

    reg_overlap = set(train_df["group_domain"].astype(str)) & set(
        test_df["group_domain"].astype(str)
    )
    if split_scope == "effective" and "url" in train_df.columns and "url" in test_df.columns:
        from datasets.prepare_dataset import extract_effective_domain

        train_eff = {extract_effective_domain(str(u)) for u in train_df["url"]}
        test_eff = {extract_effective_domain(str(u)) for u in test_df["url"]}
        eff_overlap = train_eff & test_eff
        if eff_overlap:
            raise ValueError(
                "Effective-domain leakage detected between train and test dataframes: "
                f"{sorted(eff_overlap)[:5]}"
            )
        return {
            "checked": True,
            "split_scope": "effective",
            "domain_overlap": 0,
            "registered_domain_overlap": len(reg_overlap),
            "registered_domain_isolated": len(reg_overlap) == 0,
            "leakage_free_verified": True,
        }

    if reg_overlap:
        raise ValueError(
            "Domain leakage detected between train and test dataframes: "
            f"{sorted(reg_overlap)[:5]}"
        )
    return {
        "checked": True,
        "split_scope": split_scope,
        "domain_overlap": 0,
        "registered_domain_overlap": 0,
        "registered_domain_isolated": True,
        "leakage_free_verified": True,
    }


def train_and_evaluate(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    random_state: int = 42,
    n_estimators: int = 300,
    max_depth: int | None = None,
    min_samples_leaf: int = 1,
    class_weight: str | None = "balanced",
    n_jobs: int = 1,
    is_synthetic: bool = False,
    dataset_metadata: dict[str, Any] | None = None,
    drop_features: list[str] | tuple[str, ...] | None = None,
    experiment_name: str | None = None,
    preprocessing_contract: dict[str, Any] | None = None,
    low_risk_threshold: float = DEFAULT_LOW_RISK_THRESHOLD,
    high_risk_threshold: float = DEFAULT_HIGH_RISK_THRESHOLD,
    split_group_scope: str | None = None,
) -> tuple[RandomForestClassifier, dict[str, Any]]:
    """Train a RandomForestClassifier and compare against baselines on held-out data."""
    n_jobs = _validate_n_jobs(n_jobs)
    if n_jobs != 1:
        warnings.warn(
            f"n_jobs={n_jobs} may introduce floating-point order nondeterminism; "
            "use n_jobs=1 for deterministic single-threaded execution.",
            UserWarning,
            stacklevel=2,
        )
    low_thresh, high_thresh = _validate_decision_thresholds(
        low_risk_threshold, high_risk_threshold
    )
    meta_split_scope: str | None = None
    if isinstance(dataset_metadata, dict) and isinstance(dataset_metadata.get("split"), dict):
        raw_ms = dataset_metadata["split"].get("group_scope")
        if raw_ms is not None:
            if raw_ms not in ("registered", "effective"):
                raise ValueError(
                    f"Invalid dataset_metadata.split.group_scope {raw_ms!r}. "
                    "Expected 'registered' or 'effective'."
                )
            meta_split_scope = raw_ms
    if split_group_scope is not None:
        if split_group_scope not in ("registered", "effective"):
            raise ValueError(
                f"Invalid split_group_scope {split_group_scope!r}. "
                "Expected 'registered' or 'effective'."
            )
        if meta_split_scope is not None and meta_split_scope != split_group_scope:
            raise ValueError(
                f"Mismatched split scope: explicit split_group_scope={split_group_scope!r} "
                f"does not match dataset_metadata.split.group_scope={meta_split_scope!r}."
            )
        resolved_split_scope = split_group_scope
    elif meta_split_scope is not None:
        resolved_split_scope = meta_split_scope
    elif dataset_metadata is not None:
        resolved_split_scope = "unspecified"
    else:
        resolved_split_scope = "registered"
    if preprocessing_contract is not None:
        explicit_contract = resolve_and_validate_preprocessing_contract(
            {"preprocessing_contract": preprocessing_contract},
            allow_legacy_missing=False,
        )
        if dataset_metadata is not None:
            if "preprocessing_contract" in dataset_metadata:
                ds_contract = resolve_and_validate_preprocessing_contract(
                    dataset_metadata,
                    allow_legacy_missing=False,
                )
                if ds_contract["fragment_policy"] != explicit_contract["fragment_policy"]:
                    raise ValueError(
                        "Contradictory preprocessing metadata: explicit "
                        f"fragment_policy={explicit_contract['fragment_policy']!r} "
                        "does not match dataset_metadata.preprocessing_contract "
                        f"fragment_policy={ds_contract['fragment_policy']!r}."
                    )
            else:
                # Reject contradictory normalization_notes even on legacy dataset metadata.
                ds_legacy = resolve_and_validate_preprocessing_contract(
                    dataset_metadata,
                    allow_legacy_missing=True,
                )
                if (
                    isinstance(dataset_metadata.get("normalization_notes"), list)
                    and ds_legacy["fragment_policy"] != explicit_contract["fragment_policy"]
                ):
                    raise ValueError(
                        "Contradictory preprocessing metadata: explicit "
                        f"fragment_policy={explicit_contract['fragment_policy']!r} "
                        "contradicts dataset_metadata.normalization_notes "
                        f"({ds_legacy['fragment_policy']!r})."
                    )
        resolved_contract = build_preprocessing_contract(
            fragment_policy=explicit_contract["fragment_policy"]
        )
    else:
        if dataset_metadata is None or "preprocessing_contract" not in dataset_metadata:
            raise ValueError(
                "Training requires an explicit preprocessing_contract or "
                "dataset_metadata.preprocessing_contract; refusing to silently "
                "assume fragment_policy='preserve'."
            )
        ds_resolved = resolve_and_validate_preprocessing_contract(
            dataset_metadata,
            allow_legacy_missing=False,
        )
        resolved_contract = build_preprocessing_contract(
            fragment_policy=ds_resolved["fragment_policy"]
        )
    selected_features, dropped_features = resolve_feature_names(drop_features)
    x_train, y_train = _validate_split_dataframe(train_df, "train", selected_features)
    x_test, y_test = _validate_split_dataframe(test_df, "test", selected_features)

    if len(np.unique(y_train)) < 2:
        raise ValueError("Training set must contain both classes (0 and 1).")
    if len(np.unique(y_test)) < 2:
        raise ValueError("Test set must contain both classes (0 and 1).")

    leakage_info = _verify_no_domain_leakage(
        train_df,
        test_df,
        split_scope=resolved_split_scope,
    )
    if isinstance(dataset_metadata, dict) and isinstance(
        dataset_metadata.get("psl_resolution"), dict
    ):
        leakage_info["psl_resolution"] = dataset_metadata["psl_resolution"]

    # Infer synthetic flag defensively if either dataframe marks any synthetic rows.
    detected_synthetic = is_synthetic
    for frame in (train_df, test_df):
        if "is_synthetic" in frame.columns and frame["is_synthetic"].astype(bool).any():
            detected_synthetic = True
    if dataset_metadata and dataset_metadata.get("is_synthetic"):
        detected_synthetic = True

    effective_class_weight = None if class_weight in (None, "none") else class_weight

    # Baseline 1: trivial majority-class predictor.
    dummy_clf = DummyClassifier(strategy="most_frequent")
    dummy_clf.fit(x_train, y_train)
    dummy_metrics = _evaluate_estimator(
        "dummy_most_frequent",
        dummy_clf,
        x_test,
        y_test,
        low_risk_threshold=low_thresh,
        high_risk_threshold=high_thresh,
    )

    # Baseline 2: standardized linear model.
    logreg_clf = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight=effective_class_weight,
                    random_state=random_state,
                ),
            ),
        ]
    )
    logreg_clf.fit(x_train, y_train)
    logreg_metrics = _evaluate_estimator(
        "logistic_regression",
        logreg_clf,
        x_test,
        y_test,
        low_risk_threshold=low_thresh,
        high_risk_threshold=high_thresh,
    )

    # Primary model: Random Forest classifier over the 18 lexical features.
    rf_clf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_leaf=min_samples_leaf,
        class_weight=effective_class_weight,
        random_state=random_state,
        n_jobs=n_jobs,
    )
    rf_clf.fit(x_train, y_train)
    rf_metrics = _evaluate_estimator(
        "random_forest",
        rf_clf,
        x_test,
        y_test,
        low_risk_threshold=low_thresh,
        high_risk_threshold=high_thresh,
    )

    feature_importances = sorted(
        (
            {"feature": name, "importance": float(score)}
            for name, score in zip(selected_features, rf_clf.feature_importances_)
        ),
        key=lambda item: item["importance"],
        reverse=True,
    )

    imbalance = analyze_class_imbalance(y_train, y_test)

    if detected_synthetic:
        target_status = "not_evaluated_synthetic_fixture"
        meets_target: bool | None = None
        warning: str | None = (
            "SYNTHETIC SMOKE-TEST ARTIFACT ONLY. Metrics do NOT represent "
            "real-world phishing detection performance and must NOT be cited "
            "as achieving the 0.92 F1 target."
        )
    else:
        meets_target = bool(rf_metrics["f1"] >= TARGET_F1_SCORE)
        target_status = "met" if meets_target else "not_met"
        warning = (
            "Benchmark experiment only; do not claim real-world performance or "
            "production readiness without external out-of-distribution validation."
        )

    metadata: dict[str, Any] = {
        "schema_version": "1.0.0",
        "experiment_name": experiment_name,
        "trained_at": _utc_now_iso(),
        "model_type": "RandomForestClassifier",
        "feature_names": list(selected_features),
        "feature_count": len(selected_features),
        "dropped_features": list(dropped_features),
        "preprocessing_contract": resolved_contract,
        "evaluation_thresholds": {
            "legacy_binary_threshold": 0.50,
            "low_risk_threshold": low_thresh,
            "high_risk_threshold": high_thresh,
        },
        "class_labels": {"0": "legitimate", "1": "phishing"},
        "hyperparameters": {
            "n_estimators": n_estimators,
            "max_depth": max_depth,
            "min_samples_leaf": min_samples_leaf,
            "class_weight": effective_class_weight,
            "random_state": random_state,
            "n_jobs": n_jobs,
            "deterministic_single_thread": n_jobs == 1,
        },
        "environment": {
            "python_version": platform.python_version(),
            "scikit_learn_version": sklearn.__version__,
            "pandas_version": pd.__version__,
            "numpy_version": np.__version__,
            "joblib_version": joblib.__version__,
        },
        "is_synthetic": detected_synthetic,
        "production_ready": False,
        "warning": warning,
        "leakage_check": leakage_info,
        "class_imbalance": imbalance,
        "target_evaluation": {
            "target_metric": "f1",
            "target_threshold": TARGET_F1_SCORE,
            "observed_test_f1": rf_metrics["f1"],
            "meets_target_f1": meets_target,
            "status": target_status,
        },
        "metrics": rf_metrics,
        "baselines": {
            "dummy_most_frequent": dummy_metrics,
            "logistic_regression": logreg_metrics,
        },
        "baseline_comparison": {
            "f1_gain_over_dummy": float(rf_metrics["f1"] - dummy_metrics["f1"]),
            "f1_gain_over_logistic_regression": float(
                rf_metrics["f1"] - logreg_metrics["f1"]
            ),
            "recall_gain_over_dummy": float(
                rf_metrics["recall"] - dummy_metrics["recall"]
            ),
            "recall_gain_over_logistic_regression": float(
                rf_metrics["recall"] - logreg_metrics["recall"]
            ),
        },
        "feature_importances": feature_importances,
        "dataset_summary": (
            {
                "sources": dataset_metadata.get("sources"),
                "retained_rows_by_source": dataset_metadata.get(
                    "retained_rows_by_source"
                ),
                "collection_timestamps": dataset_metadata.get("collection_timestamps"),
                "split": dataset_metadata.get("split"),
                "preparation_stats": dataset_metadata.get("preparation_stats"),
                "preprocessing_contract": dataset_metadata.get("preprocessing_contract"),
            }
            if dataset_metadata
            else None
        ),
    }

    return rf_clf, metadata


def save_model_artifacts(
    model: RandomForestClassifier,
    metadata: dict[str, Any],
    output_dir: Path,
    allow_synthetic_in_root: bool = False,
) -> tuple[Path, Path]:
    """Save trained model joblib and metadata JSON to ``output_dir``."""
    resolved_output = output_dir.resolve()
    if (
        metadata.get("is_synthetic")
        and resolved_output == DEFAULT_MODEL_DIR.resolve()
        and not allow_synthetic_in_root
    ):
        raise ValueError(
            "Refusing to write a synthetic smoke-test model directly into the root "
            "models/ directory. Use a subdirectory such as models/synthetic_smoke_test/ "
            "or pass --allow-synthetic-in-root explicitly."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / MODEL_FILENAME
    metadata_path = output_dir / METADATA_FILENAME

    _dump_joblib_atomic(model, model_path)
    full_metadata = dict(metadata)
    full_metadata["model_artifact"] = {
        "path": str(model_path),
        "sha256": _file_sha256(model_path),
        "size_bytes": model_path.stat().st_size,
    }

    _write_json_atomic(metadata_path, full_metadata)

    return model_path, metadata_path


@dataclass(frozen=True)
class ProductionModelState:
    """Runtime status of the guarded production/experimental model loader."""

    available: bool
    status: str
    reason: str | None
    model: RandomForestClassifier | None = None
    metadata: dict[str, Any] | None = None
    model_id: str | None = None
    model_sha256: str | None = None
    active_version: str | None = None
    approval: dict[str, Any] | None = None
    is_experimental: bool = False


def load_model_artifacts(
    model_dir: Path,
    expected_features: tuple[str, ...] | list[str] | None = None,
    *,
    require_production_ready: bool = False,
    verify_sha256: bool = True,
    reject_synthetic: bool = False,
    require_sha256: bool = False,
) -> tuple[RandomForestClassifier, dict[str, Any]]:
    """Load saved model and metadata with feature-order, SHA-256, and safety checks.

    By default checks against all 18 canonical ``FEATURE_NAMES``. Pass
    ``expected_features`` explicitly when loading a reduced-feature ablation
    experiment artifact. When ``require_production_ready=True``, rejects any
    synthetic, experimental, or unapproved artifact (``is_synthetic=True`` or
    ``production_ready != True``) and requires a valid ``model_artifact.sha256``.
    Setting ``reject_synthetic=True`` and ``require_sha256=True`` enforces those
    checks unconditionally for experimental runtime loading as well.
    """
    model_path = model_dir / MODEL_FILENAME
    metadata_path = model_dir / METADATA_FILENAME
    if not model_path.is_file():
        raise FileNotFoundError(f"Trained model file not found: {model_path}")
    if not metadata_path.is_file():
        raise FileNotFoundError(f"Model metadata file not found: {metadata_path}")

    with metadata_path.open("r", encoding="utf-8") as handle:
        metadata = json.load(handle)

    required = list(expected_features) if expected_features is not None else list(FEATURE_NAMES)
    saved_features = metadata.get("feature_names")
    if saved_features != required:
        raise ValueError(
            "Saved model feature_names do not match expected features: "
            f"{saved_features} != {required}"
        )

    # Validate preprocessing contract BEFORE joblib.load(). Legacy models that
    # predate the contract resolve deterministically to 'preserve' (never altering
    # exp_a_full_18); present-but-invalid or unsupported contracts fail closed.
    resolve_and_validate_preprocessing_contract(
        metadata,
        allow_legacy_missing=True,
    )

    if (require_production_ready or reject_synthetic) and metadata.get("is_synthetic") is True:
        raise ValueError(
            f"Refusing to load synthetic model artifact from {model_dir}."
        )
    if require_production_ready and metadata.get("production_ready") is not True:
        raise ValueError(
            f"Refusing to load non-production model from {model_dir}: "
            f"production_ready={metadata.get('production_ready')!r}."
        )

    artifact_info = metadata.get("model_artifact") or {}
    expected_sha = artifact_info.get("sha256")
    if (require_production_ready or require_sha256) and not expected_sha:
        raise ValueError(
            f"Model metadata at {metadata_path} is missing model_artifact.sha256."
        )
    if verify_sha256 and expected_sha:
        actual_sha = _file_sha256(model_path)
        if actual_sha != expected_sha:
            raise ValueError(
                "Model artifact SHA-256 verification failed: "
                f"expected {expected_sha}, got {actual_sha}."
            )

    model = joblib.load(model_path)
    return model, metadata


def try_load_experimental_model(
    experiments_dir: Path,
    model_id: str,
) -> ProductionModelState:
    """Explicitly load an allowlisted non-synthetic experimental model for demo inference.

    Strictly refuses synthetic artifacts, non-allowlisted IDs (including 17/15-feature
    ablation models and path-traversal attempts), missing/invalid SHA-256 checksums,
    and feature-order mismatches. Never sets ``production_ready=True``.
    """
    cleaned_id = (model_id or "").strip()
    if cleaned_id not in ALLOWED_EXPERIMENTAL_MODELS:
        return ProductionModelState(
            available=False,
            status="model_unavailable",
            reason=(
                f"Experimental model {cleaned_id!r} is not allowlisted for runtime inference "
                f"(allowed: {sorted(ALLOWED_EXPERIMENTAL_MODELS)})."
            ),
        )

    root_resolved = experiments_dir.resolve()
    exp_dir = (root_resolved / cleaned_id).resolve()
    if exp_dir.parent != root_resolved:
        return ProductionModelState(
            available=False,
            status="model_unavailable",
            reason=f"Invalid experimental model path for {cleaned_id!r}.",
        )

    try:
        model, metadata = load_model_artifacts(
            exp_dir,
            expected_features=FEATURE_NAMES,
            require_production_ready=False,
            verify_sha256=True,
            reject_synthetic=True,
            require_sha256=True,
        )
        if metadata.get("production_ready") is True:
            raise ValueError(
                f"Experimental artifact {cleaned_id!r} unexpectedly claims production_ready=true."
            )
        if not hasattr(model, "predict_proba") or 1 not in list(getattr(model, "classes_", [])):
            raise ValueError(
                f"Experimental artifact {cleaned_id!r} is not a binary probability model."
            )
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
        return ProductionModelState(
            available=False,
            status="model_unavailable",
            reason=f"Experimental model {cleaned_id!r} could not be loaded: {exc}",
        )

    artifact_info = metadata.get("model_artifact") or {}
    version_label = str(
        metadata.get("model_version") or metadata.get("experiment_name") or cleaned_id
    )
    return ProductionModelState(
        available=True,
        status="experimental_ready",
        reason=EXPERIMENTAL_MODEL_WARNING,
        model=model,
        metadata=metadata,
        model_id=cleaned_id,
        model_sha256=artifact_info.get("sha256"),
        active_version=version_label,
        approval=None,
        is_experimental=True,
    )


def try_load_production_model(
    model_dir: Path,
    *,
    require_production_ready: bool = True,
    enable_experimental_model: bool = False,
    experimental_model_id: str = "exp_a_full_18",
    experiments_dir: Path | None = None,
) -> ProductionModelState:
    """Safely load an approved production model, or opt-in experimental model if explicitly enabled.

    If ``active_model.json`` exists inside ``model_dir``, this loader strictly
    follows that pointer into ``releases/<active_version>/``, verifies the
    pointer SHA-256 against the artifact and metadata, verifies feature-order
    and approval metadata, and fails closed to ``model_unavailable`` on any
    mismatch. It never falls back to another release or flat file when a
    pointer is present.

    Experimental inference (``status="experimental_ready"``, ``is_experimental=True``,
    ``production_ready=False``) is loaded ONLY when no approved production model is
    available AND ``enable_experimental_model=True`` AND ``experiments_dir`` is given.
    """
    from backend.app.model_lifecycle import (
        ACTIVE_POINTER_FILENAME,
        _is_valid_approval_record,
        resolve_release_dir,
    )

    pointer_path = model_dir / ACTIVE_POINTER_FILENAME
    if pointer_path.is_file():
        try:
            pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
            if not isinstance(pointer, dict):
                raise ValueError("active_model.json must be a JSON object.")
            active_version = pointer.get("active_version")
            pointer_sha = pointer.get("active_sha256")
            if not isinstance(active_version, str) or not active_version.strip():
                raise ValueError("active_model.json is missing a valid active_version.")
            if not isinstance(pointer_sha, str) or not pointer_sha.strip():
                raise ValueError("active_model.json is missing a valid active_sha256.")

            release_dir = resolve_release_dir(model_dir, active_version)
            model, metadata = load_model_artifacts(
                release_dir,
                expected_features=FEATURE_NAMES,
                require_production_ready=True,
                verify_sha256=True,
                reject_synthetic=True,
                require_sha256=True,
            )
            artifact_sha = (metadata.get("model_artifact") or {}).get("sha256")
            if artifact_sha != pointer_sha:
                raise ValueError(
                    "active_model.json SHA-256 does not match release metadata artifact SHA-256."
                )
            approval = metadata.get("approval")
            if not _is_valid_approval_record(approval):
                raise ValueError(
                    f"Active release {active_version!r} is missing valid approval metadata."
                )
            sanitized_approval = {
                "approved_by": approval["approved_by"],
                "approved_at": approval["approved_at"],
                "approval_note": approval["approval_note"],
                "action": approval.get("action", "activate"),
            }
            return ProductionModelState(
                available=True,
                status="ready",
                reason=None,
                model=model,
                metadata=metadata,
                model_id=str(metadata.get("model_version") or active_version),
                model_sha256=artifact_sha,
                active_version=str(metadata.get("model_version") or active_version),
                approval=sanitized_approval,
                is_experimental=False,
            )
        except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
            return ProductionModelState(
                available=False,
                status="model_unavailable",
                reason=f"Invalid active model pointer/release: {exc}",
            )

    try:
        model, metadata = load_model_artifacts(
            model_dir,
            expected_features=FEATURE_NAMES,
            require_production_ready=require_production_ready,
            verify_sha256=True,
            reject_synthetic=True,
            require_sha256=require_production_ready,
        )
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
        if enable_experimental_model and experiments_dir is not None:
            return try_load_experimental_model(experiments_dir, experimental_model_id)
        if (
            isinstance(exc, FileNotFoundError)
            and not (model_dir / MODEL_FILENAME).is_file()
            and not (model_dir / METADATA_FILENAME).is_file()
        ):
            return ProductionModelState(
                available=False,
                status="model_unavailable",
                reason=NO_APPROVED_MODEL_REASON,
            )
        return ProductionModelState(
            available=False,
            status="model_unavailable",
            reason=str(exc),
        )

    artifact_info = metadata.get("model_artifact") or {}
    model_id = str(
        metadata.get("model_version")
        or metadata.get("experiment_name")
        or metadata.get("model_type")
        or "random_forest"
    )
    is_exp = metadata.get("production_ready") is not True
    return ProductionModelState(
        available=True,
        status="experimental_ready" if is_exp else "ready",
        reason=EXPERIMENTAL_MODEL_WARNING if is_exp else None,
        model=model,
        metadata=metadata,
        model_id=model_id,
        model_sha256=artifact_info.get("sha256"),
        active_version=str(metadata.get("model_version") or model_id),
        approval=metadata.get("approval") if isinstance(metadata.get("approval"), dict) else None,
        is_experimental=is_exp,
    )


def score_url_features(
    features: dict[str, int | float],
    model: RandomForestClassifier,
    metadata: dict[str, Any],
) -> float:
    """Score a single extracted feature dict using exact metadata feature alignment.

    Returns the positive-class (``class == 1``, phishing) probability in
    ``[0.0, 1.0]``. Rejects non-finite, boolean, non-numeric, or out-of-range
    outputs instead of silently clamping them.
    """
    feature_names = metadata.get("feature_names")
    if feature_names != list(FEATURE_NAMES):
        raise ValueError(
            f"Model feature_names mismatch: {feature_names} != {list(FEATURE_NAMES)}"
        )
    row_df = pd.DataFrame(
        [[features[name] for name in FEATURE_NAMES]],
        columns=list(FEATURE_NAMES),
    )
    proba = model.predict_proba(row_df)
    classes_list = list(model.classes_)
    if 1 not in classes_list:
        raise ValueError(f"Model classes {classes_list} do not include positive class 1.")
    raw_score = proba[0][classes_list.index(1)]
    if isinstance(raw_score, (bool, np.bool_)) or not isinstance(raw_score, numbers.Real):
        raise ValueError(f"Invalid non-numeric ML probability returned: {raw_score!r}.")
    score = float(raw_score)
    if not math.isfinite(score) or score < 0.0 or score > 1.0:
        raise ValueError(
            f"Invalid ML phishing probability {score!r}; expected finite value in [0.0, 1.0]."
        )
    return score


SHORTCUT_BIAS_WARNING: Final[str] = (
    "All PhiUSIIL-trained models exhibit bare-HTTPS-homepage shortcut bias: "
    "100% of legitimate PhiUSIIL rows satisfy url_length - hostname_length == 9 "
    "(path_length=1, query_length=0, has_https=1). Even after dropping has_https, "
    "path_length, and query_length, Random Forest reconstructs the shortcut from "
    "remaining length/character features (93.9%-100% counterfactual flip rate on "
    "harmless /about, /docs, ?page=2, and http:// edits; 0.6227-0.6550 recall on "
    "HTTPS root-only phishing). Benchmark metrics do NOT prove real-world reliability."
)


def _extract_baseline_summary(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Shared baseline summary helper used for active, experiment, and release metadata."""
    return {
        name: {
            "f1": b.get("f1"),
            "precision": b.get("precision"),
            "recall": b.get("recall"),
            "roc_auc": b.get("roc_auc"),
            "false_positive_rate": b.get("false_positive_rate"),
        }
        for name, b in (data.get("baselines") or {}).items()
        if isinstance(b, dict)
    }


def _summarize_model_metadata_file(metadata_path: Path) -> dict[str, Any] | None:
    """Read a ``model_metadata.json`` strictly as JSON (never loads joblib binaries)."""
    if not metadata_path.is_file():
        return None
    try:
        data = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None

    metrics = data.get("metrics") or {}
    artifact = data.get("model_artifact") or {}
    return {
        "model_id": str(
            data.get("experiment_name")
            or metadata_path.parent.name
            or data.get("model_type")
            or "unknown"
        ),
        "model_type": data.get("model_type"),
        "trained_at": data.get("trained_at"),
        "feature_count": data.get("feature_count"),
        "feature_names": data.get("feature_names"),
        "dropped_features": data.get("dropped_features", []),
        "is_synthetic": bool(data.get("is_synthetic", False)),
        "production_ready": bool(data.get("production_ready", False)),
        "warning": data.get("warning"),
        "model_sha256": artifact.get("sha256"),
        "hyperparameters": data.get("hyperparameters"),
        "class_imbalance": data.get("class_imbalance"),
        "target_evaluation": data.get("target_evaluation"),
        "metrics": {
            "accuracy": metrics.get("accuracy"),
            "precision": metrics.get("precision"),
            "recall": metrics.get("recall"),
            "f1": metrics.get("f1"),
            "macro_f1": metrics.get("macro_f1"),
            "roc_auc": metrics.get("roc_auc"),
            "pr_auc": metrics.get("pr_auc"),
            "false_positive_rate": metrics.get("false_positive_rate"),
            "false_negative_rate": metrics.get("false_negative_rate"),
            "confusion_matrix": metrics.get("confusion_matrix"),
        },
        "baselines": _extract_baseline_summary(data),
        "top_features": (data.get("feature_importances") or [])[:10],
    }


def read_model_metrics(
    model_state: ProductionModelState,
    experiments_dir: Path | None,
    model_dir: Path | None = None,
) -> dict[str, Any]:
    """Return read-only evaluation metrics strictly from existing metadata JSON files."""
    active_summary: dict[str, Any] | None = None
    if model_state.available and model_state.metadata is not None:
        raw_meta = model_state.metadata
        metrics = raw_meta.get("metrics") or {}
        active_summary = {
            "model_id": model_state.model_id,
            "model_type": raw_meta.get("model_type"),
            "trained_at": raw_meta.get("trained_at"),
            "feature_count": raw_meta.get("feature_count"),
            "feature_names": raw_meta.get("feature_names"),
            "dropped_features": raw_meta.get("dropped_features", []),
            "is_synthetic": bool(raw_meta.get("is_synthetic", False)),
            "production_ready": bool(raw_meta.get("production_ready", False)),
            "warning": raw_meta.get("warning"),
            "model_sha256": model_state.model_sha256,
            "hyperparameters": raw_meta.get("hyperparameters"),
            "class_imbalance": raw_meta.get("class_imbalance"),
            "target_evaluation": raw_meta.get("target_evaluation"),
            "metrics": {
                "accuracy": metrics.get("accuracy"),
                "precision": metrics.get("precision"),
                "recall": metrics.get("recall"),
                "f1": metrics.get("f1"),
                "macro_f1": metrics.get("macro_f1"),
                "roc_auc": metrics.get("roc_auc"),
                "pr_auc": metrics.get("pr_auc"),
                "false_positive_rate": metrics.get("false_positive_rate"),
                "false_negative_rate": metrics.get("false_negative_rate"),
                "confusion_matrix": metrics.get("confusion_matrix"),
            },
            "baselines": _extract_baseline_summary(raw_meta),
            "top_features": (raw_meta.get("feature_importances") or [])[:10],
        }

    experiments: list[dict[str, Any]] = []
    if experiments_dir is not None and experiments_dir.is_dir():
        for child in sorted(experiments_dir.iterdir()):
            if not child.is_dir():
                continue
            summary = _summarize_model_metadata_file(child / METADATA_FILENAME)
            if summary is not None:
                experiments.append(summary)

    releases: list[dict[str, Any]] = []
    if model_dir is not None:
        releases_root = model_dir / "releases"
        if releases_root.is_dir():
            for child in sorted(releases_root.iterdir()):
                if not child.is_dir():
                    continue
                summary = _summarize_model_metadata_file(child / METADATA_FILENAME)
                if summary is not None:
                    releases.append(summary)

    has_metrics = active_summary is not None or len(experiments) > 0 or len(releases) > 0
    return {
        "status": "available" if has_metrics else "unavailable",
        "benchmark_only": True,
        "production_ready": bool(
            active_summary is not None and active_summary["production_ready"]
        ),
        "shortcut_bias_warning": SHORTCUT_BIAS_WARNING if has_metrics else None,
        "note": (
            "Metrics are read strictly from saved evaluation metadata JSON files; "
            "experimental models are never loaded for live inference."
            if has_metrics
            else "No model evaluation metadata files were found."
        ),
        "active_model": active_summary,
        "experiments": experiments,
        "releases": releases,
    }


def train_from_files(
    train_csv: Path,
    test_csv: Path,
    output_dir: Path,
    dataset_metadata_path: Path | None = None,
    random_state: int = 42,
    n_estimators: int = 300,
    max_depth: int | None = None,
    min_samples_leaf: int = 1,
    class_weight: str | None = "balanced",
    n_jobs: int = 1,
    allow_synthetic_in_root: bool = False,
    drop_features: list[str] | tuple[str, ...] | None = None,
    experiment_name: str | None = None,
    preprocessing_contract: dict[str, Any] | None = None,
    low_risk_threshold: float = DEFAULT_LOW_RISK_THRESHOLD,
    high_risk_threshold: float = DEFAULT_HIGH_RISK_THRESHOLD,
) -> tuple[Path, Path, dict[str, Any]]:
    """Load prepared train/test CSVs, train, evaluate, and save model artifacts."""
    if not train_csv.is_file():
        raise FileNotFoundError(f"Training CSV not found: {train_csv}")
    if not test_csv.is_file():
        raise FileNotFoundError(f"Test CSV not found: {test_csv}")

    train_df = pd.read_csv(train_csv)
    test_df = pd.read_csv(test_csv)

    dataset_metadata: dict[str, Any] | None = None
    if dataset_metadata_path is not None:
        if not dataset_metadata_path.is_file():
            raise FileNotFoundError(
                f"Dataset metadata JSON not found: {dataset_metadata_path}"
            )
        with dataset_metadata_path.open("r", encoding="utf-8") as handle:
            dataset_metadata = json.load(handle)

    model, metadata = train_and_evaluate(
        train_df=train_df,
        test_df=test_df,
        random_state=random_state,
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_leaf=min_samples_leaf,
        class_weight=class_weight,
        n_jobs=n_jobs,
        dataset_metadata=dataset_metadata,
        drop_features=drop_features,
        experiment_name=experiment_name,
        preprocessing_contract=preprocessing_contract,
        low_risk_threshold=low_risk_threshold,
        high_risk_threshold=high_risk_threshold,
    )
    model_path, metadata_path = save_model_artifacts(
        model=model,
        metadata=metadata,
        output_dir=output_dir,
        allow_synthetic_in_root=allow_synthetic_in_root,
    )
    with metadata_path.open("r", encoding="utf-8") as handle:
        saved_metadata = json.load(handle)
    return model_path, metadata_path, saved_metadata


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Train and evaluate a RandomForestClassifier on prepared URL feature CSVs."
        )
    )
    parser.add_argument(
        "--train-csv",
        type=Path,
        default=Path("datasets/processed/train.csv"),
        help="Path to prepared training CSV.",
    )
    parser.add_argument(
        "--test-csv",
        type=Path,
        default=Path("datasets/processed/test.csv"),
        help="Path to prepared held-out test CSV.",
    )
    parser.add_argument(
        "--dataset-metadata",
        type=Path,
        default=None,
        help="Optional path to dataset_metadata.json generated by prepare_dataset.py.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("models"),
        help="Directory to write random_forest.joblib and model_metadata.json.",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--n-estimators", type=int, default=300)
    parser.add_argument("--max-depth", type=int, default=None)
    parser.add_argument("--min-samples-leaf", type=int, default=1)
    parser.add_argument(
        "--class-weight",
        choices=("balanced", "balanced_subsample", "none"),
        default="balanced",
    )
    parser.add_argument("--n-jobs", type=int, default=1)
    parser.add_argument(
        "--experiment-name",
        default=None,
        help="Optional experiment identifier recorded in model_metadata.json.",
    )
    parser.add_argument(
        "--drop-features",
        default=None,
        help=(
            "Optional comma-separated feature names to exclude for ablation "
            "experiments (e.g., 'has_https,path_length,query_length')."
        ),
    )
    parser.add_argument(
        "--fragment-policy",
        choices=("preserve", "strip"),
        default=None,
        help=(
            "Explicit URL fragment preprocessing policy for training when dataset "
            "metadata predates preprocessing_contract (fails closed on conflict)."
        ),
    )
    parser.add_argument(
        "--low-risk-threshold",
        type=float,
        default=DEFAULT_LOW_RISK_THRESHOLD,
        help="Runtime low-risk/uncertain boundary used for threshold evaluation.",
    )
    parser.add_argument(
        "--high-risk-threshold",
        type=float,
        default=DEFAULT_HIGH_RISK_THRESHOLD,
        help="Runtime uncertain/high-risk boundary used for threshold evaluation.",
    )
    parser.add_argument(
        "--allow-synthetic-in-root",
        action="store_true",
        help="Allow writing synthetic smoke-test artifacts into root models/ directory.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    dataset_meta = args.dataset_metadata
    if dataset_meta is None:
        candidate = args.train_csv.parent / "dataset_metadata.json"
        if candidate.is_file():
            dataset_meta = candidate

    drop_list = (
        [item.strip() for item in args.drop_features.split(",") if item.strip()]
        if args.drop_features
        else None
    )

    explicit_contract = (
        build_preprocessing_contract(fragment_policy=args.fragment_policy)
        if args.fragment_policy is not None
        else None
    )
    model_path, metadata_path, metadata = train_from_files(
        train_csv=args.train_csv,
        test_csv=args.test_csv,
        output_dir=args.output_dir,
        dataset_metadata_path=dataset_meta,
        random_state=args.seed,
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        min_samples_leaf=args.min_samples_leaf,
        class_weight=args.class_weight,
        n_jobs=args.n_jobs,
        allow_synthetic_in_root=args.allow_synthetic_in_root,
        drop_features=drop_list,
        experiment_name=args.experiment_name,
        preprocessing_contract=explicit_contract,
        low_risk_threshold=args.low_risk_threshold,
        high_risk_threshold=args.high_risk_threshold,
    )

    print(f"Saved model:    {model_path}")
    print(f"Saved metadata: {metadata_path}")
    print(f"Features ({metadata['feature_count']}): {metadata['feature_names']}")
    if metadata["dropped_features"]:
        print(f"Dropped:        {metadata['dropped_features']}")
    if metadata["warning"]:
        print(f"\nWARNING: {metadata['warning']}")
    print("\n--- Class Imbalance ---")
    print(metadata["class_imbalance"]["explanation"])
    print("\n--- Baseline Comparison (Held-Out Test Set) ---")
    for name, m in (
        ("dummy_most_frequent", metadata["baselines"]["dummy_most_frequent"]),
        ("logistic_regression", metadata["baselines"]["logistic_regression"]),
        ("random_forest", metadata["metrics"]),
    ):
        roc_str = f"{m['roc_auc']:.4f}" if m["roc_auc"] is not None else "n/a"
        pr_str = f"{m['pr_auc']:.4f}" if m["pr_auc"] is not None else "n/a"
        print(
            f"{name:22s} | acc={m['accuracy']:.4f} | prec={m['precision']:.4f} | "
            f"rec={m['recall']:.4f} | f1={m['f1']:.4f} | macro_f1={m['macro_f1']:.4f} | "
            f"roc_auc={roc_str} | pr_auc={pr_str} | fpr={m['false_positive_rate']:.4f}"
        )
    print("\n--- Random Forest Confusion Matrix (rows=true [0,1], cols=pred [0,1]) ---")
    print(metadata["metrics"]["confusion_matrix"]["matrix"])
    print("\n--- Random Forest Classification Report ---")
    print(metadata["metrics"]["classification_report_text"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
