"""Versioned ML model lifecycle management: staging, evaluation audits,
explicit human approval, atomic activation, integrity checks, and rollback.

Release layout under ``model_dir`` (default ``models/``)::

    models/
      releases/
        <model_version>/
          random_forest.joblib
          model_metadata.json
      active_model.json

Security and integrity invariants:
- Every retraining run writes a brand-new, unique release directory; existing
  releases are never overwritten.
- Training always leaves ``production_ready=False`` and never updates
  ``active_model.json``.
- Production activation requires an explicit human approver identity, UTC
  timestamp, approval note, explicit confirmation flag, passing integrity and
  evaluation checks (including domain-leakage and shortcut-bias audit checks),
  and verified SHA-256 checksums.
- Rollback only accepts previously approved releases whose integrity still
  passes SHA-256 and feature-order verification, while preserving full history.
- No filesystem paths or secrets are exposed by API summary helpers.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit, urlunsplit

import joblib
import numpy as np
import pandas as pd

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.app.features import (  # noqa: E402
    FEATURE_NAMES,
    FRAGMENT_POLICY_PRESERVE,
    apply_fragment_policy,
    build_preprocessing_contract,
    extract_url_features,
    resolve_and_validate_preprocessing_contract,
)
from backend.app.model import (  # noqa: E402
    DEFAULT_HIGH_RISK_THRESHOLD,
    DEFAULT_LOW_RISK_THRESHOLD,
    DEFAULT_MODEL_DIR,
    METADATA_FILENAME,
    MODEL_FILENAME,
    TARGET_F1_SCORE,
    _dump_joblib_atomic,
    _file_sha256,
    _utc_now_iso,
    _validate_decision_thresholds,
    _validate_n_jobs,
    train_and_evaluate,
)

RELEASES_DIRNAME: Final[str] = "releases"
ACTIVE_POINTER_FILENAME: Final[str] = "active_model.json"
MAX_PRODUCTION_FPR: Final[float] = 0.05
MAX_COUNTERFACTUAL_FLIP_RATE: Final[float] = 0.20
MIN_COUNTERFACTUAL_SAMPLE: Final[int] = 10
_SAFE_VERSION_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{2,95}$"
)

COUNTERFACTUAL_PERTURBATIONS: Final[tuple[tuple[str, str], ...]] = (
    ("append_about", "/about"),
    ("append_docs_path", "/docs/getting-started"),
    ("append_query", "/?page=2&lang=en"),
    ("append_path_and_query", "/docs/guide?page=2&lang=en"),
    ("swap_https_to_http", "__SWAP_SCHEME__"),
)


def validate_version_id(version: str) -> str:
    """Validate a release version identifier and reject path traversal."""
    cleaned = version.strip()
    if not _SAFE_VERSION_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(
            f"Invalid model version identifier {version!r}. "
            "Use 3-96 chars matching [A-Za-z0-9._-] with no '..'."
        )
    return cleaned


def generate_model_version(prefix: str = "rf") -> str:
    """Generate a unique, sortable UTC-timestamped release version identifier."""
    safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "", prefix.strip()) or "rf"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    suffix = uuid.uuid4().hex[:8]
    return validate_version_id(f"{safe_prefix}-{stamp}-{suffix}")


def get_releases_dir(model_dir: Path) -> Path:
    return model_dir / RELEASES_DIRNAME


def get_active_pointer_path(model_dir: Path) -> Path:
    return model_dir / ACTIVE_POINTER_FILENAME


def resolve_release_dir(model_dir: Path, version: str) -> Path:
    """Resolve ``models/releases/<version>`` strictly inside ``releases/``."""
    safe_version = validate_version_id(version)
    releases_root = get_releases_dir(model_dir).resolve()
    candidate = (releases_root / safe_version).resolve()
    if candidate.parent != releases_root:
        raise ValueError(f"Release path escapes releases directory: {version!r}")
    return candidate


def _write_json_atomic(target: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON via same-directory temp file + ``os.replace``."""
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


def _detect_url_column(df: pd.DataFrame) -> str | None:
    for col in ("normalized_url", "submitted_url", "url", "URL"):
        if col in df.columns:
            return col
    return None


def _is_bare_https_url(url: str) -> bool:
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return False
    return (
        parsed.scheme.lower() == "https"
        and bool(parsed.netloc)
        and parsed.path in ("", "/")
        and not parsed.query
        and not parsed.fragment
    )


def _apply_perturbation(url: str, spec: str) -> str:
    parsed = urlsplit(url.strip())
    if spec == "__SWAP_SCHEME__":
        return urlunsplit(("http", parsed.netloc, "/", "", ""))
    if "?" in spec:
        path_part, query_part = spec.split("?", 1)
        return urlunsplit((parsed.scheme, parsed.netloc, path_part, query_part, ""))
    return urlunsplit((parsed.scheme, parsed.netloc, spec, "", ""))


def _predict_pos_proba(
    model: Any,
    urls: list[str],
    feature_names: tuple[str, ...],
    *,
    fragment_policy: str = FRAGMENT_POLICY_PRESERVE,
) -> np.ndarray:
    rows = [
        [
            extract_url_features(apply_fragment_policy(url, fragment_policy))[name]
            for name in feature_names
        ]
        for url in urls
    ]
    frame = pd.DataFrame(rows, columns=list(feature_names))
    proba = model.predict_proba(frame)
    classes = list(model.classes_)
    if 1 not in classes:
        return np.zeros(len(urls), dtype=float)
    return np.asarray(proba[:, classes.index(1)], dtype=float)


def _is_valid_rate(value: Any) -> bool:
    """Return True iff ``value`` is a finite non-bool number in ``[0.0, 1.0]``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    numeric = float(value)
    return math.isfinite(numeric) and 0.0 <= numeric <= 1.0


def _validate_unit_interval(value: Any, name: str) -> float:
    """Validate that threshold ``value`` is a finite non-bool number in ``[0.0, 1.0]``."""
    if not _is_valid_rate(value):
        raise ValueError(
            f"{name} must be a finite number within [0.0, 1.0]; got {value!r}."
        )
    return float(value)


def _parse_cli_flip_rate(raw_value: str) -> float:
    """Argparse type validator for ``--max-flip-rate`` within ``[0.0, 1.0]``."""
    try:
        parsed = float(raw_value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"--max-flip-rate must be a finite number within [0.0, 1.0]; got {raw_value!r}."
        ) from exc
    if not _is_valid_rate(parsed):
        raise argparse.ArgumentTypeError(
            f"--max-flip-rate must be a finite number within [0.0, 1.0]; got {raw_value!r}."
        )
    return parsed


def run_shortcut_bias_audit(
    model: Any,
    test_df: pd.DataFrame,
    feature_names: tuple[str, ...] | list[str],
    *,
    threshold: float = 0.5,
    low_risk_threshold: float = DEFAULT_LOW_RISK_THRESHOLD,
    high_risk_threshold: float = DEFAULT_HIGH_RISK_THRESHOLD,
    max_samples: int = 2000,
    max_flip_rate: float = MAX_COUNTERFACTUAL_FLIP_RATE,
    min_samples: int = MIN_COUNTERFACTUAL_SAMPLE,
    random_state: int = 42,
    fragment_policy: str = FRAGMENT_POLICY_PRESERVE,
) -> dict[str, Any]:
    """Run offline counterfactual shortcut-bias audit on held-out legitimate URLs.

    Applies harmless structural edits (appending ``/about``, ``/docs/...``,
    ``/?page=2&lang=en``, or switching ``https://`` to ``http://``) strictly to
    URL strings (zero network access). Evaluates flip sensitivity at the legacy
    ``0.50`` threshold AND at the runtime decision boundaries
    (``low_risk_threshold`` and ``high_risk_threshold``) using ``score >= t``
    semantics matching ``backend.app.decision.evaluate_url``. Never fabricates
    a passing result when URL strings or sufficient bare-HTTPS legitimate rows
    are unavailable.
    """
    max_flip_rate = _validate_unit_interval(max_flip_rate, "max_flip_rate")
    threshold = _validate_unit_interval(threshold, "threshold")
    low_thresh, high_thresh = _validate_decision_thresholds(
        low_risk_threshold, high_risk_threshold
    )
    feat_tuple = tuple(feature_names)
    url_col = _detect_url_column(test_df)
    if url_col is None:
        return {
            "status": "unavailable",
            "passed": False,
            "reason": (
                "Held-out test dataframe does not contain a URL string column "
                "(expected normalized_url, submitted_url, url, or URL)."
            ),
            "sample_count": 0,
            "max_flip_rate_threshold": max_flip_rate,
            "max_observed_flip_rate": None,
            "decision_thresholds": {
                "legacy_threshold": threshold,
                "low_risk_threshold": low_thresh,
                "high_risk_threshold": high_thresh,
            },
            "perturbations": {},
        }

    legit_urls = [
        str(val).strip()
        for val in test_df.loc[test_df["label"] == 0, url_col].dropna().tolist()
        if str(val).strip()
    ]
    bare_https_legit = [u for u in legit_urls if _is_bare_https_url(u)]

    if len(bare_https_legit) < min_samples:
        return {
            "status": "inconclusive",
            "passed": False,
            "reason": (
                f"Insufficient bare HTTPS legitimate URLs ({len(bare_https_legit)} < "
                f"{min_samples}) for counterfactual shortcut-bias audit."
            ),
            "sample_count": len(bare_https_legit),
            "max_flip_rate_threshold": max_flip_rate,
            "max_observed_flip_rate": None,
            "decision_thresholds": {
                "legacy_threshold": threshold,
                "low_risk_threshold": low_thresh,
                "high_risk_threshold": high_thresh,
            },
            "perturbations": {},
        }

    rng = np.random.default_rng(random_state)
    if len(bare_https_legit) > max_samples:
        indices = sorted(
            rng.choice(len(bare_https_legit), size=max_samples, replace=False).tolist()
        )
        sample_urls = [bare_https_legit[i] for i in indices]
    else:
        sample_urls = bare_https_legit

    base_proba = _predict_pos_proba(
        model, sample_urls, feat_tuple, fragment_policy=fragment_policy
    )

    def _baseline_stats(thresh: float) -> tuple[np.ndarray, int, float]:
        flagged = base_proba >= thresh
        unflagged = ~flagged
        return unflagged, int(np.sum(unflagged)), float(np.mean(flagged))

    def _perturbation_flip(
        pert_proba: np.ndarray,
        unflagged_mask: np.ndarray,
        unflagged_count: int,
        thresh: float,
    ) -> dict[str, float | int]:
        flagged = pert_proba >= thresh
        flag_rate = float(np.mean(flagged))
        if unflagged_count > 0:
            flips = int(np.sum(unflagged_mask & flagged))
            flip_rate = float(flips / unflagged_count)
        else:
            flips = 0
            flip_rate = 1.0
        return {
            "flag_rate": round(flag_rate, 4),
            "flipped_count": flips,
            "flip_rate": round(flip_rate, 4),
        }

    base_unflagged_leg, unflagged_leg_count, base_flag_rate_leg = _baseline_stats(threshold)
    base_unflagged_low, unflagged_low_count, base_flag_rate_low = _baseline_stats(low_thresh)
    base_unflagged_high, unflagged_high_count, base_flag_rate_high = _baseline_stats(high_thresh)

    perturbation_results: dict[str, dict[str, Any]] = {}
    max_flip_legacy = 0.0
    max_flip_low = 0.0
    max_flip_high = 0.0
    for name, spec in COUNTERFACTUAL_PERTURBATIONS:
        perturbed_urls = [_apply_perturbation(u, spec) for u in sample_urls]
        pert_proba = _predict_pos_proba(
            model, perturbed_urls, feat_tuple, fragment_policy=fragment_policy
        )
        mean_proba = float(np.mean(pert_proba))
        leg_stats = _perturbation_flip(
            pert_proba, base_unflagged_leg, unflagged_leg_count, threshold
        )
        low_stats = _perturbation_flip(
            pert_proba, base_unflagged_low, unflagged_low_count, low_thresh
        )
        high_stats = _perturbation_flip(
            pert_proba, base_unflagged_high, unflagged_high_count, high_thresh
        )
        max_flip_legacy = max(max_flip_legacy, float(leg_stats["flip_rate"]))
        max_flip_low = max(max_flip_low, float(low_stats["flip_rate"]))
        max_flip_high = max(max_flip_high, float(high_stats["flip_rate"]))
        perturbation_results[name] = {
            "flag_rate": leg_stats["flag_rate"],
            "mean_probability": round(mean_proba, 4),
            "flipped_count": leg_stats["flipped_count"],
            "flip_rate": leg_stats["flip_rate"],
            "at_low_risk_threshold": low_stats,
            "at_high_risk_threshold": high_stats,
        }

    # Worst-case flip rate across legacy 0.50 and runtime low/high decision boundaries.
    max_observed_flip = max(max_flip_legacy, max_flip_low, max_flip_high)
    all_unflagged_present = (
        unflagged_leg_count > 0
        and unflagged_low_count > 0
        and unflagged_high_count > 0
    )
    passed = bool(all_unflagged_present and max_observed_flip <= max_flip_rate)
    return {
        "status": "passed" if passed else "failed",
        "passed": passed,
        "reason": (
            "Counterfactual harmless URL perturbations remained within flip-rate limit "
            "across legacy and runtime decision thresholds."
            if passed
            else (
                f"Shortcut-bias sensitivity exceeded threshold: max flip rate "
                f"{max_observed_flip:.4f} > {max_flip_rate:.4f} "
                f"(legacy={max_flip_legacy:.4f}, low={max_flip_low:.4f}, "
                f"high={max_flip_high:.4f})."
            )
        ),
        "url_column": url_col,
        "sample_count": len(sample_urls),
        "originally_unflagged_count": unflagged_leg_count,
        "threshold": threshold,
        "baseline_flag_rate": round(base_flag_rate_leg, 4),
        "baseline_mean_probability": round(float(np.mean(base_proba)), 4),
        "decision_thresholds": {
            "legacy_threshold": threshold,
            "low_risk_threshold": low_thresh,
            "high_risk_threshold": high_thresh,
        },
        "originally_unflagged_counts": {
            "legacy_threshold": unflagged_leg_count,
            "low_risk_threshold": unflagged_low_count,
            "high_risk_threshold": unflagged_high_count,
        },
        "baseline_flag_rates": {
            "legacy_threshold": round(base_flag_rate_leg, 4),
            "low_risk_threshold": round(base_flag_rate_low, 4),
            "high_risk_threshold": round(base_flag_rate_high, 4),
        },
        "threshold_flip_rates": {
            "legacy_threshold": round(max_flip_legacy, 4),
            "low_risk_threshold": round(max_flip_low, 4),
            "high_risk_threshold": round(max_flip_high, 4),
        },
        "max_flip_rate_threshold": max_flip_rate,
        "max_observed_flip_rate": round(max_observed_flip, 4),
        "perturbations": perturbation_results,
    }


def _is_strict_non_negative_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _recompute_binary_metrics_from_cm(
    block: Any,
) -> tuple[dict[str, float], int] | None:
    """Validate confusion matrix and recompute binary metrics without trusting summary floats."""
    if not isinstance(block, dict):
        return None
    cm = block.get("confusion_matrix")
    if not isinstance(cm, dict):
        return None
    tn = cm.get("tn")
    fp = cm.get("fp")
    fn = cm.get("fn")
    tp = cm.get("tp")
    if not all(_is_strict_non_negative_int(v) for v in (tn, fp, fn, tp)):
        return None
    total = tn + fp + fn + tp
    if total <= 0:
        return None
    if not all(
        _is_valid_rate(block.get(field))
        for field in (
            "precision",
            "recall",
            "f1",
            "false_positive_rate",
            "false_negative_rate",
        )
    ):
        return None
    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = (
        float((2.0 * precision * recall) / (precision + recall))
        if (precision + recall) > 0.0
        else 0.0
    )
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    for field, expected in (
        ("precision", precision),
        ("recall", recall),
        ("f1", f1),
        ("false_positive_rate", fpr),
        ("false_negative_rate", fnr),
    ):
        if abs(float(block[field]) - expected) > 1e-6:
            return None
    return (
        {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "false_positive_rate": fpr,
            "false_negative_rate": fnr,
            "pos_pred": float(fp + tp),
        },
        total,
    )


def _validate_runtime_threshold_evaluation(
    metadata: dict[str, Any],
    *,
    expected_low: float,
    expected_high: float,
) -> tuple[bool, dict[str, float] | None, list[str]]:
    """Strictly validate runtime-aligned evaluation metadata and recalculate metrics.

    Never trusts stored ``passed`` flags or legacy 0.50 metrics. Fails closed on
    missing, malformed, non-finite, inconsistent, or threshold-mismatched data.
    """
    errors: list[str] = []
    eval_thresholds = metadata.get("evaluation_thresholds")
    if not isinstance(eval_thresholds, dict):
        return False, None, ["missing_evaluation_thresholds"]

    meta_low = eval_thresholds.get("low_risk_threshold")
    meta_high = eval_thresholds.get("high_risk_threshold")
    try:
        m_low, m_high = _validate_decision_thresholds(meta_low, meta_high)  # type: ignore[arg-type]
    except ValueError:
        return False, None, ["invalid_evaluation_thresholds"]

    if not (
        math.isclose(m_low, expected_low, abs_tol=1e-12)
        and math.isclose(m_high, expected_high, abs_tol=1e-12)
    ):
        return False, None, ["evaluation_threshold_mismatch"]

    metrics = metadata.get("metrics")
    if not isinstance(metrics, dict):
        return False, None, ["missing_metrics"]
    te = metrics.get("threshold_evaluation")
    if not isinstance(te, dict):
        return False, None, ["missing_threshold_evaluation"]

    te_thresholds = te.get("thresholds")
    if not isinstance(te_thresholds, dict):
        return False, None, ["missing_threshold_evaluation_thresholds"]
    try:
        t_low, t_high = _validate_decision_thresholds(
            te_thresholds.get("low_risk_threshold"),  # type: ignore[arg-type]
            te_thresholds.get("high_risk_threshold"),  # type: ignore[arg-type]
        )
    except ValueError:
        return False, None, ["invalid_threshold_evaluation_thresholds"]

    if not (
        math.isclose(t_low, expected_low, abs_tol=1e-12)
        and math.isclose(t_high, expected_high, abs_tol=1e-12)
    ):
        return False, None, ["threshold_evaluation_mismatch"]

    if not _is_valid_rate(te.get("brier_score")):
        errors.append("invalid_brier_score")

    low_recalc = _recompute_binary_metrics_from_cm(te.get("low_threshold"))
    high_recalc = _recompute_binary_metrics_from_cm(te.get("high_threshold"))
    if low_recalc is None:
        errors.append("invalid_low_threshold_metrics")
    if high_recalc is None:
        errors.append("invalid_high_threshold_metrics")

    abs_reg = te.get("abstention_region")
    if not isinstance(abs_reg, dict):
        errors.append("missing_abstention_region")
    elif low_recalc is not None and high_recalc is not None:
        low_metrics, low_total = low_recalc
        high_metrics, high_total = high_recalc
        int_fields = (
            "total_samples",
            "low_risk_count",
            "uncertain_count",
            "high_risk_count",
            "decisive_count",
            "uncertain_legitimate_count",
            "uncertain_phishing_count",
        )
        if not all(_is_strict_non_negative_int(abs_reg.get(k)) for k in int_fields):
            errors.append("invalid_abstention_counts")
        else:
            total = int(abs_reg["total_samples"])
            low_c = int(abs_reg["low_risk_count"])
            unc_c = int(abs_reg["uncertain_count"])
            high_c = int(abs_reg["high_risk_count"])
            dec_c = int(abs_reg["decisive_count"])
            unc_l = int(abs_reg["uncertain_legitimate_count"])
            unc_p = int(abs_reg["uncertain_phishing_count"])
            if (
                total <= 0
                or total != low_total
                or total != high_total
                or (low_c + unc_c + high_c) != total
                or dec_c != (low_c + high_c)
                or (unc_l + unc_p) != unc_c
                or int(high_metrics["pos_pred"]) != high_c
                or int(low_metrics["pos_pred"]) != (unc_c + high_c)
            ):
                errors.append("inconsistent_abstention_counts")
            else:
                abs_rate = abs_reg.get("abstention_rate")
                cov = abs_reg.get("coverage")
                if not (
                    _is_valid_rate(abs_rate)
                    and _is_valid_rate(cov)
                    and abs(float(abs_rate) - (unc_c / total)) <= 1e-6
                    and abs(float(cov) - (dec_c / total)) <= 1e-6
                ):
                    errors.append("invalid_abstention_rates")

    shortcut_raw = metadata.get("shortcut_bias_audit")
    if isinstance(shortcut_raw, dict) and "decision_thresholds" in shortcut_raw:
        s_dt = shortcut_raw.get("decision_thresholds")
        if not isinstance(s_dt, dict):
            errors.append("invalid_shortcut_decision_thresholds")
        else:
            try:
                s_low, s_high = _validate_decision_thresholds(
                    s_dt.get("low_risk_threshold"),  # type: ignore[arg-type]
                    s_dt.get("high_risk_threshold"),  # type: ignore[arg-type]
                )
                if not (
                    math.isclose(s_low, expected_low, abs_tol=1e-12)
                    and math.isclose(s_high, expected_high, abs_tol=1e-12)
                ):
                    errors.append("shortcut_decision_threshold_mismatch")
            except ValueError:
                errors.append("invalid_shortcut_decision_thresholds")

    if errors or high_recalc is None:
        return False, None, errors
    return True, high_recalc[0], []


def _validate_baselines_metadata(
    metadata: dict[str, Any],
) -> tuple[bool, float | None, float | None, list[str]]:
    """Validate required baseline metrics and recompute F1 gains without trusting summary claims."""
    errors: list[str] = []
    baselines = metadata.get("baselines")
    if not isinstance(baselines, dict) or not baselines:
        return False, None, None, ["missing_or_empty_baselines"]

    metrics = metadata.get("metrics")
    if not isinstance(metrics, dict) or not _is_valid_rate(metrics.get("f1")):
        return False, None, None, ["invalid_model_f1_for_baseline_comparison"]
    model_f1 = float(metrics["f1"])

    required_baselines = ("dummy_most_frequent", "logistic_regression")
    baseline_f1s: dict[str, float] = {}
    for bname in required_baselines:
        bdata = baselines.get(bname)
        if not isinstance(bdata, dict) or not bdata:
            errors.append(f"missing_baseline_{bname}")
            continue
        for field in ("f1", "precision", "recall", "false_positive_rate"):
            if not _is_valid_rate(bdata.get(field)):
                errors.append(f"invalid_baseline_{bname}_{field}")
        if _is_valid_rate(bdata.get("f1")):
            baseline_f1s[bname] = float(bdata["f1"])

    if errors:
        return False, None, None, errors

    recalc_gain_dummy = float(model_f1 - baseline_f1s["dummy_most_frequent"])
    recalc_gain_logreg = float(model_f1 - baseline_f1s["logistic_regression"])

    comp = metadata.get("baseline_comparison")
    if not isinstance(comp, dict):
        return False, None, None, ["missing_baseline_comparison"]
    stored_dummy = comp.get("f1_gain_over_dummy")
    stored_logreg = comp.get("f1_gain_over_logistic_regression")
    if not (_is_finite_number(stored_dummy) and _is_finite_number(stored_logreg)):
        return False, None, None, ["invalid_baseline_comparison_gains"]
    if (
        abs(float(stored_dummy) - recalc_gain_dummy) > 1e-6
        or abs(float(stored_logreg) - recalc_gain_logreg) > 1e-6
    ):
        return False, None, None, ["baseline_comparison_gain_mismatch"]

    return True, recalc_gain_dummy, recalc_gain_logreg, []


def _validate_split_scope_compatibility(metadata: dict[str, Any]) -> tuple[bool, list[str]]:
    """Require explicit compatible ``registered`` split scope across leakage and dataset metadata."""
    leakage = metadata.get("leakage_check")
    if not isinstance(leakage, dict):
        return False, ["missing_leakage_check"]
    leak_scope = leakage.get("split_scope")
    if leak_scope != "registered":
        return False, [f"incompatible_or_missing_split_scope:{leak_scope!r}"]
    if leakage.get("checked") is not True or leakage.get("domain_overlap") != 0:
        return False, ["leakage_check_not_verified"]
    if leakage.get("registered_domain_isolated") is not True:
        return False, ["registered_domain_isolation_not_verified"]
    ds_summary = metadata.get("dataset_summary")
    if isinstance(ds_summary, dict) and isinstance(ds_summary.get("split"), dict):
        ds_scope = ds_summary["split"].get("group_scope")
        if ds_scope is not None and ds_scope != leak_scope:
            return False, [f"dataset_split_scope_mismatch:{ds_scope!r}!={leak_scope!r}"]
        if ds_summary["split"].get("registered_domain_isolated") is False:
            return False, ["dataset_registered_domain_isolation_false"]
    return True, []


def evaluate_promotion_checks(
    metadata: dict[str, Any],
    *,
    min_f1: float = TARGET_F1_SCORE,
    max_fpr: float = MAX_PRODUCTION_FPR,
    max_flip_rate: float = MAX_COUNTERFACTUAL_FLIP_RATE,
    expected_low_risk_threshold: float = DEFAULT_LOW_RISK_THRESHOLD,
    expected_high_risk_threshold: float = DEFAULT_HIGH_RISK_THRESHOLD,
) -> dict[str, Any]:
    """Compute objective pass/fail gates required prior to human activation.

    Production F1 and FPR are evaluated strictly from recalculated,
    runtime-aligned ``metrics.threshold_evaluation.high_threshold`` values
    matching ``expected_low_risk_threshold`` / ``expected_high_risk_threshold``;
    legacy 0.50 metrics alone can never authorize production promotion.
    """
    enforced_max_flip_rate = _validate_unit_interval(max_flip_rate, "max_flip_rate")
    exp_low, exp_high = _validate_decision_thresholds(
        expected_low_risk_threshold, expected_high_risk_threshold
    )
    leakage = metadata.get("leakage_check") or {}
    shortcut_raw = metadata.get("shortcut_bias_audit")
    shortcut = shortcut_raw if isinstance(shortcut_raw, dict) else {}

    observed_flip_rate = shortcut.get("max_observed_flip_rate")

    # Enforce hard flip-rate ceiling independently of any stored audit threshold
    # or boolean flag; reject missing, bool, non-numeric, non-finite, or out-of-range values.
    threshold_flips = shortcut.get("threshold_flip_rates")
    threshold_flips_ok = True
    if threshold_flips is not None:
        if not isinstance(threshold_flips, dict) or not threshold_flips:
            threshold_flips_ok = False
        else:
            for rate_val in threshold_flips.values():
                if not _is_valid_rate(rate_val) or float(rate_val) > enforced_max_flip_rate:
                    threshold_flips_ok = False
                    break

    shortcut_audit_passed = bool(
        shortcut.get("passed") is True
        and _is_valid_rate(observed_flip_rate)
        and float(observed_flip_rate) <= enforced_max_flip_rate
        and threshold_flips_ok
    )

    runtime_eval_valid, high_recalc, runtime_eval_errors = (
        _validate_runtime_threshold_evaluation(
            metadata,
            expected_low=exp_low,
            expected_high=exp_high,
        )
    )
    baselines_valid, recalc_gain_dummy, recalc_gain_logreg, baseline_errors = (
        _validate_baselines_metadata(metadata)
    )
    split_scope_ok, split_scope_errors = _validate_split_scope_compatibility(metadata)

    try:
        resolve_and_validate_preprocessing_contract(
            metadata, allow_legacy_missing=False
        )
        preprocessing_contract_valid = True
    except ValueError:
        preprocessing_contract_valid = False

    checks = {
        "not_synthetic": metadata.get("is_synthetic") is False,
        "canonical_features": metadata.get("feature_names") == list(FEATURE_NAMES),
        "preprocessing_contract_valid": preprocessing_contract_valid,
        "leakage_free": bool(
            leakage.get("checked") is True and leakage.get("domain_overlap") == 0
        ),
        "split_scope_compatible": split_scope_ok,
        "runtime_threshold_evaluation_valid": runtime_eval_valid,
        "meets_target_f1": bool(
            runtime_eval_valid
            and high_recalc is not None
            and high_recalc["f1"] >= min_f1
        ),
        "max_fpr_ok": bool(
            runtime_eval_valid
            and high_recalc is not None
            and high_recalc["false_positive_rate"] <= max_fpr
        ),
        "baselines_valid": baselines_valid,
        "beats_baselines": bool(
            baselines_valid
            and recalc_gain_dummy is not None
            and recalc_gain_logreg is not None
            and recalc_gain_dummy > 0.0
            and recalc_gain_logreg >= 0.0
        ),
        "shortcut_bias_audit_passed": shortcut_audit_passed,
    }
    all_passed = all(checks.values())
    failed_reasons = [name for name, ok in checks.items() if not ok]
    return {
        "checks": checks,
        "governing_metrics": {
            "source": "metrics.threshold_evaluation.high_threshold",
            "expected_low_risk_threshold": exp_low,
            "expected_high_risk_threshold": exp_high,
            "recalculated_high_threshold_f1": (
                high_recalc["f1"] if high_recalc is not None else None
            ),
            "recalculated_high_threshold_fpr": (
                high_recalc["false_positive_rate"] if high_recalc is not None else None
            ),
            "validation_errors": runtime_eval_errors,
            "baseline_validation_errors": baseline_errors,
            "split_scope_validation_errors": split_scope_errors,
            "abstention_limit_policy": "no_arbitrary_cutoff_validated_only",
        },
        "thresholds": {
            "min_f1": min_f1,
            "max_fpr": max_fpr,
            "max_counterfactual_flip_rate": enforced_max_flip_rate,
            "expected_low_risk_threshold": exp_low,
            "expected_high_risk_threshold": exp_high,
        },
        "all_passed": all_passed,
        "failed_checks": failed_reasons,
    }


def _is_valid_approval_record(approval: Any) -> bool:
    if not isinstance(approval, dict):
        return False
    return all(
        isinstance(approval.get(field), str) and bool(approval[field].strip())
        for field in ("approved_by", "approved_at", "approval_note")
    )


def retrain_versioned_release(
    *,
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    model_dir: Path = DEFAULT_MODEL_DIR,
    version: str | None = None,
    dataset_metadata: dict[str, Any] | None = None,
    random_state: int = 42,
    n_estimators: int = 300,
    max_depth: int | None = None,
    min_samples_leaf: int = 1,
    class_weight: str | None = "balanced",
    n_jobs: int = 1,
    is_synthetic: bool = False,
    drop_features: list[str] | tuple[str, ...] | None = None,
    min_f1: float = TARGET_F1_SCORE,
    max_fpr: float = MAX_PRODUCTION_FPR,
    max_flip_rate: float = MAX_COUNTERFACTUAL_FLIP_RATE,
    min_audit_samples: int = MIN_COUNTERFACTUAL_SAMPLE,
    preprocessing_contract: dict[str, Any] | None = None,
    low_risk_threshold: float = DEFAULT_LOW_RISK_THRESHOLD,
    high_risk_threshold: float = DEFAULT_HIGH_RISK_THRESHOLD,
) -> tuple[str, Path, dict[str, Any]]:
    """Train, audit, and stage a unique versioned release without activating it."""
    validated_flip_rate = _validate_unit_interval(max_flip_rate, "max_flip_rate")
    n_jobs = _validate_n_jobs(n_jobs)
    low_thresh, high_thresh = _validate_decision_thresholds(
        low_risk_threshold, high_risk_threshold
    )
    model_version = validate_version_id(version) if version else generate_model_version()
    release_dir = resolve_release_dir(model_dir, model_version)
    if release_dir.exists():
        raise FileExistsError(
            f"Model release {model_version!r} already exists; refusing to overwrite."
        )

    model, metadata = train_and_evaluate(
        train_df=train_df,
        test_df=test_df,
        random_state=random_state,
        n_estimators=n_estimators,
        max_depth=max_depth,
        min_samples_leaf=min_samples_leaf,
        class_weight=class_weight,
        n_jobs=n_jobs,
        is_synthetic=is_synthetic,
        dataset_metadata=dataset_metadata,
        drop_features=drop_features,
        experiment_name=model_version,
        preprocessing_contract=preprocessing_contract,
        low_risk_threshold=low_thresh,
        high_risk_threshold=high_thresh,
    )

    contract = resolve_and_validate_preprocessing_contract(
        metadata, allow_legacy_missing=False
    )
    audit_result = run_shortcut_bias_audit(
        model,
        test_df,
        metadata["feature_names"],
        low_risk_threshold=low_thresh,
        high_risk_threshold=high_thresh,
        max_flip_rate=validated_flip_rate,
        min_samples=min_audit_samples,
        random_state=random_state,
        fragment_policy=contract["fragment_policy"],
    )

    full_metadata = dict(metadata)
    full_metadata["model_version"] = model_version
    full_metadata["lifecycle_status"] = "experimental"
    full_metadata["production_ready"] = False
    full_metadata["approval"] = None
    full_metadata["approval_history"] = []
    full_metadata["shortcut_bias_audit"] = audit_result
    # Never let a relaxed retrain CLI threshold weaken production promotion checks.
    effective_gate_flip_rate = min(validated_flip_rate, MAX_COUNTERFACTUAL_FLIP_RATE)
    full_metadata["promotion_checks"] = evaluate_promotion_checks(
        full_metadata,
        min_f1=min_f1,
        max_fpr=max_fpr,
        max_flip_rate=effective_gate_flip_rate,
        expected_low_risk_threshold=low_thresh,
        expected_high_risk_threshold=high_thresh,
    )

    # Stage artifacts into a sibling temporary directory and promote atomically
    # so a partial write failure never leaves a corrupt release directory behind.
    release_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(
        tempfile.mkdtemp(prefix=f".staging-{model_version}-", dir=str(release_dir.parent))
    )
    try:
        staged_model_path = staging_dir / MODEL_FILENAME
        staged_metadata_path = staging_dir / METADATA_FILENAME
        _dump_joblib_atomic(model, staged_model_path)
        full_metadata["model_artifact"] = {
            "filename": MODEL_FILENAME,
            "sha256": _file_sha256(staged_model_path),
            "size_bytes": staged_model_path.stat().st_size,
        }
        _write_json_atomic(staged_metadata_path, full_metadata)
        if release_dir.exists():
            raise FileExistsError(
                f"Model release {model_version!r} already exists; refusing to overwrite."
            )
        os.replace(staging_dir, release_dir)
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    return model_version, release_dir, full_metadata


def _load_active_pointer(model_dir: Path) -> dict[str, Any] | None:
    pointer_path = get_active_pointer_path(model_dir)
    if not pointer_path.is_file():
        return None
    data = json.loads(pointer_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("active_model.json must be a JSON object.")
    return data


def _verify_release_integrity(
    model_dir: Path,
    version: str,
    *,
    require_checks_passed: bool = True,
    require_prior_approval: bool = False,
    expected_low_risk_threshold: float = DEFAULT_LOW_RISK_THRESHOLD,
    expected_high_risk_threshold: float = DEFAULT_HIGH_RISK_THRESHOLD,
) -> tuple[Path, dict[str, Any], str]:
    release_dir = resolve_release_dir(model_dir, version)
    model_path = release_dir / MODEL_FILENAME
    metadata_path = release_dir / METADATA_FILENAME
    if not model_path.is_file():
        raise FileNotFoundError(f"Release model binary not found for version {version!r}.")
    if not metadata_path.is_file():
        raise FileNotFoundError(f"Release metadata not found for version {version!r}.")

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if metadata.get("is_synthetic") is True:
        raise ValueError(f"Release {version!r} is synthetic and cannot be activated.")
    if metadata.get("feature_names") != list(FEATURE_NAMES):
        raise ValueError(
            f"Release {version!r} feature_names mismatch: "
            f"{metadata.get('feature_names')} != {list(FEATURE_NAMES)}"
        )

    artifact = metadata.get("model_artifact") or {}
    expected_sha = artifact.get("sha256")
    if not expected_sha or not isinstance(expected_sha, str):
        raise ValueError(f"Release {version!r} metadata is missing model_artifact.sha256.")
    actual_sha = _file_sha256(model_path)
    if actual_sha != expected_sha:
        raise ValueError(
            f"SHA-256 verification failed for release {version!r}: "
            f"expected {expected_sha}, got {actual_sha}."
        )

    if require_checks_passed:
        recomputed = evaluate_promotion_checks(
            metadata,
            expected_low_risk_threshold=expected_low_risk_threshold,
            expected_high_risk_threshold=expected_high_risk_threshold,
        )
        if not recomputed["all_passed"]:
            raise ValueError(
                f"Release {version!r} failed promotion checks: "
                f"{recomputed['failed_checks']}"
            )

    if require_prior_approval:
        if metadata.get("production_ready") is not True or not _is_valid_approval_record(
            metadata.get("approval")
        ):
            raise ValueError(
                f"Release {version!r} was never approved; rollback refused."
            )

    loaded_model = joblib.load(model_path)
    if not hasattr(loaded_model, "predict_proba") or 1 not in list(
        getattr(loaded_model, "classes_", [])
    ):
        raise ValueError(f"Release {version!r} artifact is not a binary probability model.")

    return release_dir, metadata, actual_sha


def activate_release(
    *,
    model_dir: Path = DEFAULT_MODEL_DIR,
    version: str,
    approved_by: str,
    approval_note: str,
    confirm_approval: bool = False,
    expected_low_risk_threshold: float = DEFAULT_LOW_RISK_THRESHOLD,
    expected_high_risk_threshold: float = DEFAULT_HIGH_RISK_THRESHOLD,
) -> dict[str, Any]:
    """Explicitly approve and activate a staged release after full checks."""
    safe_version = validate_version_id(version)
    approver = approved_by.strip()
    note = approval_note.strip()
    if not confirm_approval:
        raise ValueError(
            "Explicit production approval confirmation is required (confirm_approval=True)."
        )
    if not approver:
        raise ValueError("Human approval identity (approved_by) is required.")
    if not note:
        raise ValueError("Approval note (approval_note) is required.")

    release_dir, metadata, actual_sha = _verify_release_integrity(
        model_dir,
        safe_version,
        require_checks_passed=True,
        require_prior_approval=False,
        expected_low_risk_threshold=expected_low_risk_threshold,
        expected_high_risk_threshold=expected_high_risk_threshold,
    )

    existing_pointer = _load_active_pointer(model_dir)
    previous_version = (
        existing_pointer.get("active_version") if existing_pointer else None
    )
    history = list(existing_pointer.get("history", [])) if existing_pointer else []

    approved_at = _utc_now_iso()
    approval_record = {
        "approved_by": approver,
        "approved_at": approved_at,
        "approval_note": note,
        "action": "activate",
    }

    metadata_path = release_dir / METADATA_FILENAME
    orig_metadata_bytes = metadata_path.read_bytes()
    updated_metadata = dict(metadata)
    updated_metadata["production_ready"] = True
    updated_metadata["lifecycle_status"] = "approved"
    updated_metadata["approval"] = approval_record
    approval_history = list(updated_metadata.get("approval_history") or [])
    approval_history.append(approval_record)
    updated_metadata["approval_history"] = approval_history

    event = {
        "action": "activate",
        "version": safe_version,
        "previous_version": previous_version,
        "actor": approver,
        "timestamp": approved_at,
        "note": note,
        "model_sha256": actual_sha,
    }
    history.append(event)
    pointer_payload = {
        "schema_version": "1.0.0",
        "active_version": safe_version,
        "active_sha256": actual_sha,
        "activated_at": approved_at,
        "activated_by": approver,
        "approval_note": note,
        "action": "activate",
        "previous_version": previous_version,
        "history": history,
    }
    _write_json_atomic(metadata_path, updated_metadata)
    try:
        _write_json_atomic(get_active_pointer_path(model_dir), pointer_payload)
    except Exception:
        # Roll back release metadata so a failed pointer swap never leaves
        # production_ready=True on an unactivated release.
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{METADATA_FILENAME}.rollback.",
            suffix=".tmp",
            dir=str(release_dir),
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(orig_metadata_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, metadata_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise
    return pointer_payload


def rollback_release(
    *,
    model_dir: Path = DEFAULT_MODEL_DIR,
    target_version: str,
    rolled_back_by: str,
    reason: str,
    confirm_rollback: bool = False,
) -> dict[str, Any]:
    """Roll back ``active_model.json`` strictly to a previously approved release."""
    safe_target = validate_version_id(target_version)
    actor = rolled_back_by.strip()
    note = reason.strip()
    if not confirm_rollback:
        raise ValueError(
            "Explicit rollback confirmation is required (confirm_rollback=True)."
        )
    if not actor:
        raise ValueError("Rollback actor identity (rolled_back_by) is required.")
    if not note:
        raise ValueError("Rollback reason is required.")

    existing_pointer = _load_active_pointer(model_dir)
    if existing_pointer is None:
        raise ValueError("No active_model.json pointer exists; cannot roll back.")
    history = list(existing_pointer.get("history", []))
    approved_versions = {
        entry.get("version")
        for entry in history
        if isinstance(entry, dict) and entry.get("action") == "activate"
    }
    if safe_target not in approved_versions:
        raise ValueError(
            f"Release {safe_target!r} is not in activation history; rollback refused."
        )

    _release_dir, _metadata, actual_sha = _verify_release_integrity(
        model_dir,
        safe_target,
        require_checks_passed=True,
        require_prior_approval=True,
    )

    previous_version = existing_pointer.get("active_version")
    rolled_back_at = _utc_now_iso()
    event = {
        "action": "rollback",
        "version": safe_target,
        "previous_version": previous_version,
        "actor": actor,
        "timestamp": rolled_back_at,
        "note": note,
        "model_sha256": actual_sha,
    }
    history.append(event)
    pointer_payload = {
        "schema_version": "1.0.0",
        "active_version": safe_target,
        "active_sha256": actual_sha,
        "activated_at": rolled_back_at,
        "activated_by": actor,
        "approval_note": note,
        "action": "rollback",
        "previous_version": previous_version,
        "history": history,
    }
    _write_json_atomic(get_active_pointer_path(model_dir), pointer_payload)
    return pointer_payload


def list_release_summaries(model_dir: Path) -> list[dict[str, Any]]:
    """Return sanitized metadata summaries for versioned releases (no file paths)."""
    releases_root = get_releases_dir(model_dir)
    if not releases_root.is_dir():
        return []

    active_version: str | None = None
    try:
        pointer = _load_active_pointer(model_dir)
        if pointer and isinstance(pointer.get("active_version"), str):
            active_version = pointer["active_version"]
    except (OSError, ValueError, json.JSONDecodeError):
        active_version = None

    summaries: list[dict[str, Any]] = []
    for child in sorted(releases_root.iterdir()):
        if not child.is_dir():
            continue
        meta_path = child / METADATA_FILENAME
        if not meta_path.is_file():
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        version_id = str(meta.get("model_version") or child.name)
        metrics = meta.get("metrics") or {}
        artifact = meta.get("model_artifact") or {}
        checks = meta.get("promotion_checks") or {}
        shortcut = meta.get("shortcut_bias_audit") or {}
        raw_approval = meta.get("approval")
        sanitized_approval = (
            {
                "approved_by": raw_approval.get("approved_by"),
                "approved_at": raw_approval.get("approved_at"),
                "approval_note": raw_approval.get("approval_note"),
                "action": raw_approval.get("action"),
            }
            if _is_valid_approval_record(raw_approval)
            else None
        )
        summaries.append(
            {
                "version": version_id,
                "is_active": version_id == active_version,
                "lifecycle_status": meta.get("lifecycle_status", "experimental"),
                "production_ready": bool(meta.get("production_ready", False)),
                "is_synthetic": bool(meta.get("is_synthetic", False)),
                "trained_at": meta.get("trained_at"),
                "model_sha256": artifact.get("sha256"),
                "f1": metrics.get("f1"),
                "false_positive_rate": metrics.get("false_positive_rate"),
                "promotion_checks_passed": bool(checks.get("all_passed", False)),
                "failed_checks": list(checks.get("failed_checks") or []),
                "shortcut_bias_audit_status": shortcut.get("status"),
                "approval": sanitized_approval,
            }
        )

    summaries.sort(key=lambda item: str(item.get("trained_at") or ""), reverse=True)
    return summaries


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="CEHPOINT ML model release lifecycle CLI (retrain, list, activate, rollback)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    retrain = sub.add_parser("retrain", help="Train and stage a new experimental release.")
    retrain.add_argument("--train-csv", type=Path, default=Path("datasets/processed/train.csv"))
    retrain.add_argument("--test-csv", type=Path, default=Path("datasets/processed/test.csv"))
    retrain.add_argument("--dataset-metadata", type=Path, default=None)
    retrain.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    retrain.add_argument("--version", default=None)
    retrain.add_argument("--seed", type=int, default=42)
    retrain.add_argument("--n-estimators", type=int, default=300)
    retrain.add_argument("--max-depth", type=int, default=None)
    retrain.add_argument("--min-samples-leaf", type=int, default=1)
    retrain.add_argument(
        "--class-weight", choices=("balanced", "balanced_subsample", "none"), default="balanced"
    )
    retrain.add_argument("--n-jobs", type=int, default=1)
    retrain.add_argument("--drop-features", default=None)
    retrain.add_argument("--min-f1", type=float, default=TARGET_F1_SCORE)
    retrain.add_argument("--max-fpr", type=float, default=MAX_PRODUCTION_FPR)
    retrain.add_argument(
        "--fragment-policy",
        choices=("preserve", "strip"),
        default=None,
        help=(
            "Explicit URL fragment preprocessing policy when dataset metadata lacks "
            "preprocessing_contract (fails closed on conflict)."
        ),
    )
    retrain.add_argument(
        "--low-risk-threshold",
        type=float,
        default=DEFAULT_LOW_RISK_THRESHOLD,
        help="Runtime low-risk/uncertain boundary used for evaluation and shortcut audit.",
    )
    retrain.add_argument(
        "--high-risk-threshold",
        type=float,
        default=DEFAULT_HIGH_RISK_THRESHOLD,
        help="Runtime uncertain/high-risk boundary used for evaluation and shortcut audit.",
    )
    retrain.add_argument(
        "--max-flip-rate",
        type=_parse_cli_flip_rate,
        default=MAX_COUNTERFACTUAL_FLIP_RATE,
        help=(
            "Audit threshold in [0.0, 1.0]. Production promotion independently "
            f"enforces <= {MAX_COUNTERFACTUAL_FLIP_RATE}."
        ),
    )

    ls = sub.add_parser("list", help="List versioned releases and active pointer status.")
    ls.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)

    act = sub.add_parser("activate", help="Explicitly approve and activate a staged release.")
    act.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    act.add_argument("--version", required=True)
    act.add_argument("--approved-by", required=True)
    act.add_argument("--note", required=True)
    act.add_argument("--confirm-production-approval", action="store_true")

    rb = sub.add_parser("rollback", help="Roll back active model to a previously approved release.")
    rb.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    rb.add_argument("--version", required=True)
    rb.add_argument("--by", required=True)
    rb.add_argument("--reason", required=True)
    rb.add_argument("--confirm-rollback", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_cli_parser().parse_args(argv)
    if args.command == "retrain":
        if not args.train_csv.is_file():
            raise FileNotFoundError(f"Training CSV not found: {args.train_csv}")
        if not args.test_csv.is_file():
            raise FileNotFoundError(f"Test CSV not found: {args.test_csv}")
        train_df = pd.read_csv(args.train_csv)
        test_df = pd.read_csv(args.test_csv)
        ds_meta = None
        ds_meta_path = args.dataset_metadata or (args.train_csv.parent / "dataset_metadata.json")
        if ds_meta_path and Path(ds_meta_path).is_file():
            ds_meta = json.loads(Path(ds_meta_path).read_text(encoding="utf-8"))
        drops = (
            [item.strip() for item in args.drop_features.split(",") if item.strip()]
            if args.drop_features
            else None
        )
        explicit_contract = (
            build_preprocessing_contract(fragment_policy=args.fragment_policy)
            if args.fragment_policy is not None
            else None
        )
        version, release_dir, meta = retrain_versioned_release(
            train_df=train_df,
            test_df=test_df,
            model_dir=args.model_dir,
            version=args.version,
            dataset_metadata=ds_meta,
            random_state=args.seed,
            n_estimators=args.n_estimators,
            max_depth=args.max_depth,
            min_samples_leaf=args.min_samples_leaf,
            class_weight=args.class_weight,
            n_jobs=args.n_jobs,
            drop_features=drops,
            min_f1=args.min_f1,
            max_fpr=args.max_fpr,
            max_flip_rate=args.max_flip_rate,
            preprocessing_contract=explicit_contract,
            low_risk_threshold=args.low_risk_threshold,
            high_risk_threshold=args.high_risk_threshold,
        )
        print(
            json.dumps(
                {
                    "version": version,
                    "release_dir": str(release_dir),
                    "lifecycle_status": meta["lifecycle_status"],
                    "production_ready": meta["production_ready"],
                    "model_sha256": meta["model_artifact"]["sha256"],
                    "metrics": {
                        k: meta["metrics"][k]
                        for k in (
                            "precision",
                            "recall",
                            "f1",
                            "roc_auc",
                            "pr_auc",
                            "false_positive_rate",
                            "confusion_matrix",
                        )
                    },
                    "shortcut_bias_audit": meta["shortcut_bias_audit"],
                    "promotion_checks": meta["promotion_checks"],
                },
                indent=2,
            )
        )
        return 0

    if args.command == "list":
        print(json.dumps(list_release_summaries(args.model_dir), indent=2))
        return 0

    if args.command == "activate":
        result = activate_release(
            model_dir=args.model_dir,
            version=args.version,
            approved_by=args.approved_by,
            approval_note=args.note,
            confirm_approval=args.confirm_production_approval,
        )
        print(json.dumps(result, indent=2))
        return 0

    if args.command == "rollback":
        result = rollback_release(
            model_dir=args.model_dir,
            target_version=args.version,
            rolled_back_by=args.by,
            reason=args.reason,
            confirm_rollback=args.confirm_rollback,
        )
        print(json.dumps(result, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
