# CEHPOINT — Fast-Track Prompt 2 Report: F-04, F-05, and F-06

**Date:** 2027-01-01  
**Project Root:** `C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION`  
**Scope:** Part A (F-04 evaluation threshold consistency) + Part B (F-05 fragment-variant label conflicts) + Part C (F-06 non-finite feature validation)  
**Git Status:** Workspace is not a Git repository; no commits created.

---

## 1. Executive Summary

All three confirmed ML pipeline reliability defects from `docs/ml_improvement_phase3_3_audit.md` are fixed and covered by targeted regression tests without modifying real datasets, training models, or altering/promoting existing model artifacts:

- **F-04 (Evaluation Threshold Consistency): Fixed.** Identified every hardcoded `0.50` threshold site in model evaluation and shortcut-bias auditing. Added `evaluate_scores_at_thresholds()` reflecting the exact runtime decision policy (`score >= high_risk_threshold` → `high_risk`, `low_risk_threshold <= score < high_risk_threshold` → `uncertain`, `score < low_risk_threshold` → `low_risk`, defaults `0.35` / `0.80`) with Brier score, per-threshold confusion matrices/precision/recall/F1/FPR/FNR, abstention rate, coverage, end-to-end rates, and decisive-only metrics. Updated `run_shortcut_bias_audit()` to evaluate counterfactual flip rates across legacy `0.50`, `low_risk_threshold`, and `high_risk_threshold`, taking the worst-case flip rate as `max_observed_flip_rate` (strictly stronger than before). All Phase 3.4 promotion ceilings (`TARGET_F1_SCORE = 0.92`, `MAX_PRODUCTION_FPR = 0.05`, `MAX_COUNTERFACTUAL_FLIP_RATE = 0.20`) remain intact.
- **F-05 (Fragment-Variant Label Conflicts): Fixed.** `build_dataset_with_provenance()` now always computes each normalized URL's fragment-stripped canonical identity for conflict detection—even when `strip_fragment=False`. Conflicting fragment-variant groups (`url` vs `url#harmless`, `url#a` vs `url#b` vs `url#`) are completely excluded without silently choosing a label, preserving original URL strings in `url_provenance.csv` with explicit `status="dropped_conflicting_fragment_variant"`, while non-conflicting fragment variants with matching labels remain retained under `strip_fragment=False`.
- **F-06 (Non-finite Feature Validation): Fixed.** `_validate_split_dataframe()` now rejects `NaN`, `+inf`, `-inf`, and string `"inf"`/`"-inf"` across every numeric feature in both `train` and `test` splits via `np.isfinite()`, raising a `ValueError` naming the offending column(s) without mutating or replacing invalid values.

---

## 2. Part A — F-04: Evaluation Threshold Consistency

### Hardcoded Threshold Sites Identified
1. `backend/app/model.py::_evaluate_estimator()` — computed all classification metrics solely from `estimator.predict(x_test)` (fixed `0.50`).
2. `backend/app/model_lifecycle.py::run_shortcut_bias_audit()` — defaulted solely to `threshold: float = 0.5`.
3. `backend/app/model_lifecycle.py::retrain_versioned_release()` — called `run_shortcut_bias_audit()` without passing `low_risk_threshold` or `high_risk_threshold`.

*(Runtime `backend/app/decision.py::evaluate_url` already used configurable `Settings.low_risk_threshold=0.35` and `Settings.high_risk_threshold=0.80` with `>=` / `<` boundaries.)*

### Implemented Changes
1. **`backend/app/model.py`**
   - Added constants `DEFAULT_LOW_RISK_THRESHOLD = 0.35` and `DEFAULT_HIGH_RISK_THRESHOLD = 0.80` (line 62).
   - Added `_validate_decision_thresholds()` (line 151) enforcing non-bool finite floats satisfying `0.0 < low < high < 1.0`.
   - Added `_binary_metrics_at_threshold()` (line 178) using exact `score >= threshold` semantics.
   - Added `evaluate_scores_at_thresholds()` (line 208) computing:
     - `thresholds` (`low_risk_threshold`, `high_risk_threshold`) and explicit `boundary_rule`.
     - `brier_score` (`mean((pos_scores - y_true) ** 2)`).
     - `low_threshold` and `high_threshold` binary metrics (accuracy, precision, recall, F1, FPR, FNR, confusion matrix).
     - `abstention_region`: `total_samples`, `low_risk_count`, `uncertain_count`, `high_risk_count`, `abstention_rate`, `coverage`, `decisive_count`, `uncertain_legitimate_count`, `uncertain_phishing_count`, end-to-end rates (`end_to_end_high_risk_caught_rate`, `end_to_end_legit_flagged_high_risk_rate`, `end_to_end_phish_missed_as_low_risk_rate`), and `decisive_metrics` (strictly on non-abstained rows, or `None` when `decisive_count == 0`).
   - Updated `_evaluate_estimator()` (line 317) to preserve all existing top-level keys (with explicit `"decision_threshold": 0.50`) and attach `"threshold_evaluation"`.
   - Threaded `low_risk_threshold` and `high_risk_threshold` through `train_and_evaluate()` (line 494), `train_from_files()` (line 1242), and CLI (`--low-risk-threshold`, `--high-risk-threshold`), storing `"evaluation_thresholds"` in metadata.
2. **`backend/app/model_lifecycle.py`**
   - Updated `run_shortcut_bias_audit()` (line 231) to validate and evaluate counterfactual flip sensitivity at all three boundaries: legacy `threshold` (`0.50`), `low_risk_threshold` (`0.35`), and `high_risk_threshold` (`0.80`).
   - Recorded `decision_thresholds`, `originally_unflagged_counts`, `baseline_flag_rates`, `threshold_flip_rates`, and per-perturbation `at_low_risk_threshold` / `at_high_risk_threshold` sub-objects while preserving existing top-level fields.
   - Computed `max_observed_flip_rate = max(max_flip_legacy, max_flip_low, max_flip_high)` (line 382) so sub-0.50 shifts (e.g., `0.20` → `0.40`, flipping `low_risk` into `uncertain`) cannot escape the audit or promotion gate.
   - Threaded `low_risk_threshold` and `high_risk_threshold` through `retrain_versioned_release()` (line 516) and the `retrain` CLI subcommand.
   - Verified `TARGET_F1_SCORE = 0.92`, `MAX_PRODUCTION_FPR = 0.05`, `MAX_COUNTERFACTUAL_FLIP_RATE = 0.20`, and `evaluate_promotion_checks()` (line 435) remain unchanged/stricter.

---

## 3. Part B — F-05: Fragment-Variant Label Conflicts

### Implemented Changes (`datasets/prepare_dataset.py`)
- Updated `build_dataset_with_provenance()` (line 1174):
  - Always computes each normalized URL's fragment-stripped canonical identity via `normalize_url(norm_url, strip_fragment=True)` (line 1204) and tracks `canonical_labels` and `canonical_to_urls`.
  - When a canonical group contains both labels `0` and `1`:
    - Exact normalized-URL conflicts keep `status = "dropped_conflicting_label"` and `conflict_type = "exact_url"` (preserving backward compatibility).
    - Fragment-only variant conflicts (`is_fragment_variant_conflict`, line 1268) drop **every** variant in the group with `status = "dropped_conflicting_fragment_variant"`, `conflict_type = "fragment_variant"`, `canonical_url`, and sorted `variant_urls`—preserving original normalized `url` values in `url_provenance.csv` and never choosing one label.
  - Added stats/report fields: `dropped_conflicting_fragment_variant`, `fragment_variant_unique_urls_dropped`, `fragment_variant_rows_dropped`, and `fragment_variant_groups_dropped` (line 1435). `dropped_conflicting_label` continues reporting total conflicting rows dropped across both exact and fragment-variant conflicts.
  - Non-conflicting fragment variants with matching labels under `strip_fragment=False` remain retained with their original normalized URLs. Empty `#` fragments continue normalizing to the bare URL prior to grouping.
  - When `strip_fragment=True`, fragment variants already collapse prior to conflict detection, so conflicts are recorded as exact-URL conflicts (`dropped_conflicting_fragment_variant == 0`).

---

## 4. Part C — F-06: Non-finite Feature Validation

### Implemented Changes (`backend/app/model.py`)
- Updated `_validate_split_dataframe()` (lines 416–460):
  - Keeps existing missing-column, empty-frame, `isna()`, and binary-label `{0, 1}` checks.
  - After `pd.to_numeric(x_df[col], errors="raise")`, checks `np.isfinite(x_df[col].to_numpy(dtype=np.float64)).all()` for every feature column in both `train` and `test` splits.
  - Raises `ValueError(f"{split_name} dataframe contains non-finite (NaN/inf/-inf) values in columns: {non_finite_cols}")` naming all offending columns without replacing or coercing invalid values.
  - Leaves non-feature metadata columns untouched.

---

## 5. Files Modified & Created

### Modified
- `backend/app/model.py`
- `backend/app/model_lifecycle.py`
- `datasets/prepare_dataset.py`

### Created
- `tests/test_fasttrack_prompt2.py` (20 regression tests covering F-04, F-05, F-06)
- `docs/ml_improvement_fasttrack_prompt2_report.md`

### Unchanged (Verified)
- `datasets/raw/` and `datasets/processed/` (untouched)
- `models/` (no training, replacement, or promotion; no approved production model exists)
- Existing tests (zero deleted or weakened)

---

## 6. Verification Results (Verbatim)

### Baseline (`.\venv\Scripts\python.exe -m pytest -q`)
```text
197 passed, 1 warning in 31.39s
```

### Targeted Suite (`.\venv\Scripts\python.exe -m pytest tests\test_fasttrack_prompt2.py tests\test_model_lifecycle.py tests\test_training_pipeline.py tests\test_dataset_phase3.py -v`)
```text
======================= 90 passed, 1 warning in 21.67s ========================
```
Key newly added regression tests passing:
- `test_threshold_evaluation_exact_boundaries_at_035_and_080`
- `test_threshold_evaluation_all_abstained_and_invalid_thresholds`
- `test_train_and_evaluate_reports_runtime_threshold_metrics`
- `test_shortcut_bias_audit_uses_runtime_thresholds_and_catches_sub_050_flips`
- `test_retrain_threads_thresholds_without_weakening_promotion`
- `test_fragment_variant_label_conflicts_dropped_with_provenance`
- `test_fragment_conflicts_with_strip_fragments_true_drop_as_exact`
- `test_validate_split_dataframe_rejects_nan_and_infinities` (12 parametrized cases: `float/np` `nan`, `+inf`, `-inf` across `train` and `test`)
- `test_validate_split_dataframe_accepts_large_finite_and_rejects_string_inf`

### Full Backend Suite (`.\venv\Scripts\python.exe -m pytest -q`)
```text
........................................................................ [ 33%]
........................................................................ [ 66%]
........................................................................ [ 99%]
.                                                                        [100%]
============================== warnings summary ===============================
venv\Lib\site-packages\fastapi\testclient.py:1
  C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION\venv\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
217 passed, 1 warning in 35.48s
```

Test delta: `197` baseline + `20` new regression tests = **`217` passed, `0` failed, `0` skipped**.

---

## 7. Promotion Gate Check Confirmation

Verified directly in `backend/app/model_lifecycle.py`:
- `TARGET_F1_SCORE = 0.92` (unchanged)
- `MAX_PRODUCTION_FPR = 0.05` (unchanged)
- `MAX_COUNTERFACTUAL_FLIP_RATE = 0.20` (unchanged)
- `evaluate_promotion_checks()` still independently enforces `max_observed_flip_rate <= MAX_COUNTERFACTUAL_FLIP_RATE`, `leakage_free`, `not_synthetic`, `canonical_features`, `preprocessing_contract_valid`, and `beats_baselines`.
- `run_shortcut_bias_audit()` is now **stricter**: `max_observed_flip_rate` reflects the worst flip rate across legacy `0.50`, `low_risk_threshold` (`0.35`), and `high_risk_threshold` (`0.80`).

---

## 8. Unresolved Edge Cases & Remaining Scope

1. **Legacy metadata promotion checks:** `evaluate_promotion_checks()` still validates `min_f1` and `max_fpr` against top-level `metrics.f1` / `metrics.false_positive_rate` (evaluated at `0.50`) for backward compatibility with existing Phase 3.4 metadata fixtures. Requiring hard production gates directly on `threshold_evaluation.high_threshold` / `low_threshold` / `abstention_region` can be added as a separate policy decision once a candidate non-biased model is trained.
2. **Non-binary boolean labels in `_validate_split_dataframe()`:** Python `bool` satisfies `set.issubset({0, 1})`, so existing behavior around boolean label columns was left unchanged.
3. **Fragment variants with different non-empty fragments and same label under `strip_fragment=False`:** Intentionally retained as distinct rows because their labels agree and fragments are preserved by policy; they will still stay in the same split group because they share the same registrable domain.
4. **Remaining Phase 3.3 findings (out of scope here):** **F-07** through **F-13** remain open in `docs/ml_improvement_phase3_3_audit.md`.
5. **No Git repository / no model trained:** Changes are verified strictly by targeted file inspection and pytest execution; no approved production model exists.
