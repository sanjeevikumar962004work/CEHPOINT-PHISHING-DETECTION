# CEHPOINT — Fast-Track Prompt 3 Report: F-04 Production Gate Closure & Dataset Integrity (F-07 to F-10)

**Date:** 2027-01-01  
**Project Root:** `C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION`  
**Scope:** Close remaining F-04 production promotion gate gap + fix F-07, F-08, F-09, and F-10  
**Git Status:** Workspace is not a Git repository; no commits created.

> **Production readiness has not been established unless independently demonstrated by the required evidence.**  
> No model was trained, replaced, or activated during this task. `models/active_model.json` does not exist.

---

## 1. Findings Inspected and Confirmed

1. **F-04 (Remaining gap):** `backend/app/model_lifecycle.py::evaluate_promotion_checks()` still evaluated `meets_target_f1` and `max_fpr_ok` against legacy top-level `metrics.f1` / `metrics.false_positive_rate` (threshold `0.50`) rather than recalculated runtime-aligned `threshold_evaluation` metrics (`0.35` / `0.80`).
2. **F-07 (Label normalization):** `datasets/prepare_dataset.py` mapped broad or ambiguous terms (`"malicious"`, `"bad"`, `"good"`, `"ham"`, `"benign"`, `"safe"`, `"true"`, `"false"`) silently into phishing (`1`) or legitimate (`0`).
3. **F-08 (URL length & domain concentration):** `datasets/prepare_dataset.py::normalize_url()` lacked the API's `8192`-character limit (allowing arbitrarily long URLs), and `prepare_dataset()` / CLI defaulted silently to unbounded single-domain concentration (`max_per_domain=None`).
4. **F-09 (Split API boundaries):** Direct Python callers of `split_by_domain_group()` and `split_temporal_and_domain_isolated()` could omit `group_domain` (causing `KeyError` or unvalidated groups), pass exact/canonical duplicate URLs, or pass conflicting canonical fragment-variant labels.
5. **F-10 (`source_column` provenance):** `datasets/prepare_dataset.py::_load_csv_source()` assigned per-row `source_column` names while blindly inheriting parent `SourceSpec` `source_url`, `license`, `attribution`, and `redistribution` metadata.

---

## 2. Files Modified and Created

### Modified
- `backend/app/features.py` — Exported shared authoritative constant `MAX_URL_LENGTH: Final[int] = 8192`.
- `backend/app/security.py` — Imported and reused `MAX_URL_LENGTH` in `validate_and_normalize_url()` and `normalize_list_entry()`.
- `backend/app/config.py` — Imported and reused `MAX_URL_LENGTH` for `Settings.max_url_length`.
- `backend/app/model_lifecycle.py` — Added strict runtime-aligned threshold-evaluation validation and metric recalculation from confusion matrices (`_is_strict_non_negative_int`, `_is_finite_number`, `_recompute_binary_metrics_from_cm`, `_validate_runtime_threshold_evaluation`); updated `evaluate_promotion_checks()`, `retrain_versioned_release()`, `_verify_release_integrity()`, and `activate_release()` to enforce recalculated `high_threshold` F1/FPR and matching runtime thresholds.
- `datasets/prepare_dataset.py` — Tightened default labels (F-07), enforced shared `MAX_URL_LENGTH` with `dropped_too_long` provenance + explicit `--allow-unbounded-domains` / `allow_unbounded_domains` policy (F-08), added `_validate_split_input_dataframe()` and `_verify_post_split_integrity()` to both split APIs (F-09), and added `source_metadata_overrides`, `allow_parent_license_inheritance`, conflict checks, and fail-closed `source_column` provenance handling (F-10).
- `tests/test_dataset_phase3.py` — Added explicit `allow_unbounded_domains=True` / `--allow-unbounded-domains` opt-in on 7 existing test fixtures that do not cap domains (no assertions modified or weakened).
- `tests/test_training_pipeline.py` — Added explicit `allow_unbounded_domains=True` / `--allow-unbounded-domains` opt-in on 5 existing test calls (regex match updated from `"Unrecognized label"` to `"Unrecognized"` matching the clearer message; zero assertions weakened).
- `tests/test_preprocessing_contract.py` — Added `allow_unbounded_domains=True` on 1 fixture call (no assertions changed).
- `tests/test_model_lifecycle.py` — Updated `_base_passing_metadata()` helper to include mathematically consistent `evaluation_thresholds`, `threshold_evaluation`, and `shortcut_bias_audit.decision_thresholds` so flip-rate ceiling tests isolate the flip-rate gate under the closed F-04 rule (zero assertions changed).

### Created
- `tests/test_fasttrack_prompt3.py` (47 regression tests covering F-04, F-07, F-08, F-09, and F-10)
- `docs/ml_improvement_fasttrack_prompt3_report.md`

---

## 3. F-04 — Production Promotion Policy & Metrics Enforced

- **Governing runtime-aligned metrics:** `metrics.threshold_evaluation.high_threshold` recalculated directly from `(tn, fp, fn, tp)` — matching the actual runtime policy where `score >= high_risk_threshold` (`0.80`) triggers `high_risk` (`warn`).
  - `meets_target_f1`: `recalculated_high_threshold_f1 >= 0.92` (`TARGET_F1_SCORE`, unchanged).
  - `max_fpr_ok`: `recalculated_high_threshold_fpr <= 0.05` (`MAX_PRODUCTION_FPR`, unchanged).
  - `shortcut_bias_audit_passed`: `passed is True`, `max_observed_flip_rate <= 0.20` (`MAX_COUNTERFACTUAL_FLIP_RATE`, unchanged), AND every entry in `threshold_flip_rates` (when present) is finite, in `[0.0, 1.0]`, and `<= 0.20`.
- **Fail-closed validation (`runtime_threshold_evaluation_valid`):**
  - Requires `evaluation_thresholds`, `metrics.threshold_evaluation`, and `threshold_evaluation.thresholds` to exist with finite non-bool values satisfying `0.0 < low < high < 1.0` and matching `expected_low_risk_threshold` / `expected_high_risk_threshold` (defaults `0.35` / `0.80`).
  - Rejects stale or mismatched `shortcut_bias_audit.decision_thresholds` when present.
  - Validates `brier_score`, `low_threshold`, and `high_threshold` metrics are finite non-bool numbers in `[0.0, 1.0]`.
  - Validates confusion-matrix counts (`tn, fp, fn, tp`) are strict non-negative ints summing to `total > 0` and recalculates `precision`, `recall`, `f1`, `false_positive_rate`, and `false_negative_rate` (rejecting any discrepancy `> 1e-6`).
  - Validates `abstention_region` integer counts and rate consistency (`low_c + unc_c + high_c == total`, `dec_c == low_c + high_c`, `unc_l + unc_p == unc_c`, `high_pos_pred == high_c`, `low_pos_pred == unc_c + high_c`, `abstention_rate == unc_c / total`, `coverage == dec_c / total`).
  - **Abstention/coverage policy:** **No arbitrary abstention or coverage cutoff was invented** (`abstention_limit_policy: "no_arbitrary_cutoff_validated_only"`). Existing product policy contains no numeric abstention ceiling.
  - **Legacy `0.50` metrics alone can never authorize production promotion.** Existing `try_load_experimental_model` workflows remain compatible.
  - `beats_baselines` now also rejects `bool`, `NaN`, `inf`, and non-numeric values.

---

## 4. F-07 — Accepted vs Rejected Label Mapping

- **Accepted (case-insensitive, trimmed):**
  - Legitimate (`0`): `"0"`, `"legitimate"`, `"legit"`
  - Phishing (`1`): `"1"`, `"phishing"`, `"phish"`
- **Rejected (raises `ValueError` naming rejected value and source context):**
  - Broad/ambiguous/multi-threat labels: `"malicious"`, `"malware"`, `"bad"`, `"good"`, `"ham"`, `"benign"`, `"safe"`, `"true"`, `"false"`, `"suspicious"`, `"unknown"`
  - Malformed/empty/numeric values: `""`, whitespace-only, `"2"`, `"-1"`, `"0.0"`, `"1.0"`, `"0.5"`, `None`, non-strings
- Missing CSV label cells continue to drop rows cleanly as `dropped_invalid` without assigning a default class.

---

## 5. F-08 — URL Length & Domain Concentration Policy

- **Shared URL length limit:** `MAX_URL_LENGTH = 8192` defined once in `backend/app/features.py` and reused by `security.py`, `config.py`, and `datasets/prepare_dataset.py`.
  - Exact boundary: `8192` characters accepted; `8193` characters rejected as `drop_reason="too_long"` (**never truncated**).
  - Rejected rows are tracked in `stats["dropped_too_long"]` and written to `url_provenance.csv` with `status="dropped_too_long"` and the original URL string.
  - Invalid `max_length` values (`bool`, non-int, `< 16`) raise `ValueError`.
- **Domain concentration policy (no arbitrary cap invented):**
  - Prior audited PhiUSIIL statistics show `234,894` rows across `175,508` registered domains alongside severe concentration on 5 multi-tenant hosts (`~19.50%` of phishing). No universal numeric cap applies cleanly across arbitrary future feeds and small unit fixtures.
  - Therefore, both Python `prepare_dataset()` and the CLI now **refuse accidental unbounded concentration**: callers must pass `--max-per-domain N` (`>= 1`), `--max-per-platform-domain N` (`>= 1`), **or** explicitly opt in via `--allow-unbounded-domains` / `allow_unbounded_domains=True`.
  - Passing both `max_per_domain` and `allow_unbounded_domains=True` raises `ValueError`. Non-integer, boolean, or `< 1` caps raise `ValueError`.
  - Metadata records `domain_capping.allow_unbounded_domains` and `domain_capping.concentration_policy` (`"bounded"` or `"explicit_unbounded_opt_in"`), plus `max_url_length`.

---

## 6. F-09 — Grouping and Duplicate Protection at API Boundaries

- Added `_validate_split_input_dataframe()` called at entry to both `split_by_domain_group()` and `split_temporal_and_domain_isolated()`:
  - Validates `group_scope in ("registered", "effective")`, non-empty frame, required columns (`url`, `label`, `group_domain` when `registered`, `collected_at` when temporal), binary `{0, 1}` non-NaN labels, and non-empty strings for `url` and required `group_domain`.
  - Rejects exact duplicate `url` rows, canonically equivalent normalized URL duplicates (e.g., `HTTPS://SAFE-0.EXAMPLE:443/a` vs `https://safe-0.example/a`), and conflicting labels across fragment-stripped canonical URL identities.
  - Preserves distinct non-conflicting URLs (including non-conflicting fragment variants under `strip_fragment=False`, kept in the same split group).
- Added `_verify_post_split_integrity()` called after both splitters: verifies zero domain overlap on `group_scope`, zero exact URL overlap, and zero canonical fragment-stripped URL overlap.

---

## 7. F-10 — `source_column` Provenance & Licensing Metadata

- Extended `SourceSpec` and `load_source_manifest()` with:
  - `source_metadata_overrides`: explicit per-source dict of `{source_url, license, attribution, redistribution, academic_only, timestamp_kind}`.
  - `allow_parent_license_inheritance: bool = False`.
- Behavior when a CSV row's `source_column` value differs from `spec.source_name`:
  - Uses explicit `source_metadata_overrides[row_src]` without inheriting unrelated parent fields.
  - Only inherits parent licensing if `allow_parent_license_inheritance=True` (and records which source values inherited parent terms).
  - If parent licensing/attribution fields are set and neither override nor opt-in is provided: **fails closed with `ValueError`** (`"Ambiguous source provenance ..."`).
  - If no parent licensing fields are set: leaves licensing fields `None` (never fabricates permissions).
- Rejects conflicting overrides when an override targeting `spec.source_name` contradicts parent metadata.
- Generated `source_summaries` now distinguish `source_column`, `source_column_provenance` (`parent_source_name`, `selected_source_column`, `observed_source_values`, `explicit_overrides_applied`, `parent_license_inherited_for`, `allow_parent_license_inheritance`), `source_metadata_overrides`, and `allow_parent_license_inheritance`.

---

## 8. Verification Results (Verbatim)

### Baseline (`.\venv\Scripts\python.exe -m pytest -q`)
```text
217 passed, 1 warning in 35.66s
```

### Targeted Suites (`.\venv\Scripts\python.exe -m pytest tests\test_fasttrack_prompt3.py tests\test_model_lifecycle.py tests\test_dataset_phase3.py tests\test_training_pipeline.py tests\test_preprocessing_contract.py -q`)
```text
144 passed, 1 warning in 22.54s
```

### Full Backend Suite (`.\venv\Scripts\python.exe -m pytest -q`)
```text
........................................................................ [ 27%]
........................................................................ [ 54%]
........................................................................ [ 81%]
................................................                         [100%]
============================== warnings summary ===============================
venv\Lib\site-packages\fastapi\testclient.py:1
  C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION\venv\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
264 passed, 1 warning in 35.46s
```

- **Test delta:** `217` baseline + `47` new tests in `tests/test_fasttrack_prompt3.py` = **`264` passed, `0` failed, `0` skipped**.
- **Warnings:** Only the pre-existing `StarletteDeprecationWarning` (`httpx` / `starlette.testclient`).
- **Frontend / Extension:** No frontend or extension interfaces/contracts changed, so frontend/extension test suites were not re-run.

### CLI & Artifact Safety Verification
- `datasets\prepare_dataset.py --help` confirms `--max-per-domain`, `--allow-unbounded-domains`, and `--max-url-length`.
- `python -m backend.app.model_lifecycle retrain --help` confirms `--low-risk-threshold`, `--high-risk-threshold`, and `--max-flip-rate`.
- `Test-Path "models\active_model.json"` → `False`.
- `datasets\processed\dataset_metadata.json` LastWriteTimeUtc unchanged: `2026-12-30T09:08:52Z`.
- `models\experiments\exp_a_full_18\model_metadata.json` LastWriteTimeUtc unchanged: `2026-12-30T16:05:12Z`.

---

## 9. Remaining Limitations & Unresolved Risks

1. **No numeric abstention/coverage production cap:** Per instructions, no arbitrary cutoff was invented; `abstention_region` is strictly validated for numerical consistency and reported in `governing_metrics`. Establishing an acceptable abstention rate requires product policy and real-world OOD evaluation data.
2. **Unbounded-domain opt-in vs numeric default:** Requiring explicit `--allow-unbounded-domains` prevents accidental unbounded concentration, but does not itself choose an optimal cap for future datasets.
3. **No Git repository:** The workspace lacks `.git`; verification relied on explicit file inspection, CLI checks, file timestamps, and full pytest execution.
4. **Remaining Phase 3.3 findings (out of scope):** **F-11**, **F-12**, and **F-13** remain open (`docs/ml_improvement_phase3_3_audit.md`).
5. **Production readiness:** **Production readiness has not been established unless independently demonstrated by the required evidence.** No dataset or model artifact was modified or promoted, and no approved production model exists.
