# CEHPOINT — Phase 3.4: Critical Production Promotion Gate Hardening (F-01)

**Date:** 2027-01-01  
**Scope:** Fix **F-01 only** from [ml_improvement_phase3_3_audit.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/docs/ml_improvement_phase3_3_audit.md).  
**Git Status:** Workspace is not a Git repository (`fatal: not a git repository (or any of the parent directories): .git`).  
**Constraints verified:** Zero model training on real datasets, zero dataset changes, zero replacement of existing model artifacts, zero unrelated refactoring, zero weakened existing tests.

---

## 1. Files Changed / Created

| Action | File | Summary |
| --- | --- | --- |
| **Modified** | [model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model_lifecycle.py) | Added `math` import, `_is_valid_rate()`, `_validate_unit_interval()`, and `_parse_cli_flip_rate()`. Hardened `evaluate_promotion_checks()` to validate `shortcut_bias_audit` is a `dict` and `max_observed_flip_rate` is a non-bool finite number within `[0.0, 1.0]` and `<= max_flip_rate` (defaulting to hard constant `MAX_COUNTERFACTUAL_FLIP_RATE = 0.20`). Enforced `min(validated_flip_rate, MAX_COUNTERFACTUAL_FLIP_RATE)` inside `retrain_versioned_release()` so relaxed CLI thresholds cannot weaken `promotion_checks`. Validated `max_flip_rate` in `run_shortcut_bias_audit()`, `retrain_versioned_release()`, `evaluate_promotion_checks()`, and CLI `--max-flip-rate`. |
| **Modified** | [test_model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_model_lifecycle.py) | Added 34 new regression tests covering below/at/above/1.0 flip rates, missing key, `None`, `bool`, strings, lists/dicts, negative, `>1.0`, `NaN`, `+inf`/`-inf`, malformed `shortcut_bias_audit` containers, invalid CLI `--max-flip-rate`, invalid Python API `max_flip_rate`, and end-to-end verification that CLI `retrain --max-flip-rate 1.0` cannot bypass `activate_release()`. |
| **Created** | [ml_improvement_phase3_4_report.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/docs/ml_improvement_phase3_4_report.md) | This report. |

---

## 2. Traced Lifecycle Flow & Defect Resolution

Flow inspected:

1. **`retrain` (CLI → `retrain_versioned_release`)**:
   - CLI `--max-flip-rate` now validates via `_parse_cli_flip_rate()` (rejects out-of-range, non-numeric, `NaN`, `inf`, `-inf` with exit code `2`).
   - `retrain_versioned_release()` validates `max_flip_rate` via `_validate_unit_interval()`.
   - `run_shortcut_bias_audit()` validates `max_flip_rate` and records the caller's audit threshold (`max_flip_rate_threshold`) and experimental `passed` flag as before (preserving metadata compatibility).
   - `full_metadata["promotion_checks"]` is computed using `effective_gate_flip_rate = min(validated_flip_rate, MAX_COUNTERFACTUAL_FLIP_RATE)`, so passing `--max-flip-rate 1.0` **cannot** produce a passing `promotion_checks.checks.shortcut_bias_audit_passed` when `max_observed_flip_rate > 0.20`.
2. **`evaluate_promotion_checks(metadata, *, min_f1=TARGET_F1_SCORE, max_fpr=MAX_PRODUCTION_FPR, max_flip_rate=MAX_COUNTERFACTUAL_FLIP_RATE)`**:
   - Validates `max_flip_rate` is a non-bool finite float/int in `[0.0, 1.0]`.
   - Treats non-`dict` `shortcut_bias_audit` containers safely as `{}` (fails closed).
   - Requires **all three**:
     - `shortcut.get("passed") is True`
     - `_is_valid_rate(shortcut.get("max_observed_flip_rate"))` (non-`bool`, `int`/`float`, finite, `0.0 <= x <= 1.0`)
     - `float(observed_flip_rate) <= enforced_max_flip_rate`
   - Records `thresholds["max_counterfactual_flip_rate"] = enforced_max_flip_rate` (never echoing a weakened `shortcut.get("max_flip_rate_threshold")`).
3. **`_verify_release_integrity(model_dir, version, require_checks_passed=True)`**:
   - Calls `evaluate_promotion_checks(metadata)` with **no threshold overrides**, so both `activate_release()` and `rollback_release()` unconditionally enforce `TARGET_F1_SCORE = 0.92`, `MAX_PRODUCTION_FPR = 0.05`, and **`MAX_COUNTERFACTUAL_FLIP_RATE = 0.20`**.
4. **`activate_release()`**:
   - Blocked whenever `max_observed_flip_rate` is `> 0.20`, missing, `None`, `bool`, non-numeric, negative, `> 1.0`, `NaN`, or `±inf` — even if stored `shortcut_bias_audit.passed` is `True` and `max_flip_rate_threshold` is `1.0`.

*(Backward compatibility preserved: all existing `shortcut_bias_audit` and `promotion_checks` keys remain unchanged; existing activation and rollback integrity tests passed unmodified.)*

---

## 3. Verification Results (Verbatim)

### Baseline (before edits)
Command: `.\venv\Scripts\python.exe -m pytest -q`
```text
100 passed, 1 warning in 27.62s
```

### Targeted Suite (after edits)
Command: `.\venv\Scripts\python.exe -m pytest tests\test_model_lifecycle.py -v`
```text
40 passed, 1 warning in 15.03s
```

Includes explicit end-to-end verification in `test_cli_max_flip_rate_one_cannot_bypass_production_promotion`:
- `retrain --max-flip-rate 1.0` on a biased dataset produces `shortcut_bias_audit.passed is True` with `max_observed_flip_rate > 0.20`.
- `promotion_checks.thresholds.max_counterfactual_flip_rate == 0.2`.
- `promotion_checks.checks.shortcut_bias_audit_passed is False` and `promotion_checks.all_passed is False`.
- `activate_release(...)` raises `ValueError("...failed promotion checks...")` and `active_model.json` is never created.

### Complete Backend Test Suite (after edits)
Command: `.\venv\Scripts\python.exe -m pytest -q`
```text
134 passed, 1 warning in 30.22s
```

*(Only warning across all runs is the pre-existing `StarletteDeprecationWarning` for `httpx` vs `httpx2` in `starlette.testclient`.)*

---

## 4. Remaining Risks (Out of Scope for Phase 3.4)

1. **Open Phase 3.3 findings F-02 through F-13 remain unaddressed** (not touched per strict F-01-only scope), notably:
   - **F-02 (High):** `--strip-fragments` training/inference skew (`prepare_dataset.py` vs `security.py` / `features.py`).
   - **F-03 (High):** Obfuscated IPv4 forms (`127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`) split across separate `group_domain` keys and return `False` from `is_non_public_ip_hostname()`.
   - **F-04 (High):** Evaluation metrics and shortcut-bias audit run at fixed `0.50` threshold rather than runtime `0.80` / `0.35` thresholds.
2. **Stored-metadata trust boundary:** As documented in Phase 3.3, `evaluate_promotion_checks()` validates values recorded in `model_metadata.json` (`f1`, `false_positive_rate`, `max_observed_flip_rate`, `leakage_check`) rather than re-running inference over `test.csv`.
3. **Repository version control:** The project root is not initialized as a Git repository, so diff auditing relies on saved reports rather than `git diff`.
4. **Live model status unchanged:** No approved production model exists in `models/`.
