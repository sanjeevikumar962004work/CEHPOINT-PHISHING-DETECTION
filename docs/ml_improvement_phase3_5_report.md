# CEHPOINT — Phase 3.5: Fragment Preprocessing Consistency (F-02)

**Date:** 2027-01-01  
**Scope:** Fix **F-02** from [ml_improvement_phase3_3_audit.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/docs/ml_improvement_phase3_3_audit.md) by introducing an explicit versioned URL preprocessing contract.  
**Constraints verified:** Zero real dataset modifications, zero model training, zero replacement of existing model artifacts (`models/` untouched), zero weakening of security URL validation, zero unrelated refactoring.

---

## 1. Investigation Summary

### URL Normalization & Feature Extraction Paths Mapped
1. **Training prep:** [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py) — `normalize_url(raw_url, strip_fragment=...)` → `extract_url_features(norm_url)`.
2. **Live API validation:** [security.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/security.py) — `validate_and_normalize_url(raw_url)` (always preserves `#fragment` for browser navigation, `normalized_url`, allowlist/blocklist URL matching, and threat intel).
3. **Live ML scoring & explanation:** [decision.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/decision.py) — previously passed `validated.normalized_url` directly into `extract_url_features()` regardless of whether the model was trained with `--strip-fragments`.
4. **Lifecycle audit:** [model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model_lifecycle.py) — `_predict_pos_proba()` called `extract_url_features(url)` without consulting the model's fragment policy.

### Existing Model Metadata Inspected (JSON-Only)
All four existing artifacts lack a `preprocessing_contract` key and were trained under legacy fragment-preserving behavior (`strip_fragments=False`):
- `models/experiments/exp_a_full_18/model_metadata.json` (`preprocessing_contract: None`)
- `models/experiments/exp_b_no_https_17/model_metadata.json` (`preprocessing_contract: None`)
- `models/experiments/exp_c_no_shortcuts_15/model_metadata.json` (`preprocessing_contract: None`)
- `models/synthetic_smoke_test/model_metadata.json` (`preprocessing_contract: None`)

---

## 2. Versioned Preprocessing Contract & Compatibility Decisions

| Scenario | Behavior | Rationale |
| --- | --- | --- |
| **New dataset (`prepare_dataset.py`)** | Writes `preprocessing_contract: {"version": "1.0.0", "fragment_policy": "strip" \| "preserve"}` into `dataset_metadata.json`. | Records the exact fragment handling used to build features. |
| **New trained model (`model.py`)** | Propagates validated `fragment_policy` from `dataset_metadata` into `model_metadata.json["preprocessing_contract"]` (defaults to explicit `"preserve"` if absent). | Eliminates implicit train/serve assumptions. |
| **Legacy artifacts (`exp_a_full_18`, etc.)** | When `"preprocessing_contract"` is absent and `allow_legacy_missing=True`, resolves to `{"version": "0.0.0-legacy", "fragment_policy": "preserve"}`. | Preserves `exp_a_full_18` behavior with zero silent change. |
| **New production promotion (`evaluate_promotion_checks`)** | Calls `resolve_and_validate_preprocessing_contract(metadata, allow_legacy_missing=False)`. | Rejects missing/legacy, non-dict, unknown-version, or invalid-policy contracts before production activation. |
| **Present-but-invalid contract (any loader)** | Fails closed with `ValueError` **before** `joblib.load()` (`load_model_artifacts`, `try_load_production_model`, `try_load_experimental_model`). | Incompatible or corrupted contract metadata never loads silently. |
| **Live inference (`decision.py`)** | Applies `apply_fragment_policy(validated.normalized_url, contract["fragment_policy"])` **solely** to build `ml_features` passed to `score_url_features()` and `explain_random_forest_prediction()`. | Keeps `submitted_url`, `normalized_url`, browser navigation, list matching, threat intel, security validation, and rule-based lexical evidence intact. |
| **Cache key (`build_scan_cache_key`)** | Includes `"preprocessing_contract"` in the SHA-256 key payload. | Prevents cross-policy cache collisions even if `model_sha256` matches. |

---

## 3. Exact Files Changed / Created

| Action | File | Summary |
| --- | --- | --- |
| **Modified** | [features.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/features.py) | Added `PREPROCESSING_CONTRACT_VERSION="1.0.0"`, `SUPPORTED_PREPROCESSING_CONTRACT_VERSIONS`, `LEGACY_PREPROCESSING_CONTRACT_VERSION="0.0.0-legacy"`, `FRAGMENT_POLICY_PRESERVE="preserve"`, `FRAGMENT_POLICY_STRIP="strip"`, `VALID_FRAGMENT_POLICIES`, `build_preprocessing_contract()`, `resolve_and_validate_preprocessing_contract()`, and `apply_fragment_policy()`. `extract_url_features()` itself is unchanged. |
| **Modified** | [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py) | Emits `preprocessing_contract` (`"strip"` or `"preserve"`) in `dataset_metadata.json`. |
| **Modified** | [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py) | Validates/propagates `preprocessing_contract` in `train_and_evaluate()`, records it in `model_metadata.json` and `dataset_summary`, and validates it in `load_model_artifacts()` before `joblib.load()`. |
| **Modified** | [model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model_lifecycle.py) | Added `preprocessing_contract_valid` promotion check (`allow_legacy_missing=False`) and threaded `fragment_policy` through `run_shortcut_bias_audit()` / `_predict_pos_proba()`. |
| **Modified** | [decision.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/decision.py) | Applies the loaded model's `fragment_policy` solely to ML feature extraction/explanation while preserving `validated.normalized_url` and rule-based lexical evidence; added `preprocessing_contract` to `build_scan_cache_key()`. |
| **Modified** | [test_model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_model_lifecycle.py) | Added explicit `preprocessing_contract` to Phase 3.4 test helper `_base_passing_metadata()` (zero weakened assertions). |
| **Created** | [test_preprocessing_contract.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_preprocessing_contract.py) | 25 regression tests covering all 6 fragment categories across all 18 features for both `preserve` and `strip`, browser URL preservation & security validation integrity, `exp_a_full_18` compatibility, 10 fail-closed invalid/unsupported contract cases, dataset→model propagation, and cache-key isolation. |
| **Created** | [ml_improvement_phase3_5_report.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/docs/ml_improvement_phase3_5_report.md) | This report. |

---

## 4. Verification Results (Verbatim)

### Baseline (before edits)
Command: `.\venv\Scripts\python.exe -m pytest -q`
```text
134 passed, 1 warning in 29.55s
```

### Targeted Suite (after edits)
Command: `.\venv\Scripts\python.exe -m pytest tests\test_preprocessing_contract.py -v`
```text
25 passed in 7.45s
```

### Complete Backend Test Suite (after edits)
Command: `.\venv\Scripts\python.exe -m pytest -q`
```text
159 passed, 1 warning in 31.76s
```

*(Single warning is the pre-existing `StarletteDeprecationWarning` for `httpx` vs `httpx2` in `starlette.testclient`.)*

---

## 5. Remaining Risks (Out of Scope for Phase 3.5)

1. **Remaining Phase 3.3 findings F-03 through F-13 remain open**, led by **F-03 (High)** (obfuscated IPv4 `group_domain` split buckets & `is_non_public_ip_hostname()` mismatch) and **F-04 (High)** (`0.50` evaluation threshold vs `0.80`/`0.35` runtime thresholds).
2. **F-05 (Medium):** Under `strip_fragments=False` (default in `prepare_dataset.py`), fragment-variant label conflicts (`https://evil.test/login` vs `#harmless`) are still treated as distinct URLs during dataset deduplication.
3. **Rule-based lexical evidence on fragment keywords:** Keeping rule-based `_extract_lexical_evidence()` on the un-stripped URL intentionally preserves security visibility on `#login-verify-password`, though a benign anchor link containing auth keywords will still generate a lexical evidence item (never a standalone block verdict).
4. **Live model status unchanged:** `exp_a_full_18` remains untouched (`production_ready=False`, legacy `preserve` semantics); no approved production model exists in `models/`.
