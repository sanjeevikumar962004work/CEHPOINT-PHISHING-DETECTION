# Day 2 Completion — Implementation Summary

**Date:** 2026-12-30  
**Test Suite:** `.\venv\Scripts\python.exe -m pytest -v` → **57 passed, 1 warning in 28.66s**  
**Status:** Caching, mathematically exact per-prediction RF explanations, and consolidated model card implemented and verified. **No existing model is marked `production_ready: true`.**

> Protected artifacts left untouched: `datasets/raw/*`, `datasets/processed/*`, `backend/app/features.py`, `models/experiments/*`, `models/synthetic_smoke_test/*`, `requirements.txt`, `frontend/`, `extension/`, and all prior audit reports.

---

## Step 1 — URL Scan Caching

### Files Modified / Created
- [config.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/config.py): Added `cache_ttl_seconds` (`CEHPOINT_CACHE_TTL_SECONDS`, default `300.0`; `0` disables caching) and `cache_max_entries` (`CEHPOINT_CACHE_MAX_ENTRIES`, default `10000`) with non-negative validation.
- [database.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/database.py):
  - Added `scan_cache` table indexed by `normalized_url`, `group_domain`, `hostname`, and `expires_at`, plus injectable `clock` for deterministic tests.
  - Added `get_cached_verdict()`, `put_cached_verdict()` (with TTL expiry and oldest-first bounded eviction), and atomic `_invalidate_cache_for_entry_unlocked()` invoked on **every** `add_list_entry()` (both insert and update) and `remove_list_entry()`.
  - Added safe additive migrations on `scan_history` for `cached`, `explanation_summary`, and `ml_explanation_json`.
- [decision.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/decision.py):
  - Added `build_scan_cache_key()` hashing `normalized_url`, `model_status`, `model_sha256`, `high_risk_threshold`, `low_risk_threshold`, and `_provider_signature()` (including `mtime_ns:size` for `LocalThreatFeedProvider` so feed updates bust cache automatically, and returning `None` for opaque custom providers without `cache_id` so mutable test providers never serve stale results).
  - Never caches transient reputation failures (`timeout` or `unavailable`).
  - Records cache hits in `scan_history` with `cached=True` and fresh `scan_id` / `created_at`.
- [schemas.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/schemas.py): Added `cached`, `cache_age_seconds`, and `cache_ttl_seconds` to `ScanVerdictResponse` (and `cached` to `ScanHistoryItem`).
- [test_cache.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_cache.py): Verified cache miss, normalized URL hit (`HTTPS://...` / default `:443`), TTL expiry, transient error non-caching (`timeout` / `unavailable`), history recording, and targeted allowlist/blocklist mutation invalidation (leaving unrelated cached domains intact).

---

## Step 2 — Explainable ML Predictions

### Files Created / Modified
- [explain.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/explain.py):
  - Implemented `explain_random_forest_prediction()` using **exact Saabas tree-path additive decomposition** across all estimators in a fitted scikit-learn `RandomForestClassifier`, matching scikit-learn's internal `float32` split comparisons identically.
  - Verifies exact reconciliation: `baseline_probability + sum(contributions) == model.predict_proba(x)[0, pos_class_index]` within `1e-6` tolerance (raises `ValueError` on mismatch, missing features, or unsupported model type).
  - Converts all 18 features (including continuous/scheme drivers such as `has_https`, `url_length`, `hostname_length`, `path_length`, `query_length`, `digit_count`, `url_entropy`, etc.) into signed plain-English reasons separated into `top_risk_factors` and `top_protective_factors`, plus a documented `limitation` note about split-order sensitivity among correlated features.
- [decision.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/decision.py):
  - Computes `ml_explanation` strictly when an approved `production_ready` Random Forest model is loaded (`None` when `model_unavailable`).
  - Added `_build_explanation_summary()` populating `explanation_summary` faithfully from the active decision source (`threat_intelligence`, `blocklist_override`, `allowlist_override`, `policy_fallback`, or `ml_model`/`ml_plus_reputation`).
  - Kept ML-derived `ml_explanation` cleanly distinct from static rule-based `evidence`.
- [schemas.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/schemas.py): Added `FeatureContributionItem`, `MLExplanation`, `ml_explanation`, and `explanation_summary` to `ScanVerdictResponse` and `ScanHistoryItem`.
- [test_explain.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_explain.py): Verified exact additive reconciliation and determinism on the real 300-tree `exp_a_full_18` artifact (read-only) across 5 diverse URLs, verified missing-feature & unsupported-model errors, and confirmed explanations surface continuous/scheme drivers on `https://docs.python.org/3/library/urllib.parse.html`.

---

## Step 3 — Model Card

- Created [model_card.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/docs/model_card.md) consolidating:
  - Dataset source (`uci_phiusiil`, SHA-256, licence/DOI, excluded 54 precomputed columns, label inversion) and audited external candidates (GramBeddings, Mendeley).
  - Exact 18 feature list and limitations.
  - Leak-free `StratifiedGroupKFold(n_splits=5, fold=0)` split methodology (`0` domain overlap).
  - Exact Experiment A/B/C artifact SHA-256s, sizes, hyperparameters, precision, recall, F1, macro-F1, ROC-AUC, PR-AUC, FPR, FNR, confusion matrices, baselines, and global feature importances pulled directly from `model_metadata.json`.
  - Complete shortcut-bias findings (`url_length - hostname_length == 9`), hard-subset recall (`0.6227–0.6550` on HTTPS root-only phishing), counterfactual perturbation flip rates (`93.9%–100%`), 10-URL probe results, missing calibration/5-fold CV variance, and explicit **`NOT PRODUCTION-READY`** release status.

---

## Actual Test Suite Output

Command: `.\venv\Scripts\python.exe -m pytest -v`

```text
tests/test_api.py: 4 passed
tests/test_cache.py: 3 passed
tests/test_decision_architecture.py: 5 passed
tests/test_explain.py: 3 passed
tests/test_features.py: 28 passed
tests/test_training_pipeline.py: 14 passed
======================= 57 passed, 1 warning in 28.66s ========================
```

*(Single warning is `StarletteDeprecationWarning` from `fastapi/testclient.py` regarding `httpx` vs `httpx2`.)*

---

## Remaining Limitations

- **No approved production ML model:** All saved models remain `production_ready: false`; backend API continues running honestly in `model_unavailable` mode until a de-biased, externally validated model is trained and promoted.
- **Saabas path-order dependence:** Exact additive tree-path decomposition attributes correlated features (e.g., `url_length` vs `hostname_length`) according to split order; exact interventional TreeSHAP would require an additional dependency (e.g., `shap`).
- **Missing multi-fold CV & probability calibration metrics:** Only fold `0` is evaluated so far; Brier score / reliability curve remain future work.
- **Frontend & browser extension not started** (kept intentionally paused as requested).
