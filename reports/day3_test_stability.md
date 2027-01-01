# Day 3 — Test Stability Investigation & Resolution Report

## 1. Summary

Investigated and resolved the intermittent failure in `tests/test_explain.py::test_saabas_contributions_reconcile_exactly_on_real_rf_experiment`.

- **Root cause:** The saved `exp_a_full_18` `RandomForestClassifier` artifact has `n_jobs=-1`. When `explain_random_forest_prediction()` calls `model.predict_proba(row_df)`, scikit-learn performs parallel thread-pool reduction across 300 trees, introducing 1–3 ULP IEEE-754 floating-point differences (`~1e-16` to `4.4e-18`), while the single-threaded Saabas tree-path decomposition itself is 100% deterministic.
- **Resolution:** Updated [test_explain.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_explain.py) to assert bit-for-bit equality on all deterministic Saabas fields (`method`, `baseline_probability`, `summary`, `limitation`, `contributions`, `top_risk_factors`, `top_protective_factors`), apply a scientifically justified `abs_tol=1e-12` IEEE-754 ULP tolerance to `predicted_probability` and `reconciliation_error` under `n_jobs=-1`, and additionally verify exact `seq_a == seq_b` equality under `n_jobs=1`.
- **Zero backend logic, model artifacts, feature extraction, or training data were modified.**
- **Final status:** **63 passed, 0 failed, 0 skipped** (`pytest -v`) and clean `npm run build` (`4.13s`).

---

## 2. Independent Reproduction & `n_jobs` Comparison

### 5-Run Reproduction Before Fix
Command: `1..5 | ForEach-Object { .\venv\Scripts\python.exe -m pytest tests/test_explain.py::test_saabas_contributions_reconcile_exactly_on_real_rf_experiment -q }`
- **Run 1:** PASSED (`exit=0`)
- **Run 2:** FAILED (`exit=1`) — `predicted_probability`: `0.006888121532489292 != 0.006888121532489291`
- **Run 3:** FAILED (`exit=1`) — `predicted_probability`: `0.006888121532489291 != 0.006888121532489289`
- **Run 4:** FAILED (`exit=1`) — `predicted_probability`: `0.006888121532489289 != 0.006888121532489294`
- **Run 5:** PASSED (`exit=0`)

### Direct `n_jobs=-1` vs `n_jobs=1` Comparison
Evaluated `model.predict_proba(row_df)` 20 times on `https://www.wikipedia.org/` using `models/experiments/exp_a_full_18`:

```text
Saved model.n_jobs: -1
n_jobs=-1 unique count over 20 calls: 4 [0.0068881215324892876, 0.006888121532489289, 0.006888121532489291, 0.006888121532489292]
n_jobs=1  unique count over 20 calls: 1 [0.006888121532489291]
```

Confirmed: IEEE-754 addition is non-associative across parallel thread scheduling (`n_jobs=-1`, max spread `4.4e-18`), whereas single-threaded execution (`n_jobs=1`) is 100% deterministic.

---

## 3. Fix Applied

Modified [tests/test_explain.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_explain.py):
- Preserved all reconciliation assertions (`abs_tol=1e-6` on reconciled probability, `abs_tol=1e-9` against `predict_proba`, `reconciliation_error < 1e-6`, direction/reason checks).
- Asserted exact `==` equality on all deterministic Saabas outputs (`method`, `baseline_probability`, `summary`, `limitation`, `contributions`, `top_risk_factors`, `top_protective_factors`).
- Used `math.isclose(..., abs_tol=1e-12)` for `predicted_probability` and `reconciliation_error` under `n_jobs=-1` (6 orders of magnitude tighter than `1e-6` while safely accommodating `~1e-16` parallel float reduction noise).
- Added explicit single-threaded (`n_jobs=1`, restored in `finally`) exact dictionary equality check (`assert seq_a == seq_b`).

---

## 4. Verification Results

### 5-Run Stability Check After Fix
- **Run 1–5:** **5/5 PASSED** (`3.56s`, `3.29s`, `3.28s`, `3.31s`, `3.18s`).

### Complete Backend Test Suite (`.\venv\Scripts\python.exe -m pytest -v`)
- **Result:** **63 passed, 0 failed, 0 skipped, 1 warning in 6.28s**
  - All 63 tests across `test_api.py`, `test_api_extensions.py`, `test_cache.py`, `test_decision_architecture.py`, `test_explain.py`, `test_features.py`, and `test_training_pipeline.py` passed.
  - The single warning is the pre-existing `StarletteDeprecationWarning` (`httpx` vs `httpx2` in `fastapi/testclient.py`).

### Frontend Production Build (`Push-Location frontend; npm run build; Pop-Location`)
- **Result:** Exit code `0`, built in `4.13s` (`0` errors, `0` warnings).

Stopping here before browser extension development as requested.
