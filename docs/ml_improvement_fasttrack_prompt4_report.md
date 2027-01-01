# CEHPOINT — Fast-Track Prompt 4 Report: Final ML Reliability Audit (F-11, F-12, F-13)

**Date:** 2027-01-01  
**Project Root:** `C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION`  
**Scope:** Resolve F-11, F-12, and F-13 from `docs/ml_improvement_phase3_3_audit.md` and complete a cross-phase trust-boundary audit  
**Git Status:** Workspace is not a Git repository; no commits created.

---

## 1. Part A — F-11: Split Scope & Public Suffix List Reliability

### Findings Confirmed
1. `backend/app/model.py::_verify_no_domain_leakage()` checked `group_domain` without recording or enforcing explicit `split_scope` compatibility against `dataset_metadata.split.group_scope`.
2. `model_lifecycle.py::evaluate_promotion_checks()` did not verify `split_scope == "registered"` or `registered_domain_isolated is True`.
3. Under the bundled offline PSL snapshot (`include_psl_private_domains=True`), 7 multi-tenant platforms (`weeblysite.com`, `ipfs.io`, `wordpress.com`, `sites.google.com`, `docs.google.com`, `surge.sh`, `forms.gle`) silently fall back to their ICANN registered domain without metadata visibility.

### Fixes Implemented
- **`datasets/prepare_dataset.py`**
  - Exported `KNOWN_PSL_PRIVATE_SUFFIX_GAPS` (the 7 empirically verified bundled-PSL gaps).
  - Added offline `assess_psl_resolution(urls)` reporting `psl_mode="bundled_offline_snapshot"`, `network_fetch_disabled=True`, `unknown_suffix_host_count`, `known_private_suffix_gap_hits`, and `resolution_reliable` (**zero network fetches**).
  - Added `split.registered_domain_isolated`, explicit `split.scope_warning` whenever `split_group_scope == "effective"`, and top-level `psl_resolution` to `dataset_metadata.json`.
- **`backend/app/model.py`**
  - Added `split_group_scope` parameter and mismatch rejection in `train_and_evaluate()`.
  - Updated `_verify_no_domain_leakage()` to enforce scope-consistent checks (`registered` vs `effective`), never claim `registered_domain_isolated=True` when registered domains overlap, record `"unspecified"` when legacy metadata lacks `split.group_scope`, and attach `psl_resolution` when present.
- **`backend/app/model_lifecycle.py`**
  - Added `_validate_split_scope_compatibility()` and `split_scope_compatible` gate in `evaluate_promotion_checks()` requiring `leakage_check.split_scope == "registered"`, `registered_domain_isolated is True`, and no mismatch against `dataset_summary.split.group_scope`.

### Unresolved PSL Limitations
- No network PSL updates are downloaded during training or runtime (by design). Multi-tenant isolation on the 7 bundled-PSL gap platforms and unlisted suffixes remains conservative/incomplete unless a manually curated, audited offline PSL snapshot is bundled later.

---

## 2. Part B — F-12: Baseline Integrity, Atomic Writes & Parallelism Determinism

### Findings Confirmed
1. `backend/app/model.py::read_model_metrics()` hardcoded `"baselines": {}` for `active_summary` while populating `baselines` for `experiments` and `releases`.
2. `evaluate_promotion_checks()` accepted `baseline_comparison` gain floats without validating `metadata["baselines"]` or recalculating gains.
3. `joblib.dump()` in both `save_model_artifacts()` and `retrain_versioned_release()` wrote directly to target paths (non-atomic), and `save_model_artifacts()` wrote `model_metadata.json` non-atomically.
4. `activate_release()` updated `release_dir/model_metadata.json` to `production_ready=True` before writing `active_model.json`, with no rollback if pointer replacement failed.
5. `n_jobs` lacked validation (`0`, `< -1`, `bool`, non-int) and parallel-execution nondeterminism was unwarned.

### Fixes Implemented & Failure-Injection Evidence
- **Baseline metadata:**
  - Extracted shared `_extract_baseline_summary()` in `backend/app/model.py` and reused it for `active_model`, `experiments`, and `releases`.
  - Added `_validate_baselines_metadata()` in `backend/app/model_lifecycle.py` and `baselines_valid` gate requiring non-empty `dummy_most_frequent` and `logistic_regression` dicts with finite `[0.0, 1.0]` metrics (`f1`, `precision`, `recall`, `false_positive_rate`) and recalculating `f1_gain_over_dummy` and `f1_gain_over_logistic_regression` (`<= 1e-6` tolerance).
- **Atomic artifact writes:**
  - Added `_dump_joblib_atomic()` (sibling temp file + open writable handle + `flush()` + `os.fsync()` + `os.replace()` — verified on Windows after catching `Errno 9` on read-only `fsync`) and `_write_json_atomic()` in `backend/app/model.py`.
  - Updated `save_model_artifacts()` to use both atomic helpers.
  - Updated `retrain_versioned_release()` to stage both `random_forest.joblib` and `model_metadata.json` in a sibling temp directory and atomically rename via `os.replace()`, cleaning up on failure so partial release directories never remain.
  - Updated `activate_release()` to save original `model_metadata.json` bytes and atomically restore them if writing `active_model.json` fails.
- **Parallelism & reproducibility:**
  - Added `_validate_n_jobs()` rejecting `bool`, non-int, `0`, and `< -1`.
  - Recorded `hyperparameters.deterministic_single_thread = (n_jobs == 1)` and emitted an explicit `UserWarning` when `n_jobs != 1`.
  - Bit-for-bit reproducibility is **only** claimed for `n_jobs=1`, not for parallel execution (`n_jobs != 1`).
- **Failure-injection tests verified (`test_f12_atomic_writes_and_failure_injection`):**
  - Injected `OSError` during `joblib.dump` → target absent, zero stray `.tmp` files.
  - Injected `OSError` during `retrain_versioned_release` → release directory absent.
  - Injected `OSError` during `activate_release` pointer swap → `model_metadata.json` rolled back to `production_ready=False`, `lifecycle_status="experimental"`, `active_model.json` absent.

---

## 3. Part C — F-13: Numeric-Path Audit, Cache Keys & URL Variance

### Findings & Fixes Implemented
- **Numeric / version path detection (`datasets/prepare_dataset.py`):**
  - Kept existing `numeric_path_segment` (`r"/\d+(?:/|$)"`) unchanged for backward compatibility (matches `/2026/report`, misses `/v2/users`).
  - Added additive audit metric `alphanumeric_version_path_segment` (`r"/v\d+(?:\.\d+)*(?:/|$)"`, case-insensitive) in `compute_dataset_structure_audit()` — zero change to the 18 production ML features or model compatibility.
- **Bounded hostname-keyed LRU cache (`datasets/prepare_dataset.py`):**
  - Split `extract_effective_domain()` over `_extract_effective_domain_from_hostname()` (both `@lru_cache(maxsize=262_144)`) so unique paths on repeated hosts do not thrash PSL lookups while preserving `cache_info()` / `cache_clear()`.
- **Cache key completeness (`backend/app/decision.py`):**
  - Added `"is_experimental": bool(getattr(model_state, "is_experimental", False))` and `"feature_names": list(FEATURE_NAMES)` to `build_scan_cache_key()` alongside `normalized_url`, `model_status`, `model_sha256`, `preprocessing_contract`, `high_risk_threshold`, `low_risk_threshold`, and `reputation_provider`.
  - Verified bounded FIFO eviction in SQLite `scan_cache` (`database.py::put_cached_verdict()`).
- **Raw vs normalized URL variance:**
  - Confirmed `HTTPS://EXAMPLE.COM:443/a` preserves raw `submitted_url` for history/explanations while producing identical `normalized_url` (`https://example.com/a`) and identical 18 ML features as already-normalized inputs. No broad URL normalization that strips phishing signals was added.

---

## 4. Part D — Cross-Phase Trust-Boundary Audit (Full Pipeline)

| Trust Boundary Question | Status | Evidence / Honest Residual Risk |
| --- | --- | --- |
| Can tampered evaluation metadata authorize a release? | **Partially Mitigated (Internal Checks Enforced)** | `evaluate_promotion_checks()` recalculates high-threshold F1/FPR from `(tn, fp, fn, tp)`, validates `abstention_region`, validates `baselines` + recalculates gains, enforces `max_observed_flip_rate <= 0.20` and `threshold_flip_rates`, and enforces `split_scope == "registered"`. Stored `passed: true` flags are ignored. |
| Can a modified confusion matrix pass promotion without checking actual `test.csv`? | **Residual Gap (Honest Limitation)** | Internal arithmetic consistency of `(tn, fp, fn, tp)` is verified, but `activate_release()` does **not** re-run the model binary against an immutable checksum-bound held-out `test.csv`. |
| Are artifact hashes and metadata bound together? | **Partially Bound** | `active_model.json.active_sha256` matches `model_metadata.json.model_artifact.sha256` and actual `random_forest.joblib` SHA-256 (verified before `joblib.load()`). Metadata JSON itself is not externally cryptographically signed. |
| Can an old preprocessing or split contract be accepted accidentally? | **Blocked for Promotion** | Production promotion enforces explicit `preprocessing_contract` (`allow_legacy_missing=False`) and `split_scope == "registered"` + `registered_domain_isolated is True`. Legacy `exp_a_full_18` stays strictly opt-in experimental. |
| Can a release become active if only part of its artifact set was written? | **Blocked** | Atomic temp-file + `flush` + `fsync` + `os.replace()` for both joblib and JSON; staged release dir rename on `retrain`; `activate_release()` restores original metadata bytes on pointer-write failure. |
| Can runtime thresholds differ from promotion-evaluated thresholds? | **Blocked at Activation; Residual Gap at Startup** | `activate_release()` enforces exact match against `expected_low_risk_threshold` / `expected_high_risk_threshold`. However, `try_load_production_model()` does not yet cross-check `Settings` thresholds on server startup if env vars are changed *after* activation. |
| Can an experimental model be treated as production-approved? | **Blocked** | `try_load_production_model()` requires `production_ready is True` and valid approval; `try_load_experimental_model()` rejects `production_ready is True`; `decision.py` forces `uncertain`/`caution`/`policy_fallback`; `extension/shared/verdict.js` enforces `isMlVerified=false`. |

### Additional Pipeline Layers Reviewed
1. **Dataset ingestion & provenance:** Explicit `source_column` overrides and fail-closed licensing checks (F-10).
2. **Label normalization:** Strictly unambiguous defaults (`0`/`legitimate`/`legit`, `1`/`phishing`/`phish`) (F-07).
3. **URL validation & canonicalization:** Shared `MAX_URL_LENGTH = 8192` (F-08), obfuscated IPv4 canonicalization (F-03), fragment-variant conflict dropping (F-05).
4. **Domain grouping & split isolation:** Pre/post-split integrity checks on both split APIs (F-09), explicit `split_scope` and offline PSL gap reporting (F-11).
5. **Preprocessing contract:** Fails closed on missing/ambiguous/contradictory metadata (F-02 + Fast-Track Prompt 1).
6. **Feature extraction & cache:** Deterministic 18-feature extractor, non-finite rejection (F-06), complete bounded cache keying (F-13).
7. **Training, evaluation, shortcut audit & promotion:** Runtime-aligned `0.35`/`0.80` evaluation + hard `<= 0.20` flip-rate ceiling (F-01, F-04), validated baselines, atomic writes, `n_jobs=1` determinism (F-12).
8. **Loading & inference:** SHA-256 before `joblib.load()`, fail-closed `model_unavailable`, pure advisory experimental policy.

---

## 5. Files Modified and Created

### Modified
- `datasets/prepare_dataset.py`
- `backend/app/model.py`
- `backend/app/model_lifecycle.py`
- `backend/app/decision.py`
- `tests/test_model_lifecycle.py` (updated `_base_passing_metadata()` and `_prepare_gate_eligible()` so synthetic test fixtures remain internally consistent with the new F-11/F-12 gates; zero assertions weakened)
- `tests/test_fasttrack_prompt3.py` (updated `_valid_runtime_metadata()` with explicit `split_scope="registered"` and consistent `baselines`; zero assertions weakened)

### Created
- `tests/test_fasttrack_prompt4.py` (7 regression and failure-injection tests covering F-11, F-12, and F-13)
- `docs/ml_improvement_fasttrack_prompt4_report.md`

---

## 6. Verification Results (Verbatim)

### Baseline (`.\venv\Scripts\python.exe -m pytest -q`)
```text
264 passed, 1 warning in 36.24s
```

### Full Backend Suite (`.\venv\Scripts\python.exe -m pytest -q`)
```text
........................................................................ [ 26%]
........................................................................ [ 53%]
........................................................................ [ 79%]
.......................................................                  [100%]
============================== warnings summary ===============================
venv\Lib\site-packages\fastapi\testclient.py:1
  C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION\venv\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
271 passed, 1 warning in 39.28s
```

- **Test delta:** `264` baseline + `7` new tests in `tests/test_fasttrack_prompt4.py` = **`271` passed, `0` failed, `0` skipped**.
- **Warnings:** Only the pre-existing `StarletteDeprecationWarning` (`httpx` / `starlette.testclient`).
- **Frontend / Extension:** No frontend or extension interfaces changed; those suites were not re-run.

### Import, CLI & Artifact Safety Checks
- `import backend.app.features, backend.app.security, backend.app.config, backend.app.decision, backend.app.model, backend.app.model_lifecycle, datasets.prepare_dataset` → `ALL_IMPORTS_OK`
- `python -m backend.app.model_lifecycle --help` confirms `{retrain,list,activate,rollback}`.
- `Test-Path "models\active_model.json"` → `False` (no production model activated).
- `datasets\processed\dataset_metadata.json` LastWriteTimeUtc unchanged: `2026-12-30T09:08:52Z`.
- `models\experiments\exp_a_full_18\model_metadata.json` LastWriteTimeUtc unchanged: `2026-12-30T16:05:12Z`.

---

## 7. Production Approval Assessment

**Production approval is NOT possible based on current evidence:**
1. No unbiased, externally validated phishing + realistic legitimate URL model has been trained or evaluated against held-out out-of-distribution data.
2. Existing experiment `exp_a_full_18` retains severe bare-HTTPS-homepage shortcut bias (`production_ready=false`).
3. Threat intelligence provider is not configured by default.
4. Residual trust-boundary hardening opportunities remain documented above (held-out re-evaluation at activation, external metadata signing, startup threshold cross-check in `try_load_production_model()`).
5. Workspace is not a Git repository.

---

ENGINEERING AUDIT COMPLETE — PRODUCTION NOT APPROVED
