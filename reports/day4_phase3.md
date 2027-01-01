# CEHPOINT Day 4 — Phase 3: ML Model Lifecycle Management Report

**Status:** Complete (no model was approved or activated during this phase; `models/active_model.json` does not exist and the API remains honestly in `model_unavailable` state).  
**Scope adherence:** No frontend files, browser extension files, existing model artifacts (`models/experiments/*`, `models/synthetic_smoke_test/*`), or external network calls were added or modified. Docker implementation was not started.

---

## 1. Architecture & Files Changed

### Release Layout
```text
models/
  releases/
    <model_version>/
      random_forest.joblib
      model_metadata.json
  active_model.json        # Created only by explicit human approval/activation
```

### Files Created
- `backend/app/model_lifecycle.py` — Versioned release staging, offline counterfactual shortcut-bias audit, objective promotion gate evaluation, atomic JSON pointer writes (`os.replace`), explicit human approval/activation, safe rollback strictly to previously approved releases, sanitized metadata summaries (no host file paths), and CLI (`python -m backend.app.model_lifecycle`).
- `tests/test_model_lifecycle.py` — 6 comprehensive tests covering unique release creation, no-overwrite enforcement, version ID traversal rejection, domain-leakage rejection, shortcut-bias audit pass/fail/unavailable/inconclusive reporting, failed-gate blocking, missing human-approval blocking, synthetic/tampered SHA-256 rejection, feature-order mismatch rejection, pointer-only loading, rollback-history enforcement, and sanitized API responses.
- `reports/day4_phase3.md` — This report.

### Files Modified
- `backend/app/model.py` — Extended `ProductionModelState` with optional `active_version` and `approval`; updated `try_load_production_model()` to follow `models/active_model.json` strictly when present (validating safe version ID, path containment inside `releases/`, pointer/metadata/binary SHA-256 consistency, exact `FEATURE_NAMES` order, `production_ready=True`, `is_synthetic=False`, and valid approval record; failing closed to `model_unavailable` with no fallback to another release or flat file); preserved backward-compatible flat-directory loading when no pointer exists; extended `read_model_metrics()` with optional `model_dir` to return sanitized JSON-only `releases` summaries.
- `backend/app/schemas.py` — Added optional backward-compatible fields to `ModelStatusResponse` (`active_version`, `approval`, `available_releases`, `latest_release`) and `ModelMetricsResponse` (`releases`).
- `backend/app/main.py` — Wired sanitized release summaries and approval metadata into `GET /api/v1/model/status` and passed `model_dir=cfg.model_dir` into `read_model_metrics()` for `GET /api/v1/model/metrics` (no host filesystem paths or approval secrets exposed).

---

## 2. Retraining Command (Staging Only — Never Auto-Activates)

```powershell
.\venv\Scripts\python.exe -m backend.app.model_lifecycle retrain `
  --train-csv datasets\processed\train.csv `
  --test-csv datasets\processed\test.csv `
  --model-dir models
```

Optional flags: `--version <id>`, `--seed 42`, `--n-estimators 300`, `--max-depth <n>`, `--min-samples-leaf 1`, `--class-weight balanced|balanced_subsample|none`, `--n-jobs 1`, `--drop-features <csv>`, `--min-f1 0.92`, `--max-fpr 0.05`, `--max-flip-rate 0.20`.

Behavior:
- Generates a unique UTC-timestamped version ID (`rf-<YYYYMMDDTHHMMSSZ>-<hex8>`) unless `--version` is supplied.
- Refuses to overwrite an existing release directory (`FileExistsError`).
- Stores `model_artifact.filename` (relative filename only, no local filesystem path), `sha256`, and `size_bytes`.
- Always leaves `lifecycle_status: "experimental"`, `production_ready: false`, `approval: null`, and does **not** create or update `active_model.json`.

To inspect staged releases:
```powershell
.\venv\Scripts\python.exe -m backend.app.model_lifecycle list --model-dir models
```

---

## 3. Evaluation & Audit Checks

Every retraining run records:
- **Domain leakage check:** Reuses `_verify_no_domain_leakage()` and rejects overlapping `group_domain` values (`ValueError`).
- **Held-out metrics:** Precision, recall, F1, macro F1, ROC-AUC, PR-AUC, false-positive rate, false-negative rate, confusion matrix, and classification report.
- **Baseline comparison:** `dummy_most_frequent` and standardized `logistic_regression` on the identical held-out split.
- **Offline shortcut-bias / counterfactual audit (`run_shortcut_bias_audit`):** Zero-network string perturbations (`append_about`, `append_docs_path`, `append_query`, `append_path_and_query`, `swap_https_to_http`) applied to held-out bare-HTTPS legitimate URLs. Reports `unavailable` if no URL column is present and `inconclusive` if fewer than `min_samples` bare-HTTPS legitimate URLs exist (never fabricates a pass).
- **Promotion gate checks (`evaluate_promotion_checks`):**
  1. `not_synthetic`
  2. `canonical_features` (exact 18-feature `FEATURE_NAMES` order)
  3. `leakage_free` (`checked=True` and `domain_overlap == 0`)
  4. `meets_target_f1` (`f1 >= 0.92`)
  5. `max_fpr_ok` (`false_positive_rate <= 0.05`)
  6. `beats_baselines` (`f1_gain_over_dummy > 0` and `f1_gain_over_logistic_regression >= 0`)
  7. `shortcut_bias_audit_passed` (`max_observed_flip_rate <= 0.20`)

---

## 4. Explicit Human Approval & Activation Command

```powershell
.\venv\Scripts\python.exe -m backend.app.model_lifecycle activate `
  --model-dir models `
  --version <model_version> `
  --approved-by "<human-reviewer>" `
  --note "<evaluation-and-approval-rationale>" `
  --confirm-production-approval
```

Safety checks executed before any write:
- Requires non-empty `--approved-by`, non-empty `--note`, and explicit `--confirm-production-approval`.
- Rejects synthetic artifacts, invalid/missing SHA-256, checksum mismatches, feature-order mismatches, non-binary probability artifacts, and any release failing recomputed `promotion_checks`.
- Records UTC approval timestamp, actor, and note in both release `model_metadata.json` (`approval` and `approval_history`) and atomic `active_model.json` (`history`).

---

## 5. Rollback Command

```powershell
.\venv\Scripts\python.exe -m backend.app.model_lifecycle rollback `
  --model-dir models `
  --version <previously-approved-version> `
  --by "<operator-name>" `
  --reason "<rollback-reason>" `
  --confirm-rollback
```

Safety checks:
- Requires explicit `--confirm-rollback`, non-empty `--by`, and non-empty `--reason`.
- Verifies target version appears in `active_model.json` activation history (`action == "activate"`), has `production_ready=True` and valid `approval` metadata, and re-passes SHA-256 + feature-order + promotion-check verification before atomically switching `active_model.json` while preserving full history.

---

## 6. Test Results (Executed)

Command executed:
```powershell
.\venv\Scripts\python.exe -m pytest -v; Write-Output "---FRONTEND---"; npm --prefix frontend test; Write-Output "---EXTENSION---"; node --test extension\tests\*.test.mjs
```

- **Backend pytest (`.\venv\Scripts\python.exe -m pytest -v`):** **78 passed, 0 failed, 0 skipped, 1 warning in 9.93s** (`StarletteDeprecationWarning` from `httpx` with `starlette.testclient`).
- **Frontend tests (`npm --prefix frontend test`):** **2 passed, 0 failed, 0 skipped, 0 cancelled** (`3236.4583` ms).
- **Extension tests (`node --test extension\tests\*.test.mjs`):** **28 passed, 0 failed, 0 skipped, 0 cancelled** (`136.6399` ms).
- **Repository `models/` check:** Untouched (`experiments/`, `synthetic_smoke_test/`, `.gitkeep` only; no `active_model.json` or approved release created).

---

## 7. Known Limitations

1. **No approved production model exists yet:** Existing PhiUSIIL experiments (`exp_a_full_18`, `exp_b_no_https_17`, `exp_c_no_shortcuts_15`) retain documented bare-HTTPS-homepage shortcut bias and fail the counterfactual flip-rate audit (`93.9%–100%` flip rate vs `20%` gate). They remain experimental and unactivated.
2. **Counterfactual audit scope:** `run_shortcut_bias_audit` measures structural invariance on bare-HTTPS legitimate rows in the held-out split; it does not substitute for an independent, modern, full-URL external evaluation dataset.
3. **CLI approval uses local operator trust:** `activate_release` records `approved_by` and prevents accidental/automated promotion, but cryptographic signing of approval records (e.g., GPG/Sigstore) or RBAC-backed CI approvals are not implemented.
4. **No live model hot-reload endpoint:** Changing `active_model.json` takes effect on backend startup/restart (intentional for predictable runtime behavior).
5. **Pre-existing `model_metadata.json` in `models/experiments/*` contains local artifact paths:** `read_model_metrics` and `list_release_summaries` strip path fields before returning JSON, so API responses never expose host paths.
