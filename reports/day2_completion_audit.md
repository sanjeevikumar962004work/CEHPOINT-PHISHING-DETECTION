# Day 2 Completion Audit (Read-Only)

**Audit date:** 2026-12-30  
**Scope:** Strictly read-only inspection of existing code, datasets, model metadata, tests, and audit reports against the four original Day 2 requirements plus model card and caching readiness.  
**Changes made:** None (only this report was created; zero source files, datasets, model artifacts, or prior reports were modified, deleted, or trained).

---

## Executive Summary Table

| Day 2 Area | Status | Summary Evidence |
| --- | :---: | --- |
| **1a. URL feature engineering (18 features)** | **Completed** | `backend/app/features.py` (`FEATURE_NAMES`, `extract_url_features`), 28 passing tests. |
| **1b. Offline training pipeline & held-out evaluation** | **Completed** | `datasets/prepare_dataset.py`, `backend/app/model.py`, Experiments A/B/C in `models/experiments/`, `0` domain overlap. |
| **1c. Production-ready final model & external validation** | **Pending** | All 4 saved artifacts have `production_ready: false`; root `models/random_forest.joblib` does not exist. Severe PhiUSIIL shortcut bias confirmed; no suitable external phishing benchmark verified yet. |
| **2. Plain-English feature-contribution explanations** | **Partially Completed** | Static lexical rule evidence (`_extract_lexical_evidence`) exists for 7 binary/count signals, **not** actual per-prediction ML feature contributions (SHAP / tree contributions) and omits the top model drivers (`has_https`, `url_length`, `hostname_length`, `digit_count`, `url_entropy`). |
| **3. Allowlist / blocklist overrides** | **Completed** | Normalized SQLite persistence (`list_entries`), CRUD endpoints, precedence (`threat_intel > blocklist > allowlist > ML`), tested in `test_decision_architecture.py` and `test_api.py`. *(Admin auth and entry TTL are future hardening.)* |
| **4. Caching** | **Pending** | Zero URL scan or reputation caching exists anywhere in `backend/app/*.py`. |
| **5. Model card** | **Pending** | No model card file exists anywhere in the repository (`docs/` contains only `dataset_workflow.md`). |

---

## 1. Completed Items (With Code-Level Evidence)

1. **18-feature offline URL extractor**
   - File: [features.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/features.py)
   - Defines `FEATURE_NAMES` (18 ordered features) and `extract_url_features(url)` using `urllib.parse`, `ipaddress`, and offline `tldextract(suffix_list_urls=(), cache_dir=None)`. Zero network/fetching imports.
2. **Real dataset preparation & leak-free grouped split**
   - File: [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py)
   - Outputs: `datasets/processed/{urls_dataset,train,test}.csv`, `dataset_metadata.json` (`uci_phiusiil`, SHA-256 verified, `235,795` raw → `234,894` retained, labels inverted `0 = legitimate, 1 = phishing`, `187,915` train / `46,979` test, `StratifiedGroupKFold(n_splits=5, fold=0)`, `random_state=42`, `0` domain overlap).
3. **Controlled PhiUSIIL ablation experiments A, B, and C**
   - Artifacts: `models/experiments/{exp_a_full_18,exp_b_no_https_17,exp_c_no_shortcuts_15}/{random_forest.joblib,model_metadata.json}`
   - Report: [phiusiil_shortcut_experiment.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/phiusiil_shortcut_experiment.md)
   - Observed held-out metrics (`n = 46,979`, `class_weight="balanced"`, `n_estimators=300`, `seed=42`):

| Experiment | Features | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | Confusion Matrix `[[TN, FP], [FN, TP]]` | `production_ready` |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | :---: |
| **A — Full** | 18 | 0.9732 | 0.8710 | 0.9193 | 0.9549 | 0.9622 | 0.0178 | `[[26491, 479], [2582, 17427]]` | `false` |
| **B — No `has_https`** | 17 | 0.9711 | 0.8782 | 0.9223 | 0.9613 | 0.9661 | 0.0194 | `[[26447, 523], [2437, 17572]]` | `false` |
| **C — No `has_https`, `path_length`, `query_length`** | 15 | 0.9701 | 0.8794 | 0.9225 | 0.9613 | 0.9660 | 0.0201 | `[[26428, 542], [2414, 17595]]` | `false` |

   - Baselines recorded: `dummy_most_frequent` (`F1 = 0.0000`), `logistic_regression` (`F1 = 0.9141 / 0.7996 / 0.7531`).
   - Production-model safety guard in [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py) strictly rejects all three experiments and `models/synthetic_smoke_test/`.
4. **Allowlist / blocklist overrides & precedence**
   - Files: [database.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/database.py) (`list_entries` table, `find_matching_entry`), [security.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/security.py) (`normalize_list_entry`), [decision.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/decision.py), [main.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/main.py) (`GET/POST/DELETE /api/v1/lists/{allowlist|blocklist}`).
   - Enforces exact URL match prioritized over hostname/registrable domain; confirmed malicious threat intelligence overrides allowlist entries.

---

## 2. Partially Completed Items (Gaps Identified)

### Plain-English Explanations
- **What exists:** `_extract_lexical_evidence()` in [decision.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/decision.py#L46-L108) outputs structured `EvidenceItem` objects (`category`, `code`, `detail`, `value`) for 7 static lexical triggers only: `has_ip_address == 1`, `has_punycode == 1`, `brand_impersonation_indicator == 1`, `at_symbol_count > 0`, `suspicious_tld == 1`, `suspicious_keyword_count > 0`, and `subdomain_count >= 3` (plus `non_public_ip_host`, override/threat-intel entries, and `model_unavailable` caveat).
- **What is missing:**
  1. **No actual per-prediction ML feature contributions:** `decision.py` never computes local attributions from the `RandomForestClassifier` (e.g., signed tree-path contributions / TreeSHAP-style decomposition vs. training base rate) showing which features pushed the probability *toward phishing* vs *toward legitimate*.
  2. **Mismatch between explanations and actual model drivers:** Global feature importances in Experiments A/B/C are dominated by `has_https` (`0.4196` in A), `url_length` (`0.1081–0.2683`), `hostname_length` (`0.0324–0.2244`), `digit_count` (`0.1426–0.1464`), `url_entropy` (`0.0871–0.1134`), `path_length`, `special_character_count`, `hyphen_count`, and `dot_count` — **none** of which appear in `_extract_lexical_evidence()`. A URL scored `0.99` purely from length/entropy/protocol patterns currently returns **zero lexical explanations** explaining *why* the model flagged it.
  3. **No plain-English summary field:** `ScanVerdictResponse` in [schemas.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/schemas.py) lacks a human-readable `explanation_summary` string (or ranked `top_risk_factors` / `top_protective_factors`).
  4. **Missing tests:** No tests verify explanation accuracy, directional consistency with model probability shifts, continuous-feature attribution coverage, or clear phrasing for end users.

---

## 3. Pending Items

### A. Final Production-Ready Model & External Validation
- **Status:** **Blocked / Pending.** None of Experiments A, B, or C is suitable for production.
  - All three models recover PhiUSIIL's bare-HTTPS-homepage collection artifact (`url_length - hostname_length == 9` for `100.00%` of legitimate rows vs `33.98%` of phishing rows).
  - Counterfactual harmless edits (`/about`, `/docs/getting-started`, `/?page=2&lang=en`, `http://` swap) flip **`93.9%–100.0%`** of held-out legitimate URLs to phishing.
  - Genuine held-out recall on `https://` root-only phishing (`n = 6,841`) is only **`0.6227` (A) / `0.6480` (B) / `0.6550` (C)**.
  - `9 / 10` realistic documentation/reference URLs in the diagnostic probe were flagged at `p = 0.9967–1.0000`.
  - **The `0.9193–0.9225` F1 scores on PhiUSIIL do NOT demonstrate real-world reliability.**

### B. Model Card
- **Status:** **Not created.** Confirmed via full file listing: no model card exists anywhere in the repo.
- **Already available (scattered across files):** Dataset provenance & SHA-256 (`datasets/processed/dataset_metadata.json`), split method & zero-overlap proof, 18 feature specs & disclaimers (`features.py`), hyperparameters & environment versions (`model_metadata.json`), metrics, confusion matrices, baselines, and shortcut-bias diagnostics (`reports/phiusiil_shortcut_experiment.md`).
- **Still missing to write an honest, complete Model Card (`docs/model_card.md`):**
  - Consolidated formal model card structure (Intended Use, Out-of-Scope Uses, Training/Eval Provenance, Bias/Shortcut Analysis, Failure Modes, Ethical/Security Trade-offs, Release Gate Status = `NOT PRODUCTION-READY`).
  - **Probability calibration analysis** (e.g., Brier score / reliability diagram — not yet computed).
  - **Multi-fold CV variance** (only fold 0 of `StratifiedGroupKFold(n_splits=5)` was evaluated so far).
  - **Dataset licence/citation summary** for UCI PhiUSIIL.

### C. Caching
- **Status:** **Not implemented.** `Select-String` across `backend/app/*.py` shows zero scan-result or reputation caching (the only `cache` matches are `tldextract(..., cache_dir=None)` disabling disk cache writes, plus keyword strings `"expire"`/`"expired"`).
- **Missing components:**
  - Cache storage backend (e.g., SQLite `scan_cache` table in `database.py` or bounded in-memory LRU/TTL cache with thread safety).
  - Composite cache key: `(normalized_url, model_sha256_or_unavailable, low_threshold, high_threshold, reputation_provider_id)`.
  - Configurable TTL & max size (`CEHPOINT_CACHE_TTL_SECONDS`, `CEHPOINT_CACHE_MAX_ENTRIES`) with expiry checks.
  - **Invalidation on list mutations:** Creating, updating, or deleting an allowlist/blocklist entry (`POST`/`DELETE /api/v1/lists/{allowlist|blocklist}`) must invalidate affected cached URLs/domains (or bump a list-version token / clear cache cleanly).
  - **Safe bypass rules:** Do **not** cache transient `timeout` / `unavailable` reputation errors (or use a very short negative TTL); do **not** serve stale cached verdicts across threshold or model-version changes.
  - Response visibility (`cached: bool`, optional `cache_age_seconds`) and dedicated unit/API tests.

*(Note: Minor future hardening outside core Day 2 scope also includes optional `expires_at` on allowlist/blocklist entries and authentication on admin list/history routes.)*

---

## 4. Existing Test Coverage

Total current suite (last verified run): **51 passed, 0 failed** (`pytest -v`).

| Test File | Tests | What Is Covered | What Is Missing |
| --- | :---: | --- | --- |
| [test_features.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_features.py) | 28 | Normal HTTPS, suspicious, IPv4/IPv6/obfuscated IP, punycode, malformed/empty inputs, entropy, brand allowlist/lookalikes, keywords. | *(Solid)* |
| [test_training_pipeline.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_training_pipeline.py) | 14 | Normalization, dedup/conflicts, PhiUSIIL inversion & feature exclusivity, grouped split, ablation `--drop-features`, FPR, artifact round-trip, zero network imports. | Multi-fold CV / calibration checks (not implemented yet). |
| [test_decision_architecture.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_decision_architecture.py) | 5 | Production-model guard, SHA-256 verification, threshold bounds, URL/list normalization, reputation failures, override conflicts, disclaimers, `model_unavailable`. | Model feature-contribution explanations; cache hit/miss/TTL/invalidation/degraded-state tests. |
| [test_api.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_api.py) | 4 | `model_unavailable` boot, experimental-model rejection, list CRUD, threat-intel overriding allowlist, history filtering, `422`/`429`. | Cache behavior & invalidation via API; `explanation_summary` consistency via API. |

---

## 5. External Validation Limitations (Read-Only Reports Reviewed)

- **GramBeddings** ([grambeddings_dataset_audit.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/grambeddings_dataset_audit.md)): **Blocked / Unverified.** Official download is gated behind a Google Form; dataset lacks a clear open-data/redistribution licence (*"free for academic purposes"* only); label encoding conflicts between docs (`-1/1` vs `2/1`).
- **Mendeley Malicious & Benign Webpages** ([mendeley_dataset_audit.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/mendeley_dataset_audit.md)): **Unsuitable** for training or primary phishing evaluation. Verified `CC BY 4.0` and SHA-256 matched, but `99.93%` of `good` URLs are legacy `http://` (vs PhiUSIIL's `100%` `https://` legitimate), `"bad"` mixes malware + phishing, internal train/test leaks `19,288` URLs / `41,738` domains, and `87/91` overlapping URLs conflict with PhiUSIIL. *(Only narrow use: tiny domain-disjoint HTTPS non-root/query `good` diagnostic slice: `541`/`56` train, `185`/`17` test.)*
- **Bottom line:** We do **not** currently have a reliable, openly licensed, modern full-URL external dataset containing both verified legitimate HTTPS non-root/query URLs and phishing-only URLs to perform meaningful out-of-distribution validation or train a production-ready model.

---

## 6. Recommended Implementation Order (Awaiting Approval)

1. **Implement Caching (`backend/app/config.py`, `database.py`, `decision.py`, `schemas.py`, `main.py`):**
   - Add SQLite `scan_cache` table (or thread-safe TTL cache) keyed by `(normalized_url, model_sha256_or_status, thresholds, list_version, reputation_mode)` with `CEHPOINT_CACHE_TTL_SECONDS`.
   - Skip caching transient `timeout`/`unavailable` reputation outcomes.
   - Invalidate cache deterministically on every `POST`/`DELETE /api/v1/lists/{allowlist|blocklist}` call (and via `list_version` bump so even concurrent races cannot return stale overrides).
   - Expose `cached` (and optional `cache_age_seconds`) in `ScanVerdictResponse` and still record or accurately handle scan-history auditing.
   - Add unit + API tests for hit/miss, normalization equivalence, TTL expiry, list-update invalidation, threshold/model change invalidation, and non-caching of transient failures.
2. **Implement Actual Per-Prediction Plain-English Explanations (`backend/app/explain.py`, `decision.py`, `schemas.py`):**
   - Add pure-Python Random Forest tree-path contribution calculation (zero new heavy dependencies — walks each tree's exact decision path from `estimator.tree_`, producing exact signed additive contributions matching `predict_proba(x) - base_rate`!).
   - Map top positive (risk-increasing) and negative (risk-decreasing) contributors across **all 18 features** (including `has_https`, `url_length`, `hostname_length`, `digit_count`, `url_entropy`, `path_length`, `query_length`, etc.) into clear plain-English templates, plus honest fallback messages when `model_unavailable` or when overrides/threat-intel drove the decision.
   - Add `explanation_summary` + structured `feature_contributions` to `ScanVerdictResponse` (keeping static lexical `evidence` clearly distinguished from ML attributions).
   - Add unit tests asserting sum-of-contributions matches `model.predict_proba(x) - base_rate` within floating-point tolerance, plain-English phrasing works for both high-risk and low-risk predictions, and `model_unavailable` emits no fake ML contributions.
3. **Write Consolidated Model Card (`docs/model_card.md`) + Optional Calibration/5-Fold CV Metrics:**
   - Optionally run read-only calibration (Brier score) and full 5-fold `StratifiedGroupKFold` CV variance check on the existing PhiUSIIL dataset (saving metrics separately without overwriting `models/experiments/*` or root `models/`).
   - Author `docs/model_card.md` consolidating dataset provenance, 18 features, split methodology, metrics/baselines/confusion matrices, shortcut-bias findings, counterfactual diagnostics, ethical/security risks, external validation blockers, and explicit `NOT PRODUCTION-READY` status.
4. **Resolve External Dataset / Production Model Gate (Before Any Deployment Claim):**
   - Either obtain an approved modern full-URL dataset (e.g., manual GramBeddings form submission for strictly academic assessment, or a curated weak-label modern corpus) disjoint from PhiUSIIL's `175,508` domains, retrain/evaluate, and only promote a model to `models/` with `production_ready: true` once shortcut sensitivity and external false-positive rate meet acceptable bounds.

---

**Stop point:** Audit complete and saved to `reports/day2_completion_audit.md`. Waiting for your approval before implementing Steps 1–3.
