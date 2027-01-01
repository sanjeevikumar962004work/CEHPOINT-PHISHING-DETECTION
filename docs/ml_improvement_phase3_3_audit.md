# CEHPOINT — Phase 3.3: Independent ML Pipeline Reliability Audit

**Date:** 2027-01-01  
**Mode:** **Strictly Read-Only Audit** — zero existing files modified, zero models trained, zero datasets modified or downloaded, zero network requests or URL visits.  
**Only file created:** `docs/ml_improvement_phase3_3_audit.md`

---

## Executive Summary

Across all 9 audit dimensions, the pipeline has strong core safeguards (bit-for-bit reproducibility at 235K rows, offline zero-network AST enforcement, SHA-256 verification before `joblib.load()`, fail-closed production/experimental loaders, tenant-safe exclusions, and no silent `collected_at` temporal fallback). This audit verified **13 real, reproducible findings** — **1 Critical, 3 High, 6 Medium, and 3 Low** — and recommends minimal targeted fixes strictly *after* human review.

| # | Dimension | Verdict | Findings |
| :---: | --- | --- | --- |
| 1 | Dataset reproducibility & determinism | **Strong (minor caveat)** | F-12 (optional `--n-jobs -1`), F-13 (LRU cache sizing >262K) |
| 2 | Train/test leakage prevention | **Needs fixes** | F-03 (obfuscated IPv4 split buckets), F-09 (missing `group_domain` & direct `df` dupes), F-11 (effective-scope overlap) |
| 3 | Temporal split correctness | **Strong (minor caveat)** | F-09 (direct un-deduped `df` rows) |
| 4 | Feature extraction consistency | **Strong (minor caveat)** | F-02 (fragment inclusion), F-08 (no length cap), F-13 (raw vs normalized callers) |
| 5 | Label integrity | **Needs fixes** | F-05 (fragment-variant masking), F-07 (`malicious`/`bad` synonyms), F-10 (`source_column` license inheritance) |
| 6 | Model evaluation & metric correctness | **Needs fixes** | F-04 (`0.50` vs `0.80`/`0.35` threshold mismatch & missing calibration/slices), F-12 (`baselines: {}`) |
| 7 | Training/inference preprocessing consistency | **Needs fixes** | F-02 (`--strip-fragments` skew), F-03 (`is_non_public_ip_hostname` obfuscated IP gap), F-08 (`8192` length cap skew) |
| 8 | Production model compatibility | **Needs fix (Critical)** | F-01 (`--max-flip-rate` gate bypass), F-11 (effective-scope split rejected by `model.py`), F-12 (non-atomic `joblib.dump`) |
| 9 | Dataset poisoning & adversarial robustness | **Needs fixes** | F-03, F-05, F-06 (`+inf`/`-inf` passes `_validate_split_dataframe`), F-08 (uncapped length & default `max_per_domain=None`) |

**Severity Totals:** `1 Critical` · `3 High` · `6 Medium` · `3 Low`

---

## Verified Findings

### F-01 — Promotion-Gate Bypass of Shortcut-Bias Check via `--max-flip-rate`
- **Severity:** **Critical**
- **Exact Location:** [model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model_lifecycle.py#L333) (`evaluate_promotion_checks`), [model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model_lifecycle.py#L484) (`_verify_release_integrity`), [model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model_lifecycle.py#L739) (`retrain --max-flip-rate`)
- **Reproducible Evidence:** Offline probe calling `evaluate_promotion_checks()` with `max_observed_flip_rate=1.0`, `max_flip_rate_threshold=1.0`, `passed=True` (as generated when running `retrain --max-flip-rate 1.0`) returned:
  ```text
  MAX_COUNTERFACTUAL_FLIP_RATE: 0.2
  evaluate_promotion_checks(max_observed_flip_rate=1.0, passed=True): True True
  ```
- **Actual Impact:** Unlike `min_f1` and `max_fpr` (which `evaluate_promotion_checks()` recomputes against `TARGET_F1_SCORE=0.92` and `MAX_PRODUCTION_FPR=0.05` during `activate_release()`), `shortcut_bias_audit_passed` trusts the stored boolean `shortcut.get("passed") is True` directly. A model with a **100% counterfactual shortcut-bias flip rate** can pass `activate_release()` and become active in production purely via CLI flag `--max-flip-rate 1.0`, without editing metadata JSON.
- **Recommended Minimal Fix:** In `evaluate_promotion_checks()`, accept `max_flip_rate: float = MAX_COUNTERFACTUAL_FLIP_RATE` and verify **both** `shortcut.get("passed") is True` **and** `isinstance(obs := shortcut.get("max_observed_flip_rate"), (int, float)) and float(obs) <= max_flip_rate`. Also validate `--max-flip-rate` / `max_flip_rate` lies in `[0.0, 1.0]` during `retrain`.

---

### F-02 — Training/Inference Preprocessing Skew When `--strip-fragments` Is Enabled
- **Severity:** **High**
- **Exact Location:** [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L352) (`normalize_url(..., strip_fragment=...)`) vs. [security.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/security.py#L173) (`validate_and_normalize_url`) and [features.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/features.py#L423) (`_count_suspicious_keywords`)
- **Reproducible Evidence:** On `https://docs.example/guide#login-verify-password-12345`:
  ```text
  train_norm (--strip-fragments): https://docs.example/guide
  infer_norm (live API):          https://docs.example/guide#login-verify-password-12345
  feature_diffs (6/18 features):
    url_length:               (26, 54)
    hyphen_count:             (0, 3)
    digit_count:              (0, 5)
    suspicious_keyword_count: (0, 3)
    url_entropy:              (4.0270, 4.7451)
    special_character_count:  (5, 9)
  ```
- **Actual Impact:** The recommended pilot workflow in `docs/dataset_workflow.md` passes `--strip-fragments`, yet live inference (`security.py:173`) **preserves fragments** and `features.py:423` feeds `parsed.fragment` into `suspicious_keyword_count`. This creates systematic train/serve skew and lets an attacker or benign anchor link (`#login-verify-password`) alter 6 of 18 features at inference time without affecting server navigation.
- **Recommended Minimal Fix:** Choose one canonical policy and enforce it identically in both `prepare_dataset.py` and `security.py` (or strip fragments inside `extract_url_features()` when a versioned feature-extractor contract is bumped — never silently alter existing `exp_a_full_18` behavior). At minimum, remove `#fragment` from the default `security.py` normalization passed into ML inference (or record `strip_fragments` in `model_metadata.json` and enforce matching runtime config before loading!).

---

### F-03 — Obfuscated IPv4 Hosts Bypass Domain Grouping, Exclusions & Non-Public-IP Checks
- **Severity:** **High**
- **Exact Location:** [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L358-L404) (`_extract_domain_with_extractor`), [security.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/security.py#L49-L67) (`is_non_public_ip_hostname`)
- **Reproducible Evidence:** Five encodings of the **same loopback IP `127.0.0.1`**:
  ```text
  http://127.0.0.1/a   | host=127.0.0.1  | group=ip:127.0.0.1 | feat_ip=1 | sec_nonpub=True
  http://127.1/a       | host=127.1      | group=1            | feat_ip=1 | sec_nonpub=False
  http://2130706433/a  | host=2130706433 | group=2130706433   | feat_ip=1 | sec_nonpub=False
  http://0x7f000001/a  | host=0x7f000001 | group=0x7f000001   | feat_ip=1 | sec_nonpub=False
  http://0177.0.0.1/a  | host=0177.0.0.1 | group=1            | feat_ip=1 | sec_nonpub=False
  ```
- **Actual Impact:**
  1. **Train/test leakage:** The same IP host splits across **4 different `group_domain` keys** (`ip:127.0.0.1`, `1`, `2130706433`, `0x7f000001`), bypassing `StratifiedGroupKFold`, temporal domain isolation, and `--exclude-domains-file`.
  2. **Incorrect bucket collision:** Unrelated shortened/octal IP hosts (`127.1`, `0177.0.0.1`, `10.1`, etc.) collapse into the bogus group key `"1"`.
  3. **Live safety mismatch:** `security.py::is_non_public_ip_hostname()` returns `False` for all four obfuscated loopback forms, even though `features.py::extract_url_features()` correctly flags `has_ip_address = 1`.
- **Recommended Minimal Fix:** Reuse canonical `inet_aton`-style IPv4 parsing in both `prepare_dataset.py::_extract_domain_with_extractor()` and `security.py::is_non_public_ip_hostname()` / `extract_registrable_domain()` so all equivalent IPv4 notations resolve to canonical `ip:127.0.0.1` (for grouping and non-public-IP checks). Preserve the raw URL string for `extract_url_features()` so obfuscated formatting remains visible to the model.

---

### F-04 — Evaluation & Shortcut Audit Use Fixed `0.50` Threshold Instead of Runtime Thresholds (`0.80` / `0.35`)
- **Severity:** **High**
- **Exact Location:** [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py#L144-L150) (`_evaluate_estimator`), [model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model_lifecycle.py#L182-L187) (`run_shortcut_bias_audit`)
- **Reproducible Evidence:** `_evaluate_estimator()` computes precision, recall, F1, FPR, and confusion matrix via `estimator.predict(x_test)` (fixed `p >= 0.50`), and `run_shortcut_bias_audit()` defaults to `threshold: float = 0.5`. Neither module computes operating-point metrics at runtime thresholds (`Settings.high_risk_threshold=0.80`, `Settings.low_risk_threshold=0.35`), abstain (`uncertain`) rate, calibration (Brier score / ECE), or slice metrics (non-root benign FPR, HTTPS root-only phishing recall).
- **Actual Impact:** A candidate model can meet `F1 >= 0.92` and `FPR <= 0.05` at `p >= 0.50` while exhibiting poor calibration, excessive `uncertain` abstentions, or unacceptable false positives/negatives at the actual `0.35` / `0.80` production decision boundaries.
- **Recommended Minimal Fix:** Extend `_evaluate_estimator()` (additively, preserving existing keys) to report metrics at configurable `(low_risk_threshold, high_risk_threshold)` including `uncertain_rate` and `brier_score`, and report counterfactual flip rates at both `0.50` and `high_risk_threshold`.

---

### F-05 — Fragment-Variant Label Conflicts Are Masked Under Default `strip_fragments=False`
- **Severity:** **Medium**
- **Exact Location:** [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L352)
- **Reproducible Evidence:** Offline probe passing `("https://evil.test/login", label=1)` and `("https://evil.test/login#harmless", label=0)` to `build_dataset_with_provenance(recs, strip_fragment=False)` returned:
  ```text
  retained_rows: 2 conflicts: 0
  ```
- **Actual Impact:** Because HTTP servers never receive URL fragments, both strings refer to the same destination page. Under default `strip_fragments=False`, conflicting-label pairs (or adversarial poisoning injecting `#anchor` copies) bypass conflict removal and remain in the dataset with opposite labels.
- **Recommended Minimal Fix:** Even when preserving fragments for raw URL display, detect URL-level label conflicts on the **fragment-stripped canonical key** (or align with F-02 by standardizing on `strip_fragments=True` across both training and inference).

---

### F-06 — `_validate_split_dataframe()` Does Not Reject `+inf` / `-inf` Feature Values
- **Severity:** **Medium**
- **Exact Location:** [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py#L230-L263)
- **Reproducible Evidence:** Offline probe passing a dataframe with `url_entropy = float("inf")` and `float("-inf")` into `_validate_split_dataframe(df_inf, "train", FEATURE_NAMES)` returned without error:
  ```text
  PASSED validation with +inf/-inf: True True
  ```
- **Actual Impact:** Only `isna()` is checked; non-finite floats slip past dataset validation and trigger opaque scikit-learn failures (or undefined behavior in scalers/estimators) later during training.
- **Recommended Minimal Fix:** Add `np.isfinite(x_df.to_numpy(dtype=float)).all()` check right after `pd.to_numeric(...)` in `_validate_split_dataframe()`, raising `ValueError` naming the offending column(s).

---

### F-07 — Broad Label Synonyms (`malicious`, `bad`) Silently Map to Phishing (`label=1`)
- **Severity:** **Medium**
- **Exact Location:** [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L116-L121), [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L479-L481)
- **Reproducible Evidence:** Offline probe:
  - `"malware"` was **properly rejected** (`ValueError: Unrecognized label value 'malware'`).
  - `"malicious"` and `"bad"` were silently mapped to `label=1` (`phishing`); `"good"` and `"ham"` silently mapped to `label=0` (`legitimate`):
    ```text
    accepted: [('https://m.test/drop.exe', 1), ('https://b.test/x', 1), ('https://g.test/y', 0), ('https://h.test/z', 0)]
    ```
- **Actual Impact:** Importing a multi-threat dataset that uses `malicious` or `bad` (like Mendeley or malware/drive-by feeds) silently contaminates the phishing-only `label=1` class without warning or explicit opt-in.
- **Recommended Minimal Fix:** Restrict default `_DEFAULT_PHISH_LABELS` to unambiguous phishing values (`{"1", "phishing", "phish", "true"}`) and require an explicit opt-in flag/manifest field (e.g., `allow_broad_malicious_labels=true`) to map `"malicious"` / `"bad"`.

---

### F-08 — Missing Default URL Length Cap & Opt-In-Only Per-Domain Cap Increase Poisoning Exposure
- **Severity:** **Medium**
- **Exact Location:** [features.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/features.py#L617-L638), [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L1039-L1042), [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L2286) vs. [security.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/security.py#L96)
- **Reproducible Evidence:**
  - `extract_url_features("https://example.com/" + "a" * 50000)["url_length"]` returned **`50020`**, whereas `validate_and_normalize_url()` rejects any URL exceeding **`8192`** characters.
  - `prepare_dataset()` defaults to `max_per_domain=None` and `max_per_platform_domain=None`.
- **Actual Impact:** Training CSVs can ingest adversarially long URLs (>8192 chars, never reachable through the live API) that distort `url_length` / `url_entropy` distributions and slow processing, and volumetric single-domain feed poisoning (e.g., thousands of paths on one domain) passes uncapped unless callers explicitly pass `--max-per-domain`.
- **Recommended Minimal Fix:** Add an optional `max_url_length: int = 8192` filter in `prepare_dataset.py::normalize_url()` (matching `security.py` and counting `dropped_too_long`) and emit a warning when `max_per_domain` is `None` on real datasets with high domain concentration.

---

### F-09 — Direct Python API Calls Bypass `group_domain` Check and Temporal URL Dedup
- **Severity:** **Medium**
- **Exact Location:** [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py#L266-L285) (`_verify_no_domain_leakage`), [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L1959-L2080) (`split_temporal_and_domain_isolated`)
- **Reproducible Evidence:**
  - `_verify_no_domain_leakage(df_nodom.iloc[:2], df_nodom.iloc[2:])` without `group_domain` returned `{'checked': False, 'domain_overlap': None, 'leakage_free_verified': None}` and allowed training to proceed. *(Activation is still blocked by `model_lifecycle.py` because `checked is True` is required.)*
  - Passing duplicate `https://a.example/x` rows directly into `split_temporal_and_domain_isolated()` kept both copies in `train_df` (`['https://a.example/x', 'https://b.example/x', 'https://a.example/x']`). *(Not reachable through `prepare_dataset()`, which deduplicates first.)*
- **Actual Impact:** Direct library callers passing un-deduplicated DataFrames or omitting `group_domain` bypass silent leakage/duplication guards during experimental training.
- **Recommended Minimal Fix:** Check `url` overlap (if a `url` column exists) inside `model.py::_verify_no_domain_leakage()`, and add a duplicate-URL check inside `split_temporal_and_domain_isolated()`.

---

### F-10 — `source_column` Override Inherits Parent Manifest Licensing & Provenance Fields
- **Severity:** **Medium**
- **Exact Location:** [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L797) (`_load_csv_source`)
- **Reproducible Evidence:** Confirmed in Phase 3.1 (`Edge Case 5`, unchanged in Phase 3.2): a CSV with `source = "other_src"` under a manifest entry declaring `license = "SPEC_LICENSE"` wrote `source = "other_src"` paired with `license = "SPEC_LICENSE"` into `url_provenance.csv`.
- **Actual Impact:** Ingesting a pre-merged multi-license CSV with a `source` column can attach the wrong license, `source_url`, `attribution`, and `redistribution` terms to rows originating from a different feed.
- **Recommended Minimal Fix:** Emit an explicit warning (or reject unless opted in) when `source_column` overrides `spec.source_name` while license/attribution fields are set on the parent `SourceSpec`.

---

### F-11 — `--split-group-scope effective` Is Incompatible With `model.py` Leakage Enforcement
- **Severity:** **Low**
- **Exact Location:** [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L1885), [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L2463-L2464) vs. [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py#L266)
- **Reproducible Evidence:** Verified by `test_effective_split_reports_registered_domain_overlap_honestly`: tenant-scoped splitting reports `train_test_domain_overlap == 0` alongside `train_test_registered_domain_overlap == 1` (`web.app`). Additionally, 7 of 35 tested hosting platforms (`weeblysite.com`, `ipfs.io`, `wordpress.com`, `sites.google.com`, `docs.google.com`, `surge.sh`, `forms.gle`) collapse to registered domain under the bundled offline PSL snapshot.
- **Actual Impact:** Passing an `effective`-scope split into `model.py` or `model_lifecycle.py` fails loudly with `Domain leakage detected`. No silent leakage occurs, but the CLI allows generating splits incompatible with training.
- **Recommended Minimal Fix:** Keep `--split-group-scope registered` as default (already documented in `docs/dataset_workflow.md`) and print a stderr warning when `--split-group-scope effective` produces non-zero `train_test_registered_domain_overlap`.

---

### F-12 — Minor Reliability & Reporting Gaps (`baselines: {}`, Non-Atomic `joblib.dump`, Unwarned `--n-jobs`)
- **Severity:** **Low**
- **Exact Location:** [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py#L893) (`read_model_metrics`), [model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model_lifecycle.py#L427) (`retrain_versioned_release`), [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py#L291) & [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py#L947)
- **Reproducible Evidence:**
  - `read_model_metrics()` hardcodes `"baselines": {}` for `active_model` while populating `baselines` for `experiments` and `releases`.
  - `joblib.dump(model, model_path)` writes directly to `releases/<version>/random_forest.joblib` rather than temp-file + `os.replace()` (unlike `_write_json_atomic`).
  - `--n-jobs -1` is accepted without warning even though parallel execution caused floating-point nondeterminism observed in Day 3 test stability.
- **Actual Impact:** Interrupted `retrain` can leave a corrupt partial release directory that refuses overwrite; active-model API metrics omit baseline comparisons; parallel `n_jobs` can slightly alter float rounding.
- **Recommended Minimal Fix:** Populate `baselines` via the same helper as `_summarize_model_metadata_file()`, dump joblib to a sibling temp file then `os.replace()`, and note `n_jobs=1` for reproducible builds.

---

### F-13 — Raw-URL Caller Length Variance, URL-Cache Eviction >262K & Numeric Path Regex Scope
- **Severity:** **Low**
- **Exact Location:** [features.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/features.py#L638), [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L412) (`@lru_cache(maxsize=262_144)`), [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py#L92) (`_NUMERIC_PATH_SEGMENT_RE`)
- **Reproducible Evidence:**
  - `len("HTTPS://EXAMPLE.COM:443/a") == 25` vs `len(validate_and_normalize_url(...).normalized_url) == 21` (harmless when both training and inference normalize first, which they do — risk only for direct callers invoking `extract_url_features()` on raw URLs).
  - `extract_effective_domain` LRU cache (`maxsize=262_144`) achieved `87.50%` hit rate (`1,644,258` hits / `234,895` misses) on 235K PhiUSIIL rows, but will thrash above 262K unique URLs (caching by normalized *hostname* would fit millions of URLs in less RAM).
  - `_NUMERIC_PATH_SEGMENT_RE = r"/\d+(?:/|$)"` matches `/2026/` but not `/v2/` (already documented in `docs/dataset_workflow.md`).
- **Actual Impact:** Negligible at current scale; minor documentation/scaling considerations for 500K–1M-row runs.
- **Recommended Minimal Fix:** Cache `_extract_domain_from_hostname` by hostname if scaling past 262K unique URLs; document that direct callers of `extract_url_features()` should normalize URLs first.

---

## Verified-Strong Controls (No Defect Found)

- **Bit-for-bit dataset reproducibility:** Verified across 234,894 full / 187,915 train / 46,979 test PhiUSIIL rows (`sha256_full_match`, `sha256_train_match`, `sha256_test_match` all `True`).
- **Offline / zero-network enforcement:** AST test confirms zero network imports in `features.py`, `prepare_dataset.py`, and `model.py`.
- **Safe artifact deserialization:** `load_model_artifacts()` verifies SHA-256 **before** calling `joblib.load()` whenever `require_sha256=True` (enforced by both production and experimental loaders).
- **Production & experimental gatekeeping:** Rejects synthetic, tampered, missing-SHA, non-allowlisted, and feature-mismatched models; experimental inference stays strictly advisory (`production_ready=False`, `isMlVerified=False`).
- **Rollback safety:** `rollback_release()` checks activation history, prior human approval, and artifact SHA-256 integrity.
- **Exact explanation reconciliation:** `explain.py` casts to `float32` matching scikit-learn tree traversal and enforces reconciliation within `1e-6`.
- **Temporal default safety:** `allow_collected_at_fallback=False` refuses silent `collected_at` substitution and emits comparability warnings across heterogeneous `timestamp_kind` values.
- **Unrecognized label rejection:** `_parse_label("malware")` fails loudly with `ValueError`.
- **Single-tenant exclusion safety:** `ExcludedDomains` separates PSL tenants from platform domains.
- **Baseline suite status:** `100 passed, 1 warning in 28.58s` (verified in Phase 3.2 prior to this read-only audit).

---

## Recommended Fix Priority Order (Awaiting Approval)

1. **P0 (before any real model activation):** **F-01** (`evaluate_promotion_checks` must enforce `max_observed_flip_rate <= MAX_COUNTERFACTUAL_FLIP_RATE`), **F-02** (eliminate `--strip-fragments` training/inference skew), **F-03** (canonicalize obfuscated IPv4 in grouping & `is_non_public_ip_hostname`).
2. **P1 (before v2 pilot training/evaluation):** **F-04** (evaluate at runtime `0.35`/`0.80` thresholds + Brier calibration + slices), **F-05** (fragment-stripped conflict detection), **F-06** (`np.isfinite` check in `model.py`), **F-07** (tighten label synonyms), **F-08** (`max_url_length=8192` in dataset prep), **F-09** (URL overlap & direct temporal dedup checks), **F-10** (`source_column` licensing warning).
3. **P2 (polish / scale):** **F-11**, **F-12**, **F-13**.
