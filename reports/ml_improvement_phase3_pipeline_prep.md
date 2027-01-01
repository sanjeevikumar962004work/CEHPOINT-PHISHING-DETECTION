# CEHPOINT — Academic ML Dataset Pipeline Phase 3: Implementation Audit & Preparation

**Date:** 2027-01-01  
**Licensing Scope Selected:** **Academic / internship evaluation only**  
**Safety Verification:** Zero datasets downloaded, zero HTTP requests/DNS lookups/URL visits, zero models trained, zero changes to `models/`, `datasets/raw/`, `datasets/processed/`, production inference (`backend/app/*`), or existing reports.

---

## 1. Files Changed / Created

| Action | Path | Summary |
| --- | --- | --- |
| **Modified** | [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py) | Added per-source JSON manifest ingestion (`--manifest`), corroborating multi-source provenance retention (`url_provenance.csv`), PSL-private-suffix domain helpers & two-pass deterministic per-domain/platform capping, URL + domain conflict reporting (`domain_conflicts_report.json`), structural/shortcut/Cramér's-V audit (`dataset_structure_audit.json`), optional `--strip-fragments`, optional `--exclude-domains-file`, and strict `--temporal-cutoff` unseen-domain holdout splitting. Preserved canonical 24-column `OUTPUT_COLUMNS` and all existing CLI/Python signatures. |
| **Created** | [test_dataset_phase3.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_dataset_phase3.py) | 6 comprehensive unit/CLI integration tests covering provenance preservation & timestamp tie-breaking, mixed-schema manifest ingestion, private-suffix handling & two-pass capping, URL/domain label conflicts, structural/shortcut audit & fragment stripping, and temporal + excluded-domain isolation. |
| **Modified** | [dataset_workflow.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/docs/dataset_workflow.md) | Updated stale source recommendations (flagged deprecated `phish_score.csv`, PhishTank closed registrations & ToU, OpenPhish non-commercial clause, Phishing.Database upstream license taint, Tranco/Cloudflare Radar NC caveat) and documented the v1.1.0 manifest pipeline, outputs, private-suffix behavior, and future pilot workflow. |
| **Created** | [ml_improvement_phase3_pipeline_prep.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/ml_improvement_phase3_pipeline_prep.md) | This implementation report. |

*(Untouched: `backend/app/*`, `frontend/*`, `extension/*`, `datasets/raw/*`, `datasets/processed/*`, `models/*`, `tests/test_training_pipeline.py`, and all prior files in `reports/`.)*

---

## 2. Implementation Summary by Objective

### Objective 1 — Source Provenance & Corroboration Preservation
- Extended `SourceSpec` and `RawRecord` with optional default fields (`source_url`, `license`, `attribution`, `redistribution`, `academic_only`, `observation_time`) — 100% backward compatible with existing positional callers.
- Added `load_source_manifest(path)` + CLI `--manifest <json>` so a single run can mix distinct URL columns, label columns, timestamp columns, `invert_labels`, formats, and license terms per source.
- Separated per-row original sighting timestamps (`observation_time`, e.g., `submission_time`, `verification_time`, `dateadded`) from feed snapshot download times (`collected_at`).
- Added `build_dataset_with_provenance()` + companion output **`url_provenance.csv`** (`PROVENANCE_COLUMNS`, 14 columns). Repeated identical provenance tuples collapse to an `occurrences` count, while **all distinct source/license/timestamp provenance records for agreeing URLs are preserved** (`status="retained"` on `is_primary=True`, `status="corroborating"` on secondary entries).
- Primary tie-break rule for agreeing duplicates is now **earliest valid UTC `observation_time` (else `collected_at`), then deterministic `(source, collected_at, raw_url)`** — explicitly recorded in `dataset_metadata.json["provenance_summary"]`.
- `dataset_metadata.json` (`schema_version: "1.1.0"`) records per-source `sha256`, `source_url`, `collected_at`, `license`, `attribution`, `redistribution`, `academic_only`, and checksums for all 6 generated artifacts.

### Objective 2 — Per-Domain Control & Private Suffixes
- Verified offline `tldextract` behavior inside the project Python 3.13 virtualenv (`suffix_list_urls=(), cache_dir=None`):
  - `include_psl_private_domains=False` (`extract_registered_domain` / `extract_group_domain`): `sub.evil1.web.app` → `web.app`, `evil2.firebaseapp.com` → `firebaseapp.com`, `user.github.io` → `github.io`, `foo.repl.co` → `repl.co`.
  - `include_psl_private_domains=True` (`extract_effective_domain`): `sub.evil1.web.app` → `evil1.web.app`, `evil2.firebaseapp.com` → `firebaseapp.com`, `user.github.io` → `github.io`, `foo.repl.co` → `repl.co`, `docs.netlify.app` → `netlify.app`, `my.pages.dev` → `pages.dev`, `a.workers.dev` → `workers.dev`.
  - Confirmed gap in bundled offline PSL snapshot: `bar.weeblysite.com` → `weeblysite.com` and `gateway.ipfs.io` → `ipfs.io` even with `include_psl_private_domains=True`.
- Added deterministic two-pass `apply_domain_caps()` (`--max-per-domain`, `--domain-cap-scope {effective,registered}`, `--max-per-platform-domain`):
  - **Pass 1** enforces `max_per_domain` per `(cap_domain, label)` using seeded `SHA-256(f"{seed}:{url}")` uniform ordering (eliminating alphabetical path bias).
  - **Pass 2** enforces optional `max_per_platform_domain` per `(registered_domain, label)` across surviving rows (e.g., capping `web.app` across all tenants while preserving tenant diversity).
  - Capped rows are retained in `url_provenance.csv` with `status="dropped_domain_cap"`.
- Added `compute_domain_concentration()` reporting **before and after capping** across both `registered` and `effective` scopes (overall and per class): `unique_domains`, `multi_url_domains`, `max_domain_count`, `max_domain_share`, `top_10_domain_share`, `top_50_domain_share`, `hhi`, `top_domains`, and `private_suffix_platforms`.

### Objective 3 — Label Conflict Reporting
- Preserved strict removal of **all** occurrences of any normalized URL exhibiting both `0` and `1` labels — **never** resolved by alphabetical source order.
- Preserved conflicting URL provenance records in `url_provenance.csv` with `status="dropped_conflicting_label"`.
- Added **`domain_conflicts_report.json`** via `build_domain_conflicts_report()`:
  - `url_level_conflicts`: `unique_urls_dropped`, `total_rows_dropped`, `within_source_conflicts`, `cross_source_conflicts`, `resolution_policy`, `truncated`, `examples`.
  - `domain_level_conflicts`: separate tables for **`registered_domain`** (with `is_private_suffix_platform` and `distinct_private_suffix_tenants`) and **`effective_domain`**, listing counts and source sets per class.

### Objective 4 — Dataset Structure Audit
- Added `compute_dataset_structure_audit()` writing **`dataset_structure_audit.json`** (without modifying or fabricating any URLs):
  - Class distribution (`legitimate_0`, `phishing_1`, shares).
  - Source × label cross-tab, per-source purity, max single-source class share, and **Cramér's V** source-label correlation.
  - Per-class `https`/`http`, `root_only`, `non_root_path_no_query`, `has_query`, `url_len_minus_host_len_eq_9`, `url_len_minus_host_len_eq_8`, `numeric_path_segment`, `subdomain_ge_3`, `has_ip_address`, `has_punycode`, `at_symbol_gt_0`, `suspicious_keyword_gt_0`, `suspicious_tld`, and `brand_impersonation_indicator`.
  - URL length summary (`min`, `median`, `mean`, `p90`, `p95`, `p99`, `max`, plus `<30`, `30–59`, `60–119`, `120–249`, `250+` buckets).
  - Unique TLDs, top-15 TLDs, and modern target TLDs (`.app`, `.dev`, `.io`, `.co`).
  - Domain concentration **before capping** (when enabled) and **final**.
  - Automated `shortcut_warnings`: `scheme_shortcut_risk`, `root_only_structural_bias`, `query_parameter_shortcut_risk`, `source_label_correlation_high`, `domain_concentration_high`, and `scheme_synthesized_rows_present`.
- Added opt-in `--strip-fragments` (`normalize_url(..., strip_fragment=False)` default preserves backward compatibility!).

### Objective 5 — Evaluation Preparation (Temporal Holdout + Domain Isolation)
- Preserved `split_by_domain_group()` default behavior (`group_scope="registered"`, `StratifiedGroupKFold(n_splits=5, fold=0)` / `GroupShuffleSplit`) and added optional `--split-group-scope {registered,effective}`.
- Added `split_temporal_and_domain_isolated()` (`--temporal-cutoff <ISO-8601>`):
  - Uses primary `observation_time` when valid ISO-8601, explicitly falling back to `collected_at` and counting both (`used_observation_time_rows`, `used_collected_at_fallback_rows`, `dropped_undated_rows`).
  - Partitions strictly `train < cutoff <= test`.
  - Drops future test rows sharing any domain with `train` **from `test`** (never moving future rows backwards into `train`), reporting `dropped_test_overlapping_domain_rows` and `dropped_test_overlapping_domains`.
  - Verifies `max_train_timestamp_utc < min_test_timestamp_utc`, `0` domain overlap, and both classes present (fails explicitly with `ValueError` otherwise).
- Added `load_excluded_domains_file()` + `--exclude-domains-file` to strip historical dataset domains (e.g., PhiUSIIL's `175,508` domains) cleanly before splitting, logging `dropped_excluded_domain` in `url_provenance.csv`.

---

## 3. Tests Executed & Verbatim Result

Command:
```powershell
.\venv\Scripts\python.exe -m pytest -v
```

Result:
```text
90 passed, 1 warning in 27.23s
```

- All **6** new tests in [test_dataset_phase3.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_dataset_phase3.py) passed.
- All **14** existing tests in [test_training_pipeline.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_training_pipeline.py) passed (including the AST forbidden-network-import test across `features.py`, `prepare_dataset.py`, and `model.py`).
- All remaining **70** backend tests (API, extensions, cache, decision architecture, experimental inference, explainability, features, model lifecycle, security hardening) passed unchanged.
- Only warning: pre-existing `StarletteDeprecationWarning` (`httpx` vs `httpx2` in `starlette.testclient`).

*(During verification, one initial failure caught an intuitive improvement: `apply_domain_caps()` was converted from single-pass to two-pass order so `dropped_by_primary_cap` and `dropped_by_platform_cap` counts are strictly order-independent, and the test fixture gained two extra phishing registered domains so default conservative registered-scope splitting met `>= 2` domains/class.)*

---

## 4. Remaining Limitations (Honest Disclosure)

1. **Bundled PSL snapshot gaps:** Offline `tldextract` separates `web.app`, `firebaseapp.com`, `github.io`, `repl.co`, `netlify.app`, `pages.dev`, and `workers.dev`, but does **not** separate `weeblysite.com` or `ipfs.io` tenants.
2. **In-memory processing & supported formats:** `prepare_dataset.py` reads `.csv`, `.txt`, and `.list` files in memory. Multi-GB Common Crawl Parquet (`cc-index`) or Wikimedia `.sql.gz` dumps must be pre-filtered offline (e.g., via DuckDB or streaming Python SQL parser) into compact CSVs before importing into `prepare_dataset.py`.
3. **Training-side multi-fold CV & `sample_weight` deferred:** `backend/app/model.py` and `backend/app/model_lifecycle.py` were **not** modified in this phase; 5-fold mean ± std CV aggregation, per-domain `sample_weight`, and per-slice FPR/recall gating in `run_shortcut_bias_audit()` remain future Phase 4 improvements.
4. **Cross-source raw feed overlap outside `url_provenance.csv`:** If raw dumps are pre-sampled before calling `prepare_dataset.py`, preserve pre-sampling filter parameters and source checksums alongside the manifest.
5. **No real pilot data acquired yet:** This phase executed pipeline hardening and offline tests only; real dataset quality and shortcut elimination remain **unverified** until a balanced v2 pilot dataset is acquired and audited.

---

## 5. Exact Future Commands for a Small Academic Pilot Acquisition *(NOT Executed)*

*(Run only when explicitly approved to download feeds for academic/internship evaluation. Treat all downloaded phishing files as offline text strings only — never open/visit/resolve any URL inside them.)*

### Step A — Create isolated raw pilot directory & manifest
```powershell
New-Item -ItemType Directory -Force -Path datasets\raw\pilot_phishtank, datasets\raw\pilot_openphish, datasets\raw\pilot_benign_cc, datasets\raw\pilot_wikimedia
```

### Step B — Prepare pilot dataset via manifest (dry-run offline once local CSV/TXT files are placed)
```powershell
.\venv\Scripts\python.exe datasets/prepare_dataset.py `
  --manifest datasets/raw/pilot_manifest.json `
  --max-per-domain 5 `
  --domain-cap-scope effective `
  --max-per-platform-domain 200 `
  --split-group-scope registered `
  --strip-fragments `
  --output-dir datasets/processed/v2_pilot `
  --test-size 0.2 `
  --seed 42
```

### Step C — Optional disjoint temporal + unseen-domain pilot holdout
```powershell
.\venv\Scripts\python.exe datasets/prepare_dataset.py `
  --manifest datasets/raw/pilot_manifest.json `
  --max-per-domain 5 `
  --domain-cap-scope effective `
  --max-per-platform-domain 200 `
  --split-group-scope registered `
  --strip-fragments `
  --temporal-cutoff 2027-01-15T00:00:00Z `
  --exclude-domains-file datasets/raw/phiusiil_domains.txt `
  --output-dir datasets/processed/v2_pilot_temporal `
  --seed 42
```

### Step D — Inspect audit JSON outputs before any model retraining
```powershell
Get-Content datasets\processed\v2_pilot\dataset_structure_audit.json | Select-Object -First 80
Get-Content datasets\processed\v2_pilot\domain_conflicts_report.json | Select-Object -First 80
Get-Content datasets\processed\v2_pilot\dataset_metadata.json | Select-Object -First 80
```
