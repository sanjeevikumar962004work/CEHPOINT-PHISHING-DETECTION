# CEHPOINT — Phase 3.1: Independent Adversarial Dataset Pipeline Audit

**Date:** 2027-01-01  
**Mode:** Adversarial offline audit + minimal confirmed-defect fixes only.  
**Strict compliance verified:** Zero dataset downloads, zero HTTP requests/DNS lookups/URL visits, zero model training, zero modifications to `backend/app/*`, `models/*`, `datasets/raw/*`, `datasets/processed/*`, or prior reports.

**Files inspected:**
- [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py)
- [test_dataset_phase3.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_dataset_phase3.py)
- [test_training_pipeline.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_training_pipeline.py)
- [dataset_workflow.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/docs/dataset_workflow.md)
- [ml_improvement_phase3_pipeline_prep.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/ml_improvement_phase3_pipeline_prep.md)

**Files modified (confirmed defects & regression tests only):**
- [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py)
- [test_dataset_phase3.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_dataset_phase3.py)
- Created: [ml_improvement_phase3_1_audit.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/ml_improvement_phase3_1_audit.md)

---

## 1. Confirmed Defects Found & Fixed

| # | Severity | Defect (Adversarial Repro Evidence) | Root Cause | Minimal Fix Applied | Regression Test |
| --- | :---: | --- | --- | --- | --- |
| **1** | **Critical** | **Single-tenant exclusion collateral damage:** Putting `evil.web.app` alone in `exclude.txt` yielded `excluded_set = ['evil.web.app', 'web.app']` and dropped **`https://innocent.web.app/b`** alongside `evil.web.app`. Same blast radius for `github.io`, `firebaseapp.com`, `s3.amazonaws.com`, `azurewebsites.net`, `windows.net`, etc. | `load_excluded_domains_file()` unconditionally inserted **both** `extract_registered_domain` and `extract_effective_domain`, even when `eff != reg`. | Added `ExcludedDomains(platform_domains, tenant_domains)`. Entries with `eff != reg` (PSL tenants like `evil.web.app`) match **only** `eff`; bare/ICANN entries (`web.app`, `github.io`, `example.com`) match `reg` or `eff`. Preserved backward-compatible plain `set[str]` handling in `apply_domain_exclusions()`. | `test_single_tenant_exclusion_has_no_platform_collateral_damage` |
| **2** | **High** | **Stale provenance counts in `dataset_metadata.json` after exclusion/capping:** After excluding `dup.example`, `meta['provenance_summary']['multi_source_urls']` stayed `1` and `meta['preparation_stats']['corroborating_provenance_rows']` stayed `1`, while `url_provenance.csv` contained **`0`** retained corroborating rows. `scheme_synthesized_rows` had the same staleness risk. | `prepare_dataset()` copied pre-exclusion/pre-cap counts from `build_result.stats` without recomputing from final `provenance_df`. | Recomputed `multi_source_urls`, `corroborating_provenance_rows`, and `scheme_synthesized_rows` from final `provenance_df`, while preserving `pre_filter_multi_source_urls` and `pre_filter_corroborating_provenance_rows` explicitly for audit traceability. | `test_metadata_provenance_summary_and_checksums_stay_consistent` |
| **3** | **High** | **Silent `collected_at` fallback & unmodeled timestamp semantics in temporal splitting:** `split_temporal_and_domain_isolated()` silently substituted local download/import `collected_at` when `observation_time` was missing (allowing old historical URLs imported today to leak into a future temporal test set!) and compared `submission_time`, `verification_time`, `dateadded`, and benign crawl dates as interchangeable. | Missing `timestamp_kind` field and default fallback to `collected_at` without opt-in guard or comparability warnings. | Added `timestamp_kind` (`VALID_TIMESTAMP_KINDS`: `phishing_submission`, `phishing_verification`, `phishing_first_seen`, `benign_crawl`, `feed_snapshot`, `import_timestamp`, `synthetic_test`, `unknown`) to `SourceSpec`, `RawRecord`, manifest validation, metadata, and `url_provenance.csv` (15 columns). Set `allow_collected_at_fallback=False` by default (explicit CLI opt-in `--allow-collected-at-temporal-fallback`), added diagnostic hints to empty/single-class errors, and emitted `timestamp_comparability_warnings` whenever non-event kinds are used or `legitimate_0` vs `phishing_1` semantics differ. | `test_temporal_split_refuses_silent_collected_at_fallback_and_checks_semantics` |
| **4** | **High** | **Temporal split metadata & provenance mismatch:** Live probe produced `full=8, train=4, test=2` (`train+test=6 != full=8`), `actual_test_fraction=0.25` (`2/8`) instead of `0.3333` (`2/6`), and left both `undated.example` and train-overlapping `l1.example/future-overlap` marked `status="retained"` inside `url_provenance.csv`. | `prepare_dataset()` divided `len(test_df)` by `len(dataset_df)` and never wrote temporal drops back into `provenance_df`. | Updated `url_provenance.csv` statuses to `dropped_temporal_undated` and `dropped_temporal_domain_overlap` (`is_primary=False`); fixed `actual_test_fraction` denominator to `len(train_df) + len(test_df)`; added `full_dataset_rows`, `split_total_rows`, and `excluded_from_split_rows` to `dataset_metadata.json["split"]`; tagged `dataset_structure_audit.json["scope"]` as `curated_pre_temporal_split_dataset` vs `final_full_dataset`. | `test_temporal_split_metadata_provenance_and_cli_flags_end_to_end` |

---

## 2. Potential Risks & Architectural Limitations (Documented, Not Changed)

1. **`--split-group-scope effective` incompatibility with `backend/app/model.py`:** Verified in probe (`Edge Case 6`) and regression test `test_effective_split_reports_registered_domain_overlap_honestly`: tenant-scoped splitting separates `t0..t5.web.app` cleanly (`train_test_domain_overlap == 0`), **but** leaves `train_test_registered_domain_overlap == 1` (`web.app`). Because `model.py::_verify_no_domain_leakage()` checks `group_domain` (`registered`), training on an effective-scope split will be **rejected** by `model.py` / `model_lifecycle.py` with `Domain leakage detected`. Keep default `--split-group-scope registered` unless `model.py` is intentionally updated with cross-tenant platform evaluation semantics.
2. **Bundled offline PSL hosting-platform gaps (35-host live probe):**
   - **Separated per tenant (`TENANT_OK`, 28/35):** `web.app` (incl. `sub.a.web.app`), `firebaseapp.com`, `github.io`, `gitlab.io`, `repl.co`, `replit.app`, `cloudfront.net`, `s3.amazonaws.com`, `azurewebsites.net`, `blob.core.windows.net`, `herokuapp.com`, `vercel.app`, `netlify.app`, `pages.dev`, `workers.dev`, `appspot.com`, `blogspot.com`, `notion.site`, `webflow.io`, `glitch.me`, `duckdns.org`, `ngrok.io`, `ngrok-free.app`, `trycloudflare.com`, `myshopify.com`, `wixsite.com`.
   - **Collapsed to registered domain (`COLLAPSED_TO_REG`, 7/35):** **`weeblysite.com`**, **`ipfs.io`**, **`wordpress.com`**, **`sites.google.com`**, **`docs.google.com`**, **`surge.sh`**, **`forms.gle`**. Cross-tenant leakage or over-aggressive capping can still occur on those 7 platforms under `effective` scope (note: `sites.google.com`, `docs.google.com`, and `forms.gle` are path- or subdomain-shared Google hosts where `registered` collapses everything to `google.com`).
3. **`source_column` override inherits parent manifest licensing fields:** Verified in probe (`Edge Case 5`) — when a pre-merged CSV supplies per-row `source = "other_src"`, `RawRecord` retains the parent manifest entry's `source_url`, `license`, `attribution`, and `redistribution`. Pre-merged multi-source CSVs should be split into separate manifest entries per source rather than relying on `source_column`.
4. **Numeric path segment regex misses alphanumeric version segments:** `_NUMERIC_PATH_SEGMENT_RE = r"/\d+(?:/|$)"` matches `/2026/report` but **misses** `/v2/items` (`Edge Case 2`: count `1/2`). Kept unchanged to avoid silently modifying audit semantics; document as *purely numeric path segments* or add a separate alphanumeric-version counter in a future revision.
5. **Runtime performance at 235k+ rows:** The full PhiUSIIL compatibility run took **6m 34s** because `extract_effective_domain(url)` is recomputed multiple times across concentration, conflict, and capping helpers without an in-memory per-URL cache. Safe functionally, slow for 1M+ rows.
6. **Pre-split vs post-split meaning of `urls_dataset.csv` under `--temporal-cutoff`:** `urls_dataset.csv` remains the curated pre-temporal-split corpus (all rows surviving dedup, conflict removal, exclusions, and capping), while `train.csv` + `test.csv` are the strictly isolated temporal partitions. Consumers must read `split.excluded_from_split_rows` when temporal splitting is enabled.
7. **Schema evolution of `url_provenance.csv`:** Added `timestamp_kind` column (`15` columns total vs `14` initially in Phase 3); `urls_dataset.csv`, `train.csv`, and `test.csv` remain **strictly 24 columns** (`OUTPUT_COLUMNS` unchanged).
8. **Remaining test-quality observation:** Original `test_dataset_phase3.py` never exercised CLI flags `--max-per-domain`, `--domain-cap-scope`, `--max-per-platform-domain`, `--strip-fragments`, `--temporal-cutoff`, `--exclude-domains-file`, `--split-group-scope`, or artifact SHA-256 verification. **Now closed** by the new end-to-end CLI and checksum regression tests. Note also `test_dataset_phase3.py` does not yet test `--allow-collected-at-temporal-fallback` directly via CLI or `load_excluded_domains_file()` on `.csv` files.

---

## 3. Backward Compatibility Audit — Real PhiUSIIL Run (Temp Dir)

Executed `prepare_dataset()` against `datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv` into an ephemeral `tempfile.TemporaryDirectory()` (zero changes to `datasets/processed/`):

| Check | Existing `datasets/processed/` | Phase 3 Pipeline Output | Match |
| --- | ---: | ---: | :---: |
| Column schema & order (`24` cols) | `OUTPUT_COLUMNS` | `OUTPUT_COLUMNS` | **PASS** |
| `urls_dataset.csv` rows | `234,894` | `234,894` (`exact_equal=True`) | **PASS** |
| `train.csv` rows | `187,915` | `187,915` (`exact_equal=True`) | **PASS** |
| `test.csv` rows | `46,979` | `46,979` (`exact_equal=True`) | **PASS** |
| `urls_dataset.csv` SHA-256 | identical | identical (`sha256_full_match=True`) | **PASS** |
| `train.csv` SHA-256 | identical | identical (`sha256_train_match=True`) | **PASS** |
| `test.csv` SHA-256 | identical | identical (`sha256_test_match=True`) | **PASS** |
| Dedup / conflict counts | `dup=899`, `conflict=2` | `dup=899`, `conflict=2` | **PASS** |
| Companion artifacts generated | — | `url_provenance.csv` (`26.3 MB`), `domain_conflicts_report.json` (`98.4 KB`), `dataset_structure_audit.json` (`25.5 KB`) | **PASS** |
| Real PhiUSIIL conflict findings | — | `1` URL conflict (`2` rows), `119` registered vs `105` effective conflicting domains | — |
| Real PhiUSIIL shortcut warnings | — | `scheme_shortcut_risk`, `root_only_structural_bias`, `query_parameter_shortcut_risk`, `domain_concentration_high` (`top-10 = 24.86%` of `phishing_1`) | — |

*(Transparency note: The 6m 34s PhiUSIIL run executed **before** the 4 surgical fixes above. Those fixes touch only `exclude_domains_file`, `temporal_cutoff`, `provenance_summary` recomputation, `timestamp_kind`, and metadata/provenance status fields — leaving `OUTPUT_COLUMNS`, `split_by_domain_group()`, and default PhiUSIIL CSV generation unchanged, as verified by `test_training_pipeline.py`.)*

---

## 4. Test Verification

Command:
```powershell
.\venv\Scripts\python.exe -m pytest -v
```

Result (after all 4 fixes + 5 new regression tests):
```text
95 passed, 1 warning in 27.85s
```

- **11/11** tests in [test_dataset_phase3.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_dataset_phase3.py) passed (6 Phase 3 + 5 Phase 3.1 regression/CLI/checksum tests).
- **14/14** tests in [test_training_pipeline.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_training_pipeline.py) passed (including AST zero-network-import check).
- **70/70** remaining backend tests passed unchanged. Single warning is the pre-existing `StarletteDeprecationWarning` (`httpx` vs `httpx2`).

---

## 5. Recommendations for Next Phase

1. **Always declare explicit `timestamp_kind` in manifests** (`phishing_submission`, `phishing_verification`, `benign_crawl`, `import_timestamp`) before running any temporal holdout; **never** treat PhiUSIIL `import_timestamp` or OpenPhish `feed_snapshot` dates as comparable to real `submission_time` / `benign_crawl` dates.
2. **Require same-semantics temporal evaluation** when claiming temporal generalization: e.g., compare PhishTank `T1` vs `T2` (`phishing_submission`) alongside Common Crawl `T1` vs `T2` (`benign_crawl`) from matching calendar windows, rather than pairing an older crawl with newer phishing submissions.
3. **Add an in-memory per-URL cache for `extract_effective_domain()`** inside `prepare_dataset.py` before running 500k–1M-row v2 pilot datasets.
4. **Decide explicitly on multi-tenant hosting lists** (`weeblysite.com`, `ipfs.io`, `wordpress.com`, `sites.google.com`, `docs.google.com`, `surge.sh`, `forms.gle`) before capping — maintain a small documented override table only if platform-level caps prove too blunt.
5. **Avoid `--split-group-scope effective` for `model.py` / `model_lifecycle.py` training** until/unless downstream leakage checking understands dual-scope isolation.
6. **Add a separate `alphanumeric_version_path_segment` metric** (e.g., `/v2/`) and avoid relying on `source_column` inside pre-merged multi-license CSVs.
7. **Sync `docs/dataset_workflow.md`** with the new `timestamp_kind` manifest field, `--allow-collected-at-temporal-fallback` flag, and 15-column `url_provenance.csv` schema before pilot acquisition.
