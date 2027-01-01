# CEHPOINT — ML Model Improvement Phase 1: Read-Only Dataset Availability & Quality Audit

**Audit Date:** 2027-01-01  
**Mode:** **Strictly READ-ONLY** — zero existing files modified/deleted/moved/overwritten, zero models trained, zero `.joblib` binaries loaded, zero live phishing URLs fetched/visited, zero secrets exposed.  
**Only file created:** `reports/ml_improvement_phase1_dataset_audit.md`

---

## 1. Complete Repository Dataset Inventory

Search scope: all `.csv`, `.tsv`, `.json`, `.jsonl`, `.txt`, `.zip`, `.parquet`, and `.ipynb` dataset files outside `venv/`, `node_modules/`, `.git/`, and `dist/`. *(No `.tsv`, `.jsonl`, `.parquet`, or `.txt` feed files exist anywhere in `datasets/`.)*

| Path | Type / Status | Size (bytes) | Rows | Columns | Label Column / Convention |
| --- | --- | ---: | ---: | ---: | --- |
| `datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv` | Raw CSV (uncompressed) | `56,854,345` | `235,795` | `56` | `label` (`1` = legit, `0` = phishing — inverted on import!) |
| `datasets/processed/urls_dataset.csv` | Processed CSV | `36,368,552` | `234,894` | `24` (`6` meta + `18` features) | `label` (`0` = legit, `1` = phishing) |
| `datasets/processed/train.csv` | Processed CSV (split) | `29,205,539` | `187,915` | `24` (`6` meta + `18` features) | `label` (`0` = legit, `1` = phishing) |
| `datasets/processed/test.csv` | Processed CSV (split) | `7,163,355` | `46,979` | `24` (`6` meta + `18` features) | `label` (`0` = legit, `1` = phishing) |
| `datasets/processed/dataset_metadata.json` | Metadata JSON | `3,597` | — | — | Records SHA-256, split, class balance |
| `datasets/fixtures/synthetic_smoke_test.csv` | Synthetic fixture CSV | `4,286` | `40` | `5` (`url`, `label`, `source`, `collected_at`, `is_synthetic`) | `label` (`0`: `24`, `1`: `16`; `is_synthetic=True`) |
| `datasets/processed/synthetic_smoke_test/urls_dataset.csv` | Synthetic processed CSV | `7,552` | `40` | `24` | `label` (`0`: `24`, `1`: `16`; synthetic only) |
| `datasets/processed/synthetic_smoke_test/train.csv` | Synthetic processed CSV | `6,116` | `32` | `24` | `label` (`0`: `19`, `1`: `13`; synthetic only) |
| `datasets/processed/synthetic_smoke_test/test.csv` | Synthetic processed CSV | `1,778` | `8` | `24` | `label` (`0`: `5`, `1`: `3`; synthetic only) |
| `datasets/processed/synthetic_smoke_test/dataset_metadata.json` | Synthetic metadata JSON | `3,649` | — | — | `is_synthetic: true` |
| `datasets/raw/mendeley_webpages/Webpages_Classification_train_data.csv.zip` | **Compressed ZIP** *(not extracted)* | `758,382,713` | `1,200,000` *(per prior streamed audit)* | `12` | `label` (`good` = benign, `bad` = malware+phishing) |
| `datasets/raw/mendeley_webpages/Webpages_Classification_test_data.csv.zip` | **Compressed ZIP** *(not extracted)* | `228,230,244` | `361,934` *(per prior streamed audit)* | `12` | `label` (`good` = benign, `bad` = malware+phishing) |
| `datasets/raw/mendeley_webpages/01- Visualisation of Malicious & Benign Webpage Dataset.ipynb` | Reference notebook *(not executed)* | `12,954,064` | — | — | Docs/plots for Mendeley dataset |
| `datasets/raw/mendeley_webpages/03- Sample Code for Attribute Extraction & Preprocessing.ipynb` | Reference notebook *(not executed)* | `13,775` | — | — | Illustrative extraction code |

### Compressed Archive Headers (Inspected Directly via `zipfile.ZipFile` — Zero Extraction)
- `Webpages_Classification_train_data.csv.zip` → member `Webpages_Classification_train_data.csv` (`758,382,495` B compressed, `2,110,262,463` B uncompressed), header:  
  `,url,url_len,ip_add,geo_loc,tld,who_is,https,js_len,js_obf_len,content,label`
- `Webpages_Classification_test_data.csv.zip` → member `Webpages_Classification_test_data.csv` (`228,230,028` B compressed, `635,000,776` B uncompressed), header:  
  `,url,url_len,ip_add,geo_loc,tld,who_is,https,js_len,js_obf_len,content,label`

*(GramBeddings is NOT present on disk; per `reports/grambeddings_dataset_audit.md`, download was blocked by a Google Form and unclear dataset redistribution licence.)*

---

## 2. Existing PhiUSIIL Dataset Audit

### A. Raw File (`datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv`)
- **Shape:** `235,795` rows × `56` columns (`FILENAME`, `URL`, `label`, plus `53` precomputed URL/webpage features — all non-`URL`/`label` columns are excluded from our training pipeline).
- **Raw label distribution (PhiUSIIL original convention):**
  - `label = '1'` (legitimate): **`134,850`** (`57.19%`)
  - `label = '0'` (phishing): **`100,945`** (`42.81%`)
- **Missing / empty values:** `empty_url = 0`, `empty_label = 0`, `total_empty_cells = 0`.
- **Duplicates & conflicts (strictly offline normalization via `prepare_dataset.py::normalize_url`):**
  - Exact duplicate full rows: `0`
  - Exact duplicate raw `URL` strings: `425` (same count trimmed)
  - Normalized URL duplicates: `900` (`valid_norm_unique_urls = 234,895`, `drop_reasons = {}`)
  - Conflicting-label unique URLs: **`1`** (`https://www.education.gouv.fr/`, `2` rows dropped)
  - Reconciliation with `dataset_metadata.json`: `235,795` input − `899` non-conflicting dup rows − `2` conflicting rows = **`234,894`** retained rows.
- **Raw scheme counts (after label inversion `1 -> 0`, `0 -> 1`):**
  - `legitimate (0)`: `{'https': 134,850}` (`100.00%` HTTPS, `0` HTTP)
  - `phishing (1)`: `{'http': 51,749, 'https': 49,196}` (`51.26%` HTTP, `48.74%` HTTPS)
- **Domain uniqueness (raw):** `175,509` total unique `group_domain` values (`legit = 132,117`, `phish = 43,512`, **`120` shared cross-label domains**).

### B. Processed Dataset & Splits (`datasets/processed/{urls_dataset,train,test}.csv`)

| File | Rows | `legitimate (0)` | `phishing (1)` | Phishing Rate | NaNs | Non-Finite | Unique URLs | Unique `group_domain` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `urls_dataset.csv` | `234,894` | `134,849` (`57.41%`) | `100,045` (`42.59%`) | `0.4259` | `0` | `0` | `234,894` | `175,508` |
| `train.csv` | `187,915` | `107,879` (`57.41%`) | `80,036` (`42.59%`) | `0.4259` | `0` | `0` | `187,915` | `140,407` |
| `test.csv` | `46,979` | `26,970` (`57.41%`) | `20,009` (`42.59%`) | `0.4259` | `0` | `0` | `46,979` | `35,101` |

- **Provenance:** `source = {'uci_phiusiil': 234,894}`, `is_synthetic = {False: 234,894}`, `collected_at = {'2026-12-29T00:00:00+00:00': 234,894}` (import timestamp, **not** original crawl timestamp of each URL).
- **Split leakage verification:**
  - `train_test_domain_overlap = 0`
  - `train_test_url_overlap = 0`
  - Strategy: `StratifiedGroupKFold(n_splits=5, fold=0)`, `random_state=42`, `group_column=group_domain`.
- **Within-dataset cross-label shared domains:** **`119`** registrable domains appear in **both** `legitimate (0)` and `phishing (1)` inside `urls_dataset.csv` (kept strictly inside one split via `group_domain`, so zero train/test leakage, though conflicting labels exist inside the same class grouping).

### C. URL Structure & Lexical Signal Distribution (`urls_dataset.csv`)

| Metric | `legitimate (0)` (`n = 134,849`) | `phishing (1)` (`n = 100,045`) |
| --- | ---: | ---: |
| `has_https == 1` | **`134,849` (`100.00%`)** | `48,543` (`48.52%`) |
| `has_https == 0` (`http://`) | **`0` (`0.00%`)** | `51,502` (`51.48%`) |
| Root-only (`path_length <= 1` and `query_length == 0`) | **`134,849` (`100.00%`)** | `71,747` (`71.71%`) |
| Non-root path (`path_length > 1`) | **`0` (`0.00%`)** | `27,270` (`27.26%`) |
| Has query (`query_length > 0`) | **`0` (`0.00%`)** | `6,070` (`6.07%`) |
| `query_parameter_count > 0` | **`0` (`0.00%`)** | `6,068` (`6.07%`) |
| `url_length - hostname_length == 9` (`https://` + `/`) | **`134,849` (`100.00%`)** | `27,990` (`27.98%`) |
| `url_length - hostname_length == 8` (`http://` + `/`) | **`0` (`0.00%`)** | `43,576` (`43.56%`) |
| `has_ip_address == 1` | **`0` (`0.00%`)** | `604` (`0.60%`) |
| `has_punycode == 1` | **`0` (`0.00%`)** | `150` (`0.15%`) |
| `brand_impersonation_indicator == 1` | `40` (`0.03%`) | `1,778` (`1.78%`) |
| `at_symbol_count > 0` | **`0` (`0.00%`)** | `1,506` (`1.51%`) |
| `suspicious_keyword_count > 0` | `63` (`0.05%`) | `5,602` (`5.60%`) |
| `suspicious_tld == 1` | `88` (`0.07%`) | `10,545` (`10.54%`) |
| `subdomain_count >= 3` | `227` (`0.17%`) | `4,925` (`4.92%`) |
| `url_length` (min / median / p95 / max) | `17 / 28.0 / 37.0 / 59` | `15 / 34.0 / 99.0 / 6,097` |
| `url_entropy` (min / median / p95 / max) | `2.95 / 3.85 / 4.13 / 4.47` | `2.35 / 4.06 / 4.83 / 5.34` |
| Unique `group_domain` | `132,116` (`630` with `>1` URL) | `43,511` (`5,135` with `>1` URL) |

**Top 5 domain concentration (critical finding!):**
- `legitimate (0)`: `af.mil` (`124`), `ox.ac.uk` (`78`), `senate.gov` (`71`), `ca.gov` (`67`), `nsw.gov.au` (`66`).
- `phishing (1)`: **`web.app` (`5,701`)**, **`firebaseapp.com` (`5,544`)**, **`repl.co` (`3,633`)**, **`weeblysite.com` (`3,079`)**, **`ipfs.io` (`1,550`)** — **just 5 multi-tenant hosting domains account for `19,507` rows (`19.50%` of the entire phishing class!)**.

### D. TLD Distribution (Top 15 per Class, `urls_dataset.csv`)
- **`legitimate (0)` (`473` unique TLDs):** `com` (`68,785`), `org` (`16,524`), `uk` (`6,073`), `net` (`3,998`), `de` (`3,310`), `au` (`2,606`), `jp` (`2,082`), `edu` (`1,856`), `it` (`1,669`), `nl` (`1,536`), `ca` (`1,502`), `fr` (`1,365`), `gov` (`1,276`), `br` (`1,193`), `ru` (`892`).
- **`phishing (1)` (`431` unique TLDs):** `com` (`43,453`), `app` (`6,304`), `co` (`4,833`), `io` (`3,717`), `net` (`3,068`), `ru` (`2,971`), `top` (`2,309`), `dev` (`2,286`), `org` (`2,264`), `site` (`1,464`), `xyz` (`1,418`), `link` (`1,417`), `cf` (`1,203`), `ga` (`1,106`), `ml` (`992`).

*(Notice `.app`, `.io`, and `.co` skew heavily phishing largely because of `web.app`, `firebaseapp.com`, `ipfs.io`, and `repl.co` multi-tenant abuse.)*

---

## 3. Data Quality & Dataset Limitations Summary

1. **Catastrophic legitimate-class structural collapse:** `100.00%` of PhiUSIIL legitimate rows are bare `https://domain/` homepages (`url_length <= 59`, `path_length = 1`, `query_length = 0`). Zero legitimate non-root paths, zero legitimate query strings, and zero legitimate `http://` URLs exist.
2. **Trivial shortcut artifact (`url_length - hostname_length == 9`):** Holds for `100.00%` of legitimate URLs vs `27.98%` of processed phishing URLs. Dropping `has_https`, `path_length`, and `query_length` does **not** eliminate this artifact because Random Forest reconstructs it from `url_length` and `hostname_length`.
3. **Zero negative-class coverage for security edge cases:** Legitimate data has `0` IP-host URLs, `0` punycode/IDN URLs, and `0` `@` URLs, while phishing IP/punycode/brand examples remain rare (`0.15%–1.78%`), starving security-relevant splits.
4. **Heavy multi-tenant hosting concentration:** `19.50%` of phishing URLs sit on 5 domains (`web.app`, `firebaseapp.com`, `repl.co`, `weeblysite.com`, `ipfs.io`), causing single-fold `StratifiedGroupKFold` instability depending on which fold inherits those domains, and risking `.app`/`.io`/`.co` false positives on legitimate developer apps.
5. **Cross-label shared domains (`119`):** Multi-tenant or compromised domains appear under both labels in `urls_dataset.csv`; grouping prevents train/test leakage, though label noise remains inside training groups.
6. **No true temporal metadata:** `collected_at` stores the local import date (`2026-12-29`), not original URL observation dates, preventing honest temporal train/test evaluation.
7. **Mendeley dataset unsuitable for merging:** As verified in `reports/mendeley_dataset_audit.md`, Mendeley (`1.56M` rows, CC BY 4.0) is `99.93%` legacy `http://`, mixes malware + phishing labels, leaks `19,288` URLs / `41,738` domains internally between train and test, and conflicts on `87/91` exact URL overlaps with PhiUSIIL. *(Its tiny `good` HTTPS non-root/query slice — `541` non-root / `56` query in train, `185` / `17` in test after removing the `20,409` PhiUSIIL-overlapping domains — is usable only as a secondary diagnostic stress test, never merged into training.)*

---

## 4. Existing Experiment Reports & Model Metadata (JSON-Only — Zero `.joblib` Loaded)

| Artifact | Features | Canonical 18 Compatible? | Synthetic | `production_ready` | F1 | Precision | Recall | ROC-AUC | PR-AUC | FPR | Confusion Matrix `[[TN, FP], [FN, TP]]` | Split / Overlap |
| --- | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| `models/experiments/exp_a_full_18/model_metadata.json` | 18 | **Yes** | `False` | `False` | `0.919267` | `0.973249` | `0.870958` | `0.954917` | `0.962180` | `0.017760` | `[[26491, 479], [2582, 17427]]` | `SGKF(5, f=0)` / `0` |
| `models/experiments/exp_b_no_https_17/model_metadata.json` | 17 (`-has_https`) | No | `False` | `False` | `0.922318` | `0.971097` | `0.878205` | `0.961273` | `0.966122` | `0.019392` | `[[26447, 523], [2437, 17572]]` | `SGKF(5, f=0)` / `0` |
| `models/experiments/exp_c_no_shortcuts_15/model_metadata.json` | 15 (`-path_length, -query_length, -has_https`) | No | `False` | `False` | `0.922508` | `0.970116` | `0.879354` | `0.961309` | `0.966022` | `0.020096` | `[[26428, 542], [2414, 17595]]` | `SGKF(5, f=0)` / `0` |
| `models/synthetic_smoke_test/model_metadata.json` | 18 | Yes (blocked: synthetic) | `True` | `False` | `1.000000` | `1.000000` | `1.000000` | `1.000000` | `1.000000` | `None` *(pre-FPR)* | `[[5, 0], [0, 3]]` | `SGKF(5, f=0)` / `0` |

Known limitations (from `docs/model_card.md`, `reports/phiusiil_shortcut_experiment.md`, and Phase 3 audit):
- **Single source:** `uci_phiusiil` only.
- **Counterfactual flip failure:** `93.90%–100.00%` of harmlessly edited legitimate URLs (`/about`, `/docs/...`, `?page=2`, `http://`) flip to phishing predictions.
- **HTTPS root-only phishing blind spot:** `exp_a_full_18` scores `2,320 / 6,841` (`33.91%`) of genuine PhiUSIIL HTTPS root-only phishing URLs below `0.35`.
- **Unpruned artifact bloat:** Saved forests weigh `270–387 MB` (`exp_a_full_18` adds `~265 MB` steady-state RSS).
- **No active production pointer:** `models/active_model.json` and `models/releases/` do not exist.

---

## 5. Missing Data Categories Required for a Stronger Model

1. **Modern full-URL legitimate/benign dataset (highest priority):**
   - Must include diverse **HTTPS non-root paths** (`/docs/...`, `/wiki/...`, `/blog/...`, `/products/...`), **query parameters** (`?q=...`, `?page=2&lang=en`), **numeric path segments** (`/v2/`, `/2026/`, `/3/library/`), **subdomains** (`docs.`, `api.`, `en.`), **long legitimate URLs** (`60–250` chars), and **modern `.app`/`.dev`/`.io`/`.co` legitimate sites**.
   - Avoid using domain-only lists (Tranco / Majestic) alone as `https://<domain>/`, because domain-only conversion **recreates** the exact same bare-homepage shortcut!
2. **Legitimate `http://` URLs:** Small realistic share of modern benign HTTP URLs (public docs/redirects/RFC/legacy sites) so `has_https = 0` is not treated as an instant phishing verdict (`+0.654` jump in `exp_a_full_18`).
3. **Fresh, phishing-only URL feeds (with observation timestamps):**
   - **PhishTank** (`online-valid.csv` — verified phishing-only, includes `submission_time` / `verification_time`; check current registration/API & terms of use before redistribution).
   - **OpenPhish** (public feed snapshot — phishing-only; small active set, requires periodic archival for volume; verify commercial/redistribution terms).
   - **PhishStats** (`phish_score.csv` — includes score/date; requires score-threshold filtering and licence review).
   - **Phishing.Database** (large GitHub feed; check curation quality & licence before trusting labels; never blindly label unverified entries).
   - *(Avoid mixing malware/drive-by feeds such as URLhaus or Mendeley `bad` into phishing-only labels without explicitly renaming the task to "malicious URL detection".)*
4. **Hard negative & hard positive slices:**
   - **Hard benign negatives:** Legitimate login/account URLs containing keywords (`login`, `account`, `verify`, `secure`), legitimate punycode/IDN domains, legitimate multi-tenant subdomains (`*.github.io`, `*.web.app`, `*.firebaseapp.com`).
   - **Hard phishing positives:** Modern **HTTPS root-only** phishing pages, **multi-tenant-hosted** credential phishing, **brand lookalikes**, **IP literals**, and **punycode** homographs.
5. **Temporal & unseen-domain holdout set:**
   - Strictly **newer** phishing + benign URLs collected in a later time window (`t_test > t_train`) with zero `group_domain` overlap against both training data and PhiUSIIL (`175,508` domains).

---

## 6. Safe Data Collection, Licensing & Validation Strategy

1. **Zero live fetching:** Treat every feed entry strictly as an offline text string. Never open, crawl, DNS-resolve, or screenshot phishing URLs.
2. **Source parity & anti-shortcut design:** Collect legitimate and phishing URLs from the **same era** (e.g., 2025–2027) and enforce **matched structural coverage** (both classes must contain bare root, deep path, query-string, digit-bearing, and HTTP+HTTPS samples). Explicitly **check `url_length - hostname_length`, `has_https`, and multi-tenant domain share** per class *before* training!
3. **Strict licence & provenance gate:** Record source URL, licence, terms of use, SHA-256 checksum, and original collection timestamp for every raw file in `datasets/raw/<source>/`. Do **not** commit or redistribute feeds whose licence forbids redistribution. Do **not** claim a feed is clean/trustworthy without auditing duplicates, conflicts, and sample noise.
4. **Independent labeling & deduplication:** Run `datasets/prepare_dataset.py` with explicit `source_name`, original `collected_at` timestamp, `normalize_url()`, conflicting-label removal, and `group_domain` deduplication across **all** combined sources (checking overlap against PhiUSIIL's `175,508` domains!).
5. **Two-axis validation split:**
   - **Axis 1 (Unseen-domain CV):** 5-fold `StratifiedGroupKFold` grouped by `group_domain` (report mean ± std, not just fold `0`).
   - **Axis 2 (Temporal + OOD holdout):** Evaluate separately on a newer time-window holdout AND on a curated benign path/query/HTTP false-positive stress set (including the disjoint `good` HTTPS non-root/query Mendeley slice strictly as a diagnostic test).
6. **Hard promotion gates before approval:** Require passing all 7 gates in `backend/app/model_lifecycle.py` (especially `shortcut_bias_audit_passed`, `max_flip_rate <= 0.20`), plus per-slice checks on:
   - Legitimate HTTPS path/query FPR
   - Legitimate HTTP FPR
   - Phishing HTTPS root-only recall
   - Multi-tenant excluded-domain recall (`web.app`, `firebaseapp.com`, etc. down-weighted or capped per domain so 5 hosts don't dominate training!)
7. **Artifact sizing & calibration:** Tune `max_depth` / `min_samples_leaf` / `n_estimators` to reduce model size well below `270 MB` (`~265 MB` RSS), and measure calibration (Brier score / ECE) before choosing production thresholds.

---

## 7. Recommended Next Steps & Exact Future-Phase Commands

*(NOT executed in this audit — commands provided for Phase 2 once openly licensed, balanced raw datasets are placed in `datasets/raw/`.)*

1. **Step 1 — Acquire & audit new full-URL benign + phishing-only sources** into separate folders under `datasets/raw/<source_name>/` (preserve `PhiUSIIL_Phishing_URL_Dataset.csv` and `mendeley_webpages/` untouched).
2. **Step 2 — Prepare combined de-biased dataset with `datasets/prepare_dataset.py`** (example command structure):
   ```powershell
   .\venv\Scripts\python.exe datasets/prepare_dataset.py `
     --phishing-source "datasets/raw/phishtank/online-valid.csv::phishtank::<ISO_TIMESTAMP>" `
     --phishing-source "datasets/raw/openphish/feed.txt::openphish::<ISO_TIMESTAMP>" `
     --legitimate-source "datasets/raw/benign_full_urls/urls.csv::benign_full_urls::<ISO_TIMESTAMP>" `
     --output-dir datasets/processed/v2_candidate `
     --test-size 0.2 `
     --seed 42
   ```
3. **Step 3 — Retrain & audit via versioned lifecycle CLI (stages as `experimental`, never auto-activates):**
   ```powershell
   .\venv\Scripts\python.exe -m backend.app.model_lifecycle retrain `
     --train-csv datasets/processed/v2_candidate/train.csv `
     --test-csv datasets/processed/v2_candidate/test.csv `
     --dataset-metadata datasets/processed/v2_candidate/dataset_metadata.json `
     --model-dir models `
     --n-estimators 300 `
     --max-depth 24 `
     --min-samples-leaf 2 `
     --seed 42
   ```
4. **Step 4 — Inspect staged release gates & shortcut-bias audit before any human approval:**
   ```powershell
   .\venv\Scripts\python.exe -m backend.app.model_lifecycle list --model-dir models
   ```
5. **Step 5 — Activate ONLY if all gates pass and human reviewer signs off:**
   ```powershell
   .\venv\Scripts\python.exe -m backend.app.model_lifecycle activate `
     --model-dir models `
     --version <passing_version_id> `
     --approved-by "<reviewer-name>" `
     --note "<external-OOD-and-temporal-validation-summary>" `
     --confirm-production-approval
   ```

---

## 8. Files Inspected During This Audit (Read-Only)

- `datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv`
- `datasets/processed/urls_dataset.csv`
- `datasets/processed/train.csv`
- `datasets/processed/test.csv`
- `datasets/processed/dataset_metadata.json`
- `datasets/fixtures/synthetic_smoke_test.csv`
- `datasets/processed/synthetic_smoke_test/urls_dataset.csv`
- `datasets/processed/synthetic_smoke_test/train.csv`
- `datasets/processed/synthetic_smoke_test/test.csv`
- `datasets/processed/synthetic_smoke_test/dataset_metadata.json`
- `datasets/raw/mendeley_webpages/Webpages_Classification_train_data.csv.zip` *(metadata + header only, no extraction)*
- `datasets/raw/mendeley_webpages/Webpages_Classification_test_data.csv.zip` *(metadata + header only, no extraction)*
- `datasets/raw/mendeley_webpages/01- Visualisation of Malicious & Benign Webpage Dataset.ipynb` *(inventory listing only, not executed)*
- `datasets/raw/mendeley_webpages/03- Sample Code for Attribute Extraction & Preprocessing.ipynb` *(inventory listing only, not executed)*
- `models/experiments/exp_a_full_18/model_metadata.json` *(JSON only, `.joblib` not loaded)*
- `models/experiments/exp_b_no_https_17/model_metadata.json` *(JSON only, `.joblib` not loaded)*
- `models/experiments/exp_c_no_shortcuts_15/model_metadata.json` *(JSON only, `.joblib` not loaded)*
- `models/synthetic_smoke_test/model_metadata.json` *(JSON only, `.joblib` not loaded)*
- `datasets/prepare_dataset.py` *(imported `normalize_url` and `extract_group_domain` read-only)*
- `backend/app/features.py` *(imported `FEATURE_NAMES` read-only)*
- `docs/dataset_workflow.md`
- `docs/model_card.md`
- `reports/mendeley_dataset_audit.md`
- `reports/grambeddings_dataset_audit.md`
