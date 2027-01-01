# Mendeley *Dataset of Malicious and Benign Webpages* — Complete Read-Only Audit

**Audit date:** 2026-12-30  
**Official source:** <https://data.mendeley.com/datasets/gdx3pkwp47/2> (DOI `10.17632/gdx3pkwp47.2`, Version 2, published `2020-05-02`)  
**Associated paper:** <https://pmc.ncbi.nlm.nih.gov/articles/PMC7648114/>  
**Licence (verified via official Mendeley API):** **CC BY 4.0** (*Creative Commons Attribution 4.0 International*)  
**Recommendation:** **Unsuitable** for merging into training or serving as a primary phishing benchmark *(with one narrow caveat: the tiny HTTPS non-root/query `good` slice may be used strictly as a diagnostic false-positive stress test after domain-overlap filtering)*.

> No PhiUSIIL files were modified, no datasets were merged, no models were trained, no source code or feature extraction code was changed, no downloaded archives were extracted or overwritten, no downloaded notebooks were executed, and no URLs inside the dataset were visited or fetched.

---

## Phase 1 — File Verification & Official Checksums

All four expected files are present in `datasets/raw/mendeley_webpages/` and match the exact byte sizes and SHA-256 checksums published by the official Mendeley Data API (`match=True` for all 4):

| File Name | Size (bytes) | Size (MB) | Actual SHA-256 | Official Match |
| --- | ---: | ---: | --- | :---: |
| `Webpages_Classification_train_data.csv.zip` | `758,382,713` | `723.25` | `8966c75e214479470a38afa532e513b23e61a8c3de42cd4df753a89b9013b07a` | **PASS** |
| `Webpages_Classification_test_data.csv.zip` | `228,230,244` | `217.66` | `81ffd6986e6da08a43ff2fed1d172fb86583f841b817d306ef6a0a0dbcd09d53` | **PASS** |
| `01- Visualisation of Malicious & Benign Webpage Dataset.ipynb` | `12,954,064` | `12.35` | `e7c8db0344ccc105d5ab15099e60c5cdff9b5df0e52cefaf81c63dc62f7a79e2` | **PASS** |
| `03- Sample Code for Attribute Extraction & Preprocessing.ipynb` | `13,775` | `0.01` | `6b9bcee8c61ceccfba123582d0cbdce27602e50e757a26fa95369f4ae78c4e08` | **PASS** |

ZIP contents (streamed directly via Python `zipfile.ZipFile.open()`, **never** extracted to disk):
- `Webpages_Classification_train_data.csv` — `2,110,262,463` bytes (~`2.11 GB` uncompressed)
- `Webpages_Classification_test_data.csv` — `635,000,776` bytes (~`635 MB` uncompressed)

---

## Phase 2 — Notebook Review & Dataset Schema Understanding

Both notebooks were read strictly as JSON source text (zero cells executed).

- **Actual CSV columns (12 columns in both train and test):**  
  `['', 'url', 'url_len', 'ip_add', 'geo_loc', 'tld', 'who_is', 'https', 'js_len', 'js_obf_len', 'content', 'label']`  
  *(Discrepancy vs. metadata description: the Mendeley description lists 11 columns; the actual CSVs include an unnamed leading index column `''`.)*
- **Verified label semantics** (`01- Visualisation...` markdown cells 7 & 11; PMC7648114):
  - `'good'` → **Benign webpage** → project convention **`0 = legitimate`**
  - `'bad'` → **Malicious webpage** → project convention **`1 = phishing/malicious`**
- **Critical malware + phishing limitation:** Per PMC7648114, labels were assigned using the Google Safe Browsing API where **malicious (`bad`)** includes **both malware** (XSS, code injection, drive-by downloads) **and phishing** — it is **not** strictly phishing-only. Sampled `bad` URLs also show heavy adult/legacy spam domains (e.g., `sexystat.com`, `bizarre-sex.ws`, `vintagefemdom.com`, `muschi-feuchte.de`).
- **Precomputed `https` column trap:** In `03- Sample Code...` code cell 22, the `https` column is populated by sending an `HTTPSConnection` `HEAD /` request rather than inspecting the URL scheme. Consequently, raw `http://` URLs (such as `http://members.tripod.com/russiastation/`) carry `https='yes'` in the CSV. Our audit uses **only** raw `url` and `label` (never precomputed columns).
- **Illustrative notebook note:** `03- Sample Code...` contains sample bugs (e.g., `df['label']=label` column broadcast in cell 24 and `len(content)` instead of `complete_js` in cell 13), indicating it is illustrative rather than the exact production generator for the 1.56M-row CSVs. *(Hardcoded API keys present in that public notebook are intentionally omitted here.)*

---

## Phase 3 — Read-Only URL Audit (Streamed Across All Rows)

Executed strictly offline using the project's existing `normalize_url()` and `extract_group_domain()` functions from `datasets/prepare_dataset.py` (audit runtime: `157.47s` train, `46.88s` test). Zero URL schemes were synthesized and zero URLs were fetched.

### 1. Totals, Class Distribution & Invalid / Duplicate / Conflict Counts

| Metric | Train Archive | Test Archive |
| --- | ---: | ---: |
| CSV filename | `Webpages_Classification_train_data.csv` | `Webpages_Classification_test_data.csv` |
| Total rows | `1,200,000` | `361,934` |
| `good` (`0 = legitimate`) | `1,172,747` (`97.73%`) | `353,872` (`97.77%`) |
| `bad` (`1 = phishing/malicious`) | `27,253` (`2.27%`) | `8,062` (`2.23%`) |
| Missing/empty `url` | `0` | `0` |
| Invalid `url` (e.g., spaces in path) | `111` (all `good`) | `30` (all `good`) |
| Unsupported scheme (`news://` / `news:`) | `4` (all `good`) | `2` (all `good`) |
| Valid normalized URL rows | `1,199,885` | `361,902` |
| Unique normalized URLs | `1,166,163` | `358,665` |
| Raw exact duplicates (trimmed) | `28,530` | `2,717` |
| Normalized duplicates | `33,722` | `3,237` |
| Label conflicts within split | `68` | `9` |
| Unique `group_domain` values | `680,625` (`good`: `664,368`, `bad`: `16,920`) | `225,314` (`good`: `219,811`, `bad`: `5,727`) |

*(Note: All `3` train and `2` test entries without `://` were `news:` URIs — e.g., `news:alt.discuss.clubs.public.html.help.poorboyinc` — rather than bare HTTP/HTTPS domains; all `1` `other_scheme` entry in train was `news://...`. All inspected invalid URLs were `good` rows containing unencoded spaces in file paths.)*

### 2. Scheme Counts by Class (Raw `url` String — No Synthesis)

| Split | Class | `http://` | `https://` | Other / `news:` | % `https://` |
| --- | --- | ---: | ---: | ---: | ---: |
| **Train** | `good` (`0`) | `1,171,957` | `786` | `4` (`1` `news://`, `3` `news:`) | **`0.067%`** |
| **Train** | `bad` (`1`) | `27,247` | `6` | `0` | **`0.022%`** |
| **Test** | `good` (`0`) | `353,607` | `263` | `2` (`news:`) | **`0.074%`** |
| **Test** | `bad` (`1`) | `8,062` | `0` | `0` | **`0.000%`** |

### 3. Legitimate (`good`) Non-Root Paths & Query Parameters

| Metric (over valid parsed `good` URLs) | Train (`n = 1,172,632`) | Test (`n = 353,840`) |
| --- | ---: | ---: |
| Non-root paths (`path not in ("", "/")`) | `500,733` (**`42.70%`**) | `151,203` (**`42.73%`**) |
| — of which `http://` | `500,192` | `151,018` |
| — of which `https://` | **`541`** | **`185`** |
| Query parameters (`parse_qsl` count > 0) | `39,382` (**`3.36%`**) | `11,828` (**`3.34%`**) |
| — of which `http://` | `39,326` | `11,811` |
| — of which `https://` | **`56`** | **`17`** |

Sample legitimate URLs with paths/queries:
- `http://members.tripod.com/russiastation/`
- `http://www.ddj.com/cpp/184403822`
- `http://efilmcritic.com/hbs.cgi?movie=311`
- `http://www.mediaminer.org/fanart/src.php?s=tv&amp;t=864` *(note HTML-escaped `&amp;`)*

### 4. Train vs. Test Overlap (Internal Leakage)

| Check | Count |
| --- | ---: |
| Normalized URL overlap (Mendeley train ∩ test) | **`19,288`** |
| Label conflicts across train & test | **`36`** |
| Registrable-domain overlap (Mendeley train ∩ test) | **`41,738`** |

### 5. Overlap & Conflicts With Existing PhiUSIIL Dataset

Compared read-only against `datasets/processed/urls_dataset.csv` (`234,894` rows, `175,508` unique `group_domain` values):

| Check | Count / Value |
| --- | ---: |
| Mendeley combined unique registrable domains | `864,201` |
| Domain overlap: Mendeley train ∩ PhiUSIIL | `17,175` |
| Domain overlap: Mendeley test ∩ PhiUSIIL | `7,935` |
| Domain overlap: Mendeley combined ∩ PhiUSIIL | **`20,409`** (`11.63%` of PhiUSIIL domains; `2.36%` of Mendeley domains) |
| Exact normalized URL overlap (Mendeley ∩ PhiUSIIL) | `91` |
| — Same label (`good`=`0` or `bad`=`1`) | `4` |
| — **Conflicting label** | **`87` (`95.60%` of overlapping URLs)** |

### 6. Compatibility With Existing 18 Lexical URL Features

- **Full-corpus parsing:** `1,199,885 / 1,200,000` train rows (`99.99%`) and `361,902 / 361,934` test rows (`99.99%`) parse cleanly as valid `http`/`https` URL strings without fetching webpages.
- **Feature extraction check (reservoir sample of `5,000` valid URLs — `2,500` train + `2,500` test):**
  - Exceptions / errors: **`0`**
  - Key/order mismatches vs `FEATURE_NAMES`: **`0`**
  - Non-finite values (`NaN`/`inf`): **`0`**
  - *(Note: full 1.56M-row `extract_url_features()` execution was **NOT RUN** during this read-only audit to keep runtime reasonable; exact combined deduplicated `good` HTTPS non-root/query counts across train+test were also not separately recomputed beyond per-split counts above.)*

---

## Phase 4 — Final Recommendation

### Verdict: **Unsuitable**

Despite its verified **CC BY 4.0** licence and clean technical compatibility with `extract_url_features()`, this dataset is **unsuitable** for either merging directly into PhiUSIIL training or serving as a primary independent phishing evaluation benchmark, for four concrete reasons:

1. **Severe scheme/era confounding (`99.93%` HTTP vs PhiUSIIL's `100%` HTTPS legitimate):**
   - In PhiUSIIL, **`100.00%`** of legitimate URLs are `https://` and **`51.48%`** of phishing URLs are `http://`.
   - In Mendeley, **`99.93%`** of `good` URLs are `http://` (`only 786` train / `263` test are `https://`), and **`99.98%–100%`** of `bad` URLs are `http://` (`6` train / `0` test are `https://`).
   - Merging Mendeley directly into PhiUSIIL training would invert `has_https` into a **source-identity shortcut** (teaching the model that `http://` indicates legacy Mendeley `good` sites rather than phishing risk).
2. **Label-definition mismatch (malware + phishing, not phishing-only):**
   - `bad` (~`2.26%` of rows) mixes malware, XSS, drive-by downloads, and phishing (Google Safe Browsing), and sampled entries show heavy adult/legacy spam domains rather than modern credential-phishing URLs.
3. **High vintage / formatting drift:**
   - Sampled `good` URLs reflect older HTTP-era crawls (`tripod.com`, `webring.com`, `pacbell.net`, `news:` URIs, HTML-escaped `&amp;`). That also aligns with **`87` of `91` (`95.6%`)** overlapping URLs having conflicting labels against PhiUSIIL.
4. **Heavy internal duplication & train/test leakage:**
   - Mendeley's own train/test split shares **`19,288` normalized URLs** and **`41,738` registrable domains**, plus `68` / `9` / `36` conflicting labels.

### Narrow Optional Secondary Use

- Do **not** merge the full Mendeley dataset into PhiUSIIL training.
- Do **not** report Mendeley `bad` metrics as phishing-only accuracy/F1.
- The **only** defensible use here is taking the small **`good` HTTPS subset with non-root paths or query parameters** (`541` non-root / `56` query in train; `185` non-root / `17` query in test, deduplicated and filtered to exclude the `20,409` domains overlapping PhiUSIIL) as a **diagnostic false-positive stress test** to measure how badly a PhiUSIIL-only model penalizes legitimate HTTPS URLs that have paths or query strings.
