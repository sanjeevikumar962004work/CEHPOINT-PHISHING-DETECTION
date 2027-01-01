# Model Card — CEHPOINT Phishing URL Detection (Experimental Benchmark Series)

> **RELEASE STATUS: NOT PRODUCTION-READY (`production_ready: false`)**  
> None of the trained models documented here (`exp_a_full_18`, `exp_b_no_https_17`, `exp_c_no_shortcuts_15`, or `synthetic_smoke_test`) is approved for production deployment. The backend loader (`backend/app/model.py::try_load_production_model`) strictly rejects all artifacts whose metadata sets `production_ready != true` or `is_synthetic == true`.

---

## 1. Model Details

- **Project:** CEHPOINT Phishing URL Detection Platform
- **Model family:** `sklearn.ensemble.RandomForestClassifier` (with `DummyClassifier` and standardized `LogisticRegression` baselines evaluated on the same split)
- **Common hyperparameters:** `n_estimators=300`, `max_depth=None`, `min_samples_leaf=1`, `class_weight="balanced"`, `random_state=42`, `n_jobs=-1`
- **Environment:** Python `3.13.17`, `scikit-learn 1.10.0`, `pandas 3.1.2`, `numpy 2.6.0`, `joblib 1.6.0`
- **Artifact registry (benchmark-only, all `production_ready: false`):**

| Experiment | Path | Features | Size (bytes) | SHA-256 | Trained (UTC) |
| --- | --- | :---: | ---: | --- | --- |
| `exp_a_full_18` | `models/experiments/exp_a_full_18/random_forest.joblib` | 18 | `269,741,689` | `7cf45f1e8145d99121c5be5f0e9cd957f65bb4fe8e95596c95553368de1a7b60` | `2026-12-30T16:05:12+00:00` |
| `exp_b_no_https_17` | `models/experiments/exp_b_no_https_17/random_forest.joblib` | 17 | `366,878,089` | `444806fb6546a227038235063d3f88d1dfe5b8838bda9102418332959ac51e44` | `2026-12-30T16:05:41+00:00` |
| `exp_c_no_shortcuts_15` | `models/experiments/exp_c_no_shortcuts_15/random_forest.joblib` | 15 | `387,252,777` | `3f9355c0c8f594b44f07cdb3265aec153ee805f21fe8ac3b2c8dbd1ff9617223` | `2026-12-30T16:06:08+00:00` |

*(A separate `models/synthetic_smoke_test/` artifact exists solely for pipeline smoke testing and is marked `is_synthetic: true`, `production_ready: false`.)*

---

## 2. Intended Use & Out-of-Scope Uses

- **Intended use (current artifacts):** Academic/internship benchmarking, shortcut-bias investigation, offline ablation analysis, and local explainability verification.
- **Out-of-scope / prohibited uses:**
  - Live automated blocking of user traffic.
  - Presenting a low ML risk score as proof that a URL is safe or benign.
  - Citing held-out PhiUSIIL F1 (`0.9193–0.9225`) as real-world phishing detection accuracy.

---

## 3. Dataset Sources, Licences & Label Mapping

### Primary Training / Evaluation Dataset (Used)
- **Source:** **UCI PhiUSIIL Phishing URL Dataset** (`datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv`, SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`, imported as `uci_phiusiil`).
- **Licence / Attribution:** Cite the UCI Machine Learning Repository record (DOI `10.24432/C5B02K`, **CC BY 4.0** on UCI ML Repository; verify repository terms before commercial redistribution).
- **Columns used:** Only raw `URL` and `label`. All **54 precomputed webpage/URL columns** in PhiUSIIL (`FILENAME`, `URLLength`, `LineOfCode`, `HasTitle`, etc.) were **excluded**.
- **Label mapping (explicitly inverted on import via `--invert-labeled-csv`):**
  - Original PhiUSIIL `1` (legitimate) → Project **`0` (`legitimate`)**
  - Original PhiUSIIL `0` (phishing) → Project **`1` (`phishing`)**
- **Data cleaning (`datasets/prepare_dataset.py`):**
  - Raw rows: `235,795` (`134,850` legitimate, `100,945` phishing)
  - Dropped normalized duplicates: `899`
  - Dropped conflicting-label duplicate URL (`https://www.education.gouv.fr/`): `2` occurrences
  - Dropped empty / invalid / unsupported scheme: `0`
  - Retained unique normalized URLs: **`234,894`** (`134,849` legitimate / `57.41%`, `100,045` phishing / `42.59%`, imbalance ratio `1.3479:1`, `mild`)

### Candidate External Datasets Audited (NOT Used for Training or Primary Evaluation)
- **GramBeddings** (`reports/grambeddings_dataset_audit.md`): **Not downloaded / blocked** — official download requires a Google Form; dataset itself lacks a clear formal open-data/redistribution licence (*"free for academic purposes"* only; MIT licence covers GitHub code only); label-encoding discrepancy between docs (`-1/1` vs `2/1`).
- **Mendeley *Dataset of Malicious and Benign Webpages*** (`10.17632/gdx3pkwp47.2`, **CC BY 4.0**, `reports/mendeley_dataset_audit.md`): **Rejected for training & primary evaluation** — `99.93%` of `good` URLs are legacy `http://` (vs `100%` `https://` legitimate in PhiUSIIL), `"bad"` mixes malware + phishing, internal train/test leaks `19,288` URLs / `41,738` domains, and `87/91` exact URL overlaps conflict with PhiUSIIL.

---

## 4. Feature List (18 Lexical & Structural Features)

Extracted strictly offline via `backend/app/features.py::extract_url_features()` (`urllib.parse`, `ipaddress`, offline `tldextract(suffix_list_urls=(), cache_dir=None)` — never fetches, opens, or resolves URLs):

1. `url_length` (`int`) — length of trimmed URL string *(dropped: none)*
2. `hostname_length` (`int`) — length of parsed lowercase hostname
3. `path_length` (`int`) — length of URL path *(dropped in Exp C)*
4. `query_length` (`int`) — length of query string *(dropped in Exp C)*
5. `dot_count` (`int`) — count of `.` in URL
6. `hyphen_count` (`int`) — count of `-` in URL
7. `at_symbol_count` (`int`) — count of `@` in URL
8. `digit_count` (`int`) — count of ASCII digits `0–9` in URL
9. `subdomain_count` (`int`) — non-empty subdomain labels (0 for IP literals and all-numeric TLD labels)
10. `has_https` (`int`, 0/1) — `1` iff scheme is `https` *(dropped in Exp B & C)*
11. `has_ip_address` (`int`, 0/1) — standard IPv4/IPv6 or obfuscated `inet_aton`-style IPv4 host
12. `suspicious_keyword_count` (`int`) — distinct token/bigram matches against fixed `SUSPICIOUS_KEYWORDS`
13. `url_entropy` (`float`) — Shannon entropy in bits/character
14. `has_punycode` (`int`, 0/1) — hostname label starts with `xn--` (RFC 5890)
15. `suspicious_tld` (`int`, 0/1) — public suffix in fixed `SUSPICIOUS_TLDS` heuristic set
16. `query_parameter_count` (`int`) — parsed query parameter pairs (`parse_qsl(..., keep_blank_values=True)`)
17. `special_character_count` (`int`) — non-ASCII-alphanumeric, non-whitespace characters
18. `brand_impersonation_indicator` (`int`, 0/1) — lookalike match against limited 18-brand `MONITORED_BRANDS` list (does **not** detect all brand impersonations)

---

## 5. Split Methodology & Leakage Prevention

- **Grouping key:** `group_domain` (registrable domain via offline `tldextract`, or `ip:<addr>` for literal IP hosts; conservative grouping for multi-tenant suffixes like `firebaseapp.com`).
- **Splitter:** `StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)`, selecting fold `0` as the held-out test set.
- **Partitions:**
  - **Train:** `187,915` rows (`107,879` legit / `80,036` phish; `140,407` unique `group_domain` values)
  - **Test:** `46,979` rows (`26,970` legit / `20,009` phish; `35,101` unique `group_domain` values)
  - **Domain overlap:** **`0`** (independently verified against re-extracted registrable domains)
  - **Hostname & normalized-URL overlap:** **`0`**

---

## 6. Evaluation Metrics & Confusion Matrices (`n = 46,979` Held-Out Test Set)

### Random Forest Experiments

| Experiment | Features | Accuracy | Precision | Recall | F1 | Macro F1 | ROC-AUC | PR-AUC | FPR | FNR | Confusion Matrix `[[TN, FP], [FN, TP]]` |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **A (`exp_a_full_18`)** | 18 | 0.9348 | 0.9732 | 0.8710 | 0.9193 | 0.9323 | 0.9549 | 0.9622 | 0.0178 | 0.1290 | `[[26491, 479], [2582, 17427]]` |
| **B (`exp_b_no_https_17`)** | 17 | 0.9370 | 0.9711 | 0.8782 | 0.9223 | 0.9347 | 0.9613 | 0.9661 | 0.0194 | 0.1218 | `[[26447, 523], [2437, 17572]]` |
| **C (`exp_c_no_shortcuts_15`)** | 15 | 0.9371 | 0.9701 | 0.8794 | 0.9225 | 0.9348 | 0.9613 | 0.9660 | 0.0201 | 0.1206 | `[[26428, 542], [2414, 17595]]` |

### Baseline Comparisons (Identical Split)

| Model | Exp A F1 (ROC-AUC) | Exp B F1 (ROC-AUC) | Exp C F1 (ROC-AUC) |
| --- | ---: | ---: | ---: |
| `dummy_most_frequent` | `0.0000` (`0.5000`) | `0.0000` (`0.5000`) | `0.0000` (`0.5000`) |
| `logistic_regression` (standardized) | `0.9141` (`0.9701`) | `0.7996` (`0.9316`) | `0.7531` (`0.8468`) |

### Top 5 Global Feature Importances (Do NOT confuse with local per-URL explanations)

- **Exp A:** `has_https` (`0.4196`), `digit_count` (`0.1464`), `url_length` (`0.1081`), `url_entropy` (`0.0871`), `path_length` (`0.0495`)
- **Exp B:** `url_length` (`0.2656`), `hostname_length` (`0.2133`), `digit_count` (`0.1426`), `url_entropy` (`0.1069`), `subdomain_count` (`0.0726`)
- **Exp C:** `url_length` (`0.2683`), `hostname_length` (`0.2244`), `digit_count` (`0.1440`), `url_entropy` (`0.1134`), `subdomain_count` (`0.0780`)

*(Per-prediction local explanations are computed separately via exact Saabas tree-path additive decomposition in `backend/app/explain.py`, reconciling `baseline + sum(contributions) == predict_proba`.)*

---

## 7. Shortcut-Bias Findings & Counterfactual Diagnostics

**Critical finding:** All `134,849` legitimate (`0`) rows in PhiUSIIL are bare root `https://domain/` homepages (`has_https = 1`, `path_length = 1`, `query_length = 0`, `query_parameter_count = 0`).

1. **Implicit shortcut reconstruction:** Dropping `has_https`, `path_length`, and `query_length` collapsed linear `LogisticRegression` (`F1: 0.9141 → 0.7531`), while **`RandomForestClassifier` slightly rose** (`0.9193 → 0.9225`) because tree splits reconstruct the exact same artifact from remaining features:
   - `url_length - hostname_length == 9`: **`100.00%`** of legitimate rows vs `33.98%` of phishing rows.
   - `special_character_count - dot_count == 4`: **`92.32%`** of legitimate rows vs `53.58%` of phishing rows.
2. **Hard-subset recall slicing (genuine PhiUSIIL `test.csv`):**
   - `http://` root-only phishing (`n = 8,107`): `1.0000` (A) / `0.9964` (B) / `0.9958` (C)
   - Non-root or query phishing (`n = 5,061`): `0.9998` (A) / `1.0000` (B) / `0.9960` (C)
   - **`https://` root-only phishing (`n = 6,841`)**: **`0.6227` (A) / `0.6480` (B) / `0.6550` (C)**
3. **Counterfactual perturbations (`n = 2,000` held-out PhiUSIIL legitimate URLs, diagnostic only):**
   - Bare `https://domain/`: flagged `1.45%` (A) / `1.65%` (B) / `1.80%` (C)
   - Append `/about`: flagged **`100.00%`** (A) / **`100.00%`** (B) / **`93.90%`** (C)
   - Append `/docs/getting-started`: flagged **`100.00%`** across all 3 (`p = 0.9950–0.9997`)
   - Append `/?page=2&lang=en`: flagged **`100.00%`** across all 3 (`p = 0.9869–0.9986`)
   - Append `/docs/guide?page=2&lang=en`: flagged **`100.00%`** across all 3 (`p = 0.9998–1.0000`)
   - Swap `https://` → `http://`: flagged **`100.00%`** (A) / **`98.50%`** (B) / **`98.55%`** (C)
4. **10-URL diagnostic probe (non-ground-truth):** All 3 models flagged **`9 / 10`** realistic documentation/reference URLs with paths or queries (`p = 0.9967–1.0000`); only bare `https://www.wikipedia.org/` scored `0.0069`.

---

## 8. Known Limitations, Risks & Release Gate

- **Severe false-positive risk on real-world URLs:** Ordinary legitimate pages with paths (`/docs`, `/article`), query parameters (`?page=2`), or `http://` are systematically misclassified as phishing.
- **No external out-of-distribution validation yet:** No suitable openly licensed, modern full-URL dataset containing both verified phishing-only and realistic non-root HTTPS legitimate URLs has been cleared for validation.
- **Single-fold evaluation & missing calibration metrics:** Only fold `0` of 5-fold `StratifiedGroupKFold` was evaluated; Brier score / reliability calibration and full 5-fold variance are **not yet computed**.
- **Explanation method caveat:** Saabas tree-path decomposition is exact and additive for each tree path, but correlated features (e.g., `url_length` and `hostname_length`) share attribution depending on split order.
- **Large artifact footprint:** Serialized 300-tree unpruned forests range from `270 MB` to `387 MB` each on disk; consider pruning / `max_depth` / `min_samples_leaf` tuning once a de-biased dataset is available.
- **Security/product posture:** Until a de-biased dataset is integrated, externally validated, and explicitly promoted with `production_ready: true`, the FastAPI backend remains in `model_unavailable` mode (`verdict="uncertain"`, `decision_source="policy_fallback"`) unless resolved by explicit allowlist/blocklist overrides or verified threat intelligence.
