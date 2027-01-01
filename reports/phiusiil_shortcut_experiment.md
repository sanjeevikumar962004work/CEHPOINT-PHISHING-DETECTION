# PhiUSIIL Baseline & Shortcut-Bias Ablation Report

**Date:** 2026-12-30  
**Dataset:** Audited `datasets/processed/{train,test}.csv` (`uci_phiusiil` only; Mendeley **not** merged)  
**Split:** `StratifiedGroupKFold(n_splits=5, fold=0)`, `random_state=42`, `train = 187,915`, `test = 46,979`, `train_test_domain_overlap = 0`  
**Class distribution (full / train / test):** `0 = legitimate` (`57.41%`), `1 = phishing` (`42.59%`), ratio `1.3479:1` (`mild`)  
**Common hyperparameters:** `RandomForestClassifier(n_estimators=300, max_depth=None, min_samples_leaf=1, class_weight="balanced", random_state=42, n_jobs=-1)`  
**Environment:** Python `3.13.17`, `scikit-learn` (recorded in each `model_metadata.json`), identical train/test rows across all runs.

> **WARNING — Benchmark vs. Real-World Performance:**  
> None of the three models below is **production-ready** (`production_ready: false` in all metadata files). High held-out PhiUSIIL metrics reflect **collection-artifact shortcuts**, not real-world phishing detection accuracy.

---

## 1. Held-Out Test Metrics (All Experiments, `n = 46,979`)

### Random Forest (`class_weight="balanced"`)

| Experiment | Features | Dropped | Accuracy | Precision | Recall | F1 | Macro F1 | ROC-AUC | PR-AUC | **FPR** | Confusion Matrix `[[TN, FP], [FN, TP]]` |
| --- | :---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **A — Full** | 18 | *(none)* | 0.9348 | 0.9732 | 0.8710 | 0.9193 | 0.9323 | 0.9549 | 0.9622 | **0.0178** | `[[26491, 479], [2582, 17427]]` |
| **B — No scheme** | 17 | `has_https` | 0.9370 | 0.9711 | 0.8782 | **0.9223** | 0.9347 | 0.9613 | 0.9661 | **0.0194** | `[[26447, 523], [2437, 17572]]` |
| **C — Reduced shortcuts** | 15 | `has_https`, `path_length`, `query_length` | 0.9371 | 0.9701 | 0.8794 | **0.9225** | 0.9348 | 0.9613 | 0.9660 | **0.0201** | `[[26428, 542], [2414, 17595]]` |

### Baselines on Identical Split

| Experiment | Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| All | `dummy_most_frequent` | 0.5741 | 0.0000 | 0.0000 | 0.0000 | 0.5000 | 0.4259 | 0.0000 |
| **A (18)** | `logistic_regression` | 0.9310 | 0.9730 | 0.8619 | **0.9141** | 0.9701 | 0.9718 | 0.0178 |
| **B (17)** | `logistic_regression` | 0.8506 | 0.9322 | 0.7000 | **0.7996** | 0.9316 | 0.9291 | 0.0378 |
| **C (15)** | `logistic_regression` | 0.8211 | 0.9137 | 0.6405 | **0.7531** | 0.8468 | 0.8643 | 0.0449 |

### Key Observation: Why Random Forest *Improved* While Logistic Regression Collapsed

Dropping `has_https`, `path_length`, and `query_length` caused the **linear** baseline (`LogisticRegression`) to drop sharply (`F1`: `0.9141 → 0.7996 → 0.7531`, `ROC-AUC`: `0.9701 → 0.9316 → 0.8468`), whereas **`RandomForestClassifier` slightly improved** (`F1`: `0.9193 → 0.9223 → 0.9225`, `ROC-AUC`: `0.9549 → 0.9613 → 0.9613`).

**Root cause (verified directly on `test.csv`):** Tree splits reconstruct the exact same PhiUSIIL collection artifact implicitly from the **remaining** length and character-count features:

- `url_length - hostname_length == 9` (`len("https://") + len("/") == 9`):
  - **Legitimate (`0`):** **`100.00%`**
  - **Phishing (`1`):** `33.98%`
- `special_character_count - dot_count == 4` (`:`, `/`, `/`, `/`):
  - **Legitimate (`0`):** **`92.32%`**
  - **Phishing (`1`):** `53.58%`

Even swapping `https://` to `http://` changes `url_length - hostname_length` from `9` to `8`, so the Random Forest still detects the protocol change without seeing `has_https`.

---

## 2. Feature Importance Comparison (Top Features)

| Rank | Exp A (18 features) | Exp B (17 features) | Exp C (15 features) |
| ---: | --- | --- | --- |
| 1 | `has_https` (`0.4196`) | `url_length` (`0.2656`) | `url_length` (`0.2683`) |
| 2 | `digit_count` (`0.1464`) | `hostname_length` (`0.2133`) | `hostname_length` (`0.2244`) |
| 3 | `url_length` (`0.1081`) | `digit_count` (`0.1426`) | `digit_count` (`0.1440`) |
| 4 | `url_entropy` (`0.0871`) | `url_entropy` (`0.1069`) | `url_entropy` (`0.1134`) |
| 5 | `path_length` (`0.0495`) | `subdomain_count` (`0.0726`) | `subdomain_count` (`0.0780`) |
| 6 | `subdomain_count` (`0.0488`) | `suspicious_tld` (`0.0535`) | `special_character_count` (`0.0540`) |
| 7 | `special_character_count` (`0.0362`) | `path_length` (`0.0488`) | `suspicious_tld` (`0.0534`) |
| 8 | `hostname_length` (`0.0324`) | `special_character_count` (`0.0407`) | `dot_count` (`0.0305`) |
| 9 | `hyphen_count` (`0.0250`) | `dot_count` (`0.0268`) | `hyphen_count` (`0.0249`) |
| 10 | `dot_count` (`0.0231`) | `hyphen_count` (`0.0226`) | `suspicious_keyword_count` (`0.0043`) |

Notice how removing `has_https` (importance `0.4196`) immediately transferred nearly all of that mass onto the paired difference `(url_length, hostname_length)` (`0.1081 + 0.0324 = 0.1405` in Exp A → `0.2656 + 0.2133 = 0.4789` in Exp B → `0.2683 + 0.2244 = 0.4928` in Exp C). Security-specific signals (`suspicious_keyword_count`, `brand_impersonation_indicator`, `at_symbol_count`, `has_ip_address`, `has_punycode`) carry `< 0.5%` importance each.

---

## 3. Hard-Subset Recall Slicing (Genuine PhiUSIIL Ground Truth, `test.csv`)

| Phishing Slice (`label = 1`) | Count | Exp A Recall | Exp B Recall | Exp C Recall |
| --- | ---: | ---: | ---: | ---: |
| `http://` root-only (`has_https=0, path_length=1, query=0`) | `8,107` | **1.0000** | 0.9964 | 0.9958 |
| Non-root or query (`path_length>1` or `query_length>0`) | `5,061` | **0.9998** | 1.0000 | 0.9960 |
| `https://` non-root or query | `3,713` | **0.9997** | 1.0000 | 0.9954 |
| **`https://` root-only** *(same shape as all legit rows)* | **`6,841`** | **0.6227** | **0.6480** | **0.6550** |

Nearly all false negatives come from **HTTPS root-only phishing URLs** (`6,841` rows), where the shortcut cannot separate phishing from legitimate homepages.

---

## 4. Shortcut-Sensitivity Diagnostics (NOT Real-World Accuracy)

### A. Counterfactual Perturbations on Held-Out PhiUSIIL Legitimate URLs (`n = 2,000`, `seed=42`)

Taking bare legitimate `https://domain/` test URLs and applying harmless structural edits (strictly an invariance diagnostic — **not** ground-truth evaluation):

| Perturbation | Exp A Flag % (mean `p`) | Exp B Flag % (mean `p`) | Exp C Flag % (mean `p`) |
| --- | ---: | ---: | ---: |
| Original bare `https://domain/` | `1.45%` (`0.0424`) | `1.65%` (`0.0451`) | `1.80%` (`0.0457`) |
| Append `/about` | **`100.00%`** (`0.9922`) | **`100.00%`** (`0.9911`) | **`93.90%`** (`0.8167`) |
| Append `/docs/getting-started` | **`100.00%`** (`0.9995`) | **`100.00%`** (`0.9997`) | **`100.00%`** (`0.9950`) |
| Append `/?page=2&lang=en` | **`100.00%`** (`0.9869`) | **`100.00%`** (`0.9923`) | **`100.00%`** (`0.9986`) |
| Append `/docs/guide?page=2&lang=en` | **`100.00%`** (`1.0000`) | **`100.00%`** (`0.9999`) | **`100.00%`** (`0.9998`) |
| Swap `https://` → `http://` | **`100.00%`** (`0.9996`) | **`98.50%`** (`0.9753`) | **`98.55%`** (`0.9748`) |

### B. Diagnostic Probe on Realistic URL Structures *(Non-Ground-Truth)*

Flag rate only on 10 illustrative public reference URLs (explicitly **not** claimed as verified-benign ground truth):

- **Exp A / Exp B / Exp C:** **`9 / 10` flagged as phishing** (`phish_proba = 0.9967–1.0000` on all 9 URLs containing paths/queries, including `docs.python.org/3/library/urllib.parse.html`, `scikit-learn.org/...`, `fastapi.tiangolo.com/...`, `developer.mozilla.org/...`, `github.com/...`, `stackoverflow.com/...`).
- The **only** URL not flagged across all three models was the bare homepage `https://www.wikipedia.org/` (`phish_proba = 0.0069`).

---

## 5. Saved Artifacts

- `models/experiments/exp_a_full_18/` (`random_forest.joblib`, `model_metadata.json`)
- `models/experiments/exp_b_no_https_17/` (`random_forest.joblib`, `model_metadata.json`)
- `models/experiments/exp_c_no_shortcuts_15/` (`random_forest.joblib`, `model_metadata.json`)
- Root `models/`, `models/synthetic_smoke_test/`, `datasets/processed/`, and `backend/app/features.py` were **not** modified.

---

## 6. Conclusions & Next Steps

1. **Feature ablation alone cannot cure dataset bias:** Even after removing `has_https`, `path_length`, and `query_length`, a Random Forest recovers the exact same PhiUSIIL homepage/HTTPS artifact from `url_length - hostname_length` and `special_character_count - dot_count`.
2. **Do not claim `0.9225` F1 as real-world performance:** While Experiments B and C exceed the `0.92` F1 threshold on PhiUSIIL's held-out split, **93.9%–100%** of harmlessly perturbed legitimate URLs (adding `/about`, `/docs/...`, `?page=2`, or swapping to `http://`) flip to phishing predictions.
3. **Recommended path forward before deployment:**
   - Acquire a **modern, full-URL dataset** containing realistic HTTPS non-root and query-bearing legitimate URLs (disjoint from PhiUSIIL's `175,508` domains) to replace or balance the legitimate class without scheme/era confounding.
   - Until then, keep `production_ready: false` and, if presenting this for the internship assessment, highlight the **shortcut-learning diagnosis and ablation findings** alongside the genuine held-out metrics — this directly demonstrates rigorous ML evaluation.
