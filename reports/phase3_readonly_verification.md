# CEHPOINT — Phase 3 Read-Only Verification Audit

**Audit Type:** Strictly Read-Only (zero source, test, model, or prior report files modified)  
**Date:** 2027-01-01  
**Target:** Phase 3 Option 1 — Pure Advisory Experimental ML Policy  
**Manual Chrome / Docker verification:** **NOT CLAIMED / NOT RUN**

---

## 1. Phase 2 vs. Phase 3 Test Coverage Comparison (Why Totals Stayed Unchanged)

Suite totals remained **`81` backend + `2` frontend + `28` extension = `111` passed, `0` failed, `0` skipped** because Phase 3 **expanded/replaced existing test functions in place** rather than adding new `def test_*` / `test(...)` registrations.

### Backend (`tests/test_experimental_inference.py` — `3` test functions before & after)
1. `test_experimental_loader_rejects_synthetic_non_allowlisted_and_tampered` — unchanged.
2. `test_real_experimental_inference_explanations_cache_and_safety_labels` → **replaced/expanded** into `test_advisory_policy_for_legit_docs_bare_https_suspicious_and_overrides`:
   - Added 5 documentation/query URL checks (`docs.python.org`, MDN, StackOverflow, `example.org/about`, `example.org/docs/guide?page=2&lang=en`) asserting `verdict="uncertain"`, `recommended_action="caution"`, `decision_source="policy_fallback"`, raw `ml_risk_score >= 0.80`, Saabas `reconciliation_error <= 1e-6`, `experimental_ml_advisory_signal` evidence, `high_risk_band`, and no duplicate `EXPERIMENTAL / NOT PRODUCTION-READY` prefix.
   - Expanded bare-HTTPS `https://www.wikipedia.org/` check asserting `ml_risk_score < 0.35`, `verdict="uncertain"`, `low_risk_band` (never silently allowed).
   - Added `http://192.0.2.1/paypal/login?verify=1` check asserting advisory `uncertain`/`caution` while preserving `ip_literal_host`, `suspicious_keywords`, `non_public_ip_host`.
   - Added explicit `allowlist_override` check on `docs.python.org` alongside existing `blocklist_override` check on `www.wikipedia.org`.
3. `test_threat_intel_overrides_experimental_ml` → **expanded** into `test_threat_intel_overrides_allowlist_and_experimental_ml`:
   - Added explicit `allowlist` entry on `www.wikipedia.org` prior to malicious threat-intelligence check, asserting `allowlist_overridden_by_threat_intel` and hard `block`.

### Frontend (`frontend/tests/` — `2` tests before & after)
- **No frontend tests were added or modified in Phase 3.** Only existing `urlDisplay.test.mjs` and `feedbackOptions.test.mjs` exist.

### Extension (`extension/tests/` — `28` tests before & after)
1. `extension/tests/verdict.test.mjs` → **expanded inside existing test** `classifyVerdictPolicy distinguishes all required security outcomes honestly`:
   - Added sub-case `4b` (`advExp`) verifying experimental `uncertain` returns `isMlVerified: false`, `isExperimentalMl: true`, `mlScore: 1.0`, `badgeText: 'ADVISORY · EXPERIMENTAL ML'`, and `allowsFalsePositiveOption: false`.
2. `extension/tests/ui.test.mjs` → **expanded inside existing test** `formatEvidenceItem converts raw snake_case codes/categories and formats meaningful values`:
   - Added `advSignal` check for `experimental_ml_advisory_signal` (`'Experimental ML Advisory Score'`, `'Model Status'`, `'Value: 1'`).
   - Added `expUncertainPres` check for `'Caution: Experimental ML Advisory (Not Verified)'`, `/advisory only/i`, and `'Uncertain (Advisory Experimental ML)'`.

---

## 2. Precision Verification: `experimental_ml_advisory_signal`

**Finding: `experimental_ml_advisory_signal.value` DOES NOT preserve full float64 precision — it rounds to 4 decimal places.**

Verified directly in `backend/app/decision.py`:
- **Line 516:** `"value": round(ml_risk_score, 4)`
- **Line 508:** `detail` formats score with `:.4f`
- **Line 524:** `safety_disclaimer` formats score with `:.2f`
- `ml_assessment.ml_risk_score` itself **does** preserve full float64 precision.

Observed live read-only probe results:

| URL | `ml_assessment.ml_risk_score` (raw) | `evidence.value` | `exact_equal` | `detail` formatted | `disclaimer` formatted |
| --- | ---: | ---: | :---: | ---: | ---: |
| `https://www.wikipedia.org/` | `0.006888121532489291` | **`0.0069`** | **`false`** | `0.0069` | `0.01` |
| `https://docs.python.org/3/library/urllib.parse.html` | `1.0` | `1.0` | `true` | `1.0000` | `1.00` |
| `http://192.0.2.1/paypal/login?verify=1` | `1.0` | `1.0` | `true` | `1.0000` | `1.00` |

Note: `reports/phase3_pure_advisory_implementation.md` accurately mentioned `value: round(ml_risk_score, 4)` in Section 2, while Section 10 verified raw `ml_risk_score` remained unmodified. No files were changed in this audit.

---

## 3. Extension Verdict Mapping & Warning UI Audit

Inspected directly in `extension/shared/verdict.js`, `extension/warning.js`, and `extension/background.js`:

- **When backend sends Phase 3 Option 1 response** (`verdict: "uncertain"`, `recommended_action: "caution"`, `decision_source: "policy_fallback"`, `is_experimental: true`, `production_ready: false`) for **either** high (`1.0`) **or** low (`0.006888...`) raw ML scores:
  - `classifyVerdictPolicy()` (`extension/shared/verdict.js:444-466`) returns `code: 'uncertain'`, `interstitial: 'caution'`, `severity: 'caution'`, `badgeText: 'ADVISORY · EXPERIMENTAL ML'`, `isMlVerified: false`, `allowsFalsePositiveOption: false`, `allowBypass: true`.
  - `handleScanLink()` (`extension/background.js:318`) skips the interstitial **only** when `policy.interstitial === 'allow'`. Therefore both high and low experimental scores open `warning.html` — **never** a confirmed phishing block and **never** a silent allow.
  - `getWarningPresentation()` (`extension/warning.js:247-263`) renders `cardClass: 'card-caution'`, `badgeClass: 'badge-caution'`, `title: 'Caution: Experimental ML Advisory (Not Verified)'`, `subtitle: 'Experimental ML model (not production-ready; shortcut-bias caveat). Score is advisory only — neither confirmed phishing nor verified safe.'`, `verdictLabel: 'Uncertain (Advisory Experimental ML)'`, `showRetry: true`, `proceedLabel: 'Continue at Own Risk'`.
- **Nuance / defense-in-depth observation:** The pure advisory `uncertain` mapping is enforced primarily by the **backend** (`decision.py`). If a hypothetical mismatched backend response ever returned `verdict: "low_risk"` with `is_experimental: true`, `extension/shared/verdict.js:470-496` would still emit `interstitial: 'allow'` (though labeled `'EXPERIMENTAL ML · NOT VERIFIED'` with `isMlVerified: false`). Similarly, `verdict: "high_risk"` with `is_experimental: true` maps to `interstitial: 'warn'` (`card-danger`).

---

## 4. Threat-Intelligence, Blocklist & Allowlist Precedence Verification

Verified directly in `backend/app/decision.py` lines `424–491`:
1. **Line 424:** `if is_verified_threat_intel:` (`reputation.status == "malicious"`) → `high_risk` / `block` / `threat_intelligence`. Records `allowlist_overridden_by_threat_intel` when `allow_hit` is also present.
2. **Line 451:** `elif block_hit is not None:` → `high_risk` / `block` / `blocklist_override`.
3. **Line 468:** `elif allow_hit is not None:` → `low_risk` / `allow` / `allowlist_override`.
4. **Line 485:** `elif ml_risk_score is None:` → `uncertain` / `caution` / `policy_fallback` (`model_unavailable`).
5. **Line 491:** `elif is_experimental_ml:` → `uncertain` / `caution` / `policy_fallback` (`experimental_ml_advisory_signal`).

Verified by automated tests:
- `tests/test_experimental_inference.py::test_advisory_policy_for_legit_docs_bare_https_suspicious_and_overrides` (`blocklist_override` + `allowlist_override`).
- `tests/test_experimental_inference.py::test_threat_intel_overrides_allowlist_and_experimental_ml` (malicious TI overrides allowlist + experimental ML).
- `tests/test_decision_architecture.py::test_decision_precedence_conflicts_and_low_ml_disclaimer`.

---

## 5. `production_ready=false` and `isMlVerified=false` Verification

- **Backend:** `models/experiments/exp_a_full_18/model_metadata.json` records `production_ready: false`; `try_load_experimental_model()` rejects any experimental artifact claiming `production_ready=true`; `decision.py` sets `ml_assessment.production_ready` from actual metadata (`False`) and `ml_assessment.is_experimental` to `True` on all responses (verified live on Python Docs, Wikipedia, and `http://192.0.2.1/paypal/login?verify=1`).
- **Extension:** `extension/shared/verdict.js` defines `mlProductionReady = data.ml_assessment.production_ready === true` and `isMlVerified = Boolean(mlReady && mlProductionReady)`. For `uncertain`, `verified_threat_intel`, `blocklist_override`, and `allowlist_override`, `isMlVerified` is hardcoded `false`; for `high_risk_ml` and `low_risk`, it evaluates to `false` whenever `production_ready !== true`.

---

## 6. Independent Extension ZIP SHA-256 Verification

Command: `Get-FileHash -Algorithm SHA256 dist\cehpoint-chromium-extension.zip` + Python `zipfile.ZipFile.testzip()`

| Field | Independently Measured | Implementation Report (`reports/phase3_pure_advisory_implementation.md`) | Match |
| --- | --- | --- | :---: |
| Size (bytes) | `42599` | `42599` | **EXACT MATCH** |
| File count | `19` (`testzip()` = `None`) | `19` | **EXACT MATCH** |
| SHA-256 | `8427dcc84b476127b2ff464dbc7afe85b50baca5d1935f2162a460a6d35f237d` | `8427dcc84b476127b2ff464dbc7afe85b50baca5d1935f2162a460a6d35f237d` | **EXACT MATCH** |

---

## 7. Gaps, Contradictions & Unverified Items

1. **Rounded evidence value (`backend/app/decision.py:516`):** `experimental_ml_advisory_signal.value` stores `round(ml_risk_score, 4)` (`0.0069` instead of `0.006888121532489291`). `tests/test_experimental_inference.py` also asserts `round(..., 4)` instead of exact equality.
2. **Missing frontend automated tests for Phase 2/3 advisory UI:** `frontend/tests/` has no unit/render tests covering `ScannerPage.jsx`, `ScanDrawer.jsx`, `ModelPage.jsx`, or `Topbar.jsx` experimental advisory labels.
3. **Missing `uncertain_band` (`0.35 <= score < 0.80`) regression test:** `tests/test_experimental_inference.py` tests `high_risk_band` (`>= 0.80`) and `low_risk_band` (`< 0.35`), but does not assert an experimental URL in `[0.35, 0.80)` (e.g., `https://198.51.100.7/` = `0.7553`).
4. **Extension defense-in-depth:** Pure advisory enforcement lives in `backend/app/decision.py`; `extension/shared/verdict.js` would still return `interstitial: 'allow'` if a hypothetical backend returned `verdict: 'low_risk'` with `is_experimental: true`.
5. **Untested environments (NOT CLAIMED):** Manual Chrome visual inspection of the rebuilt Phase 3 ZIP and live Docker Compose runtime tests remain **NOT RUN**.
