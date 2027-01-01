# CEHPOINT — Phase 3 Option 1: Pure Advisory Experimental ML Policy Implementation Report

**Date:** 2027-01-01  
**Policy Implemented:** Option 1 — Pure Advisory Experimental ML Policy  
**Production Status:** **NOT PRODUCTION-READY** (`production_ready: false`, `isMlVerified: false`)  
**Existing reports:** None modified or overwritten.

---

## 1. Changed Files

- `backend/app/decision.py` — Added `elif is_experimental_ml:` branch immediately after `elif ml_risk_score is None:`, added `experimental_ml_advisory_signal` evidence item with original score (`round(ml_risk_score, 4)`) and experimental risk band (`high_risk_band` / `uncertain_band` / `low_risk_band`), updated `_build_explanation_summary()` with `is_experimental_ml` parameter for truthful advisory copy without double prefixing, and preserved raw `ml_risk_score`, `ml_explanation`, and all Layer 1–3 overrides unchanged.
- `extension/shared/verdict.js` — Updated experimental `uncertain` policy (`label: 'Uncertain — Experimental ML Advisory (Not Verified)'`, `badgeText: 'ADVISORY · EXPERIMENTAL ML'`, `isMlVerified: false`, `allowsFalsePositiveOption: false`, honest advisory disclaimer).
- `extension/warning.js` — Mapped `experimental_ml_advisory_signal` to `'Experimental ML Advisory Score'` in `EVIDENCE_CODE_LABELS` and updated experimental `uncertain` interstitial title, subtitle, and verdict label via `textContent`.
- `frontend/src/pages/ScannerPage.jsx` — Updated experimental subtitle to `"Advisory experimental score (...) · not a confirmed phishing or safe verdict"`.
- `frontend/src/components/ScanDrawer.jsx` — Updated badge text to `"EXPERIMENTAL ADVISORY · not production-ready"`.
- `tests/test_experimental_inference.py` — Added full Phase 3 regression tests covering legitimate documentation/query URLs, bare HTTPS URLs, suspicious lexical pattern URLs, blocklist/allowlist overrides, threat-intel precedence over allowlist + experimental ML, cache preservation, and zero double prefixing.
- `extension/tests/verdict.test.mjs` — Added test asserting advisory experimental `uncertain` policy sets `isMlVerified: false`, `isExperimentalMl: true`, `mlScore: 1.0`, `badgeText: 'ADVISORY · EXPERIMENTAL ML'`, and `allowsFalsePositiveOption: false`.
- `extension/tests/ui.test.mjs` — Added tests verifying `experimental_ml_advisory_signal` formatting and advisory experimental `uncertain` presentation copy.
- `dist/cehpoint-chromium-extension.zip` — Rebuilt deterministically via `scripts/package_extension.py`.

---

## 2. Exact Implementation Details

### Decision Precedence (`backend/app/decision.py`)
1. **Confirmed malicious `threat_intelligence`** → `verdict="high_risk"`, `recommended_action="block"`, `decision_source="threat_intelligence"`, `is_verified_threat_intel=True` (overrides allowlist and experimental ML).
2. **Explicit `blocklist_override`** → `verdict="high_risk"`, `recommended_action="block"`, `decision_source="blocklist_override"`.
3. **Explicit `allowlist_override`** → `verdict="low_risk"`, `recommended_action="allow"`, `decision_source="allowlist_override"` (non-ML rule; only when threat intelligence is not malicious).
4. **`model_unavailable` (`ml_risk_score is None`)** → `verdict="uncertain"`, `recommended_action="caution"`, `decision_source="policy_fallback"` (unchanged).
5. **Experimental ML active (`is_experimental_ml == True`)**:
   - Original `ml_risk_score` from `model.predict_proba()` and reconciled Saabas `ml_explanation` are computed and returned **unmodified**.
   - Computes `advisory_band` from original score against configured thresholds:
     - `ml_risk_score >= high_risk_threshold` (`0.80`) → `high_risk_band`
     - `ml_risk_score >= low_risk_threshold` (`0.35`) → `uncertain_band`
     - `ml_risk_score < low_risk_threshold` (`0.35`) → `low_risk_band`
   - Appends `model_caveat` evidence item `experimental_ml_advisory_signal` with `value: round(ml_risk_score, 4)`.
   - Forces:
     - `verdict = "uncertain"`
     - `recommended_action = "caution"`
     - `decision_source = "policy_fallback"`
   - Sets non-duplicated `[EXPERIMENTAL / NOT PRODUCTION-READY]` summary and `EXPERIMENTAL / NOT PRODUCTION-READY:` safety disclaimer.
6. **Future approved production ML (`production_ready == True`)** → existing threshold logic (`ml_model` / `ml_plus_reputation`) unchanged.

No domain exceptions were hardcoded, no ML scores were modified, and no promotion gates in `backend/app/model_lifecycle.py` were weakened.

---

## 3. Backend Test Results

Command: `.\venv\Scripts\python.exe -m pytest -v`

```text
======================= 81 passed, 1 warning in 11.97s ========================
```

Warning: pre-existing `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.`

Key Phase 3 tests verified PASSED:
- `tests/test_experimental_inference.py::test_experimental_loader_rejects_synthetic_non_allowlisted_and_tampered PASSED`
- `tests/test_experimental_inference.py::test_advisory_policy_for_legit_docs_bare_https_suspicious_and_overrides PASSED`
- `tests/test_experimental_inference.py::test_threat_intel_overrides_allowlist_and_experimental_ml PASSED`
- `tests/test_decision_architecture.py::test_decision_precedence_conflicts_and_low_ml_disclaimer PASSED`
- `tests/test_explain.py::test_saabas_contributions_reconcile_exactly_on_real_rf_experiment PASSED`
- `tests/test_model_lifecycle.py` — all 6 tests PASSED
- `tests/test_security_hardening.py` — all 9 tests PASSED

---

## 4. Frontend Test & Build Results

Command: `npm --prefix frontend test`

```text
# tests 2
# pass 2
# fail 0
# cancelled 0
# skipped 0
# duration_ms 3311.4572
```

Command: `npm --prefix frontend run build`

```text
✓ built in 3.95s
```

---

## 5. Extension Test Results

Command: `node --test extension\tests\*.test.mjs`

```text
# tests 28
# pass 28
# fail 0
# cancelled 0
# skipped 0
# duration_ms 132.5311
```

---

## 6. Total Tests Passed / Failed

| Suite | Passed | Failed | Skipped | Cancelled |
| --- | ---: | ---: | ---: | ---: |
| Backend (`pytest`) | `81` | `0` | `0` | `0` |
| Frontend (`node --test`) | `2` | `0` | `0` | `0` |
| Extension (`node --test`) | `28` | `0` | `0` | `0` |
| **Total** | **`111`** | **`0`** | **`0`** | **`0`** |

---

## 7. Real API Inference Results (`POST /api/v1/scan`, `exp_a_full_18`)

Exact JSON lines captured from live `TestClient` execution against real `models/experiments/exp_a_full_18/random_forest.joblib`:

```json
{"url": "https://docs.python.org/3/library/urllib.parse.html", "verdict": "uncertain", "recommended_action": "caution", "decision_source": "policy_fallback", "is_verified_threat_intel": false, "ml_risk_score": 1.0, "production_ready": false, "is_experimental": true, "recon_err": 4.440892098500626e-16, "evidence_codes": ["reputation_not_configured", "experimental_model_active", "experimental_ml_advisory_signal"]}
{"url": "https://www.wikipedia.org/", "verdict": "uncertain", "recommended_action": "caution", "decision_source": "policy_fallback", "is_verified_threat_intel": false, "ml_risk_score": 0.006888121532489291, "production_ready": false, "is_experimental": true, "recon_err": 2.688821387764051e-16, "evidence_codes": ["reputation_not_configured", "experimental_model_active", "experimental_ml_advisory_signal"]}
{"url": "http://192.0.2.1/paypal/login?verify=1", "verdict": "uncertain", "recommended_action": "caution", "decision_source": "policy_fallback", "is_verified_threat_intel": false, "ml_risk_score": 1.0, "production_ready": false, "is_experimental": true, "recon_err": 2.220446049250313e-16, "evidence_codes": ["ip_literal_host", "suspicious_keywords", "non_public_ip_host", "reputation_not_configured", "experimental_model_active", "experimental_ml_advisory_signal"]}
```

---

## 8. Threat-Intelligence, Blocklist & Allowlist Precedence Results

Exact JSON lines captured from live `TestClient` execution:

```json
{"url": "https://blocked.example/path", "verdict": "high_risk", "recommended_action": "block", "decision_source": "blocklist_override", "is_verified_threat_intel": false, "ml_risk_score": 0.9967564102564103, "production_ready": false, "is_experimental": true, "recon_err": 1.1102230246251565e-16, "evidence_codes": ["reputation_not_configured", "experimental_model_active", "blocklist_match"]}
{"url": "https://malicious-ti.example/login", "verdict": "high_risk", "recommended_action": "block", "decision_source": "threat_intelligence", "is_verified_threat_intel": true, "ml_risk_score": 0.9966666666666667, "production_ready": false, "is_experimental": true, "recon_err": 3.3306690738754696e-16, "evidence_codes": ["suspicious_keywords", "threat_intel_malicious", "experimental_model_active", "allowlist_overridden_by_threat_intel"]}
```

Verified allowlist behavior inside `tests/test_experimental_inference.py::test_advisory_policy_for_legit_docs_bare_https_suspicious_and_overrides`:
- Adding `docs.python.org` to `allowlist` (without malicious threat intel) returned `verdict="low_risk"`, `decision_source="allowlist_override"`, `recommended_action="allow"`, `ml_assessment.production_ready=False`.
- Adding `www.wikipedia.org` to `allowlist` WITH confirmed malicious threat intel (`SOCIAL_ENGINEERING`) returned `verdict="high_risk"`, `recommended_action="block"`, `decision_source="threat_intelligence"`, `is_verified_threat_intel=True`, and `allowlist_overridden_by_threat_intel`.

---

## 9. Confirmation: Experimental ML Always Produces `uncertain` / `caution` Without Authoritative Override

Confirmed across all tested URLs and bands (`high_risk_band`, `low_risk_band`, suspicious lexical pattern):
- `https://docs.python.org/3/library/urllib.parse.html` (`1.0`) → `uncertain` / `caution` / `policy_fallback`
- `https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API` (`>= 0.80`) → `uncertain` / `caution` / `policy_fallback`
- `https://stackoverflow.com/questions/tagged/python?tab=Votes` (`>= 0.80`) → `uncertain` / `caution` / `policy_fallback`
- `https://example.org/about` (`>= 0.80`) → `uncertain` / `caution` / `policy_fallback`
- `https://example.org/docs/guide?page=2&lang=en` (`>= 0.80`) → `uncertain` / `caution` / `policy_fallback`
- `https://www.wikipedia.org/` (`0.0069`) → `uncertain` / `caution` / `policy_fallback` (never silently allowed)
- `http://192.0.2.1/paypal/login?verify=1` (`1.0`) → `uncertain` / `caution` / `policy_fallback`

---

## 10. Confirmation: `ml_risk_score` and Feature Contributions Remain Unchanged

Confirmed directly via live API JSON and `tests/test_experimental_inference.py`:
- Raw `ml_risk_score` values match `predict_proba()` identically (`1.0` on `docs.python.org` and `http://192.0.2.1/paypal/login?verify=1`; `0.006888121532489291` on `https://www.wikipedia.org/`).
- Exact Saabas tree-path decomposition (`ml_explanation`) remains intact with IEEE-754 double-precision reconciliation errors (`1.11e-16` to `4.44e-16`, strictly `<= 1e-6`).

---

## 11. Confirmation: `production_ready=false` and `isMlVerified=false`

- Backend: every experimental response returns `ml_assessment.production_ready = false` and `ml_assessment.is_experimental = true`.
- Extension (`extension/shared/verdict.js`): `isMlVerified = Boolean(mlReady && mlProductionReady)` evaluates to `false` whenever `production_ready` is not `true` (verified by unit tests in `extension/tests/verdict.test.mjs`).

---

## 12. Extension Package Size & SHA-256

Command: `.\venv\Scripts\python.exe scripts\package_extension.py` (verified identical across two consecutive runs: `REPRODUCIBLE_ZIP=OK`)

```json
{
  "archive_path": "C:\\Users\\Ebinazer R\\Pictures\\CEHPOINT-PHISHING-DETECTION\\dist\\cehpoint-chromium-extension.zip",
  "size_bytes": 42599,
  "sha256": "8427dcc84b476127b2ff464dbc7afe85b50baca5d1935f2162a460a6d35f237d",
  "file_count": 19,
  "files": [
    "RELEASE_MANIFEST.txt",
    "background.js",
    "content.js",
    "docs/extension_manual_test_checklist.md",
    "docs/extension_setup.md",
    "icons/icon-128.png",
    "icons/icon-16.png",
    "icons/icon-48.png",
    "manifest.json",
    "options.html",
    "options.js",
    "popup.html",
    "popup.js",
    "shared/config.js",
    "shared/navigation.js",
    "shared/verdict.js",
    "styles.css",
    "warning.html",
    "warning.js"
  ]
}
```

---

## 13. Remaining Limitations

1. **Underlying experimental model bias persists:** Option 1 prevents false definitive phishing alarms and silent unsafe allows, but `exp_a_full_18` still exhibits PhiUSIIL bare-HTTPS-homepage shortcut bias (e.g., raw score `1.0` on documentation URLs and `33.91%` FN rate on PhiUSIIL HTTPS root-only phishing URLs).
2. **User friction under pure advisory mode:** Without a configured threat-intelligence provider or allowlist rule, every link click in experimental mode surfaces an amber **Advisory** caution interstitial (explicit user bypass supported).
3. **No threat-intelligence provider configured by default** (`reputation.status = "not_configured"`).
4. **Manual Chrome visual re-verification** of the rebuilt `dist/cehpoint-chromium-extension.zip` advisory UI and **live Docker Compose runtime verification** remain pending.
