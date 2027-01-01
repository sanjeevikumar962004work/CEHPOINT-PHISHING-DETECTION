# CEHPOINT — Phase 3 Final Corrections Report

**Date:** 2027-01-01  
**Scope:** Strictly the four findings from `reports/phase3_readonly_verification.md`. No unrelated features added, no existing reports overwritten, no promotion gates weakened, and `production_ready` remains `false`.

---

## 1. Corrections Implemented & Files Changed

1. **Full-Precision Score Preserved in Evidence (`backend/app/decision.py:516`)**
   - Changed `"value": round(ml_risk_score, 4)` to `"value": ml_risk_score` so `experimental_ml_advisory_signal.value` preserves the exact IEEE-754 float64 score from `model.predict_proba()`.
   - Readable prose formatting (`detail` at `:.4f`, `safety_disclaimer` / `explanation_summary` at `:.2f`) remains unchanged.
2. **Uncertain-Band Regression Coverage (`tests/test_experimental_inference.py`)**
   - Updated exact-equality assertions (`adv[0]["value"] == body["ml_assessment"]["ml_risk_score"]`) on both documentation URLs (`high_risk_band`) and bare HTTPS `https://www.wikipedia.org/` (`low_risk_band`, non-round score `0.006888121532489291`).
   - Added `@pytest.mark.parametrize("score", [0.35, 0.55123456789, 0.799999])` test `test_experimental_uncertain_band_preserves_exact_score` using deterministic `_FixedProbaModel` verifying `verdict="uncertain"`, `recommended_action="caution"`, `decision_source="policy_fallback"`, exact unrounded `value == score`, `uncertain_band` in `detail`, `production_ready=False`, and `is_experimental=True`.
3. **Extension Defense-in-Depth (`extension/shared/verdict.js`, `extension/tests/verdict.test.mjs`)**
   - Moved authoritative overrides (`verified_threat_intel`, `blocklist_override`, `allowlist_override`) strictly before experimental ML handling in `classifyVerdictPolicy()`.
   - Added an explicit `if (isExperimentalMl)` guard right after `allowlist_override` that forces `code: 'uncertain'`, `interstitial: 'caution'`, `badgeText: 'ADVISORY · EXPERIMENTAL ML'`, `isMlVerified: false`, and `allowsFalsePositiveOption: false` even if an upstream backend response erroneously returns `high_risk` or `low_risk` with `ml_model`.
   - `model_unavailable` (`ml_assessment.available === false`) keeps `isExperimentalMl === false` and is unaffected.
   - Added unit assertions in `extension/tests/verdict.test.mjs` covering all 5 required cases:
     - (a) Experimental + `low_risk` + `0.04` → `uncertain` / `caution` (`isMlVerified: false`)
     - (b) Experimental + `high_risk` + `0.99` + `ml_model` → `uncertain` / `caution` (`isMlVerified: false`)
     - (c) Experimental + `threat_intelligence` (malicious) → `verified_threat_intel` / `block` (`allowBypass: false`, `isMlVerified: false`)
     - (d) Experimental + `blocklist_override` → `blocklist_override` / `block` (`allowBypass: false`, `isMlVerified: false`)
     - (e) Experimental + `allowlist_override` → `allowlist_override` / `allow` (`isMlVerified: false`)
4. **Focused Frontend Test (`frontend/tests/experimentalLabels.test.mjs`)**
   - Added using the existing `vite.ssrLoadModule()` + `react-dom/server` `renderToStaticMarkup` + `node --test` setup (zero new dependencies/frameworks).
   - Verifies `Topbar` renders `"Experimental ML"` (and **not** `"Model Ready"`) for `experimental_ready`, `"Model Unavailable"` for `model_unavailable`, and `"Model Ready"` only for approved `production_ready: true`.
   - **Limitation documented:** Interactive stateful pages (`ScannerPage.jsx`, `ScanDrawer.jsx`, `ModelPage.jsx`) use React hooks/`AuthContext`/fetch effects that are not rendered via bare `renderToStaticMarkup` without adding a DOM/component test library; no new testing framework was introduced per requirements.

---

## 2. Test & Build Totals (Executed)

| Suite | Command | Result |
| --- | --- | --- |
| Backend (`pytest`) | `.\venv\Scripts\python.exe -m pytest -v` | **84 passed, 0 failed, 0 skipped, 1 warning in 12.06s** (`StarletteDeprecationWarning` from `httpx` vs `httpx2`) |
| Frontend tests | `npm --prefix frontend test` | **3 passed, 0 failed, 0 skipped, 0 cancelled** (`3285.3243` ms) |
| Frontend production build | `npm --prefix frontend run build` | **Built cleanly in `3.95s`** (`0` errors) |
| Extension tests | `node --test extension\tests\*.test.mjs` | **28 passed, 0 failed, 0 skipped, 0 cancelled** (`136.243` ms) |
| **Total automated tests** | — | **115 passed, 0 failed, 0 skipped** |

---

## 3. Live API Verification — High, Medium, Low Scores & Overrides

Verified via live `TestClient` execution against `exp_a_full_18` (and deterministic `_FixedProba(0.55123456789)` for `uncertain_band`):

```json
{"url": "https://docs.python.org/3/library/urllib.parse.html", "verdict": "uncertain", "recommended_action": "caution", "decision_source": "policy_fallback", "ml_risk_score": 1.0, "advisory_value": 1.0, "exact_equal": true, "production_ready": false, "is_experimental": true, "is_verified_threat_intel": false}
{"url": "https://www.wikipedia.org/", "verdict": "uncertain", "recommended_action": "caution", "decision_source": "policy_fallback", "ml_risk_score": 0.006888121532489291, "advisory_value": 0.006888121532489291, "exact_equal": true, "production_ready": false, "is_experimental": true, "is_verified_threat_intel": false}
{"url": "https://allowed.example/docs", "verdict": "low_risk", "recommended_action": "allow", "decision_source": "allowlist_override", "ml_risk_score": 1.0, "advisory_value": null, "exact_equal": null, "production_ready": false, "is_experimental": true, "is_verified_threat_intel": false}
{"url": "https://blocked.example/path", "verdict": "high_risk", "recommended_action": "block", "decision_source": "blocklist_override", "ml_risk_score": 0.9967564102564103, "advisory_value": null, "exact_equal": null, "production_ready": false, "is_experimental": true, "is_verified_threat_intel": false}
{"url": "https://malicious-ti.example/login", "verdict": "high_risk", "recommended_action": "block", "decision_source": "threat_intelligence", "ml_risk_score": 0.9966666666666667, "advisory_value": null, "exact_equal": null, "production_ready": false, "is_experimental": true, "is_verified_threat_intel": true}
{"case": "deterministic_uncertain_band", "verdict": "uncertain", "recommended_action": "caution", "decision_source": "policy_fallback", "ml_risk_score": 0.55123456789, "advisory_value": 0.55123456789, "exact_equal": true, "band_in_detail": true, "production_ready": false}
```

Confirmed:
- High (`1.0`), medium (`0.55123456789`), and low (`0.006888121532489291`) experimental scores all preserve exact unrounded precision in `experimental_ml_advisory_signal.value` (`exact_equal: true`) and return `uncertain` / `caution` / `policy_fallback`.
- Authoritative overrides (`allowlist_override`, `blocklist_override`, and confirmed malicious `threat_intelligence` overriding an existing allowlist rule) retain exact precedence.
- `production_ready=false` and `isMlVerified=false` hold across backend and extension.

---

## 4. Reproducible Extension ZIP Verification

Rebuilt twice via `scripts/package_extension.py` and independently hashed with `hashlib.sha256` (`REPRODUCIBLE_ZIP=OK`):

- **Path:** `dist/cehpoint-chromium-extension.zip`
- **Size:** `42,714` bytes (`19` files)
- **SHA-256:** `6b75d488f257b3a8890518514f8cc0c45fde9d913c6bf074e4ce939d4ff2f74a`

---

## 5. Remaining Limitations

1. **Interactive frontend component tests:** `Topbar` is covered via SSR `node --test`, while stateful components (`ScannerPage.jsx`, `ScanDrawer.jsx`, `ModelPage.jsx`) are not yet tested interactively without introducing a browser/DOM test framework.
2. **Underlying experimental model bias:** `exp_a_full_18` still retains PhiUSIIL bare-HTTPS-homepage shortcut bias; advisory gating prevents false definitive alarms and silent allows without curing the underlying model.
3. **Unverified environments (NOT CLAIMED):** Manual visual re-verification of the rebuilt extension ZIP in Chrome and live Docker Compose runtime tests remain **NOT RUN**.
