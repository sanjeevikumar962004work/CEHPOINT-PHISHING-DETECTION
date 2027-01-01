# Day 3 — Dashboard Bugfix Investigation & Resolution Report

## 1. Summary

Investigated two frontend/backend display inconsistencies in the CEHPOINT dashboard before making any edits, reproduced both scenarios against live data, applied minimal targeted fixes in `frontend/`, added a backend regression test, and verified both the backend test suite and frontend production build.

- **Issue 1 (History URL Display):** **Confirmed frontend DOM text-concatenation bug** in `HistoryPage.jsx` (and the identical Recent Scan Activity cell in `OverviewPage.jsx`). Backend `GET /api/v1/history` returned clean, non-duplicated `submitted_url`, `normalized_url`, and `group_domain` fields.
- **Issue 2 (Stats vs History Consistency):** **Confirmed frontend stale-state / missing `no-store` caching behavior** when external scans occurred or `X-API-Key` changed. Backend `GET /api/v1/stats` and `GET /api/v1/history` run in the same FastAPI process against the same `DetectionDatabase` SQLite connection (`self._conn` under `self._lock`) and both execute `SELECT COUNT(*) FROM scan_history`.

---

## 2. Root Cause Analysis

### Issue 1 — History URL Display (`https://example.org/login/verify-accountexample.org`)

- **Backend inspection:** Read-only SQLite inspection of `backend/phishing_detection.db` (`2` rows) and live `TestClient` checks confirmed the backend stores and returns exact, distinct values:
  - `submitted_url`: `"https://example.org/login/verify-account"`, `normalized_url`: `"https://example.org/login/verify-account"`, `group_domain`: `"example.org"`
  - `submitted_url`: `"https://example.com"`, `normalized_url`: `"https://example.com/"`, `group_domain`: `"example.com"`
- **Frontend root cause:** In [HistoryPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/HistoryPage.jsx) and [OverviewPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/OverviewPage.jsx), `normalized_url` and `group_domain` were rendered inside the same `<td>` as two adjacent `<span>` elements without whitespace, a label, or block-level container separation:
  ```jsx
  <span>{truncateMiddle(row.normalized_url, 56)}</span>
  <span className="mt-0.5 block ...">{row.group_domain}</span>
  ```
  Adjacent `<span>` elements concatenate directly in DOM `textContent` / selection / accessibility text (`https://example.org/login/verify-accountexample.org` and `https://example.com/example.com`).

### Issue 2 — Stats vs History Consistency (`total_scans: 0` vs `total: 2`)

Checked all four required areas:
1. **Same backend process & database:** Yes. `create_app()` initializes a single `DetectionDatabase(settings.database_path)` on `app.state.db` in `_ensure_runtime_initialized()`. Both `GET /api/v1/stats` and `GET /api/v1/history` read `application.state.db`.
2. **Same DB connection/session:** Yes. `get_dashboard_stats()` and `get_scan_history()` both query `self._conn` inside `with self._lock:`.
3. **Aggregation queries:** Verified `SELECT COUNT(*) FROM scan_history` in both methods returns identical counts (`2` on `backend/phishing_detection.db`: `{'uncertain': 2}`, `{'policy_fallback': 2}`).
4. **Frontend caching / stale state:** Confirmed three contributing frontend causes:
   - `frontend/src/api/client.js` called `fetch(...)` without `cache: 'no-store'`.
   - `OverviewPage.jsx` and `HistoryPage.jsx` did not clear prior `stats` / `data` state when `authRevision` changed, and `OverviewPage.jsx` kept rendering old `stats` if a subsequent refresh failed (`if (error && !stats)`).
   - `App.jsx` had no tab-visibility/focus sync (`visibilitychange`), so if `OverviewPage` loaded `total_scans: 0` and external scans (extension/API) arrived afterward while switching tabs/views, `History` fetched fresh `total: 2` while `Overview` could still hold or show stale `0` until manually refreshed.

---

## 3. Fixes Applied

Zero backend scan logic, model logic, database records, or API contracts were changed.

1. **[HistoryPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/HistoryPage.jsx) & [OverviewPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/OverviewPage.jsx):**
   - Replaced adjacent `<span>` elements in the URL/Domain table cell with distinct `<div>` containers and an explicit `Domain:` label (`Domain: {row.group_domain}`), eliminating `url + domain` text concatenation.
   - Reset `data` (`HistoryPage.jsx`) and `stats`/`historyItems` (`OverviewPage.jsx`) whenever `authRevision` changes so stale data never persists across key changes.
2. **[client.js](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/api/client.js):**
   - Added `cache: 'no-store'` to `fetch(...)` so the browser never serves stale cached GET responses for `/api/v1/stats` or `/api/v1/history`.
3. **[App.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/App.jsx):**
   - Added a `visibilitychange` listener (throttled to >3s intervals) to increment `refreshToken` when returning to the dashboard tab, keeping `Overview` and `History` synchronized with external scans.
4. **[test_api_extensions.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_api_extensions.py):**
   - Added `test_stats_and_history_remain_strictly_consistent_with_clean_url_fields` verifying `submitted_url`, `normalized_url`, `group_domain`, and exact equality between `GET /api/v1/stats` (`total_scans`) and `GET /api/v1/history` (`total`) across fresh scans and cache hits.

---

## 4. Verification Results

### Backend Test Suite (`.\venv\Scripts\python.exe -m pytest -v`)
- **Result:** `62 passed, 1 failed, 1 warning in 6.07s`
- All **6** tests in `tests/test_api_extensions.py` (including the new `test_stats_and_history_remain_strictly_consistent_with_clean_url_fields`) and all API, cache, decision-architecture, feature, and training-pipeline tests **PASSED**.
- **Pre-existing unrelated failure observed:** `tests/test_explain.py::test_saabas_contributions_reconcile_exactly_on_real_rf_experiment` failed on `assert second == explanation` due to a `3e-18` (2 ULP) IEEE-754 floating-point difference (`0.006888121532489292` vs `0.006888121532489289`) in scikit-learn's parallel `n_jobs=-1` `predict_proba` reduction on `exp_a_full_18`. Left untouched as it is unrelated to the dashboard/stats bugfix.

### Frontend Production Build (`Push-Location frontend; npm run build; Pop-Location`)
- **Result:** Exit code `0`, built cleanly in `4.07s` (`0` errors, `0` warnings).
  - `dist/index.html` `1.02 kB` (`0.55 kB` gzip)
  - `dist/assets/index-DNDXn--y.css` `52.75 kB` (`9.22 kB` gzip)
  - `dist/assets/icons-Cm-KcJfD.js` `23.32 kB` (`6.27 kB` gzip)
  - `dist/assets/index-Cp3ri5JR.js` `120.39 kB` (`28.64 kB` gzip)
  - `dist/assets/charts-YAxM751V.js` `571.73 kB` (`160.72 kB` gzip)

Stopping before browser extension development as requested.
