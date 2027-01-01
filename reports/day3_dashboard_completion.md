# Day 3 – Step 2: React + Vite Admin Dashboard Completion Report

## 1. Summary

Built the CEHPOINT cybersecurity SaaS admin dashboard in `frontend/` using **React 18**, **Vite 6**, **Tailwind CSS v4**, **Recharts 2.15**, and **Lucide React**. All views connect exclusively to the live FastAPI backend endpoints with zero mock data, zero hardcoded statistics, zero decorative fake charts, and zero modifications to backend files or `extension/`.

- **Production build:** `vite build` succeeded cleanly in `4.74s` with zero errors and zero warnings.
- **Dependencies:** Installed strictly inside `frontend/` (`0 vulnerabilities`).
- **Live API + Vite proxy verification:** All tested backend routes, auth checks (`401` missing/wrong key), error shapes (string & validation-array `422`), cache hits, blocklist override/delete, feedback triage without auto-allowlisting, and direct CORS preflight passed against live `uvicorn` (`127.0.0.1:8000`) and Vite (`127.0.0.1:5173`).
- **Interactive browser verification status:** **Not executed (blocked)** — Chrome remote debugging was not active in this environment (`ENOENT: ...\Google\Chrome\User Data\DevToolsActivePort`). See Section 6.

---

## 2. Files Created & Changed

All application changes live strictly under `frontend/` (zero backend files, datasets, models, or `extension/` files were modified):

### Project Configuration (`frontend/`)
- [package.json](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/package.json) & `package-lock.json`
- [vite.config.js](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/vite.config.js) — Dev proxy (`/api` and `/health` → `http://127.0.0.1:8000`) and Rollup chunk splitting (`charts`, `icons`).
- [index.html](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/index.html)
- [.env.example](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/.env.example) — `VITE_API_BASE_URL=` only (zero secrets).

### Core API, State & Styling (`frontend/src/`)
- [index.css](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/index.css) — Tailwind v4 dark navy/obsidian SOC theme tokens (`#070B14` canvas, `#0B1120` panels, `#0F172A` surfaces, restrained emerald/amber/red semantics, `tabular-nums`, keyboard focus outlines, smooth transitions).
- [main.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/main.jsx) & [App.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/App.jsx)
- [api/client.js](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/api/client.js) — Fetch wrapper with `AbortController` timeout, memory-only `X-API-Key` header injection on admin routes, and unified parser for both string and Pydantic array `detail` error responses.
- [context/AuthContext.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/context/AuthContext.jsx) — Stores admin API key strictly in React memory (`useState`). Never persists to `localStorage`, `sessionStorage`, cookies, or Vite env vars.
- [utils/format.js](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/utils/format.js) — Semantic dictionaries, timestamps, percentages, hash truncation, and URL truncation.

### Reusable Components (`frontend/src/components/`)
- [Sidebar.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/Sidebar.jsx) — Collapsible desktop rail + responsive mobile slide-over drawer + live pending-feedback badge.
- [Topbar.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/Topbar.jsx) — Live `API Connected` / `API Unreachable` pill, `Model Unavailable` / `Model Ready` pill, `Auth Key` button, and manual refresh trigger.
- [StatusBanner.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/StatusBanner.jsx) — Honest amber warning banner when `model_status === "model_unavailable"`, local dev unprotected warning when `admin_auth_enabled === false`, and auth prompt when enabled without an active key.
- [ScanDrawer.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/ScanDrawer.jsx) — Slide-over inspection drawer fetching `GET /api/v1/history/{scan_id}` (or showing live scan payloads) with copyable URL, verdict, recommended action, decision source, reputation status, ML assessment, thresholds, cache metadata, structured evidence, Saabas contributions (when present), and safety disclaimer.
- [AuthModal.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/AuthModal.jsx) — In-memory `X-API-Key` input with reveal toggle, clear-from-memory button, and explicit security notice.
- [ConfirmDialog.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/ConfirmDialog.jsx) — Accessible delete confirmation dialog (`role="dialog"`, `aria-modal`, `Escape` key handler, focus management).
- [MetricCard.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/MetricCard.jsx), [VerdictBadge.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/VerdictBadge.jsx), [StateViews.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/StateViews.jsx) (skeleton loaders, empty states, actionable error states), [Toast.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/Toast.jsx).

### Pages (`frontend/src/pages/`)
- [OverviewPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/OverviewPage.jsx) — `GET /api/v1/stats` KPI cards (Total, High Risk, Uncertain, Low Risk, Cache Hit Rate, Pending Feedback), Recharts Verdict Distribution donut, Decision Source horizontal bar chart, Client Source telemetry bars, Cache/Feedback breakdown, and Recent Scan Activity table (clicking any row opens `ScanDrawer`).
- [ScannerPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/ScannerPage.jsx) — Live `POST /api/v1/scan` tester (`client_source: "admin_console"`) showing verdict, cache hit badge, explanation summary, safety disclaimer, and full inspection drawer trigger.
- [HistoryPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/HistoryPage.jsx) — `GET /api/v1/history` with server-side pagination, `verdict` and `decision_source` filters, clearly labeled client-side filter for the loaded page, and `ScanDrawer` inspection via `GET /api/v1/history/{scan_id}`.
- [ListsPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/ListsPage.jsx) — Blocklist & Allowlist tabs (`GET`/`POST`/`DELETE /api/v1/lists/{list_kind}`), inline error handling, cache-invalidation toast notices, and `ConfirmDialog` before deletion.
- [FeedbackPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/FeedbackPage.jsx) — `GET /api/v1/feedback` with status filter tabs and pagination, triage modal (`PATCH /api/v1/feedback/{feedback_id}`), linked scan drawer inspection, and explicit non-auto-allowlist warnings.
- [ModelPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/ModelPage.jsx) — `GET /api/v1/model/status` + `GET /api/v1/model/metrics` showing live loader status, `benchmark_only: true`, `production_ready: false`, prominent red shortcut-bias caveat, cross-experiment Recharts bar chart (`exp_a_full_18`, `exp_b_no_https_17`, `exp_c_no_shortcuts_15`), baseline comparison chart, 2×2 confusion matrix (`TN`/`FP`/`FN`/`TP`), top-10 global feature importance chart, and artifact metadata.

---

## 3. Security Verification (Static Source Scan)

Ran PowerShell `Select-String` across `frontend/src/**/*.{js,jsx}` and `frontend/src/*.jsx` for `localStorage|sessionStorage|dangerouslySetInnerHTML|innerHTML` and test secrets:
- **0** calls to `localStorage` or `sessionStorage` (appears only in explanatory comments and the UI memory-only security notice in `AuthModal.jsx`).
- **0** occurrences of `dangerouslySetInnerHTML` or `innerHTML`.
- **0** hardcoded admin API keys or secrets in source or `.env.example`.

---

## 4. Live API, Auth, Vite Proxy & CORS Verification Evidence

Started an isolated verification backend (`CEHPOINT_DB_PATH=<scratch>/dashboard_verify.db`, ephemeral `CEHPOINT_ADMIN_API_KEY`) and Vite dev server (`http://127.0.0.1:5173`), then executed end-to-end HTTP checks through the Vite dev proxy and direct backend CORS preflight:

```text
PASS /health via Vite proxy: {'status': 'ok', 'version': '0.1.0', 'model_status': 'model_unavailable', 'admin_auth_enabled': True}
PASS /api/v1/model/status via proxy: model_unavailable thresholds: 0.35 0.8
PASS /api/v1/model/metrics via proxy: ['exp_a_full_18', 'exp_b_no_https_17', 'exp_c_no_shortcuts_15']
PASS missing key -> 401: {'detail': 'Invalid or missing X-API-Key header.'}
PASS wrong key -> 401: {'detail': 'Invalid or missing X-API-Key header.'}
PASS empty stats: 0 {'hits': 0, 'misses': 0, 'hit_rate': None}
PASS string 422 detail: URL must include an explicit http:// or https:// scheme.
PASS array 422 detail: ['body', 'url'] String should have at least 1 character
PASS live scan + cache hit: 445ab55f-4864-4e35-b3cc-b69f87d87919 cached_repeat: True
PASS blocklist POST -> scan override -> DELETE 204
PASS history filter & detail: 1 High risk (blocklist override): matched domain 'evil-verify.example' (Verification test).
PASS feedback POST -> GET -> PATCH; allowlist remains []
PASS populated stats: 3 {'high_risk': 1, 'uncertain': 2} {'hits': 1, 'misses': 2, 'hit_rate': 0.3333} {'total': 1, 'pending': 0, 'by_status': {'confirmed_false_positive': 1}}
PASS direct CORS preflight: 200 http://127.0.0.1:5173 GET, POST, PATCH, DELETE Accept, Accept-Language, Content-Language, Content-Type, X-API-Key
PASS Vite index.html served: 200 bytes= 1021
```

Error parser check (`parseApiErrorDetail` logic tested via Node against both shapes):
```text
STR: URL must include an explicit http:// or https:// scheme.
ARR: url: String should have at least 1 character
```

Temporary servers were stopped and the scratch SQLite database was deleted after verification (`backend/phishing_detection.db` remains absent).

---

## 5. Production Build Output

Command: `Push-Location frontend; npm run build; Pop-Location` (exit code `0`)

```text
> cehpoint-admin-dashboard@1.0.0 build
> vite build

vite v6.4.6 building for production...
transforming...
✓ 2023 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   1.02 kB │ gzip:   0.54 kB
dist/assets/index-ilzMp2C6.css   54.28 kB │ gzip:   9.32 kB
dist/assets/icons-Cm-KcJfD.js    23.32 kB │ gzip:   6.27 kB
dist/assets/index-Bta7uUpX.js   113.09 kB │ gzip:  26.45 kB
dist/assets/charts-CHEmV5xw.js  560.11 kB │ gzip: 158.44 kB
✓ built in 4.74s
```

No TypeScript/bundler errors and no chunk warnings.

---

## 6. How to Run Locally

```powershell
# Terminal 1: FastAPI backend (set a key to enforce admin auth)
$env:CEHPOINT_ADMIN_API_KEY = "replace-with-your-local-dev-key"
.\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Vite React admin dashboard
cd frontend
npm run dev
# Open http://127.0.0.1:5173/ and click "Auth Key" to enter the key in memory
```

---

## 7. Remaining Limitations

1. **Interactive Chrome visual audit not run:** The `browser` subagent could not attach because Chrome remote debugging (`C:\Users\Ebinazer R\AppData\Local\Google\Chrome\User Data\DevToolsActivePort`) was unavailable. Live visual inspection (layout spacing, Recharts hover tooltips, drawer animations, mobile viewport overflow) should be checked in your local browser using the commands above, or after enabling `chrome://inspect/#remote-debugging`.
2. **No backend full-text search parameter:** `GET /api/v1/history` supports `verdict`, `decision_source`, `limit`, and `offset` only. The History page's text input explicitly filters the currently loaded page client-side and discloses that scope.
3. **Runtime ML model remains unavailable:** The dashboard faithfully displays `model_unavailable`, `benchmark_only: true`, `production_ready: false`, and the full shortcut-bias warning without fabricating live predictions.
4. **No automated frontend unit tests (Vitest/RTL):** Not installed to keep dependencies minimal for this step.
5. **Recharts `2.15.4` npm deprecation notice:** `npm install` printed an upstream notice recommending Recharts v3 for future upgrades; installed version has zero vulnerabilities and builds cleanly with React 18.3.1.
6. **Browser extension not started:** `extension/` remains untouched pending approval for Day 3 – Step 3.
