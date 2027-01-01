# Day 3 Integration Audit (Read-Only)

**Audit date:** 2026-12-31  
**Scope:** Strictly read-only inspection of the FastAPI backend (`backend/app/*`), `frontend/`, and `extension/` ahead of building the Chromium Manifest V3 extension and React + Vite admin dashboard.  
**Changes made:** None (only this report was created; zero existing files modified, zero dependencies installed, zero UI or fake API responses created).

---

## 1. Existing API Endpoint Table (Verified from [main.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/main.py))

| Method | Path | Request / Query | Response Model | Status Codes | Notes |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/health` | *(none)* | `HealthResponse` | `200` | Returns `status`, `version` (`0.1.0`), `model_status` (`"model_unavailable"` or `"ready"`). |
| `GET` | `/api/v1/model/status` | *(none)* | `ModelStatusResponse` | `200` | Reports loader availability, rejection reason, `model_id`, `model_sha256`, `production_ready`, and active thresholds. Does **not** expose evaluation metrics. |
| `POST` | `/api/v1/scan` | Body: `ScanRequest` | `ScanVerdictResponse` | `200`, `422`, `429` | Validates/normalizes URL, checks cache, evaluates blocklist → threat intel → allowlist → guarded ML + Saabas explanation, persists to SQLite `scan_history`. Rate-limited. |
| `GET` | `/api/v1/history` | Query: `limit` (`1..200`, default `50`), `offset` (`>= 0`, default `0`), optional `verdict`, optional `decision_source` | `ScanHistoryResponse` | `200`, `422` | Paginated scan history ordered newest first. |
| `GET` | `/api/v1/lists/{list_kind}` | Path: `allowlist` \| `blocklist` | `list[ListEntryResponse]` | `200`, `422` | Lists all entries ordered newest first. |
| `POST` | `/api/v1/lists/{list_kind}` | Path: `allowlist` \| `blocklist`; Body: `ListEntryCreate` | `ListEntryResponse` | `201`, `422` | Normalizes entry, upserts on `(list_kind, match_type, entry_value)`, and atomically invalidates matching `scan_cache` entries. |
| `DELETE` | `/api/v1/lists/{list_kind}/{entry_id}` | Path: `list_kind`, `entry_id` | *(empty body)* | `204`, `404`, `422` | Deletes entry and atomically invalidates matching `scan_cache` entries. |

---

## 2. Exact Request & Response Examples (Derived from [schemas.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/schemas.py))

### `GET /health`
```json
{
  "status": "ok",
  "version": "0.1.0",
  "model_status": "model_unavailable"
}
```

### `GET /api/v1/model/status`
```json
{
  "available": false,
  "status": "model_unavailable",
  "reason": "Trained model file not found: ...\\models\\random_forest.joblib",
  "model_id": null,
  "model_sha256": null,
  "production_ready": null,
  "high_risk_threshold": 0.8,
  "low_risk_threshold": 0.35
}
```

### `POST /api/v1/scan`
**Request (`ScanRequest`):**
```json
{
  "url": "https://docs.python.org/3/library/urllib.parse.html",
  "client_source": "extension"
}
```
*(Valid `client_source`: `"api"` [default], `"extension"`, `"admin_console"`. URL max length `8192`, must include explicit `http://` or `https://`.)*

**Response (`ScanVerdictResponse`, current default `model_unavailable` + `not_configured` state):**
```json
{
  "scan_id": "00000000-0000-0000-0000-000000000000",
  "submitted_url": "https://docs.python.org/3/library/urllib.parse.html",
  "normalized_url": "https://docs.python.org/3/library/urllib.parse.html",
  "group_domain": "python.org",
  "verdict": "uncertain",
  "recommended_action": "caution",
  "decision_source": "policy_fallback",
  "is_verified_threat_intel": false,
  "safety_disclaimer": "No approved production ML model is loaded and no verified threat-intelligence verdict was available; treat this URL cautiously rather than assuming it is safe.",
  "explanation_summary": "Uncertain (model unavailable): no approved production ML model is loaded and threat-intelligence status is 'not_configured'.",
  "cached": false,
  "cache_age_seconds": null,
  "cache_ttl_seconds": 300.0,
  "reputation": {
    "status": "not_configured",
    "provider": null,
    "threat_type": null,
    "checked_at": "2026-12-31T08:10:00+00:00",
    "note": "No real threat-intelligence API key or local threat feed is configured; reputation verification was not performed."
  },
  "ml_assessment": {
    "available": false,
    "status": "model_unavailable",
    "model_id": null,
    "model_sha256": null,
    "production_ready": null,
    "ml_risk_score": null,
    "high_risk_threshold": 0.8,
    "low_risk_threshold": 0.35,
    "caveat": "Trained model file not found: ..."
  },
  "ml_explanation": null,
  "evidence": [
    {
      "category": "threat_intel",
      "code": "reputation_not_configured",
      "detail": "No real threat-intelligence API key or local threat feed is configured; reputation verification was not performed.",
      "value": "not_configured"
    },
    {
      "category": "model_caveat",
      "code": "model_unavailable",
      "detail": "Trained model file not found: ...",
      "value": "model_unavailable"
    }
  ],
  "created_at": "2026-12-31T08:10:00+00:00"
}
```
*(When an approved `production_ready: true` Random Forest model is loaded, `ml_explanation` contains `method`, `baseline_probability`, `predicted_probability`, `reconciliation_error`, `summary`, `limitation`, `contributions[]`, `top_risk_factors[]`, and `top_protective_factors[]`.)*

### `GET /api/v1/history?limit=50&offset=0&verdict=high_risk&decision_source=blocklist_override`
```json
{
  "total": 1,
  "limit": 50,
  "offset": 0,
  "items": [
    {
      "scan_id": "00000000-0000-0000-0000-000000000000",
      "submitted_url": "https://login.evil-test.example/",
      "normalized_url": "https://login.evil-test.example/",
      "group_domain": "evil-test.example",
      "verdict": "high_risk",
      "recommended_action": "block",
      "decision_source": "blocklist_override",
      "is_verified_threat_intel": false,
      "ml_risk_score": null,
      "model_id": null,
      "model_sha256": null,
      "reputation_status": "not_configured",
      "reputation_provider": null,
      "client_source": "api",
      "thresholds": { "high_risk_threshold": 0.8, "low_risk_threshold": 0.35 },
      "evidence": [],
      "explanation_summary": "High risk (blocklist override): matched domain 'evil-test.example' (...).",
      "ml_explanation": null,
      "cached": false,
      "safety_disclaimer": "Blocked by an explicit administrative blocklist rule.",
      "created_at": "2026-12-31T08:10:00+00:00"
    }
  ]
}
```

### `POST /api/v1/lists/{allowlist|blocklist}`
**Request (`ListEntryCreate`):**
```json
{
  "value": "example.com",
  "match_type": "domain",
  "reason": "Verified partner domain",
  "added_by": "admin"
}
```
**Response (`201 ListEntryResponse`):**
```json
{
  "entry_id": "00000000-0000-0000-0000-000000000000",
  "list_kind": "allowlist",
  "match_type": "domain",
  "entry_value": "example.com",
  "reason": "Verified partner domain",
  "added_by": "admin",
  "created_at": "2026-12-31T08:10:00+00:00"
}
```

### Error Response Formats (Two Shapes)
- **Custom `HTTPException` (`404`, `422` from `URLValidationError`, `429`):**
  ```json
  { "detail": "URL must include an explicit http:// or https:// scheme." }
  ```
- **FastAPI / Pydantic validation (`422` for bad field types, missing fields, invalid `list_kind` / query bounds):**
  ```json
  { "detail": [{ "type": "string_too_short", "loc": ["body", "url"], "msg": "...", "input": "" }] }
  ```
*(Both frontend and extension must safely parse `detail` whether it is a `string` or an `array`.)*

---

## 3. Current Frontend & Extension State

- **`frontend/`:** Contains only `.gitkeep` (2 bytes). **React/Vite is NOT configured**, no `package.json`, dependencies, or build scripts exist. System environment has **Node `v22.15.0`** and **npm `10.9.2`**.
- **`extension/`:** Contains only `.gitkeep` (2 bytes). No `manifest.json`, service worker, content script, popup, or warning page exists.

---

## 4. Missing Backend Endpoints & Capabilities

| Missing Feature | Recommended Endpoint / Change | Why Needed |
| --- | --- | --- |
| **False-positive / user feedback reporting** | `POST /api/v1/feedback`, `GET /api/v1/feedback`, `PATCH /api/v1/feedback/{feedback_id}` + SQLite `feedback_reports` table | Required so users on the extension warning page can report false positives and admins can triage/promote them to allowlist in the dashboard. |
| **Admin dashboard summary stats** | `GET /api/v1/stats` | Returns totals by `verdict`, `decision_source`, `client_source`, cache hit rate, pending feedback count, and recent activity without forcing the browser to paginate all history rows. |
| **Model metrics / benchmark summary** | `GET /api/v1/model/metrics` *(read-only, strictly labeled `benchmark_only: true`)* | Lets the admin console display genuine `model_metadata.json` metrics (precision, recall, F1, ROC-AUC, PR-AUC, FPR, confusion matrix, shortcut-bias warning) for the loaded model **and/or** offline experiments without ever loading those models for live inference. |
| **Single scan detail** | `GET /api/v1/history/{scan_id}` | Lets the dashboard inspect a deep link / specific scan event directly. |
| **Admin authentication** | API-key / bearer token middleware on `/api/v1/history*`, `/api/v1/lists/*`, `/api/v1/stats`, `/api/v1/feedback` (`GET`/`PATCH`) | Currently **zero authentication** exists anywhere; admin mutations must be protected before non-localhost use. |
| **CORS header update** | Add `Authorization` / `X-API-Key` to `allow_headers` (and `"PATCH"` to `allow_methods` once feedback triage exists) | Currently `allow_headers=["Content-Type"]` and `allow_methods=["GET", "POST", "DELETE"]`; `CEHPOINT_CORS_ORIGINS` defaults to empty `()` (blocking all browser cross-origin calls). |
| **Rate limiting on non-scan routes** | Extend `SlidingWindowRateLimiter` or add per-route limits | Currently rate limiting (`120` RPM) applies **only** to `POST /api/v1/scan`. |

---

## 5. Proposed React + Vite Admin Dashboard Structure (`frontend/`)

```text
frontend/
├── index.html
├── package.json              # React, Vite, minimal icon/routing deps (no heavy bloat)
├── vite.config.js            # Dev proxy /api -> http://127.0.0.1:8000 (avoids dev CORS issues)
└── src/
    ├── main.jsx
    ├── App.jsx               # Navigation shell + global model_status banner
    ├── api/
    │   └── client.js         # Typed fetch wrapper (handles string/array `detail`, optional admin key, timeouts)
    ├── components/
    │   ├── ModelStatusBanner.jsx   # Prominent amber warning when model_status === "model_unavailable"
    │   ├── VerdictBadge.jsx        # Distinct badges: high_risk / uncertain / low_risk + decision_source
    │   ├── ExplanationDrawer.jsx   # Separates rule evidence vs exact ML Saabas contributions + disclaimer
    │   └── ConfirmDialog.jsx
    ├── pages/
    │   ├── OverviewPage.jsx        # /api/v1/stats + /api/v1/model/status + /api/v1/model/metrics (benchmark-only notice)
    │   ├── ScanToolPage.jsx        # Live POST /api/v1/scan tester (client_source: "admin_console")
    │   ├── HistoryPage.jsx         # Paginated /api/v1/history with verdict & decision_source filters
    │   ├── ListsPage.jsx           # Allowlist & blocklist CRUD (/api/v1/lists/{allowlist|blocklist})
    │   └── FeedbackPage.jsx        # False-positive triage queue (/api/v1/feedback) -> optional allowlist action
    └── styles/
        └── theme.css
```

---

## 6. Proposed Chromium Manifest V3 Extension Structure (`extension/`)

```text
extension/
├── manifest.json             # Manifest V3, minimal permissions
├── background.js             # Service worker: URL check calls, short-lived session bypass map, icon badge
├── content.js                # Intercepts http/https <a> clicks; delegates URL check to background.js
├── popup.html / popup.js     # Shows current tab verdict, explanation_summary, backend URL setting, manual scan
├── warning.html / warning.js # Safe interstitial page (uses textContent ONLY, never innerHTML)
├── options.html / options.js # Configure backend API base URL (default http://127.0.0.1:8000) & toggle interception
└── icons/                    # Extension icons (16, 48, 128)
```

### Extension Permissions & Safe Backend Communication

- **`permissions`:** `["storage", "tabs", "webNavigation"]` (minimal; `webNavigation.onBeforeNavigate` for top-level `frameId === 0` navigations; `storage` for local settings & temporary bypass entries).
- **`host_permissions`:** Strictly scoped to configured local backend (`["http://127.0.0.1:8000/*", "http://localhost:8000/*"]`) — **not** `<all_urls>` for backend API requests.
- **`content_scripts`:** `matches: ["http://*/*", "https://*/*"]`, `run_at: "document_start"` — intercepts user link clicks locally and sends only `{ type: "CHECK_URL", url }` via `chrome.runtime.sendMessage` to `background.js`. Content scripts **never** call the backend directly (isolates credentials and avoids page-origin CORS/CSP interference).
- **Interception & Warning Flow:**
  1. Skip non-HTTP(S) links (`mailto:`, `tel:`, `javascript:`, `#anchors`), `chrome://`, and the backend/admin console host itself.
  2. `background.js` calls `POST /api/v1/scan` with `client_source: "extension"` and a short timeout (e.g., `2.5s`).
  3. **Action mapping (never describes `low_risk` as "verified safe"):**
     - `recommended_action === "block"` (`threat_intelligence` / `blocklist_override`): redirect to `warning.html` hard block interstitial (explicit source label; no one-click silent bypass).
     - `recommended_action === "warn"` (`ml_model` high risk): redirect to `warning.html` heuristic warning interstitial showing `explanation_summary`, top evidence/ML factors, temporary "Proceed at own risk" option, and "Report False Positive" button.
     - `recommended_action === "caution"` (`uncertain` / `policy_fallback` / `model_unavailable`): update badge + non-blocking caution notice (does **not** break normal browsing while `model_unavailable`).
     - `recommended_action === "allow"` (`low_risk` / `allowlist_override`): allow navigation with neutral badge and disclaimer in popup.
  4. **Fail-safe when backend is unreachable:** Show `"Backend unreachable — URL not verified"` badge/status; allow navigation without claiming safety.
  5. **XSS safety:** `warning.html` and `popup.html` render URLs, reasons, and explanations strictly via DOM `textContent` (never `innerHTML`).

---

## 7. CORS, Authentication & Security Requirements

1. **CORS (`backend/app/main.py`):**
   - Set `CEHPOINT_CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173` for the Vite admin dashboard (in addition to Vite's dev proxy).
   - Update `allow_methods` to `["GET", "POST", "PATCH", "DELETE"]` and `allow_headers` to `["Content-Type", "X-API-Key"]` (or `"Authorization"`).
   - Keep `allow_credentials=False` if using bearer/API-key headers rather than cookies.
2. **Authentication:**
   - Keep `GET /health`, `POST /api/v1/scan`, and `POST /api/v1/feedback` accessible to the extension (rate-limited).
   - Protect admin endpoints (`GET /api/v1/history*`, `GET /api/v1/stats`, `GET/POST/DELETE /api/v1/lists/*`, `GET/PATCH /api/v1/feedback*`) with a configurable `CEHPOINT_ADMIN_API_KEY` header check (`secrets.compare_digest`), clearly warning if unset in local dev mode.
   - Never embed `CEHPOINT_ADMIN_API_KEY` inside the browser extension.
3. **Security Hardening:**
   - Strict CSP in extension `manifest.json` (MV3 default disallows inline scripts and `eval`).
   - Escape/use `textContent` for every URL and explanation string rendered in both React and the extension.
   - Reject non-HTTP(S) schemes in both `content.js` and backend validation.

---

## 8. Recommended Implementation Order (Waiting for Approval)

1. **Small backend additions + tests** (`database.py`, `schemas.py`, `config.py`, `main.py`):
   - Add `feedback_reports` table + `POST/GET/PATCH /api/v1/feedback`.
   - Add `GET /api/v1/stats` and read-only `GET /api/v1/model/metrics` (explicitly marked `benchmark_only: true`, never enabling experimental model inference).
   - Add `GET /api/v1/history/{scan_id}`.
   - Add optional `CEHPOINT_ADMIN_API_KEY` auth dependency on admin routes, extend CORS `allow_headers`/`allow_methods`, and add tests covering every new endpoint & auth check.
2. **React + Vite Admin Dashboard (`frontend/`):**
   - Initialize Vite + React app with minimal dependencies and dev proxy to `127.0.0.1:8000`.
   - Build `OverviewPage`, `ScanToolPage`, `HistoryPage`, `ListsPage`, and `FeedbackPage` connected exclusively to real backend endpoints (showing explicit `model_unavailable` banner when no approved production model exists — zero fake metrics or placeholder rows).
   - Run `npm run build` to verify clean production bundle.
3. **Chromium Manifest V3 Extension (`extension/`):**
   - Implement `manifest.json`, `background.js`, `content.js`, `popup.*`, `warning.*`, and `options.*` with minimal permissions, `textContent`-only rendering, fail-safe offline handling, and `POST /api/v1/feedback` integration.
   - Document manual load-unpacked testing steps in `docs/`.
4. **End-to-end verification:**
   - Re-run full `pytest -v`, `frontend` build, and live local backend + curl/browser smoke checks against the actual API.

---

**Stop point:** Audit saved to `reports/day3_integration_audit.md`. Waiting for your approval before modifying backend files or scaffolding `frontend/` and `extension/`.
