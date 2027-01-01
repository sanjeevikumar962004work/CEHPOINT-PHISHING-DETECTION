# Day 3 — False-Positive & Verdict Feedback Workflow Audit

## 1. Initial Audit Findings (Before Fix)

1. **`ScanDrawer.jsx`:** Had **no** feedback submission button or form.
2. **`POST /api/v1/feedback` schema (`FeedbackCreate` in [schemas.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/schemas.py)):**
   - Required: `url` (`1..8192`), `reason` (`legitimate_site_flagged` | `safe_documentation_or_app` | `wrong_explanation` | `other`).
   - Optional: `scan_id` (`1..100`, verified against `scan_history` with HTTP `404` if missing), `description` (`<= 1000`), `client_source` (`api` | `extension` | `admin_console`).
   - Security: Public rate-limited endpoint (`30` RPM default); never auto-allowlists reported URLs.
3. **API Client ([client.js](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/api/client.js)):** Had `getFeedback` and `updateFeedbackStatus` only — lacked a `submitFeedback` method, so the dashboard had no way to submit feedback linked to a `scan_id`.
4. **Admin Triage ([FeedbackPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/FeedbackPage.jsx)):** Already fully implemented `GET /api/v1/feedback` (status filter tabs + pagination), `PATCH /api/v1/feedback/{feedback_id}` (status + `admin_notes` modal), linked scan drawer inspection, and non-auto-allowlist warnings.

---

## 2. Implemented Changes

Zero backend detection logic, model behavior, or schemas were modified.

- **[client.js](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/api/client.js):** Added `api.submitFeedback(payload)` calling `POST /api/v1/feedback` with `client_source: "admin_console"`.
- **[ScanDrawer.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/ScanDrawer.jsx):** Added verdict-aware feedback submission linked to `record.scan_id` and `record.normalized_url` via `getFeedbackOptionsForVerdict(verdict)`:
  - `high_risk`: Titled **Report False Positive / Verdict Feedback** with `legitimate_site_flagged`, `safe_documentation_or_app`, `wrong_explanation`, and `other`.
  - `uncertain`: Titled **Submit Verdict Feedback** (explicitly states the scan is marked Uncertain, not flagged as phishing) with `safe_documentation_or_app`, `wrong_explanation`, and `other` — **never** labels Uncertain as a false positive.
  - `low_risk`: Titled **Submit Verdict Feedback** (notes Low Risk is not proof of safety) with `wrong_explanation` and `other`.
- **[App.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/App.jsx):** Wired `onFeedbackSubmitted` to `ScanDrawer` so submitting feedback triggers a toast notification and refreshes `OverviewPage` / `Sidebar` pending counts / `FeedbackPage`.
- **[feedbackOptions.test.mjs](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/tests/feedbackOptions.test.mjs):** Verifies `getFeedbackOptionsForVerdict` never labels `uncertain` or `low_risk` scans as false positives and only exposes `legitimate_site_flagged` for `high_risk`.

---

## 3. Verification Evidence

### Controlled End-to-End API Workflow Test
Executed against an isolated FastAPI `TestClient` + SQLite DB (`CEHPOINT_ADMIN_API_KEY` enabled):
- `POST /api/v1/scan` (`https://docs.example.org/guide`, `client_source: "admin_console"`) → `200 OK` (`verdict: "uncertain"`).
- `POST /api/v1/feedback` linked to `scan_id` (`reason: "safe_documentation_or_app"`) → `201 Created` (`status: "pending"`).
- `GET /api/v1/feedback?status=pending` → `total: 1`, matching `feedback_id`.
- `PATCH /api/v1/feedback/{feedback_id}` (`status: "reviewed"`, `admin_notes: "Verified in controlled audit"`) → `200 OK` (`status: "reviewed"`).
- `GET /api/v1/lists/allowlist` → `[]` (confirmed no auto-allowlisting).

```text
PASS controlled feedback workflow: b3ac2818-2cc5-48c0-8520-e9176ebeecf7 -> 60ab1a9f-4085-4230-9c0b-176fba747e4a -> reviewed; allowlist=[]
```

### Frontend Tests (`npm test`) & Production Build (`npm run build`)
- `npm test`: **2/2 passed** (`feedbackOptions.test.mjs`, `urlDisplay.test.mjs`), `0` failed, `0` skipped.
- `npm run build`: Passed in `4.14s` (`0` errors, `0` warnings).

### Complete Backend Test Suite (`.\venv\Scripts\python.exe -m pytest -v`)
- **Result:** **63 passed, 0 failed, 0 skipped, 1 warning in 7.01s**.

---

## 4. What Works & What Remains Incomplete

### Working
- Public `POST /api/v1/feedback` with URL normalization, `scan_id` foreign-key check, rate limiting, and zero auto-allowlisting.
- Dashboard `ScanDrawer` verdict-aware feedback submission linked to `scan_id` for both live scans (`ScannerPage`) and historical scans (`HistoryPage`, `OverviewPage`).
- Admin `FeedbackPage` listing, status filtering, pagination, linked scan inspection, and `PATCH` triage updates.

### Remaining Incomplete
1. **Browser extension feedback submission (`extension/`):** Not yet built (pending Day 3 – Step 3 approval).
2. **Interactive Chrome click-through:** Not executed in this session because Chrome remote debugging (`DevToolsActivePort`) was unavailable; `ScanDrawer` form submission in the live browser should be visually checked once running locally.
