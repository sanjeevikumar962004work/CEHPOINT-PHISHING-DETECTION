# CEHPOINT Chromium Extension Setup & Operations Guide

Manifest V3 browser extension for pre-navigation HTTP/HTTPS link checking connected strictly to the public CEHPOINT FastAPI endpoints (`GET /health`, `POST /api/v1/scan`, `POST /api/v1/feedback`).

> **Security guarantee:** This extension never embeds, requests, stores, or transmits `CEHPOINT_ADMIN_API_KEY`. It never fetches or opens clicked destination URLs itself.

---

## 1. Prerequisites & Backend Startup

1. Python 3.13 virtual environment configured at `venv/` with dependencies installed.
2. Chromium-based browser (Google Chrome, Edge, or Brave) supporting Manifest V3.
3. Start the FastAPI backend from the project root:

```powershell
# Optional: set an admin key to protect dashboard/admin endpoints (NOT used by the extension)
$env:CEHPOINT_ADMIN_API_KEY = "replace-with-your-local-dev-key"
.\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Verify the backend responds at `http://127.0.0.1:8000/health`.

---

## 2. Loading the Unpacked Extension in Chrome

You can load either:
- the source directory `extension/`, **or**
- an extracted copy of `dist/cehpoint-chromium-extension.zip` (recommended for release testing — contains runtime files only, no tests).

Steps:
1. Open Chrome and navigate to `chrome://extensions/`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked**.
4. Select the `extension/` folder (or the unpacked release folder).
5. Confirm **CEHPOINT Phishing Link Checker v0.1.0** appears with no manifest errors.
6. *(Optional)* Click the puzzle-piece icon in the toolbar and pin **CEHPOINT**.

---

## 3. Configuration & Custom Backend Permissions

- **Default backend URL:** `http://127.0.0.1:8000` (covered by default `host_permissions` alongside `http://localhost:8000/*`).
- **Changing the backend URL:**
  1. Open the extension popup and click **Settings** (or right-click the icon → **Options**).
  2. Enter a valid `http://` or `https://` origin (embedded credentials, query strings, and fragments are rejected).
  3. Click **Save Settings**. If the origin is outside `127.0.0.1:8000` / `localhost:8000`, Chrome prompts for optional host permission (`optional_host_permissions`). Plain `http://` on non-loopback hosts triggers a warning — prefer HTTPS for remote deployments.
  4. Click **Test Connection** to verify live `GET /health` via the background service worker.
  5. Click **Restore Default** at any time to revert to `http://127.0.0.1:8000`.

---

## 4. How Scanning, Interstitials & Feedback Work

1. **Click interception:** `content.js` intercepts ordinary HTTP/HTTPS `<a>` clicks (`click` + middle-click `auxclick`) in the capture phase at `document_start`, including open Shadow DOM links. It preserves `target="_blank"`, Ctrl/Cmd-click, middle-click, and Shift-click dispositions.
2. **Backend check:** `background.js` sends `POST /api/v1/scan` (`client_source: "extension"`) with a `3000ms` timeout and validates every response against `ScanVerdictResponse`. Content scripts never call the backend directly.
3. **Verdict handling (`warning.html`):**
   - **Verified Malicious Threat Intel / Blocklist Override:** Blocked; **Go Back only** (no bypass token issued).
   - **High Risk (ML / Heuristic):** Warning screen with genuine evidence and explicit **Proceed at Own Risk** (single-use, 30s, exact-URL bypass token).
   - **Uncertain:** Caution screen explicitly stating the URL is *neither confirmed phishing nor verified safe*, with **Retry Scan** and **Continue at Own Risk**.
   - **Low Risk / Allowlist Override:** Allowed per backend decision (Low Risk is *never* claimed guaranteed safe; allowlist override is *never* claimed ML-verified).
   - **Timeout / Offline / 429 / 5xx / Invalid Response:** Shown as **Unverified — Backend Service Unavailable** with zero invented evidence, **Retry Scan**, and **Continue Unverified**.
4. **Feedback submission:** Users can submit verdict-appropriate feedback (`POST /api/v1/feedback`, `client_source: "extension"`) from `warning.html`. Uncertain and Low Risk results are never labeled as false positives. Submitting feedback never auto-allowlists a URL.

---

## 5. Known Limitations

### Browser Interception Limitations
- Address-bar (omnibox) navigation, bookmarks, history clicks, and external app links are not intercepted (`webNavigation.onBeforeNavigate` cannot cancel navigation in MV3).
- Right-click → **Open link in new tab / window / incognito** bypasses DOM `click`/`auxclick` events.
- Programmatic JavaScript navigations (`window.location`, `window.open`, SPA `pushState`), `<form>` submissions, `<meta refresh>`, and server-side HTTP 301/302 redirect targets (e.g., URL shorteners) are not scanned pre-navigation.
- Restricted pages (`chrome://`, `edge://`, Chrome Web Store, PDF viewer, and `file://` unless explicitly enabled) do not run content scripts.
- Links inside third-party *closed* Shadow DOM trees cannot be traversed by `event.composedPath()`.

### Current Backend & Model Limitations
- **No approved production ML model is loaded (`model_unavailable`):** Existing PhiUSIIL experiments retain bare-HTTPS-homepage shortcut bias and are blocked by the production guard.
- **No threat-intelligence feed configured by default (`not_configured`):** Unless you configure a real feed/API key on the backend, non-listed URLs return `uncertain` / `caution`.

---

## 6. Troubleshooting & Uninstall

| Symptom | Likely Cause & Fix |
| --- | --- |
| Popup shows **Offline / Unreachable** | Ensure `uvicorn` is running on `http://127.0.0.1:8000` (or verify the custom URL in Settings + optional host permission granted). |
| Every link shows **Uncertain / Caution** | Expected while backend reports `model_status: "model_unavailable"` and threat intel is `not_configured`. Add a test rule in the admin dashboard Lists page to verify Blocklist/Allowlist behavior. |
| **Rate limit exceeded (HTTP 429)** | Backend allows `120` scan RPM and `30` feedback RPM per client IP. Wait briefly and click **Retry Scan**. |
| Warning says **Record expired or unavailable** | Warning payloads expire after 15 minutes or when the browser closes (`chrome.storage.session`). Click the link again to re-scan. |
| `content.js` toast says **reload this page** | Extension was reloaded while the tab stayed open. Refresh the tab once. |

**Uninstall:** Navigate to `chrome://extensions/`, find **CEHPOINT Phishing Link Checker**, and click **Remove**. Local settings and session storage are removed automatically by Chrome.
