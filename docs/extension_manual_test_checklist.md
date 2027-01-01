# CEHPOINT Chromium Extension — Manual Chrome Test Checklist

**Status Legend:**
- `Automated passed` — Verified by automated Node unit/integration tests or backend pytest.
- `Manually verified` — Executed interactively in a real Chromium browser.
- `Not yet tested` — Must be verified manually in Chrome (automated browser attachment via `DevToolsActivePort` was unavailable in this session).

| # | Test Scenario | Expected Behavior | Status | Notes |
| --- | --- | --- | --- | --- |
| 1 | Install unpacked extension (`chrome://extensions/` → Load unpacked) | Loads cleanly with icons (16/48/128), zero manifest/service-worker errors | **Not yet tested** | Manifest structure & all referenced files validated by automated tests. |
| 2 | Backend connected (`/health` reachable) | Popup shows `Connected`, backend URL, and `model_status` (`Limited` when `model_unavailable`, `Active` when `ready`) | **Not yet tested** | `CHECK_HEALTH` routing implemented; backend `/health` tested via pytest. |
| 3 | Backend disconnected / stopped | Popup shows `Offline` / `Unreachable`; clicking links opens **Unverified** interstitial with zero invented evidence | **Automated passed** *(logic)* / **Not yet tested** *(Chrome UI)* | `fetchScanVerdict` network error verified in `navigation.test.mjs`. |
| 4 | Normal HTTP and HTTPS link click | Native navigation intercepted, Shadow DOM `"Checking link…"` toast appears briefly, verdict decides routing | **Not yet tested** | Capture-phase `click` handler syntax-checked (`node --check`). |
| 5 | High Risk (`high_risk_ml`) warning | Red `#FF3030` warning page, genuine evidence list, **Go Back** + **Proceed at Own Risk** (30s single-use bypass) | **Automated passed** *(policy)* / **Not yet tested** *(Chrome UI)* | Verified in `verdict.test.mjs` & `ui.test.mjs`. |
| 6 | Uncertain (`policy_fallback` / `model_unavailable`) | Amber caution page explicitly stating *neither confirmed phishing nor verified safe*, **Retry Scan** + **Continue at Own Risk** | **Automated passed** *(policy)* / **Not yet tested** *(Chrome UI)* | Verified with real `ScanVerdictResponse` from FastAPI `TestClient`. |
| 7 | Low Risk (`low_risk`) | Navigates cleanly; disclaimer never claims guaranteed safety | **Automated passed** *(policy)* / **Not yet tested** *(Chrome UI)* | Verified in `verdict.test.mjs` & `ui.test.mjs`. |
| 8 | Allowlist override | Allowed, explicitly labeled *Administrative Allowlist Rule (Not ML)* and *not proof of safety* | **Automated passed** *(policy)* / **Not yet tested** *(Chrome UI)* | Verified in `verdict.test.mjs` & `ui.test.mjs`. |
| 9 | Blocklist override & verified malicious threat intel | Red hard block screen, **Go Back only** (bypass button absent; `PROCEED_WARNING` rejected) | **Automated passed** *(policy & handler)* / **Not yet tested** *(Chrome UI)* | Verified in `navigation.test.mjs` & `ui.test.mjs`. |
| 10 | Ctrl-click / Cmd-click | Opens verdict/destination in background new tab (`new_tab_bg`), never hijacks current tab | **Automated passed** *(handler)* / **Not yet tested** *(Chrome)* | Disposition preservation verified in `navigation.test.mjs`. |
| 11 | Middle-click (`auxclick` button 1) | Opens verdict/destination in background new tab (`new_tab_bg`) | **Not yet tested** | Listener implemented in `content.js`. |
| 12 | `target="_blank"` link | Opens verdict/destination in active new tab (`new_tab`) | **Automated passed** *(handler)* / **Not yet tested** *(Chrome)* | `new_tab` preserved in `navigation.test.mjs`. |
| 13 | Duplicate rapid clicks & async race | Same-URL rapid click ignored; clicking A then B drops stale A response | **Automated passed** *(logic)* / **Not yet tested** *(Chrome)* | Verified via `createRequestTracker` tests. |
| 14 | API timeout (3s) & HTTP 429 rate limit | Fails safely to **Unverified** interstitial with Retry Scan; never treated as safe | **Automated passed** *(handler)* / **Not yet tested** *(Chrome)* | Verified in `navigation.test.mjs`. |
| 15 | Bypass token expiry (30s), exact URL & single use | Expired/mismatched/reused token rejected and triggers fresh scan | **Automated passed** | Verified in `navigation.test.mjs`. |
| 16 | Warning record validation & 15-min expiry | Missing/malformed/expired records show error card and are cleaned from session storage | **Automated passed** | Verified in `integration.test.mjs` & `ui.test.mjs`. |
| 17 | Unauthorized / content-script message rejection | Foreign extension IDs and content-script privileged messages blocked | **Automated passed** | Verified in `integration.test.mjs`. |
| 18 | Feedback submission & duplicate prevention | `POST /api/v1/feedback` sends `client_source: "extension"`, verdict-appropriate reasons, blocks duplicates, never auto-allowlists | **Automated passed** *(handler & API)* / **Not yet tested** *(Chrome UI)* | Verified in `integration.test.mjs`, `ui.test.mjs`, and `test_api_extensions.py`. |
| 19 | Custom backend origin & optional host permissions | Options validates URL, warns on remote HTTP, prompts `chrome.permissions.request`, saves & tests | **Automated passed** *(validation & routing)* / **Not yet tested** *(Chrome prompt)* | Verified in `integration.test.mjs` & `ui.test.mjs`. |
| 20 | Browser restart & extension reload | Saved backend URL persists (`chrome.storage.local`); session warnings/bypass tokens clear (`chrome.storage.session`) | **Not yet tested** | Reload open tabs after reloading extension. |
| 21 | Release ZIP unpack (`dist/cehpoint-chromium-extension.zip`) | Unzip and Load unpacked with zero errors and no test/dev/secret files present | **Not yet tested** *(Chrome)* | ZIP contents & manifest references verified automated. |
