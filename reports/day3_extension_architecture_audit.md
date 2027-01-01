# Day 3 — Step 3: Chromium Manifest V3 Extension Architecture Audit (Read-Only)

**Audit date:** 2026-12-31  
**Scope:** Strictly read-only inspection of `extension/` and backend API contracts (`backend/app/main.py`, `schemas.py`, `decision.py`, `security.py`, `config.py`).  
**Changes made:** None (only this report was created; zero source files, configs, datasets, or models were modified; zero mock functionality added).

---

## 1. Existing `extension/` Directory State

- `extension/` contains **only** `.gitkeep` (`2` bytes).
- **Missing artifacts & dependencies:** No `manifest.json`, service worker, content scripts, popup, warning/caution/options pages, icon PNGs (`16×16`, `48×48`, `128×128`), or extension unit/E2E test runner (e.g., Node test helpers or Playwright/Puppeteer).
- **Environment:** Node `v22.15.0` and npm `10.9.2` are available on the host. No external npm packages are required for the MV3 extension itself (vanilla ES modules keep the attack surface and bundle tiny).

---

## 2. Backend Scan Request & Response Schemas

Verified directly from [schemas.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/schemas.py) and [decision.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/decision.py).

### `POST /api/v1/scan` (`ScanRequest`)
```json
{
  "url": "https://example.org/login/verify-account",
  "client_source": "extension"
}
```
- `url`: required string, `1..8192` chars, must include explicit `http://` or `https://` scheme; rejects embedded whitespace, control chars, invalid hostnames/ports ([security.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/security.py)).
- `client_source`: must be `"extension"` (valid literals: `"api"`, `"extension"`, `"admin_console"`).
- Backend **never** fetches, opens, or DNS-resolves submitted URLs.

### `ScanVerdictResponse` — Exact Fields Needed by Extension

| Field | Type / Values | Used For |
| --- | --- | --- |
| `scan_id` | `string` (UUID) | Linking optional `POST /api/v1/feedback` submissions. |
| `submitted_url` | `string` | Audit / display verification. |
| `normalized_url` | `string` | Exact destination URL displayed via `textContent` and passed on user-approved bypass. |
| `group_domain` | `string` | Registrable domain / IP grouping shown on warning/caution/popup. |
| `verdict` | `"high_risk"` \| `"uncertain"` \| `"low_risk"` | Primary decision class. |
| `recommended_action` | `"block"` \| `"warn"` \| `"caution"` \| `"allow"` | Exact navigation policy from backend. |
| `decision_source` | `"threat_intelligence"` \| `"blocklist_override"` \| `"allowlist_override"` \| `"ml_model"` \| `"ml_plus_reputation"` \| `"policy_fallback"` | Labels whether verdict came from verified intel, admin rule, ML, or fallback. |
| `is_verified_threat_intel` | `boolean` | Distinguishes confirmed malicious threat intel (hard block) from heuristic/ML flags. |
| `explanation_summary` | `string` | Primary plain-English summary shown on warning/caution/popup. |
| `safety_disclaimer` | `string` | Mandatory caveat (e.g., low risk is never proof of safety). |
| `cached` / `cache_age_seconds` | `boolean` / `float \| null` | Optional transparency indicator on popup/interstitial. |
| `reputation` | `{ status, provider, threat_type, checked_at, note }` | Threat-intel status (`clean`, `malicious`, `not_configured`, `unavailable`, `timeout`). |
| `ml_assessment` | `{ available, status, model_id, ml_risk_score, high_risk_threshold, low_risk_threshold, caveat }` | Score display when model is approved; honest `model_unavailable` status otherwise. |
| `ml_explanation` | `MLExplanation \| null` | Optional exact Saabas `top_risk_factors[]` / `top_protective_factors[]` when ML model is active. |
| `evidence[]` | `{ category, code, detail, value }` | **Primary evidence list** (`category`: `override`, `threat_intel`, `lexical_feature`, `model_caveat`). |
| `created_at` | `string` (ISO UTC) | Timestamp displayed on interstitial/popup. |

### Evidence Rule ("At Least Two Reasons When Available")
- Collect genuine reasons strictly from backend fields in priority order (deduplicated):
  1. `evidence[].detail` (sorted with `override` and `threat_intel` first, then `lexical_feature`, then `model_caveat`).
  2. `ml_explanation.top_risk_factors[]` (only when `ml_explanation` is non-null).
  3. `reputation.note` (only if not already identical to an `evidence[].detail`).
- **Never invent reasons:** If the backend returns only 1 item (e.g., a simple blocklist override with no lexical signals), display that 1 genuine item and never synthesize filler text.
- Note current runtime state: with `model_unavailable` and `reputation: "not_configured"`, ordinary URLs return `verdict: "uncertain"`, `recommended_action: "caution"`, `decision_source: "policy_fallback"` with **2 genuine evidence items** (`reputation_not_configured` and `model_unavailable`).

### Companion Public Endpoints Used by Extension
- `GET /health` → `{ status, version, model_status, admin_auth_enabled }` (used by Options "Test Connection" and popup status).
- `POST /api/v1/feedback` → `{ url, scan_id, reason, description?, client_source: "extension" }` → `201 FeedbackResponse` (allows reporting from `warning.html` / `caution.html` without auto-allowlisting).

### Error Formats to Handle
- Custom `HTTPException` (`404`, `422` `URLValidationError`, `429`): `{ "detail": "<string>" }`.
- Pydantic validation (`422`): `{ "detail": [{ "loc": [...], "msg": "...", "type": "..." }] }`.

---

## 3. CORS, Rate Limits & Authentication Audit

Verified from [main.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/main.py) and [config.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/config.py):

| Concern | Current Backend Setting | Impact on MV3 Extension |
| --- | --- | --- |
| **Auth on `/health`, `POST /api/v1/scan`, `POST /api/v1/feedback`** | **Public** (no `X-API-Key` required). | Extension **must never** embed, store, request, or send `CEHPOINT_ADMIN_API_KEY`. |
| **Auth on `/api/v1/history*`, `/api/v1/stats`, `/api/v1/lists/*`, `GET/PATCH /api/v1/feedback*`** | Protected by `CEHPOINT_ADMIN_API_KEY` (`X-API-Key`). | Extension **never** calls any admin endpoint. |
| **Scan Rate Limit** | `CEHPOINT_RATE_LIMIT_RPM` = **120 RPM** per client IP (`SlidingWindowRateLimiter`). | Rapid clicks/duplicate clicks must be coalesced; `429` must fail safely to an explicit unverified/rate-limited state (not fake "safe"). |
| **Feedback Rate Limit** | `CEHPOINT_FEEDBACK_RATE_LIMIT_RPM` = **30 RPM** per client IP. | Disable submit button while in flight; handle `429` cleanly with retry message. |
| **CORS** | `CEHPOINT_CORS_ORIGINS` defaults to `http://localhost:5173,http://127.0.0.1:5173` (`allow_credentials=False`). Does **not** include `chrome-extension://*`. | **Background service worker `fetch()` bypasses CORS** for origins granted in `host_permissions` / `optional_host_permissions`. **Content scripts must never call `fetch()` directly** (page origin would be blocked by CORS and page CSP). |
| **Custom Backend URL Permissions** | Default `host_permissions`: `http://127.0.0.1:8000/*`, `http://localhost:8000/*`. | Use `optional_host_permissions: ["https://*/*", "http://*/*"]` and call `chrome.permissions.request({ origins: [originPattern] })` only when the user explicitly configures a custom API URL in `options.html` (avoids broad default host permissions). |

---

## 4. Proposed Extension Folder Structure

```text
extension/
├── manifest.json             # Manifest V3, minimal permissions, strict CSP
├── icons/
│   ├── icon-16.png
│   ├── icon-48.png
│   └── icon-128.png
├── shared/
│   ├── config.js             # Default API base URL, timeout, strict URL validator
│   └── verdict.js            # Strict response schema validator & evidence extractor (pure JS, unit-testable)
├── background.js             # Service worker: API calls, in-flight dedup, session storage, tab navigation, bypass tokens
├── content.js                # Capture-phase click/auxclick interceptor + Shadow DOM "Checking link…" toast
├── warning.html / warning.js / styles.css   # High Risk (block/warn) + Uncertain (caution) + Error/Unverified interstitial
├── popup.html / popup.js     # Current tab status, backend health, manual URL scan
└── options.html / options.js # Backend API URL config, optional host permission prompt, Test Connection
```

### Minimal `manifest.json` Permissions
- `permissions`: `["storage", "tabs"]` *(no `webNavigation`, no `cookies`, no `history`, no `activeTab` broad dump needed)*
- `host_permissions`: `["http://127.0.0.1:8000/*", "http://localhost:8000/*"]`
- `optional_host_permissions`: `["https://*/*", "http://*/*"]`
- `content_scripts`: `matches: ["http://*/*", "https://*/*"]`, `js: ["content.js"]`, `run_at: "document_start"`, `all_frames: true` *(note: frames use `target="_top"` / `_blank` handling carefully — see Section 6)*
- `background`: `{ "service_worker": "background.js", "type": "module" }`
- `action`: `{ "default_popup": "popup.html" }`
- `options_page`: `"options.html"`
- `content_security_policy`: MV3 default (`script-src 'self'; object-src 'self';`)

---

## 5. Verdict & Interstitial Policy Matrix

| Backend Response | Extension Screen / Action | Bypass Allowed? |
| --- | --- | --- |
| `verdict: "high_risk"` & `recommended_action: "block"` (`threat_intelligence` / `blocklist_override`) | Open `warning.html` (**High Risk — Blocked**), `#FF3030` danger theme, source badge, `explanation_summary`, evidence list, feedback button (non-auto-allowlist). | **No one-click bypass** for `is_verified_threat_intel === true`. Blocklist override offers "Go Back" (no silent bypass). |
| `verdict: "high_risk"` & `recommended_action: "warn"` (`ml_model` / `ml_plus_reputation`) | Open `warning.html` (**High Risk — Warning**), `#FF3030` theme, ML score + caveat, evidence list + `ml_explanation.top_risk_factors`, **Report False Positive** (`POST /api/v1/feedback`). | Explicit **"Proceed at own risk"** minting a **single-use, 30s, exact-URL bypass token** in `chrome.storage.session`. |
| `verdict: "uncertain"` (`recommended_action: "caution"`) | Open `warning.html` in **Caution mode** (amber theme, explicitly labeled **Uncertain — Not Verified Safe, Not Confirmed Phishing**), real `evidence[]` (`model_unavailable`, `reputation_not_configured`, etc.), **Submit Verdict Feedback** (never called "false positive"). | Clear **"Continue to site"** action minting a single-use, 30s exact-URL bypass token. *(Optionally add user setting in `options.html` to warn or toast-only during local `model_unavailable` dev, defaulting to the required caution screen.)* |
| `verdict: "low_risk"` (`recommended_action: "allow"`) | Navigate directly to destination URL (`location.assign` or `chrome.tabs.create`), update extension icon badge/state. Popup explicitly retains `safety_disclaimer` (*Low Risk is not proof of safety*). | N/A (allowed per backend decision). |
| Timeout / unreachable / `429` / `5xx` / invalid response schema | Open `warning.html` in **Unverified / Service Unavailable** mode (amber/red neutral status — **never** claims safe, **never** invents phishing evidence), shows exact error reason, **Retry Scan**, **Go Back**, and explicit **"Continue unverified"**. | Single-use, 30s exact-URL bypass token. |

---

## 6. Message Flow & Race-Condition Prevention

```text
User clicks <a href="https://...">
  │
  ▼
content.js (capture phase: 'click' + 'auxclick' button===1, run_at: document_start)
  1. Resolve anchor = event.target?.closest?.('a[href]').
  2. Skip non-http(s) schemes (mailto:, tel:, javascript:, data:, blob:, about:),
     pure same-document #hash jumps, and extension warning/options pages.
  3. Determine disposition:
       - left-click, no modifiers, target empty/_self → 'current_tab'
       - target="_blank" OR Ctrl/Cmd+click OR auxclick(button=1) → 'new_tab_bg' / 'new_tab'
       - Shift+click → 'new_window'
       - Alt+click (download modifier) → ignore or document limitation
  4. event.preventDefault(); event.stopImmediatePropagation();
  5. Dedup check: if same normalized href is already in-flight on this tab, ignore duplicate click.
     Otherwise mint monotonic requestId, cancel/supersede any previous pending requestId on this tab,
     and show Shadow DOM non-blocking status toast ("Checking link…").
  6. chrome.runtime.sendMessage({ type: 'SCAN_LINK', url, disposition, requestId })
  │
  ▼
background.js (MV3 service worker)
  1. Reject malformed messages / non-http(s) URLs.
  2. Track latest requestId per sender.tab.id (Map + chrome.storage.session mirror).
     If same URL is already in-flight on the tab, return { status: 'duplicate_ignored' }.
  3. Check short-lived, single-use bypass token in chrome.storage.session for exact normalized URL
     (never bypasses confirmed malicious threat_intelligence on a fresh non-user-approved click).
  4. Call POST {apiBaseUrl}/api/v1/scan with AbortController (timeout: 3000ms),
     body: { url, client_source: 'extension' }, NO admin API key.
  5. Validate response JSON strictly via shared/verdict.js (never trust arbitrary fields).
  6. Verify requestId is still the latest for this tab (prevents stale async race overwriting a newer click!).
  7. Route result:
       - allow       → chrome.tabs.update / chrome.tabs.create / chrome.windows.create (exact url)
       - block/warn/caution/error → store { verdict, error, destinationUrl, disposition, createdAt }
                                    under opaque UUID warningId in chrome.storage.session,
                                    then navigate tab (or open new tab) to
                                    chrome.runtime.getURL(`warning.html?id=${warningId}`).
  │
  ▼
warning.html / warning.js
  1. Reads opaque `id` from query string (no untrusted URL/evidence in query params!).
  2. Requests record via chrome.runtime.sendMessage({ type: 'GET_WARNING', id }).
  3. Renders all URLs, domains, summaries, evidence, and disclaimers strictly via `textContent`.
  4. Actions:
       - Go Back       → history.back() / close tab if opened via new_tab
       - Proceed       → send { type: 'PROCEED_WARNING', id } → background verifies bypass is permitted,
                         creates single-use 30s token, navigates directly to stored destinationUrl
       - Retry Scan    → re-runs POST /api/v1/scan for stored destinationUrl
       - Send Feedback → POST /api/v1/feedback (public, client_source: 'extension', linked scan_id)
```

---

## 7. Security & Navigation Risks

| Risk | Mitigation |
| --- | --- |
| **XSS from malicious URLs or server text** | Strict MV3 CSP; render 100% of dynamic strings via `textContent` (`innerHTML` forbidden across all extension files); Shadow DOM text-only toast in `content.js`. |
| **Admin key leakage** | Zero admin keys or admin endpoints anywhere in `extension/`. Only public `/health`, `POST /api/v1/scan`, `POST /api/v1/feedback`. |
| **Host-page spoofing / event hijacking** | Capture-phase listener (`useCapture: true`) at `document_start`; Shadow DOM (`mode: 'closed'`) for checking toast; opaque `warningId` stored in `chrome.storage.session` (never readable by host pages). |
| **Async race (click A then B; A arrives last)** | Per-tab monotonic `requestId` checked before applying navigation or opening `warning.html`. |
| **Double-click / duplicate scans & rate-limit exhaustion** | In-flight deduplication in both `content.js` and `background.js`. |
| **Service worker suspension (MV3)** | Persist settings in `chrome.storage.sync`/`local`, warning payloads and bypass tokens in `chrome.storage.session` (survives worker restart, clears on browser close). |
| **Iframe `target="_top"` / `_parent`** | Detect `anchor.target` and route `_self` inside iframes carefully (`sender.frameId`) — note that navigating the whole tab on an iframe click is wrong if the link targets `_self`. Pass `frameId` and use `chrome.tabs.update` only for top-frame or `_top` clicks. |
| **URL shorteners / HTTP redirects** | Extension scans the clicked `href` only; backend never fetches or follows 301/302 redirects, so final redirect targets are **not** scanned pre-click. |
| **Remote insecure `http://` backend URL** | `options.js` validates `http:`/`https:` scheme only and warns if plain `http://` is used for non-loopback hosts. |

---

## 8. Honest Limitations (Cannot Be Solved by Content-Script Click Interception)

1. **Address-bar (omnibox) navigation, bookmarks, history, and external app links** do not emit DOM `click` events and are not intercepted (`webNavigation.onBeforeNavigate` cannot cancel navigation in MV3).
2. **Right-click → "Open link in new tab / window / incognito"** bypasses DOM `click`/`auxclick` events.
3. **Programmatic JavaScript navigations** (`window.location = ...`, `window.open()`, SPA `history.pushState`), **HTML `<form>` submissions**, and **`<meta http-equiv="refresh">`** bypass `<a>` click interception.
4. **Server-side HTTP redirects (e.g., `bit.ly` / 302 chains):** Only the clicked URL string is evaluated; destination after redirect is not fetched.
5. **Restricted browser pages:** `chrome://`, `edge://`, Chrome Web Store, PDF viewer, and `file://` (unless user enables file access) do not run content scripts.
6. **Current backend state:** Without an approved `production_ready: true` model or live threat-intel feed, most non-listed URLs return `uncertain` / `caution` (`model_unavailable`, `reputation_not_configured`).

---

## 9. Phased Implementation Plan (Awaiting Approval)

1. **Phase 1 — Foundation & pure validation (`extension/manifest.json`, `icons/*`, `shared/config.js`, `shared/verdict.js`):**
   - Generate crisp 16/48/128 PNG icons, strict manifest, API URL validator, response schema validator, and evidence extractor.
   - Add Node unit tests (`extension/tests/verdict.test.mjs`) covering valid/invalid API responses, evidence extraction without fabrication, and URL validation.
2. **Phase 2 — Background service worker & content script (`extension/background.js`, `extension/content.js`):**
   - Implement capture-phase click + `auxclick` interception, `target=_blank` & modifier handling, `requestId` race prevention, duplicate-click suppression, Shadow DOM checking toast, `AbortController` timeout, `chrome.storage.session` warning store & single-use bypass tokens.
3. **Phase 3 — Extension UI pages (`warning.*`, `popup.*`, `options.*`):**
   - Brand-aligned (`#061B3D` Midnight Navy, `#A8D7F7` Glacier Blue, `#F4F500` Electric Lemon, `#FF3030` Warning Red, amber Caution, green Low Risk) UI pages using strictly `textContent`.
   - Include verdict-aware feedback submission (`POST /api/v1/feedback`, never labeling `uncertain` as false positive), backend URL configuration, optional host permission prompt, and live `GET /health` connection test.
4. **Phase 4 — Verification & documentation:**
   - Run pure JS unit tests, static security scan (zero `innerHTML`, zero admin key, zero `webNavigation` cancellation), live backend smoke test (`POST /api/v1/scan` + `POST /api/v1/feedback`), and document manual Chromium `Load unpacked` test checklist in `docs/extension_setup.md`.

### Files to Create (Implementation Phase)
- `extension/manifest.json`
- `extension/icons/icon-16.png`, `icon-48.png`, `icon-128.png`
- `extension/shared/config.js`, `extension/shared/verdict.js`
- `extension/background.js`, `extension/content.js`
- `extension/warning.html`, `extension/warning.js`
- `extension/popup.html`, `extension/popup.js`
- `extension/options.html`, `extension/options.js`
- `extension/styles.css`
- `extension/tests/verdict.test.mjs`
- `docs/extension_setup.md`
- **Backend files requiring modification:** **None** (all required public endpoints, rate limits, and validation already exist).

---

**Stop point:** Read-only architecture audit saved to `reports/day3_extension_architecture_audit.md`. Waiting for approval before implementing Phase 1–4.
