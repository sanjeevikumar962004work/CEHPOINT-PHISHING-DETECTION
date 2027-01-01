# CEHPOINT Phishing Link Checker

A full-stack, security-hardened **phishing URL detection platform** built with FastAPI, SQLite, React + Vite, a Chromium Manifest V3 browser extension, and a versioned Random Forest ML lifecycle pipeline.

> **Important Status & Honesty Notice (`NOT PRODUCTION-READY`):**
> - **No approved production ML model is currently activated.** The backend boots in explicit `model_unavailable` state (`models/active_model.json` is absent).
> - Existing offline PhiUSIIL benchmark experiments (`exp_a_full_18`, `exp_b_no_https_17`, `exp_c_no_shortcuts_15`) exhibit severe **bare-HTTPS-homepage shortcut bias** (`93.9%–100%` flip rate on harmless counterfactual URL edits; see [docs/model_card.md](docs/model_card.md)). They are strictly blocked from live production inference.
> - **No threat-intelligence provider is configured by default** (`reputation.status = "not_configured"`).
> - Unlisted URLs therefore return **`uncertain` / `caution`** rather than being falsely labeled safe. Do **not** describe this system as a fully validated phishing detector or present a low risk score as proof of safety.
> - Live Docker deployment has **not** yet been tested because Docker is unavailable on the development host.

---

## Architecture

```text
Browser Link Click ──► Chromium MV3 Extension (content.js + background.js)
                              │  POST /api/v1/scan (public, no admin key)
                              │  POST /api/v1/feedback (public, rate-limited)
                              ▼
Admin Browser ──────► React + Vite Dashboard (Nginx :8080 in Docker / Vite :5173 dev)
                              │  /api/ and /health (X-API-Key for admin routes)
                              ▼
                      FastAPI Backend (Uvicorn --workers 1)
                        ├── URL validation & offline 18-feature extraction (never fetches target URLs)
                        ├── Layered decision engine:
                        │     1. Confirmed malicious threat intel (never overridden by allowlist)
                        │     2. Administrative blocklist override
                        │     3. Administrative allowlist override (clearly marked non-ML)
                        │     4. Production-guarded ML scoring + Saabas local explanations
                        │        (or advisory experimental ML when explicitly opted in locally)
                        │     5. Safe policy fallback (`uncertain` / `model_unavailable`)
                        ├── SQLite persistence (WAL mode + shutdown checkpoint + scan cache)
                        ├── Rate limiters (stale-bucket pruning + trusted-proxy X-Forwarded-For)
                        └── Security headers + optional fail-closed admin API-key auth
```

### Repository Structure

```text
CEHPOINT-PHISHING-DETECTION/
├── backend/
│   ├── Dockerfile              # python:3.13-slim, non-root user, single worker, healthcheck
│   └── app/
│       ├── main.py             # FastAPI app, routes, lifespan WAL checkpoint, middleware
│       ├── config.py           # Environment-driven Settings (21 CEHPOINT_* vars)
│       ├── features.py         # Offline 18-feature lexical URL extractor (FEATURE_NAMES)
│       ├── security.py         # URL normalization, trusted-proxy IP resolution, rate limiter
│       ├── database.py         # SQLite WAL repo (history, lists, cache, feedback, stats)
│       ├── reputation.py       # Optional threat-intel providers (default: not_configured)
│       ├── decision.py         # Layered precedence, caching, disclaimer & evidence builder
│       ├── explain.py          # Reconciled Saabas Random Forest per-URL explanations
│       ├── model.py            # Training, baselines, guarded loader, metrics JSON reader
│       ├── model_lifecycle.py  # Versioned releases, counterfactual audit, approval & rollback CLI
│       └── schemas.py          # Pydantic request/response contracts
├── frontend/                   # React 18 + Vite 6 + Tailwind 4 + Recharts admin dashboard
│   ├── Dockerfile              # Multi-stage Node 22 build -> Nginx 1.27 SPA + reverse proxy
│   ├── nginx.conf              # /api/ and /health reverse proxy, security headers, SPA fallback
│   ├── src/                    # Pages: Overview, Scanner, History, Lists, Feedback, Model
│   └── tests/                  # Automated frontend tests (4 tests)
├── extension/                  # Chromium Manifest V3 extension (no admin credentials, no innerHTML)
│   ├── manifest.json           # Minimal permissions (storage, tabs) + localhost host permissions
│   ├── background.js           # Service worker (API calls, 3s timeout, bypass tokens, feedback)
│   ├── content.js              # Capture-phase link click interception (Shadow DOM + new-tab safe)
│   ├── warning.{html,js}       # Verdict/evidence interstitial + formatted human-readable labels
│   ├── popup.{html,js}         # Status & backend connection popup
│   ├── options.{html,js}       # Custom backend URL + optional host permission settings
│   ├── shared/                 # config.js, verdict.js, navigation.js
│   └── tests/                  # Automated Node tests (28 tests)
├── datasets/
│   ├── prepare_dataset.py      # Dataset preparation & provenance CLI (tracked in Git)
│   ├── fixtures/               # Tiny synthetic smoke-test CSV fixture (tracked in Git)
│   ├── raw/                    # Raw downloaded datasets (git-ignored, local only)
│   └── processed/              # Prepared CSV splits & metadata (git-ignored, local only)
├── models/
│   ├── experiments/*/model_metadata.json          # Benchmark metrics JSON (tracked in Git)
│   ├── synthetic_smoke_test/model_metadata.json   # Synthetic fixture metadata (tracked in Git)
│   └── **/*.joblib                                # Trained binary artifacts (git-ignored, local only)
├── scripts/
│   └── package_extension.py    # Deterministic MV3 packager + verifier
├── tests/                      # Backend pytest suite (301 tests)
├── docs/                       # Model card, extension setup/checklist, dataset workflow
├── compose.yaml                # Docker Compose deployment (backend + frontend)
├── .env.example                # Deployment environment template (19 active + 2 commented optional vars)
├── .dockerignore               # Root Docker context exclusions
└── requirements.txt            # Exact pinned Python dependencies
```

> **Note on Git exclusions:** Large raw/processed datasets (`datasets/raw/`, `datasets/processed/`), trained `*.joblib` model binaries, SQLite databases (`*.db*`), `venv/`, `node_modules/`, `dist/`, and `.env` are excluded from Git via `.gitignore`. A fresh clone includes `model_metadata.json` for read-only benchmark charts and boots cleanly in `model_unavailable` state.

---

## Quick Start (Local Development)

### Prerequisites
- Python **3.13**
- Node.js **20+** / npm (for React dashboard and Node extension tests)
- Chromium browser (Chrome, Edge, or Brave) to load the extension unpacked

### 1. Backend Setup & Startup

#### Windows (PowerShell)
```powershell
# Create virtual environment (first-time setup on a fresh clone)
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Optional: generate a strong admin API key and enable strict fail-closed auth
python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:CEHPOINT_ADMIN_API_KEY = "<paste-generated-key>"
$env:CEHPOINT_REQUIRE_ADMIN_AUTH = "true"

# Start FastAPI backend (use single worker with SQLite)
.\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

#### Linux / macOS (Bash)
```bash
# Create virtual environment (first-time setup on a fresh clone)
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Optional: generate a strong admin API key and enable strict fail-closed auth
python -c "import secrets; print(secrets.token_urlsafe(32))"
export CEHPOINT_ADMIN_API_KEY="<paste-generated-key>"
export CEHPOINT_REQUIRE_ADMIN_AUTH="true"

# Start FastAPI backend (use single worker with SQLite)
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

Configure the generated key in the backend environment as `CEHPOINT_ADMIN_API_KEY`, then enter the same value in the dashboard **Auth Key** modal (stored in React memory only) to access admin-protected routes.

Verify health: `http://127.0.0.1:8000/health`  
Swagger API docs: `http://127.0.0.1:8000/docs`

> If `CEHPOINT_ADMIN_API_KEY` is omitted and `CEHPOINT_REQUIRE_ADMIN_AUTH=false` (default local dev mode), the backend logs a warning and leaves admin routes unprotected. Always set both variables outside isolated local testing.

### 2. Local Experimental ML Mode (Optional, Not Production-Ready)

By default, `CEHPOINT_ENABLE_EXPERIMENTAL_MODEL=false` and the backend runs in `model_unavailable` mode. If you have the local artifact `models/experiments/exp_a_full_18/random_forest.joblib` (`257.25 MB`, excluded from Git), you can explicitly opt in to **advisory** experimental ML inference locally:

```powershell
# Windows PowerShell
$env:CEHPOINT_ENABLE_EXPERIMENTAL_MODEL = "true"
$env:CEHPOINT_EXPERIMENTAL_MODEL_ID = "exp_a_full_18"
.\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

```bash
# Linux / macOS
export CEHPOINT_ENABLE_EXPERIMENTAL_MODEL=true
export CEHPOINT_EXPERIMENTAL_MODEL_ID=exp_a_full_18
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

**Experimental model guarantees & limitations:**
- Always keeps `production_ready=false` and `is_experimental=true`.
- Never bypasses production promotion gates and always rejects synthetic models.
- Because `exp_a_full_18` has known bare-HTTPS-homepage shortcut bias (e.g., harmless `/about`, `/docs`, or query edits on legitimate sites can receive extreme scores), experimental ML scores are **advisory only**: unless an authoritative threat-intelligence verdict or explicit list override applies, the decision engine keeps `verdict="uncertain"`, `recommended_action="caution"`, and `decision_source="policy_fallback"`.
- Avoid enabling `exp_a_full_18` on memory-constrained free hosts (e.g., Render Free 512 MB RAM) due to the `257.25 MB` joblib artifact size.

### 3. Admin Dashboard Setup & Startup

```powershell
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api` and `/health` to `http://127.0.0.1:8000`.

**Admin dashboard authentication:**
- Click **Auth Key** (top bar), **Enter Admin Key** (banner), or **Configure X-API-Key** (on a 401 state) and paste your `CEHPOINT_ADMIN_API_KEY`.
- The key is stored **in React memory only** (never in `localStorage`, `sessionStorage`, cookies, or `VITE_*` variables) and sent via the `X-API-Key` header on protected routes.
- Dashboard sections: **Overview**, **Scanner**, **History** (with inspection drawer & verdict-aware feedback submission), **Lists** (allowlist/blocklist CRUD), **Feedback** (triage without auto-allowlisting), and **Model** (availability, benchmark-only metrics, shortcut-bias warnings).

### 4. Browser Extension Installation

Rebuild and verify the deterministic release archive:

```powershell
.\venv\Scripts\python.exe scripts\package_extension.py
```

This creates `dist/cehpoint-chromium-extension.zip` containing only runtime extension files, docs, and `RELEASE_MANIFEST.txt` (zero tests, datasets, or secrets).

Load in Chrome/Edge/Brave:
1. Extract `dist/cehpoint-chromium-extension.zip` (or use `extension/` directly).
2. Open `chrome://extensions/` and enable **Developer mode**.
3. Click **Load unpacked** and select the extracted folder.
4. Confirm default backend URL `http://127.0.0.1:8000` in the extension **Options** page (or enter your deployed HTTPS Render backend URL) and click **Test Connection**.

See [docs/extension_setup.md](docs/extension_setup.md) and [docs/extension_manual_test_checklist.md](docs/extension_manual_test_checklist.md) for detailed behavior, custom origin permissions, and browser interception limits.

---

## ML Probability Display Bands & Policy Thresholds

CEHPOINT distinguishes between **ML display probability bands** (used to label the model's phishing probability percentage in the API/UI) and **tri-state decision thresholds** (used by the policy engine for approved models):

| ML Phishing Probability | Display Classification | Meaning |
| --- | --- | --- |
| `<= 0.10` (`<= 10%`) | `LOW RISK` | Fewer phishing indicators detected by ML. **Never guarantees a URL is safe.** |
| `> 0.10` and `< 0.90` | `MODERATE` | Ambiguous / intermediate ML risk estimate. Treat cautiously. |
| `>= 0.90` (`>= 90%`) | `HIGH RISK` | Strong phishing-like lexical pattern estimated by ML. |
| Missing or invalid | `UNVERIFIED` | Model unavailable or returned an invalid score — never treated as `LOW RISK`. |

- When `is_experimental=true` or `production_ready=false`, the UI shows the actual ML probability and band alongside an **Experimental / Not Production-Ready** warning, while keeping the overall security assessment **`UNVERIFIED / CAUTION`** unless independent threat intelligence or security rules establish a stronger verdict.
- Tri-state policy thresholds in `backend/app/config.py` default to `CEHPOINT_LOW_RISK_THRESHOLD=0.35` and `CEHPOINT_HIGH_RISK_THRESHOLD=0.80` (configurable with `0 < low < high < 1`).

---

## Environment Configuration

`backend/app/config.py` supports **21** `CEHPOINT_*` environment variables. `.env.example` provides **19** active deployment defaults plus the **2** experimental ML variables as commented-out optional lines (`CEHPOINT_ENABLE_EXPERIMENTAL_MODEL` and `CEHPOINT_EXPERIMENTAL_MODEL_ID`), since experimental inference is disabled by default for safety.

Copy `.env.example` to `.env` for deployment or export variables directly in your shell. Never commit `.env` or real secrets.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CEHPOINT_ADMIN_API_KEY` | *(unset)* | Secret protecting admin routes via `X-API-Key` (`secrets.compare_digest`). |
| `CEHPOINT_REQUIRE_ADMIN_AUTH` | `false` (`true` in Compose) | Fail closed on startup/`503` if admin key is missing. |
| `CEHPOINT_TRUSTED_PROXIES` | *(empty)* (`172.28.0.0/24` in Compose) | Explicit IP/CIDR allowlist permitted to supply `X-Forwarded-For`. |
| `CEHPOINT_DB_PATH` | `backend/phishing_detection.db` | SQLite database file path (`/app/data/phishing_detection.db` in Compose). |
| `CEHPOINT_MODEL_DIR` | `models/` | Directory containing `releases/` and optional `active_model.json`. |
| `CEHPOINT_EXPERIMENTS_DIR` | `models/experiments/` | Read-only JSON benchmark metrics source for `/api/v1/model/metrics`. |
| `CEHPOINT_REQUIRE_PRODUCTION_MODEL` | `true` | Rejects synthetic and `production_ready != true` artifacts. |
| `CEHPOINT_ENABLE_EXPERIMENTAL_MODEL` | `false` *(commented in `.env.example`)* | Opt-in local advisory inference for `exp_a_full_18` (`production_ready=false`). |
| `CEHPOINT_EXPERIMENTAL_MODEL_ID` | `exp_a_full_18` *(commented in `.env.example`)* | Allowed experimental benchmark model identifier when opted in. |
| `CEHPOINT_HIGH_RISK_THRESHOLD` | `0.80` | Policy threshold for `high_risk` (requires `0 < low < high < 1`). |
| `CEHPOINT_LOW_RISK_THRESHOLD` | `0.35` | Policy threshold below which scores map to `low_risk`. |
| `CEHPOINT_REPUTATION_TIMEOUT_SECONDS` | `1.5` | Timeout for optional external threat-intelligence lookup. |
| `CEHPOINT_REPUTATION_FEED_PATH` | *(unset)* | Optional local CSV/JSON threat-intelligence feed. |
| `CEHPOINT_SAFE_BROWSING_API_KEY` | *(unset)* | Optional Google Safe Browsing v4 API key. |
| `CEHPOINT_MAX_URL_LENGTH` | `8192` | Maximum accepted submitted URL length. |
| `CEHPOINT_ALLOW_PRIVATE_IP_URLS` | `true` | Safe only because URLs are strictly parsed offline and never fetched. |
| `CEHPOINT_RATE_LIMIT_RPM` | `120` | Per-IP sliding-window limit for `POST /api/v1/scan`. |
| `CEHPOINT_FEEDBACK_RATE_LIMIT_RPM` | `30` | Per-IP sliding-window limit for `POST /api/v1/feedback`. |
| `CEHPOINT_CACHE_TTL_SECONDS` | `300` | TTL for cacheable scan verdicts (transient errors never cached). |
| `CEHPOINT_CACHE_MAX_ENTRIES` | `10000` | Bounded scan cache capacity. |
| `CEHPOINT_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Allowed cross-origin browser origins (`http://localhost:8080,http://127.0.0.1:8080` in Compose). |

---

## Hosted Deployment (Render Free + Netlify Free)

For a ₹0 hosted demonstration using the repository on GitHub:

### Backend on Render Free (Web Service)
- **Runtime:** Python `3.13` (set `PYTHON_VERSION=3.13`)
- **Build command:** `pip install -r requirements.txt`
- **Start command:** `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT --workers 1`
- **Required environment variables:**
  - `CEHPOINT_REQUIRE_ADMIN_AUTH=true`
  - `CEHPOINT_ADMIN_API_KEY=<strong-random-secret>`
  - `CEHPOINT_CORS_ORIGINS=https://<your-site>.netlify.app` *(no trailing slash)*
  - `CEHPOINT_ENABLE_EXPERIMENTAL_MODEL=false` *(recommended on Render Free 512 MB RAM)*
- **Persistence caveat:** Render Free uses an **ephemeral filesystem**. SQLite data (`scan_history`, `list_entries`, `feedback_reports`, `scan_cache`) is reset on every redeploy, restart, or spin-down.
- **Cold-start caveat:** Render Free spins down after inactivity; the first request after idle can take ~30–60 seconds. Warm up `/health` before testing with the Chrome extension (whose scan timeout is `3000ms`).

### Frontend on Netlify Free (Static Site)
- **Base directory:** `frontend`
- **Build command:** `npm run build`
- **Publish directory:** `dist`
- **Environment variable:** `VITE_API_BASE_URL=https://<your-render-service>.onrender.com` *(no trailing slash)*
- **Security:** Never add `CEHPOINT_ADMIN_API_KEY` to Netlify environment variables. Enter it in the dashboard's in-memory **Auth Key** modal when viewing admin tabs.

### Chrome Extension with Hosted Backend
1. Open the extension popup → **Settings** (`options.html`).
2. Set **Backend API Base URL** to `https://<your-render-service>.onrender.com`.
3. Click **Save Settings** and approve Chromium's optional host permission prompt.
4. Click **Test Connection** to confirm `/health` responds.

---

## Docker Compose Deployment

> **Verification Disclaimer:** Docker is **not installed** on the development host where this release was prepared. Image builds, container startup, Compose healthcheck transitions, Nginx proxying, admin-auth checks, and SQLite volume persistence across container recreation have **not** been tested live and remain unverified.

On a host with Docker Engine + Compose v2:

```bash
# 1. Create .env and generate a strong admin API key
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(32))"
# Set CEHPOINT_ADMIN_API_KEY in .env

# 2. Validate, build, and start
docker compose config
docker compose up --build -d

# 3. Verify health and dashboard
docker compose ps
curl -s http://localhost:8080/health
curl -s http://localhost:8080/api/v1/model/status
```

Architecture highlights in `compose.yaml`:
- `frontend` (`nginx:1.27-alpine`) exposes `8080:80` and waits on `backend` (`service_healthy`).
- `backend` (`python:3.13-slim`) runs `--workers 1` as non-root user `cehpoint` with **no** host ports published, isolated on `backend_net` (`internal: true`, `172.28.0.0/24`).
- SQLite data persists in named volume `cehpoint_sqlite_data:/app/data` with `stop_grace_period: 15s` for shutdown WAL checkpointing.
- `./models:/app/models:ro` keeps model artifacts read-only inside the container.
- Strict admin auth (`CEHPOINT_REQUIRE_ADMIN_AUTH=true`) is enforced; the admin key is never baked into the frontend image.

---

## Dataset Preparation & ML Model Lifecycle

### Dataset Preparation

`datasets/prepare_dataset.py` builds leak-free, domain-grouped train/test CSV splits with 15-column source provenance and explicit preprocessing contracts. See [docs/dataset_workflow.md](docs/dataset_workflow.md) for the complete schema, source manifest format, timestamp semantics, and UCI PhiUSIIL import workflow (using `--labeled-csv` and `--invert-labeled-csv`, where PhiUSIIL `1=legitimate, 0=phishing` is inverted to project convention `0=legitimate, 1=phishing`).

### Retrain, Audit, Approve, Activate, and Rollback

Training never automatically activates a model. Versioned releases live under `models/releases/<version>/` with active selection controlled solely by `models/active_model.json`.

```powershell
# 1. Retrain and stage a unique experimental release (production_ready stays false)
.\venv\Scripts\python.exe -m backend.app.model_lifecycle retrain `
  --train-csv datasets\processed\train.csv `
  --test-csv datasets\processed\test.csv `
  --fragment-policy preserve `
  --model-dir models

# 2. List staged releases and promotion-gate status
.\venv\Scripts\python.exe -m backend.app.model_lifecycle list --model-dir models

# 3. Explicitly approve and activate (requires passing gates, SHA-256 match, human identity & confirmation)
.\venv\Scripts\python.exe -m backend.app.model_lifecycle activate `
  --model-dir models `
  --version <model_version> `
  --approved-by "<reviewer-name>" `
  --note "<evaluation-rationale>" `
  --confirm-production-approval

# 4. Roll back strictly to a previously approved release
.\venv\Scripts\python.exe -m backend.app.model_lifecycle rollback `
  --model-dir models `
  --version <previously-approved-version> `
  --by "<operator-name>" `
  --reason "<rollback-reason>" `
  --confirm-rollback
```

Promotion gates check: non-synthetic data, exact 18-feature `FEATURE_NAMES` order, zero train/test domain overlap, F1 ≥ `0.92`, FPR ≤ `0.05`, beating `DummyClassifier` and not trailing `LogisticRegression`, and passing the offline counterfactual shortcut-bias audit (max flip rate ≤ `0.20`). See [docs/model_card.md](docs/model_card.md) for dataset licensing, metrics, and shortcut-bias details.

---

## API Endpoints

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` | Public | Liveness status, version, `model_status`, `admin_auth_enabled`. |
| `GET` | `/api/v1/model/status` | Public | Active model status, thresholds, sanitized release list & approval metadata. |
| `GET` | `/api/v1/model/metrics` | Public | Read-only benchmark evaluation JSON (`benchmark_only: true`). |
| `POST` | `/api/v1/scan` | Public (120 RPM) | Layered URL evaluation returning verdict, evidence, explanation, and disclaimer. |
| `POST` | `/api/v1/feedback` | Public (30 RPM) | Submit verdict feedback (never auto-allowlists URLs). |
| `GET` | `/api/v1/history` | Admin (`X-API-Key`) | Paginated scan history with `verdict` / `decision_source` filters. |
| `GET` | `/api/v1/history/{scan_id}` | Admin (`X-API-Key`) | Single stored scan record detail (`404` if missing). |
| `GET` | `/api/v1/stats` | Admin (`X-API-Key`) | Database-derived dashboard statistics and recent activity. |
| `GET` | `/api/v1/feedback` | Admin (`X-API-Key`) | Paginated feedback reports with optional `status` filter. |
| `PATCH` | `/api/v1/feedback/{feedback_id}` | Admin (`X-API-Key`) | Update feedback triage status/notes (never modifies allowlist). |
| `GET` | `/api/v1/lists/{allowlist\|blocklist}` | Admin (`X-API-Key`) | Retrieve allowlist or blocklist rules. |
| `POST` | `/api/v1/lists/{allowlist\|blocklist}` | Admin (`X-API-Key`) | Add/update domain or URL rule (atomically invalidates matching cache). |
| `DELETE` | `/api/v1/lists/{allowlist\|blocklist}/{entry_id}` | Admin (`X-API-Key`) | Delete list rule (atomically invalidates matching cache). |

### Example Scan Request

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.org/docs", "client_source": "api"}'
```

With no approved model and no threat-intelligence provider configured, the response honestly reports `verdict: "uncertain"`, `recommended_action: "caution"`, `decision_source: "policy_fallback"`, `is_verified_threat_intel: false`, and `ml_assessment.status: "model_unavailable"`.

---

## Testing

Verified automated test results (executed locally):

| Component | Command | Verified Result |
| --- | --- | --- |
| Backend (`tests/`) | `.\venv\Scripts\python.exe -m pytest -p no:cacheprovider -q` | **301 passed, 1 warning** (`56.89s`) |
| Frontend (`frontend/tests/`) | `npm --prefix frontend test` | **4 passed, 0 failed** (`9.82s`) |
| Chromium Extension (`extension/tests/`) | `node --test extension/tests/*.test.mjs` | **28 passed, 0 failed** (`0.39s`) |

Additional verification commands:

```powershell
# Frontend production build
npm --prefix frontend run build

# Deterministic extension packaging & verification
.\venv\Scripts\python.exe scripts\package_extension.py
```

---

## Troubleshooting

| Symptom | Likely Cause & Fix |
| --- | --- |
| **HTTP `401` on dashboard (`stats`, `history`, `lists`, `feedback`)** | `CEHPOINT_REQUIRE_ADMIN_AUTH=true` is active and no key is entered in memory yet. Click **Auth Key** / **Enter Admin Key** / **Configure X-API-Key** in the dashboard and paste your `CEHPOINT_ADMIN_API_KEY`. |
| **CORS error in browser console** | `CEHPOINT_CORS_ORIGINS` on the backend does not exactly match your frontend origin (scheme + host + port, no trailing slash), e.g., `https://<your-site>.netlify.app`. |
| **`model_status: "model_unavailable"`** | Expected on fresh clones and default production deployments until an approved release exists in `models/active_model.json` (or local experimental mode is enabled with `exp_a_full_18` present locally). |
| **Render Free cold start / slow first request** | Render Free spins down after inactivity (~30–60s wake-up). Open `https://<your-render-service>.onrender.com/health` once before demoing. |
| **Extension shows Backend Timeout / Unverified** | The extension uses a strict `3000ms` timeout. Confirm the backend is awake and reachable, verify the URL in extension **Settings** (`options.html`), and click **Test Connection**. |

---

## Security Considerations

- **No target-URL fetching (SSRF safe):** URL feature extraction, validation, caching, and the extension never visit, crawl, resolve, or open submitted destination URLs.
- **Confirmed threat intelligence > allowlist:** A confirmed malicious reputation verdict can never be overridden by an allowlist entry.
- **Admin credential isolation:** `CEHPOINT_ADMIN_API_KEY` is compared with `secrets.compare_digest`, kept in memory only in the dashboard, and never embedded in frontend builds or the browser extension.
- **Trusted-proxy spoofing defense:** `X-Forwarded-For` is ignored unless the direct socket peer matches an explicit IP/CIDR in `CEHPOINT_TRUSTED_PROXIES`.
- **Safe DOM rendering & MV3 CSP:** Extension scripts contain zero `innerHTML` or inline script handlers and route all API calls through the background service worker.
- **Defensive headers:** API responses emit `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` / `Pragma: no-cache` on sensitive admin endpoints.
- **Artifact integrity:** Production loading verifies SHA-256 checksums across `active_model.json`, `model_metadata.json`, and `random_forest.joblib`, failing closed to `model_unavailable` on any mismatch.

---

## Known Limitations

1. **No approved production ML model:** Current PhiUSIIL models fail counterfactual invariance due to bare-HTTPS-homepage shortcut bias and remain disabled by default.
2. **Large artifacts excluded from Git:** `datasets/raw/`, `datasets/processed/`, and `*.joblib` binaries (e.g., `exp_a_full_18` at `257.25 MB`) are git-ignored and local-only.
3. **Threat intelligence not configured by default:** Unless an operator supplies a real local threat feed or Google Safe Browsing key, unlisted URLs cannot receive verified reputation checks.
4. **Render Free ephemeral SQLite & cold starts:** Hosted SQLite resets on redeploy/restart/spin-down, and cold starts can exceed the extension's 3-second request timeout.
5. **Docker runtime untested locally:** Live container builds, healthchecks, and persistence tests must still be executed on a Docker-enabled host.
6. **Single-worker SQLite & in-memory rate limiting:** Multi-worker horizontal scaling requires migrating SQLite and rate-limit state to shared services (e.g., PostgreSQL + Redis).
7. **Browser MV3 interception limits:** Address-bar navigation, bookmarks, right-click "Open link in new tab", JS navigations (`window.location`/`window.open`), `<form>` submissions, HTTP redirects, restricted `chrome://` pages, and closed Shadow DOM trees cannot be intercepted pre-navigation.
8. **TLS termination:** Standalone Uvicorn and Nginx configs serve plain HTTP for local/internal deployment; terminate TLS before exposing outside loopback.
9. **Unused packages in `requirements.txt`:** `requests` and `python-whois` remain pinned in `requirements.txt` although not imported by runtime backend code.
