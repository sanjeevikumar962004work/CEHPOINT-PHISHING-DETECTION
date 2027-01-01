# CEHPOINT Phishing Link Checker

A full-stack, security-hardened **phishing URL detection platform** built with FastAPI, SQLite, React + Vite, a Chromium Manifest V3 browser extension, and a versioned Random Forest ML lifecycle pipeline.

> **Important Status & Honesty Notice (`NOT PRODUCTION-READY`):**
> - **No approved production ML model is currently activated.** The backend boots in explicit `model_unavailable` state (`models/active_model.json` is absent).
> - Existing offline PhiUSIIL benchmark experiments (`exp_a_full_18`, `exp_b_no_https_17`, `exp_c_no_shortcuts_15`) exhibit severe **bare-HTTPS-homepage shortcut bias** (`93.9%–100%` flip rate on harmless counterfactual URL edits; see [model_card.md](docs/model_card.md) and [phiusiil_shortcut_experiment.md](reports/phiusiil_shortcut_experiment.md)). They are strictly blocked from live inference.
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
                              │  Same-origin /api/ and /health (X-API-Key for admin routes)
                              ▼
                      FastAPI Backend (Uvicorn --workers 1)
                        ├── URL validation & offline 18-feature extraction (never fetches target URLs)
                        ├── Layered decision engine:
                        │     1. Confirmed malicious threat intel (never overridden by allowlist)
                        │     2. Administrative blocklist override
                        │     3. Administrative allowlist override (clearly marked non-ML)
                        │     4. Production-guarded ML scoring + Saabas local explanations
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
│       ├── config.py           # Environment-driven Settings (19 CEHPOINT_* vars)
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
│   └── tests/                  # Automated frontend regression tests
├── extension/                  # Chromium Manifest V3 extension (no admin credentials, no innerHTML)
│   ├── manifest.json           # Minimal permissions (storage, tabs) + localhost host permissions
│   ├── background.js           # Service worker (API calls, 3s timeout, bypass tokens, feedback)
│   ├── content.js              # Capture-phase link click interception (Shadow DOM + new-tab safe)
│   ├── warning.{html,js}       # Verdict/evidence interstitial + formatted human-readable labels
│   ├── popup.{html,js}         # Status & backend connection popup
│   ├── options.{html,js}       # Custom backend URL + optional host permission settings
│   ├── shared/                 # config.js, verdict.js, navigation.js
│   └── tests/                  # Automated Node tests (28 tests)
├── datasets/                   # Dataset prep CLI (prepare_dataset.py) & raw/processed data
├── models/                     # Unapproved experiments + synthetic smoke test; versioned releases dir
├── scripts/
│   └── package_extension.py    # Deterministic MV3 packager + verifier
├── tests/                      # Backend pytest suite (78 tests)
├── docs/                       # Model card, extension setup/checklist, dataset workflow
├── reports/                    # Day 2–5 audits, experiments, and implementation reports
├── compose.yaml                # Docker Compose deployment (backend + frontend)
├── .env.example                # Complete deployment environment template (no secrets)
├── .dockerignore               # Root Docker context exclusions
└── requirements.txt            # Exact pinned Python dependencies
```

---

## Quick Start (Local Development)

### Prerequisites
- Python **3.13** (existing `venv/` on Windows PowerShell)
- Node.js **20+** / npm (for React dashboard and Node extension tests)
- Chromium browser (Chrome, Edge, or Brave) to load the extension unpacked

### 1. Backend Setup & Startup

```powershell
# Activate virtual environment (or call .\venv\Scripts\python.exe directly)
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Optional: configure admin API key and strict fail-closed auth
$env:CEHPOINT_ADMIN_API_KEY = "replace-with-a-strong-random-key"
$env:CEHPOINT_REQUIRE_ADMIN_AUTH = "true"

# Start FastAPI backend (use single worker with SQLite)
.\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

Verify health: `http://127.0.0.1:8000/health`  
Swagger API docs: `http://127.0.0.1:8000/docs`

> If `CEHPOINT_ADMIN_API_KEY` is omitted and `CEHPOINT_REQUIRE_ADMIN_AUTH=false` (default local dev mode), the backend logs a warning and leaves admin routes unprotected. Always set both variables outside isolated local testing.

### 2. Admin Dashboard Setup & Startup

```powershell
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api` and `/health` to `http://127.0.0.1:8000`.

**Admin dashboard authentication:**
- Enter your `CEHPOINT_ADMIN_API_KEY` in the dashboard API key input.
- The key is stored **in memory only** (never in `localStorage`, `sessionStorage`, or `VITE_*` variables) and sent via the `X-API-Key` header on protected routes.
- Dashboard sections: **Overview**, **Scanner**, **History** (with inspection drawer & verdict-aware feedback submission), **Lists** (allowlist/blocklist CRUD), **Feedback** (triage without auto-allowlisting), and **Model** (availability, benchmark-only metrics, shortcut-bias warnings).

### 3. Browser Extension Installation

Rebuild and verify the deterministic release archive:

```powershell
.\venv\Scripts\python.exe scripts\package_extension.py
```

This creates `dist/cehpoint-chromium-extension.zip` containing only runtime extension files, docs, and `RELEASE_MANIFEST.txt` (zero tests, datasets, or secrets).

Load in Chrome/Edge/Brave:
1. Extract `dist/cehpoint-chromium-extension.zip` (or use `extension/` directly).
2. Open `chrome://extensions/` and enable **Developer mode**.
3. Click **Load unpacked** and select the extracted folder.
4. Confirm default backend URL `http://127.0.0.1:8000` in the extension **Options** page and click **Test Connection**.

See [docs/extension_setup.md](docs/extension_setup.md) and [docs/extension_manual_test_checklist.md](docs/extension_manual_test_checklist.md) for detailed behavior, custom origin permissions, and browser interception limits.

---

## Environment Configuration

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
| `CEHPOINT_HIGH_RISK_THRESHOLD` | `0.80` | ML threshold for `high_risk` (requires `0 < low < high < 1`). |
| `CEHPOINT_LOW_RISK_THRESHOLD` | `0.35` | ML threshold below which scores map to `low_risk`. |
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
- Note: Using `CEHPOINT_SAFE_BROWSING_API_KEY` inside Compose requires granting outbound egress to `backend` (since `backend_net` is `internal: true`). Using the Chromium extension against Docker-only Compose requires pointing extension Settings to `http://localhost:8080`.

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

## ML Model Lifecycle (Retrain, Audit, Approve, Activate, Rollback)

Training never automatically activates a model. Versioned releases live under `models/releases/<version>/` with active selection controlled solely by `models/active_model.json`.

```powershell
# 1. Retrain and stage a unique experimental release (production_ready stays false)
.\venv\Scripts\python.exe -m backend.app.model_lifecycle retrain `
  --train-csv datasets\processed\train.csv `
  --test-csv datasets\processed\test.csv `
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

Promotion gates check: non-synthetic data, exact 18-feature `FEATURE_NAMES` order, zero train/test domain overlap, F1 ≥ `0.92`, FPR ≤ `0.05`, beating `DummyClassifier` and not trailing `LogisticRegression`, and passing the offline counterfactual shortcut-bias audit (max flip rate ≤ `0.20`). See [reports/day4_phase3.md](reports/day4_phase3.md) for full details.

---

## Testing

```powershell
# Backend test suite (includes features, pipeline, explainability, cache, API, security, lifecycle)
.\venv\Scripts\python.exe -m pytest -v

# Frontend tests & production build
npm --prefix frontend test
npm --prefix frontend run build

# Browser extension automated tests
node --test extension\tests\*.test.mjs

# Deterministic extension packaging & verification
.\venv\Scripts\python.exe scripts\package_extension.py
```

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

1. **No approved production ML model:** Current PhiUSIIL models fail counterfactual invariance due to bare-HTTPS-homepage shortcut bias and remain disabled. A balanced, modern, full-URL external dataset is required before training a production candidate.
2. **Threat intelligence not configured by default:** Unless an operator supplies a real local threat feed or Google Safe Browsing key, unlisted URLs cannot receive verified reputation checks.
3. **Docker runtime untested locally:** Live container builds, healthchecks, and persistence tests must still be executed on a Docker-enabled host.
4. **Single-worker SQLite & in-memory rate limiting:** Multi-worker horizontal scaling requires migrating SQLite and rate-limit state to shared services (e.g., PostgreSQL + Redis).
5. **Browser MV3 interception limits:** Address-bar navigation, bookmarks, right-click "Open link in new tab", JS navigations (`window.location`/`window.open`), `<form>` submissions, HTTP redirects, restricted `chrome://` pages, and closed Shadow DOM trees cannot be intercepted pre-navigation.
6. **TLS termination:** Standalone Uvicorn and Nginx configs serve plain HTTP for local/internal deployment; terminate TLS before exposing outside loopback.
7. **Unused packages in `requirements.txt`:** `requests` and `python-whois` remain pinned in `requirements.txt` although not imported by runtime backend code.
