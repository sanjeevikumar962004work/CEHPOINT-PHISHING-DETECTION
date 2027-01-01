# CEHPOINT Day 4 — Phase 4: Docker & Deployment Report

**Status:** Deployment configuration files created and statically validated. **Live Docker build/runtime verification was NOT RUN because Docker is not installed on this host.**  
**Scope adherence:** No ML training logic, model artifacts, browser extension files, or frontend source logic were modified. No model was activated. No external target-URL fetching was introduced. Root `README.md` / release work was not started.

---

## 1. Files Created

- `.dockerignore` — Root build-context exclusion list excluding `.git`, `venv`/`.venv`, `.env*` (keeping `.env.example`), `datasets/`, `*.csv`, `*.zip`, SQLite files (`*.db*`, `*.sqlite*`), `models/`, `node_modules/`, `frontend/dist/`, `dist/`, caches, `tests/`, `reports/`, `docs/`, `scripts/`, and `extension/`.
- `frontend/.dockerignore` — Frontend build-context exclusion list excluding `node_modules/`, `dist/`, `tests/`, `.env*`, `.gitkeep`, and logs.
- `backend/Dockerfile` — `python:3.13-slim` container installing exact pinned `requirements.txt`, running as unprivileged user `cehpoint`, copying only `backend/app/`, creating `/app/data` and `/app/models`, defining a Python stdlib `HEALTHCHECK` against `http://127.0.0.1:8000/health`, and starting Uvicorn on `0.0.0.0:8000` with **`--workers 1`**.
- `frontend/Dockerfile` — Multi-stage build (`node:22-alpine` running `npm ci` + `npm run build` with `VITE_API_BASE_URL=""` and zero secrets -> `nginx:1.27-alpine` serving `/usr/share/nginx/html` on port `80` with `HEALTHCHECK`).
- `frontend/nginx.conf` — Production SPA server with `server_tokens off`, defensive headers (`X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`), `client_max_body_size 1m`, timeouts, `/api/` and `/health` reverse proxies to `http://backend:8000` forwarding `Host`, `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto`, immutable caching for `/assets/`, and `no-cache` SPA fallback for `/`.
- `compose.yaml` — Two-service Compose stack (`backend` + `frontend`) with `cehpoint_sqlite_data` named volume (`/app/data`), read-only `./models:/app/models:ro` mount, internal isolated network `backend_net` (`internal: true`, `172.28.0.0/24`), external `frontend_net` exposing only `8080:80`, strict admin authentication (`CEHPOINT_REQUIRE_ADMIN_AUTH: "true"` and required `CEHPOINT_ADMIN_API_KEY`), `CEHPOINT_TRUSTED_PROXIES: 172.28.0.0/24`, `restart: unless-stopped`, `stop_grace_period: 15s`, and `depends_on: backend: condition: service_healthy`.
- `.env.example` — Complete template documenting all 19 `CEHPOINT_*` environment variables with safe defaults and zero real secrets.
- `reports/day4_phase4.md` — This report.

---

## 2. Container Architecture

```text
Browser / Operator (http://localhost:8080)
        │
        ▼  [frontend_net — port 8080:80]
┌───────────────────────────────┐
│  frontend (nginx:1.27-alpine) │  SPA static assets + reverse proxy
│  - /        -> index.html     │  (no admin key baked into image)
│  - /api/*   -> backend:8000   │
│  - /health  -> backend:8000   │
└───────────────┬───────────────┘
                │  [backend_net — internal: true, 172.28.0.0/24]
                ▼  (NOT exposed to host ports)
┌───────────────────────────────┐
│  backend (python:3.13-slim)   │  Uvicorn (--workers 1, user: cehpoint)
│  - CEHPOINT_REQUIRE_ADMIN_AUTH│  = true (fail-closed)
│  - CEHPOINT_TRUSTED_PROXIES   │  = 172.28.0.0/24 (Nginx subnet)
│  - /app/data   (named volume) │  <- cehpoint_sqlite_data (SQLite + WAL)
│  - /app/models (read-only)    │  <- ./models:ro (model_unavailable by default)
└───────────────────────────────┘
```

Key safety guarantees:
- Backend is never exposed directly to the host network; all dashboard calls are same-origin through Nginx (`/api/` and `/health`).
- `CEHPOINT_ADMIN_API_KEY` is never passed to the frontend Vite build or Nginx container.
- Health check (`/health`) requires no admin authentication and returns `model_status: "model_unavailable"` when no approved release exists.
- `./models:/app/models:ro` prevents containers from mutating model artifacts or promoting experimental models automatically.
- `stop_grace_period: 15s` allows FastAPI `lifespan` shutdown to checkpoint SQLite WAL cleanly.

---

## 3. Environment Configuration

All 19 `CEHPOINT_*` configuration variables read by `backend/app/config.py` are documented in `.env.example`:
- **Auth & proxy:** `CEHPOINT_ADMIN_API_KEY`, `CEHPOINT_REQUIRE_ADMIN_AUTH`, `CEHPOINT_TRUSTED_PROXIES`
- **Storage & models:** `CEHPOINT_DB_PATH`, `CEHPOINT_MODEL_DIR`, `CEHPOINT_EXPERIMENTS_DIR`, `CEHPOINT_REQUIRE_PRODUCTION_MODEL`
- **Thresholds:** `CEHPOINT_HIGH_RISK_THRESHOLD`, `CEHPOINT_LOW_RISK_THRESHOLD`
- **Threat intel (optional):** `CEHPOINT_REPUTATION_TIMEOUT_SECONDS`, `CEHPOINT_REPUTATION_FEED_PATH`, `CEHPOINT_SAFE_BROWSING_API_KEY`
- **Validation:** `CEHPOINT_MAX_URL_LENGTH`, `CEHPOINT_ALLOW_PRIVATE_IP_URLS`
- **Rate limiting:** `CEHPOINT_RATE_LIMIT_RPM`, `CEHPOINT_FEEDBACK_RATE_LIMIT_RPM`
- **Cache:** `CEHPOINT_CACHE_TTL_SECONDS`, `CEHPOINT_CACHE_MAX_ENTRIES`
- **CORS:** `CEHPOINT_CORS_ORIGINS`

Generate a strong local secret before starting Compose:
```powershell
Copy-Item .env.example .env
.\venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
# Paste generated value into CEHPOINT_ADMIN_API_KEY inside .env
```

---

## 4. Docker Commands (For Docker-Enabled Hosts)

```bash
# Validate interpolated Compose config
docker compose config

# Build and start detached
docker compose up --build -d

# Check container health and status
docker compose ps
curl -s http://localhost:8080/health
curl -s http://localhost:8080/api/v1/model/status

# Verify strict admin auth (401 without key, 200 with key)
curl -i http://localhost:8080/api/v1/stats
curl -i -H "X-API-Key: $CEHPOINT_ADMIN_API_KEY" http://localhost:8080/api/v1/stats

# Stop cleanly (SQLite volume persists across recreation)
docker compose down
docker compose up -d
```

---

## 5. Exact Verification Results

### Docker Runtime Availability
- `Get-Command docker`, `docker version`, `docker compose version`: **NOT FOUND** (`The term 'docker' is not recognized`).
- **Not run (requires Docker daemon):** `docker compose config`, image builds, container boot/healthcheck wait, live Nginx proxy requests, admin-auth container check, container recreation persistence check, and container log secret inspection.

### Static Validation (Executed)
- Verified all deployment files exist: `.dockerignore` (`665` B), `frontend/.dockerignore`, `.env.example` (`2,619` B), `compose.yaml` (`2,492` B), `backend/Dockerfile` (`1,291` B), `frontend/Dockerfile` (`771` B), `frontend/nginx.conf` (`1,972` B).
- Verified `compose.yaml` enforces `CEHPOINT_REQUIRE_ADMIN_AUTH: "true"`, required `CEHPOINT_ADMIN_API_KEY`, `condition: service_healthy`, `cehpoint_sqlite_data:/app/data`, `./models:/app/models:ro`, `internal: true` on `backend_net` (`172.28.0.0/24`), `8080:80` on `frontend`, and zero host `ports:` on `backend`.
- Verified `backend/Dockerfile` uses `--workers 1`, non-root `USER cehpoint`, and `HEALTHCHECK`.
- Verified `frontend/Dockerfile` contains zero `ADMIN_API_KEY` / `X-API-Key` references and builds with `VITE_API_BASE_URL=""`.
- Verified `frontend/nginx.conf` brace balance and `/api/`, `/health`, SPA fallback, and `X-Forwarded-For` proxy rules.
- Verified `.env.example` documents all **19/19** `CEHPOINT_*` environment variables discovered in `backend/app/config.py`.
- Note: `PyYAML` is not installed in `venv`, so strict YAML AST parsing was skipped.

### Regression Test Suites (Executed)
Command:
```powershell
.\venv\Scripts\python.exe -m pytest -v; Write-Output "---FRONTEND---"; npm --prefix frontend test; Write-Output "---EXTENSION---"; node --test extension\tests\*.test.mjs
```
- **Backend (`.\venv\Scripts\python.exe -m pytest -v`):** **78 passed, 0 failed, 0 skipped, 1 warning in 9.83s** (`StarletteDeprecationWarning` from `httpx` with `starlette.testclient`).
- **Frontend (`npm --prefix frontend test`):** **2 passed, 0 failed, 0 skipped, 0 cancelled** (`3381.5462` ms).
- **Extension (`node --test extension\tests\*.test.mjs`):** **28 passed, 0 failed, 0 skipped, 0 cancelled** (`155.8909` ms).

---

## 6. Known Limitations

1. **Docker runtime not verified on this host:** Docker Desktop / Engine is absent here, so live image builds, runtime container networking, `nginx -t`, healthcheck transitions, and container-recreation DB persistence remain **untested** until run on a Docker-enabled host.
2. **External Threat Intelligence egress vs. internal network isolation:** `backend_net` sets `internal: true` to isolate the backend from outbound traffic. If an operator later configures `CEHPOINT_SAFE_BROWSING_API_KEY`, an egress-capable network must be explicitly added for the backend.
3. **Browser extension connectivity under Docker-only backend:** Because `backend` publishes no host ports in `compose.yaml`, operators using the Chromium extension against the Docker stack should configure the extension's Settings backend URL to `http://localhost:8080` (granting optional host permission to Nginx, which proxies `/api/` and `/health`) — or publish `127.0.0.1:8000:8000` intentionally if local direct access is desired.
4. **TLS termination:** Nginx listens on plain HTTP port `80` (`localhost:8080`) for local/internal deployment. Place a TLS-terminating reverse proxy or certificate config in front before exposing outside loopback.
5. **No approved production ML model loaded:** `models/` continues to contain unapproved experiments only; Compose keeps the stack honestly in `model_unavailable` state.
6. **Unused packages in `requirements.txt`:** `requests` and `python-whois` remain pinned in `requirements.txt` (not imported by runtime backend code).
