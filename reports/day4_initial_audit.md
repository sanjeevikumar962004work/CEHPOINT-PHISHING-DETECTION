# CEHPOINT Phishing Link Checker — Day 4 Read-Only Initial Audit

**Audit scope:** Read-only repository inspection prior to any Day 4 code, Docker, model, or packaging changes.  
**Audit date:** 2026-12-31  
**Baseline verification run (read-only, executed in session):**
- Backend automated tests (`.\venv\Scripts\python.exe -m pytest -q`): **63 passed, 1 warning** (`StarletteDeprecationWarning` from `httpx==0.29.0` with `starlette.testclient`) across 7 test files (`tests/test_api.py`, `tests/test_api_extensions.py`, `tests/test_cache.py`, `tests/test_decision_architecture.py`, `tests/test_explain.py`, `tests/test_features.py`, `tests/test_training_pipeline.py`).
- Frontend automated tests (`npm --prefix frontend test`): **2 passed** (`frontend/tests/urlDisplay.test.mjs`, `frontend/tests/feedbackOptions.test.mjs`). Note: `npm run build` was not re-run in this read-only audit pass.
- Extension automated tests (`node --test extension\tests\*.test.mjs`): **25 passed** (`extension/tests/verdict.test.mjs`, `navigation.test.mjs`, `ui.test.mjs`, `integration.test.mjs`).
- Live Chrome manual testing (per Day 3 handoff): tested manually by the user for normal clicks, new tabs, middle clicks, backend outage, recovery, feedback, and settings persistence; automated Chrome E2E click-through does not exist in CI.
- Active production model state: **No approved production model loaded** (`models/random_forest.joblib` absent; only unapproved `models/experiments/*` and `models/synthetic_smoke_test/*` with `production_ready: false`). Threat intelligence provider is `not_configured` by default.

---

## Executive Readiness Summary

| # | Requirement Area | Status | Priority |
| --- | --- | --- | --- |
| 1 | Docker Compose (API + Admin Console) | **Missing** | High |
| 2 | Dockerfiles, Dependency Pinning & Env Config | **Partial** (pinned deps exist; Docker files & root `.env.example` missing) | High |
| 3 | API Security, Auth, Rate Limits & Validation | **Implemented** (has reverse-proxy IP & fail-open prod auth gaps) | High |
| 4 | SQLite / Cache Reliability & List Overrides | **Implemented** (needs shutdown WAL checkpoint & conflict/cleanup hardening) | Medium |
| 5 | Sandboxed Page Fetching | **Not Implemented (Intentionally Offline)** — keep non-fetching in API | High (Safety) |
| 6 | Automated Tests (Features, Overrides, API) | **Strong Baseline** (needs Day 4 auth/conflict/promotion/compose tests) | Medium |
| 7 | Retraining CLI + Metrics + Approval Activation | **Partial** (training/metrics CLI exists; safe approval/activation flow missing) | High |
| 8 | Model Artifact Handling & Version Tracking | **Partial** (SHA-256 + `production_ready` guard exist; no version registry/rollback) | Medium |
| 9 | Release Packaging & Clean-Install Readiness | **Partial** (extension ZIP built; `README.md` stale Day 1; no root `.env.example`) | Medium |
| 10 | Remaining Day 3 Integration Defects | **Minor Confirmed Defects** (`extension/warning.js` evidence formatting, etc.) | Medium |

---

## 1. Docker Compose: API and Admin Console Deployment

### Current Implementation & File Paths
- **Missing entirely.** No `docker-compose.yml`, `compose.yaml`, or Nginx reverse-proxy configuration exists anywhere in the repository root, `backend/`, or `frontend/`.
- `frontend/vite.config.js` configures Vite's dev-server proxy for `/api` and `/health` targeting `http://127.0.0.1:8000`, which applies only to `vite dev`, not static production bundles (`frontend/dist/`).
- `frontend/src/api/client.js` reads `import.meta.env.VITE_API_BASE_URL` (default `''`, issuing same-origin `/api/...` and `/health` requests).

### Complete vs. Missing
- **Complete:** Backend binds cleanly via `uvicorn backend.app.main:app` and configures all runtime settings from `CEHPOINT_*` environment variables (`backend/app/config.py`). Frontend API client cleanly supports same-origin relative requests when fronted by a reverse proxy.
- **Missing:** Multi-service `docker-compose.yml` defining `backend` and `frontend` services, named persistent volume for SQLite DB, optional volume mount for `models/`, healthchecks, Nginx config proxying `/api/` and `/health` to `backend:8000`, and container orchestration documentation.

### Security / Reliability Risks
- Running `frontend/dist` inside a separate container port (e.g., `:3000` or `:80`) without Nginx `/api` proxying forces cross-origin CORS configuration (`CEHPOINT_CORS_ORIGINS` currently defaults only to `http://localhost:5173,http://127.0.0.1:5173`) and breaks out-of-the-box deployment.
- Running `uvicorn` with `--workers > 1` in Compose against SQLite + in-memory rate limiters would introduce SQLite `database is locked` write contention and per-worker rate-limit fragmentation.
- Persisting SQLite inside the ephemeral container layer would lose scan history, lists, cache, and feedback reports on `docker compose down` / image rebuild.

### Recommended Minimal Changes
1. Add root `docker-compose.yml` with:
   - `backend` service (`--host 0.0.0.0 --port 8000 --workers 1`), named volume mounted at `/app/data` (`CEHPOINT_DB_PATH=/app/data/phishing_detection.db`), read-only `./models:/app/models:ro` (keeping default behavior honest with `model_unavailable` until an approved release exists), `healthcheck` against `GET /health`.
   - `frontend` service built with Nginx serving `frontend/dist` on port `8080` (or `80`) with a minimal `frontend/nginx.conf` proxying `/api/` and `/health` to `http://backend:8000`.
   - Optional env pass-through via `.env` (`env_file` optional or `${VAR:-default}` syntax) without ever baking `CEHPOINT_ADMIN_API_KEY` into the frontend image.
2. Include `http://localhost:8080` / `http://127.0.0.1:8080` (or document `CEHPOINT_CORS_ORIGINS`) and extension compatibility notes (`http://127.0.0.1:8000` if backend port `8000` is also published locally for Chrome).

### Tests Needed
- Compose config validation (`docker compose config`).
- Container build + boot + HTTP `/health`, `/api/v1/model/status`, `/api/v1/stats` (auth check), and Nginx `/api/` proxy verification + volume persistence check across container recreation (if Docker daemon is available in host environment).

---

## 2. Dockerfiles, Dependency Pinning & Environment Configuration

### Current Implementation & File Paths
- **Dependency pinning (`requirements.txt`, `frontend/package.json`, `frontend/package-lock.json`):**
  - `requirements.txt` pins 13 packages with exact `==`: `fastapi==0.170.2`, `uvicorn==0.58.0`, `pydantic==2.14.4`, `numpy==2.6.0`, `pandas==3.1.2`, `scikit-learn==1.10.0`, `scipy==1.18.1`, `joblib==1.6.0`, `requests==2.34.2`, `tldextract==5.4.0`, `python-whois==0.9.6`, `httpx==0.29.0`, `pytest==9.2.0`.
  - `frontend/package.json` pins React `18.3.1`, Vite `6.2.0`, Tailwind `4.0.9`, Recharts `2.15.1`, Lucide `0.475.0` with `frontend/package-lock.json` present.
  - `backend/app/features.py` instantiates `tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)`, so PSL lookups work 100% offline in read-only containers.
- **Environment config:**
  - `backend/app/config.py` (`load_settings_from_env()`) supports 17 `CEHPOINT_*` environment variables (`CEHPOINT_MODEL_DIR`, `CEHPOINT_REQUIRE_PRODUCTION_MODEL`, `CEHPOINT_DB_PATH`, `CEHPOINT_HIGH_RISK_THRESHOLD`, `CEHPOINT_LOW_RISK_THRESHOLD`, `CEHPOINT_REPUTATION_TIMEOUT_SECONDS`, `CEHPOINT_REPUTATION_FEED_PATH`, `CEHPOINT_SAFE_BROWSING_API_KEY`, `CEHPOINT_MAX_URL_LENGTH`, `CEHPOINT_ALLOW_PRIVATE_IP_URLS`, `CEHPOINT_RATE_LIMIT_RPM`, `CEHPOINT_FEEDBACK_RATE_LIMIT_RPM`, `CEHPOINT_CORS_ORIGINS`, `CEHPOINT_CACHE_TTL_SECONDS`, `CEHPOINT_CACHE_MAX_ENTRIES`, `CEHPOINT_ADMIN_API_KEY`, `CEHPOINT_EXPERIMENTS_DIR`).
  - `frontend/.env.example` exists; `.gitignore` ignores `.env` and `.env.*` (except `!.env.example`).
- **Missing:** `backend/Dockerfile`, `frontend/Dockerfile`, `frontend/nginx.conf`, root `.dockerignore`, and root `.env.example`.

### Security / Reliability Risks
- **Missing `.dockerignore`:** `docker build` from root would copy `venv/`, `datasets/` (large PhiUSIIL/Mendeley files), `models/experiments/` (hundreds of MBs of `.joblib` artifacts), `.git/`, and `backend/phishing_detection.db*` into the build context, leaking local state/DBs and creating multi-GB images.
- **Unused / test packages in `requirements.txt`:** `requests==2.34.2` and `python-whois==0.9.6` are not used in live backend runtime (`backend/app/reputation.py` uses stdlib `urllib.request`; `backend/app/features.py` does no network/WHOIS calls), and `pytest==9.2.0` + `httpx==0.29.0` are test-only. Shipping unused network libraries increases container CVE surface unnecessarily.
- **Missing root `.env.example`:** Operators deploying via Compose or running `uvicorn` have no single template listing all `CEHPOINT_*` variables.
- **Running as root in Docker:** Container Dockerfiles must create a non-root user and ensure writable permissions only on the SQLite data mount.

### Recommended Minimal Changes
1. Create `.dockerignore` excluding `.git/`, `venv/`, `.venv/`, `__pycache__/`, `node_modules/`, `frontend/dist/`, `datasets/raw/`, `datasets/processed/`, `models/experiments/`, `models/synthetic_smoke_test/`, `*.db*`, `reports/`, `.env*`.
2. Create `backend/Dockerfile` (`python:3.13-slim`, non-root user `appuser`, `PYTHONPATH=/app`, copy `requirements.txt` or runtime-trimmed copy preserving pinned versions, `EXPOSES 8000`, default `CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]`).
3. Create `frontend/Dockerfile` (stage 1 `node:22-alpine` with `npm ci && npm run build`; stage 2 `nginx:alpine` copying `dist/` and `nginx.conf`).
4. Add root `.env.example` documenting `CEHPOINT_*` variables with safe defaults and placeholder `CEHPOINT_ADMIN_API_KEY=` (empty or explicitly commented placeholder; never checked-in secret).

### Tests Needed
- Validate `requirements.txt` & offline `tldextract` import inside clean environment / container.
- Verify no `.env`, `*.db`, or `datasets/` are bundled in built images.

---

## 3. API Security, Authentication, Rate Limits & Input Validation

### Current Implementation & File Paths
- **Authentication (`backend/app/main.py` lines `142-167`):** `require_admin_api_key` compares `X-API-Key` using `secrets.compare_digest` against `CEHPOINT_ADMIN_API_KEY` on:
  - `GET /api/v1/history`, `GET /api/v1/history/{scan_id}`
  - `GET/POST /api/v1/lists/{list_type}`, `DELETE /api/v1/lists/{list_type}/{entry_id}`
  - `GET /api/v1/stats`
  - `GET /api/v1/feedback`, `PATCH /api/v1/feedback/{feedback_id}`
- **Public endpoints:** `GET /health`, `GET /api/v1/model/status`, `GET /api/v1/model/metrics`, `POST /api/v1/scan`, `POST /api/v1/feedback`.
- **Rate Limiting (`backend/app/security.py` lines `195-245`, `backend/app/main.py` lines `170-189`):** Separate sliding-window 60s per-IP rate limiters for scans (`120` RPM default) and feedback (`30` RPM default).
- **Input Validation (`backend/app/security.py`, `backend/app/schemas.py`):** Strict `http`/`https` scheme enforcement, `CEHPOINT_MAX_URL_LENGTH` (`8192`) cap, embedded-credential rejection (`username`/`password` in URL), port validation, control-char / whitespace rejection, host & path normalization, strict Pydantic Literal / range checks.
- **CORS (`backend/app/main.py` lines `71-78`):** `CORSMiddleware` with configurable `CEHPOINT_CORS_ORIGINS`, `allow_methods=["GET", "POST", "PATCH", "DELETE"]`, `allow_headers=["Content-Type", "X-API-Key"]`, `allow_credentials=False`.

### Complete vs. Missing / Risks
- **Risk 1 — Fail-open admin auth when `CEHPOINT_ADMIN_API_KEY` is unset:** In `main.py`, if `CEHPOINT_ADMIN_API_KEY` is omitted, admin routes log a warning and remain **unauthenticated** (`UNPROTECTED in local development mode`). In containerized/shared deployments, accidentally omitting the env var exposes all admin endpoints.
- **Risk 2 — Proxy client-IP collapse & unbounded rate-limiter dict:** `get_client_ip()` uses `request.client.host` directly. Behind Nginx (Docker Compose), every client shares Nginx's bridge IP (`172.x.x.x`), causing one user to trigger `429` for everyone unless trusted proxy headers (`X-Forwarded-For` from explicitly configured trusted proxies) are supported or Nginx passes real client IP / rate-limits appropriately. Also `SlidingWindowRateLimiter._buckets` never prunes stale empty IP keys over long uptime.
- **Risk 3 — Missing defensive HTTP headers:** FastAPI does not add `X-Content-Type-Options: nosniff` or `Cache-Control: no-store` on admin API responses.
- **Observation — `GET /api/v1/model/metrics`:** Publicly accessible read-only JSON of training benchmark metrics. Low risk (no PII/secrets), consistent with Day 3 integration design.

### Recommended Minimal Changes
1. Add optional `CEHPOINT_REQUIRE_ADMIN_AUTH` (default `false` for backward-compatible local dev/tests; set `true` in `docker-compose.yml` / `.env.example`) so startup fails fast (`RuntimeError`) if `CEHPOINT_REQUIRE_ADMIN_AUTH=true` and `CEHPOINT_ADMIN_API_KEY` is empty.
2. Prune empty IP buckets periodically in `SlidingWindowRateLimiter` and optionally support `CEHPOINT_TRUSTED_PROXIES` (default empty — never trust spoofable `X-Forwarded-For` from untrusted callers!) so Compose Nginx (`127.0.0.1`/Docker proxy) can forward real client IPs safely without header spoofing.
3. Add a lightweight middleware setting `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` (plus `Cache-Control: no-store` on `/api/v1/history`, `/api/v1/lists`, `/api/v1/stats`, `/api/v1/feedback` responses).

### Tests Needed
- Startup failure when `CEHPOINT_REQUIRE_ADMIN_AUTH=true` with missing/blank `CEHPOINT_ADMIN_API_KEY`.
- `X-Forwarded-For` ignored from untrusted socket IP, honored only when direct peer matches `CEHPOINT_TRUSTED_PROXIES`.
- Security response headers present on `/api/v1/*`.
- Rate limiter stale bucket cleanup check.

---

## 4. SQLite / Cache Reliability & List Override Behaviour

### Current Implementation & File Paths
- **Database (`backend/app/database.py`):**
  - Thread-safe `RLock` around single SQLite connection (`check_same_thread=False`, `timeout=5.0`), `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA foreign_keys=ON`.
  - Additive migrations for `scan_history`, `list_entries`, `scan_cache`, and `feedback_reports`.
  - Atomic cache invalidation inside the same DB lock/transaction on `add_list_entry` and `remove_list_entry` (`_invalidate_cache_for_entry_unlocked`: clears `exact_url` entries or `domain` / subdomain entries matching `normalized_value`).
- **Cache & Precedence (`backend/app/decision.py`):**
  - Cache key hashes `normalized_url`, `model_status`, `model_sha256`, thresholds, and reputation provider signature (`_build_cache_key`), with TTL (`300.0`s) and bounded max entries (`10000` with oldest-expiry eviction).
  - Never caches `timeout`, `unavailable`, or error responses (`_should_cache_outcome`).
  - Precedence strictly enforces:
    1. Confirmed malicious `threat_intelligence` (cannot be bypassed by allowlist!)
    2. `blocklist_override` (exact URL -> domain/subdomain)
    3. `allowlist_override` (exact URL -> domain/subdomain)
    4. Approved `ml_model` / `ml_plus_reputation` / `policy_fallback`.

### Complete vs. Missing / Risks
- **Risk 1 — WAL checkpointing on shutdown:** `Database` commits writes to WAL, and `main.py` has no `lifespan` close/`PRAGMA wal_checkpoint(TRUNCATE)` hook. Clean shutdown checkpointing reduces WAL growth and ensures single-file DB consistency when containers stop or backups are copied.
- **Risk 2 — Expired cache row accumulation:** Expired entries in `scan_cache` are deleted lazily on cache hit or by FIFO cap (`10000`). Periodic cleanup of `expires_at <= now` on write or startup keeps cache DB tidy.
- **Risk 3 — Simultaneous blocklist + allowlist conflict UX:** While runtime `decision.py` safely evaluates `blocklist_override` **before** `allowlist_override`, `POST /api/v1/lists/allowlist` can currently add a domain already on `blocklist` (and vice-versa) silently, and `add_list_entry` reactivating/updating a note behaves cleanly only within the same `list_type`. Note: we should keep `blocklist > allowlist` deterministic and verify via tests; optionally return a conflict warning or preserve current API contract without breaking existing tests.
- **Risk 4 — Multi-worker incompatibility:** SQLite + in-memory rate limiters require single-worker `uvicorn` (`--workers 1`).

### Recommended Minimal Changes
1. Add FastAPI `lifespan` handler calling `app.state.database.close()` (inside `Database.close()`, run `PRAGMA wal_checkpoint(TRUNCATE)` cleanly before `conn.close()`).
2. Add lightweight expired-cache sweep (`DELETE FROM scan_cache WHERE expires_at <= ?`) on startup and periodically inside `put_cached_verdict`.
3. Document `--workers 1` constraint explicitly in Docker Compose / README.

### Tests Needed
- Precedence test: domain/URL present in **both** `blocklist` and `allowlist` must evaluate to `high_risk` / `blocklist_override`, never `allowlist_override`.
- Cache invalidation across domain rule vs subdomain URL (`sub.evil.example` invalidated when `evil.example` added/removed) and persistence after `Database.close()` + reopen (`wal_checkpoint` test).
- Expired cache purge verification.

---

## 5. Sandboxed Page Fetching

### Current Implementation & File Paths
- **Not implemented — intentionally disabled by design.**
- `backend/app/features.py` explicitly states: *"It never visits, fetches, resolves, or opens submitted URLs."* PSL lookups disable remote updates (`suffix_list_urls=(), cache_dir=None`).
- `backend/app/security.py` only validates/normalizes strings locally.
- `backend/app/reputation.py` queries only the configured Safe Browsing endpoint (`https://safebrowsing.googleapis.com/v4/threatMatches:find`) or reads a local threat-feed JSON file (`LocalThreatFeedProvider`); it never connects to submitted destination hosts.
- `extension/content.js` & `extension/background.js` never prefetch or resolve destination links.

### Security & Reliability Assessment
- **Should NOT be implemented inline in the FastAPI backend.** Fetching untrusted target URLs from the API server introduces major attack vectors:
  1. **SSRF against internal network & cloud metadata:** Notably, `backend/app/config.py` defaults `allow_private_ip_urls=True` *precisely because URLs are never fetched* (making local/RFC1918 lexical testing possible without SSRF risk). Fetching URLs with that default—or across HTTP redirects/DNS rebinding—would allow attackers to probe `169.254.169.254`, `127.0.0.1`, or internal Docker Compose services (`http://backend:8000/api/v1/stats`).
  2. **Tracking / reconnaissance leaks:** Fetching unique phishing URLs alerts attackers that a user received/clicked the link or executes time-delayed cloaking payloads.
  3. **DoS / parser vulnerabilities:** Slowloris connections, multi-GB response bodies, gzip bombs, or HTML parser edge cases can starve the single-worker Uvicorn event loop.
- **Note on unused deps:** `requests==2.34.2` and `python-whois==0.9.6` sit unused in `requirements.txt` and should ideally be removed from production runtime dependencies (or moved to an optional extras file) so no accidental/unreviewed HTTP/WHOIS path exists.

### Recommended Minimal Changes
- **Do NOT add live page fetching for Day 4.** Preserve the Day 1–3 offline lexical + reputation-API guarantee.
- Document in `README.md` / architecture docs why page fetching is intentionally excluded and what architectural isolation (dedicated egress-firewalled worker container, DNS pinning + RFC1918/link-local/loopback CIDR block on every resolved IP and redirect hop, disabled cookies/JS, strict response size & timeout caps) would be required if out-of-band sandbox inspection were ever added post-Day 4.
- Remove unused `requests` and `python-whois` from runtime Docker image dependencies if verified unnecessary by tests (`grep` confirms zero project imports—let's keep `requirements.txt` clean or split `requirements-dev.txt`).

### Tests Needed
- Regression assertion (static check or monkeypatched `socket.create_connection` / `urllib.request.urlopen` spy) proving `/api/v1/scan` performs zero outbound connections to submitted target URLs (including private-IP URLs like `http://127.0.0.1:9999/test`).

---

## 6. Automated Tests Inventory (Features, List Overrides, API)

### Current Coverage Observed (`90` total tests run cleanly)
- **Backend (`tests/` — 63 passed):**
  - `tests/test_features.py`: 28-style lexical coverage of all 18 features, malformed inputs, IP/punycode/brand impersonation, zero network access.
  - `tests/test_training_pipeline.py`: PhiUSIIL ingestion, label inversion, domain leakage split checks, baseline/RF pipeline, artifact validation.
  - `tests/test_explain.py`: Saabas Random Forest contribution reconciliation, summary strings, missing/dropped feature handling.
  - `tests/test_decision_architecture.py`: `production_ready: false` / synthetic rejection, `model_unavailable` safe fallback, threat intel > allowlist precedence, list overrides, invalid URLs, DB scan persistence.
  - `tests/test_cache.py`: Cache hit/miss, TTL expiration, URL normalization key consistency, list mutation invalidation, transient error non-caching.
  - `tests/test_api.py`: Core `/health`, `/api/v1/model/status`, `/api/v1/scan`, `/api/v1/lists/*`, `/api/v1/history`, rate limiting.
  - `tests/test_api_extensions.py`: Feedback POST/GET/PATCH, `/api/v1/stats`, `/api/v1/model/metrics`, `/api/v1/history/{scan_id}`, admin `X-API-Key` auth (`secrets.compare_digest`), CORS, feedback rate limits.
- **Frontend (`frontend/tests/` — 2 passed):** `urlDisplay.test.mjs`, `feedbackOptions.test.mjs`.
- **Extension (`extension/tests/` — 25 passed):** `verdict.test.mjs`, `navigation.test.mjs`, `ui.test.mjs`, `integration.test.mjs`.

### Missing Tests Identified for Day 4
1. **Security & deployment edge cases:** Fail-closed admin auth (`CEHPOINT_REQUIRE_ADMIN_AUTH=true`), trusted-proxy rate-limiting (`CEHPOINT_TRUSTED_PROXIES`), security headers, no target-URL network calls on `/api/v1/scan`.
2. **DB & override edge cases:** Simultaneous `blocklist` + `allowlist` rule conflict resolution, expired cache sweep, WAL checkpoint & reopen persistence.
3. **Model lifecycle:** Retraining CLI held-out report generation + unapproved model rejection + explicit two-step promotion/activation + active version metadata tracking + rollback.
4. **Extension defect regression:** Human-readable evidence label/value formatting in `extension/warning.js` + `CHECK_HEALTH` dependency injection in `extension/background.js`.
5. **Frontend tests:** API error parsing (`parseApiErrorDetail`), auth 401 state handling, and production `npm run build` gate.

---

## 7. Retraining Command, Held-Out Evaluation & Safe Model Activation

### Current Implementation & File Paths
- `backend/app/model.py` (`main()` CLI, lines `818-932`):
  - Command: `python -m backend.app.model --train-csv ... --test-csv ... --dataset-metadata ... --output-dir ... [--drop-features ...] [--experiment-name ...]`
  - Performs domain-overlap leakage verification (`assert_no_domain_overlap`), trains `RandomForestClassifier`, evaluates held-out Precision, Recall, F1, ROC-AUC, PR-AUC, FPR, confusion matrix, and compares against `DummyClassifier` + `LogisticRegression` baselines.
  - Saves `random_forest.joblib` and `model_metadata.json` containing SHA-256 checksum, `benchmark_only: True`, `production_ready: False`, and evaluation metrics.
- `backend/app/model.py` (`try_load_production_model`, lines `690-750`):
  - Enforces `require_production_ready=True`: refuses synthetic models, refuses `production_ready != True`, verifies `model_sha256` against the `.joblib` file on disk, validates `FEATURE_NAMES` order.

### Complete vs. Missing
- **Complete:** Reproducible training CLI, zero-leakage validation, honest metric calculation, SHA-256 integrity checks, strict production guard rejecting experimental models.
- **Missing:**
  1. **Integrated counterfactual / shortcut audit in retraining:** Currently shortcut/counterfactual checks exist only as separate experiment data rather than a standard held-out + counterfactual evaluation report produced automatically by every retraining run.
  2. **Safe explicit approval & activation CLI:** There is no command to review a staged experiment's metrics + shortcut warnings and promote an approved non-synthetic model into production (`production_ready: true` + `approved_by` + `approved_at_utc` + `approval_note`) without manually hand-editing JSON or bypassing SHA-256 checks.
  3. **Safety reminder:** Existing PhiUSIIL experiments (`exp_a_full_18`, `exp_b_no_https_17`, `exp_c_no_shortcuts_15`) exhibit documented shortcut bias and must remain `production_ready: false`. Any Day 4 activation tool must support safe approval mechanics **only after explicit human approval**, not auto-promote existing models.

### Recommended Minimal Changes
1. Add a clean CLI/script (e.g., subcommands in `backend/app/model.py` or `backend/app/model_ops.py`: `retrain` and `activate`) that:
   - `retrain`: saves staged candidate artifacts under `models/releases/<version_id>/`, computes held-out metrics + counterfactual bare-domain vs path/query flip rate, outputs full markdown/JSON evaluation summary, and keeps `production_ready: false`.
   - `activate`: requires explicit `--version <version_id>` and `--approved-by` + `--reason` + `--confirm-production-approval` flags, refuses `is_synthetic: true` or missing leakage verification, verifies candidate SHA-256, updates `models/active_model.json` (and/or updates staged/active metadata cleanly with `production_ready: true` + approval audit fields), never touching old `models/experiments/*`.

### Tests Needed
- Retraining CLI outputs valid staged artifacts with `production_ready: false` and accurate held-out metrics.
- Activation CLI refuses synthetic models, tampered SHA-256 files, missing `--confirm-production-approval`, or missing approver metadata.
- Backend `try_load_production_model` loads the activated release cleanly, reports its exact `model_version`, and continues to fall back to `model_unavailable` if no release is active or SHA-256 mismatches.

---

## 8. Model Artifact Handling & Model Version Tracking

### Current Implementation & File Paths
- `backend/app/config.py`: `CEHPOINT_MODEL_DIR` defaults to `models/`. `CEHPOINT_EXPERIMENTS_DIR` defaults to `models/experiments/`.
- `backend/app/model.py`: Looks only for `models/random_forest.joblib` + `models/model_metadata.json` (`DEFAULT_MODEL_PATH`, `DEFAULT_METADATA_PATH`). Currently neither file exists in `models/`; only `models/experiments/exp_a_full_18`, `exp_b_no_https_17`, `exp_c_no_shortcuts_15` (`~270–387 MB` each `.joblib`), and `models/synthetic_smoke_test/` exist.
- `backend/app/main.py` (`/api/v1/model/status`, `/api/v1/model/metrics`): Reports `model_status`, `model_version`, `model_sha256`, `production_ready`, and reads experiment metrics from `models/experiments/`.

### Complete vs. Missing / Risks
- **Missing version registry / rollback:** Single-slot `models/random_forest.joblib` overwrites prior production artifacts with no history or pointer (`models/active_model.json` -> `models/releases/<version>/`).
- **Scikit-learn pickle coupling:** `joblib` serialization depends on `scikit-learn==1.10.0` / `numpy==2.6.0` / Python 3.13 ABI compatibility. While `sklearn_version` is saved in metadata, `load_model_artifacts` does not log/surface an explicit version mismatch check if runtime versions differ.
- **Scan history version traceability:** `scan_history` records `decision_source` and `confidence` / `risk_score`, check whether `model_version` is persisted per scan row (`scan_history` schema in `database.py` stores `model_status` — verify exact columns if adding `model_version` auditability). Let's note verifying `scan_history` schema columns (`model_version` vs `model_status`) as part of minimal DB improvement if needed.

### Recommended Minimal Changes
1. Support optional pointer `models/active_model.json` pointing to `models/releases/<version_id>/` inside `try_load_production_model()` while remaining 100% backward-compatible with direct `model_dir/random_forest.joblib` (so existing tests passing custom temp `model_dir` continue untouched).
2. Add rollback support (`activate --version <previous_version>`) and check `sklearn_version` compatibility warning/error on load.
3. Keep `models/experiments/` excluded from Docker images via `.dockerignore`.

### Tests Needed
- Pointer-based version resolution (`active_model.json` -> `releases/v1` -> switch to `releases/v2` -> rollback to `releases/v1`), plus backward-compatible flat `model_dir` loading.
- SHA-256 tamper rejection on release artifacts.

---

## 9. Release Packaging & Clean-Install Readiness

### Current Implementation & File Paths
- **Extension release artifact:** `dist/cehpoint-chromium-extension.zip` exists (19 runtime files, excluding tests/secrets, ready for `chrome://extensions` unpack).
- **Documentation present:** `docs/extension_setup.md`, `docs/extension_manual_test_checklist.md`, `docs/model_card.md`, `docs/dataset_workflow.md`.
- **Stale documentation:** Root `README.md` (`51` lines) still says *"Status: Initial project structure only. The ML model, feature extraction pipeline, database layer, security controls, and prediction endpoints are not implemented yet."*

### Complete vs. Missing / Risks
- A fresh developer or evaluator cloning the repo and reading `README.md` gets contradictory, outdated setup instructions that omit:
  - Day 3–4 environment variables (`CEHPOINT_ADMIN_API_KEY`, etc.) and missing root `.env.example`
  - Docker Compose startup (`docker compose up --build`)
  - Local dev startup for backend + React Vite dashboard (`frontend/`) + Chrome extension (`dist/cehpoint-chromium-extension.zip`)
  - Honest status of `model_unavailable` & `reputation: not_configured` defaults
- `dist/` is listed in `.gitignore`, meaning clean clones need a reproducible build/package script (e.g., `scripts/package_extension.py` or documented PowerShell/Python command) to regenerate `dist/cehpoint-chromium-extension.zip` deterministically and validate its contents.

### Recommended Minimal Changes
1. Rewrite root `README.md` accurately covering: project status & honest limitations, clean local setup (backend venv + frontend Vite + extension), Docker Compose setup, environment configuration (`.env.example`), retraining/approval CLI, and test commands.
2. Add root `.env.example`.
3. Add a lightweight deterministic extension packager/verifier script (`scripts/package_extension.py`) so `dist/cehpoint-chromium-extension.zip` can be rebuilt and verified on any OS during clean install.

### Tests Needed
- Verify `scripts/package_extension.py` produces a clean archive containing only manifest-referenced runtime files (zero test files, zero `.env` or secret strings).

---

## 10. Remaining Day 3 Integration Defects

### Confirmed Defects Inspected in Source Code
1. **Extension Warning Page — Evidence-Text Formatting Defect (`extension/warning.js` lines `318-334`, `extension/shared/verdict.js` lines `199-243`):**
   - `extension/warning.js` renders raw snake_case backend identifiers verbatim inside `.evidence-meta`:
     - `codeEl.textContent = item.code || 'evidence'` displays raw machine codes like `reputation_not_configured`, `model_unavailable`, `blocklist_domain_match`, `ml_risk_factor_1`, `reputation_note`.
     - `catEl.textContent = item.category || 'signal'` displays raw machine categories like `threat_intel`, `list_override`, `ml_explanation`.
   - `extractGenuineEvidence` in `extension/shared/verdict.js` strips optional `item.value` from backend `EvidenceItem` objects and unconditionally appends `reputation.note` as `reputation_<status>` even when an `evidence` item already explains the same reputation status, producing repetitive notes on `uncertain` interstitials.
   - **Minimal fix:** Map known `category` / `code` strings to concise human-readable labels (falling back cleanly to title-cased words without underscores, strictly via `textContent`), optionally render concise formatted `item.value` if present, and avoid appending duplicate reputation boilerplate if `evidence` already contains a `threat_intel` item with equivalent meaning—without inventing any evidence.

2. **Extension Health-Check Testability (`extension/background.js` lines `425-445` & `530-560`):**
   - `routeRuntimeMessage` dispatches `CHECK_HEALTH` -> `handleCheckHealth()` without passing `deps`, unlike `SCAN_URL`, `GET_WARNING`, and `SUBMIT_FEEDBACK`. Passing `deps` makes `CHECK_HEALTH` cleanly unit-testable.

3. **Frontend Production Proxy / CORS Origin Alignment (`frontend/vite.config.js`, `frontend/src/api/client.js`, `backend/app/config.py`):**
   - Same-origin `/api` & `/health` calls work under Vite dev (`:5173`), but fail if `frontend/dist` is served on another port (`vite preview :4173` or Docker Nginx) without either Nginx proxying `/api` + `/health` OR adding that origin to `CEHPOINT_CORS_ORIGINS`.

4. **Root `README.md` Stale Day 1 Content:** Covered in Section 9 above.

---

## Recommended Day 4 Implementation Order (Awaiting User Approval)

1. **Fix confirmed Day 3 integration defect first:** Format evidence labels cleanly in `extension/warning.js` & `extension/shared/verdict.js` + `CHECK_HEALTH` `deps` cleanup + add unit tests + update `dist/cehpoint-chromium-extension.zip` via reproducible packaging script.
2. **Backend Day 4 hardening:**
   - Optional `CEHPOINT_REQUIRE_ADMIN_AUTH` fail-closed mode + `CEHPOINT_TRUSTED_PROXIES` rate-limit support + bucket pruning + security headers.
   - SQLite shutdown `PRAGMA wal_checkpoint(TRUNCATE)` in FastAPI `lifespan` + expired cache cleanup.
   - Model artifact version tracking (`models/releases/<version>` + `models/active_model.json` pointer) and safe two-step `retrain` -> explicit human `activate` workflow (preserving `production_ready: false` on all existing unapproved models).
3. **Containerization & Environment Packaging:**
   - `.dockerignore`, root `.env.example`, `backend/Dockerfile`, `frontend/nginx.conf`, `frontend/Dockerfile`, `docker-compose.yml`.
4. **Documentation & Full Verification:**
   - Update `README.md`, add Day 4 automated tests, re-run full backend `pytest`, frontend `npm test` + `npm run build`, extension `node --test`, and Compose/container validation (where Docker is available on host).
