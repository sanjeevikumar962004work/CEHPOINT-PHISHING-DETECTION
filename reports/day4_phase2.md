# CEHPOINT Day 4 — Phase 2: Backend Security & Reliability Hardening Report

**Status:** Complete (not production-ready — no approved production ML model is loaded and threat intelligence is `not_configured` by default).  
**Scope adherence:** No frontend files, browser extension files, ML model artifacts, or training logic were modified. Zero external target-URL fetching was introduced. Docker and model lifecycle phases were not started.

---

## 1. Files Changed & Created

### Modified
- `backend/app/config.py` — Added `require_admin_auth: bool = False` (`CEHPOINT_REQUIRE_ADMIN_AUTH`) and `trusted_proxies: tuple[str, ...] = ()` (`CEHPOINT_TRUSTED_PROXIES`). Added `Settings.__post_init__` validation enforcing fail-fast rejection when `require_admin_auth=True` and `admin_api_key` is missing/empty, and validating every trusted-proxy entry with `ipaddress.ip_network(..., strict=False)`.
- `backend/app/security.py` — Added `resolve_client_ip(direct_host, x_forwarded_for, trusted_proxies)` with strict right-to-left proxy-chain traversal; replaced `defaultdict` in `SlidingWindowRateLimiter` with a bounded-cleanup `dict`, injectable `clock`, `prune_interval_seconds`, `active_client_count`, and `prune_expired()` deleting stale empty buckets without resetting active limits.
- `backend/app/database.py` — Added idempotent `DetectionDatabase.close()` with `checkpoint_wal("TRUNCATE")` for file-backed SQLite DBs; added `_purge_expired_cache_unlocked()` and public `purge_expired_cache()` called on initialization and during `put_cached_verdict()`; removed duplicated inline `DELETE` in `put_cached_verdict()`.
- `backend/app/main.py` — Added fail-closed startup check (`RuntimeError`) and defense-in-depth `503 Service Unavailable` inside `require_admin_api_key` when `require_admin_auth=True` and `admin_api_key` is missing; wired `resolve_client_ip` into `POST /api/v1/scan` and `POST /api/v1/feedback`; added `add_security_headers` HTTP middleware inside `CORSMiddleware` setting `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` / `Pragma: no-cache` on sensitive admin endpoints (`/api/v1/history*`, `/api/v1/lists*`, `/api/v1/stats*`, and `GET`/`PATCH` `/api/v1/feedback*`).

### Created
- `tests/test_security_hardening.py` — 9 automated tests covering fail-closed admin auth, local dev preservation, trusted/untrusted proxy parsing and API rate-limit isolation, stale rate-limiter bucket pruning, security headers + CORS preservation, SQLite lifespan shutdown/WAL checkpoint/reopen, expired cache cleanup, and SSRF/no-outbound-network regression.
- `reports/day4_phase2.md` — This report.

---

## 2. Security Improvements

1. **Fail-Closed Admin Auth Option:** Strict mode (`CEHPOINT_REQUIRE_ADMIN_AUTH=true`) refuses startup when `CEHPOINT_ADMIN_API_KEY` is missing or blank and returns `503` inside `require_admin_api_key` as defense-in-depth if settings are mutated at runtime. Default `false` preserves existing local development behavior (logging an explicit unprotected-mode warning).
2. **Spoof-Resistant Trusted Proxy Resolution:** Arbitrary client-supplied `X-Forwarded-For` headers are completely ignored unless `request.client.host` matches an explicit IP/CIDR in `CEHPOINT_TRUSTED_PROXIES`. When trusted, headers are walked right-to-left stopping on malformed hops so attacker-injected leftmost IPs cannot bypass rate limits.
3. **Rate-Limiter Memory Safety:** `SlidingWindowRateLimiter` now deletes empty/expired client buckets both on periodic intervals inside `allow()` and via `prune_expired()`, preserving active window counts while preventing unbounded dictionary growth. Existing limits (`120` scan RPM, `30` feedback RPM) are unchanged.
4. **Defensive Response Headers (CORS Intact):** Every response includes `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. Sensitive admin endpoints (including `401` and `503` errors) include `Cache-Control: no-store` and `Pragma: no-cache`. `CORSMiddleware` remains outermost so preflight `OPTIONS` and cross-origin headers work identically.
5. **Safe SQLite WAL Lifecycle:** FastAPI `lifespan` shutdown invokes idempotent `DetectionDatabase.close()`, running `PRAGMA wal_checkpoint(TRUNCATE)` for file-backed SQLite databases (handling `OperationalError` gracefully if busy/read-only) before closing the connection so clean reopens preserve all committed data.
6. **Expired Cache Cleanup:** `purge_expired_cache()` runs on database initialization and during cache writes (`put_cached_verdict`), keeping TTL, cache key derivation, `max_entries` cap, and list-mutation invalidation behavior unchanged.
7. **SSRF Safety Regression:** Verified via monkeypatched `socket.create_connection`, `socket.getaddrinfo`, `urllib.request.urlopen`, and `requests.request`/`requests.get` that `POST /api/v1/scan` performs zero outbound calls even for loopback (`127.0.0.1`), cloud-metadata (`169.254.169.254`), and redirect-style URLs.

---

## 3. Configuration Variables Added

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `CEHPOINT_REQUIRE_ADMIN_AUTH` | bool | `false` | When `true`, startup fails closed (`ValueError` / `RuntimeError`) if `CEHPOINT_ADMIN_API_KEY` is missing or empty, and `require_admin_api_key` returns `503` as defense-in-depth. |
| `CEHPOINT_TRUSTED_PROXIES` | comma-separated IP/CIDR list | *(empty)* | Explicit reverse-proxy IPs/CIDRs permitted to supply `X-Forwarded-For` client IP headers. Empty means never trust forwarded headers. |

---

## 4. Tests Executed & Exact Results

Command executed:
```powershell
.\venv\Scripts\python.exe -m pytest -v; Write-Output "---FRONTEND---"; npm --prefix frontend test; Write-Output "---EXTENSION---"; node --test extension\tests\*.test.mjs
```

- **Backend pytest (`.\venv\Scripts\python.exe -m pytest -v`):** **72 passed, 0 failed, 0 skipped, 1 warning in 7.54s** (`StarletteDeprecationWarning` from `httpx` with `starlette.testclient`).
- **Frontend tests (`npm --prefix frontend test`):** **2 passed, 0 failed, 0 skipped, 0 cancelled** (`4132.504` ms).
- **Extension tests (`node --test extension\tests\*.test.mjs`):** **28 passed, 0 failed, 0 skipped, 0 cancelled** (`146.2666` ms).

---

## 5. Known Limitations

1. **In-memory rate limiting:** `SlidingWindowRateLimiter` is process-local and resets on restart. Multi-worker deployments (`--workers > 1`) would not share rate-limit state; single-worker execution remains required with SQLite + in-memory limiters.
2. **No approved production ML model / Threat Intel:** Existing PhiUSIIL experiments remain `production_ready: false`, and Threat Intelligence defaults to `not_configured`.
3. **Unbounded historical tables:** `scan_history` and `feedback_reports` do not yet enforce automated retention/archival pruning.
4. **Simultaneous allowlist + blocklist UX:** Runtime precedence safely favors `blocklist_override` over `allowlist_override`, though the API still allows storing matching entries in both lists without a conflict warning.

---

## 6. Unresolved Security Concerns

- **Default local-dev auth mode remains open if operator forgets `CEHPOINT_REQUIRE_ADMIN_AUTH=true`:** To preserve existing local dev/test compatibility, `CEHPOINT_REQUIRE_ADMIN_AUTH` defaults to `false`. Container/deployment configs (next phase) should explicitly enable `CEHPOINT_REQUIRE_ADMIN_AUTH=true` and require `CEHPOINT_ADMIN_API_KEY`.
- **TLS termination & secret storage:** The FastAPI app serves HTTP directly when run standalone; HTTPS termination (e.g., via reverse proxy) is required before exposing admin API keys outside loopback.
- **Pre-existing unused dependencies:** `requests` and `python-whois` remain listed in `requirements.txt` (deferred to Docker/packaging phase).
