# Day 3 – Step 1: Backend API Extensions Completion Report

## 1. Summary

All Day 3 Step 1 backend API extensions have been implemented on the existing FastAPI + SQLite architecture without modifying datasets, trained model artifacts, `backend/app/features.py`, or prior reports. No model was marked `production_ready: true`, no fake or placeholder metrics were introduced, and frontend/extension development has not started.

- **Full test suite result:** `62 passed, 1 warning in 13.48s` (`.\venv\Scripts\python.exe -m pytest -v`)
- **Runtime model state:** `model_unavailable` (root `models/` contains no approved production artifact; experimental models in `models/experiments/` have `production_ready: false` and are never loaded for live inference).

---

## 2. Files Modified and Created

### Modified
- [backend/app/config.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/config.py) — Added `admin_api_key`, `feedback_rate_limit_requests_per_minute` (default `30`), `experiments_dir` (default `models/experiments`), and default Vite CORS origins (`http://localhost:5173`, `http://127.0.0.1:5173`).
- [backend/app/database.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/database.py) — Added non-destructive `feedback_reports` table + indexes, `_deserialize_scan_row()`, `get_scan_by_id()`, `create_feedback_report()`, `get_feedback_reports()`, `update_feedback_status()`, and `get_dashboard_stats()`.
- [backend/app/model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py) — Added `SHORTCUT_BIAS_WARNING`, `_summarize_model_metadata_file()`, and `read_model_metrics()` (strictly reads `model_metadata.json` files as JSON; never loads `.joblib` binaries).
- [backend/app/schemas.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/schemas.py) — Added `FeedbackStatus`, `FeedbackReason`, `admin_auth_enabled` on `HealthResponse`, `FeedbackCreate`, `FeedbackStatusUpdate`, `FeedbackResponse`, `FeedbackListResponse`, `CacheStats`, `FeedbackStatsSummary`, `RecentScanSummary`, `DashboardStatsResponse`, `ModelMetricsValues`, `ModelExperimentSummary`, and `ModelMetricsResponse`.
- [backend/app/main.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/main.py) — Added `feedback_rate_limiter`, `require_admin_api_key` (`secrets.compare_digest` on `X-API-Key` + local-dev `UNPROTECTED` warning), updated CORS middleware, added all 6 new endpoints, and protected all required admin routes.

### Created
- [tests/test_api_extensions.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_api_extensions.py) — 5 tests covering feedback CRUD/validation/pagination/no-auto-allowlist, stats & scan detail, model metrics available/unavailable without loading experiments, admin auth enforcement/warning/public routes/CORS preflight, and independent feedback rate limiting.
- [reports/day3_backend_completion.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/day3_backend_completion.md) — This report.

### Unchanged
- `datasets/*`, `models/experiments/*`, `models/synthetic_smoke_test/*`, `backend/app/features.py`, `backend/app/decision.py`, `backend/app/explain.py`, `backend/app/reputation.py`, `backend/app/security.py`, `requirements.txt`, `frontend/`, `extension/`, and all prior reports.

---

## 3. New API Endpoints & Exact Examples

Examples below were captured directly from the live FastAPI app via `TestClient` against a temporary SQLite database and the real read-only `models/experiments/` metadata files.

### 3.1 `POST /api/v1/feedback` (Public, rate-limited)
Creates a suspected false-positive report (`201 Created`). Validates and normalizes `url`, rejects unknown `reason` (`422`) and nonexistent `scan_id` (`404`). Never marks a URL safe and never inserts into `allowlist`.

**Request:**
```json
{
  "url": "https://docs.example.org/guide",
  "scan_id": "27841620-f488-4adb-a8e9-d911854e8eef",
  "reason": "safe_documentation_or_app",
  "description": "Official docs",
  "client_source": "extension"
}
```
Allowed `reason` values: `legitimate_site_flagged`, `safe_documentation_or_app`, `wrong_explanation`, `other`.

**Response (`201`):**
```json
{
  "feedback_id": "caa131b7-7735-4181-b83d-9c95d677a9fa",
  "scan_id": "27841620-f488-4adb-a8e9-d911854e8eef",
  "submitted_url": "https://docs.example.org/guide",
  "normalized_url": "https://docs.example.org/guide",
  "group_domain": "example.org",
  "reason": "safe_documentation_or_app",
  "description": "Official docs",
  "client_source": "extension",
  "status": "pending",
  "admin_notes": null,
  "created_at": "2026-12-31T08:26:10+00:00",
  "updated_at": "2026-12-31T08:26:10+00:00"
}
```

### 3.2 `GET /api/v1/feedback` (Admin)
Paginated list of feedback reports with optional `status` filter (`pending`, `reviewed`, `confirmed_false_positive`, `dismissed`). Query parameters: `limit` (`1..200`, default `50`), `offset` (`>= 0`, default `0`), `status`.

**Response (`200`):**
```json
{
  "total": 1,
  "limit": 50,
  "offset": 0,
  "items": [
    {
      "feedback_id": "caa131b7-7735-4181-b83d-9c95d677a9fa",
      "scan_id": "27841620-f488-4adb-a8e9-d911854e8eef",
      "submitted_url": "https://docs.example.org/guide",
      "normalized_url": "https://docs.example.org/guide",
      "group_domain": "example.org",
      "reason": "safe_documentation_or_app",
      "description": "Official docs",
      "client_source": "extension",
      "status": "pending",
      "admin_notes": null,
      "created_at": "2026-12-31T08:26:10+00:00",
      "updated_at": "2026-12-31T08:26:10+00:00"
    }
  ]
}
```

### 3.3 `PATCH /api/v1/feedback/{feedback_id}` (Admin)
Updates review status and optional `admin_notes`. Returns `404` if `feedback_id` does not exist. Never auto-allowlists the URL even when status is set to `confirmed_false_positive`.

**Request:**
```json
{
  "status": "reviewed",
  "admin_notes": "Checked"
}
```

**Response (`200`):**
```json
{
  "feedback_id": "caa131b7-7735-4181-b83d-9c95d677a9fa",
  "scan_id": "27841620-f488-4adb-a8e9-d911854e8eef",
  "submitted_url": "https://docs.example.org/guide",
  "normalized_url": "https://docs.example.org/guide",
  "group_domain": "example.org",
  "reason": "safe_documentation_or_app",
  "description": "Official docs",
  "client_source": "extension",
  "status": "reviewed",
  "admin_notes": "Checked",
  "created_at": "2026-12-31T08:26:10+00:00",
  "updated_at": "2026-12-31T08:26:10+00:00"
}
```

### 3.4 `GET /api/v1/stats` (Admin)
Returns aggregate statistics derived strictly from `scan_history` and `feedback_reports`. Optional query parameter: `recent_limit` (`1..50`, default `10`). On an empty DB, `cache_stats.hit_rate` is `null`.

**Response (`200`):**
```json
{
  "total_scans": 1,
  "by_verdict": { "uncertain": 1 },
  "by_decision_source": { "policy_fallback": 1 },
  "by_client_source": { "extension": 1 },
  "cache_stats": { "hits": 0, "misses": 1, "hit_rate": 0.0 },
  "feedback": { "total": 1, "pending": 0, "by_status": { "reviewed": 1 } },
  "recent_activity": [
    {
      "scan_id": "27841620-f488-4adb-a8e9-d911854e8eef",
      "normalized_url": "https://docs.example.org/guide",
      "group_domain": "example.org",
      "verdict": "uncertain",
      "decision_source": "policy_fallback",
      "client_source": "extension",
      "cached": false,
      "created_at": "2026-12-31T08:26:10+00:00"
    }
  ]
}
```

### 3.5 `GET /api/v1/history/{scan_id}` (Admin)
Returns the full stored `ScanHistoryItem` record for `scan_id` (including `thresholds`, `evidence`, `explanation_summary`, `ml_explanation`, `cached`, and `safety_disclaimer`), or `404 Not Found` if missing.

### 3.6 `GET /api/v1/model/metrics` (Public, read-only JSON)
Reads saved `model_metadata.json` files from `experiments_dir` (and the active model's metadata if one is approved). Never loads `.joblib` binaries. Always sets `benchmark_only: true`. Returns `status: "unavailable"` with empty `experiments` if no metadata files exist.

**Excerpt of live response (`200`):**
```json
{
  "status": "available",
  "benchmark_only": true,
  "production_ready": false,
  "shortcut_bias_warning": "All PhiUSIIL-trained models exhibit bare-HTTPS-homepage shortcut bias: 100% of legitimate PhiUSIIL rows satisfy url_length - hostname_length == 9 (path_length=1, query_length=0, has_https=1). Even after dropping has_https, path_length, and query_length, Random Forest reconstructs the shortcut from remaining length/character features (93.9%-100% counterfactual flip rate on harmless /about, /docs, ?page=2, and http:// edits; 0.6227-0.6550 recall on HTTPS root-only phishing). Benchmark metrics do NOT prove real-world reliability.",
  "note": "Metrics are read strictly from saved evaluation metadata JSON files; experimental models are never loaded for live inference.",
  "active_model": null,
  "experiments": [
    {
      "model_id": "exp_a_full_18",
      "production_ready": false,
      "metrics": {
        "accuracy": 0.9348432278251985,
        "precision": 0.9732491902155702,
        "recall": 0.870958068869009,
        "f1": 0.9192667809574048,
        "macro_f1": 0.932324003044054,
        "roc_auc": 0.9549168623099952,
        "pr_auc": 0.9621796119938906,
        "false_positive_rate": 0.017760474601408973,
        "false_negative_rate": 0.12904193113099105,
        "confusion_matrix": {
          "labels": [0, 1],
          "matrix": [[26491, 479], [2582, 17427]],
          "tn": 26491,
          "fp": 479,
          "fn": 2582,
          "tp": 17427
        }
      }
    }
  ]
}
```
All three saved experiment summaries are returned: `exp_a_full_18`, `exp_b_no_https_17`, and `exp_c_no_shortcuts_15` (with hyperparameters, class imbalance, target evaluation, baselines, and top 10 features).

### 3.7 Updated `GET /health`
Now includes `admin_auth_enabled`:
```json
{
  "status": "ok",
  "version": "0.1.0",
  "model_status": "model_unavailable",
  "admin_auth_enabled": true
}
```

---

## 4. Authentication, Rate Limiting & CORS

### Admin Authentication (`CEHPOINT_ADMIN_API_KEY`)
- Uses `X-API-Key` request header compared via `secrets.compare_digest` (constant-time UTF-8 byte comparison).
- Never hardcoded, never returned in API responses, never logged.
- **Protected routes (return `401 Unauthorized` when key is configured and header is missing or mismatched):**
  - `GET /api/v1/history`
  - `GET /api/v1/history/{scan_id}`
  - `GET /api/v1/stats`
  - `GET /api/v1/feedback`
  - `PATCH /api/v1/feedback/{feedback_id}`
  - `GET /api/v1/lists/{list_kind}`
  - `POST /api/v1/lists/{list_kind}`
  - `DELETE /api/v1/lists/{list_kind}/{entry_id}`
- **Public routes:**
  - `GET /health`
  - `GET /api/v1/model/status`
  - `GET /api/v1/model/metrics` (read-only JSON benchmark metadata)
  - `POST /api/v1/scan`
  - `POST /api/v1/feedback`
- **Local dev mode when unset:** If `CEHPOINT_ADMIN_API_KEY` is unset or blank, admin routes remain accessible without a key, startup logs a `WARNING` stating they are `UNPROTECTED in local development mode`, and `GET /health` explicitly returns `admin_auth_enabled: false`.

### Rate Limiting & CORS
- Independent sliding-window rate limiter on `POST /api/v1/feedback` (`CEHPOINT_FEEDBACK_RATE_LIMIT_RPM`, default `30` RPM).
- Existing `POST /api/v1/scan` rate limiter preserved (`CEHPOINT_RATE_LIMIT_RPM`, default `120` RPM).
- CORS defaults to `("http://localhost:5173", "http://127.0.0.1:5173")`, `allow_methods=["GET", "POST", "PATCH", "DELETE"]`, `allow_headers=["Content-Type", "X-API-Key"]`, `allow_credentials=False`.

---

## 5. Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `CEHPOINT_ADMIN_API_KEY` | unset (`None`) | Enables `X-API-Key` protection on admin endpoints. Required outside local dev. |
| `CEHPOINT_FEEDBACK_RATE_LIMIT_RPM` | `30` | Per-client requests/minute limit for `POST /api/v1/feedback`. |
| `CEHPOINT_RATE_LIMIT_RPM` | `120` | Per-client requests/minute limit for `POST /api/v1/scan`. |
| `CEHPOINT_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowed CORS origins. |
| `CEHPOINT_EXPERIMENTS_DIR` | `models/experiments` | Directory scanned (JSON-only) by `GET /api/v1/model/metrics`. |
| `CEHPOINT_MODEL_DIR` | `models` | Directory checked by the production-guarded model loader. |
| `CEHPOINT_REQUIRE_PRODUCTION_MODEL` | `true` | Rejects synthetic or non-`production_ready` model artifacts. |
| `CEHPOINT_DB_PATH` | `backend/phishing_detection.db` | SQLite database file path. |
| `CEHPOINT_HIGH_RISK_THRESHOLD` | `0.80` | High-risk ML probability threshold. |
| `CEHPOINT_LOW_RISK_THRESHOLD` | `0.35` | Low-risk ML probability threshold. |
| `CEHPOINT_CACHE_TTL_SECONDS` | `300.0` | Scan cache TTL in seconds. |
| `CEHPOINT_CACHE_MAX_ENTRIES` | `10000` | Maximum cached scan rows. |
| `CEHPOINT_REPUTATION_TIMEOUT_SECONDS` | `1.5` | Threat-intel provider timeout. |
| `CEHPOINT_REPUTATION_FEED_PATH` | unset | Optional local threat-intel feed path. |
| `CEHPOINT_SAFE_BROWSING_API_KEY` | unset | Optional Google Safe Browsing API key. |
| `CEHPOINT_MAX_URL_LENGTH` | `8192` | Maximum accepted URL length. |
| `CEHPOINT_ALLOW_PRIVATE_IP_URLS` | `true` | Allow lexical evaluation of private-IP URL strings (never fetched). |

---

## 6. Database Migration Details

`DetectionDatabase._initialize()` runs non-destructively on startup using `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS` with `PRAGMA foreign_keys=ON;`:

- **New table `feedback_reports`:**
  - Columns: `feedback_id` (`TEXT PRIMARY KEY`), `scan_id` (`TEXT`, nullable FK -> `scan_history(scan_id) ON DELETE SET NULL`), `submitted_url`, `normalized_url`, `group_domain`, `reason`, `description`, `client_source`, `status` (`CHECK` in `'pending'`, `'reviewed'`, `'confirmed_false_positive'`, `'dismissed'`, default `'pending'`), `admin_notes`, `created_at`, `updated_at`.
  - Indexes: `idx_feedback_status`, `idx_feedback_created_at`.
- Existing tables (`scan_history`, `list_entries`, `scan_cache`) and additive column checks (`cached`, `explanation_summary`, `ml_explanation_json`) are preserved intact with no data loss.

---

## 7. Actual Test Results

Command: `.\venv\Scripts\python.exe -m pytest -v` (exit code `0`)

```text
platform win32 -- Python 3.13.17, pytest-9.2.0, pluggy-1.7.0
rootdir: C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION
plugins: anyio-4.16.0
collected 62 items

tests/test_api.py (4 tests)                                      PASSED
tests/test_api_extensions.py::test_feedback_crud_validation_and_no_auto_allowlist PASSED [  8%]
tests/test_api_extensions.py::test_dashboard_stats_and_scan_detail PASSED [  9%]
tests/test_api_extensions.py::test_model_metrics_available_and_unavailable_without_loading_experiments PASSED [ 11%]
tests/test_api_extensions.py::test_admin_auth_enforcement_warning_public_routes_and_cors PASSED [ 12%]
tests/test_api_extensions.py::test_feedback_rate_limit_is_independent_from_scan_rate_limit PASSED [ 14%]
tests/test_cache.py (3 tests)                                    PASSED
tests/test_decision_architecture.py (5 tests)                    PASSED
tests/test_explain.py (3 tests)                                  PASSED
tests/test_features.py (28 tests)                                PASSED
tests/test_training_pipeline.py (14 tests)                       PASSED

============================== warnings summary ===============================
venv\Lib\site-packages\fastapi\testclient.py:1
  C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION\venv\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.

======================= 62 passed, 1 warning in 13.48s ========================
```

All 57 pre-existing tests and all 5 new Day 3 extension tests passed with zero regressions.

---

## 8. Remaining Limitations

1. **No production-ready ML model:** Live `/api/v1/scan` remains in `model_unavailable` state (`policy_fallback` -> `uncertain` unless overridden by lists or threat intelligence). All PhiUSIIL experiments retain bare-HTTPS-homepage shortcut bias.
2. **No live threat-intelligence feed configured by default:** `NotConfiguredReputationProvider` returns `status: "not_configured"` until a real feed path or API key is supplied.
3. **Optional admin authentication in local dev:** Without `CEHPOINT_ADMIN_API_KEY`, admin endpoints are intentionally left open for local development (with a startup warning and `admin_auth_enabled: false` on `/health`). Always set this variable in shared or deployed environments.
4. **Single-process SQLite and in-memory rate limiters:** Suitable for local/internship demos, not horizontally scaled multi-worker deployments.
5. **Frontend and browser extension not yet built:** `frontend/` and `extension/` remain untouched pending approval for Day 3 – Step 2.
6. **Dependency warning:** `StarletteDeprecationWarning` from `fastapi/testclient.py` recommending `httpx2` instead of `httpx`.
