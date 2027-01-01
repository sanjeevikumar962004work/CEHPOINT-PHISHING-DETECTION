# Day 3 — Backend Decision Architecture Implementation Summary

**Date:** 2026-12-30  
**Test Suite:** `.\venv\Scripts\python.exe -m pytest -v` → **51 passed, 0 failed** (`11.75s`)  
**Current Runtime State:** `model_unavailable` (expected and enforced — no approved `production_ready: true` model exists yet, and all experimental/synthetic artifacts are strictly rejected).

> Existing datasets (`datasets/*`), production feature extraction (`backend/app/features.py`), trained experiment artifacts (`models/experiments/*`, `models/synthetic_smoke_test/*`), `requirements.txt`, `frontend/`, `extension/`, and all prior audit reports were left untouched.

---

## 1. Files Created & Modified

### Created
- [config.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/config.py): Typed `Settings` dataclass and `load_settings_from_env()` reading `CEHPOINT_*` environment variables, enforcing `0.0 < low_risk_threshold < high_risk_threshold < 1.0`.
- [reputation.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/reputation.py): Fail-safe reputation providers (`NotConfiguredReputationProvider`, `LocalThreatFeedProvider`, `GoogleSafeBrowsingProvider` via `httpx`, and `CompositeReputationProvider`). Never fetches submitted target URLs and never fabricates results.
- [decision.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/decision.py): Pure layered decision engine (`evaluate_url()`) combining URL validation, allowlist/blocklist lookups, threat-intel priority, guarded ML risk scoring, lexical/model-caveat evidence, safety disclaimers, and SQLite persistence.
- [test_decision_architecture.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_decision_architecture.py): Unit tests for SHA-256 verification, rejection of synthetic/experimental/tampered models, threshold validation, URL/list normalization, reputation failure modes, threat-intel vs allowlist conflict precedence, low-ML safety disclaimers, and `model_unavailable` fallback.
- [test_api.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/tests/test_api.py): FastAPI `TestClient` integration tests covering `/health`, `/api/v1/model/status`, `/api/v1/scan`, `/api/v1/history`, `/api/v1/lists/{allowlist|blocklist}`, experimental-model rejection, threat-intel overriding allowlist, timeout fallback, `422` validation, and `429` rate limiting.

### Modified
- [security.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/security.py): Implemented `validate_and_normalize_url()`, `extract_registrable_domain()`, `is_non_public_ip_hostname()`, `normalize_list_entry()`, and `SlidingWindowRateLimiter`.
- [database.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/database.py): Implemented thread-safe SQLite (`sqlite3`) repository `DetectionDatabase` (`scan_history` and `list_entries` tables with WAL mode and indexes).
- [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py): Added `ProductionModelState`, `require_production_ready` & SHA-256 verification in `load_model_artifacts()`, `try_load_production_model()`, and `score_url_features()`.
- [schemas.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/schemas.py): Added Pydantic v2 schemas (`ModelStatusResponse`, `ScanRequest`, `ScanVerdictResponse`, `EvidenceItem`, `ReputationResult`, `ModelAssessment`, `ListEntryCreate`, `ListEntryResponse`, `ScanHistoryItem`, `ScanHistoryResponse`) and extended `HealthResponse` with `model_status`.
- [main.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/main.py): Implemented `create_app()` with `lifespan` initialization/cleanup, lazy initialization safety, rate limiting, optional CORS, and all API routes.

---

## 2. Safety & Decision Guarantees Verified

1. **Strict production model guard:** `try_load_production_model(..., require_production_ready=True)` rejects any artifact where `is_synthetic` is `True`, `production_ready` is not `True`, `feature_names != list(FEATURE_NAMES)`, or `model_artifact.sha256` is missing or mismatched. Verified against `models/`, `models/synthetic_smoke_test/`, and `models/experiments/exp_{a_full_18,b_no_https_17,c_no_shortcuts_15}/`.
2. **Honest `model_unavailable` fallback:** When no approved model is loaded, `POST /api/v1/scan` sets `ml_assessment.available = false`, `status = "model_unavailable"`, `ml_risk_score = null`, and returns `verdict = "uncertain"` (`decision_source = "policy_fallback"`, `recommended_action = "caution"`) unless an allowlist/blocklist/threat-intel rule resolves it.
3. **Threat-intel priority over allowlists:** Confirmed `reputation.status == "malicious"` always forces `verdict = "high_risk"`, `recommended_action = "block"`, `decision_source = "threat_intelligence"`, `is_verified_threat_intel = true`, even if the URL/domain is on the allowlist (recording an explicit `allowlist_overridden_by_threat_intel` evidence item).
4. **Honest threat-intel status:** With no feed or API key configured, `reputation.status` is `"not_configured"`. On HTTP errors or timeouts, it returns `"unavailable"` or `"timeout"` without failing the request.
5. **No false proof of safety:** `low_risk` responses always carry `safety_disclaimer` explicitly stating that a low ML score is **not** proof that a URL is safe or benign; furthermore, low ML scores with unverified reputation and high-severity lexical signals (`has_ip_address`, `has_punycode`, `brand_impersonation_indicator`, `@`) escalate to `uncertain`.

---

## 3. API Endpoint Documentation

### `GET /health`
- **Purpose:** Liveness and model status summary.
- **Response (`200`):** `{"status": "ok", "version": "0.1.0", "model_status": "model_unavailable" | "ready"}`

### `GET /api/v1/model/status`
- **Purpose:** Detailed status of the production model loader and active risk thresholds.
- **Response (`200`):** `available`, `status`, `reason`, `model_id`, `model_sha256`, `production_ready`, `high_risk_threshold`, `low_risk_threshold`.

### `POST /api/v1/scan`
- **Request body:** `{"url": "https://example.com/path", "client_source": "api" | "extension" | "admin_console"}`
- **Validation (`422`):** Rejects empty, oversized, whitespace/control-char, scheme-less, or non-HTTP(S) URLs (`javascript:`, `file://`, etc.), malformed ports/IPv6, and optionally private IPs (`CEHPOINT_ALLOW_PRIVATE_IP_URLS=false`).
- **Rate limiting (`429`):** Enforces per-client sliding-window limit (`CEHPOINT_RATE_LIMIT_RPM`, default `120`).
- **Response (`200`):** `ScanVerdictResponse` containing `scan_id`, `submitted_url`, `normalized_url`, `group_domain`, `verdict` (`high_risk` | `uncertain` | `low_risk`), `recommended_action` (`block` | `warn` | `caution` | `allow`), `decision_source`, `is_verified_threat_intel`, `safety_disclaimer`, `reputation`, `ml_assessment`, `evidence`, and `created_at` (all persisted to SQLite).

### `GET /api/v1/history`
- **Query parameters:** `limit` (`1..200`, default `50`), `offset` (`>= 0`, default `0`), optional `verdict`, optional `decision_source`.
- **Response (`200`):** `{"total": int, "limit": int, "offset": int, "items": [ScanHistoryItem, ...]}`.

### `GET /api/v1/lists/{allowlist|blocklist}`
- **Response (`200`):** List of `ListEntryResponse` items ordered newest first.

### `POST /api/v1/lists/{allowlist|blocklist}`
- **Request body:** `{"value": "example.com", "match_type": "domain" | "url", "reason": "...", "added_by": "admin"}`
- **Response (`201`):** Normalized `ListEntryResponse` (or `422` if entry is invalid).

### `DELETE /api/v1/lists/{allowlist|blocklist}/{entry_id}`
- **Response:** `204 No Content` on success, `404 Not Found` if `entry_id` does not exist in that list.

---

## 4. Environment Configuration (`CEHPOINT_*`)

| Variable | Default | Description |
| --- | --- | --- |
| `CEHPOINT_MODEL_DIR` | `models/` | Directory holding `random_forest.joblib` and `model_metadata.json`. |
| `CEHPOINT_REQUIRE_PRODUCTION_MODEL` | `true` | Enforce `production_ready=true`, `is_synthetic=false`, and SHA-256 verification. |
| `CEHPOINT_DB_PATH` | `backend/phishing_detection.db` | SQLite persistence file path. |
| `CEHPOINT_HIGH_RISK_THRESHOLD` | `0.80` | ML probability cutoff for `high_risk` (`warn`). |
| `CEHPOINT_LOW_RISK_THRESHOLD` | `0.35` | ML probability cutoff below which URLs map to `low_risk` (unless escalated). |
| `CEHPOINT_REPUTATION_TIMEOUT_SECONDS` | `1.5` | HTTP timeout for external threat-intel lookups. |
| `CEHPOINT_REPUTATION_FEED_PATH` | *(unset)* | Optional path to a locally downloaded threat feed (`.txt` or `.csv`). |
| `CEHPOINT_SAFE_BROWSING_API_KEY` | *(unset)* | Optional Google Safe Browsing v4 API key. |
| `CEHPOINT_ALLOW_PRIVATE_IP_URLS` | `true` | Whether RFC-1918/loopback IP URLs are accepted for offline inspection. |
| `CEHPOINT_RATE_LIMIT_RPM` | `120` | Per-client requests/minute on `POST /api/v1/scan` (`0` disables). |
| `CEHPOINT_CORS_ORIGINS` | *(empty)* | Comma-separated allowed origins for future frontend/extension integration. |

---

## 5. Actual Verification Output

Command: `.\venv\Scripts\python.exe -m pytest -v`

```text
============================= 51 passed, 1 warning in 11.75s ==============================
tests/test_api.py: 4 passed
tests/test_decision_architecture.py: 5 passed
tests/test_features.py: 28 passed
tests/test_training_pipeline.py: 14 passed
```

*(Warning is `StarletteDeprecationWarning` inside `fastapi/testclient.py` regarding `httpx` vs `httpx2`.)*

---

## 6. Remaining Limitations

1. **No approved production ML model yet:** Because all existing PhiUSIIL models exhibit homepage/scheme shortcut sensitivity (`production_ready: false`), `/api/v1/scan` runs in `model_unavailable` mode until a de-biased, externally validated model is trained and explicitly marked `production_ready: true`.
2. **Reputation unconfigured by default:** Unless `CEHPOINT_REPUTATION_FEED_PATH` or `CEHPOINT_SAFE_BROWSING_API_KEY` is provided at runtime, reputation checks honestly report `not_configured`.
3. **Frontend & browser extension not built yet:** `frontend/` and `extension/` remain intentionally empty (`.gitkeep` only).
4. **Single-node persistence & rate limiting:** SQLite and the in-memory `SlidingWindowRateLimiter` target single-process deployment; multi-worker horizontal scaling would require a shared database/Redis store and authentication middleware on admin list/history routes.
