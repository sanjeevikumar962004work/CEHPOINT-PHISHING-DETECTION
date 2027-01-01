# Detection Architecture & Integration Audit

**Audit date:** 2026-12-30  
**Scope:** Current state of `backend/app/`, `frontend/`, `extension/`, and `models/` plus a proposed multi-layer decision architecture and implementation plan.

> **Audit Integrity Statement:** No existing source files, model artifacts, datasets, browser extension files, or admin console files were modified, and no models were trained. Only actually inspected files and observed code are reported as existing.

---

## Part 1 — Current Project Audit (Observed State)

| # | Audit Area | Current State in Repository | Exact Evidence / Files Inspected |
| ---: | --- | --- | --- |
| 1 | **Model loading in FastAPI backend** | **Not implemented.** FastAPI exposes only `GET /health` and never imports `backend.app.model` or `backend.app.features`. | [main.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/main.py) (21 lines) has no startup/lifespan hook or `/predict` route. `models/` contains no root `random_forest.joblib`. |
| 2 | **Risk of accidentally loading experimental models** | **No live load path today, but latent safeguard gaps exist.** `load_model_artifacts()` checks `feature_names` alignment against `FEATURE_NAMES`, which blocks 17/15-feature models (`exp_b_no_https_17`, `exp_c_no_shortcuts_15`) by default. However, `load_model_artifacts()` does **not** check `is_synthetic`, `production_ready`, or SHA-256 checksum—so pointing a future loader at `models/experiments/exp_a_full_18` (`18` features, `is_synthetic: false`, `production_ready: false`) or `models/synthetic_smoke_test` (`18` features, `is_synthetic: true`, `production_ready: false`) would succeed silently. | [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py#L469-L497) (`load_model_artifacts`); [model_metadata.json](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/models/experiments/exp_a_full_18/model_metadata.json#L1-L60). |
| 3 | **Probability-to-verdict conversion** | **Not implemented for runtime inference.** `model.py` only calls `predict()` and `predict_proba()` inside `_evaluate_estimator()` for offline evaluation (scikit-learn's default `0.5` cutoff). | [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py#L129-L189) (`_evaluate_estimator`); `main.py` and `schemas.py` contain no verdict logic. |
| 4 | **Configurable confidence thresholds** | **Not implemented.** No threshold constants, config file, `.env` settings, or API overrides exist. | Inspected `backend/app/*` and `requirements.txt`. |
| 5 | **Allowlists and blocklists** | **Not implemented.** `security.py` is a 5-line docstring stub. *(Note: `MONITORED_BRANDS` in `features.py` only prevents `brand_impersonation_indicator` from firing on official brand domains; it is a feature-extraction rule, not a verdict override.)* | [security.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/security.py); [features.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/features.py#L159-L202). |
| 6 | **Browser extension warnings & blocking** | **Not implemented.** `extension/` contains only `.gitkeep`. | `extension/.gitkeep` (2 bytes). |
| 7 | **Admin-console verdict history** | **Not implemented.** `frontend/` contains only `.gitkeep`, and `database.py` is a 5-line docstring stub. | `frontend/.gitkeep` (2 bytes); [database.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/database.py). |
| 8 | **Distinguishing ML predictions from verified threat intel** | **Not implemented.** No prediction endpoint, threat-intel client, or provenance schema exists (`schemas.py` defines only `HealthResponse`). | [schemas.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/schemas.py) (10 lines). |

### Key Takeaway for Integration

Because the PhiUSIIL shortcut experiments showed `93.9%–100%` false-positive flip rates on harmless path/query/scheme perturbations (and `exp_a_full_18` has `production_ready: false`), **deploying a raw `ML_score >= 0.5` binary classifier directly as a blocker would cause severe false positives on ordinary non-root URLs**. The decision layer must separate **ML heuristic risk**, **explicit overrides**, and **independent threat intelligence**, with an explicit **`uncertain`** tier and fail-safe degradation.

---

## Part 2 — Proposed Decision Architecture

```text
Submitted URL
  │
  ▼
[1. Input Validation & Canonicalization]  (never fetches/opens target URL)
  │  Reject invalid/unsupported schemes; normalize URL; extract registrable_domain
  ▼
[2. Explicit Blocklist Check] ──(hit)──▶ verdict="high_risk", source="blocklist_override", action="block"
  │ (miss)
  ▼
[3. Independent Reputation / Threat-Intel Check]  (local feeds + time-boxed API; fail-safe)
  │  ├─ "malicious" ──────────────────▶ verdict="high_risk", source="threat_intelligence", action="block"
  │  └─ "clean" | "unavailable" | "disabled"
  ▼
[4. Explicit Allowlist Check] ──(hit, and no malicious threat-intel hit)──▶ verdict="low_risk", source="allowlist_override", action="allow"
  │ (miss)
  ▼
[5. Production-Guarded ML Risk Score]  (requires production_ready=True unless explicit dev override)
  │  Extract 18 features via backend.app.features.extract_url_features()
  │  Compute p = predict_proba(phishing) in [0.0, 1.0]
  │
  ├─ p >= HIGH_RISK_THRESHOLD (default 0.80) ──▶ verdict="high_risk", action="warn" (ML heuristic; NOT threat-intel confirmed)
  ├─ LOW_RISK_THRESHOLD <= p < HIGH_RISK_THRESHOLD (default [0.35, 0.80)) ──▶ verdict="uncertain", action="caution"
  └─ p < LOW_RISK_THRESHOLD (default 0.35)
       ├─ if reputation == "clean" ───────────▶ verdict="low_risk", action="allow" (note: still not proof of safety)
       └─ if reputation in ("unavailable","disabled","timeout"):
            └─ if high-severity lexical flags present (e.g. IP host, punycode, brand lookalike)
               ──▶ escalate to verdict="uncertain", action="caution"
               else ──▶ verdict="low_risk", action="allow" + explicit unverified-reputation caveat
```

### Design Principles

1. **Blocklist & Threat-Intel Priority:** Confirmed blocklist entries and verified malicious threat-intel hits always produce `high_risk` (`action = "block"`), regardless of ML score. An allowlist entry never suppresses a confirmed malicious threat-intel hit (instead escalates for review).
2. **Strict Production-Model Guard:** `load_model_artifacts()` must reject `is_synthetic=True`, `production_ready=False`, `feature_names != list(FEATURE_NAMES)`, or SHA-256 mismatch by default (`require_production_ready=True`), preventing accidental deployment of `models/synthetic_smoke_test/` or `models/experiments/*`.
3. **Configurable Thresholds & Fail-Safe Mode:**
   - Configurable via environment / settings (`HIGH_RISK_THRESHOLD`, `LOW_RISK_THRESHOLD`, `REPUTATION_TIMEOUT_SECONDS`, `REPUTATION_MODE`).
   - If no `production_ready` model is available (or in rules/reputation-only fallback), ML scoring degrades cleanly (`ml_assessment = null` or `status = "unavailable"`) without returning fabricated predictions.
4. **Honest `low_risk` Semantics:**
   - Never label `low_risk` as *"Verified Safe"* or *"Benign Confirmed"*. Always include a clear `safety_disclaimer` stating that low ML lexical probability is **not** proof of safety.
5. **Fail-Safe Reputation Handling:**
   - Reputation checks consult local synced feeds / threat-intel APIs (never fetching the target URL itself) behind strict timeouts (e.g., `1.5s`) and circuit-breaker error handling.
   - Timeouts/outages record `reputation.status = "unavailable"` (never `"clean"`), keep `uncertain` URLs in `uncertain`, and escalate `low_risk` ML scores if high-risk lexical indicators (`has_ip_address`, `has_punycode`, `brand_impersonation_indicator`, `at_symbol_count > 0`) fired.
6. **Transparent Evidence & Explanations:**
   - Every response separates `decision_source` (`blocklist_override`, `allowlist_override`, `threat_intelligence`, `ml_model`, `ml_plus_reputation`, `policy_escalation`), `reputation`, `ml_assessment`, and structured `evidence` items so both the browser extension and admin console know *why* a verdict was issued.
7. **Verdict History & Extension Mapping:**
   - `database.py` persists every decision with `verdict`, `decision_source`, `ml_risk_score`, `model_sha256`, `reputation_status`, `thresholds_snapshot`, and `evidence_json` in SQLite (`sqlite3`, zero new dependencies).
   - Browser extension (future phase) maps `blocklist_override`/`threat_intelligence` `high_risk` → hard block interstitial; `ml_model` `high_risk` → heuristic warning interstitial with explicit ML-only label; `uncertain` → non-blocking caution banner; `low_risk` → neutral state.

---

## Part 3 — Proposed API Response Schema

Proposed Pydantic v2 models for `backend/app/schemas.py` (extending the existing `HealthResponse`):

```python
from typing import Literal
from pydantic import BaseModel, Field

VerdictLevel = Literal["high_risk", "uncertain", "low_risk"]
RecommendedAction = Literal["block", "warn", "caution", "allow"]
DecisionSource = Literal[
    "blocklist_override",
    "allowlist_override",
    "threat_intelligence",
    "ml_model",
    "ml_plus_reputation",
    "policy_fallback",
]
ReputationStatus = Literal["clean", "malicious", "unavailable", "timeout", "disabled"]


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=8192)
    client_source: Literal["api", "extension", "admin_console"] = "api"


class EvidenceItem(BaseModel):
    category: Literal["override", "threat_intel", "lexical_feature", "model_caveat"]
    code: str
    detail: str
    value: str | int | float | bool | None = None


class ReputationResult(BaseModel):
    status: ReputationStatus
    provider: str | None = None
    threat_type: str | None = None
    checked_at: str | None = None
    note: str | None = None


class ModelAssessment(BaseModel):
    available: bool
    model_id: str | None = None
    model_sha256: str | None = None
    production_ready: bool | None = None
    ml_risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    high_risk_threshold: float
    low_risk_threshold: float
    caveat: str | None = None


class ScanVerdictResponse(BaseModel):
    scan_id: str
    submitted_url: str
    normalized_url: str
    group_domain: str
    verdict: VerdictLevel
    recommended_action: RecommendedAction
    decision_source: DecisionSource
    is_verified_threat_intel: bool
    safety_disclaimer: str
    reputation: ReputationResult
    ml_assessment: ModelAssessment
    evidence: list[EvidenceItem]
    created_at: str
```

*(Note on `safety_disclaimer`: e.g. for `low_risk` from ML alone: `"Low ML lexical risk score indicates fewer syntactic phishing indicators; it is not proof that the URL is safe or benign."`)*

---

## Part 4 — Exact Files Requiring Changes (Future Implementation)

| Order | File | Action | Purpose |
| ---: | --- | --- | --- |
| 1 | `backend/app/config.py` | Create | Typed settings (`MODEL_DIR`, `REQUIRE_PRODUCTION_MODEL=True`, `HIGH_RISK_THRESHOLD=0.80`, `LOW_RISK_THRESHOLD=0.35`, `REPUTATION_TIMEOUT_S=1.5`, `DB_PATH`, CORS origins). |
| 2 | `backend/app/security.py` | Implement | Request URL validation (scheme, length, control chars, private/SSRF host guard), normalization via shared rules, allowlist/blocklist matching helpers. |
| 3 | `backend/app/database.py` | Implement | SQLite (`sqlite3`) schema & repository for `scan_history`, `allowlist_entries`, and `blocklist_entries` with timestamps and reason/source audit columns. |
| 4 | `backend/app/model.py` | Extend | Add `require_production_ready: bool = True` + SHA-256 check to `load_model_artifacts()`, plus `score_url_features()` helper (preserving existing CLI/ablation tests). |
| 5 | `backend/app/reputation.py` | Create | Pluggable threat-intel interface (local feed lookup + optional time-boxed HTTP reputation API client using `httpx`, fail-safe `"unavailable"`/`"timeout"` return, zero target-URL fetching). |
| 6 | `backend/app/decision.py` | Create | Pure deterministic verdict engine implementing the 5-layer decision flow, evidence builder, caveats, and `safety_disclaimer`. |
| 7 | `backend/app/schemas.py` | Extend | Add `ScanRequest`, `ScanVerdictResponse`, `EvidenceItem`, `ReputationResult`, `ModelAssessment`, list CRUD schemas, and history/stats schemas. |
| 8 | `backend/app/main.py` | Extend | Lifespan init (DB + optional guarded model load), `POST /api/v1/scan`, `GET /api/v1/history`, `GET/POST/DELETE /api/v1/lists/{allowlist\|blocklist}`, `GET /api/v1/model/status`, keeping `GET /health`. |
| 9 | `tests/test_decision_architecture.py` & `tests/test_api.py` | Create | Full unit + FastAPI `TestClient` suite (see Part 5). |
| 10 | `frontend/` & `extension/` | Create later | Admin console & browser extension consuming `/api/v1/*` after backend tests pass and a `production_ready` model is trained. |

*Unchanged files:* `backend/app/features.py` (18-feature production extractor), `datasets/*`, `models/experiments/*`, and `models/synthetic_smoke_test/*`.

---

## Part 5 — Required Test Cases (Before Implementation Sign-Off)

1. **Production-model guard:**
   - Loading `models/synthetic_smoke_test` or `models/experiments/exp_a_full_18` with default `require_production_ready=True` raises `ValueError` (blocked).
   - Loading a model with tampered `sha256` or mismatched `feature_names` fails loudly.
   - Missing root model directory degrades cleanly if configured for fallback or fails explicitly at startup when strict ML is required.
2. **Threshold & 3-tier verdict mapping:**
   - `p >= high_threshold` → `high_risk` (`action="warn"`, `is_verified_threat_intel=False`, `decision_source="ml_model"`).
   - `low_threshold <= p < high_threshold` → `uncertain` (`action="caution"`).
   - `p < low_threshold` → `low_risk` (`action="allow"`, `safety_disclaimer` explicitly states not proof of safety).
   - Custom thresholds via config/env alter verdicts deterministically.
3. **Allowlist / blocklist & threat-intel precedence:**
   - Blocklist hit overrides low ML score → `high_risk`, `decision_source="blocklist_override"`, `action="block"`.
   - Threat-intel `"malicious"` overrides low ML score AND overrides allowlist → `high_risk`, `decision_source="threat_intelligence"`, `is_verified_threat_intel=True`.
   - Allowlist hit with clean/disabled reputation overrides high ML score → `low_risk`, `decision_source="allowlist_override"`.
4. **Fail-safe reputation degradation:**
   - Simulated timeout / 503 / DNS error returns `reputation.status="timeout"` or `"unavailable"` without raising HTTP 500.
   - When reputation is `"unavailable"` and ML score is `< low_threshold` **with** high-severity lexical signal (`has_ip_address=1` or `brand_impersonation_indicator=1` or `has_punycode=1`), decision escalates to `uncertain`.
5. **Input validation & no target-URL fetching:**
   - Empty, malformed, `javascript:`, `file://`, and SSRF/private IP URLs rejected cleanly (`422`/`400`) without crashing.
   - AST/mock verification confirms reputation & decision modules never call `urllib.request`/`httpx`/`requests` on the submitted target URL itself.
6. **Persistence & history provenance:**
   - `POST /api/v1/scan` writes `scan_history` row preserving `decision_source`, `is_verified_threat_intel`, `ml_risk_score`, `reputation_status`, and `thresholds_snapshot`.
   - `GET /api/v1/history` returns paginated records accurately distinguishing `ml_model` vs `threat_intelligence` vs overrides.

---

### Approval Needed

All audit checks are complete and saved here. Let me know if you approve starting **Steps 1–9** (backend decision architecture, guarded loader, SQLite history, API endpoints, and tests) — keeping `features.py`, `datasets/`, `models/`, `frontend/`, and `extension/` untouched until verified.
