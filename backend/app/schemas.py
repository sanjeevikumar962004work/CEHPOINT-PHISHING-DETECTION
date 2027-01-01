"""Pydantic request and response schemas for the phishing detection API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

VerdictLevel = Literal["high_risk", "uncertain", "low_risk"]
DisplayVerdict = Literal["HIGH RISK", "MODERATE", "LOW RISK", "UNVERIFIED"]
VerdictSourceCategory = Literal["ml", "security_rules", "ml_and_rules", "unavailable"]
RecommendedAction = Literal["block", "warn", "caution", "allow"]
DecisionSource = Literal[
    "blocklist_override",
    "allowlist_override",
    "threat_intelligence",
    "ml_model",
    "ml_plus_reputation",
    "policy_fallback",
]
ReputationStatus = Literal[
    "clean",
    "malicious",
    "not_configured",
    "unavailable",
    "timeout",
]
ListKind = Literal["allowlist", "blocklist"]
MatchType = Literal["domain", "url"]
FeedbackStatus = Literal["pending", "reviewed", "confirmed_false_positive", "dismissed"]
FeedbackReason = Literal[
    "legitimate_site_flagged",
    "safe_documentation_or_app",
    "wrong_explanation",
    "other",
]


class HealthResponse(BaseModel):
    """Response payload for the service health check endpoint."""

    status: str
    version: str
    model_status: str = "model_unavailable"
    admin_auth_enabled: bool = False


class ModelStatusResponse(BaseModel):
    """Runtime status of the production-guarded ML model loader."""

    available: bool
    status: str
    reason: str | None = None
    model_id: str | None = None
    model_version: str | None = None
    model_sha256: str | None = None
    production_ready: bool | None = None
    is_experimental: bool = False
    high_risk_threshold: float
    low_risk_threshold: float
    active_version: str | None = None
    approval: dict[str, object] | None = None
    available_releases: list[dict[str, object]] = Field(default_factory=list)
    latest_release: dict[str, object] | None = None


class ScanRequest(BaseModel):
    """Request payload for scanning a URL string."""

    url: str = Field(..., min_length=1, max_length=8192)
    client_source: Literal["api", "extension", "admin_console"] = "api"


class EvidenceItem(BaseModel):
    """Structured explanation item supporting a scan decision."""

    category: Literal["override", "threat_intel", "lexical_feature", "model_caveat"]
    code: str
    detail: str
    value: str | int | float | bool | None = None


class ReputationResult(BaseModel):
    """Outcome of independent threat-intelligence lookup."""

    status: ReputationStatus
    provider: str | None = None
    threat_type: str | None = None
    checked_at: str | None = None
    note: str | None = None


class ModelAssessment(BaseModel):
    """ML model scoring details and explicit availability/caveat metadata."""

    available: bool
    status: str
    model_id: str | None = None
    model_version: str | None = None
    model_sha256: str | None = None
    production_ready: bool | None = None
    is_experimental: bool = False
    ml_risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    phishing_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    phishing_probability_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    ml_verdict: DisplayVerdict = "UNVERIFIED"
    probability_orientation: str | None = None
    invalid_probability: bool = False
    high_risk_threshold: float
    low_risk_threshold: float
    ml_high_risk_threshold: float = 0.90
    ml_low_risk_threshold: float = 0.10
    caveat: str | None = None


class FeatureContributionItem(BaseModel):
    """Exact local ML feature contribution for a single prediction."""

    feature: str
    value: int | float
    contribution: float
    direction: Literal["increases_risk", "decreases_risk", "neutral"]
    reason: str


class MLExplanation(BaseModel):
    """Reconciled per-prediction ML explanation (distinct from static rule evidence)."""

    method: str
    baseline_probability: float
    predicted_probability: float
    reconciliation_error: float
    summary: str
    limitation: str
    contributions: list[FeatureContributionItem]
    top_risk_factors: list[str]
    top_protective_factors: list[str]


class ScanVerdictResponse(BaseModel):
    """Full layered decision payload returned by ``POST /api/v1/scan``."""

    scan_id: str
    submitted_url: str
    normalized_url: str
    group_domain: str
    verdict: VerdictLevel
    display_verdict: DisplayVerdict = "UNVERIFIED"
    recommended_action: RecommendedAction
    decision_source: DecisionSource
    verdict_source_category: VerdictSourceCategory = "unavailable"
    override_applied: bool = False
    is_verified_threat_intel: bool
    safety_disclaimer: str
    explanation_summary: str
    cached: bool = False
    cache_age_seconds: float | None = None
    cache_ttl_seconds: float | None = None
    reputation: ReputationResult
    ml_assessment: ModelAssessment
    ml_explanation: MLExplanation | None = None
    evidence: list[EvidenceItem]
    created_at: str


class ListEntryCreate(BaseModel):
    """Payload to add an entry to the allowlist or blocklist."""

    value: str = Field(..., min_length=1, max_length=8192)
    match_type: MatchType = "domain"
    reason: str = Field(..., min_length=1, max_length=500)
    added_by: str = Field(default="admin", min_length=1, max_length=100)


class ListEntryResponse(BaseModel):
    """Stored allowlist/blocklist entry."""

    entry_id: str
    list_kind: ListKind
    match_type: MatchType
    entry_value: str
    reason: str
    added_by: str
    created_at: str


class ScanHistoryItem(BaseModel):
    """Persisted scan verdict audit record."""

    scan_id: str
    submitted_url: str
    normalized_url: str
    group_domain: str
    verdict: VerdictLevel
    display_verdict: DisplayVerdict = "UNVERIFIED"
    recommended_action: RecommendedAction
    decision_source: DecisionSource
    verdict_source_category: VerdictSourceCategory = "unavailable"
    override_applied: bool = False
    is_verified_threat_intel: bool
    ml_risk_score: float | None = None
    model_id: str | None = None
    model_sha256: str | None = None
    reputation_status: ReputationStatus
    reputation_provider: str | None = None
    client_source: str
    thresholds: dict[str, float]
    evidence: list[EvidenceItem]
    explanation_summary: str | None = None
    ml_explanation: MLExplanation | None = None
    cached: bool = False
    safety_disclaimer: str
    created_at: str


class ScanHistoryResponse(BaseModel):
    """Paginated scan verdict history response."""

    total: int
    limit: int
    offset: int
    items: list[ScanHistoryItem]


class FeedbackCreate(BaseModel):
    """User or extension submission reporting a suspected false positive."""

    url: str = Field(..., min_length=1, max_length=8192)
    scan_id: str | None = Field(default=None, min_length=1, max_length=100)
    reason: FeedbackReason
    description: str | None = Field(default=None, max_length=1000)
    client_source: Literal["api", "extension", "admin_console"] = "extension"


class FeedbackStatusUpdate(BaseModel):
    """Administrator triage update for a feedback report."""

    status: FeedbackStatus
    admin_notes: str | None = Field(default=None, max_length=1000)


class FeedbackResponse(BaseModel):
    """Stored false-positive feedback report."""

    feedback_id: str
    scan_id: str | None = None
    submitted_url: str
    normalized_url: str
    group_domain: str
    reason: str
    description: str | None = None
    client_source: str
    status: FeedbackStatus
    admin_notes: str | None = None
    created_at: str
    updated_at: str


class FeedbackListResponse(BaseModel):
    """Paginated list of feedback reports."""

    total: int
    limit: int
    offset: int
    items: list[FeedbackResponse]


class CacheStats(BaseModel):
    """Aggregate scan cache hit/miss counters derived from scan_history."""

    hits: int
    misses: int
    hit_rate: float | None = None


class FeedbackStatsSummary(BaseModel):
    """Aggregate feedback report counters."""

    total: int
    pending: int
    by_status: dict[str, int]


class RecentScanSummary(BaseModel):
    """Compact scan event for dashboard activity feeds."""

    scan_id: str
    normalized_url: str
    group_domain: str
    verdict: VerdictLevel
    decision_source: DecisionSource
    client_source: str
    cached: bool
    created_at: str


class DashboardStatsResponse(BaseModel):
    """Genuine database-derived dashboard statistics."""

    total_scans: int
    by_verdict: dict[str, int]
    by_decision_source: dict[str, int]
    by_client_source: dict[str, int]
    cache_stats: CacheStats
    feedback: FeedbackStatsSummary
    recent_activity: list[RecentScanSummary]


class ModelMetricsValues(BaseModel):
    """Offline evaluation metrics read strictly from saved metadata JSON."""

    accuracy: float | None = None
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    macro_f1: float | None = None
    roc_auc: float | None = None
    pr_auc: float | None = None
    false_positive_rate: float | None = None
    false_negative_rate: float | None = None
    confusion_matrix: dict[str, object] | None = None


class ModelExperimentSummary(BaseModel):
    """Read-only summary of a single saved model evaluation metadata record."""

    model_id: str
    model_type: str | None = None
    trained_at: str | None = None
    feature_count: int | None = None
    feature_names: list[str] | None = None
    dropped_features: list[str] = Field(default_factory=list)
    is_synthetic: bool = False
    production_ready: bool = False
    warning: str | None = None
    model_sha256: str | None = None
    hyperparameters: dict[str, object] | None = None
    class_imbalance: dict[str, object] | None = None
    target_evaluation: dict[str, object] | None = None
    metrics: ModelMetricsValues
    baselines: dict[str, dict[str, float | None]] = Field(default_factory=dict)
    top_features: list[dict[str, object]] = Field(default_factory=list)


class ModelMetricsResponse(BaseModel):
    """Read-only benchmark evaluation metrics response."""

    status: Literal["available", "unavailable"]
    benchmark_only: bool = True
    production_ready: bool = False
    shortcut_bias_warning: str | None = None
    note: str
    active_model: ModelExperimentSummary | None = None
    experiments: list[ModelExperimentSummary] = Field(default_factory=list)
    releases: list[ModelExperimentSummary] = Field(default_factory=list)
