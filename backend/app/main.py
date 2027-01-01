"""FastAPI application entry point for the phishing URL detection service."""

from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware

from . import __version__
from .config import Settings, load_settings_from_env
from .database import DetectionDatabase
from .decision import evaluate_url
from .model import ProductionModelState, read_model_metrics, try_load_production_model
from .model_lifecycle import list_release_summaries
from .reputation import ReputationProvider, build_reputation_provider
from .schemas import (
    DashboardStatsResponse,
    DecisionSource,
    FeedbackCreate,
    FeedbackListResponse,
    FeedbackResponse,
    FeedbackStatus,
    FeedbackStatusUpdate,
    HealthResponse,
    ListEntryCreate,
    ListEntryResponse,
    ListKind,
    ModelMetricsResponse,
    ModelStatusResponse,
    ScanHistoryItem,
    ScanHistoryResponse,
    ScanRequest,
    ScanVerdictResponse,
    VerdictLevel,
)
from .security import (
    SlidingWindowRateLimiter,
    URLValidationError,
    normalize_list_entry,
    resolve_client_ip,
    validate_and_normalize_url,
)

logger = logging.getLogger(__name__)


def _is_sensitive_admin_request(path: str, method: str) -> bool:
    if path.startswith(("/api/v1/history", "/api/v1/lists", "/api/v1/stats")):
        return True
    if path.startswith("/api/v1/feedback") and method.upper() in {"GET", "PATCH"}:
        return True
    return False


def _ensure_runtime_initialized(target_app: FastAPI) -> None:
    """Lazily initialize DB, guarded model state, reputation provider, and rate limiters."""
    if getattr(target_app.state, "initialized", False):
        return

    settings: Settings = target_app.state.settings
    target_app.state.db = DetectionDatabase(settings.database_path)
    target_app.state.model_state = try_load_production_model(
        settings.model_dir,
        require_production_ready=settings.require_production_model,
        enable_experimental_model=settings.enable_experimental_model,
        experimental_model_id=settings.experimental_model_id,
        experiments_dir=settings.experiments_dir,
    )
    if target_app.state.reputation_provider is None:
        target_app.state.reputation_provider = build_reputation_provider(settings)
    target_app.state.rate_limiter = SlidingWindowRateLimiter(
        settings.rate_limit_requests_per_minute
    )
    target_app.state.feedback_rate_limiter = SlidingWindowRateLimiter(
        settings.feedback_rate_limit_requests_per_minute
    )
    if settings.require_admin_auth and not settings.admin_api_key:
        raise RuntimeError(
            "CEHPOINT_ADMIN_API_KEY must be configured when CEHPOINT_REQUIRE_ADMIN_AUTH is enabled."
        )
    if not settings.admin_api_key:
        logger.warning(
            "CEHPOINT_ADMIN_API_KEY is not configured; admin endpoints "
            "(/api/v1/history*, /api/v1/lists/*, /api/v1/stats, GET/PATCH /api/v1/feedback*) "
            "are UNPROTECTED in local development mode."
        )
    target_app.state.initialized = True


def create_app(
    settings: Settings | None = None,
    *,
    reputation_provider: ReputationProvider | None = None,
) -> FastAPI:
    """Create and configure a FastAPI instance with explicit dependency injection."""
    resolved_settings = settings or load_settings_from_env()

    @asynccontextmanager
    async def lifespan(current_app: FastAPI) -> AsyncIterator[None]:
        _ensure_runtime_initialized(current_app)
        try:
            yield
        finally:
            db: DetectionDatabase | None = getattr(current_app.state, "db", None)
            if db is not None:
                db.close()
                current_app.state.db = None
            current_app.state.initialized = False

    application = FastAPI(
        title="CEHPOINT Phishing Detection API",
        version=__version__,
        description=(
            "Multi-layer phishing URL detection backend combining strict input "
            "validation, allowlist/blocklist overrides, independent threat-intel "
            "checks, production-guarded ML scoring, and persistent audit history."
        ),
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.state.reputation_provider = reputation_provider
    application.state.initialized = False
    application.state.db = None
    application.state.model_state = None
    application.state.rate_limiter = None
    application.state.feedback_rate_limiter = None

    def require_admin_api_key(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> None:
        cfg: Settings = application.state.settings
        expected = cfg.admin_api_key
        if not expected:
            if cfg.require_admin_auth:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Admin authentication is required but CEHPOINT_ADMIN_API_KEY is not configured.",
                )
            return
        if not x_api_key or not secrets.compare_digest(
            x_api_key.encode("utf-8"), expected.encode("utf-8")
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-API-Key header.",
            )

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if _is_sensitive_admin_request(request.url.path, request.method):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        return response

    if resolved_settings.cors_allowed_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved_settings.cors_allowed_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Content-Type", "X-API-Key"],
        )

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    def health_check() -> HealthResponse:
        """Return service liveness status, model status, and admin-auth flag."""
        _ensure_runtime_initialized(application)
        model_state: ProductionModelState = application.state.model_state
        cfg: Settings = application.state.settings
        return HealthResponse(
            status="ok",
            version=__version__,
            model_status=model_state.status,
            admin_auth_enabled=bool(cfg.admin_api_key),
        )

    @application.get(
        "/api/v1/model/status",
        response_model=ModelStatusResponse,
        tags=["system"],
    )
    def get_model_status() -> ModelStatusResponse:
        """Return explicit ML model availability and threshold configuration."""
        _ensure_runtime_initialized(application)
        model_state: ProductionModelState = application.state.model_state
        cfg: Settings = application.state.settings
        prod_ready = (
            bool(model_state.metadata.get("production_ready"))
            if model_state.metadata
            else None
        )
        releases = list_release_summaries(cfg.model_dir)
        latest_release = releases[0] if releases else None
        return ModelStatusResponse(
            available=model_state.available,
            status=model_state.status,
            reason=model_state.reason,
            model_id=model_state.model_id,
            model_version=model_state.active_version or model_state.model_id,
            model_sha256=model_state.model_sha256,
            production_ready=prod_ready,
            is_experimental=model_state.is_experimental,
            high_risk_threshold=cfg.high_risk_threshold,
            low_risk_threshold=cfg.low_risk_threshold,
            active_version=model_state.active_version,
            approval=model_state.approval,
            available_releases=releases,
            latest_release=latest_release,
        )

    @application.post(
        "/api/v1/scan",
        response_model=ScanVerdictResponse,
        tags=["detection"],
    )
    def scan_url(payload: ScanRequest, request: Request) -> ScanVerdictResponse:
        """Evaluate a URL across overrides, threat intelligence, and guarded ML."""
        _ensure_runtime_initialized(application)
        cfg: Settings = application.state.settings
        limiter: SlidingWindowRateLimiter = application.state.rate_limiter
        client_host = resolve_client_ip(
            request.client.host if request.client else None,
            request.headers.get("x-forwarded-for"),
            cfg.trusted_proxies,
        )
        if not limiter.allow(client_host):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; please retry shortly.",
            )

        try:
            validated = validate_and_normalize_url(
                payload.url,
                max_length=cfg.max_url_length,
                allow_private_ip_urls=cfg.allow_private_ip_urls,
            )
        except URLValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        result = evaluate_url(
            validated,
            db=application.state.db,
            reputation_provider=application.state.reputation_provider,
            model_state=application.state.model_state,
            settings=cfg,
            client_source=payload.client_source,
        )
        return ScanVerdictResponse(**result)

    @application.get(
        "/api/v1/model/metrics",
        response_model=ModelMetricsResponse,
        tags=["system"],
    )
    def get_model_metrics() -> ModelMetricsResponse:
        """Return read-only offline evaluation metrics strictly from metadata JSON."""
        _ensure_runtime_initialized(application)
        cfg: Settings = application.state.settings
        model_state: ProductionModelState = application.state.model_state
        payload = read_model_metrics(model_state, cfg.experiments_dir, model_dir=cfg.model_dir)
        return ModelMetricsResponse(**payload)

    @application.get(
        "/api/v1/history",
        response_model=ScanHistoryResponse,
        tags=["history"],
        dependencies=[Depends(require_admin_api_key)],
    )
    def read_history(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        verdict: VerdictLevel | None = Query(default=None),
        decision_source: DecisionSource | None = Query(default=None),
    ) -> ScanHistoryResponse:
        """Return paginated scan verdict history with optional filters."""
        _ensure_runtime_initialized(application)
        db: DetectionDatabase = application.state.db
        items, total = db.get_scan_history(
            limit=limit,
            offset=offset,
            verdict=verdict,
            decision_source=decision_source,
        )
        return ScanHistoryResponse(
            total=total,
            limit=limit,
            offset=offset,
            items=items,
        )

    @application.get(
        "/api/v1/history/{scan_id}",
        response_model=ScanHistoryItem,
        tags=["history"],
        dependencies=[Depends(require_admin_api_key)],
    )
    def read_history_item(scan_id: str) -> ScanHistoryItem:
        """Return the complete stored record for a single scan ID."""
        _ensure_runtime_initialized(application)
        db: DetectionDatabase = application.state.db
        record = db.get_scan_by_id(scan_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Scan record {scan_id!r} not found.",
            )
        return ScanHistoryItem(**record)

    @application.get(
        "/api/v1/stats",
        response_model=DashboardStatsResponse,
        tags=["stats"],
        dependencies=[Depends(require_admin_api_key)],
    )
    def read_stats(
        recent_limit: int = Query(default=10, ge=1, le=50),
    ) -> DashboardStatsResponse:
        """Return genuine database-derived dashboard statistics."""
        _ensure_runtime_initialized(application)
        db: DetectionDatabase = application.state.db
        return DashboardStatsResponse(**db.get_dashboard_stats(recent_limit=recent_limit))

    @application.post(
        "/api/v1/feedback",
        response_model=FeedbackResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["feedback"],
    )
    def submit_feedback(payload: FeedbackCreate, request: Request) -> FeedbackResponse:
        """Submit a suspected false-positive report (never auto-allowlists URLs)."""
        _ensure_runtime_initialized(application)
        cfg: Settings = application.state.settings
        fb_limiter: SlidingWindowRateLimiter = application.state.feedback_rate_limiter
        client_host = resolve_client_ip(
            request.client.host if request.client else None,
            request.headers.get("x-forwarded-for"),
            cfg.trusted_proxies,
        )
        if not fb_limiter.allow(client_host):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Feedback rate limit exceeded; please retry shortly.",
            )

        try:
            validated = validate_and_normalize_url(
                payload.url,
                max_length=cfg.max_url_length,
                allow_private_ip_urls=cfg.allow_private_ip_urls,
            )
        except URLValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        db: DetectionDatabase = application.state.db
        description = payload.description.strip() if payload.description else None
        try:
            stored = db.create_feedback_report(
                submitted_url=validated.submitted_url,
                normalized_url=validated.normalized_url,
                group_domain=validated.group_domain,
                reason=payload.reason,
                description=description or None,
                client_source=payload.client_source,
                scan_id=payload.scan_id,
            )
        except LookupError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        return FeedbackResponse(**stored)

    @application.get(
        "/api/v1/feedback",
        response_model=FeedbackListResponse,
        tags=["feedback"],
        dependencies=[Depends(require_admin_api_key)],
    )
    def read_feedback(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        feedback_status: FeedbackStatus | None = Query(default=None, alias="status"),
    ) -> FeedbackListResponse:
        """Return paginated false-positive feedback reports for admin triage."""
        _ensure_runtime_initialized(application)
        db: DetectionDatabase = application.state.db
        items, total = db.get_feedback_reports(
            limit=limit,
            offset=offset,
            status=feedback_status,
        )
        return FeedbackListResponse(
            total=total,
            limit=limit,
            offset=offset,
            items=[FeedbackResponse(**item) for item in items],
        )

    @application.patch(
        "/api/v1/feedback/{feedback_id}",
        response_model=FeedbackResponse,
        tags=["feedback"],
        dependencies=[Depends(require_admin_api_key)],
    )
    def triage_feedback(
        feedback_id: str,
        payload: FeedbackStatusUpdate,
    ) -> FeedbackResponse:
        """Update the review status/notes of a feedback report (never auto-allowlists)."""
        _ensure_runtime_initialized(application)
        db: DetectionDatabase = application.state.db
        notes = payload.admin_notes.strip() if payload.admin_notes is not None else None
        updated = db.update_feedback_status(
            feedback_id,
            status=payload.status,
            admin_notes=notes,
        )
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Feedback report {feedback_id!r} not found.",
            )
        return FeedbackResponse(**updated)

    @application.get(
        "/api/v1/lists/{list_kind}",
        response_model=list[ListEntryResponse],
        tags=["lists"],
        dependencies=[Depends(require_admin_api_key)],
    )
    def get_list_entries(list_kind: ListKind) -> list[ListEntryResponse]:
        """List all allowlist or blocklist entries."""
        _ensure_runtime_initialized(application)
        db: DetectionDatabase = application.state.db
        return [ListEntryResponse(**row) for row in db.list_entries(list_kind)]

    @application.post(
        "/api/v1/lists/{list_kind}",
        response_model=ListEntryResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["lists"],
        dependencies=[Depends(require_admin_api_key)],
    )
    def create_list_entry(
        list_kind: ListKind,
        payload: ListEntryCreate,
    ) -> ListEntryResponse:
        """Normalize and store an allowlist or blocklist entry."""
        _ensure_runtime_initialized(application)
        cfg: Settings = application.state.settings
        try:
            normalized_entry = normalize_list_entry(
                payload.value,
                payload.match_type,
                max_length=cfg.max_url_length,
            )
        except URLValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        db: DetectionDatabase = application.state.db
        stored = db.add_list_entry(
            list_kind=list_kind,
            match_type=payload.match_type,
            entry_value=normalized_entry,
            reason=payload.reason.strip(),
            added_by=payload.added_by.strip(),
        )
        return ListEntryResponse(**stored)

    @application.delete(
        "/api/v1/lists/{list_kind}/{entry_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["lists"],
        dependencies=[Depends(require_admin_api_key)],
    )
    def delete_list_entry(list_kind: ListKind, entry_id: str) -> None:
        """Remove an allowlist or blocklist entry by ID."""
        _ensure_runtime_initialized(application)
        db: DetectionDatabase = application.state.db
        deleted = db.remove_list_entry(list_kind, entry_id)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"{list_kind} entry {entry_id!r} not found.",
            )

    return application


app = create_app()
