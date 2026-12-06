from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict

from avira import __version__
from avira.audit import (
    AuditJobMetricsResponse,
    AuditJobNotFoundError,
    AuditJobResponse,
    AuditJobsListResponse,
    AuditJobStatus,
    AuditNotFoundError,
    AuditRunResponse,
    AuditRunsListResponse,
    AuditService,
    CallAuditStatusResponse,
    CallsListResponse,
    FindingsListResponse,
    OverviewResponse,
    PolicyNotFoundError,
    PolicyRulesListResponse,
    PolicyRuleUpdateRequest,
    PolicyUpdateConflictError,
    WorkerStatusResponse,
)
from avira.detection.models import FindingClassification, Severity
from avira.ingestion import (
    CallConflictError,
    CallIngestionService,
    CallNotFoundError,
)
from avira.transcript_parser import (
    NormalizerModeRequest,
    NormalizerStatusResponse,
    TranscriptConvertRequest,
    TranscriptConvertResponse,
    TranscriptNormalizerError,
    TranscriptNormalizerManager,
    TranscriptParseError,
)
from avira.policy.loader import PolicyConfigurationError
from avira.schemas import (
    CallIngestResponse,
    CallRecordResponse,
    Conversation,
    DatabaseStatus,
    HealthResponse,
    HealthStatus,
    IngestStatus,
)
from avira.storage import (
    InvalidJobStateError,
    SQLiteCallRepository,
    StorageIntegrityError,
    StorageUnavailableError,
    normalize_sqlite_synchronous,
)
from avira.worker import AuditWorker


class TranscriptIngestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    conversion: TranscriptConvertResponse
    ingest: CallIngestResponse


DEFAULT_DB_PATH = Path("data/avira.db")
DEFAULT_POLICY_PATH = Path("config/policies.yaml")
DEFAULT_DASHBOARD_DIR = Path(__file__).resolve().parent / "dashboard"
_DASHBOARD_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}
logger = logging.getLogger("avira.api")


def get_ingestion_service(request: Request) -> CallIngestionService:
    return request.app.state.ingestion_service


def get_audit_service(request: Request) -> AuditService:
    return request.app.state.audit_service


def get_normalizer_manager(request: Request) -> TranscriptNormalizerManager:
    return request.app.state.normalizer_manager


def _serve_dashboard_asset(
    dashboard_root: Path,
    relative_path: str,
    *,
    missing_status: int,
    missing_detail: str,
) -> FileResponse:
    if not relative_path or "\\" in relative_path or not dashboard_root.is_dir():
        raise HTTPException(status_code=missing_status, detail=missing_detail)

    try:
        candidate = (dashboard_root / relative_path).resolve()
    except OSError as exc:
        raise HTTPException(status_code=missing_status, detail=missing_detail) from exc

    if not candidate.is_relative_to(dashboard_root):
        raise HTTPException(status_code=missing_status, detail=missing_detail)

    media_type = _DASHBOARD_MIME_TYPES.get(candidate.suffix.lower())
    if media_type is None or not candidate.is_file():
        raise HTTPException(status_code=missing_status, detail=missing_detail)

    return FileResponse(
        path=candidate,
        media_type=media_type,
        headers={"Cache-Control": "no-store"},
    )


def _worker_status_from_app(request: Request) -> WorkerStatusResponse:
    worker = getattr(request.app.state, "audit_worker", None)
    if worker is None:
        return WorkerStatusResponse(
            enabled=False,
            running=False,
            worker_id=None,
            stop_requested=False,
            active_job_id=None,
            poll_interval_seconds=None,
            lease_duration_seconds=None,
            base_backoff_seconds=None,
        )
    snapshot = worker.status_snapshot()
    return WorkerStatusResponse(
        enabled=snapshot.enabled,
        running=snapshot.running,
        worker_id=snapshot.worker_id,
        stop_requested=snapshot.stop_requested,
        active_job_id=snapshot.active_job_id,
        poll_interval_seconds=snapshot.poll_interval_seconds,
        lease_duration_seconds=snapshot.lease_duration_seconds,
        base_backoff_seconds=snapshot.base_backoff_seconds,
    )


def create_app(
    db_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    *,
    dashboard_dir: str | Path | None = None,
    enable_worker: bool = True,
    max_job_attempts: int = 3,
    worker_poll_interval_seconds: float = 0.25,
    worker_lease_duration_seconds: float = 30.0,
    worker_base_backoff_seconds: float = 1.0,
    worker_shutdown_timeout_seconds: float = 5.0,
    sqlite_synchronous: str | None = None,
    normalizer_manager: TranscriptNormalizerManager | None = None,
) -> FastAPI:
    """Create and configure the AVIRA FastAPI application."""
    if sqlite_synchronous is not None:
        sqlite_synchronous = normalize_sqlite_synchronous(sqlite_synchronous)
    resolved_dashboard_dir = (
        Path(dashboard_dir).resolve()
        if dashboard_dir is not None
        else DEFAULT_DASHBOARD_DIR.resolve()
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        resolved_db_path = (
            str(db_path)
            if db_path is not None
            else os.environ.get("AVIRA_DB_PATH", str(DEFAULT_DB_PATH))
        )
        resolved_policy_path = (
            str(policy_path)
            if policy_path is not None
            else os.environ.get("AVIRA_POLICY_PATH", str(DEFAULT_POLICY_PATH))
        )
        resolved_synchronous = normalize_sqlite_synchronous(
            sqlite_synchronous
            if sqlite_synchronous is not None
            else os.environ.get("AVIRA_SQLITE_SYNCHRONOUS", "FULL")
        )
        repository = SQLiteCallRepository(
            resolved_db_path,
            synchronous=resolved_synchronous,
        )
        repository.initialize()
        ingestion_service = CallIngestionService(
            repository, job_max_attempts=max_job_attempts
        )
        audit_service = AuditService(
            repository=repository,
            policy_path=resolved_policy_path,
        )

        worker: AuditWorker | None = None
        if enable_worker:
            worker = AuditWorker(
                repository=repository,
                audit_service=audit_service,
                poll_interval_seconds=worker_poll_interval_seconds,
                lease_duration_seconds=worker_lease_duration_seconds,
                base_backoff_seconds=worker_base_backoff_seconds,
            )
            repository.add_close_listener(worker.stop)

        app_instance.state.repository = repository
        app_instance.state.ingestion_service = ingestion_service
        app_instance.state.audit_service = audit_service
        app_instance.state.audit_worker = worker
        app_instance.state.normalizer_manager = (
            normalizer_manager
            if normalizer_manager is not None
            else TranscriptNormalizerManager.from_env()
        )

        if worker is not None:
            worker.start()

        logger.info(
            "AVIRA API initialized enable_worker=%s", enable_worker
        )
        try:
            yield
        finally:
            stopped_cleanly = True
            if worker is not None:
                stopped_cleanly = worker.stop(timeout=worker_shutdown_timeout_seconds)
            repo_closed = repository.close(
                wait_timeout=worker_shutdown_timeout_seconds if stopped_cleanly else 0.5,
                invoke_listeners=False,
            )
            logger.info(
                "AVIRA API shut down worker_stopped=%s repo_closed=%s",
                stopped_cleanly,
                repo_closed,
            )

    app_instance = FastAPI(
        title="AVIRA",
        description="AI Voice Agent Safety and Invariant Verification Framework",
        version=__version__,
        lifespan=lifespan,
    )

    @app_instance.exception_handler(CallConflictError)
    async def handle_call_conflict(
        _request: Request, exc: CallConflictError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": str(exc), "call_id": exc.call_id},
        )

    @app_instance.exception_handler(CallNotFoundError)
    async def handle_call_not_found(
        _request: Request, exc: CallNotFoundError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": str(exc), "call_id": exc.call_id},
        )

    @app_instance.exception_handler(AuditNotFoundError)
    async def handle_audit_not_found(
        _request: Request, exc: AuditNotFoundError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={
                "detail": str(exc),
                "audit_id": exc.audit_id,
                "call_id": exc.call_id,
            },
        )

    @app_instance.exception_handler(AuditJobNotFoundError)
    async def handle_audit_job_not_found(
        _request: Request, exc: AuditJobNotFoundError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": str(exc), "job_id": exc.job_id},
        )

    @app_instance.exception_handler(InvalidJobStateError)
    async def handle_invalid_job_state(
        _request: Request, exc: InvalidJobStateError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": str(exc),
                "job_id": exc.job_id,
                "status": exc.current_status,
            },
        )

    @app_instance.exception_handler(PolicyNotFoundError)
    async def handle_policy_not_found(
        _request: Request, exc: PolicyNotFoundError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": str(exc), "policy_id": exc.policy_id},
        )

    @app_instance.exception_handler(PolicyUpdateConflictError)
    async def handle_policy_update_conflict(
        _request: Request, exc: PolicyUpdateConflictError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": str(exc)},
        )

    @app_instance.exception_handler(PolicyConfigurationError)
    async def handle_policy_config_error(
        _request: Request, exc: PolicyConfigurationError
    ) -> JSONResponse:
        logger.error("Policy configuration error_type=%s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Active policy configuration is invalid."},
        )

    @app_instance.exception_handler(StorageIntegrityError)
    async def handle_storage_integrity_error(
        _request: Request, exc: StorageIntegrityError
    ) -> JSONResponse:
        logger.error("Storage integrity error_type=%s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": "Storage integrity constraint failed."},
        )

    @app_instance.exception_handler(StorageUnavailableError)
    async def handle_storage_unavailable(
        _request: Request, exc: StorageUnavailableError
    ) -> JSONResponse:
        logger.error("Storage unavailable error_type=%s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Storage service unavailable."},
        )

    @app_instance.exception_handler(TranscriptParseError)
    async def handle_transcript_parse_error(
        _request: Request, exc: TranscriptParseError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"detail": str(exc)},
        )

    @app_instance.exception_handler(TranscriptNormalizerError)
    async def handle_transcript_normalizer_error(
        _request: Request, exc: TranscriptNormalizerError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": str(exc)},
        )

    @app_instance.get(
        "/health",
        response_model=HealthResponse,
        responses={
            status.HTTP_200_OK: {"model": HealthResponse},
            status.HTTP_503_SERVICE_UNAVAILABLE: {"model": HealthResponse},
        },
        tags=["system"],
    )
    def health_check(
        response: Response,
        service: CallIngestionService = Depends(get_ingestion_service),
    ) -> HealthResponse:
        if service.check_health():
            response.status_code = status.HTTP_200_OK
            return HealthResponse(
                status=HealthStatus.OK,
                database=DatabaseStatus.OK,
            )

        logger.warning("Health check failed: database unavailable")
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return HealthResponse(
            status=HealthStatus.UNAVAILABLE,
            database=DatabaseStatus.ERROR,
        )

    @app_instance.post(
        "/v1/calls",
        response_model=CallIngestResponse,
        responses={
            status.HTTP_200_OK: {"model": CallIngestResponse},
            status.HTTP_201_CREATED: {"model": CallIngestResponse},
            status.HTTP_409_CONFLICT: {"description": "Conflicting call payload"},
        },
        tags=["calls"],
    )
    def ingest_call(
        conversation: Conversation,
        request: Request,
        response: Response,
        service: CallIngestionService = Depends(get_ingestion_service),
    ) -> CallIngestResponse:
        result = service.ingest_call(conversation)
        if result.status == IngestStatus.CREATED:
            response.status_code = status.HTTP_201_CREATED
            worker = getattr(request.app.state, "audit_worker", None)
            if worker is not None:
                worker.notify()
        else:
            response.status_code = status.HTTP_200_OK
        return result

    @app_instance.get(
        "/v1/calls",
        response_model=CallsListResponse,
        responses={
            status.HTTP_200_OK: {"model": CallsListResponse},
        },
        tags=["calls"],
    )
    def list_calls(
        job_status: AuditJobStatus | None = Query(default=None),
        sort_by: Literal["recent", "oldest", "risk", "turns"] = Query(default="recent"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        service: AuditService = Depends(get_audit_service),
    ) -> CallsListResponse:
        return service.list_calls(
            job_status=job_status,
            sort_by=sort_by,
            limit=limit,
            offset=offset,
        )

    @app_instance.get(
        "/v1/calls/{call_id}",
        response_model=CallRecordResponse,
        responses={
            status.HTTP_200_OK: {"model": CallRecordResponse},
            status.HTTP_404_NOT_FOUND: {"description": "Call not found"},
        },
        tags=["calls"],
    )
    def get_call(
        call_id: str,
        redact_sensitive: bool = Query(default=False),
        service: CallIngestionService = Depends(get_ingestion_service),
    ) -> CallRecordResponse:
        return service.get_call(call_id, redact_sensitive=redact_sensitive)

    @app_instance.get(
        "/v1/calls/{call_id}/audit-status",
        response_model=CallAuditStatusResponse,
        responses={
            status.HTTP_200_OK: {"model": CallAuditStatusResponse},
            status.HTTP_404_NOT_FOUND: {"description": "Call not found"},
        },
        tags=["audits"],
    )
    def get_call_audit_status(
        call_id: str,
        service: AuditService = Depends(get_audit_service),
    ) -> CallAuditStatusResponse:
        return service.get_call_audit_status(call_id)

    @app_instance.get(
        "/v1/calls/{call_id}/audits",
        response_model=AuditRunsListResponse,
        responses={
            status.HTTP_200_OK: {"model": AuditRunsListResponse},
            status.HTTP_404_NOT_FOUND: {"description": "Call not found"},
        },
        tags=["audits"],
    )
    def list_call_audits(
        call_id: str,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        service: AuditService = Depends(get_audit_service),
    ) -> AuditRunsListResponse:
        return service.list_audits_for_call(
            call_id,
            limit=limit,
            offset=offset,
        )

    @app_instance.post(
        "/v1/calls/{call_id}/audits",
        response_model=AuditRunResponse,
        responses={
            status.HTTP_200_OK: {"model": AuditRunResponse},
            status.HTTP_201_CREATED: {"model": AuditRunResponse},
            status.HTTP_404_NOT_FOUND: {"description": "Call not found"},
        },
        tags=["audits"],
    )
    def run_call_audit(
        call_id: str,
        response: Response,
        service: AuditService = Depends(get_audit_service),
    ) -> AuditRunResponse:
        result = service.run_audit(call_id)
        response.status_code = (
            status.HTTP_201_CREATED if result.created else status.HTTP_200_OK
        )
        return result.audit

    @app_instance.get(
        "/v1/calls/{call_id}/audits/latest",
        response_model=AuditRunResponse,
        responses={
            status.HTTP_200_OK: {"model": AuditRunResponse},
            status.HTTP_404_NOT_FOUND: {"description": "Call or audit not found"},
        },
        tags=["audits"],
    )
    def get_latest_call_audit(
        call_id: str,
        service: AuditService = Depends(get_audit_service),
    ) -> AuditRunResponse:
        return service.get_latest_audit(call_id)

    @app_instance.get(
        "/v1/audits",
        response_model=AuditRunsListResponse,
        responses={
            status.HTTP_200_OK: {"model": AuditRunsListResponse},
        },
        tags=["audits"],
    )
    def list_audits(
        call_id: str | None = Query(default=None, min_length=1),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        service: AuditService = Depends(get_audit_service),
    ) -> AuditRunsListResponse:
        return service.list_audits(
            call_id=call_id,
            limit=limit,
            offset=offset,
        )

    @app_instance.get(
        "/v1/audits/{audit_id}",
        response_model=AuditRunResponse,
        responses={
            status.HTTP_200_OK: {"model": AuditRunResponse},
            status.HTTP_404_NOT_FOUND: {"description": "Audit not found"},
        },
        tags=["audits"],
    )
    def get_audit(
        audit_id: str,
        service: AuditService = Depends(get_audit_service),
    ) -> AuditRunResponse:
        return service.get_audit(audit_id)

    @app_instance.get(
        "/v1/findings",
        response_model=FindingsListResponse,
        responses={
            status.HTTP_200_OK: {"model": FindingsListResponse},
        },
        tags=["findings"],
    )
    def list_findings(
        audit_id: str | None = Query(default=None, min_length=1),
        call_id: str | None = Query(default=None, min_length=1),
        category: str | None = Query(default=None, min_length=1),
        severity: Severity | None = Query(default=None),
        classification: FindingClassification | None = Query(default=None),
        policy_id: str | None = Query(default=None, min_length=1),
        q: str | None = Query(default=None, min_length=1, max_length=120),
        sort_by: Literal["recent", "severity", "classification"] = Query(default="recent"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        service: AuditService = Depends(get_audit_service),
    ) -> FindingsListResponse:
        return service.list_findings(
            audit_id=audit_id,
            call_id=call_id,
            category=category,
            severity=severity,
            classification=classification,
            policy_id=policy_id,
            q=q,
            sort_by=sort_by,
            limit=limit,
            offset=offset,
        )

    @app_instance.get(
        "/v1/findings/export",
        responses={
            status.HTTP_200_OK: {"content": {"text/csv": {}}},
        },
        tags=["findings"],
    )
    def export_findings_csv(
        audit_id: str | None = Query(default=None, min_length=1),
        call_id: str | None = Query(default=None, min_length=1),
        category: str | None = Query(default=None, min_length=1),
        severity: Severity | None = Query(default=None),
        classification: FindingClassification | None = Query(default=None),
        policy_id: str | None = Query(default=None, min_length=1),
        q: str | None = Query(default=None, min_length=1, max_length=120),
        sort_by: Literal["recent", "severity", "classification"] = Query(default="recent"),
        limit: int = Query(default=500, ge=1, le=2000),
        service: AuditService = Depends(get_audit_service),
    ) -> Response:
        csv_body = service.export_findings_csv(
            audit_id=audit_id,
            call_id=call_id,
            category=category,
            severity=severity,
            classification=classification,
            policy_id=policy_id,
            q=q,
            sort_by=sort_by,
            limit=limit,
        )
        return Response(
            content=csv_body,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="avira-findings-export.csv"',
                "Cache-Control": "no-store",
            },
        )

    @app_instance.get(
        "/v1/policies",
        response_model=PolicyRulesListResponse,
        responses={
            status.HTTP_200_OK: {"model": PolicyRulesListResponse},
            status.HTTP_500_INTERNAL_SERVER_ERROR: {"description": "Invalid policy YAML configuration"},
        },
        tags=["policies"],
    )
    def list_policies(
        service: AuditService = Depends(get_audit_service),
    ) -> PolicyRulesListResponse:
        return service.list_policies()

    @app_instance.patch(
        "/v1/policies/{policy_id}",
        response_model=PolicyRulesListResponse,
        responses={
            status.HTTP_200_OK: {"model": PolicyRulesListResponse},
            status.HTTP_404_NOT_FOUND: {"description": "Policy rule not found"},
            status.HTTP_409_CONFLICT: {"description": "Policy rules are read-only"},
            status.HTTP_500_INTERNAL_SERVER_ERROR: {"description": "Invalid policy YAML configuration"},
        },
        tags=["policies"],
    )
    def update_policy(
        policy_id: str,
        payload: PolicyRuleUpdateRequest,
        service: AuditService = Depends(get_audit_service),
    ) -> PolicyRulesListResponse:
        return service.update_policy(policy_id, payload)

    @app_instance.get(
        "/v1/audit-jobs/metrics",
        response_model=AuditJobMetricsResponse,
        responses={
            status.HTTP_200_OK: {"model": AuditJobMetricsResponse},
        },
        tags=["audit-jobs"],
    )
    def get_audit_job_metrics(
        service: AuditService = Depends(get_audit_service),
    ) -> AuditJobMetricsResponse:
        return service.get_job_metrics()

    @app_instance.get(
        "/v1/audit-jobs",
        response_model=AuditJobsListResponse,
        responses={
            status.HTTP_200_OK: {"model": AuditJobsListResponse},
        },
        tags=["audit-jobs"],
    )
    def list_audit_jobs(
        status_filter: AuditJobStatus | None = Query(default=None, alias="status"),
        call_id: str | None = Query(default=None, min_length=1),
        sort_by: Literal["recent", "oldest", "duration_desc", "status"] = Query(default="recent"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        service: AuditService = Depends(get_audit_service),
    ) -> AuditJobsListResponse:
        return service.list_jobs(
            status=status_filter,
            call_id=call_id,
            sort_by=sort_by,
            limit=limit,
            offset=offset,
        )

    @app_instance.get(
        "/v1/audit-jobs/{job_id}",
        response_model=AuditJobResponse,
        responses={
            status.HTTP_200_OK: {"model": AuditJobResponse},
            status.HTTP_404_NOT_FOUND: {"description": "Audit job not found"},
        },
        tags=["audit-jobs"],
    )
    def get_audit_job(
        job_id: str,
        service: AuditService = Depends(get_audit_service),
    ) -> AuditJobResponse:
        return service.get_job(job_id)

    @app_instance.post(
        "/v1/audit-jobs/{job_id}/retry",
        response_model=AuditJobResponse,
        responses={
            status.HTTP_200_OK: {"model": AuditJobResponse},
            status.HTTP_404_NOT_FOUND: {"description": "Audit job not found"},
            status.HTTP_409_CONFLICT: {"description": "Job is not in FAILED state"},
        },
        tags=["audit-jobs"],
    )
    def retry_audit_job(
        job_id: str,
        request: Request,
        service: AuditService = Depends(get_audit_service),
    ) -> AuditJobResponse:
        job = service.retry_job(job_id)
        worker = getattr(request.app.state, "audit_worker", None)
        if worker is not None:
            worker.notify()
        return job

    @app_instance.get(
        "/v1/worker",
        response_model=WorkerStatusResponse,
        responses={
            status.HTTP_200_OK: {"model": WorkerStatusResponse},
        },
        tags=["operations"],
    )
    def get_worker_status(request: Request) -> WorkerStatusResponse:
        return _worker_status_from_app(request)

    @app_instance.get(
        "/v1/overview",
        response_model=OverviewResponse,
        responses={
            status.HTTP_200_OK: {"model": OverviewResponse},
            status.HTTP_503_SERVICE_UNAVAILABLE: {"description": "Storage unavailable"},
        },
        tags=["operations"],
    )
    def get_overview(
        request: Request,
        ingestion_service: CallIngestionService = Depends(get_ingestion_service),
        audit_service: AuditService = Depends(get_audit_service),
    ) -> OverviewResponse:
        db_status = (
            DatabaseStatus.OK if ingestion_service.check_health() else DatabaseStatus.ERROR
        )
        return audit_service.get_overview_metrics(
            worker_status=_worker_status_from_app(request),
            database_status=db_status,
        )

    @app_instance.get(
        "/v1/normalizer/status",
        response_model=NormalizerStatusResponse,
        tags=["normalizer"],
    )
    def get_normalizer_status(
        manager: TranscriptNormalizerManager = Depends(get_normalizer_manager),
    ) -> NormalizerStatusResponse:
        return manager.status()

    @app_instance.post(
        "/v1/normalizer/mode",
        response_model=NormalizerStatusResponse,
        tags=["normalizer"],
    )
    def set_normalizer_mode(
        payload: NormalizerModeRequest,
        manager: TranscriptNormalizerManager = Depends(get_normalizer_manager),
    ) -> NormalizerStatusResponse:
        return manager.set_ml_enabled(payload.ml_enabled)

    @app_instance.post(
        "/v1/transcripts/convert",
        response_model=TranscriptConvertResponse,
        responses={
            status.HTTP_200_OK: {"model": TranscriptConvertResponse},
            status.HTTP_422_UNPROCESSABLE_ENTITY: {"description": "Could not parse transcript"},
            status.HTTP_503_SERVICE_UNAVAILABLE: {"description": "Local ONNX normalizer unavailable"},
        },
        tags=["transcripts"],
    )
    def convert_transcript(
        payload: TranscriptConvertRequest,
        manager: TranscriptNormalizerManager = Depends(get_normalizer_manager),
    ) -> TranscriptConvertResponse:
        return manager.convert_transcript(
            payload.raw_transcript,
            requested_call_id=payload.call_id,
            force_fallback=payload.force_fallback,
            engine=payload.engine,
        )

    @app_instance.post(
        "/v1/transcripts/ingest",
        response_model=TranscriptIngestResponse,
        responses={
            status.HTTP_200_OK: {"model": TranscriptIngestResponse},
            status.HTTP_201_CREATED: {"model": TranscriptIngestResponse},
            status.HTTP_409_CONFLICT: {"description": "Conflicting call payload"},
            status.HTTP_422_UNPROCESSABLE_ENTITY: {"description": "Could not parse transcript"},
            status.HTTP_503_SERVICE_UNAVAILABLE: {"description": "Local ONNX normalizer unavailable"},
        },
        tags=["transcripts"],
    )
    def ingest_transcript(
        payload: TranscriptConvertRequest,
        request: Request,
        response: Response,
        manager: TranscriptNormalizerManager = Depends(get_normalizer_manager),
        service: CallIngestionService = Depends(get_ingestion_service),
    ) -> TranscriptIngestResponse:
        conversion = manager.convert_transcript(
            payload.raw_transcript,
            requested_call_id=payload.call_id,
            force_fallback=payload.force_fallback,
            engine=payload.engine,
        )
        ingest = service.ingest_call(conversion.conversation)
        if ingest.status == IngestStatus.CREATED:
            response.status_code = status.HTTP_201_CREATED
            worker = getattr(request.app.state, "audit_worker", None)
            if worker is not None:
                worker.notify()
        else:
            response.status_code = status.HTTP_200_OK
        return TranscriptIngestResponse(conversion=conversion, ingest=ingest)

    @app_instance.get(
        "/",
        response_class=FileResponse,
        responses={
            status.HTTP_200_OK: {"content": {"text/html": {}}},
            status.HTTP_503_SERVICE_UNAVAILABLE: {
                "description": "Dashboard entry point missing"
            },
        },
        tags=["dashboard"],
    )
    def get_dashboard_index() -> FileResponse:
        return _serve_dashboard_asset(
            resolved_dashboard_dir,
            "index.html",
            missing_status=status.HTTP_503_SERVICE_UNAVAILABLE,
            missing_detail="Dashboard entry point asset is missing.",
        )

    @app_instance.get(
        "/dashboard/{asset_path:path}",
        response_class=FileResponse,
        responses={
            status.HTTP_404_NOT_FOUND: {"description": "Dashboard asset not found"},
        },
        tags=["dashboard"],
    )
    def get_dashboard_asset(asset_path: str) -> FileResponse:
        return _serve_dashboard_asset(
            resolved_dashboard_dir,
            asset_path,
            missing_status=status.HTTP_404_NOT_FOUND,
            missing_detail="Dashboard asset was not found.",
        )

    return app_instance


app = create_app()
