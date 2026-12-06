from collections.abc import Callable
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import io
import json
import logging
from pathlib import Path
import threading
from typing import Optional

from pydantic import BaseModel, ConfigDict, model_validator

from avira import __version__
from avira.detection.models import FindingClassification, Severity
from avira.detection.registry import DetectorRegistry, create_default_registry
from avira.ingestion import CallNotFoundError
from avira.policy.engine import PolicyEngine
from avira.policy.loader import (
    PolicyConfig,
    PolicyConfigurationError,
    PolicySetConfig,
    load_policy_config_from_bytes,
    save_policy_config_atomic,
)
from avira.schemas import Conversation, DatabaseStatus
from avira.storage import (
    AuditJobMetricsRow,
    AuditRunsQueryResult,
    CallsQueryResult,
    OverviewMetricsRow,
    SQLiteCallRepository,
    StoredAuditJobRow,
    StoredAuditRow,
    StoredAuditWithFindings,
    StoredCallSummaryRow,
    StoredFindingRow,
)

logger = logging.getLogger("avira.audit")


class AuditExecutionStatus(str, Enum):
    COMPLETED = "completed"


class AuditJobStatus(str, Enum):
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class AuditNotFoundError(Exception):
    """Raised when a requested audit run cannot be found."""

    def __init__(
        self,
        message: str,
        *,
        audit_id: str | None = None,
        call_id: str | None = None,
    ) -> None:
        self.audit_id = audit_id
        self.call_id = call_id
        super().__init__(message)


class AuditJobNotFoundError(Exception):
    """Raised when a requested audit job cannot be found."""

    def __init__(self, job_id: str) -> None:
        self.job_id = job_id
        super().__init__(f"Audit job '{job_id}' was not found.")


class PolicyNotFoundError(Exception):
    """Raised when a requested policy_id does not exist in active policies."""

    def __init__(self, policy_id: str) -> None:
        self.policy_id = policy_id
        super().__init__(f"Policy '{policy_id}' was not found.")


class PolicyUpdateConflictError(Exception):
    """Raised when policy updates cannot persist because an immutable provider is active."""


class StoredFindingResponse(BaseModel):
    """Persisted finding returned by audit and findings APIs."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    audit_id: str
    call_id: str
    policy_id: str
    category: str
    severity: Severity
    classification: FindingClassification
    description: str
    evidence_event_ids: list[str]
    action_id: Optional[str] = None
    detection_method: str


class AuditRunResponse(BaseModel):
    """Structured response representing an executed or cached audit run."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    call_id: str
    payload_hash: str
    engine_version: str
    policy_hash: str
    status: AuditExecutionStatus
    reused: bool
    finding_count: int
    violation_count: int
    review_required_count: int
    informational_count: int
    findings: list[StoredFindingResponse]
    created_at: datetime


class FindingsListResponse(BaseModel):
    """Paginated findings search response."""

    model_config = ConfigDict(extra="forbid")

    items: list[StoredFindingResponse]
    total: int
    limit: int
    offset: int


class PolicyRuleSummaryResponse(BaseModel):
    """Configured policy rule returned for compliance workbench display."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str
    name: Optional[str] = None
    description: Optional[str] = None
    detector: str
    category: str
    enabled: bool
    severity: Severity


class PolicyRuleUpdateRequest(BaseModel):
    """Request body for toggling rule enforcement or tuning default severity."""

    model_config = ConfigDict(extra="forbid")

    enabled: Optional[bool] = None
    severity: Optional[Severity] = None

    @model_validator(mode="after")
    def validate_at_least_one_field(self) -> "PolicyRuleUpdateRequest":
        if self.enabled is None and self.severity is None:
            raise ValueError("Specify at least one of 'enabled' or 'severity'.")
        return self


class PolicyRulesListResponse(BaseModel):
    """Active policy configuration summary."""

    model_config = ConfigDict(extra="forbid")

    policy_hash: str
    items: list[PolicyRuleSummaryResponse]


class AuditJobResponse(BaseModel):
    """Structured representation of a persisted background audit job."""

    model_config = ConfigDict(extra="forbid")

    job_id: str
    call_id: str
    payload_hash: str
    status: AuditJobStatus
    total_attempt_count: int
    attempts_in_cycle: int
    manual_retry_count: int
    max_attempts: int
    next_run_at: datetime
    locked_by: Optional[str] = None
    locked_at: Optional[datetime] = None
    lease_expires_at: Optional[datetime] = None
    audit_id: Optional[str] = None
    last_error_type: Optional[str] = None
    last_error_message: Optional[str] = None
    processing_duration_ms: Optional[float] = None
    created_at: datetime
    updated_at: datetime
    completed_at: Optional[datetime] = None


class CallAuditStatusResponse(BaseModel):
    """Combined call audit job and latest completed audit state."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    latest_job: Optional[AuditJobResponse] = None
    latest_audit_id: Optional[str] = None
    latest_audit_status: Optional[AuditExecutionStatus] = None


class AuditJobsListResponse(BaseModel):
    """Paginated audit job list response."""

    model_config = ConfigDict(extra="forbid")

    items: list[AuditJobResponse]
    total: int
    limit: int
    offset: int


class AuditJobMetricsResponse(BaseModel):
    """Live SQLite-derived queue depth, retry counts, and processing latency metrics."""

    model_config = ConfigDict(extra="forbid")

    queue_depth: int
    pending_count: int
    processing_count: int
    completed_count: int
    failed_count: int
    total_jobs: int
    total_retry_attempts: int
    total_manual_retries: int
    avg_processing_duration_ms: Optional[float] = None
    max_processing_duration_ms: Optional[float] = None
    last_processing_duration_ms: Optional[float] = None


class CallSummaryResponse(BaseModel):
    """Metadata summary for a persisted call without raw transcript content."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    event_count: int
    payload_hash: str
    ingested_at: datetime
    latest_job_id: Optional[str] = None
    latest_job_status: Optional[AuditJobStatus] = None
    latest_audit_id: Optional[str] = None
    latest_audit_status: Optional[AuditExecutionStatus] = None
    latest_audit_created_at: Optional[datetime] = None
    finding_count: Optional[int] = None
    violation_count: Optional[int] = None
    review_required_count: Optional[int] = None
    informational_count: Optional[int] = None


class CallsListResponse(BaseModel):
    """Paginated call summary list response."""

    model_config = ConfigDict(extra="forbid")

    items: list[CallSummaryResponse]
    total: int
    limit: int
    offset: int


class AuditRunSummaryResponse(BaseModel):
    """Lightweight persisted audit run summary for history views."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    call_id: str
    payload_hash: str
    engine_version: str
    policy_hash: str
    status: AuditExecutionStatus
    finding_count: int
    violation_count: int
    review_required_count: int
    informational_count: int
    created_at: datetime


class AuditRunsListResponse(BaseModel):
    """Paginated audit run history list response."""

    model_config = ConfigDict(extra="forbid")

    items: list[AuditRunSummaryResponse]
    total: int
    limit: int
    offset: int


class WorkerStatusResponse(BaseModel):
    """Live worker operational state distinguishing enabled configuration from running thread liveness."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool
    running: bool
    worker_id: Optional[str] = None
    stop_requested: bool = False
    active_job_id: Optional[str] = None
    poll_interval_seconds: Optional[float] = None
    lease_duration_seconds: Optional[float] = None
    base_backoff_seconds: Optional[float] = None


class FindingsSummaryMetricsResponse(BaseModel):
    """Aggregate persisted finding counts across classifications, severities, and categories."""

    model_config = ConfigDict(extra="forbid")

    total_findings: int
    by_classification: dict[FindingClassification, int]
    by_severity: dict[Severity, int]
    by_category: dict[str, int]


class OverviewResponse(BaseModel):
    """Snapshot overview combining calls, audits, job metrics, finding counts, and worker status."""

    model_config = ConfigDict(extra="forbid")

    engine_version: str
    database: DatabaseStatus
    total_calls: int
    total_audits: int
    jobs: AuditJobMetricsResponse
    findings: FindingsSummaryMetricsResponse
    worker: WorkerStatusResponse


@dataclass(frozen=True, slots=True)
class AuditExecutionResult:
    created: bool
    audit: AuditRunResponse


def compute_policy_hash(policy_set: PolicySetConfig) -> str:
    """
    Compute deterministic SHA-256 hash over the normalized policy configuration.
    Ignores YAML comments/formatting while capturing enabled states, severities,
    classification overrides, and params.
    """
    normalized = policy_set.model_dump(mode="json")
    serialized = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def compute_audit_id(
    *,
    call_id: str,
    payload_hash: str,
    engine_version: str,
    policy_hash: str,
) -> str:
    """Compute deterministic audit_id from call, payload, engine version, and policy hash."""
    canonical = json.dumps(
        {
            "call_id": call_id,
            "engine_version": engine_version,
            "payload_hash": payload_hash,
            "policy_hash": policy_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"AUD-{digest[:16]}"


@dataclass(frozen=True, slots=True)
class _CompiledPolicyEntry:
    raw_bytes: bytes | None
    policy_set: PolicySetConfig
    policy_hash: str
    engine: PolicyEngine


class AuditService:
    """
    FastAPI-independent orchestrator linking SQLite conversation storage
    with the deterministic PolicyEngine, audit persistence, and job management.
    """

    def __init__(
        self,
        repository: SQLiteCallRepository,
        policy_path: str | Path = Path("config/policies.yaml"),
        *,
        policy_provider: Callable[[], PolicySetConfig] | None = None,
        registry: DetectorRegistry | None = None,
        engine_version: str = __version__,
    ) -> None:
        self._repository = repository
        self._policy_path = Path(policy_path)
        self._policy_provider = policy_provider
        self._registry = (
            registry if registry is not None else create_default_registry()
        )
        self._engine_version = engine_version
        self._policy_lock = threading.RLock()
        self._cached_file_policy: _CompiledPolicyEntry | None = None
        self._cached_provider_policy: _CompiledPolicyEntry | None = None

    @property
    def engine_version(self) -> str:
        return self._engine_version

    def run_audit(self, call_id: str) -> AuditExecutionResult:
        call_row = self._repository.get_by_call_id(call_id)
        if call_row is None:
            logger.info("Audit requested for missing call_id=%s", call_id)
            raise CallNotFoundError(call_id)

        # Load active policy snapshot (byte-cached when backed by policy_path).
        policy_set = self._load_active_policy_set()
        policy_hash, engine = self._get_compiled_policy(policy_set)
        audit_id = compute_audit_id(
            call_id=call_row.call_id,
            payload_hash=call_row.payload_hash,
            engine_version=self._engine_version,
            policy_hash=policy_hash,
        )

        existing = self._repository.get_audit_by_identity(
            call_id=call_row.call_id,
            payload_hash=call_row.payload_hash,
            engine_version=self._engine_version,
            policy_hash=policy_hash,
        )
        if existing is not None:
            logger.info(
                "Reused audit audit_id=%s call_id=%s engine_version=%s policy_hash=%s finding_count=%d",
                existing.audit.audit_id,
                existing.audit.call_id,
                existing.audit.engine_version,
                existing.audit.policy_hash[:12],
                existing.audit.finding_count,
            )
            return AuditExecutionResult(
                created=False,
                audit=_to_audit_run_response(existing, reused=True),
            )

        conversation = Conversation.model_validate_json(call_row.payload_json)
        report = engine.evaluate(conversation)

        created_at = datetime.now(timezone.utc).isoformat()
        violation_count = report.counts_by_classification.get(
            FindingClassification.VIOLATION, 0
        )
        review_required_count = report.counts_by_classification.get(
            FindingClassification.REVIEW_REQUIRED, 0
        )
        informational_count = report.counts_by_classification.get(
            FindingClassification.INFORMATIONAL, 0
        )

        audit_row = StoredAuditRow(
            audit_id=audit_id,
            call_id=call_row.call_id,
            payload_hash=call_row.payload_hash,
            engine_version=self._engine_version,
            policy_hash=policy_hash,
            status=AuditExecutionStatus.COMPLETED.value,
            finding_count=len(report.findings),
            violation_count=violation_count,
            review_required_count=review_required_count,
            informational_count=informational_count,
            created_at=created_at,
        )
        finding_rows = [
            StoredFindingRow(
                finding_id=finding.finding_id,
                audit_id=audit_id,
                call_id=finding.call_id,
                policy_id=finding.policy_id,
                category=finding.category,
                severity=finding.severity.value,
                classification=finding.classification.value,
                description=finding.description,
                evidence_event_ids=list(finding.evidence_event_ids),
                action_id=finding.action_id,
                detection_method=finding.detection_method,
            )
            for finding in report.findings
        ]

        insert_result = self._repository.insert_or_get_audit(
            audit=audit_row,
            findings=finding_rows,
        )

        logger.info(
            "Audit persisted audit_id=%s call_id=%s engine_version=%s policy_hash=%s created=%s finding_count=%d",
            insert_result.record.audit.audit_id,
            insert_result.record.audit.call_id,
            insert_result.record.audit.engine_version,
            insert_result.record.audit.policy_hash[:12],
            insert_result.created,
            insert_result.record.audit.finding_count,
        )
        return AuditExecutionResult(
            created=insert_result.created,
            audit=_to_audit_run_response(
                insert_result.record,
                reused=not insert_result.created,
            ),
        )

    def get_audit(self, audit_id: str) -> AuditRunResponse:
        record = self._repository.get_audit_by_id(audit_id)
        if record is None:
            raise AuditNotFoundError(
                f"Audit '{audit_id}' was not found.",
                audit_id=audit_id,
            )
        return _to_audit_run_response(record, reused=False)

    def get_latest_audit(self, call_id: str) -> AuditRunResponse:
        if self._repository.get_by_call_id(call_id) is None:
            raise CallNotFoundError(call_id)

        record = self._repository.get_latest_audit_for_call(call_id)
        if record is None:
            raise AuditNotFoundError(
                f"No audit runs found for call '{call_id}'.",
                call_id=call_id,
            )
        return _to_audit_run_response(record, reused=False)

    def list_calls(
        self,
        *,
        job_status: AuditJobStatus | None = None,
        sort_by: str = "recent",
        limit: int = 50,
        offset: int = 0,
    ) -> CallsListResponse:
        result: CallsQueryResult = self._repository.list_calls(
            job_status=job_status.value if job_status is not None else None,
            sort_by=sort_by,
            limit=limit,
            offset=offset,
        )
        return CallsListResponse(
            items=[_to_call_summary_response(item) for item in result.items],
            total=result.total,
            limit=limit,
            offset=offset,
        )

    def list_audits(
        self,
        *,
        call_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> AuditRunsListResponse:
        result: AuditRunsQueryResult = self._repository.list_audits(
            call_id=call_id,
            limit=limit,
            offset=offset,
        )
        return AuditRunsListResponse(
            items=[_to_audit_run_summary_response(item) for item in result.items],
            total=result.total,
            limit=limit,
            offset=offset,
        )

    def list_audits_for_call(
        self,
        call_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> AuditRunsListResponse:
        if self._repository.get_by_call_id(call_id) is None:
            raise CallNotFoundError(call_id)
        return self.list_audits(call_id=call_id, limit=limit, offset=offset)

    def list_findings(
        self,
        *,
        audit_id: str | None = None,
        call_id: str | None = None,
        category: str | None = None,
        severity: Severity | None = None,
        classification: FindingClassification | None = None,
        policy_id: str | None = None,
        q: str | None = None,
        sort_by: str = "recent",
        limit: int = 50,
        offset: int = 0,
    ) -> FindingsListResponse:
        result = self._repository.query_findings(
            audit_id=audit_id,
            call_id=call_id,
            category=category,
            severity=severity.value if severity is not None else None,
            classification=classification.value if classification is not None else None,
            policy_id=policy_id,
            q=q,
            sort_by=sort_by,
            limit=limit,
            offset=offset,
        )
        return FindingsListResponse(
            items=[_to_finding_response(item) for item in result.items],
            total=result.total,
            limit=limit,
            offset=offset,
        )

    def export_findings_csv(
        self,
        *,
        audit_id: str | None = None,
        call_id: str | None = None,
        category: str | None = None,
        severity: Severity | None = None,
        classification: FindingClassification | None = None,
        policy_id: str | None = None,
        q: str | None = None,
        sort_by: str = "recent",
        limit: int = 500,
    ) -> str:
        """Render matching findings (redacted descriptions only) to RFC 4180 CSV safely."""
        page = self.list_findings(
            audit_id=audit_id,
            call_id=call_id,
            category=category,
            severity=severity,
            classification=classification,
            policy_id=policy_id,
            q=q,
            sort_by=sort_by,
            limit=limit,
            offset=0,
        )
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(
            [
                "finding_id",
                "audit_id",
                "call_id",
                "policy_id",
                "category",
                "severity",
                "classification",
                "action_id",
                "detection_method",
                "description",
            ]
        )
        for item in page.items:
            writer.writerow(
                [
                    _safe_csv_cell(item.finding_id),
                    _safe_csv_cell(item.audit_id),
                    _safe_csv_cell(item.call_id),
                    _safe_csv_cell(item.policy_id),
                    _safe_csv_cell(item.category),
                    _safe_csv_cell(item.severity.value),
                    _safe_csv_cell(item.classification.value),
                    _safe_csv_cell(item.action_id or ""),
                    _safe_csv_cell(item.detection_method),
                    _safe_csv_cell(item.description),
                ]
            )
        return buf.getvalue()

    def _policies_response(
        self, policy_hash: str, policy_set: PolicySetConfig
    ) -> PolicyRulesListResponse:
        return PolicyRulesListResponse(
            policy_hash=policy_hash,
            items=[
                PolicyRuleSummaryResponse(
                    policy_id=rule.policy_id,
                    name=rule.name,
                    description=rule.description,
                    detector=rule.detector,
                    category=rule.category
                    or self._registry.get(rule.detector).default_category,
                    enabled=rule.enabled,
                    severity=rule.severity,
                )
                for rule in policy_set.policies
            ],
        )

    def list_policies(self) -> PolicyRulesListResponse:
        policy_set = self._load_active_policy_set()
        policy_hash, _ = self._get_compiled_policy(policy_set)
        return self._policies_response(policy_hash, policy_set)

    def update_policy(
        self, policy_id: str, update: PolicyRuleUpdateRequest
    ) -> PolicyRulesListResponse:
        if self._policy_provider is not None:
            raise PolicyUpdateConflictError(
                "Active policy configuration is read-only when backed by an in-memory provider."
            )

        with self._policy_lock:
            policy_set = self._load_active_policy_set()
            updated_policies: list[PolicyConfig] = []
            matched = False

            for rule in policy_set.policies:
                if rule.policy_id != policy_id:
                    updated_policies.append(rule)
                    continue

                matched = True
                next_enabled = (
                    update.enabled if update.enabled is not None else rule.enabled
                )
                next_severity = (
                    update.severity if update.severity is not None else rule.severity
                )
                next_overrides = dict(rule.severity_overrides)
                if update.severity is not None:
                    if FindingClassification.VIOLATION in next_overrides:
                        next_overrides[FindingClassification.VIOLATION] = next_severity
                    elif FindingClassification.REVIEW_REQUIRED in next_overrides:
                        next_overrides[FindingClassification.REVIEW_REQUIRED] = (
                            next_severity
                        )

                updated_policies.append(
                    rule.model_copy(
                        update={
                            "enabled": next_enabled,
                            "severity": next_severity,
                            "severity_overrides": next_overrides,
                        }
                    )
                )

            if not matched:
                raise PolicyNotFoundError(policy_id)

            updated_set = PolicySetConfig(
                version=policy_set.version, policies=updated_policies
            )
            raw_bytes = save_policy_config_atomic(self._policy_path, updated_set)
            policy_hash = compute_policy_hash(updated_set)
            engine = PolicyEngine(policy_set=updated_set, registry=self._registry)
            self._cached_file_policy = _CompiledPolicyEntry(
                raw_bytes=raw_bytes,
                policy_set=updated_set,
                policy_hash=policy_hash,
                engine=engine,
            )
            logger.info(
                "Updated policy policy_id=%s policy_hash=%s",
                policy_id,
                policy_hash[:12],
            )
            return self._policies_response(policy_hash, updated_set)

    def get_job(self, job_id: str) -> AuditJobResponse:
        row = self._repository.get_job_by_id(job_id)
        if row is None:
            raise AuditJobNotFoundError(job_id)
        return _to_job_response(row)

    def get_call_audit_status(self, call_id: str) -> CallAuditStatusResponse:
        if self._repository.get_by_call_id(call_id) is None:
            raise CallNotFoundError(call_id)

        job_row = self._repository.get_latest_job_for_call(call_id)
        latest_audit = self._repository.get_latest_audit_for_call(call_id)
        return CallAuditStatusResponse(
            call_id=call_id,
            latest_job=_to_job_response(job_row) if job_row is not None else None,
            latest_audit_id=(
                latest_audit.audit.audit_id if latest_audit is not None else None
            ),
            latest_audit_status=(
                AuditExecutionStatus(latest_audit.audit.status)
                if latest_audit is not None
                else None
            ),
        )

    def list_jobs(
        self,
        *,
        status: AuditJobStatus | None = None,
        call_id: str | None = None,
        sort_by: str = "recent",
        limit: int = 50,
        offset: int = 0,
    ) -> AuditJobsListResponse:
        result = self._repository.query_jobs(
            status=status.value if status is not None else None,
            call_id=call_id,
            sort_by=sort_by,
            limit=limit,
            offset=offset,
        )
        return AuditJobsListResponse(
            items=[_to_job_response(item) for item in result.items],
            total=result.total,
            limit=limit,
            offset=offset,
        )

    def retry_job(self, job_id: str) -> AuditJobResponse:
        now = datetime.now(timezone.utc).isoformat()
        row = self._repository.retry_job(job_id=job_id, now=now)
        if row is None:
            raise AuditJobNotFoundError(job_id)
        logger.info(
            "Manual retry queued job_id=%s call_id=%s manual_retry_count=%d total_attempt_count=%d",
            row.job_id,
            row.call_id,
            row.manual_retry_count,
            row.total_attempt_count,
        )
        return _to_job_response(row)

    def get_job_metrics(self) -> AuditJobMetricsResponse:
        metrics: AuditJobMetricsRow = self._repository.get_job_metrics()
        return _to_job_metrics_response(metrics)

    def get_overview_metrics(
        self,
        *,
        worker_status: WorkerStatusResponse,
        database_status: DatabaseStatus = DatabaseStatus.OK,
    ) -> OverviewResponse:
        overview: OverviewMetricsRow = self._repository.get_overview_metrics()
        return OverviewResponse(
            engine_version=self._engine_version,
            database=database_status,
            total_calls=overview.total_calls,
            total_audits=overview.total_audits,
            jobs=_to_job_metrics_response(overview.job_metrics),
            findings=FindingsSummaryMetricsResponse(
                total_findings=overview.total_findings,
                by_classification={
                    cls: overview.findings_by_classification.get(cls.value, 0)
                    for cls in FindingClassification
                },
                by_severity={
                    sev: overview.findings_by_severity.get(sev.value, 0)
                    for sev in Severity
                },
                by_category=dict(sorted(overview.findings_by_category.items())),
            ),
            worker=worker_status,
        )

    def _load_active_policy_set(self) -> PolicySetConfig:
        if self._policy_provider is not None:
            return self._policy_provider()

        try:
            raw_bytes = self._policy_path.read_bytes()
        except OSError as exc:
            with self._policy_lock:
                self._cached_file_policy = None
            raise PolicyConfigurationError(
                f"Unable to read policy configuration file '{self._policy_path}'."
            ) from exc

        with self._policy_lock:
            cached = self._cached_file_policy
            if cached is not None and cached.raw_bytes == raw_bytes:
                return cached.policy_set

        policy_set = load_policy_config_from_bytes(
            raw_bytes,
            source_name=self._policy_path,
        )
        policy_hash = compute_policy_hash(policy_set)
        engine = PolicyEngine(policy_set=policy_set, registry=self._registry)
        entry = _CompiledPolicyEntry(
            raw_bytes=raw_bytes,
            policy_set=policy_set,
            policy_hash=policy_hash,
            engine=engine,
        )
        with self._policy_lock:
            self._cached_file_policy = entry
        return policy_set

    def _get_compiled_policy(
        self, policy_set: PolicySetConfig
    ) -> tuple[str, PolicyEngine]:
        with self._policy_lock:
            file_entry = self._cached_file_policy
            if file_entry is not None and (
                file_entry.policy_set is policy_set
                or file_entry.policy_set == policy_set
            ):
                return file_entry.policy_hash, file_entry.engine

            provider_entry = self._cached_provider_policy
            if provider_entry is not None and (
                provider_entry.policy_set is policy_set
                or provider_entry.policy_set == policy_set
            ):
                return provider_entry.policy_hash, provider_entry.engine

        policy_hash = compute_policy_hash(policy_set)
        engine = PolicyEngine(policy_set=policy_set, registry=self._registry)
        with self._policy_lock:
            self._cached_provider_policy = _CompiledPolicyEntry(
                raw_bytes=None,
                policy_set=policy_set,
                policy_hash=policy_hash,
                engine=engine,
            )
        return policy_hash, engine


def _to_finding_response(row: StoredFindingRow) -> StoredFindingResponse:
    return StoredFindingResponse(
        finding_id=row.finding_id,
        audit_id=row.audit_id,
        call_id=row.call_id,
        policy_id=row.policy_id,
        category=row.category,
        severity=Severity(row.severity),
        classification=FindingClassification(row.classification),
        description=row.description,
        evidence_event_ids=list(row.evidence_event_ids),
        action_id=row.action_id,
        detection_method=row.detection_method,
    )


def _to_audit_run_response(
    record: StoredAuditWithFindings, *, reused: bool
) -> AuditRunResponse:
    audit = record.audit
    return AuditRunResponse(
        audit_id=audit.audit_id,
        call_id=audit.call_id,
        payload_hash=audit.payload_hash,
        engine_version=audit.engine_version,
        policy_hash=audit.policy_hash,
        status=AuditExecutionStatus(audit.status),
        reused=reused,
        finding_count=audit.finding_count,
        violation_count=audit.violation_count,
        review_required_count=audit.review_required_count,
        informational_count=audit.informational_count,
        findings=[_to_finding_response(f) for f in record.findings],
        created_at=datetime.fromisoformat(audit.created_at),
    )


def _to_audit_run_summary_response(audit: StoredAuditRow) -> AuditRunSummaryResponse:
    return AuditRunSummaryResponse(
        audit_id=audit.audit_id,
        call_id=audit.call_id,
        payload_hash=audit.payload_hash,
        engine_version=audit.engine_version,
        policy_hash=audit.policy_hash,
        status=AuditExecutionStatus(audit.status),
        finding_count=audit.finding_count,
        violation_count=audit.violation_count,
        review_required_count=audit.review_required_count,
        informational_count=audit.informational_count,
        created_at=datetime.fromisoformat(audit.created_at),
    )


def _to_call_summary_response(row: StoredCallSummaryRow) -> CallSummaryResponse:
    return CallSummaryResponse(
        call_id=row.call_id,
        event_count=row.event_count,
        payload_hash=row.payload_hash,
        ingested_at=datetime.fromisoformat(row.ingested_at),
        latest_job_id=row.latest_job_id,
        latest_job_status=(
            AuditJobStatus(row.latest_job_status)
            if row.latest_job_status is not None
            else None
        ),
        latest_audit_id=row.latest_audit_id,
        latest_audit_status=(
            AuditExecutionStatus(row.latest_audit_status)
            if row.latest_audit_status is not None
            else None
        ),
        latest_audit_created_at=(
            datetime.fromisoformat(row.latest_audit_created_at)
            if row.latest_audit_created_at is not None
            else None
        ),
        finding_count=row.finding_count,
        violation_count=row.violation_count,
        review_required_count=row.review_required_count,
        informational_count=row.informational_count,
    )


def _to_job_metrics_response(metrics: AuditJobMetricsRow) -> AuditJobMetricsResponse:
    return AuditJobMetricsResponse(
        queue_depth=metrics.pending_count + metrics.processing_count,
        pending_count=metrics.pending_count,
        processing_count=metrics.processing_count,
        completed_count=metrics.completed_count,
        failed_count=metrics.failed_count,
        total_jobs=metrics.total_jobs,
        total_retry_attempts=metrics.total_retry_attempts,
        total_manual_retries=metrics.total_manual_retries,
        avg_processing_duration_ms=metrics.avg_processing_duration_ms,
        max_processing_duration_ms=metrics.max_processing_duration_ms,
        last_processing_duration_ms=metrics.last_processing_duration_ms,
    )


def _to_job_response(row: StoredAuditJobRow) -> AuditJobResponse:
    return AuditJobResponse(
        job_id=row.job_id,
        call_id=row.call_id,
        payload_hash=row.payload_hash,
        status=AuditJobStatus(row.status),
        total_attempt_count=row.total_attempt_count,
        attempts_in_cycle=row.attempts_in_cycle,
        manual_retry_count=row.manual_retry_count,
        max_attempts=row.max_attempts,
        next_run_at=datetime.fromisoformat(row.next_run_at),
        locked_by=row.locked_by,
        locked_at=datetime.fromisoformat(row.locked_at) if row.locked_at else None,
        lease_expires_at=(
            datetime.fromisoformat(row.lease_expires_at)
            if row.lease_expires_at
            else None
        ),
        audit_id=row.audit_id,
        last_error_type=row.last_error_type,
        last_error_message=row.last_error_message,
        processing_duration_ms=row.processing_duration_ms,
        created_at=datetime.fromisoformat(row.created_at),
        updated_at=datetime.fromisoformat(row.updated_at),
        completed_at=(
            datetime.fromisoformat(row.completed_at) if row.completed_at else None
        ),
    )


def _safe_csv_cell(value: str) -> str:
    """Prefix formula-triggering leading characters so CSV cells remain passive in spreadsheets."""
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{value}"
    return value
