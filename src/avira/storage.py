from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
import uuid


@dataclass(frozen=True, slots=True)
class StoredCallRow:
    call_id: str
    payload_hash: str
    payload_json: str
    event_count: int
    ingested_at: str


@dataclass(frozen=True, slots=True)
class InsertOrGetResult:
    created: bool
    row: StoredCallRow


@dataclass(frozen=True, slots=True)
class StoredAuditRow:
    audit_id: str
    call_id: str
    payload_hash: str
    engine_version: str
    policy_hash: str
    status: str
    finding_count: int
    violation_count: int
    review_required_count: int
    informational_count: int
    created_at: str


@dataclass(frozen=True, slots=True)
class StoredFindingRow:
    finding_id: str
    audit_id: str
    call_id: str
    policy_id: str
    category: str
    severity: str
    classification: str
    description: str
    evidence_event_ids: list[str]
    action_id: str | None
    detection_method: str


@dataclass(frozen=True, slots=True)
class StoredAuditWithFindings:
    audit: StoredAuditRow
    findings: list[StoredFindingRow]


@dataclass(frozen=True, slots=True)
class InsertOrGetAuditResult:
    created: bool
    record: StoredAuditWithFindings


@dataclass(frozen=True, slots=True)
class FindingsQueryResult:
    items: list[StoredFindingRow]
    total: int


@dataclass(frozen=True, slots=True)
class StoredAuditJobRow:
    job_id: str
    call_id: str
    payload_hash: str
    status: str
    total_attempt_count: int
    attempts_in_cycle: int
    manual_retry_count: int
    max_attempts: int
    next_run_at: str
    locked_by: str | None
    locked_at: str | None
    lease_token: str | None
    lease_expires_at: str | None
    audit_id: str | None
    last_error_type: str | None
    last_error_message: str | None
    processing_duration_ms: float | None
    created_at: str
    updated_at: str
    completed_at: str | None


@dataclass(frozen=True, slots=True)
class AuditJobsQueryResult:
    items: list[StoredAuditJobRow]
    total: int


@dataclass(frozen=True, slots=True)
class AuditJobMetricsRow:
    pending_count: int
    processing_count: int
    completed_count: int
    failed_count: int
    total_jobs: int
    total_retry_attempts: int
    total_manual_retries: int
    avg_processing_duration_ms: float | None
    max_processing_duration_ms: float | None
    last_processing_duration_ms: float | None


@dataclass(frozen=True, slots=True)
class StoredCallSummaryRow:
    call_id: str
    payload_hash: str
    event_count: int
    ingested_at: str
    latest_job_id: str | None
    latest_job_status: str | None
    latest_audit_id: str | None
    latest_audit_status: str | None
    latest_audit_created_at: str | None
    finding_count: int | None
    violation_count: int | None
    review_required_count: int | None
    informational_count: int | None


@dataclass(frozen=True, slots=True)
class CallsQueryResult:
    items: list[StoredCallSummaryRow]
    total: int


@dataclass(frozen=True, slots=True)
class AuditRunsQueryResult:
    items: list[StoredAuditRow]
    total: int


@dataclass(frozen=True, slots=True)
class OverviewMetricsRow:
    total_calls: int
    total_audits: int
    total_findings: int
    findings_by_classification: dict[str, int]
    findings_by_severity: dict[str, int]
    findings_by_category: dict[str, int]
    job_metrics: AuditJobMetricsRow


class StorageUnavailableError(RuntimeError):
    """Raised when the backing SQLite database cannot be reached or queried."""


class StorageIntegrityError(RuntimeError):
    """Raised when a SQLite integrity or foreign-key constraint fails."""


class InvalidJobStateError(ValueError):
    """Raised when a job state transition is invalid for its current status."""

    def __init__(self, job_id: str, current_status: str) -> None:
        self.job_id = job_id
        self.current_status = current_status
        super().__init__(
            f"Audit job '{job_id}' cannot be retried from status '{current_status}'."
        )


def compute_job_id(*, call_id: str, payload_hash: str) -> str:
    canonical = json.dumps(
        {"call_id": call_id, "payload_hash": payload_hash},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"JOB-{digest[:16]}"


VALID_SQLITE_SYNCHRONOUS_MODES: tuple[str, ...] = ("FULL", "NORMAL")


def normalize_sqlite_synchronous(mode: str) -> str:
    """Validate and normalize the configured SQLite WAL synchronous pragma."""
    if not isinstance(mode, str):
        raise ValueError("SQLite synchronous mode must be 'FULL' or 'NORMAL'.")
    normalized = mode.strip().upper()
    if normalized not in VALID_SQLITE_SYNCHRONOUS_MODES:
        raise ValueError(
            f"Unsupported SQLite synchronous mode {mode!r}; "
            f"expected one of {VALID_SQLITE_SYNCHRONOUS_MODES}."
        )
    return normalized


class SQLiteCallRepository:
    """
    Thread-safe SQLite persistence layer for calls, audit runs, findings, and jobs.

    Durability setting (`synchronous`):
    - "FULL" (default): calls fsync on every WAL transaction commit so committed
      call ingestions and audit results survive sudden power loss.
    - "NORMAL": skips per-commit WAL fsyncs and fsyncs only during WAL
      checkpoints. Lower commit latency under burst load and safe against process
      or OS crashes, but transactions committed since the last checkpoint can
      roll back on sudden power loss.
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        synchronous: str = "FULL",
    ) -> None:
        self._synchronous = normalize_sqlite_synchronous(synchronous)
        self._raw_path = str(db_path)
        self._is_memory = self._raw_path == ":memory:"
        self._db_path = Path(db_path)
        self._memory_conn: sqlite3.Connection | None = None
        self._memory_lock = threading.RLock()
        self._state_lock = threading.RLock()
        self._conn_condition = threading.Condition(self._state_lock)
        self._active_connections = 0
        self._closed = False
        self._close_deferred = False
        self._close_listeners: list[Callable[[], object]] = []
        self._pool_generation = 0
        self._thread_local = threading.local()
        self._thread_conns: dict[int, tuple[threading.Thread, sqlite3.Connection]] = {}

    @property
    def db_path(self) -> str:
        return self._raw_path

    @property
    def synchronous(self) -> str:
        return self._synchronous

    @property
    def is_closed(self) -> bool:
        with self._state_lock:
            return self._closed

    def add_close_listener(self, listener: Callable[[], object]) -> None:
        with self._state_lock:
            self._close_listeners.append(listener)

    def initialize(self) -> None:
        with self._state_lock:
            self._closed = False
            self._close_deferred = False
        if not self._is_memory:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)

        with self._connection() as conn:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA busy_timeout = 30000;")
            if not self._is_memory:
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute(f"PRAGMA synchronous = {self._synchronous};")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS calls (
                    call_id TEXT PRIMARY KEY,
                    payload_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    ingested_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_runs (
                    audit_id TEXT PRIMARY KEY,
                    call_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    engine_version TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    finding_count INTEGER NOT NULL,
                    violation_count INTEGER NOT NULL,
                    review_required_count INTEGER NOT NULL,
                    informational_count INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (call_id, payload_hash, engine_version, policy_hash),
                    FOREIGN KEY (call_id) REFERENCES calls(call_id) ON DELETE RESTRICT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT NOT NULL,
                    audit_id TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    policy_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    description TEXT NOT NULL,
                    evidence_event_ids TEXT NOT NULL,
                    action_id TEXT,
                    detection_method TEXT NOT NULL,
                    PRIMARY KEY (audit_id, finding_id),
                    FOREIGN KEY (audit_id) REFERENCES audit_runs(audit_id) ON DELETE CASCADE,
                    FOREIGN KEY (call_id) REFERENCES calls(call_id) ON DELETE RESTRICT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_jobs (
                    job_id TEXT PRIMARY KEY,
                    call_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED')),
                    total_attempt_count INTEGER NOT NULL DEFAULT 0,
                    attempts_in_cycle INTEGER NOT NULL DEFAULT 0,
                    manual_retry_count INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 3,
                    next_run_at TEXT NOT NULL,
                    locked_by TEXT,
                    locked_at TEXT,
                    lease_token TEXT,
                    lease_expires_at TEXT,
                    audit_id TEXT,
                    last_error_type TEXT,
                    last_error_message TEXT,
                    processing_duration_ms REAL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    completed_at TEXT,
                    UNIQUE (call_id, payload_hash),
                    FOREIGN KEY (call_id) REFERENCES calls(call_id) ON DELETE RESTRICT,
                    FOREIGN KEY (audit_id) REFERENCES audit_runs(audit_id) ON DELETE SET NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audit_runs_call_created
                ON audit_runs(call_id, created_at DESC);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_findings_audit_id
                ON findings(audit_id);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_findings_call_id
                ON findings(call_id);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_findings_filters
                ON findings(severity, classification, policy_id);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audit_jobs_claim
                ON audit_jobs(status, next_run_at ASC, created_at ASC);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audit_jobs_call_id
                ON audit_jobs(call_id, created_at DESC);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audit_jobs_lease
                ON audit_jobs(status, lease_expires_at);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_calls_ingested_at
                ON calls(ingested_at DESC);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audit_runs_created_at
                ON audit_runs(created_at DESC);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_findings_category
                ON findings(category, severity, classification);
                """
            )

    def close(
        self,
        *,
        wait_timeout: float = 5.0,
        invoke_listeners: bool = True,
    ) -> bool:
        with self._conn_condition:
            self._closed = True
            listeners = list(self._close_listeners) if invoke_listeners else []

        listeners_ok = True
        for listener in listeners:
            res = listener()
            if res is False:
                listeners_ok = False

        deadline = time.monotonic() + wait_timeout
        with self._conn_condition:
            while self._active_connections > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._close_deferred = True
                    return False
                self._conn_condition.wait(timeout=remaining)

            with self._memory_lock:
                mem_conn, pooled_conns = self._drain_pooled_handles_locked()
            self._close_deferred = False

        self._finalize_closed_handles(mem_conn, pooled_conns)
        return listeners_ok

    def ping(self) -> bool:
        if self.is_closed:
            return False
        try:
            if not self._is_memory and not self._db_path.exists():
                return False
            with self._connection() as conn:
                conn.execute("SELECT 1 FROM calls LIMIT 1;").fetchone()
            return True
        except (StorageUnavailableError, sqlite3.Error, OSError):
            return False

    def insert_or_get(
        self,
        *,
        call_id: str,
        payload_hash: str,
        payload_json: str,
        event_count: int,
        ingested_at: str,
        enqueue_audit_job: bool = True,
        job_max_attempts: int = 3,
    ) -> InsertOrGetResult:
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    existing = conn.execute(
                        """
                        SELECT call_id, payload_hash, payload_json, event_count, ingested_at
                        FROM calls
                        WHERE call_id = ?
                        """,
                        (call_id,),
                    ).fetchone()

                    if existing is not None:
                        conn.execute("ROLLBACK;")
                        return InsertOrGetResult(
                            created=False,
                            row=_row_to_stored_call(existing),
                        )

                    conn.execute(
                        """
                        INSERT INTO calls (
                            call_id, payload_hash, payload_json, event_count, ingested_at
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (call_id, payload_hash, payload_json, event_count, ingested_at),
                    )
                    if enqueue_audit_job:
                        job_id = compute_job_id(
                            call_id=call_id, payload_hash=payload_hash
                        )
                        conn.execute(
                            """
                            INSERT INTO audit_jobs (
                                job_id, call_id, payload_hash, status,
                                total_attempt_count, attempts_in_cycle, manual_retry_count,
                                max_attempts, next_run_at, created_at, updated_at
                            ) VALUES (?, ?, ?, 'PENDING', 0, 0, 0, ?, ?, ?, ?)
                            """,
                            (
                                job_id,
                                call_id,
                                payload_hash,
                                job_max_attempts,
                                ingested_at,
                                ingested_at,
                                ingested_at,
                            ),
                        )
                    conn.execute("COMMIT;")
                    return InsertOrGetResult(
                        created=True,
                        row=StoredCallRow(
                            call_id=call_id,
                            payload_hash=payload_hash,
                            payload_json=payload_json,
                            event_count=event_count,
                            ingested_at=ingested_at,
                        ),
                    )
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database write failed.") from exc

    def get_by_call_id(self, call_id: str) -> StoredCallRow | None:
        try:
            with self._connection() as conn:
                row = conn.execute(
                    """
                    SELECT call_id, payload_hash, payload_json, event_count, ingested_at
                    FROM calls
                    WHERE call_id = ?
                    """,
                    (call_id,),
                ).fetchone()
                if row is None:
                    return None
                return _row_to_stored_call(row)
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def get_audit_by_identity(
        self,
        *,
        call_id: str,
        payload_hash: str,
        engine_version: str,
        policy_hash: str,
    ) -> StoredAuditWithFindings | None:
        try:
            with self._connection() as conn:
                audit_row = conn.execute(
                    """
                    SELECT
                        audit_id, call_id, payload_hash, engine_version, policy_hash,
                        status, finding_count, violation_count, review_required_count,
                        informational_count, created_at
                    FROM audit_runs
                    WHERE call_id = ?
                      AND payload_hash = ?
                      AND engine_version = ?
                      AND policy_hash = ?
                    """,
                    (call_id, payload_hash, engine_version, policy_hash),
                ).fetchone()
                if audit_row is None:
                    return None
                return _load_audit_with_findings(conn, audit_row)
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def insert_or_get_audit(
        self,
        *,
        audit: StoredAuditRow,
        findings: Sequence[StoredFindingRow],
    ) -> InsertOrGetAuditResult:
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    existing = conn.execute(
                        """
                        SELECT
                            audit_id, call_id, payload_hash, engine_version, policy_hash,
                            status, finding_count, violation_count, review_required_count,
                            informational_count, created_at
                        FROM audit_runs
                        WHERE call_id = ?
                          AND payload_hash = ?
                          AND engine_version = ?
                          AND policy_hash = ?
                        """,
                        (
                            audit.call_id,
                            audit.payload_hash,
                            audit.engine_version,
                            audit.policy_hash,
                        ),
                    ).fetchone()

                    if existing is not None:
                        record = _load_audit_with_findings(conn, existing)
                        conn.execute("ROLLBACK;")
                        return InsertOrGetAuditResult(created=False, record=record)

                    conn.execute(
                        """
                        INSERT INTO audit_runs (
                            audit_id, call_id, payload_hash, engine_version, policy_hash,
                            status, finding_count, violation_count, review_required_count,
                            informational_count, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            audit.audit_id,
                            audit.call_id,
                            audit.payload_hash,
                            audit.engine_version,
                            audit.policy_hash,
                            audit.status,
                            audit.finding_count,
                            audit.violation_count,
                            audit.review_required_count,
                            audit.informational_count,
                            audit.created_at,
                        ),
                    )
                    if findings:
                        conn.executemany(
                            """
                            INSERT INTO findings (
                                finding_id, audit_id, call_id, policy_id, category,
                                severity, classification, description,
                                evidence_event_ids, action_id, detection_method
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            [
                                (
                                    f.finding_id,
                                    f.audit_id,
                                    f.call_id,
                                    f.policy_id,
                                    f.category,
                                    f.severity,
                                    f.classification,
                                    f.description,
                                    json.dumps(f.evidence_event_ids),
                                    f.action_id,
                                    f.detection_method,
                                )
                                for f in findings
                            ],
                        )
                    conn.execute("COMMIT;")
                    return InsertOrGetAuditResult(
                        created=True,
                        record=StoredAuditWithFindings(
                            audit=audit,
                            findings=list(findings),
                        ),
                    )
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
        except sqlite3.IntegrityError as exc:
            raise StorageIntegrityError("Audit integrity constraint failed.") from exc
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database write failed.") from exc

    def get_audit_by_id(self, audit_id: str) -> StoredAuditWithFindings | None:
        try:
            with self._connection() as conn:
                audit_row = conn.execute(
                    """
                    SELECT
                        audit_id, call_id, payload_hash, engine_version, policy_hash,
                        status, finding_count, violation_count, review_required_count,
                        informational_count, created_at
                    FROM audit_runs
                    WHERE audit_id = ?
                    """,
                    (audit_id,),
                ).fetchone()
                if audit_row is None:
                    return None
                return _load_audit_with_findings(conn, audit_row)
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def get_latest_audit_for_call(
        self, call_id: str
    ) -> StoredAuditWithFindings | None:
        try:
            with self._connection() as conn:
                audit_row = conn.execute(
                    """
                    SELECT
                        audit_id, call_id, payload_hash, engine_version, policy_hash,
                        status, finding_count, violation_count, review_required_count,
                        informational_count, created_at
                    FROM audit_runs
                    WHERE call_id = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT 1
                    """,
                    (call_id,),
                ).fetchone()
                if audit_row is None:
                    return None
                return _load_audit_with_findings(conn, audit_row)
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def query_findings(
        self,
        *,
        audit_id: str | None = None,
        call_id: str | None = None,
        category: str | None = None,
        severity: str | None = None,
        classification: str | None = None,
        policy_id: str | None = None,
        q: str | None = None,
        sort_by: str = "recent",
        limit: int = 50,
        offset: int = 0,
    ) -> FindingsQueryResult:
        conditions: list[str] = []
        params: list[object] = []

        if audit_id is not None:
            conditions.append("f.audit_id = ?")
            params.append(audit_id)
        if call_id is not None:
            conditions.append("f.call_id = ?")
            params.append(call_id)
        if category is not None:
            conditions.append("f.category = ?")
            params.append(category)
        if severity is not None:
            conditions.append("f.severity = ?")
            params.append(severity)
        if classification is not None:
            conditions.append("f.classification = ?")
            params.append(classification)
        if policy_id is not None:
            conditions.append("f.policy_id = ?")
            params.append(policy_id)
        if q is not None:
            needle = q.strip()
            if needle:
                escaped = (
                    needle.lower()
                    .replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                )
                pattern = f"%{escaped}%"
                conditions.append(
                    "(LOWER(f.call_id) LIKE ? ESCAPE '\\' "
                    "OR LOWER(f.policy_id) LIKE ? ESCAPE '\\' "
                    "OR LOWER(f.category) LIKE ? ESCAPE '\\' "
                    "OR LOWER(f.description) LIKE ? ESCAPE '\\')"
                )
                params.extend([pattern, pattern, pattern, pattern])

        sort_clauses = {
            "recent": "ar.created_at DESC, ar.rowid DESC, f.rowid ASC",
            "severity": (
                "CASE f.severity "
                "WHEN 'CRITICAL' THEN 0 "
                "WHEN 'HIGH' THEN 1 "
                "WHEN 'MEDIUM' THEN 2 "
                "WHEN 'LOW' THEN 3 "
                "ELSE 4 END ASC, "
                "CASE f.classification "
                "WHEN 'VIOLATION' THEN 0 "
                "WHEN 'REVIEW_REQUIRED' THEN 1 "
                "ELSE 2 END ASC, "
                "ar.created_at DESC, f.rowid ASC"
            ),
            "classification": (
                "CASE f.classification "
                "WHEN 'VIOLATION' THEN 0 "
                "WHEN 'REVIEW_REQUIRED' THEN 1 "
                "ELSE 2 END ASC, "
                "ar.created_at DESC, f.rowid ASC"
            ),
        }
        order_clause = sort_clauses.get(sort_by)
        if order_clause is None:
            raise ValueError(f"Unsupported findings sort_by: {sort_by}")

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

        try:
            with self._connection() as conn:
                total = conn.execute(
                    f"SELECT COUNT(*) FROM findings f {where_clause}",
                    tuple(params),
                ).fetchone()[0]

                rows = conn.execute(
                    f"""
                    SELECT
                        f.finding_id, f.audit_id, f.call_id, f.policy_id,
                        f.category, f.severity, f.classification, f.description,
                        f.evidence_event_ids, f.action_id, f.detection_method
                    FROM findings f
                    JOIN audit_runs ar ON ar.audit_id = f.audit_id
                    {where_clause}
                    ORDER BY {order_clause}
                    LIMIT ? OFFSET ?
                    """,
                    (*params, limit, offset),
                ).fetchall()

                return FindingsQueryResult(
                    items=[_row_to_stored_finding(row) for row in rows],
                    total=total,
                )
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def recover_stale_jobs(self, *, now: str) -> int:
        """
        Reclaim expired PROCESSING leases so abandoned work can retry (or fail
        if attempts_in_cycle has reached max_attempts).
        """
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    expired_rows = conn.execute(
                        """
                        SELECT job_id, attempts_in_cycle, max_attempts
                        FROM audit_jobs
                        WHERE status = 'PROCESSING'
                          AND lease_expires_at IS NOT NULL
                          AND lease_expires_at <= ?
                        """,
                        (now,),
                    ).fetchall()

                    if not expired_rows:
                        conn.execute("ROLLBACK;")
                        return 0

                    recovered = 0
                    for row in expired_rows:
                        if row["attempts_in_cycle"] < row["max_attempts"]:
                            conn.execute(
                                """
                                UPDATE audit_jobs
                                SET status = 'PENDING',
                                    next_run_at = ?,
                                    locked_by = NULL,
                                    locked_at = NULL,
                                    lease_token = NULL,
                                    lease_expires_at = NULL,
                                    last_error_type = 'AbandonedLeaseRecovered',
                                    last_error_message = 'Previous worker lease expired before completion.',
                                    updated_at = ?
                                WHERE job_id = ? AND status = 'PROCESSING'
                                """,
                                (now, now, row["job_id"]),
                            )
                        else:
                            conn.execute(
                                """
                                UPDATE audit_jobs
                                SET status = 'FAILED',
                                    locked_by = NULL,
                                    locked_at = NULL,
                                    lease_token = NULL,
                                    lease_expires_at = NULL,
                                    last_error_type = 'LeaseExpiredMaxAttempts',
                                    last_error_message = 'Worker lease expired after reaching maximum retry attempts.',
                                    updated_at = ?
                                WHERE job_id = ? AND status = 'PROCESSING'
                                """,
                                (now, row["job_id"]),
                            )
                        recovered += 1

                    conn.execute("COMMIT;")
                    return recovered
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database write failed.") from exc

    def claim_next_job(
        self,
        *,
        worker_id: str,
        now: str,
        lease_duration_seconds: float = 30.0,
    ) -> StoredAuditJobRow | None:
        now_dt = datetime.fromisoformat(now)
        lease_expires_at = (
            now_dt + timedelta(seconds=lease_duration_seconds)
        ).isoformat()
        lease_token = uuid.uuid4().hex

        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    candidate = conn.execute(
                        """
                        SELECT job_id
                        FROM audit_jobs
                        WHERE status = 'PENDING'
                          AND next_run_at <= ?
                        ORDER BY next_run_at ASC, created_at ASC, rowid ASC
                        LIMIT 1
                        """,
                        (now,),
                    ).fetchone()

                    if candidate is None:
                        conn.execute("ROLLBACK;")
                        return None

                    conn.execute(
                        """
                        UPDATE audit_jobs
                        SET status = 'PROCESSING',
                            total_attempt_count = total_attempt_count + 1,
                            attempts_in_cycle = attempts_in_cycle + 1,
                            locked_by = ?,
                            locked_at = ?,
                            lease_token = ?,
                            lease_expires_at = ?,
                            updated_at = ?
                        WHERE job_id = ?
                          AND status = 'PENDING'
                        """,
                        (
                            worker_id,
                            now,
                            lease_token,
                            lease_expires_at,
                            now,
                            candidate["job_id"],
                        ),
                    )
                    claimed = conn.execute(
                        f"SELECT {_AUDIT_JOB_COLUMNS} FROM audit_jobs WHERE job_id = ?",
                        (candidate["job_id"],),
                    ).fetchone()
                    conn.execute("COMMIT;")
                    return _row_to_stored_job(claimed) if claimed is not None else None
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database write failed.") from exc

    def renew_lease(
        self,
        *,
        job_id: str,
        lease_token: str,
        now: str,
        lease_duration_seconds: float = 30.0,
    ) -> bool:
        now_dt = datetime.fromisoformat(now)
        lease_expires_at = (
            now_dt + timedelta(seconds=lease_duration_seconds)
        ).isoformat()
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    cursor = conn.execute(
                        """
                        UPDATE audit_jobs
                        SET lease_expires_at = ?,
                            updated_at = ?
                        WHERE job_id = ?
                          AND status = 'PROCESSING'
                          AND lease_token = ?
                        """,
                        (lease_expires_at, now, job_id, lease_token),
                    )
                    conn.execute("COMMIT;")
                    return cursor.rowcount == 1
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database write failed.") from exc

    def complete_job(
        self,
        *,
        job_id: str,
        lease_token: str,
        audit_id: str,
        duration_ms: float,
        now: str,
    ) -> bool:
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    cursor = conn.execute(
                        """
                        UPDATE audit_jobs
                        SET status = 'COMPLETED',
                            audit_id = ?,
                            locked_by = NULL,
                            locked_at = NULL,
                            lease_token = NULL,
                            lease_expires_at = NULL,
                            last_error_type = NULL,
                            last_error_message = NULL,
                            processing_duration_ms = ?,
                            updated_at = ?,
                            completed_at = ?
                        WHERE job_id = ?
                          AND status = 'PROCESSING'
                          AND lease_token = ?
                        """,
                        (audit_id, duration_ms, now, now, job_id, lease_token),
                    )
                    conn.execute("COMMIT;")
                    return cursor.rowcount == 1
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database write failed.") from exc

    def fail_job(
        self,
        *,
        job_id: str,
        lease_token: str,
        error_type: str,
        error_message: str,
        duration_ms: float,
        now: str,
        base_backoff_seconds: float = 1.0,
        max_backoff_seconds: float = 60.0,
    ) -> StoredAuditJobRow | None:
        now_dt = datetime.fromisoformat(now)
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    current = conn.execute(
                        f"""
                        SELECT {_AUDIT_JOB_COLUMNS}
                        FROM audit_jobs
                        WHERE job_id = ?
                          AND status = 'PROCESSING'
                          AND lease_token = ?
                        """,
                        (job_id, lease_token),
                    ).fetchone()
                    if current is None:
                        conn.execute("ROLLBACK;")
                        return None

                    attempts_in_cycle = current["attempts_in_cycle"]
                    max_attempts = current["max_attempts"]

                    if attempts_in_cycle < max_attempts:
                        delay = min(
                            max_backoff_seconds,
                            base_backoff_seconds * (2 ** max(0, attempts_in_cycle - 1)),
                        )
                        next_run_at = (
                            now_dt + timedelta(seconds=delay)
                        ).isoformat()
                        next_status = "PENDING"
                    else:
                        next_run_at = current["next_run_at"]
                        next_status = "FAILED"

                    conn.execute(
                        """
                        UPDATE audit_jobs
                        SET status = ?,
                            next_run_at = ?,
                            locked_by = NULL,
                            locked_at = NULL,
                            lease_token = NULL,
                            lease_expires_at = NULL,
                            last_error_type = ?,
                            last_error_message = ?,
                            processing_duration_ms = ?,
                            updated_at = ?
                        WHERE job_id = ?
                          AND status = 'PROCESSING'
                          AND lease_token = ?
                        """,
                        (
                            next_status,
                            next_run_at,
                            error_type,
                            error_message,
                            duration_ms,
                            now,
                            job_id,
                            lease_token,
                        ),
                    )
                    updated = conn.execute(
                        f"SELECT {_AUDIT_JOB_COLUMNS} FROM audit_jobs WHERE job_id = ?",
                        (job_id,),
                    ).fetchone()
                    conn.execute("COMMIT;")
                    return _row_to_stored_job(updated) if updated is not None else None
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database write failed.") from exc

    def retry_job(self, *, job_id: str, now: str) -> StoredAuditJobRow | None:
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    current = conn.execute(
                        f"SELECT {_AUDIT_JOB_COLUMNS} FROM audit_jobs WHERE job_id = ?",
                        (job_id,),
                    ).fetchone()
                    if current is None:
                        conn.execute("ROLLBACK;")
                        return None

                    if current["status"] != "FAILED":
                        conn.execute("ROLLBACK;")
                        raise InvalidJobStateError(job_id, current["status"])

                    conn.execute(
                        """
                        UPDATE audit_jobs
                        SET status = 'PENDING',
                            attempts_in_cycle = 0,
                            manual_retry_count = manual_retry_count + 1,
                            next_run_at = ?,
                            locked_by = NULL,
                            locked_at = NULL,
                            lease_token = NULL,
                            lease_expires_at = NULL,
                            updated_at = ?
                        WHERE job_id = ? AND status = 'FAILED'
                        """,
                        (now, now, job_id),
                    )
                    updated = conn.execute(
                        f"SELECT {_AUDIT_JOB_COLUMNS} FROM audit_jobs WHERE job_id = ?",
                        (job_id,),
                    ).fetchone()
                    conn.execute("COMMIT;")
                    return _row_to_stored_job(updated) if updated is not None else None
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
        except InvalidJobStateError:
            raise
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database write failed.") from exc

    def get_job_by_id(self, job_id: str) -> StoredAuditJobRow | None:
        try:
            with self._connection() as conn:
                row = conn.execute(
                    f"SELECT {_AUDIT_JOB_COLUMNS} FROM audit_jobs WHERE job_id = ?",
                    (job_id,),
                ).fetchone()
                return _row_to_stored_job(row) if row is not None else None
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def get_latest_job_for_call(self, call_id: str) -> StoredAuditJobRow | None:
        try:
            with self._connection() as conn:
                row = conn.execute(
                    f"""
                    SELECT {_AUDIT_JOB_COLUMNS}
                    FROM audit_jobs
                    WHERE call_id = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT 1
                    """,
                    (call_id,),
                ).fetchone()
                return _row_to_stored_job(row) if row is not None else None
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def query_jobs(
        self,
        *,
        status: str | None = None,
        call_id: str | None = None,
        sort_by: str = "recent",
        limit: int = 50,
        offset: int = 0,
    ) -> AuditJobsQueryResult:
        conditions: list[str] = []
        params: list[object] = []

        if status is not None:
            conditions.append("status = ?")
            params.append(status)
        if call_id is not None:
            conditions.append("call_id = ?")
            params.append(call_id)

        sort_clauses = {
            "recent": "created_at DESC, rowid DESC",
            "oldest": "created_at ASC, rowid ASC",
            "duration_desc": "COALESCE(processing_duration_ms, -1.0) DESC, created_at DESC, rowid DESC",
            "status": (
                "CASE status "
                "WHEN 'FAILED' THEN 0 "
                "WHEN 'PROCESSING' THEN 1 "
                "WHEN 'PENDING' THEN 2 "
                "ELSE 3 END ASC, "
                "created_at DESC, rowid DESC"
            ),
        }
        order_clause = sort_clauses.get(sort_by)
        if order_clause is None:
            raise ValueError(f"Unsupported jobs sort_by: {sort_by}")

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        try:
            with self._connection() as conn:
                total = conn.execute(
                    f"SELECT COUNT(*) FROM audit_jobs {where_clause}",
                    tuple(params),
                ).fetchone()[0]

                rows = conn.execute(
                    f"""
                    SELECT {_AUDIT_JOB_COLUMNS}
                    FROM audit_jobs
                    {where_clause}
                    ORDER BY {order_clause}
                    LIMIT ? OFFSET ?
                    """,
                    (*params, limit, offset),
                ).fetchall()
                return AuditJobsQueryResult(
                    items=[_row_to_stored_job(row) for row in rows],
                    total=total,
                )
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def list_calls(
        self,
        *,
        job_status: str | None = None,
        sort_by: str = "recent",
        limit: int = 50,
        offset: int = 0,
    ) -> CallsQueryResult:
        conditions: list[str] = []
        params: list[object] = []

        if job_status is not None:
            conditions.append(
                """
                (
                    SELECT aj.status
                    FROM audit_jobs aj
                    WHERE aj.call_id = c.call_id
                    ORDER BY aj.created_at DESC, aj.rowid DESC
                    LIMIT 1
                ) = ?
                """
            )
            params.append(job_status)

        allowed_sorts = {"recent", "oldest", "risk", "turns"}
        if sort_by not in allowed_sorts:
            raise ValueError(f"Unsupported calls sort_by: {sort_by}")

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        try:
            with self._connection() as conn:
                conn.execute("BEGIN DEFERRED;")
                try:
                    total = conn.execute(
                        f"SELECT COUNT(*) FROM calls c {where_clause}",
                        tuple(params),
                    ).fetchone()[0]

                    if sort_by == "risk":
                        rows = conn.execute(
                            f"""
                            SELECT
                                c.call_id,
                                c.payload_hash,
                                c.event_count,
                                c.ingested_at,
                                j.job_id AS latest_job_id,
                                j.status AS latest_job_status,
                                a.audit_id AS latest_audit_id,
                                a.status AS latest_audit_status,
                                a.created_at AS latest_audit_created_at,
                                a.finding_count,
                                a.violation_count,
                                a.review_required_count,
                                a.informational_count
                            FROM calls c
                            LEFT JOIN audit_jobs j ON j.rowid = (
                                SELECT aj.rowid
                                FROM audit_jobs aj
                                WHERE aj.call_id = c.call_id
                                ORDER BY aj.created_at DESC, aj.rowid DESC
                                LIMIT 1
                            )
                            LEFT JOIN audit_runs a ON a.rowid = (
                                SELECT ar.rowid
                                FROM audit_runs ar
                                WHERE ar.call_id = c.call_id
                                ORDER BY ar.created_at DESC, ar.rowid DESC
                                LIMIT 1
                            )
                            {where_clause}
                            ORDER BY
                                COALESCE(a.violation_count, 0) DESC,
                                COALESCE(a.review_required_count, 0) DESC,
                                CASE WHEN j.status = 'FAILED' THEN 1 ELSE 0 END DESC,
                                c.ingested_at DESC,
                                c.rowid DESC
                            LIMIT ? OFFSET ?
                            """,
                            (*params, limit, offset),
                        ).fetchall()
                    else:
                        cte_order = {
                            "recent": "c.ingested_at DESC, c.rowid DESC",
                            "oldest": "c.ingested_at ASC, c.rowid ASC",
                            "turns": "c.event_count DESC, c.ingested_at DESC, c.rowid DESC",
                        }[sort_by]
                        outer_order = {
                            "recent": "p.ingested_at DESC, p.call_rowid DESC",
                            "oldest": "p.ingested_at ASC, p.call_rowid ASC",
                            "turns": "p.event_count DESC, p.ingested_at DESC, p.call_rowid DESC",
                        }[sort_by]
                        rows = conn.execute(
                            f"""
                            WITH paged_calls AS (
                                SELECT c.rowid AS call_rowid, c.call_id, c.payload_hash, c.event_count, c.ingested_at
                                FROM calls c
                                {where_clause}
                                ORDER BY {cte_order}
                                LIMIT ? OFFSET ?
                            )
                            SELECT
                                p.call_id,
                                p.payload_hash,
                                p.event_count,
                                p.ingested_at,
                                j.job_id AS latest_job_id,
                                j.status AS latest_job_status,
                                a.audit_id AS latest_audit_id,
                                a.status AS latest_audit_status,
                                a.created_at AS latest_audit_created_at,
                                a.finding_count,
                                a.violation_count,
                                a.review_required_count,
                                a.informational_count
                            FROM paged_calls p
                            LEFT JOIN audit_jobs j ON j.rowid = (
                                SELECT aj.rowid
                                FROM audit_jobs aj
                                WHERE aj.call_id = p.call_id
                                ORDER BY aj.created_at DESC, aj.rowid DESC
                                LIMIT 1
                            )
                            LEFT JOIN audit_runs a ON a.rowid = (
                                SELECT ar.rowid
                                FROM audit_runs ar
                                WHERE ar.call_id = p.call_id
                                ORDER BY ar.created_at DESC, ar.rowid DESC
                                LIMIT 1
                            )
                            ORDER BY {outer_order}
                            """,
                            (*params, limit, offset),
                        ).fetchall()
                    conn.execute("COMMIT;")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise

                return CallsQueryResult(
                    items=[_row_to_call_summary(row) for row in rows],
                    total=total,
                )
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def list_audits(
        self,
        *,
        call_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> AuditRunsQueryResult:
        conditions: list[str] = []
        params: list[object] = []

        if call_id is not None:
            conditions.append("call_id = ?")
            params.append(call_id)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        try:
            with self._connection() as conn:
                conn.execute("BEGIN DEFERRED;")
                try:
                    total = conn.execute(
                        f"SELECT COUNT(*) FROM audit_runs {where_clause}",
                        tuple(params),
                    ).fetchone()[0]

                    rows = conn.execute(
                        f"""
                        SELECT
                            audit_id, call_id, payload_hash, engine_version, policy_hash,
                            status, finding_count, violation_count, review_required_count,
                            informational_count, created_at
                        FROM audit_runs
                        {where_clause}
                        ORDER BY created_at DESC, rowid DESC
                        LIMIT ? OFFSET ?
                        """,
                        (*params, limit, offset),
                    ).fetchall()
                    conn.execute("COMMIT;")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise

                return AuditRunsQueryResult(
                    items=[_row_to_stored_audit(row) for row in rows],
                    total=total,
                )
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def get_job_metrics(self) -> AuditJobMetricsRow:
        try:
            with self._connection() as conn:
                conn.execute("BEGIN DEFERRED;")
                try:
                    metrics = _query_job_metrics_row(conn)
                    conn.execute("COMMIT;")
                    return metrics
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    def get_overview_metrics(self) -> OverviewMetricsRow:
        try:
            with self._connection() as conn:
                conn.execute("BEGIN DEFERRED;")
                try:
                    total_calls = conn.execute("SELECT COUNT(*) FROM calls").fetchone()[0]
                    total_audits = conn.execute(
                        "SELECT COUNT(*) FROM audit_runs"
                    ).fetchone()[0]
                    total_findings = conn.execute(
                        "SELECT COUNT(*) FROM findings"
                    ).fetchone()[0]
                    class_rows = conn.execute(
                        "SELECT classification, COUNT(*) AS cnt FROM findings GROUP BY classification"
                    ).fetchall()
                    sev_rows = conn.execute(
                        "SELECT severity, COUNT(*) AS cnt FROM findings GROUP BY severity"
                    ).fetchall()
                    cat_rows = conn.execute(
                        "SELECT category, COUNT(*) AS cnt FROM findings GROUP BY category ORDER BY category ASC"
                    ).fetchall()
                    job_metrics = _query_job_metrics_row(conn)
                    conn.execute("COMMIT;")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    raise

                return OverviewMetricsRow(
                    total_calls=total_calls,
                    total_audits=total_audits,
                    total_findings=total_findings,
                    findings_by_classification={
                        str(r["classification"]): int(r["cnt"]) for r in class_rows
                    },
                    findings_by_severity={
                        str(r["severity"]): int(r["cnt"]) for r in sev_rows
                    },
                    findings_by_category={
                        str(r["category"]): int(r["cnt"]) for r in cat_rows
                    },
                    job_metrics=job_metrics,
                )
        except sqlite3.Error as exc:
            raise StorageUnavailableError("Database read failed.") from exc

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        with self._conn_condition:
            if self._closed:
                raise StorageUnavailableError("Database repository is closed.")
            self._active_connections += 1
            gen = self._pool_generation

        try:
            if self._is_memory:
                with self._memory_lock:
                    if self._memory_conn is None:
                        self._memory_conn = sqlite3.connect(
                            ":memory:",
                            timeout=30.0,
                            isolation_level=None,
                            check_same_thread=False,
                        )
                        self._memory_conn.row_factory = sqlite3.Row
                        self._memory_conn.execute("PRAGMA foreign_keys = ON;")
                    yield self._memory_conn
                return

            if getattr(self._thread_local, "in_use", False):
                isolated = self._open_file_connection()
                try:
                    yield isolated
                finally:
                    try:
                        if isolated.in_transaction:
                            isolated.execute("ROLLBACK;")
                    except sqlite3.Error:
                        pass
                    isolated.close()
                return

            tid = threading.get_ident()
            cached = getattr(self._thread_local, "slot", None)
            conn: sqlite3.Connection | None = None
            if cached is not None and cached[0] == gen:
                conn = cached[1]
            else:
                conn = self._open_file_connection()
                dead_conns: list[sqlite3.Connection] = []
                with self._conn_condition:
                    if self._pool_generation != gen:
                        dead_conns.append(conn)
                        conn = None
                    else:
                        stale_tids = [
                            old_tid
                            for old_tid, (old_thread, _old_conn) in self._thread_conns.items()
                            if old_tid == tid or not old_thread.is_alive()
                        ]
                        for old_tid in stale_tids:
                            _old_t, old_conn = self._thread_conns.pop(old_tid)
                            if old_conn is not conn:
                                dead_conns.append(old_conn)
                        self._thread_conns[tid] = (threading.current_thread(), conn)
                        self._thread_local.slot = (gen, conn)
                for old_conn in dead_conns:
                    try:
                        old_conn.close()
                    except sqlite3.Error:
                        pass
                if conn is None:
                    raise StorageUnavailableError("Database repository is closed.")

            self._thread_local.in_use = True
            discard_conn = False
            try:
                yield conn
            except BaseException:
                discard_conn = True
                raise
            finally:
                self._thread_local.in_use = False
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK;")
                    except sqlite3.Error:
                        discard_conn = True
                if discard_conn:
                    self._thread_local.slot = None
                    with self._conn_condition:
                        entry = self._thread_conns.get(tid)
                        if entry is not None and entry[1] is conn:
                            self._thread_conns.pop(tid, None)
                    try:
                        conn.close()
                    except sqlite3.Error:
                        pass
        finally:
            deferred_mem: sqlite3.Connection | None = None
            deferred_conns: list[sqlite3.Connection] = []
            with self._conn_condition:
                self._active_connections -= 1
                if self._closed and self._close_deferred and self._active_connections == 0:
                    with self._memory_lock:
                        deferred_mem, deferred_conns = self._drain_pooled_handles_locked()
                    self._close_deferred = False
                if self._active_connections == 0:
                    self._conn_condition.notify_all()
            if deferred_mem is not None or deferred_conns:
                self._finalize_closed_handles(deferred_mem, deferred_conns)

    def _open_file_connection(self) -> sqlite3.Connection:
        # check_same_thread=False allows repo.close() and dead-thread pruning to close
        # idle handles cleanly; active access remains strictly thread-local per thread.
        conn = sqlite3.connect(
            self._db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 30000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute(f"PRAGMA synchronous = {self._synchronous};")
        except Exception:
            conn.close()
            raise
        return conn

    def _drain_pooled_handles_locked(
        self,
    ) -> tuple[sqlite3.Connection | None, list[sqlite3.Connection]]:
        mem_conn = self._memory_conn
        self._memory_conn = None
        conns = [conn for _, conn in self._thread_conns.values()]
        self._thread_conns.clear()
        self._pool_generation += 1
        return mem_conn, conns

    def _finalize_closed_handles(
        self,
        mem_conn: sqlite3.Connection | None,
        pooled_conns: list[sqlite3.Connection],
    ) -> None:
        if mem_conn is not None:
            try:
                mem_conn.close()
            except sqlite3.Error:
                pass
        if pooled_conns:
            last_idx = len(pooled_conns) - 1
            for idx, conn in enumerate(pooled_conns):
                if idx == last_idx and not self._is_memory:
                    try:
                        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                    except sqlite3.Error:
                        pass
                try:
                    conn.close()
                except sqlite3.Error:
                    pass


_AUDIT_JOB_COLUMNS = """
    job_id, call_id, payload_hash, status,
    total_attempt_count, attempts_in_cycle, manual_retry_count,
    max_attempts, next_run_at, locked_by, locked_at,
    lease_token, lease_expires_at, audit_id,
    last_error_type, last_error_message, processing_duration_ms,
    created_at, updated_at, completed_at
""".strip()


def _load_audit_with_findings(
    conn: sqlite3.Connection, audit_row: sqlite3.Row
) -> StoredAuditWithFindings:
    audit = _row_to_stored_audit(audit_row)
    finding_rows = conn.execute(
        """
        SELECT
            finding_id, audit_id, call_id, policy_id, category,
            severity, classification, description, evidence_event_ids,
            action_id, detection_method
        FROM findings
        WHERE audit_id = ?
        ORDER BY rowid ASC
        """,
        (audit.audit_id,),
    ).fetchall()
    return StoredAuditWithFindings(
        audit=audit,
        findings=[_row_to_stored_finding(row) for row in finding_rows],
    )


def _row_to_stored_call(row: sqlite3.Row) -> StoredCallRow:
    return StoredCallRow(
        call_id=row["call_id"],
        payload_hash=row["payload_hash"],
        payload_json=row["payload_json"],
        event_count=row["event_count"],
        ingested_at=row["ingested_at"],
    )


def _row_to_stored_audit(row: sqlite3.Row) -> StoredAuditRow:
    return StoredAuditRow(
        audit_id=row["audit_id"],
        call_id=row["call_id"],
        payload_hash=row["payload_hash"],
        engine_version=row["engine_version"],
        policy_hash=row["policy_hash"],
        status=row["status"],
        finding_count=row["finding_count"],
        violation_count=row["violation_count"],
        review_required_count=row["review_required_count"],
        informational_count=row["informational_count"],
        created_at=row["created_at"],
    )


def _row_to_stored_finding(row: sqlite3.Row) -> StoredFindingRow:
    return StoredFindingRow(
        finding_id=row["finding_id"],
        audit_id=row["audit_id"],
        call_id=row["call_id"],
        policy_id=row["policy_id"],
        category=row["category"],
        severity=row["severity"],
        classification=row["classification"],
        description=row["description"],
        evidence_event_ids=json.loads(row["evidence_event_ids"]),
        action_id=row["action_id"],
        detection_method=row["detection_method"],
    )


def _row_to_stored_job(row: sqlite3.Row) -> StoredAuditJobRow:
    return StoredAuditJobRow(
        job_id=row["job_id"],
        call_id=row["call_id"],
        payload_hash=row["payload_hash"],
        status=row["status"],
        total_attempt_count=row["total_attempt_count"],
        attempts_in_cycle=row["attempts_in_cycle"],
        manual_retry_count=row["manual_retry_count"],
        max_attempts=row["max_attempts"],
        next_run_at=row["next_run_at"],
        locked_by=row["locked_by"],
        locked_at=row["locked_at"],
        lease_token=row["lease_token"],
        lease_expires_at=row["lease_expires_at"],
        audit_id=row["audit_id"],
        last_error_type=row["last_error_type"],
        last_error_message=row["last_error_message"],
        processing_duration_ms=row["processing_duration_ms"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        completed_at=row["completed_at"],
    )


def _query_job_metrics_row(conn: sqlite3.Connection) -> AuditJobMetricsRow:
    agg = conn.execute(
        """
        SELECT
            COALESCE(SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END), 0) AS pending_count,
            COALESCE(SUM(CASE WHEN status = 'PROCESSING' THEN 1 ELSE 0 END), 0) AS processing_count,
            COALESCE(SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END), 0) AS completed_count,
            COALESCE(SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END), 0) AS failed_count,
            COUNT(*) AS total_jobs,
            COALESCE(SUM(CASE WHEN total_attempt_count > 1 THEN total_attempt_count - 1 ELSE 0 END), 0) AS total_retry_attempts,
            COALESCE(SUM(manual_retry_count), 0) AS total_manual_retries,
            AVG(processing_duration_ms) AS avg_processing_duration_ms,
            MAX(processing_duration_ms) AS max_processing_duration_ms
        FROM audit_jobs
        """
    ).fetchone()
    last_row = conn.execute(
        """
        SELECT processing_duration_ms
        FROM audit_jobs
        WHERE processing_duration_ms IS NOT NULL
        ORDER BY updated_at DESC, rowid DESC
        LIMIT 1
        """
    ).fetchone()

    return AuditJobMetricsRow(
        pending_count=agg["pending_count"],
        processing_count=agg["processing_count"],
        completed_count=agg["completed_count"],
        failed_count=agg["failed_count"],
        total_jobs=agg["total_jobs"],
        total_retry_attempts=agg["total_retry_attempts"],
        total_manual_retries=agg["total_manual_retries"],
        avg_processing_duration_ms=agg["avg_processing_duration_ms"],
        max_processing_duration_ms=agg["max_processing_duration_ms"],
        last_processing_duration_ms=(
            last_row["processing_duration_ms"] if last_row is not None else None
        ),
    )


def _row_to_call_summary(row: sqlite3.Row) -> StoredCallSummaryRow:
    return StoredCallSummaryRow(
        call_id=row["call_id"],
        payload_hash=row["payload_hash"],
        event_count=row["event_count"],
        ingested_at=row["ingested_at"],
        latest_job_id=row["latest_job_id"],
        latest_job_status=row["latest_job_status"],
        latest_audit_id=row["latest_audit_id"],
        latest_audit_status=row["latest_audit_status"],
        latest_audit_created_at=row["latest_audit_created_at"],
        finding_count=row["finding_count"],
        violation_count=row["violation_count"],
        review_required_count=row["review_required_count"],
        informational_count=row["informational_count"],
    )
