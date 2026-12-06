from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import threading
import time
import uuid

from pydantic import ValidationError

from avira.audit import AuditService
from avira.detection.registry import UnknownDetectorError
from avira.ingestion import CallNotFoundError
from avira.policy.loader import PolicyConfigurationError
from avira.storage import (
    SQLiteCallRepository,
    StorageIntegrityError,
    StorageUnavailableError,
)

logger = logging.getLogger("avira.worker")

_ALLOWLISTED_ERROR_SUMMARIES: tuple[tuple[type[BaseException], str], ...] = (
    (
        PolicyConfigurationError,
        "Active policy configuration failed validation.",
    ),
    (
        UnknownDetectorError,
        "Configured policy references an unregistered detector.",
    ),
    (
        CallNotFoundError,
        "Referenced conversation record was not found.",
    ),
    (
        StorageUnavailableError,
        "Database storage is temporarily unavailable.",
    ),
    (
        StorageIntegrityError,
        "Audit persistence violated a storage integrity constraint.",
    ),
    (
        ValidationError,
        "Stored conversation payload failed schema validation.",
    ),
    (
        TimeoutError,
        "Audit job execution exceeded timeout limit.",
    ),
)


@dataclass(frozen=True, slots=True)
class WorkerStatusSnapshot:
    """Thread-safe snapshot of AuditWorker configuration and live runtime state."""

    enabled: bool
    running: bool
    worker_id: str | None
    stop_requested: bool
    active_job_id: str | None
    poll_interval_seconds: float | None
    lease_duration_seconds: float | None
    base_backoff_seconds: float | None


def sanitize_job_error(exc: BaseException) -> tuple[str, str]:
    """
    Map an exception to its class name and a static, allowlisted summary.
    Never exposes raw exception messages that might carry payload fragments.
    """
    error_type = type(exc).__name__
    for exc_type, safe_summary in _ALLOWLISTED_ERROR_SUMMARIES:
        if isinstance(exc, exc_type):
            return error_type, safe_summary
    return error_type, "Audit execution failed due to an internal processing error."


def _default_utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AuditWorker:
    """
    Background worker executing SQLite outbox audit jobs with lease fencing,
    periodic lease renewal, stale-lease recovery, and exponential backoff retries.
    """

    def __init__(
        self,
        *,
        repository: SQLiteCallRepository,
        audit_service: AuditService,
        worker_id: str | None = None,
        poll_interval_seconds: float = 0.25,
        lease_duration_seconds: float = 30.0,
        lease_renew_interval_seconds: float | None = None,
        recovery_interval_seconds: float | None = None,
        base_backoff_seconds: float = 1.0,
        max_backoff_seconds: float = 60.0,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._repository = repository
        self._audit_service = audit_service
        self._worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"
        self._poll_interval_seconds = poll_interval_seconds
        self._lease_duration_seconds = lease_duration_seconds
        self._lease_renew_interval_seconds = (
            lease_renew_interval_seconds
            if lease_renew_interval_seconds is not None
            else min(10.0, max(0.02, lease_duration_seconds / 3.0))
        )
        self._recovery_interval_seconds = (
            recovery_interval_seconds
            if recovery_interval_seconds is not None
            else min(5.0, max(0.05, lease_duration_seconds / 2.0))
        )
        self._base_backoff_seconds = base_backoff_seconds
        self._max_backoff_seconds = max_backoff_seconds
        self._now_fn = now_fn or _default_utc_now

        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lifecycle_lock = threading.Lock()
        self._heartbeat_lock = threading.Lock()
        self._heartbeat_cond = threading.Condition(self._heartbeat_lock)
        self._heartbeat_thread: threading.Thread | None = None
        self._heartbeat_stop = False
        self._persistent_heartbeat = False
        self._heartbeat_sleeping_idle = True
        self._active_job_id: str | None = None
        self._active_lease_token: str | None = None
        self._active_next_renew_mono: float = 0.0

    @property
    def worker_id(self) -> str:
        return self._worker_id

    def status_snapshot(self) -> WorkerStatusSnapshot:
        """Return live worker thread and configuration status without altering state."""
        # Keep _lifecycle_lock -> _heartbeat_lock order matching stop().
        with self._lifecycle_lock:
            thread = self._thread
            running = thread is not None and thread.is_alive()
            stop_requested = self._stop_event.is_set()
        with self._heartbeat_lock:
            active_job_id = self._active_job_id if running else None

        return WorkerStatusSnapshot(
            enabled=True,
            running=running,
            worker_id=self._worker_id,
            stop_requested=stop_requested,
            active_job_id=active_job_id,
            poll_interval_seconds=self._poll_interval_seconds,
            lease_duration_seconds=self._lease_duration_seconds,
            base_backoff_seconds=self._base_backoff_seconds,
        )

    def start(self) -> None:
        with self._lifecycle_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._wake_event.clear()
            with self._heartbeat_cond:
                self._heartbeat_stop = False
                self._persistent_heartbeat = True
            self.recover_once()
            self._thread = threading.Thread(
                target=self._run_loop,
                name=f"avira-{self._worker_id}",
                daemon=True,
            )
            self._thread.start()
            logger.info("Audit worker started worker_id=%s", self._worker_id)

    def notify(self) -> None:
        self._wake_event.set()

    def stop(self, timeout: float = 5.0) -> bool:
        with self._lifecycle_lock:
            thread = self._thread
            self._stop_event.set()
            self._wake_event.set()

        with self._heartbeat_cond:
            self._heartbeat_stop = True
            self._persistent_heartbeat = False
            hb_thread = self._heartbeat_thread
            self._heartbeat_cond.notify_all()

        deadline = time.monotonic() + timeout
        if thread is not None:
            remaining = max(0.0, deadline - time.monotonic())
            thread.join(timeout=remaining)

        if hb_thread is not None:
            remaining = max(0.0, deadline - time.monotonic())
            hb_thread.join(timeout=remaining)

        thread_stopped = thread is None or not thread.is_alive()
        hb_stopped = hb_thread is None or not hb_thread.is_alive()
        stopped_cleanly = thread_stopped and hb_stopped

        if stopped_cleanly:
            with self._lifecycle_lock:
                if self._thread is thread:
                    self._thread = None
            with self._heartbeat_cond:
                if self._heartbeat_thread is hb_thread:
                    self._heartbeat_thread = None
            logger.info("Audit worker stopped worker_id=%s", self._worker_id)
        else:
            logger.warning(
                "Audit worker shutdown timed out worker_id=%s timeout=%.2fs",
                self._worker_id,
                timeout,
            )
        return stopped_cleanly

    def recover_once(self) -> int:
        if self._repository.is_closed:
            return 0
        try:
            recovered = self._repository.recover_stale_jobs(
                now=self._now_fn().isoformat()
            )
            if recovered > 0:
                logger.warning(
                    "Recovered stale processing jobs count=%d worker_id=%s",
                    recovered,
                    self._worker_id,
                )
            return recovered
        except StorageUnavailableError:
            return 0

    def process_once(self) -> bool:
        if self._repository.is_closed:
            return False

        now_iso = self._now_fn().isoformat()
        try:
            job = self._repository.claim_next_job(
                worker_id=self._worker_id,
                now=now_iso,
                lease_duration_seconds=self._lease_duration_seconds,
            )
        except StorageUnavailableError:
            return False

        if job is None:
            return False

        assert job.lease_token is not None
        lease_token = job.lease_token

        use_heartbeat = self._lease_renew_interval_seconds > 0
        persistent_heartbeat = False
        one_shot_hb_thread: threading.Thread | None = None
        if use_heartbeat:
            with self._heartbeat_cond:
                persistent_heartbeat = self._persistent_heartbeat
                self._heartbeat_stop = False
                self._ensure_heartbeat_thread_locked()
                if not persistent_heartbeat:
                    one_shot_hb_thread = self._heartbeat_thread
                self._active_job_id = job.job_id
                self._active_lease_token = lease_token
                self._active_next_renew_mono = (
                    time.monotonic() + self._lease_renew_interval_seconds
                )
                if self._heartbeat_sleeping_idle:
                    self._heartbeat_sleeping_idle = False
                    self._heartbeat_cond.notify_all()
        else:
            with self._heartbeat_cond:
                self._active_job_id = job.job_id

        started = time.perf_counter()
        result = None
        captured_exc: Exception | None = None
        try:
            result = self._audit_service.run_audit(job.call_id)
        except Exception as exc:
            captured_exc = exc
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000.0, 3)
            with self._heartbeat_cond:
                if self._active_job_id == job.job_id:
                    self._active_job_id = None
                    self._active_lease_token = None
                    self._active_next_renew_mono = 0.0
                if not persistent_heartbeat and one_shot_hb_thread is not None:
                    self._heartbeat_stop = True
                    self._heartbeat_cond.notify_all()
            if not persistent_heartbeat and one_shot_hb_thread is not None:
                one_shot_hb_thread.join(timeout=2.0)
                with self._heartbeat_cond:
                    if self._heartbeat_thread is one_shot_hb_thread:
                        self._heartbeat_thread = None
                    if not self._persistent_heartbeat and not self._stop_event.is_set():
                        self._heartbeat_stop = False

        if captured_exc is not None:
            error_type, safe_summary = sanitize_job_error(captured_exc)
            if self._repository.is_closed:
                return False

            try:
                updated = self._repository.fail_job(
                    job_id=job.job_id,
                    lease_token=lease_token,
                    error_type=error_type,
                    error_message=safe_summary,
                    duration_ms=duration_ms,
                    now=self._now_fn().isoformat(),
                    base_backoff_seconds=self._base_backoff_seconds,
                    max_backoff_seconds=self._max_backoff_seconds,
                )
                if updated is None:
                    logger.warning(
                        "Audit job failure skipped due to stale lease job_id=%s worker_id=%s",
                        job.job_id,
                        self._worker_id,
                    )
                else:
                    logger.warning(
                        "Audit job failed job_id=%s call_id=%s worker_id=%s error_type=%s status=%s attempt=%d/%d",
                        updated.job_id,
                        updated.call_id,
                        self._worker_id,
                        error_type,
                        updated.status,
                        updated.attempts_in_cycle,
                        updated.max_attempts,
                    )
            except StorageUnavailableError:
                logger.warning(
                    "Audit job failure skipped: storage unavailable job_id=%s worker_id=%s",
                    job.job_id,
                    self._worker_id,
                )
            return True

        assert result is not None
        if self._repository.is_closed:
            return False

        try:
            completed = self._repository.complete_job(
                job_id=job.job_id,
                lease_token=lease_token,
                audit_id=result.audit.audit_id,
                duration_ms=duration_ms,
                now=self._now_fn().isoformat(),
            )
            if completed:
                logger.info(
                    "Audit job completed job_id=%s call_id=%s audit_id=%s worker_id=%s duration_ms=%.3f reused=%s",
                    job.job_id,
                    job.call_id,
                    result.audit.audit_id,
                    self._worker_id,
                    duration_ms,
                    result.audit.reused,
                )
            else:
                logger.warning(
                    "Audit job completion rejected due to stale lease job_id=%s worker_id=%s",
                    job.job_id,
                    self._worker_id,
                )
        except StorageUnavailableError:
            logger.warning(
                "Audit job completion skipped: storage unavailable job_id=%s worker_id=%s",
                job.job_id,
                self._worker_id,
            )

        return True

    def drain(self, max_jobs: int = 100) -> int:
        processed = 0
        while processed < max_jobs and not self._stop_event.is_set():
            if not self.process_once():
                break
            processed += 1
        return processed

    def _ensure_heartbeat_thread_locked(self) -> None:
        if (
            self._heartbeat_stop
            or self._stop_event.is_set()
            or self._repository.is_closed
        ):
            return
        if self._heartbeat_thread is not None and self._heartbeat_thread.is_alive():
            return
        self._heartbeat_sleeping_idle = False
        thread = threading.Thread(
            target=self._heartbeat_loop,
            name=f"avira-lease-{self._worker_id}",
            daemon=True,
        )
        self._heartbeat_thread = thread
        thread.start()

    def _heartbeat_loop(self) -> None:
        while True:
            with self._heartbeat_cond:
                if (
                    self._heartbeat_stop
                    or self._stop_event.is_set()
                    or self._repository.is_closed
                ):
                    return

                job_id = self._active_job_id
                lease_token = self._active_lease_token
                if job_id is None or lease_token is None:
                    self._heartbeat_sleeping_idle = True
                    self._heartbeat_cond.wait()
                    self._heartbeat_sleeping_idle = False
                    continue

                remaining = self._active_next_renew_mono - time.monotonic()
                if remaining > 0.0:
                    self._heartbeat_cond.wait(timeout=remaining)
                    continue

            # Execute DB lease renewal outside _heartbeat_cond to keep lock ordering clean.
            try:
                renewed = self._repository.renew_lease(
                    job_id=job_id,
                    lease_token=lease_token,
                    now=self._now_fn().isoformat(),
                    lease_duration_seconds=self._lease_duration_seconds,
                )
            except StorageUnavailableError:
                return

            with self._heartbeat_cond:
                if (
                    self._active_job_id == job_id
                    and self._active_lease_token == lease_token
                ):
                    if not renewed:
                        self._active_lease_token = None
                    else:
                        self._active_next_renew_mono = (
                            time.monotonic() + self._lease_renew_interval_seconds
                        )
                        logger.debug(
                            "Renewed lease job_id=%s worker_id=%s",
                            job_id,
                            self._worker_id,
                        )

    def _run_loop(self) -> None:
        last_recovery = time.monotonic()
        while not self._stop_event.is_set() and not self._repository.is_closed:
            self._wake_event.clear()

            now_mono = time.monotonic()
            if now_mono - last_recovery >= self._recovery_interval_seconds:
                self.recover_once()
                last_recovery = time.monotonic()

            while (
                not self._stop_event.is_set()
                and not self._repository.is_closed
                and self.process_once()
            ):
                pass

            if self._stop_event.is_set() or self._repository.is_closed:
                break

            self._wake_event.wait(timeout=self._poll_interval_seconds)
