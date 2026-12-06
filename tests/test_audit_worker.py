from datetime import datetime, timezone
import logging
from pathlib import Path
import threading
import time

from fastapi.testclient import TestClient

from avira.audit import AuditJobStatus, AuditService
from avira.ingestion import CallIngestionService
from avira.main import create_app
from avira.schemas import (
    AuthorizationDecision,
    AuthorizationEvidence,
    Conversation,
    ConversationEvent,
    EventType,
    Speaker,
)
from avira.storage import SQLiteCallRepository
from avira.worker import AuditWorker, sanitize_job_error

DEFAULT_POLICIES = Path("config/policies.yaml")


def _sample_conversation(
    call_id: str = "CALL-W1",
    secret_email: str = "sensitive.customer@example.com",
) -> Conversation:
    return Conversation(
        call_id=call_id,
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="disburse",
                action_id="ACT-1",
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED,
                    confirmation_required=True,
                    confirmation_received=False,
                ),
            ),
            ConversationEvent(
                event_id="EVT-2",
                sequence=2,
                timestamp=datetime(2026, 12, 4, 10, 0, 1, tzinfo=timezone.utc),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                content=f"Sent receipt to {secret_email}.",
            ),
        ],
    )


def test_worker_executes_pending_job_and_records_latency(tmp_path):
    db_path = tmp_path / "worker_exec.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    CallIngestionService(repo).ingest_call(_sample_conversation("CALL-OK"))

    audit_svc = AuditService(repo, policy_path=DEFAULT_POLICIES)
    worker = AuditWorker(repository=repo, audit_service=audit_svc)

    assert worker.process_once() is True
    assert worker.process_once() is False

    status = audit_svc.get_call_audit_status("CALL-OK")
    assert status.latest_job is not None
    assert status.latest_job.status == AuditJobStatus.COMPLETED
    assert status.latest_job.audit_id == status.latest_audit_id
    assert status.latest_job.processing_duration_ms is not None
    assert status.latest_job.processing_duration_ms >= 0.0

    metrics = audit_svc.get_job_metrics()
    assert metrics.completed_count == 1
    assert metrics.queue_depth == 0
    assert metrics.last_processing_duration_ms == status.latest_job.processing_duration_ms


def test_worker_lease_renewal_keeps_long_running_job_alive(tmp_path):
    db_path = tmp_path / "lease_renew.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    CallIngestionService(repo).ingest_call(_sample_conversation("CALL-LONG"))

    real_audit = AuditService(repo, policy_path=DEFAULT_POLICIES)

    class SlowAuditService(AuditService):
        def run_audit(self, call_id: str):
            time.sleep(0.28)
            return real_audit.run_audit(call_id)

    worker_long = AuditWorker(
        repository=repo,
        audit_service=SlowAuditService(repo, policy_path=DEFAULT_POLICIES),
        worker_id="slow-worker",
        lease_duration_seconds=0.15,
        lease_renew_interval_seconds=0.04,
    )

    # Secondary worker tries periodic recovery during execution; renewal must keep lease alive
    def observer_recover():
        for _ in range(4):
            time.sleep(0.06)
            assert repo.recover_stale_jobs(now=datetime.now(timezone.utc).isoformat()) == 0

    t = threading.Thread(target=observer_recover)
    t.start()
    assert worker_long.process_once() is True
    t.join()

    job = repo.get_latest_job_for_call("CALL-LONG")
    assert job is not None
    assert job.status == "COMPLETED"
    assert job.total_attempt_count == 1


def test_worker_recovers_expired_lease_while_another_worker_is_operational(tmp_path):
    db_path = tmp_path / "live_recovery.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    CallIngestionService(repo).ingest_call(_sample_conversation("CALL-RECOVER"))

    # Simulate a worker that claimed the job with a short lease and then crashed
    stale_claim = repo.claim_next_job(
        worker_id="crashed-worker",
        now=datetime.now(timezone.utc).isoformat(),
        lease_duration_seconds=0.08,
    )
    assert stale_claim is not None and stale_claim.lease_token is not None

    audit_svc = AuditService(repo, policy_path=DEFAULT_POLICIES)
    live_worker = AuditWorker(
        repository=repo,
        audit_service=audit_svc,
        worker_id="live-worker",
        poll_interval_seconds=0.02,
        recovery_interval_seconds=0.02,
    )
    # Startup happens BEFORE lease expires; periodic recovery must reclaim it live
    live_worker.start()
    try:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            job = repo.get_job_by_id(stale_claim.job_id)
            if job is not None and job.status == "COMPLETED":
                break
            time.sleep(0.02)
        else:
            raise AssertionError("Live worker did not recover and complete expired job")
    finally:
        assert live_worker.stop(timeout=2.0) is True

    # Stale crashed worker waking up later cannot overwrite completed job
    assert (
        repo.complete_job(
            job_id=stale_claim.job_id,
            lease_token=stale_claim.lease_token,
            audit_id="AUD-STALE",
            duration_ms=1.0,
            now=datetime.now(timezone.utc).isoformat(),
        )
        is False
    )


def test_worker_sanitizes_errors_never_leaks_secrets_and_preserves_calls(tmp_path, caplog):
    db_path = tmp_path / "error_privacy.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    secret_email = "top.secret.leak@example.com"
    secret_exc_text = "RAW_EXCEPTION_SECRET_PAN_ABCDE1234F"
    CallIngestionService(repo).ingest_call(
        _sample_conversation("CALL-ERR-PRIV", secret_email=secret_email)
    )

    class FailingAuditService(AuditService):
        def run_audit(self, call_id: str):
            raise RuntimeError(f"Failure processing {secret_exc_text} {secret_email}")

    worker = AuditWorker(
        repository=repo,
        audit_service=FailingAuditService(repo, policy_path=DEFAULT_POLICIES),
        base_backoff_seconds=0.0,
    )

    with caplog.at_level(logging.DEBUG, logger="avira"):
        assert worker.process_once() is True  # attempt 1 -> PENDING
        assert worker.process_once() is True  # attempt 2 -> PENDING
        assert worker.process_once() is True  # attempt 3 -> FAILED

    job = repo.get_latest_job_for_call("CALL-ERR-PRIV")
    assert job is not None
    assert job.status == "FAILED"
    assert job.total_attempt_count == 3
    assert job.attempts_in_cycle == 3
    assert job.last_error_type == "RuntimeError"
    assert job.last_error_message == "Audit execution failed due to an internal processing error."
    assert secret_exc_text not in (job.last_error_message or "")
    assert secret_email not in (job.last_error_message or "")

    # Conversation must remain intact despite audit failures
    assert repo.get_by_call_id("CALL-ERR-PRIV") is not None

    all_logs = "\n".join(r.getMessage() for r in caplog.records)
    assert secret_exc_text not in all_logs
    assert secret_email not in all_logs

    err_type, msg = sanitize_job_error(ValueError(secret_exc_text))
    assert err_type == "ValueError"
    assert secret_exc_text not in msg


def test_worker_shutdown_timeout_handled_safely(tmp_path):
    db_path = tmp_path / "shutdown_timeout.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    CallIngestionService(repo).ingest_call(_sample_conversation("CALL-HANG"))

    entered = threading.Event()
    release = threading.Event()
    real_audit = AuditService(repo, policy_path=DEFAULT_POLICIES)

    class BlockingAuditService(AuditService):
        def run_audit(self, call_id: str):
            entered.set()
            release.wait(timeout=2.0)
            return real_audit.run_audit(call_id)

    worker = AuditWorker(
        repository=repo,
        audit_service=BlockingAuditService(repo, policy_path=DEFAULT_POLICIES),
        poll_interval_seconds=0.02,
    )
    worker.start()
    assert entered.wait(timeout=2.0) is True

    # Stop with very short timeout while audit is blocked -> must return False safely without crashing
    assert worker.stop(timeout=0.05) is False
    release.set()
    assert worker.stop(timeout=2.0) is True
    repo.close()


def test_stop_terminates_heartbeat_immediately_and_is_idempotent(tmp_path):
    db_path = tmp_path / "heartbeat_stop.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    CallIngestionService(repo).ingest_call(_sample_conversation("CALL-HB-STOP"))

    entered = threading.Event()
    release = threading.Event()
    real_audit = AuditService(repo, policy_path=DEFAULT_POLICIES)

    class SlowAudit(AuditService):
        def run_audit(self, call_id: str):
            entered.set()
            release.wait(timeout=2.0)
            return real_audit.run_audit(call_id)

    worker = AuditWorker(
        repository=repo,
        audit_service=SlowAudit(repo, policy_path=DEFAULT_POLICIES),
        worker_id="hb-stop-worker",
        poll_interval_seconds=0.02,
        lease_duration_seconds=30.0,
        lease_renew_interval_seconds=10.0,
    )
    worker.start()
    assert entered.wait(timeout=2.0) is True

    # Release job and verify stop() joins BOTH worker and long-sleep heartbeat immediately (< 1s)
    release.set()
    t0 = time.monotonic()
    assert worker.stop(timeout=1.0) is True
    assert time.monotonic() - t0 < 1.0

    # Repeated stop() and close() calls must remain idempotent and safe
    assert worker.stop(timeout=1.0) is True
    assert repo.close() is True
    assert repo.close() is True

    lingering = [
        t.name
        for t in threading.enumerate()
        if t.is_alive() and ("hb-stop-worker" in t.name or "avira-lease-" in t.name)
    ]
    assert lingering == []


def test_repository_close_does_not_tear_down_active_connection_on_timeout():
    repo = SQLiteCallRepository(":memory:")
    repo.initialize()

    entered = threading.Event()
    proceed = threading.Event()
    query_succeeded = threading.Event()

    def active_reader():
        with repo._connection() as conn:
            entered.set()
            proceed.wait(timeout=2.0)
            row = conn.execute("SELECT 1").fetchone()
            assert row[0] == 1
            query_succeeded.set()

    reader_thread = threading.Thread(target=active_reader)
    reader_thread.start()
    assert entered.wait(timeout=2.0) is True

    # Timed-out close must not close _memory_conn underneath active SQLite operation
    assert repo.close(wait_timeout=0.05) is False
    proceed.set()
    reader_thread.join(timeout=2.0)
    assert query_succeeded.is_set() is True

    # Subsequent close completes cleanly and memory connection is released
    assert repo.close(wait_timeout=1.0) is True
    assert repo._memory_conn is None


def test_windows_database_file_deletion_works_after_app_shutdown(tmp_path):
    db_dir = tmp_path / "win_delete"
    db_path = db_dir / "avira_test.db"

    app = create_app(
        db_path=db_path,
        policy_path=DEFAULT_POLICIES,
        worker_poll_interval_seconds=0.02,
    )
    with TestClient(app) as client:
        resp = client.post(
            "/v1/calls",
            json={
                "call_id": "CALL-WIN-DEL",
                "events": [
                    {
                        "event_id": "EVT-1",
                        "sequence": 1,
                        "timestamp": "2026-12-04T10:00:00Z",
                        "speaker": "user",
                        "event_type": "message",
                        "content": "Check status",
                    }
                ],
            },
        )
        assert resp.status_code == 201
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            st = client.get("/v1/calls/CALL-WIN-DEL/audit-status").json()
            if st["latest_job"]["status"] == "COMPLETED":
                break
            time.sleep(0.02)

    lingering = [
        t.name
        for t in threading.enumerate()
        if t.is_alive() and t.name.startswith("avira-")
    ]
    assert lingering == []

    # Deleting SQLite file (and WAL/SHM sidecars if any) must succeed immediately on Windows
    db_path.unlink()
    for remaining in db_dir.iterdir():
        remaining.unlink()
    db_dir.rmdir()
    assert not db_dir.exists()


def test_started_worker_reuses_persistent_heartbeat_thread(tmp_path):
    db_path = tmp_path / "persistent_hb.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    ingest = CallIngestionService(repo)
    for idx in range(10):
        ingest.ingest_call(_sample_conversation(f"CALL-HB-{idx}"))

    worker = AuditWorker(
        repository=repo,
        audit_service=AuditService(repo, policy_path=DEFAULT_POLICIES),
        worker_id="hb-reuse-worker",
        poll_interval_seconds=0.01,
        lease_duration_seconds=30.0,
        lease_renew_interval_seconds=10.0,
    )
    worker.start()

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if repo.get_job_metrics().completed_count == 10:
            break
        time.sleep(0.01)

    assert repo.get_job_metrics().completed_count == 10
    hb_thread = worker._heartbeat_thread
    assert hb_thread is not None
    assert hb_thread.name == "avira-lease-hb-reuse-worker"

    assert worker.stop(timeout=1.0) is True
    assert worker._heartbeat_thread is None
    assert repo.close() is True

