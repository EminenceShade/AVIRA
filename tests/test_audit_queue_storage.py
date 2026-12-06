from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

from avira.storage import (
    InvalidJobStateError,
    SQLiteCallRepository,
    StoredAuditRow,
    StoredFindingRow,
)


def _iso(offset_seconds: float = 0.0) -> str:
    base = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    return (base + timedelta(seconds=offset_seconds)).isoformat()


def test_transactional_outbox_creates_single_pending_job_per_call(tmp_path):
    db_path = tmp_path / "outbox.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    res_1 = repo.insert_or_get(
        call_id="CALL-OUTBOX-1",
        payload_hash="hash-1",
        payload_json='{"call_id":"CALL-OUTBOX-1","events":[]}',
        event_count=1,
        ingested_at=_iso(0),
        job_max_attempts=4,
    )
    assert res_1.created is True

    # Replay must not create a second job
    res_2 = repo.insert_or_get(
        call_id="CALL-OUTBOX-1",
        payload_hash="hash-1",
        payload_json='{"call_id":"CALL-OUTBOX-1","events":[]}',
        event_count=1,
        ingested_at=_iso(5),
    )
    assert res_2.created is False

    job = repo.get_latest_job_for_call("CALL-OUTBOX-1")
    assert job is not None
    assert job.status == "PENDING"
    assert job.max_attempts == 4
    assert job.total_attempt_count == 0
    assert job.attempts_in_cycle == 0
    assert job.manual_retry_count == 0

    all_jobs = repo.query_jobs(call_id="CALL-OUTBOX-1")
    assert all_jobs.total == 1


def test_outbox_rollback_leaves_no_orphan_job_on_call_insert_failure(tmp_path):
    db_path = tmp_path / "atomic_fail.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    # Force failure on audit_jobs insert via invalid job_max_attempts / trigger simulation
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TRIGGER abort_job_insert
            BEFORE INSERT ON audit_jobs
            BEGIN
                SELECT RAISE(ABORT, 'simulated failure');
            END;
            """
        )
        conn.commit()

    with pytest.raises(Exception):
        repo.insert_or_get(
            call_id="CALL-ABORT",
            payload_hash="hash-abort",
            payload_json='{"call_id":"CALL-ABORT","events":[]}',
            event_count=1,
            ingested_at=_iso(0),
        )

    assert repo.get_by_call_id("CALL-ABORT") is None
    assert repo.query_jobs().total == 0


def test_lease_fencing_blocks_stale_completion_renewal_and_failure(tmp_path):
    db_path = tmp_path / "fencing.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    repo.insert_or_get(
        call_id="CALL-FENCE",
        payload_hash="hash-fence",
        payload_json='{"call_id":"CALL-FENCE","events":[]}',
        event_count=1,
        ingested_at=_iso(0),
        job_max_attempts=3,
    )

    claim_1 = repo.claim_next_job(
        worker_id="worker-1",
        now=_iso(1),
        lease_duration_seconds=5,
    )
    assert claim_1 is not None
    assert claim_1.lease_token is not None

    # Lease expires at t=6; at t=10 recovery moves job back to PENDING
    recovered = repo.recover_stale_jobs(now=_iso(10))
    assert recovered == 1

    # Worker 2 claims with a brand-new lease_token
    claim_2 = repo.claim_next_job(
        worker_id="worker-2",
        now=_iso(11),
        lease_duration_seconds=30,
    )
    assert claim_2 is not None
    assert claim_2.lease_token != claim_1.lease_token
    assert claim_2.total_attempt_count == 2
    assert claim_2.attempts_in_cycle == 2

    # Stale worker-1 cannot renew, fail, or complete using old lease_token
    assert (
        repo.renew_lease(
            job_id=claim_1.job_id,
            lease_token=claim_1.lease_token,
            now=_iso(12),
        )
        is False
    )
    assert (
        repo.fail_job(
            job_id=claim_1.job_id,
            lease_token=claim_1.lease_token,
            error_type="StaleErr",
            error_message="Should not overwrite",
            duration_ms=5.0,
            now=_iso(12),
        )
        is None
    )
    assert (
        repo.complete_job(
            job_id=claim_1.job_id,
            lease_token=claim_1.lease_token,
            audit_id="AUD-FAKE",
            duration_ms=5.0,
            now=_iso(12),
        )
        is False
    )

    # Worker-2 renews and completes cleanly with valid lease_token
    assert (
        repo.renew_lease(
            job_id=claim_2.job_id,
            lease_token=claim_2.lease_token,
            now=_iso(20),
            lease_duration_seconds=30,
        )
        is True
    )
    repo.insert_or_get_audit(
        audit=StoredAuditRow(
            audit_id="AUD-REAL",
            call_id="CALL-FENCE",
            payload_hash="hash-fence",
            engine_version="0.1.0",
            policy_hash="pol-1",
            status="completed",
            finding_count=0,
            violation_count=0,
            review_required_count=0,
            informational_count=0,
            created_at=_iso(21),
        ),
        findings=[],
    )
    assert (
        repo.complete_job(
            job_id=claim_2.job_id,
            lease_token=claim_2.lease_token,
            audit_id="AUD-REAL",
            duration_ms=12.5,
            now=_iso(21),
        )
        is True
    )


def test_retry_accounting_and_manual_retry_preserves_total_attempts(tmp_path):
    db_path = tmp_path / "retry_acct.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    repo.insert_or_get(
        call_id="CALL-RETRY",
        payload_hash="hash-retry",
        payload_json='{"call_id":"CALL-RETRY","events":[]}',
        event_count=1,
        ingested_at=_iso(0),
        job_max_attempts=2,
    )

    # Attempt 1 fails -> back to PENDING with backoff
    c1 = repo.claim_next_job(worker_id="w1", now=_iso(1))
    assert c1 is not None and c1.lease_token is not None
    f1 = repo.fail_job(
        job_id=c1.job_id,
        lease_token=c1.lease_token,
        error_type="Err",
        error_message="Safe msg",
        duration_ms=3.0,
        now=_iso(2),
        base_backoff_seconds=5.0,
    )
    assert f1 is not None
    assert f1.status == "PENDING"
    assert f1.total_attempt_count == 1
    assert f1.attempts_in_cycle == 1
    assert f1.next_run_at == _iso(7)

    # Too early before backoff expires
    assert repo.claim_next_job(worker_id="w1", now=_iso(5)) is None

    # Attempt 2 fails -> terminal FAILED
    c2 = repo.claim_next_job(worker_id="w1", now=_iso(8))
    assert c2 is not None and c2.lease_token is not None
    f2 = repo.fail_job(
        job_id=c2.job_id,
        lease_token=c2.lease_token,
        error_type="Err",
        error_message="Safe msg",
        duration_ms=4.0,
        now=_iso(9),
        base_backoff_seconds=5.0,
    )
    assert f2 is not None
    assert f2.status == "FAILED"
    assert f2.total_attempt_count == 2
    assert f2.attempts_in_cycle == 2

    # Manual retry resets cycle counter while preserving lifetime total_attempt_count
    retried = repo.retry_job(job_id=f2.job_id, now=_iso(10))
    assert retried is not None
    assert retried.status == "PENDING"
    assert retried.total_attempt_count == 2
    assert retried.attempts_in_cycle == 0
    assert retried.manual_retry_count == 1

    # Retrying a non-FAILED job raises InvalidJobStateError
    with pytest.raises(InvalidJobStateError):
        repo.retry_job(job_id=retried.job_id, now=_iso(11))

    c3 = repo.claim_next_job(worker_id="w1", now=_iso(12))
    assert c3 is not None
    assert c3.total_attempt_count == 3
    assert c3.attempts_in_cycle == 1


def test_concurrent_workers_cannot_claim_same_job(tmp_path):
    db_path = tmp_path / "claim_race.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    repo.insert_or_get(
        call_id="CALL-SINGLE-CLAIM",
        payload_hash="hash-single",
        payload_json='{"call_id":"CALL-SINGLE-CLAIM","events":[]}',
        event_count=1,
        ingested_at=_iso(0),
    )

    def try_claim(idx: int):
        return repo.claim_next_job(worker_id=f"worker-{idx}", now=_iso(1))

    with ThreadPoolExecutor(max_workers=8) as pool:
        claimed = [r for r in pool.map(try_claim, range(12)) if r is not None]

    assert len(claimed) == 1


def test_query_findings_supports_audit_id_filter(tmp_path):
    db_path = tmp_path / "audit_id_filter.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    repo.insert_or_get(
        call_id="CALL-F",
        payload_hash="hash-f",
        payload_json='{"call_id":"CALL-F","events":[]}',
        event_count=1,
        ingested_at=_iso(0),
    )

    for aid, p_hash, sev in (("AUD-1", "p1", "HIGH"), ("AUD-2", "p2", "CRITICAL")):
        repo.insert_or_get_audit(
            audit=StoredAuditRow(
                audit_id=aid,
                call_id="CALL-F",
                payload_hash=p_hash,
                engine_version="0.1.0",
                policy_hash=p_hash,
                status="completed",
                finding_count=1,
                violation_count=1,
                review_required_count=0,
                informational_count=0,
                created_at=_iso(1 if aid == "AUD-1" else 2),
            ),
            findings=[
                StoredFindingRow(
                    finding_id="FND-SAME",
                    audit_id=aid,
                    call_id="CALL-F",
                    policy_id="AV-AUTH-001",
                    category="authorization",
                    severity=sev,
                    classification="VIOLATION",
                    description="Denied action.",
                    evidence_event_ids=["EVT-1"],
                    action_id="ACT-1",
                    detection_method="deterministic_authorization_decision_check",
                )
            ],
        )

    res_1 = repo.query_findings(audit_id="AUD-1")
    res_2 = repo.query_findings(audit_id="AUD-2")
    assert res_1.total == 1 and res_1.items[0].severity == "HIGH"
    assert res_2.total == 1 and res_2.items[0].severity == "CRITICAL"


def test_in_memory_repository_thread_safety_and_recovery_respects_max_attempts(tmp_path):
    mem_repo = SQLiteCallRepository(":memory:")
    mem_repo.initialize()
    mem_repo.insert_or_get(
        call_id="CALL-MEM-1",
        payload_hash="hash-mem",
        payload_json='{"call_id":"CALL-MEM-1","events":[]}',
        event_count=1,
        ingested_at=_iso(0),
        job_max_attempts=1,
    )

    def claim(idx: int):
        return mem_repo.claim_next_job(
            worker_id=f"mem-worker-{idx}", now=_iso(1), lease_duration_seconds=5
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        claims = [c for c in pool.map(claim, range(6)) if c is not None]
    assert len(claims) == 1

    # Expired lease at max_attempts=1 must recover to FAILED, not loop infinitely
    assert mem_repo.recover_stale_jobs(now=_iso(10)) == 1
    job = mem_repo.get_job_by_id(claims[0].job_id)
    assert job is not None
    assert job.status == "FAILED"
    assert job.last_error_type == "LeaseExpiredMaxAttempts"
    mem_repo.close()
