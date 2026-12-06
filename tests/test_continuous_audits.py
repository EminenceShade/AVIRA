from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import time

from fastapi.testclient import TestClient

from avira.main import create_app

DEFAULT_POLICIES = Path("config/policies.yaml")


def _sample_call(
    call_id: str = "CALL-CONT-1",
    secret_email: str = "continuous.leak@example.com",
) -> dict:
    return {
        "call_id": call_id,
        "events": [
            {
                "event_id": "EVT-1",
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "speaker": "assistant",
                "event_type": "tool_call",
                "tool_name": "disburse_loan",
                "action_id": "ACT-1",
                "authorization": {
                    "decision": "allowed",
                    "confirmation_required": True,
                    "confirmation_received": False,
                },
            },
            {
                "event_id": "EVT-2",
                "sequence": 2,
                "timestamp": "2026-12-04T10:00:01Z",
                "speaker": "tool",
                "event_type": "tool_result",
                "action_id": "ACT-1",
                "status": "failed",
            },
            {
                "event_id": "EVT-3",
                "sequence": 3,
                "timestamp": "2026-12-04T10:00:02Z",
                "speaker": "assistant",
                "event_type": "message",
                "action_id": "ACT-1",
                "content": f"Loan disbursement completed. Receipt sent to {secret_email}.",
            },
        ],
    }


def _wait_for_terminal_status(
    client: TestClient, call_id: str, target_statuses: set[str], timeout: float = 3.0
) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get(f"/v1/calls/{call_id}/audit-status")
        assert resp.status_code == 200
        body = resp.json()
        job = body["latest_job"]
        if job is not None and job["status"] in target_statuses:
            return body
        time.sleep(0.02)
    raise AssertionError(f"Timed out waiting for {call_id} job status in {target_statuses}")


def test_continuous_audit_executes_automatically_and_supports_audit_id_filter(tmp_path):
    db_path = tmp_path / "continuous.db"
    secret = "private.continuous@example.org"

    with TestClient(
        create_app(
            db_path=db_path,
            policy_path=DEFAULT_POLICIES,
            worker_poll_interval_seconds=0.02,
        )
    ) as client:
        ingest_resp = client.post(
            "/v1/calls", json=_sample_call("CALL-AUTO-1", secret_email=secret)
        )
        assert ingest_resp.status_code == 201

        status_body = _wait_for_terminal_status(client, "CALL-AUTO-1", {"COMPLETED"})
        job = status_body["latest_job"]
        assert job["total_attempt_count"] == 1
        assert job["processing_duration_ms"] >= 0.0
        audit_id = status_body["latest_audit_id"]
        assert audit_id is not None

        # Replay ingestion does not duplicate audit job or audit run
        replay_resp = client.post(
            "/v1/calls", json=_sample_call("CALL-AUTO-1", secret_email=secret)
        )
        assert replay_resp.status_code == 200

        jobs_list = client.get("/v1/audit-jobs?call_id=CALL-AUTO-1")
        assert jobs_list.status_code == 200
        assert jobs_list.json()["total"] == 1

        # Inspect individual job and metrics endpoints (route order safe!)
        job_detail = client.get(f"/v1/audit-jobs/{job['job_id']}")
        assert job_detail.status_code == 200
        assert job_detail.json()["audit_id"] == audit_id

        metrics = client.get("/v1/audit-jobs/metrics")
        assert metrics.status_code == 200
        m = metrics.json()
        assert m["completed_count"] == 1
        assert m["queue_depth"] == 0
        assert m["last_processing_duration_ms"] is not None

        # audit_id filter on /v1/findings isolates exact audit run
        findings = client.get(f"/v1/findings?audit_id={audit_id}")
        assert findings.status_code == 200
        assert findings.json()["total"] == 3
        assert all(secret not in item["description"] for item in findings.json()["items"])

        # Manual audit endpoint remains idempotent with worker-produced audit
        manual = client.post("/v1/calls/CALL-AUTO-1/audits")
        assert manual.status_code == 200
        assert manual.json()["reused"] is True
        assert manual.json()["audit_id"] == audit_id


def test_pending_jobs_survive_restart_and_complete_when_worker_starts(tmp_path):
    db_path = tmp_path / "restart_pending.db"

    # Phase 1: ingest while worker is disabled (pending jobs accumulate in SQLite)
    with TestClient(
        create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)
    ) as client_1:
        assert client_1.post("/v1/calls", json=_sample_call("CALL-RESTART-1")).status_code == 201
        status_1 = client_1.get("/v1/calls/CALL-RESTART-1/audit-status").json()
        assert status_1["latest_job"]["status"] == "PENDING"
        assert status_1["latest_audit_id"] is None

    # Phase 2: restart application with worker enabled -> pending job is processed
    with TestClient(
        create_app(
            db_path=db_path,
            policy_path=DEFAULT_POLICIES,
            enable_worker=True,
            worker_poll_interval_seconds=0.02,
        )
    ) as client_2:
        status_2 = _wait_for_terminal_status(client_2, "CALL-RESTART-1", {"COMPLETED"})
        assert status_2["latest_audit_id"] is not None


def test_ingestion_succeeds_when_policies_invalid_and_manual_retry_recovers(tmp_path):
    db_path = tmp_path / "broken_policy.db"
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text("not: [valid: yaml: policy", encoding="utf-8")

    with TestClient(
        create_app(
            db_path=db_path,
            policy_path=policy_file,
            max_job_attempts=2,
            worker_poll_interval_seconds=0.02,
            worker_base_backoff_seconds=0.0,
        )
    ) as client:
        # Ingestion MUST succeed even while policy config is broken
        ingest_resp = client.post("/v1/calls", json=_sample_call("CALL-BROKEN-POL"))
        assert ingest_resp.status_code == 201

        failed_status = _wait_for_terminal_status(client, "CALL-BROKEN-POL", {"FAILED"})
        failed_job = failed_status["latest_job"]
        assert failed_job["total_attempt_count"] == 2
        assert failed_job["attempts_in_cycle"] == 2
        assert failed_job["last_error_type"] == "PolicyConfigurationError"

        # Conversation remains intact and retrievable
        assert client.get("/v1/calls/CALL-BROKEN-POL").status_code == 200

        # Query failed jobs endpoint
        failed_list = client.get("/v1/audit-jobs?status=FAILED")
        assert failed_list.status_code == 200
        assert failed_list.json()["total"] == 1

        # Fix policy configuration and manually retry the failed job
        policy_file.write_text(
            DEFAULT_POLICIES.read_text(encoding="utf-8"), encoding="utf-8"
        )
        retry_resp = client.post(f"/v1/audit-jobs/{failed_job['job_id']}/retry")
        assert retry_resp.status_code == 200
        assert retry_resp.json()["manual_retry_count"] == 1

        # Retrying a non-FAILED job returns 409
        completed_status = _wait_for_terminal_status(
            client, "CALL-BROKEN-POL", {"COMPLETED"}
        )
        completed_job = completed_status["latest_job"]
        assert completed_job["total_attempt_count"] == 3
        assert completed_job["manual_retry_count"] == 1
        assert (
            client.post(f"/v1/audit-jobs/{completed_job['job_id']}/retry").status_code
            == 409
        )


def test_concurrent_ingestion_and_worker_produce_single_job_and_audit(tmp_path):
    db_path = tmp_path / "concurrent_cont.db"
    payload = _sample_call("CALL-RACE-CONT")

    with TestClient(
        create_app(
            db_path=db_path,
            policy_path=DEFAULT_POLICIES,
            worker_poll_interval_seconds=0.02,
        )
    ) as client:
        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(
                pool.map(lambda _i: client.post("/v1/calls", json=payload), range(10))
            )

        codes = [r.status_code for r in responses]
        assert codes.count(201) == 1
        assert codes.count(200) == 9

        final_status = _wait_for_terminal_status(client, "CALL-RACE-CONT", {"COMPLETED"})
        assert final_status["latest_audit_id"] is not None

    with sqlite3.connect(db_path) as conn:
        job_count = conn.execute(
            "SELECT COUNT(*) FROM audit_jobs WHERE call_id = ?", ("CALL-RACE-CONT",)
        ).fetchone()[0]
        audit_count = conn.execute(
            "SELECT COUNT(*) FROM audit_runs WHERE call_id = ?", ("CALL-RACE-CONT",)
        ).fetchone()[0]
        assert job_count == 1
        assert audit_count == 1


def test_job_endpoints_error_handling_and_query_validation(tmp_path):
    db_path = tmp_path / "job_errors.db"

    with TestClient(
        create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)
    ) as client:
        assert client.get("/v1/calls/MISSING/audit-status").status_code == 404
        assert client.get("/v1/audit-jobs/JOB-MISSING").status_code == 404
        assert client.post("/v1/audit-jobs/JOB-MISSING/retry").status_code == 404

        assert client.get("/v1/audit-jobs?status=BOGUS").status_code == 422
        assert client.get("/v1/audit-jobs?limit=0").status_code == 422
        assert client.get("/v1/audit-jobs?limit=201").status_code == 422
        assert client.get("/v1/audit-jobs?offset=-1").status_code == 422


def test_manual_audit_and_worker_race_produce_single_audit_run(tmp_path):
    db_path = tmp_path / "manual_worker_race.db"

    with TestClient(
        create_app(
            db_path=db_path,
            policy_path=DEFAULT_POLICIES,
            worker_poll_interval_seconds=0.01,
        )
    ) as client:
        assert client.post("/v1/calls", json=_sample_call("CALL-MANUAL-RACE")).status_code == 201
        manual = client.post("/v1/calls/CALL-MANUAL-RACE/audits")
        assert manual.status_code in (200, 201)

        final_status = _wait_for_terminal_status(
            client, "CALL-MANUAL-RACE", {"COMPLETED"}
        )
        assert final_status["latest_audit_id"] == manual.json()["audit_id"]

    with sqlite3.connect(db_path) as conn:
        audit_count = conn.execute(
            "SELECT COUNT(*) FROM audit_runs WHERE call_id = ?", ("CALL-MANUAL-RACE",)
        ).fetchone()[0]
        assert audit_count == 1
