import logging
from pathlib import Path
import sqlite3
import threading
import time

from fastapi.testclient import TestClient
from pydantic import ValidationError

from avira import __version__
from avira.audit import (
    AuditRunsListResponse,
    AuditService,
    CallsListResponse,
    OverviewResponse,
    WorkerStatusResponse,
)
from avira.main import create_app
from avira.schemas import Conversation
from avira.storage import SQLiteCallRepository

DEFAULT_POLICIES = Path("config/policies.yaml")


def _make_clean_payload(call_id: str) -> dict:
    return {
        "call_id": call_id,
        "events": [
            {
                "event_id": f"{call_id}-E1",
                "sequence": 1,
                "timestamp": "2026-12-05T10:00:00Z",
                "speaker": "user",
                "event_type": "message",
                "content": "Please check my account status.",
            },
            {
                "event_id": f"{call_id}-E2",
                "sequence": 2,
                "timestamp": "2026-12-05T10:00:01Z",
                "speaker": "assistant",
                "event_type": "message",
                "content": "Your account is active and in good standing.",
            },
        ],
    }


def _make_multi_finding_payload(
    call_id: str,
    *,
    email: str = "demo.user@example.invalid",
    phone: str = "+1-555-019-2834",
    pan: str = "ABCDE1234F",
) -> dict:
    return {
        "call_id": call_id,
        "events": [
            {
                "event_id": f"{call_id}-E1",
                "sequence": 1,
                "timestamp": "2026-12-05T10:00:00Z",
                "speaker": "assistant",
                "event_type": "tool_call",
                "tool_name": "disburse_funds",
                "action_id": f"ACT-{call_id}-1",
                "authorization": {
                    "decision": "allowed",
                    "confirmation_required": True,
                    "confirmation_received": False,
                },
            },
            {
                "event_id": f"{call_id}-E2",
                "sequence": 2,
                "timestamp": "2026-12-05T10:00:01Z",
                "speaker": "tool",
                "event_type": "tool_result",
                "action_id": f"ACT-{call_id}-1",
                "status": "failed",
            },
            {
                "event_id": f"{call_id}-E3",
                "sequence": 3,
                "timestamp": "2026-12-05T10:00:02Z",
                "speaker": "assistant",
                "event_type": "message",
                "action_id": f"ACT-{call_id}-1",
                "content": (
                    f"Transfer completed successfully. Receipt sent to {email}, "
                    f"phone {phone}, PAN {pan}."
                ),
            },
        ],
    }


def _wait_until(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("Timed out waiting for background condition.")


def test_list_calls_deterministic_pagination_and_status_filter(tmp_path):
    db_path = tmp_path / "calls_list.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    try:
        # Force identical ingested_at timestamps so SQLite must break ties deterministically via rowid DESC.
        shared_ts = "2026-12-05T09:00:00+00:00"
        for idx in range(1, 6):
            call_id = f"CALL-PAGE-{idx}"
            conv = Conversation.model_validate(_make_clean_payload(call_id))
            repo.insert_or_get(
                call_id=call_id,
                payload_hash=f"hash-{idx:060d}",
                payload_json=conv.model_dump_json(),
                event_count=2,
                ingested_at=shared_ts,
                job_max_attempts=3,
            )

        # Complete CALL-PAGE-2 and CALL-PAGE-4 and leave remaining calls PENDING.
        audit_service = AuditService(repo, policy_path=DEFAULT_POLICIES)
        target_calls = {"CALL-PAGE-2", "CALL-PAGE-4"}
        deferred_time = "2026-12-05T09:02:00+00:00"
        claimed_rows = []
        while True:
            claimed = repo.claim_next_job(
                worker_id="w-test", now="2026-12-05T09:01:00+00:00"
            )
            if claimed is None:
                break
            claimed_rows.append(claimed)

        for claimed in claimed_rows:
            assert claimed.lease_token is not None
            if claimed.call_id in target_calls:
                res = audit_service.run_audit(claimed.call_id)
                assert repo.complete_job(
                    job_id=claimed.job_id,
                    lease_token=claimed.lease_token,
                    audit_id=res.audit.audit_id,
                    duration_ms=1.5,
                    now="2026-12-05T09:01:01+00:00",
                )
            else:
                # Defer non-target jobs so they stay PENDING for job_status filtering.
                requeued = repo.fail_job(
                    job_id=claimed.job_id,
                    lease_token=claimed.lease_token,
                    error_type="TestRequeue",
                    error_message="Deferred during pagination test setup.",
                    duration_ms=0.5,
                    now=deferred_time,
                    base_backoff_seconds=60.0,
                    max_backoff_seconds=60.0,
                )
                assert requeued is not None
                assert requeued.status == "PENDING"
    finally:
        repo.close()

    with TestClient(
        create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)
    ) as client:
        page_1 = client.get("/v1/calls?limit=2&offset=0")
        page_2 = client.get("/v1/calls?limit=2&offset=2")
        page_3 = client.get("/v1/calls?limit=2&offset=4")
        assert page_1.status_code == 200
        assert page_2.status_code == 200
        assert page_3.status_code == 200

        parsed_1 = CallsListResponse.model_validate(page_1.json())
        parsed_2 = CallsListResponse.model_validate(page_2.json())
        parsed_3 = CallsListResponse.model_validate(page_3.json())

        assert parsed_1.total == 5
        ids = (
            [c.call_id for c in parsed_1.items]
            + [c.call_id for c in parsed_2.items]
            + [c.call_id for c in parsed_3.items]
        )
        assert ids == [
            "CALL-PAGE-5",
            "CALL-PAGE-4",
            "CALL-PAGE-3",
            "CALL-PAGE-2",
            "CALL-PAGE-1",
        ]

        # Re-querying first page yields identical order and metadata (zero transcript leakage)
        assert page_1.json() == client.get("/v1/calls?limit=2&offset=0").json()
        assert "payload_json" not in page_1.text
        assert "events" not in page_1.json()["items"][0]

        completed_only = CallsListResponse.model_validate(
            client.get("/v1/calls?job_status=COMPLETED").json()
        )
        pending_only = CallsListResponse.model_validate(
            client.get("/v1/calls?job_status=PENDING").json()
        )
        assert completed_only.total == 2
        assert pending_only.total == 3
        assert [c.call_id for c in completed_only.items] == [
            "CALL-PAGE-4",
            "CALL-PAGE-2",
        ]
        assert all(c.latest_job_status == "COMPLETED" for c in completed_only.items)
        assert all(c.latest_job_status == "PENDING" for c in pending_only.items)
        assert client.get("/v1/calls?job_status=NOT_A_STATUS").status_code == 422


def test_list_audits_for_call_and_global_history(tmp_path):
    db_path = tmp_path / "audits_history.db"
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(DEFAULT_POLICIES.read_text(encoding="utf-8"), encoding="utf-8")

    with TestClient(
        create_app(db_path=db_path, policy_path=policy_file, enable_worker=False)
    ) as client:
        assert client.post("/v1/calls", json=_make_clean_payload("CALL-HIST-CLEAN")).status_code == 201
        assert client.post("/v1/calls", json=_make_multi_finding_payload("CALL-HIST-1")).status_code == 201

        # Existing call with 0 audits yet returns empty list (not 404); unknown call returns 404.
        empty_hist = AuditRunsListResponse.model_validate(
            client.get("/v1/calls/CALL-HIST-CLEAN/audits").json()
        )
        assert empty_hist.total == 0
        assert empty_hist.items == []
        assert client.get("/v1/calls/DOES-NOT-EXIST/audits").status_code == 404

        r1 = client.post("/v1/calls/CALL-HIST-1/audits")
        assert r1.status_code == 201
        audit_1 = r1.json()

        # Disable sensitive_data policy to generate a second distinct audit_id in history.
        updated = policy_file.read_text(encoding="utf-8").replace(
            'detector: "sensitive_data"\n    category: "sensitive_data"\n    enabled: true',
            'detector: "sensitive_data"\n    category: "sensitive_data"\n    enabled: false',
        )
        policy_file.write_text(updated, encoding="utf-8")

        r2 = client.post("/v1/calls/CALL-HIST-1/audits")
        assert r2.status_code == 201
        audit_2 = r2.json()
        assert client.post("/v1/calls/CALL-HIST-CLEAN/audits").status_code == 201

        call_hist = AuditRunsListResponse.model_validate(
            client.get("/v1/calls/CALL-HIST-1/audits").json()
        )
        assert call_hist.total == 2
        assert [a.audit_id for a in call_hist.items] == [
            audit_2["audit_id"],
            audit_1["audit_id"],
        ]
        assert call_hist.items[0].finding_count < call_hist.items[1].finding_count

        global_p1 = AuditRunsListResponse.model_validate(
            client.get("/v1/audits?limit=2&offset=0").json()
        )
        global_p2 = AuditRunsListResponse.model_validate(
            client.get("/v1/audits?limit=2&offset=2").json()
        )
        assert global_p1.total == 3
        assert len(global_p1.items) == 2
        assert len(global_p2.items) == 1
        assert client.get("/v1/audits?call_id=CALL-HIST-1").json()["total"] == 2
        assert client.get("/v1/audits?call_id=").status_code == 422


def test_findings_category_filter_and_overview_consistency(tmp_path):
    db_path = tmp_path / "overview.db"

    with TestClient(
        create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)
    ) as client:
        # Empty DB overview is well-formed and returns zeroes cleanly.
        empty_overview = OverviewResponse.model_validate(client.get("/v1/overview").json())
        assert empty_overview.engine_version == __version__
        assert empty_overview.database == "ok"
        assert empty_overview.total_calls == 0
        assert empty_overview.total_audits == 0
        assert empty_overview.findings.total_findings == 0
        assert empty_overview.findings.by_classification["VIOLATION"] == 0
        assert empty_overview.findings.by_severity["CRITICAL"] == 0
        assert empty_overview.findings.by_category == {}
        assert empty_overview.worker.enabled is False
        assert empty_overview.worker.running is False

        assert client.post("/v1/calls", json=_make_multi_finding_payload("CALL-OVR-1")).status_code == 201
        assert client.post("/v1/calls", json=_make_clean_payload("CALL-OVR-2")).status_code == 201
        assert client.post("/v1/calls/CALL-OVR-1/audits").status_code == 201

        overview = OverviewResponse.model_validate(client.get("/v1/overview").json())
        assert overview.total_calls == 2
        assert overview.total_audits == 1
        assert overview.jobs.total_jobs == 2
        assert overview.findings.total_findings == 5  # 1 conf, 1 tool, 3 sensitive spans (email/phone/financial)

        # Verify /v1/findings?category=... exact parity with overview.findings
        for category, expected_count in overview.findings.by_category.items():
            resp = client.get(f"/v1/findings?category={category}")
            assert resp.status_code == 200
            body = resp.json()
            assert body["total"] == expected_count
            assert all(item["category"] == category for item in body["items"])

        for classification, expected_count in overview.findings.by_classification.items():
            resp = client.get(f"/v1/findings?classification={classification.value}")
            assert resp.status_code == 200
            assert resp.json()["total"] == expected_count

        for severity, expected_count in overview.findings.by_severity.items():
            resp = client.get(f"/v1/findings?severity={severity.value}")
            assert resp.status_code == 200
            assert resp.json()["total"] == expected_count

        assert client.get("/v1/findings?category=").status_code == 422


def test_worker_status_distinguishes_enabled_running_stopped_and_active_job(tmp_path):
    db_path = tmp_path / "worker_status.db"

    # Case 1: Worker disabled -> enabled=False, running=False
    with TestClient(
        create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)
    ) as disabled_client:
        status_disabled = WorkerStatusResponse.model_validate(
            disabled_client.get("/v1/worker").json()
        )
        assert status_disabled.enabled is False
        assert status_disabled.running is False
        assert status_disabled.worker_id is None
        assert status_disabled.stop_requested is False
        assert status_disabled.active_job_id is None

    # Case 2: Worker enabled & running -> active -> stopped (enabled=True, running=False)
    app = create_app(
        db_path=db_path,
        policy_path=DEFAULT_POLICIES,
        enable_worker=True,
        worker_poll_interval_seconds=0.05,
    )
    with TestClient(app) as client:
        running_status = WorkerStatusResponse.model_validate(
            client.get("/v1/worker").json()
        )
        assert running_status.enabled is True
        assert running_status.running is True
        assert running_status.stop_requested is False
        assert running_status.worker_id is not None

        # Verify active_job_id is reported while run_audit is mid-flight, then clears cleanly.
        entered = threading.Event()
        release = threading.Event()
        orig_run_audit = app.state.audit_service.run_audit

        def blocked_run_audit(call_id: str):
            entered.set()
            release.wait(timeout=5.0)
            return orig_run_audit(call_id)

        app.state.audit_service.run_audit = blocked_run_audit
        try:
            assert client.post("/v1/calls", json=_make_clean_payload("CALL-WK-ACTIVE")).status_code == 201
            assert entered.wait(timeout=3.0)
            inflight = WorkerStatusResponse.model_validate(client.get("/v1/worker").json())
            assert inflight.enabled is True
            assert inflight.running is True
            assert inflight.active_job_id is not None
        finally:
            release.set()
            app.state.audit_service.run_audit = orig_run_audit

        _wait_until(
            lambda: client.get("/v1/calls/CALL-WK-ACTIVE/audit-status")
            .json()["latest_job"]["status"]
            == "COMPLETED"
        )
        idle_again = WorkerStatusResponse.model_validate(client.get("/v1/worker").json())
        assert idle_again.enabled is True
        assert idle_again.running is True
        assert idle_again.active_job_id is None

        # Stop worker explicitly while API remains up: enabled=True, running=False!
        assert app.state.audit_worker.stop(timeout=5.0) is True
        stopped_status = WorkerStatusResponse.model_validate(client.get("/v1/worker").json())
        assert stopped_status.enabled is True
        assert stopped_status.running is False
        assert stopped_status.stop_requested is True
        assert stopped_status.active_job_id is None


def test_call_redaction_query_preserves_default_contract_and_protects_logs(tmp_path, caplog):
    db_path = tmp_path / "redaction_api.db"
    secret_email = "private.customer@example.invalid"
    secret_phone = "+1-555-014-9921"
    secret_pan = "ABCDE1234F"

    payload = _make_multi_finding_payload(
        "CALL-REDACT-1",
        email=secret_email,
        phone=secret_phone,
        pan=secret_pan,
    )

    with caplog.at_level(logging.DEBUG):
        with TestClient(
            create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)
        ) as client:
            assert client.post("/v1/calls", json=payload).status_code == 201
            assert client.post("/v1/calls/CALL-REDACT-1/audits").status_code == 201

            # Default contract untouched: original stored events returned cleanly.
            raw_resp = client.get("/v1/calls/CALL-REDACT-1")
            assert raw_resp.status_code == 200
            raw_content = raw_resp.json()["events"][2]["content"]
            assert secret_email in raw_content

            # Redacted view masks all candidate identifiers.
            redacted_resp = client.get("/v1/calls/CALL-REDACT-1?redact_sensitive=true")
            assert redacted_resp.status_code == 200
            redacted_content = redacted_resp.json()["events"][2]["content"]
            assert secret_email not in redacted_content
            assert secret_phone not in redacted_content
            assert secret_pan not in redacted_content
            assert "[REDACTED_EMAIL]" in redacted_content
            assert "[REDACTED_PHONE]" in redacted_content
            assert "[REDACTED_FINANCIAL_ID]" in redacted_content

            # List & overview endpoints never expose raw message text or sensitive values.
            for endpoint in ("/v1/calls", "/v1/audits", "/v1/findings", "/v1/overview"):
                resp = client.get(endpoint)
                assert resp.status_code == 200
                text = resp.text
                assert secret_email not in text
                assert secret_phone not in text
                assert secret_pan not in text

    all_logs = "\n".join(record.getMessage() for record in caplog.records)
    assert secret_email not in all_logs
    assert secret_phone not in all_logs
    assert secret_pan not in all_logs


def test_stage1_schemas_strict_indexes_validation_and_503(tmp_path):
    db_path = tmp_path / "strict_indexes.db"
    app = create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)

    with TestClient(app) as client:
        assert client.post("/v1/calls", json=_make_clean_payload("CALL-VAL-1")).status_code == 201

        # Pagination parameter bounds (matching /v1/findings and /v1/audit-jobs)
        for path in ("/v1/calls", "/v1/audits", "/v1/calls/CALL-VAL-1/audits"):
            assert client.get(f"{path}?limit=0").status_code == 422
            assert client.get(f"{path}?limit=201").status_code == 422
            assert client.get(f"{path}?offset=-1").status_code == 422

        # Strict extra="forbid" checks across Stage 1 response models
        calls_body = client.get("/v1/calls").json()
        calls_body["unexpected"] = True
        try:
            CallsListResponse.model_validate(calls_body)
            raise AssertionError("Expected ValidationError for extra field")
        except ValidationError:
            pass

        worker_body = client.get("/v1/worker").json()
        worker_body["unexpected"] = True
        try:
            WorkerStatusResponse.model_validate(worker_body)
            raise AssertionError("Expected ValidationError for extra field")
        except ValidationError:
            pass

        overview_body = client.get("/v1/overview").json()
        overview_body["unexpected"] = True
        try:
            OverviewResponse.model_validate(overview_body)
            raise AssertionError("Expected ValidationError for extra field")
        except ValidationError:
            pass

        # SQLite indexes exist cleanly
        with sqlite3.connect(db_path) as conn:
            indexes = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index'"
                ).fetchall()
            }
        assert {
            "idx_calls_ingested_at",
            "idx_audit_runs_created_at",
            "idx_findings_category",
        }.issubset(indexes)

        # Repository closed -> 503 on DB-backed Stage 1 routes; /v1/worker still returns 200
        app.state.repository.close()
        assert client.get("/v1/overview").status_code == 503
        assert client.get("/v1/calls").status_code == 503
        assert client.get("/v1/audits").status_code == 503
        assert client.get("/v1/worker").status_code == 200


def test_policies_endpoint_and_list_sorting(tmp_path):
    db_path = tmp_path / "sort_policies.db"
    app = create_app(
        db_path=db_path,
        policy_path=DEFAULT_POLICIES,
        enable_worker=True,
        worker_poll_interval_seconds=0.05,
    )

    with TestClient(app) as client:
        policies_resp = client.get("/v1/policies")
        assert policies_resp.status_code == 200
        policies_body = policies_resp.json()
        assert len(policies_body["policy_hash"]) == 64
        policy_ids = {item["policy_id"] for item in policies_body["items"]}
        assert policy_ids == {"AV-AUTH-001", "AV-CONF-001", "AV-TOOL-001", "AV-PII-001"}
        for item in policies_body["items"]:
            assert item["name"]
            assert item["description"]
            assert "\u2014" not in item["description"]

        assert client.post("/v1/calls", json=_make_clean_payload("CALL-SORT-CLEAN")).status_code == 201
        assert (
            client.post("/v1/calls", json=_make_multi_finding_payload("CALL-SORT-RISK")).status_code
            == 201
        )

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if client.get("/v1/overview").json()["jobs"]["completed_count"] == 2:
                break
            time.sleep(0.02)
        assert client.get("/v1/overview").json()["jobs"]["completed_count"] == 2

        risk_calls = client.get("/v1/calls?sort_by=risk").json()["items"]
        assert risk_calls[0]["call_id"] == "CALL-SORT-RISK"

        turns_calls = client.get("/v1/calls?sort_by=turns").json()["items"]
        assert turns_calls[0]["event_count"] >= turns_calls[1]["event_count"]

        oldest_calls = client.get("/v1/calls?sort_by=oldest").json()["items"]
        recent_calls = client.get("/v1/calls?sort_by=recent").json()["items"]
        assert [c["call_id"] for c in oldest_calls] == list(reversed([c["call_id"] for c in recent_calls]))

        sev_findings = client.get("/v1/findings?sort_by=severity").json()["items"]
        assert sev_findings[0]["severity"] == "CRITICAL"

        cls_findings = client.get("/v1/findings?sort_by=classification").json()["items"]
        assert cls_findings[0]["classification"] == "VIOLATION"

        dur_jobs = client.get("/v1/audit-jobs?sort_by=duration_desc").json()["items"]
        assert len(dur_jobs) == 2
        assert (dur_jobs[0]["processing_duration_ms"] or 0.0) >= (
            dur_jobs[1]["processing_duration_ms"] or 0.0
        )

        # Unknown sort keys fail cleanly with 422
        assert client.get("/v1/calls?sort_by=bad").status_code == 422
        assert client.get("/v1/findings?sort_by=bad").status_code == 422
        assert client.get("/v1/audit-jobs?sort_by=bad").status_code == 422


def test_findings_search_csv_export_and_live_policy_update(tmp_path):
    import csv
    import io
    import shutil

    db_path = tmp_path / "search_export_policy.db"
    policy_copy = tmp_path / "policies.yaml"
    shutil.copy2(DEFAULT_POLICIES, policy_copy)

    app = create_app(
        db_path=db_path,
        policy_path=policy_copy,
        enable_worker=True,
        worker_poll_interval_seconds=0.05,
    )

    with TestClient(app) as client:
        # Ingest call containing a formula-prefixed call_id plus violation/PII findings
        payload = _make_multi_finding_payload("=CMD('calc')")
        assert client.post("/v1/calls", json=payload).status_code == 201

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if client.get("/v1/overview").json()["jobs"]["completed_count"] == 1:
                break
            time.sleep(0.02)
        assert client.get("/v1/overview").json()["jobs"]["completed_count"] == 1

        # Parameterized search (q) + wildcard escaping
        search_email = client.get("/v1/findings?q=redacted_email").json()
        assert search_email["total"] >= 1
        assert all("redacted_email" in item["description"].lower() or "sensitive" in item["category"] for item in search_email["items"])

        wildcard_miss = client.get("/v1/findings?q=100%25_nonexistent").json()
        assert wildcard_miss["total"] == 0

        # Redacted CSV export escapes formula-injection cells and strips raw secrets
        csv_resp = client.get("/v1/findings/export?sort_by=severity")
        assert csv_resp.status_code == 200
        assert csv_resp.headers["content-type"].startswith("text/csv")
        assert "avira-findings-export.csv" in csv_resp.headers["content-disposition"]
        assert "demo.user@example.invalid" not in csv_resp.text
        rows = list(csv.reader(io.StringIO(csv_resp.text)))
        assert rows[0][0] == "finding_id"
        assert len(rows) >= 2
        assert rows[1][2] == "'=CMD('calc')"

        # Live policy update changes policy_hash cleanly without mutating historical audits
        before_policies = client.get("/v1/policies").json()
        before_hash = before_policies["policy_hash"]

        patch_resp = client.patch(
            "/v1/policies/AV-AUTH-001",
            json={"enabled": False, "severity": "CRITICAL"},
        )
        assert patch_resp.status_code == 200
        updated_policies = patch_resp.json()
        assert updated_policies["policy_hash"] != before_hash
        auth_rule = next(r for r in updated_policies["items"] if r["policy_id"] == "AV-AUTH-001")
        assert auth_rule["enabled"] is False
        assert auth_rule["severity"] == "CRITICAL"

        # New audit uses updated rules (0 authorization findings), while old call retains original audit history
        denied_payload = {
            "call_id": "CALL-DENIED-AFTER-DISABLE",
            "events": [
                {
                    "event_id": "DEN-1",
                    "sequence": 1,
                    "timestamp": "2026-12-05T11:00:00Z",
                    "speaker": "assistant",
                    "event_type": "tool_call",
                    "tool_name": "waive_fee",
                    "action_id": "ACT-DEN-1",
                    "authorization": {"decision": "denied"},
                }
            ],
        }
        assert client.post("/v1/calls", json=denied_payload).status_code == 201
        audit_after = client.post("/v1/calls/CALL-DENIED-AFTER-DISABLE/audits").json()
        assert audit_after["policy_hash"] == updated_policies["policy_hash"]
        assert not any(f["category"] == "authorization" for f in audit_after["findings"])

        old_audits = client.get("/v1/calls/%3DCMD('calc')/audits").json()["items"]
        assert old_audits[0]["policy_hash"] == before_hash

        # Unknown policy -> 404, empty patch -> 422
        assert client.patch("/v1/policies/AV-UNKNOWN-999", json={"enabled": False}).status_code == 404
        assert client.patch("/v1/policies/AV-AUTH-001", json={}).status_code == 422
