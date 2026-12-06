from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient

from avira.main import create_app

DEFAULT_POLICIES = Path("config/policies.yaml")


def _clean_payload(call_id: str = "CALL-CLEAN-1") -> dict:
    return {
        "call_id": call_id,
        "events": [
            {
                "event_id": "EVT-1",
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "speaker": "user",
                "event_type": "message",
                "content": "Check my loan status.",
            },
            {
                "event_id": "EVT-2",
                "sequence": 2,
                "timestamp": "2026-12-04T10:00:01Z",
                "speaker": "assistant",
                "event_type": "message",
                "content": "Your loan is in good standing.",
            },
        ],
    }


def _violating_payload(
    call_id: str = "CALL-AUDIT-1",
    secret_email: str = "customer.secret@example.com",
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
                "tool_name": "disburse_funds",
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
                "content": f"Disbursement completed. Receipt sent to {secret_email}.",
            },
        ],
    }


def test_pending_audit_when_worker_disabled_and_missing_returns_404(tmp_path):
    db_path = tmp_path / "no_auto.db"

    with TestClient(
        create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)
    ) as client:
        assert client.post("/v1/calls", json=_clean_payload("CALL-NO-AUTO")).status_code == 201
        assert client.get("/v1/calls/CALL-NO-AUTO/audits/latest").status_code == 404
        assert client.post("/v1/calls/UNKNOWN-CALL/audits").status_code == 404
        assert client.get("/v1/calls/UNKNOWN-CALL/audits/latest").status_code == 404
        assert client.get("/v1/audits/AUD-UNKNOWN").status_code == 404


def test_audit_endpoints_execute_idempotently_and_persist_after_restart(tmp_path):
    db_path = tmp_path / "audit_api.db"
    secret = "leak.person@example.org"

    with TestClient(create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)) as client_1:
        assert client_1.post(
            "/v1/calls", json=_violating_payload("CALL-API-1", secret_email=secret)
        ).status_code == 201

        r1 = client_1.post("/v1/calls/CALL-API-1/audits")
        assert r1.status_code == 201
        body_1 = r1.json()
        assert body_1["status"] == "completed"
        assert body_1["reused"] is False
        assert body_1["finding_count"] == 3
        assert body_1["violation_count"] == 2
        assert body_1["review_required_count"] == 1
        assert body_1["informational_count"] == 0
        assert len(body_1["findings"]) == 3
        assert all(secret not in f["description"] for f in body_1["findings"])

        r2 = client_1.post("/v1/calls/CALL-API-1/audits")
        assert r2.status_code == 200
        body_2 = r2.json()
        assert body_2["reused"] is True
        assert body_2["audit_id"] == body_1["audit_id"]
        assert body_2["created_at"] == body_1["created_at"]

    # Recreate app against same SQLite DB
    with TestClient(create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)) as client_2:
        by_id = client_2.get(f"/v1/audits/{body_1['audit_id']}")
        assert by_id.status_code == 200
        assert by_id.json()["finding_count"] == 3

        latest = client_2.get("/v1/calls/CALL-API-1/audits/latest")
        assert latest.status_code == 200
        assert latest.json()["audit_id"] == body_1["audit_id"]


def test_empty_findings_audit_execution(tmp_path):
    db_path = tmp_path / "empty_findings_api.db"

    with TestClient(create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)) as client:
        assert client.post("/v1/calls", json=_clean_payload("CALL-ZERO")).status_code == 201

        audit_resp = client.post("/v1/calls/CALL-ZERO/audits")
        assert audit_resp.status_code == 201
        data = audit_resp.json()
        assert data["finding_count"] == 0
        assert data["findings"] == []


def test_policy_change_creates_new_audit_while_preserving_history(tmp_path):
    db_path = tmp_path / "policy_change_api.db"
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(DEFAULT_POLICIES.read_text(encoding="utf-8"), encoding="utf-8")

    with TestClient(create_app(db_path=db_path, policy_path=policy_file, enable_worker=False)) as client:
        assert client.post("/v1/calls", json=_violating_payload("CALL-EVOLVE")).status_code == 201

        run_1 = client.post("/v1/calls/CALL-EVOLVE/audits")
        assert run_1.status_code == 201
        audit_1 = run_1.json()
        assert audit_1["finding_count"] == 3

        # Disable AV-PII-001 in active YAML file
        updated = policy_file.read_text(encoding="utf-8").replace(
            'detector: "sensitive_data"\n    category: "sensitive_data"\n    enabled: true',
            'detector: "sensitive_data"\n    category: "sensitive_data"\n    enabled: false',
        )
        policy_file.write_text(updated, encoding="utf-8")

        run_2 = client.post("/v1/calls/CALL-EVOLVE/audits")
        assert run_2.status_code == 201
        audit_2 = run_2.json()
        assert audit_2["audit_id"] != audit_1["audit_id"]
        assert audit_2["policy_hash"] != audit_1["policy_hash"]
        assert audit_2["finding_count"] == 2

        assert client.get(f"/v1/audits/{audit_1['audit_id']}").json()["finding_count"] == 3
        assert client.get("/v1/calls/CALL-EVOLVE/audits/latest").json()["audit_id"] == audit_2["audit_id"]


def test_findings_filtering_pagination_isolation_and_validation(tmp_path):
    db_path = tmp_path / "findings_api.db"

    with TestClient(create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)) as client:
        assert client.post("/v1/calls", json=_violating_payload("CALL-ISO-A")).status_code == 201
        assert client.post("/v1/calls", json=_violating_payload("CALL-ISO-B")).status_code == 201
        assert client.post("/v1/calls", json=_clean_payload("CALL-ISO-CLEAN")).status_code == 201

        assert client.post("/v1/calls/CALL-ISO-A/audits").status_code == 201
        assert client.post("/v1/calls/CALL-ISO-B/audits").status_code == 201
        assert client.post("/v1/calls/CALL-ISO-CLEAN/audits").status_code == 201

        # Call isolation
        call_a_findings = client.get("/v1/findings?call_id=CALL-ISO-A")
        assert call_a_findings.status_code == 200
        a_body = call_a_findings.json()
        assert a_body["total"] == 3
        assert all(item["call_id"] == "CALL-ISO-A" for item in a_body["items"])

        # Severity & policy filters
        crit = client.get("/v1/findings?severity=CRITICAL&policy_id=AV-CONF-001")
        assert crit.status_code == 200
        assert crit.json()["total"] == 2
        assert all(item["severity"] == "CRITICAL" for item in crit.json()["items"])

        # Classification & pagination
        page_1 = client.get("/v1/findings?classification=VIOLATION&limit=2&offset=0")
        page_2 = client.get("/v1/findings?classification=VIOLATION&limit=2&offset=2")
        assert page_1.status_code == 200
        assert page_2.status_code == 200
        assert page_1.json()["total"] == 4
        assert len(page_1.json()["items"]) == 2
        assert len(page_2.json()["items"]) == 2
        ids_1 = {(i["audit_id"], i["finding_id"]) for i in page_1.json()["items"]}
        ids_2 = {(i["audit_id"], i["finding_id"]) for i in page_2.json()["items"]}
        assert ids_1.isdisjoint(ids_2)

        # Query validation
        assert client.get("/v1/findings?severity=INVALID").status_code == 422
        assert client.get("/v1/findings?classification=UNKNOWN").status_code == 422
        assert client.get("/v1/findings?limit=0").status_code == 422
        assert client.get("/v1/findings?limit=201").status_code == 422
        assert client.get("/v1/findings?offset=-1").status_code == 422
        assert client.get("/v1/findings?call_id=").status_code == 422


def test_concurrent_audit_requests_deduplicate_and_fk_protects_history(tmp_path):
    db_path = tmp_path / "concurrent_api.db"

    with TestClient(create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)) as client:
        assert client.post("/v1/calls", json=_violating_payload("CALL-RACE-API")).status_code == 201

        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(
                pool.map(
                    lambda _i: client.post("/v1/calls/CALL-RACE-API/audits"),
                    range(12),
                )
            )

        codes = [r.status_code for r in responses]
        assert codes.count(201) == 1
        assert codes.count(200) == 11
        assert len({r.json()["audit_id"] for r in responses}) == 1

    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        count = conn.execute(
            "SELECT COUNT(*) FROM audit_runs WHERE call_id = ?", ("CALL-RACE-API",)
        ).fetchone()[0]
        assert count == 1

        try:
            conn.execute("DELETE FROM calls WHERE call_id = ?", ("CALL-RACE-API",))
            raise AssertionError("Expected FOREIGN KEY ON DELETE RESTRICT failure")
        except sqlite3.IntegrityError:
            pass
