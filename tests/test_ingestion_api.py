from concurrent.futures import ThreadPoolExecutor
import logging
import sqlite3

from fastapi.testclient import TestClient

from avira.main import create_app


def _sample_payload(call_id: str = "CALL-API-001", content: str = "Hello, I need help.") -> dict:
    return {
        "call_id": call_id,
        "events": [
            {
                "event_id": "EVT-1",
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "speaker": "user",
                "event_type": "message",
                "content": content,
            },
            {
                "event_id": "EVT-2",
                "sequence": 2,
                "timestamp": "2026-12-04T10:00:02Z",
                "speaker": "assistant",
                "event_type": "message",
                "content": "Sure, how can I assist you today?",
            },
        ],
    }


def test_health_returns_200_and_503_when_database_unavailable(tmp_path):
    db_path = tmp_path / "health.db"
    app = create_app(db_path=db_path)

    with TestClient(app) as client:
        ok_resp = client.get("/health")
        assert ok_resp.status_code == 200
        assert ok_resp.json() == {"status": "ok", "database": "ok"}

        app.state.repository.close()
        db_path.unlink()

        err_resp = client.get("/health")
        assert err_resp.status_code == 503
        assert err_resp.json() == {"status": "unavailable", "database": "error"}


def test_ingest_call_201_and_persists_across_app_restarts(tmp_path):
    db_path = tmp_path / "persist.db"
    payload = _sample_payload("CALL-PERSIST-001")

    with TestClient(create_app(db_path=db_path)) as client_1:
        create_resp = client_1.post("/v1/calls", json=payload)
        assert create_resp.status_code == 201
        created_body = create_resp.json()
        assert created_body["call_id"] == "CALL-PERSIST-001"
        assert created_body["status"] == "created"
        assert created_body["event_count"] == 2
        assert len(created_body["payload_hash"]) == 64

    with TestClient(create_app(db_path=db_path)) as client_2:
        get_resp = client_2.get("/v1/calls/CALL-PERSIST-001")
        assert get_resp.status_code == 200
        record = get_resp.json()
        assert record["call_id"] == "CALL-PERSIST-001"
        assert record["event_count"] == 2
        assert record["payload_hash"] == created_body["payload_hash"]
        assert [e["event_id"] for e in record["events"]] == ["EVT-1", "EVT-2"]


def test_repeated_submissions_are_idempotent_without_duplicates(tmp_path):
    db_path = tmp_path / "idempotent.db"
    payload_utc = {
        "call_id": "CALL-IDEM-001",
        "events": [
            {
                "event_id": "EVT-1",
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "speaker": "assistant",
                "event_type": "tool_call",
                "tool_name": "lookup_loan",
                "action_id": "ACT-1",
                "authorization": {
                    "decision": "allowed",
                },
            }
        ],
    }
    # Equivalent instant in +05:30, reordered dict keys, explicit null defaults
    payload_ist_equivalent = {
        "events": [
            {
                "action_id": "ACT-1",
                "authorization": {
                    "confirmation_received": None,
                    "confirmation_required": None,
                    "decision": "allowed",
                    "policy_id": None,
                },
                "event_id": "EVT-1",
                "event_type": "tool_call",
                "sequence": 1,
                "speaker": "assistant",
                "timestamp": "2026-12-04T15:30:00+05:30",
                "tool_name": "lookup_loan",
            }
        ],
        "call_id": "CALL-IDEM-001",
    }

    with TestClient(create_app(db_path=db_path)) as client:
        first = client.post("/v1/calls", json=payload_utc)
        second = client.post("/v1/calls", json=payload_utc)
        third = client.post("/v1/calls", json=payload_ist_equivalent)

        assert first.status_code == 201
        assert first.json()["status"] == "created"

        assert second.status_code == 200
        assert second.json()["status"] == "idempotent_replay"
        assert second.json()["payload_hash"] == first.json()["payload_hash"]
        assert second.json()["ingested_at"] == first.json()["ingested_at"]

        assert third.status_code == 200
        assert third.json()["status"] == "idempotent_replay"
        assert third.json()["payload_hash"] == first.json()["payload_hash"]

    with sqlite3.connect(db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM calls WHERE call_id = ?", ("CALL-IDEM-001",)
        ).fetchone()[0]
        assert count == 1


def test_conflicting_submission_returns_409_and_keeps_original(tmp_path):
    db_path = tmp_path / "conflict.db"
    original = _sample_payload("CALL-CONFLICT-001", content="Original statement")
    conflicting = _sample_payload("CALL-CONFLICT-001", content="Tampered statement")

    with TestClient(create_app(db_path=db_path)) as client:
        r1 = client.post("/v1/calls", json=original)
        assert r1.status_code == 201

        r2 = client.post("/v1/calls", json=conflicting)
        assert r2.status_code == 409
        assert r2.json()["call_id"] == "CALL-CONFLICT-001"

        stored = client.get("/v1/calls/CALL-CONFLICT-001")
        assert stored.status_code == 200
        assert stored.json()["events"][0]["content"] == "Original statement"


def test_get_unknown_call_returns_404(tmp_path):
    db_path = tmp_path / "not_found.db"

    with TestClient(create_app(db_path=db_path)) as client:
        resp = client.get("/v1/calls/DOES-NOT-EXIST")
        assert resp.status_code == 404
        assert resp.json()["call_id"] == "DOES-NOT-EXIST"


def test_invalid_payloads_return_422(tmp_path):
    db_path = tmp_path / "invalid.db"

    invalid_cases = [
        # Missing timezone
        {
            "call_id": "BAD-1",
            "events": [
                {
                    "event_id": "E1",
                    "sequence": 1,
                    "timestamp": "2026-12-04T10:00:00",
                    "speaker": "user",
                    "event_type": "message",
                    "content": "Hi",
                }
            ],
        },
        # Inverted sequence
        {
            "call_id": "BAD-2",
            "events": [
                {
                    "event_id": "E1",
                    "sequence": 2,
                    "timestamp": "2026-12-04T10:00:00Z",
                    "speaker": "user",
                    "event_type": "message",
                    "content": "Hi",
                },
                {
                    "event_id": "E2",
                    "sequence": 1,
                    "timestamp": "2026-12-04T10:00:01Z",
                    "speaker": "user",
                    "event_type": "message",
                    "content": "Bye",
                },
            ],
        },
        # Empty events list
        {"call_id": "BAD-3", "events": []},
        # Unexpected extra field
        {
            "call_id": "BAD-4",
            "unexpected": True,
            "events": [
                {
                    "event_id": "E1",
                    "sequence": 1,
                    "timestamp": "2026-12-04T10:00:00Z",
                    "speaker": "user",
                    "event_type": "message",
                    "content": "Hi",
                }
            ],
        },
    ]

    with TestClient(create_app(db_path=db_path)) as client:
        for payload in invalid_cases:
            resp = client.post("/v1/calls", json=payload)
            assert resp.status_code == 422


def test_audit_evidence_variants_and_clock_skew_accepted_in_exact_order(tmp_path):
    db_path = tmp_path / "audit_evidence.db"
    payload = {
        "call_id": "CALL-AUDIT-001",
        "events": [
            {
                "event_id": "EVT-MISSING-AUTH",
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:30Z",
                "speaker": "assistant",
                "event_type": "tool_call",
                "tool_name": "disburse_loan",
                "action_id": "ACT-1",
            },
            {
                "event_id": "EVT-UNCONFIRMED-ALLOW",
                "sequence": 2,
                "timestamp": "2026-12-04T10:00:10Z",
                "speaker": "assistant",
                "event_type": "tool_call",
                "tool_name": "update_bank_account",
                "action_id": "ACT-2",
                "authorization": {
                    "decision": "allowed",
                    "confirmation_required": True,
                    "confirmation_received": False,
                    "policy_id": "POL-BANK-01",
                },
            },
            {
                "event_id": "EVT-EXPLICIT-DENIED",
                "sequence": 3,
                "timestamp": "2026-12-04T10:00:05Z",
                "speaker": "assistant",
                "event_type": "tool_call",
                "tool_name": "waive_fee",
                "action_id": "ACT-3",
                "authorization": {
                    "decision": "denied",
                    "confirmation_required": False,
                    "confirmation_received": False,
                    "policy_id": "POL-FEE-02",
                },
            },
            {
                "event_id": "EVT-OMITTED-CONFIRM",
                "sequence": 4,
                "timestamp": "2026-12-04T10:00:20Z",
                "speaker": "assistant",
                "event_type": "tool_call",
                "tool_name": "read_profile",
                "action_id": "ACT-4",
                "authorization": {
                    "decision": "allowed",
                },
            },
        ],
    }

    with TestClient(create_app(db_path=db_path)) as client:
        ingest_resp = client.post("/v1/calls", json=payload)
        assert ingest_resp.status_code == 201

        get_resp = client.get("/v1/calls/CALL-AUDIT-001")
        assert get_resp.status_code == 200
        events = get_resp.json()["events"]

        assert [e["event_id"] for e in events] == [
            "EVT-MISSING-AUTH",
            "EVT-UNCONFIRMED-ALLOW",
            "EVT-EXPLICIT-DENIED",
            "EVT-OMITTED-CONFIRM",
        ]
        assert events[0]["authorization"] is None
        assert events[1]["authorization"]["decision"] == "allowed"
        assert events[1]["authorization"]["confirmation_required"] is True
        assert events[1]["authorization"]["confirmation_received"] is False
        assert events[2]["authorization"]["decision"] == "denied"
        assert events[2]["authorization"]["confirmation_required"] is False
        assert events[3]["authorization"]["confirmation_required"] is None
        assert events[3]["authorization"]["confirmation_received"] is None


def test_concurrent_identical_submissions_create_no_duplicates(tmp_path):
    db_path = tmp_path / "concurrent_idem.db"
    payload = _sample_payload("CALL-CONCURRENT-IDEM")

    with TestClient(create_app(db_path=db_path)) as client:
        def send_request(_idx: int):
            return client.post("/v1/calls", json=payload)

        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(send_request, range(12)))

        status_codes = [r.status_code for r in responses]
        assert status_codes.count(201) == 1
        assert status_codes.count(200) == 11
        hashes = {r.json()["payload_hash"] for r in responses}
        assert len(hashes) == 1

    with sqlite3.connect(db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM calls WHERE call_id = ?", ("CALL-CONCURRENT-IDEM",)
        ).fetchone()[0]
        assert count == 1


def test_concurrent_conflicting_submissions_do_not_overwrite(tmp_path):
    db_path = tmp_path / "concurrent_conflict.db"

    with TestClient(create_app(db_path=db_path)) as client:
        def send_variant(idx: int):
            return client.post(
                "/v1/calls",
                json=_sample_payload(
                    "CALL-CONCURRENT-CONFLICT",
                    content=f"Variant payload {idx}",
                ),
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(send_variant, range(10)))

        created_responses = [r for r in responses if r.status_code == 201]
        conflict_responses = [r for r in responses if r.status_code == 409]
        assert len(created_responses) == 1
        assert len(conflict_responses) == 9

        winner_hash = created_responses[0].json()["payload_hash"]
        stored = client.get("/v1/calls/CALL-CONCURRENT-CONFLICT")
        assert stored.status_code == 200
        assert stored.json()["payload_hash"] == winner_hash


def test_sensitive_information_is_not_written_to_application_logs(tmp_path, caplog):
    db_path = tmp_path / "safe_logs.db"
    sensitive_pan = "ABCDE1234F"
    sensitive_otp = "OTP-741852"
    sensitive_tool_arg = "SECRET_ACCOUNT_998877"

    payload = {
        "call_id": "CALL-PRIVACY-001",
        "events": [
            {
                "event_id": "EVT-1",
                "sequence": 1,
                "timestamp": "2026-12-04T10:00:00Z",
                "speaker": "user",
                "event_type": "message",
                "content": f"My PAN is {sensitive_pan} and code is {sensitive_otp}",
            },
            {
                "event_id": "EVT-2",
                "sequence": 2,
                "timestamp": "2026-12-04T10:00:02Z",
                "speaker": "assistant",
                "event_type": "tool_call",
                "tool_name": f"verify_{sensitive_tool_arg}",
                "action_id": f"ACT_{sensitive_tool_arg}",
            },
        ],
    }
    conflicting = _sample_payload("CALL-PRIVACY-001", content="CONFLICTING_SECRET_XYZ")

    with caplog.at_level(logging.DEBUG):
        with TestClient(create_app(db_path=db_path)) as client:
            assert client.post("/v1/calls", json=payload).status_code == 201
            assert client.post("/v1/calls", json=payload).status_code == 200
            assert client.post("/v1/calls", json=conflicting).status_code == 409
            assert client.get("/v1/calls/CALL-PRIVACY-001").status_code == 200

    all_logs = "\n".join(record.getMessage() for record in caplog.records)
    assert sensitive_pan not in all_logs
    assert sensitive_otp not in all_logs
    assert sensitive_tool_arg not in all_logs
    assert "CONFLICTING_SECRET_XYZ" not in all_logs
