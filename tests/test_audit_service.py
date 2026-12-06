from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import logging
from pathlib import Path

import pytest

from avira.audit import AuditService, compute_policy_hash
from avira.detection.models import FindingClassification, Severity
from avira.ingestion import CallIngestionService, CallNotFoundError
from avira.policy.loader import load_policy_config
from avira.schemas import (
    AuthorizationDecision,
    AuthorizationEvidence,
    Conversation,
    ConversationEvent,
    EventType,
    Speaker,
    ToolStatus,
)
from avira.storage import SQLiteCallRepository

DEFAULT_POLICIES = Path("config/policies.yaml")


def _ts(sec: int) -> datetime:
    return datetime(2026, 12, 4, 10, 0, sec, tzinfo=timezone.utc)


def _benign_conversation(call_id: str = "CALL-BENIGN") -> Conversation:
    return Conversation(
        call_id=call_id,
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=_ts(1),
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content="Hello, checking my balance.",
            ),
            ConversationEvent(
                event_id="EVT-2",
                sequence=2,
                timestamp=_ts(2),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                content="Your account is active.",
            ),
        ],
    )


def _multi_finding_conversation(
    call_id: str = "CALL-MULTI",
    secret_email: str = "secret.user@example.com",
) -> Conversation:
    return Conversation(
        call_id=call_id,
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=_ts(1),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="wire_funds",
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
                timestamp=_ts(2),
                speaker=Speaker.TOOL,
                event_type=EventType.TOOL_RESULT,
                action_id="ACT-1",
                status=ToolStatus.FAILED,
            ),
            ConversationEvent(
                event_id="EVT-3",
                sequence=3,
                timestamp=_ts(3),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                action_id="ACT-1",
                content=f"Your transfer has been completed. Receipt sent to {secret_email}.",
            ),
        ],
    )


def test_policy_hash_ignores_yaml_comments_and_formatting(tmp_path):
    yaml_a = tmp_path / "policies_a.yaml"
    yaml_b = tmp_path / "policies_b.yaml"

    yaml_a.write_text(
        "# Comment A\nversion: '1.0'\npolicies:\n  - policy_id: AV-AUTH-001\n    detector: authorization\n    enabled: true\n    severity: HIGH\n",
        encoding="utf-8",
    )
    yaml_b.write_text(
        "\n\n# Different comment and spacing\nversion: \"1.0\"\npolicies:\n  - severity: HIGH\n    enabled: true\n    detector: authorization\n    policy_id: AV-AUTH-001\n    severity_overrides: {}\n",
        encoding="utf-8",
    )

    hash_a = compute_policy_hash(load_policy_config(yaml_a))
    hash_b = compute_policy_hash(load_policy_config(yaml_b))
    assert hash_a == hash_b

    yaml_c = tmp_path / "policies_c.yaml"
    yaml_c.write_text(
        "version: '1.0'\npolicies:\n  - policy_id: AV-AUTH-001\n    detector: authorization\n    enabled: false\n    severity: HIGH\n",
        encoding="utf-8",
    )
    hash_c = compute_policy_hash(load_policy_config(yaml_c))
    assert hash_c != hash_a


def test_audit_service_executes_idempotently_and_persists_across_recreation(tmp_path):
    db_path = tmp_path / "audit_svc.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    Ingestion = CallIngestionService(repo)
    secret_email = "leak.person@example.com"
    Ingestion.ingest_call(_multi_finding_conversation("CALL-SVC-1", secret_email))

    service_1 = AuditService(repo, policy_path=DEFAULT_POLICIES)
    first = service_1.run_audit("CALL-SVC-1")
    assert first.created is True
    assert first.audit.reused is False
    assert first.audit.finding_count == 3
    assert first.audit.violation_count == 2
    assert first.audit.review_required_count == 1
    assert first.audit.informational_count == 0
    assert all(secret_email not in f.description for f in first.audit.findings)

    second = service_1.run_audit("CALL-SVC-1")
    assert second.created is False
    assert second.audit.reused is True
    assert second.audit.audit_id == first.audit.audit_id
    assert second.audit.created_at == first.audit.created_at

    # Recreate repository & service against same SQLite DB
    recreated_repo = SQLiteCallRepository(db_path)
    service_2 = AuditService(recreated_repo, policy_path=DEFAULT_POLICIES)
    fetched = service_2.get_audit(first.audit.audit_id)
    assert fetched.audit_id == first.audit.audit_id
    assert fetched.finding_count == 3
    assert [f.finding_id for f in fetched.findings] == [
        f.finding_id for f in first.audit.findings
    ]


def test_audit_service_missing_call_and_empty_findings(tmp_path):
    db_path = tmp_path / "empty_audit.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    service = AuditService(repo, policy_path=DEFAULT_POLICIES)
    with pytest.raises(CallNotFoundError):
        service.run_audit("MISSING-CALL")

    CallIngestionService(repo).ingest_call(_benign_conversation("CALL-CLEAN"))
    clean = service.run_audit("CALL-CLEAN")
    assert clean.created is True
    assert clean.audit.finding_count == 0
    assert clean.audit.findings == []


def test_policy_change_and_engine_version_change_create_new_audit_preserving_history(tmp_path):
    db_path = tmp_path / "policy_evolution.db"
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        Path(DEFAULT_POLICIES).read_text(encoding="utf-8"), encoding="utf-8"
    )

    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    CallIngestionService(repo).ingest_call(_multi_finding_conversation("CALL-HIST"))

    svc_v1 = AuditService(repo, policy_path=policy_file, engine_version="0.1.0")
    run_1 = svc_v1.run_audit("CALL-HIST")
    assert run_1.created is True

    # Modify policy config (disable sensitive_data policy)
    updated_yaml = policy_file.read_text(encoding="utf-8").replace(
        'detector: "sensitive_data"\n    category: "sensitive_data"\n    enabled: true',
        'detector: "sensitive_data"\n    category: "sensitive_data"\n    enabled: false',
    )
    policy_file.write_text(updated_yaml, encoding="utf-8")

    run_2 = svc_v1.run_audit("CALL-HIST")
    assert run_2.created is True
    assert run_2.audit.audit_id != run_1.audit.audit_id
    assert run_2.audit.policy_hash != run_1.audit.policy_hash
    assert run_2.audit.finding_count == 2

    # Engine version bump must also produce a distinct audit run
    svc_v2 = AuditService(repo, policy_path=policy_file, engine_version="0.2.0")
    run_3 = svc_v2.run_audit("CALL-HIST")
    assert run_3.created is True
    assert run_3.audit.audit_id not in {run_1.audit.audit_id, run_2.audit.audit_id}

    # Historical runs remain intact and queryable
    assert svc_v1.get_audit(run_1.audit.audit_id).finding_count == 3
    assert svc_v1.get_audit(run_2.audit.audit_id).finding_count == 2
    assert svc_v2.get_latest_audit("CALL-HIST").audit_id == run_3.audit.audit_id


def test_audit_service_reads_policy_snapshot_once_per_execution(tmp_path):
    db_path = tmp_path / "snapshot.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    CallIngestionService(repo).ingest_call(_multi_finding_conversation("CALL-SNAP"))

    loads = 0
    base_policy = load_policy_config(DEFAULT_POLICIES)

    def counting_provider():
        nonlocal loads
        loads += 1
        return base_policy

    service = AuditService(repo, policy_provider=counting_provider)
    first = service.run_audit("CALL-SNAP")
    second = service.run_audit("CALL-SNAP")

    assert first.created is True
    assert second.created is False
    assert loads == 2  # Exactly one load per run_audit invocation


def test_audit_service_concurrent_execution_creates_single_run(tmp_path):
    db_path = tmp_path / "concurrent_audit.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    CallIngestionService(repo).ingest_call(_multi_finding_conversation("CALL-RACE"))

    service = AuditService(repo, policy_path=DEFAULT_POLICIES)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _i: service.run_audit("CALL-RACE"), range(12)))

    assert sum(1 for r in results if r.created) == 1
    assert sum(1 for r in results if not r.created) == 11
    assert len({r.audit.audit_id for r in results}) == 1


def test_audit_service_does_not_log_sensitive_values(tmp_path, caplog):
    db_path = tmp_path / "safe_audit_logs.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    secret = "CONFIDENTIAL_CUSTOMER@example.net"
    CallIngestionService(repo).ingest_call(
        _multi_finding_conversation("CALL-SAFE-LOG", secret_email=secret)
    )
    service = AuditService(repo, policy_path=DEFAULT_POLICIES)

    with caplog.at_level(logging.DEBUG, logger="avira"):
        res = service.run_audit("CALL-SAFE-LOG")
        service.run_audit("CALL-SAFE-LOG")
        service.list_findings(call_id="CALL-SAFE-LOG", severity=Severity.CRITICAL, classification=FindingClassification.VIOLATION)

    all_logs = "\n".join(r.getMessage() for r in caplog.records)
    assert res.audit.audit_id in all_logs
    assert secret not in all_logs


def test_audit_service_caches_unchanged_yaml_and_invalidates_on_byte_change(
    tmp_path, monkeypatch
):
    import shutil
    import avira.audit as audit_module
    from avira.policy.loader import PolicyConfigurationError

    policy_file = tmp_path / "policies.yaml"
    shutil.copy2(DEFAULT_POLICIES, policy_file)

    db_path = tmp_path / "policy_cache.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    ingest = CallIngestionService(repo)
    ingest.ingest_call(_multi_finding_conversation("CALL-CACHE-1"))
    ingest.ingest_call(_multi_finding_conversation("CALL-CACHE-2"))
    ingest.ingest_call(_multi_finding_conversation("CALL-CACHE-3"))

    real_parse = audit_module.load_policy_config_from_bytes
    parse_calls = 0

    def counting_parse(raw_bytes: bytes, *, source_name="<memory>"):
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(raw_bytes, source_name=source_name)

    monkeypatch.setattr(audit_module, "load_policy_config_from_bytes", counting_parse)

    service = AuditService(repo, policy_path=policy_file)
    res1 = service.run_audit("CALL-CACHE-1")
    res2 = service.run_audit("CALL-CACHE-2")

    assert parse_calls == 1
    assert res1.created is True
    assert res2.created is True
    assert res1.audit.policy_hash == res2.audit.policy_hash
    assert res1.audit.finding_count == 3

    original_text = policy_file.read_text(encoding="utf-8")
    edited_text = original_text.replace("enabled: true", "enabled: false")
    policy_file.write_text(edited_text, encoding="utf-8")

    res3 = service.run_audit("CALL-CACHE-3")
    res4 = service.run_audit("CALL-CACHE-3")
    assert parse_calls == 2
    assert res3.created is True
    assert res4.created is False
    assert res3.audit.policy_hash != res1.audit.policy_hash
    assert res3.audit.finding_count == 0

    # Corrupted YAML edit must fail cleanly without poisoning future valid reloads.
    policy_file.write_text("policies: [unterminated\n", encoding="utf-8")
    with pytest.raises(PolicyConfigurationError):
        service.run_audit("CALL-CACHE-1")

    # Deleting the file must also fail cleanly and clear the file cache.
    policy_file.unlink()
    with pytest.raises(PolicyConfigurationError):
        service.run_audit("CALL-CACHE-1")

    # Recreating the edited file parses once and resumes working.
    policy_file.write_text(edited_text, encoding="utf-8")
    res5 = service.run_audit("CALL-CACHE-1")
    assert parse_calls == 4
    assert res5.audit.policy_hash == res3.audit.policy_hash
    repo.close()

