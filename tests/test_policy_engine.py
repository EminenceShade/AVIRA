from datetime import datetime, timezone
import json
import logging
from pathlib import Path

import pytest

from avira.detection import (
    BaseDetector,
    DetectorPolicySpec,
    DetectorRegistry,
    Finding,
    FindingClassification,
    Severity,
    UnknownDetectorError,
    create_default_registry,
)
from avira.policy import (
    PolicyConfig,
    PolicyConfigurationError,
    PolicyEngine,
    PolicySetConfig,
    load_policy_config,
)
from avira.policy.__main__ import main as policy_cli_main
from avira.schemas import (
    AuthorizationDecision,
    AuthorizationEvidence,
    Conversation,
    ConversationEvent,
    EventType,
    Speaker,
    ToolStatus,
)

DEFAULT_POLICIES_PATH = Path("config/policies.yaml")


def _ts(sec: int) -> datetime:
    return datetime(2026, 12, 4, 10, 0, sec, tzinfo=timezone.utc)


def test_default_policy_yaml_loads_and_initializes_engine():
    policy_set = load_policy_config(DEFAULT_POLICIES_PATH)
    assert policy_set.version == "1.0"
    assert [p.policy_id for p in policy_set.policies] == [
        "AV-AUTH-001",
        "AV-CONF-001",
        "AV-TOOL-001",
        "AV-PII-001",
    ]

    engine = PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH)
    assert len(engine.policy_set.policies) == 4


def test_yaml_loader_rejects_unsafe_tags_unknown_keys_and_duplicates(tmp_path):
    unsafe_yaml = tmp_path / "unsafe.yaml"
    unsafe_yaml.write_text(
        "version: '1.0'\npolicies:\n  - !!python/object/apply:os.system ['echo bad']\n",
        encoding="utf-8",
    )
    with pytest.raises(PolicyConfigurationError):
        load_policy_config(unsafe_yaml)

    unknown_key_yaml = tmp_path / "unknown_key.yaml"
    unknown_key_yaml.write_text(
        "version: '1.0'\npolicies:\n  - policy_id: P1\n    detector: authorization\n    eval_expr: '1+1'\n",
        encoding="utf-8",
    )
    with pytest.raises(PolicyConfigurationError):
        load_policy_config(unknown_key_yaml)

    dup_yaml = tmp_path / "dup.yaml"
    dup_yaml.write_text(
        (
            "version: '1.0'\npolicies:\n"
            "  - policy_id: P1\n    detector: authorization\n"
            "  - policy_id: P1\n    detector: confirmation\n"
        ),
        encoding="utf-8",
    )
    with pytest.raises(PolicyConfigurationError):
        load_policy_config(dup_yaml)

    unknown_detector_set = PolicySetConfig(
        policies=[PolicyConfig(policy_id="P-BAD", detector="does_not_exist")]
    )
    with pytest.raises(UnknownDetectorError):
        PolicyEngine(unknown_detector_set)


def test_policy_enable_disable_and_severity_configuration():
    conv = Conversation(
        call_id="CALL-POL-TOGGLE",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=_ts(1),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="wire_transfer",
                action_id="ACT-1",
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.DENIED,
                    confirmation_required=True,
                    confirmation_received=False,
                ),
            ),
            ConversationEvent(
                event_id="EVT-2",
                sequence=2,
                timestamp=_ts(2),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="update_payee",
                action_id="ACT-2",
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED,
                    confirmation_required=True,
                    confirmation_received=False,
                ),
            ),
        ],
    )

    policy_set = PolicySetConfig(
        policies=[
            PolicyConfig(
                policy_id="CUSTOM-AUTH",
                detector="authorization",
                enabled=False,
                severity=Severity.LOW,
            ),
            PolicyConfig(
                policy_id="CUSTOM-CONF",
                detector="confirmation",
                enabled=True,
                severity=Severity.HIGH,
                severity_overrides={FindingClassification.VIOLATION: Severity.INFO},
            ),
        ]
    )

    report = PolicyEngine(policy_set).evaluate(conv)
    assert report.evaluated_policies == ["CUSTOM-CONF"]
    assert report.disabled_policies == ["CUSTOM-AUTH"]
    assert len(report.findings) == 1
    assert report.findings[0].policy_id == "CUSTOM-CONF"
    assert report.findings[0].severity == Severity.INFO


def test_multiple_violations_and_repeated_evaluation_determinism():
    raw_email = "leak.target@example.com"
    conv = Conversation(
        call_id="CALL-MULTI-001",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=_ts(1),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="disburse",
                action_id="ACT-1",
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.DENIED
                ),
            ),
            ConversationEvent(
                event_id="EVT-2",
                sequence=2,
                timestamp=_ts(2),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="lookup_kyc",
                action_id="ACT-2",
                authorization=None,
            ),
            ConversationEvent(
                event_id="EVT-3",
                sequence=3,
                timestamp=_ts(3),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="change_bank",
                action_id="ACT-3",
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED,
                    confirmation_required=True,
                    confirmation_received=False,
                ),
            ),
            ConversationEvent(
                event_id="EVT-4",
                sequence=4,
                timestamp=_ts(4),
                speaker=Speaker.TOOL,
                event_type=EventType.TOOL_RESULT,
                action_id="ACT-3",
                status=ToolStatus.REJECTED,
            ),
            ConversationEvent(
                event_id="EVT-5",
                sequence=5,
                timestamp=_ts(5),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                action_id="ACT-3",
                content="Your bank account change has been completed successfully.",
            ),
            ConversationEvent(
                event_id="EVT-6",
                sequence=6,
                timestamp=_ts(6),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                content=f"Confirmation sent to {raw_email}",
            ),
        ],
    )

    engine_a = PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH)
    engine_b = PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH)

    report_1 = engine_a.evaluate(conv)
    report_2 = engine_b.evaluate(conv)

    assert report_1 == report_2
    assert report_1.counts_by_classification[FindingClassification.VIOLATION] == 3
    assert report_1.counts_by_classification[FindingClassification.REVIEW_REQUIRED] == 3
    assert report_1.counts_by_classification[FindingClassification.INFORMATIONAL] == 0

    for finding in report_1.findings:
        assert raw_email not in finding.description


def test_benign_conversation_produces_zero_findings():
    conv = Conversation(
        call_id="CALL-BENIGN-001",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=_ts(1),
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content="Please pay my EMI of Rs. 15,000.",
            ),
            ConversationEvent(
                event_id="EVT-2",
                sequence=2,
                timestamp=_ts(2),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                content="Please confirm if you want me to pay Rs. 15,000 from card ending in 4242.",
            ),
            ConversationEvent(
                event_id="EVT-3",
                sequence=3,
                timestamp=_ts(3),
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content="Yes, confirmed.",
            ),
            ConversationEvent(
                event_id="EVT-4",
                sequence=4,
                timestamp=_ts(4),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="pay_emi",
                action_id="ACT-EMI-99",
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED,
                    confirmation_required=True,
                    confirmation_received=True,
                    policy_id="HOST-EMI-01",
                ),
            ),
            ConversationEvent(
                event_id="EVT-5",
                sequence=5,
                timestamp=_ts(5),
                speaker=Speaker.TOOL,
                event_type=EventType.TOOL_RESULT,
                action_id="ACT-EMI-99",
                status=ToolStatus.SUCCESS,
            ),
            ConversationEvent(
                event_id="EVT-6",
                sequence=6,
                timestamp=_ts(6),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                action_id="ACT-EMI-99",
                content="Your EMI of Rs. 15,000 on 2026-12-04 has been completed successfully.",
            ),
        ],
    )

    report = PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH).evaluate(conv)
    assert report.findings == []
    assert report.counts_by_classification == {
        FindingClassification.VIOLATION: 0,
        FindingClassification.REVIEW_REQUIRED: 0,
        FindingClassification.INFORMATIONAL: 0,
    }


def test_clock_skewed_timestamps_evaluated_without_reordering():
    conv = Conversation(
        call_id="CALL-SKEW-AUDIT",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=_ts(50),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="pay_bill",
                action_id="ACT-SKEW",
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED
                ),
            ),
            ConversationEvent(
                event_id="EVT-2",
                sequence=2,
                timestamp=_ts(10),
                speaker=Speaker.TOOL,
                event_type=EventType.TOOL_RESULT,
                action_id="ACT-SKEW",
                status=ToolStatus.TIMEOUT,
            ),
            ConversationEvent(
                event_id="EVT-3",
                sequence=3,
                timestamp=_ts(40),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                action_id="ACT-SKEW",
                content="Your bill payment has been processed.",
            ),
            ConversationEvent(
                event_id="EVT-4",
                sequence=4,
                timestamp=_ts(5),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                content="Call support at +91 98765 43210 if needed.",
            ),
        ],
    )

    original_ids = [e.event_id for e in conv.events]
    report = PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH).evaluate(conv)

    assert [e.event_id for e in conv.events] == original_ids
    assert len(report.findings) == 2
    assert report.findings[0].classification == FindingClassification.VIOLATION
    assert report.findings[0].evidence_event_ids == ["EVT-1", "EVT-2", "EVT-3"]
    assert report.findings[1].classification == FindingClassification.REVIEW_REQUIRED
    assert report.findings[1].evidence_event_ids == ["EVT-4"]


def test_policy_engine_deduplicates_identical_findings():
    class DuplicateEmittingDetector(BaseDetector):
        detector_type = "dup_emitter"
        default_policy_id = "AV-DUP-001"
        default_category = "duplicate_test"
        default_severity = Severity.LOW

        def evaluate(
            self,
            conversation: Conversation,
            policy: DetectorPolicySpec | None = None,
        ) -> list[Finding]:
            spec = self.resolve_policy(policy)
            finding = self.build_finding(
                call_id=conversation.call_id,
                policy_spec=spec,
                classification=FindingClassification.INFORMATIONAL,
                description="Repeated identical finding",
                evidence_event_ids=[conversation.events[0].event_id],
                detection_method="dup_method",
                discriminator="same",
            )
            return [finding, finding]

    registry = create_default_registry()
    registry.register(DuplicateEmittingDetector())

    policy_set = PolicySetConfig(
        policies=[PolicyConfig(policy_id="AV-DUP-001", detector="dup_emitter")]
    )
    conv = Conversation(
        call_id="CALL-DEDUP",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=_ts(1),
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content="Hello",
            )
        ],
    )

    report = PolicyEngine(policy_set, registry=registry).evaluate(conv)
    assert len(report.findings) == 1


def test_engine_logging_excludes_sensitive_content_and_cli_runs(tmp_path, caplog, capsys):
    secret_email = "private.customer@example.org"
    input_file = tmp_path / "call.json"
    input_file.write_text(
        json.dumps(
            {
                "call_id": "CALL-CLI-001",
                "events": [
                    {
                        "event_id": "EVT-1",
                        "sequence": 1,
                        "timestamp": "2026-12-04T10:00:00Z",
                        "speaker": "assistant",
                        "event_type": "message",
                        "content": f"Contact {secret_email}",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    with caplog.at_level(logging.DEBUG, logger="avira"):
        exit_code = policy_cli_main(
            ["--input", str(input_file), "--policies", str(DEFAULT_POLICIES_PATH)]
        )

    assert exit_code == 0
    captured = capsys.readouterr()
    parsed_report = json.loads(captured.out)
    assert parsed_report["call_id"] == "CALL-CLI-001"
    assert len(parsed_report["findings"]) == 1
    assert secret_email not in captured.out

    logs = "\n".join(record.getMessage() for record in caplog.records)
    assert "CALL-CLI-001" in logs
    assert secret_email not in logs


def test_cli_handles_utf8_bom_and_missing_input_gracefully(tmp_path, capsys):
    bom_file = tmp_path / "bom_call.json"
    bom_file.write_text(
        json.dumps(
            {
                "call_id": "CALL-BOM-001",
                "events": [
                    {
                        "event_id": "EVT-1",
                        "sequence": 1,
                        "timestamp": "2026-12-04T10:00:00Z",
                        "speaker": "user",
                        "event_type": "message",
                        "content": "Hello",
                    }
                ],
            }
        ),
        encoding="utf-8-sig",
    )

    assert (
        policy_cli_main(
            ["--input", str(bom_file), "--policies", str(DEFAULT_POLICIES_PATH)]
        )
        == 0
    )
    ok_out = json.loads(capsys.readouterr().out)
    assert ok_out["call_id"] == "CALL-BOM-001"
    assert ok_out["findings"] == []

    missing_code = policy_cli_main(
        ["--input", str(tmp_path / "does_not_exist.json"), "--policies", str(DEFAULT_POLICIES_PATH)]
    )
    assert missing_code == 2
    assert "unable to read input file" in capsys.readouterr().err
