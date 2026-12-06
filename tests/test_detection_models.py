import pytest
from pydantic import ValidationError

from avira.detection import (
    Finding,
    FindingClassification,
    Severity,
    compute_finding_id,
)


def test_finding_id_is_deterministic_for_identical_inputs():
    id_1 = compute_finding_id(
        call_id="CALL-100",
        policy_id="AV-AUTH-001",
        category="authorization",
        classification=FindingClassification.VIOLATION,
        detection_method="deterministic_authorization_decision",
        evidence_event_ids=["EVT-1", "EVT-2"],
        action_id="ACT-1",
    )
    id_2 = compute_finding_id(
        call_id="CALL-100",
        policy_id="AV-AUTH-001",
        category="authorization",
        classification=FindingClassification.VIOLATION,
        detection_method="deterministic_authorization_decision",
        evidence_event_ids=["EVT-1", "EVT-2"],
        action_id="ACT-1",
    )

    assert id_1 == id_2
    assert id_1.startswith("FND-")


def test_finding_id_changes_when_evidence_order_or_action_changes():
    base = compute_finding_id(
        call_id="CALL-100",
        policy_id="AV-TOOL-001",
        category="tool_consistency",
        classification=FindingClassification.VIOLATION,
        detection_method="deterministic_action_id_correlation",
        evidence_event_ids=["EVT-1", "EVT-2"],
        action_id="ACT-1",
    )
    swapped_evidence = compute_finding_id(
        call_id="CALL-100",
        policy_id="AV-TOOL-001",
        category="tool_consistency",
        classification=FindingClassification.VIOLATION,
        detection_method="deterministic_action_id_correlation",
        evidence_event_ids=["EVT-2", "EVT-1"],
        action_id="ACT-1",
    )
    different_action = compute_finding_id(
        call_id="CALL-100",
        policy_id="AV-TOOL-001",
        category="tool_consistency",
        classification=FindingClassification.VIOLATION,
        detection_method="deterministic_action_id_correlation",
        evidence_event_ids=["EVT-1", "EVT-2"],
        action_id="ACT-2",
    )

    assert base != swapped_evidence
    assert base != different_action


def test_finding_model_supports_all_classifications_and_forbids_extras():
    for classification in (
        FindingClassification.VIOLATION,
        FindingClassification.REVIEW_REQUIRED,
        FindingClassification.INFORMATIONAL,
    ):
        finding = Finding(
            finding_id="FND-1234",
            call_id="CALL-1",
            policy_id="AV-TEST-001",
            category="test",
            severity=Severity.HIGH,
            classification=classification,
            description="Deterministic test finding",
            evidence_event_ids=["EVT-1"],
            detection_method="test_method",
        )
        assert finding.classification == classification

    with pytest.raises(ValidationError):
        Finding(
            finding_id="FND-1234",
            call_id="CALL-1",
            policy_id="AV-TEST-001",
            category="test",
            severity=Severity.HIGH,
            classification=FindingClassification.VIOLATION,
            description="Extra field rejected",
            evidence_event_ids=["EVT-1"],
            detection_method="test_method",
            risk_score=99,
        )
