import logging
from pathlib import Path

from avira.detection.models import (
    CLASSIFICATION_ORDER,
    SEVERITY_ORDER,
    AuditReport,
    Finding,
    FindingClassification,
    Severity,
)
from avira.detection.registry import DetectorRegistry, create_default_registry
from avira.policy.loader import PolicySetConfig, load_policy_config
from avira.schemas import Conversation

logger = logging.getLogger("avira.policy.engine")


class PolicyEngine:
    """
    Central deterministic auditing engine that evaluates a Conversation
    against configured policies and registered detectors.
    """

    def __init__(
        self,
        policy_set: PolicySetConfig,
        registry: DetectorRegistry | None = None,
    ) -> None:
        self._policy_set = policy_set
        self._registry = (
            registry if registry is not None else create_default_registry()
        )
        # Validate detector bindings eagerly so misconfigured policies fail fast.
        for policy in self._policy_set.policies:
            self._registry.get(policy.detector)

    @property
    def policy_set(self) -> PolicySetConfig:
        return self._policy_set

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        registry: DetectorRegistry | None = None,
    ) -> "PolicyEngine":
        policy_set = load_policy_config(path)
        return cls(policy_set=policy_set, registry=registry)

    def evaluate(self, conversation: Conversation) -> AuditReport:
        event_positions = {
            event.event_id: idx for idx, event in enumerate(conversation.events)
        }
        evaluated_policies: list[str] = []
        disabled_policies: list[str] = []
        raw_findings: list[Finding] = []

        for policy in self._policy_set.policies:
            if not policy.enabled:
                disabled_policies.append(policy.policy_id)
                continue

            detector = self._registry.get(policy.detector)
            spec = policy.to_detector_spec(
                default_category=detector.default_category
            )
            evaluated_policies.append(policy.policy_id)
            raw_findings.extend(detector.evaluate(conversation, policy=spec))

        deduplicated = _deduplicate_findings(raw_findings)
        ordered_findings = sorted(
            deduplicated,
            key=lambda finding: _finding_sort_key(finding, event_positions),
        )

        counts_by_classification = {
            classification: 0 for classification in FindingClassification
        }
        counts_by_severity = {severity: 0 for severity in Severity}
        for finding in ordered_findings:
            counts_by_classification[finding.classification] += 1
            counts_by_severity[finding.severity] += 1

        logger.info(
            "Audited conversation call_id=%s evaluated_policies=%d findings=%d violations=%d review_required=%d",
            conversation.call_id,
            len(evaluated_policies),
            len(ordered_findings),
            counts_by_classification[FindingClassification.VIOLATION],
            counts_by_classification[FindingClassification.REVIEW_REQUIRED],
        )

        return AuditReport(
            call_id=conversation.call_id,
            findings=ordered_findings,
            evaluated_policies=evaluated_policies,
            disabled_policies=disabled_policies,
            counts_by_classification=counts_by_classification,
            counts_by_severity=counts_by_severity,
        )


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    seen_ids: set[str] = set()
    unique: list[Finding] = []
    for finding in findings:
        if finding.finding_id in seen_ids:
            continue
        seen_ids.add(finding.finding_id)
        unique.append(finding)
    return unique


def _finding_sort_key(
    finding: Finding, event_positions: dict[str, int]
) -> tuple[int, int, int, str, str, str, str]:
    fallback_pos = len(event_positions)
    first_event_pos = min(
        (event_positions.get(event_id, fallback_pos) for event_id in finding.evidence_event_ids),
        default=fallback_pos,
    )
    return (
        first_event_pos,
        CLASSIFICATION_ORDER[finding.classification],
        SEVERITY_ORDER[finding.severity],
        finding.policy_id,
        finding.category,
        finding.action_id or "",
        finding.finding_id,
    )
