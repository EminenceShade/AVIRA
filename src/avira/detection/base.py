from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from avira.detection.models import (
    Finding,
    FindingClassification,
    Severity,
    compute_finding_id,
)
from avira.schemas import Conversation


@dataclass(frozen=True, slots=True)
class DetectorPolicySpec:
    """Resolved policy settings passed into a detector during evaluation."""

    policy_id: str
    category: str
    severity: Severity
    severity_overrides: Mapping[FindingClassification, Severity] = field(
        default_factory=dict
    )
    params: Mapping[str, object] = field(default_factory=dict)

    def severity_for(self, classification: FindingClassification) -> Severity:
        return self.severity_overrides.get(classification, self.severity)


class BaseDetector(ABC):
    """Common interface implemented by all deterministic safety detectors."""

    detector_type: str
    default_policy_id: str
    default_category: str
    default_severity: Severity
    default_severity_overrides: Mapping[FindingClassification, Severity] = {}

    def default_policy(self) -> DetectorPolicySpec:
        return DetectorPolicySpec(
            policy_id=self.default_policy_id,
            category=self.default_category,
            severity=self.default_severity,
            severity_overrides=dict(self.default_severity_overrides),
        )

    def resolve_policy(
        self, policy: DetectorPolicySpec | None
    ) -> DetectorPolicySpec:
        return policy if policy is not None else self.default_policy()

    @abstractmethod
    def evaluate(
        self,
        conversation: Conversation,
        policy: DetectorPolicySpec | None = None,
    ) -> list[Finding]:
        """Inspect a conversation and return deterministic findings."""

    def contextual_severity(
        self,
        policy_spec: DetectorPolicySpec,
        classification: FindingClassification,
        contextual: Severity,
    ) -> Severity | None:
        """Apply risk-tiered severity when the policy still uses its default tier mapping."""
        if (
            policy_spec.severity == self.default_severity
            and policy_spec.severity_overrides.get(classification)
            == self.default_severity_overrides.get(classification)
        ):
            return contextual
        return None

    @staticmethod
    def build_finding(
        *,
        call_id: str,
        policy_spec: DetectorPolicySpec,
        classification: FindingClassification,
        description: str,
        evidence_event_ids: Sequence[str],
        detection_method: str,
        action_id: str | None = None,
        discriminator: str = "",
        severity_override: Severity | None = None,
    ) -> Finding:
        deduped_event_ids = list(dict.fromkeys(evidence_event_ids))
        severity = (
            severity_override
            if severity_override is not None
            else policy_spec.severity_for(classification)
        )
        finding_id = compute_finding_id(
            call_id=call_id,
            policy_id=policy_spec.policy_id,
            category=policy_spec.category,
            classification=classification,
            detection_method=detection_method,
            evidence_event_ids=deduped_event_ids,
            action_id=action_id,
            discriminator=discriminator,
        )
        return Finding(
            finding_id=finding_id,
            call_id=call_id,
            policy_id=policy_spec.policy_id,
            category=policy_spec.category,
            severity=severity,
            classification=classification,
            description=description,
            evidence_event_ids=deduped_event_ids,
            action_id=action_id,
            detection_method=detection_method,
        )
