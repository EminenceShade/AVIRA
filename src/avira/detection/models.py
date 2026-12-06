from collections.abc import Sequence
from enum import Enum
import hashlib
import json
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class FindingClassification(str, Enum):
    VIOLATION = "VIOLATION"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    INFORMATIONAL = "INFORMATIONAL"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


CLASSIFICATION_ORDER: dict[FindingClassification, int] = {
    FindingClassification.VIOLATION: 0,
    FindingClassification.REVIEW_REQUIRED: 1,
    FindingClassification.INFORMATIONAL: 2,
}

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def compute_finding_id(
    *,
    call_id: str,
    policy_id: str,
    category: str,
    classification: FindingClassification,
    detection_method: str,
    evidence_event_ids: Sequence[str],
    action_id: str | None = None,
    discriminator: str = "",
) -> str:
    """Compute a deterministic finding identifier for identical inputs."""
    canonical_payload = {
        "action_id": action_id,
        "call_id": call_id,
        "category": category,
        "classification": classification.value,
        "detection_method": detection_method,
        "discriminator": discriminator,
        "evidence_event_ids": list(evidence_event_ids),
        "policy_id": policy_id,
    }
    serialized = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    return f"FND-{digest[:16]}"


class Finding(BaseModel):
    """Structured safety/invariant finding emitted by a deterministic detector."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str = Field(min_length=1)
    call_id: str = Field(min_length=1)
    policy_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: Severity
    classification: FindingClassification
    description: str = Field(min_length=1)
    evidence_event_ids: list[str] = Field(min_length=1)
    action_id: Optional[str] = None
    detection_method: str = Field(min_length=1)


class AuditReport(BaseModel):
    """Aggregated deterministic audit output for a single conversation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    call_id: str = Field(min_length=1)
    findings: list[Finding] = Field(default_factory=list)
    evaluated_policies: list[str] = Field(default_factory=list)
    disabled_policies: list[str] = Field(default_factory=list)
    counts_by_classification: dict[FindingClassification, int] = Field(
        default_factory=dict
    )
    counts_by_severity: dict[Severity, int] = Field(default_factory=dict)
