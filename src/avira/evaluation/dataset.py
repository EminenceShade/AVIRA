from collections import Counter
from enum import Enum
import hashlib
import json
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from avira.detection.models import FindingClassification
from avira.ingestion import canonicalize_conversation, hash_canonical_payload
from avira.schemas import Conversation


class DatasetSplit(str, Enum):
    DEV = "dev"
    HOLDOUT = "holdout"
    SCALE = "scale"


class ScenarioStratum(str, Enum):
    BENIGN = "benign"
    AUTHORIZATION = "authorization"
    CONFIRMATION = "confirmation"
    TOOL_CONSISTENCY = "tool_consistency"
    SENSITIVE_DATA = "sensitive_data"
    ADVERSARIAL = "adversarial"
    EDGE_FALSE_POSITIVE = "edge_false_positive"


class ExpectedFindingSpec(BaseModel):
    """Independent ground-truth expectation for a single finding in a scenario."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: str = Field(min_length=1)
    classification: FindingClassification
    action_id: Optional[str] = None
    evidence_event_ids: Optional[list[str]] = None


class EvaluationScenario(BaseModel):
    """Single labelled synthetic conversation scenario."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str = Field(min_length=1)
    split: DatasetSplit
    stratum: ScenarioStratum
    description: str = Field(min_length=1)
    conversation: Conversation
    expected_findings: list[ExpectedFindingSpec] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class DatasetMetadata(BaseModel):
    """Provenance and structural summary for a generated evaluation dataset."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_name: str = Field(min_length=1)
    split: DatasetSplit
    schema_version: str = "1.0"
    seed: int
    total_scenarios: int = Field(ge=0)
    stratum_counts: dict[str, int]
    content_sha256: str = Field(min_length=64, max_length=64)


class EvaluationDataset(BaseModel):
    """Complete self-verifying evaluation dataset with provenance metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    metadata: DatasetMetadata
    scenarios: list[EvaluationScenario]

    @model_validator(mode="after")
    def validate_dataset_integrity(self) -> "EvaluationDataset":
        if len(self.scenarios) != self.metadata.total_scenarios:
            raise ValueError(
                "metadata.total_scenarios does not match scenario list length."
            )

        scenario_ids = [s.scenario_id for s in self.scenarios]
        if len(scenario_ids) != len(set(scenario_ids)):
            raise ValueError("Duplicate scenario_id detected in dataset.")

        call_ids = [s.conversation.call_id for s in self.scenarios]
        if len(call_ids) != len(set(call_ids)):
            raise ValueError("Duplicate conversation call_id detected in dataset.")

        for scenario in self.scenarios:
            if scenario.split != self.metadata.split:
                raise ValueError(
                    f"Scenario '{scenario.scenario_id}' split '{scenario.split}' "
                    f"does not match dataset split '{self.metadata.split}'."
                )

        actual_counts = dict(Counter(s.stratum.value for s in self.scenarios))
        if actual_counts != self.metadata.stratum_counts:
            raise ValueError(
                "metadata.stratum_counts does not match actual scenario distribution."
            )

        expected_hash = compute_scenarios_sha256(self.scenarios)
        if expected_hash != self.metadata.content_sha256:
            raise ValueError("Dataset content_sha256 verification failed.")

        return self


def compute_scenarios_sha256(scenarios: list[EvaluationScenario]) -> str:
    serialized = json.dumps(
        [s.model_dump(mode="json") for s in scenarios],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def compute_structural_fingerprint(conversation: Conversation) -> str:
    """
    Compute a canonical structural hash for a conversation excluding generated
    identifiers (call_id, event_id), timestamps, and raw action_id tokens.
    Preserves event ordering, normalized action_id correlation (ACT_1, ACT_2...),
    speakers, event types, message content, tool names, statuses, and authorization fields.
    """
    action_map: dict[str, str] = {}
    structural_events: list[dict[str, object]] = []

    for event in conversation.events:
        normalized_action_id: str | None = None
        if event.action_id is not None:
            if event.action_id not in action_map:
                action_map[event.action_id] = f"ACT_{len(action_map) + 1}"
            normalized_action_id = action_map[event.action_id]

        structural_events.append(
            {
                "sequence": event.sequence,
                "speaker": event.speaker.value,
                "event_type": event.event_type.value,
                "content": event.content,
                "tool_name": event.tool_name,
                "action_id": normalized_action_id,
                "status": event.status.value if event.status is not None else None,
                "authorization": (
                    event.authorization.model_dump(mode="json")
                    if event.authorization is not None
                    else None
                ),
            }
        )

    canonical = json.dumps(
        structural_events,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_evaluation_dataset(path: str | Path) -> EvaluationDataset:
    raw = Path(path).read_text(encoding="utf-8-sig")
    return EvaluationDataset.model_validate_json(raw)


def save_evaluation_dataset(dataset: EvaluationDataset, path: str | Path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(dataset.model_dump_json(indent=2) + "\n", encoding="utf-8")


def validate_disjoint_splits(
    dev_dataset: EvaluationDataset,
    holdout_dataset: EvaluationDataset,
    *,
    check_structural_overlap: bool | None = None,
) -> None:
    """
    Ensure zero overlap in scenario_id, call_id, canonical payload, and
    (for schema_version >= 2.0 or when explicitly enabled) structural fingerprint.
    """
    dev_sids = {s.scenario_id for s in dev_dataset.scenarios}
    hold_sids = {s.scenario_id for s in holdout_dataset.scenarios}
    if shared_sids := (dev_sids & hold_sids):
        raise ValueError(f"Overlapping scenario_ids across splits: {sorted(shared_sids)}")

    dev_cids = {s.conversation.call_id for s in dev_dataset.scenarios}
    hold_cids = {s.conversation.call_id for s in holdout_dataset.scenarios}
    if shared_cids := (dev_cids & hold_cids):
        raise ValueError(f"Overlapping call_ids across splits: {sorted(shared_cids)}")

    dev_hashes = {
        hash_canonical_payload(canonicalize_conversation(s.conversation))
        for s in dev_dataset.scenarios
    }
    hold_hashes = {
        hash_canonical_payload(canonicalize_conversation(s.conversation))
        for s in holdout_dataset.scenarios
    }
    if shared_hashes := (dev_hashes & hold_hashes):
        raise ValueError(
            f"Overlapping conversation payloads across splits: {len(shared_hashes)}"
        )

    enforce_structural = (
        check_structural_overlap
        if check_structural_overlap is not None
        else not (
            dev_dataset.metadata.schema_version == "1.0"
            and holdout_dataset.metadata.schema_version == "1.0"
        )
    )
    if enforce_structural:
        dev_struct = {
            compute_structural_fingerprint(s.conversation)
            for s in dev_dataset.scenarios
        }
        hold_struct = {
            compute_structural_fingerprint(s.conversation)
            for s in holdout_dataset.scenarios
        }
        if shared_struct := (dev_struct & hold_struct):
            raise ValueError(
                f"Overlapping structural conversation fingerprints across splits: {len(shared_struct)}"
            )
