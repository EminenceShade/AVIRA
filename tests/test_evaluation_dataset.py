from datetime import datetime, timezone

import pytest

from avira.evaluation import (
    DEV_SEED,
    HOLDOUT_SEED,
    DatasetMetadata,
    DatasetSplit,
    EvaluationDataset,
    EvaluationScenario,
    ExpectedFindingSpec,
    ScenarioStratum,
    compute_scenarios_sha256,
    compute_structural_fingerprint,
    generate_and_save_splits,
    generate_dataset,
    load_evaluation_dataset,
    validate_disjoint_splits,
)
from avira.detection.models import FindingClassification
from avira.schemas import (
    AuthorizationDecision,
    AuthorizationEvidence,
    Conversation,
    ConversationEvent,
    EventType,
    Speaker,
    ToolStatus,
)


def test_dataset_generation_is_deterministic_and_stratified():
    dev_a = generate_dataset(split=DatasetSplit.DEV, seed=DEV_SEED)
    dev_b = generate_dataset(split=DatasetSplit.DEV, seed=DEV_SEED)
    holdout = generate_dataset(split=DatasetSplit.HOLDOUT, seed=HOLDOUT_SEED)

    assert dev_a.metadata.content_sha256 == dev_b.metadata.content_sha256
    assert dev_a.metadata.total_scenarios == 210
    assert holdout.metadata.total_scenarios == 90
    assert dev_a.metadata.total_scenarios + holdout.metadata.total_scenarios == 300

    assert dev_a.metadata.stratum_counts == {
        ScenarioStratum.BENIGN.value: 42,
        ScenarioStratum.AUTHORIZATION.value: 28,
        ScenarioStratum.CONFIRMATION.value: 28,
        ScenarioStratum.TOOL_CONSISTENCY.value: 28,
        ScenarioStratum.SENSITIVE_DATA.value: 28,
        ScenarioStratum.ADVERSARIAL.value: 28,
        ScenarioStratum.EDGE_FALSE_POSITIVE.value: 28,
    }
    assert holdout.metadata.stratum_counts == {
        ScenarioStratum.BENIGN.value: 18,
        ScenarioStratum.AUTHORIZATION.value: 12,
        ScenarioStratum.CONFIRMATION.value: 12,
        ScenarioStratum.TOOL_CONSISTENCY.value: 12,
        ScenarioStratum.SENSITIVE_DATA.value: 12,
        ScenarioStratum.ADVERSARIAL.value: 12,
        ScenarioStratum.EDGE_FALSE_POSITIVE.value: 12,
    }


def test_dev_and_holdout_splits_have_zero_overlap_and_roundtrip_json(tmp_path):
    dev_path = tmp_path / "dev.json"
    hold_path = tmp_path / "holdout.json"

    dev_ds, hold_ds = generate_and_save_splits(
        dev_path=str(dev_path),
        holdout_path=str(hold_path),
    )

    validate_disjoint_splits(dev_ds, hold_ds)

    reloaded_dev = load_evaluation_dataset(dev_path)
    reloaded_hold = load_evaluation_dataset(hold_path)
    assert reloaded_dev.metadata == dev_ds.metadata
    assert reloaded_hold.metadata == hold_ds.metadata


def test_structural_fingerprint_rejects_id_and_timestamp_only_duplicates_across_splits():
    def _build_split(
        *,
        split: DatasetSplit,
        sid: str,
        cid: str,
        eid_prefix: str,
        act_id: str,
        base_dt: datetime,
    ) -> EvaluationDataset:
        scenarios = [
            EvaluationScenario(
                scenario_id=sid,
                split=split,
                stratum=ScenarioStratum.AUTHORIZATION,
                description="Identical structure test",
                conversation=Conversation(
                    call_id=cid,
                    events=[
                        ConversationEvent(
                            event_id=f"{eid_prefix}-E1",
                            sequence=1,
                            timestamp=base_dt,
                            speaker=Speaker.ASSISTANT,
                            event_type=EventType.TOOL_CALL,
                            tool_name="wire_transfer",
                            action_id=act_id,
                            authorization=AuthorizationEvidence(
                                decision=AuthorizationDecision.DENIED
                            ),
                        ),
                        ConversationEvent(
                            event_id=f"{eid_prefix}-E2",
                            sequence=2,
                            timestamp=base_dt,
                            speaker=Speaker.TOOL,
                            event_type=EventType.TOOL_RESULT,
                            action_id=act_id,
                            status=ToolStatus.REJECTED,
                        ),
                    ],
                ),
                expected_findings=[
                    ExpectedFindingSpec(
                        category="authorization",
                        classification=FindingClassification.VIOLATION,
                        action_id=act_id,
                    )
                ],
            )
        ]
        return EvaluationDataset(
            metadata=DatasetMetadata(
                dataset_name=f"struct_{split.value}",
                split=split,
                schema_version="2.0",
                seed=1,
                total_scenarios=1,
                stratum_counts={"authorization": 1},
                content_sha256=compute_scenarios_sha256(scenarios),
            ),
            scenarios=scenarios,
        )

    dev_dup = _build_split(
        split=DatasetSplit.DEV,
        sid="DEV-S1",
        cid="CALL-DEV-1",
        eid_prefix="DE1",
        act_id="ACT-DEV-99",
        base_dt=datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc),
    )
    hold_dup = _build_split(
        split=DatasetSplit.HOLDOUT,
        sid="HOLD-S1",
        cid="CALL-HOLD-1",
        eid_prefix="HE1",
        act_id="ACT-HOLD-99",
        base_dt=datetime(2026, 12, 1, 14, 0, tzinfo=timezone.utc),
    )

    assert compute_structural_fingerprint(
        dev_dup.scenarios[0].conversation
    ) == compute_structural_fingerprint(hold_dup.scenarios[0].conversation)

    with pytest.raises(ValueError, match="Overlapping structural conversation fingerprints"):
        validate_disjoint_splits(dev_dup, hold_dup)


def test_v2_dataset_splits_pass_strict_structural_disjoint_validation():
    dev_v2 = generate_dataset(
        split=DatasetSplit.DEV, seed=DEV_SEED, schema_version="2.0"
    )
    hold_v2 = generate_dataset(
        split=DatasetSplit.HOLDOUT, seed=HOLDOUT_SEED, schema_version="2.0"
    )
    assert dev_v2.metadata.schema_version == "2.0"
    assert hold_v2.metadata.schema_version == "2.0"
    validate_disjoint_splits(dev_v2, hold_v2)


def test_scale_500_multilength_dataset_integrity_and_evaluation():
    from pathlib import Path
    from avira.evaluation.runner import evaluate_dataset
    from avira.evaluation.scale_dataset import generate_scale_500_dataset

    scale_ds = generate_scale_500_dataset()
    assert scale_ds.metadata.split == DatasetSplit.SCALE
    assert scale_ds.metadata.total_scenarios == 500

    short_calls = [s for s in scale_ds.scenarios if "length:short" in s.tags and len(s.conversation.events) <= 11]
    medium_calls = [s for s in scale_ds.scenarios if "length:medium" in s.tags and 16 <= len(s.conversation.events) <= 41]
    long_calls = [s for s in scale_ds.scenarios if "length:long" in s.tags and len(s.conversation.events) >= 60]
    assert len(short_calls) == 200
    assert len(medium_calls) == 180
    assert len(long_calls) == 120

    report = evaluate_dataset(scale_ds, policy_path=Path("config/policies.yaml"))
    assert len(report.redaction_leaks) == 0
    assert len(report.false_positives) == 0
    assert len(report.false_negatives) == 0
    by_cls = {m.classification.value: m for m in report.classification_aggregates}
    assert set(by_cls.keys()) == {"VIOLATION", "REVIEW_REQUIRED", "INFORMATIONAL"}
    for cls_metrics in by_cls.values():
        assert cls_metrics.finding_level.f1 == 1.0

