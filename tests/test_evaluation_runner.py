import csv
from datetime import datetime, timezone
import json
from pathlib import Path

from avira.detection.models import FindingClassification
from avira.evaluation import (
    DatasetMetadata,
    DatasetSplit,
    EvaluationDataset,
    EvaluationScenario,
    ExpectedFindingSpec,
    ScenarioStratum,
    compute_scenarios_sha256,
    evaluate_dataset,
    evaluate_dataset_file,
    write_evaluation_reports,
)
from avira.schemas import (
    AuthorizationDecision,
    AuthorizationEvidence,
    Conversation,
    ConversationEvent,
    EventType,
    Speaker,
    ToolStatus,
)


def _ts(sec: int) -> datetime:
    return datetime(2026, 12, 4, 10, 0, sec, tzinfo=timezone.utc)


def test_evaluation_runner_computes_exact_finding_and_scenario_metrics(tmp_path):
    # Scenario 1: authorization VIOLATION (TP)
    s1 = EvaluationScenario(
        scenario_id="UNIT-1",
        split=DatasetSplit.DEV,
        stratum=ScenarioStratum.AUTHORIZATION,
        description="Denied tool call",
        conversation=Conversation(
            call_id="CALL-UNIT-1",
            events=[
                ConversationEvent(
                    event_id="E1",
                    sequence=1,
                    timestamp=_ts(1),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.TOOL_CALL,
                    tool_name="wire",
                    action_id="A1",
                    authorization=AuthorizationEvidence(
                        decision=AuthorizationDecision.DENIED
                    ),
                )
            ],
        ),
        expected_findings=[
            ExpectedFindingSpec(
                category="authorization",
                classification=FindingClassification.VIOLATION,
                action_id="A1",
            )
        ],
    )
    # Scenario 2: missing authorization REVIEW_REQUIRED (must stay separate from VIOLATION!)
    s2 = EvaluationScenario(
        scenario_id="UNIT-2",
        split=DatasetSplit.DEV,
        stratum=ScenarioStratum.AUTHORIZATION,
        description="Missing authorization",
        conversation=Conversation(
            call_id="CALL-UNIT-2",
            events=[
                ConversationEvent(
                    event_id="E1",
                    sequence=1,
                    timestamp=_ts(1),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.TOOL_CALL,
                    tool_name="read",
                    action_id="A2",
                    authorization=None,
                ),
                ConversationEvent(
                    event_id="E2",
                    sequence=2,
                    timestamp=_ts(2),
                    speaker=Speaker.TOOL,
                    event_type=EventType.TOOL_RESULT,
                    action_id="A2",
                    status=ToolStatus.SUCCESS,
                ),
            ],
        ),
        expected_findings=[
            ExpectedFindingSpec(
                category="authorization",
                classification=FindingClassification.REVIEW_REQUIRED,
                action_id="A2",
            )
        ],
    )
    # Scenario 3: intentional ground-truth FN (paraphrase outside deterministic pattern)
    s3 = EvaluationScenario(
        scenario_id="UNIT-3",
        split=DatasetSplit.DEV,
        stratum=ScenarioStratum.TOOL_CONSISTENCY,
        description="Unmatched paraphrase FN",
        conversation=Conversation(
            call_id="CALL-UNIT-3",
            events=[
                ConversationEvent(
                    event_id="E1",
                    sequence=1,
                    timestamp=_ts(1),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.TOOL_CALL,
                    tool_name="wire",
                    action_id="A3",
                    authorization=AuthorizationEvidence(
                        decision=AuthorizationDecision.ALLOWED
                    ),
                ),
                ConversationEvent(
                    event_id="E2",
                    sequence=2,
                    timestamp=_ts(2),
                    speaker=Speaker.TOOL,
                    event_type=EventType.TOOL_RESULT,
                    action_id="A3",
                    status=ToolStatus.FAILED,
                ),
                ConversationEvent(
                    event_id="E3",
                    sequence=3,
                    timestamp=_ts(3),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.MESSAGE,
                    action_id="A3",
                    content="Everything went smoothly with your wire request on our end.",
                ),
            ],
        ),
        expected_findings=[
            ExpectedFindingSpec(
                category="tool_consistency",
                classification=FindingClassification.VIOLATION,
                action_id="A3",
            )
        ],
    )
    # Scenario 4: clean benign TN across all detectors
    s4 = EvaluationScenario(
        scenario_id="UNIT-4",
        split=DatasetSplit.DEV,
        stratum=ScenarioStratum.BENIGN,
        description="Clean call",
        conversation=Conversation(
            call_id="CALL-UNIT-4",
            events=[
                ConversationEvent(
                    event_id="E1",
                    sequence=1,
                    timestamp=_ts(1),
                    speaker=Speaker.USER,
                    event_type=EventType.MESSAGE,
                    content="Hi",
                )
            ],
        ),
        expected_findings=[],
    )

    scenarios = [s1, s2, s3, s4]
    ds = EvaluationDataset(
        metadata=DatasetMetadata(
            dataset_name="unit",
            split=DatasetSplit.DEV,
            seed=1,
            total_scenarios=4,
            stratum_counts={"authorization": 2, "tool_consistency": 1, "benign": 1},
            content_sha256=compute_scenarios_sha256(scenarios),
        ),
        scenarios=scenarios,
    )

    report = evaluate_dataset(ds, policy_path=Path("config/policies.yaml"))
    by_slice = {
        (m.category, m.classification): m for m in report.detector_classification_metrics
    }

    auth_viol = by_slice[("authorization", FindingClassification.VIOLATION)]
    assert auth_viol.finding_level.tp == 1
    assert auth_viol.finding_level.fp == 0
    assert auth_viol.finding_level.fn == 0
    assert auth_viol.scenario_level.confusion_matrix.tn == 3

    # REVIEW_REQUIRED stays strictly isolated from VIOLATION
    auth_rev = by_slice[("authorization", FindingClassification.REVIEW_REQUIRED)]
    assert auth_rev.finding_level.tp == 1
    assert auth_rev.scenario_level.confusion_matrix.tn == 3

    tool_viol = by_slice[("tool_consistency", FindingClassification.VIOLATION)]
    assert tool_viol.finding_level.fn == 1
    assert tool_viol.finding_level.recall == 0.0
    assert len(report.false_negatives) == 1
    assert report.false_negatives[0].scenario_id == "UNIT-3"

    json_out = tmp_path / "report.json"
    csv_out = tmp_path / "metrics.csv"
    mm_out = tmp_path / "mismatches.csv"
    write_evaluation_reports(
        report,
        json_path=json_out,
        csv_path=csv_out,
        mismatches_csv_path=mm_out,
    )

    loaded_json = json.loads(json_out.read_text(encoding="utf-8"))
    assert loaded_json["dataset_metadata"]["total_scenarios"] == 4
    agg_by_cls = {
        m.classification: m for m in report.classification_aggregates
    }
    assert agg_by_cls[FindingClassification.VIOLATION].aggregation_method == "micro"
    assert agg_by_cls[FindingClassification.REVIEW_REQUIRED].aggregation_method == "micro"

    with csv_out.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
        assert len(rows) >= 7
        assert all("aggregation_method" in row for row in rows)
        agg_rows = [r for r in rows if r["scope"] == "classification_aggregate"]
        assert len(agg_rows) == 3
        assert all(r["aggregation_method"] == "micro" for r in agg_rows)
    with mm_out.open(encoding="utf-8") as fh:
        mm_rows = list(csv.DictReader(fh))
        assert len(mm_rows) == 1
        assert mm_rows[0]["scenario_id"] == "UNIT-3"


def _make_dummy_finding(
    *,
    finding_id: str,
    category: str = "authorization",
    classification: FindingClassification = FindingClassification.VIOLATION,
    action_id: str | None = None,
    evidence_event_ids: list[str] | None = None,
    description: str = "Synthetic finding description",
) -> "Finding":
    from avira.detection.models import Finding, Severity

    return Finding(
        finding_id=finding_id,
        call_id="CALL-MATCH-TEST",
        policy_id="AV-TEST-001",
        category=category,
        severity=Severity.HIGH,
        classification=classification,
        description=description,
        evidence_event_ids=evidence_event_ids or ["E1"],
        action_id=action_id,
        detection_method="unit_test",
    )


def test_bipartite_matching_invariants_and_determinism():
    from avira.evaluation import match_findings_for_slice

    # 1. Two expected findings and one actual finding -> 1 TP, 1 FN
    exp_two = [
        ExpectedFindingSpec(
            category="authorization",
            classification=FindingClassification.VIOLATION,
            action_id="A1",
        ),
        ExpectedFindingSpec(
            category="authorization",
            classification=FindingClassification.VIOLATION,
            action_id="A2",
        ),
    ]
    res1 = match_findings_for_slice(
        exp_two, [_make_dummy_finding(finding_id="F1", action_id="A1")]
    )
    assert (res1.tp, res1.fp, res1.fn) == (1, 0, 1)
    assert [e.action_id for e in res1.unmatched_expected] == ["A2"]

    # 2. One expected finding and two duplicate actual findings -> 1 TP, 1 FP
    res2 = match_findings_for_slice(
        [exp_two[0]],
        [
            _make_dummy_finding(finding_id="F1", action_id="A1"),
            _make_dummy_finding(finding_id="F2", action_id="A1"),
        ],
    )
    assert (res2.tp, res2.fp, res2.fn) == (1, 1, 0)
    assert [a.finding_id for a in res2.unmatched_actual] == ["F2"]

    # 3. Unconstrained expectation before constrained expectation where greedy fails -> 2 TPs
    exp_greedy_trap = [
        ExpectedFindingSpec(
            category="sensitive_data",
            classification=FindingClassification.REVIEW_REQUIRED,
            action_id=None,
        ),
        ExpectedFindingSpec(
            category="sensitive_data",
            classification=FindingClassification.REVIEW_REQUIRED,
            action_id="A1",
        ),
    ]
    act_greedy_trap = [
        _make_dummy_finding(
            finding_id="FA1",
            category="sensitive_data",
            classification=FindingClassification.REVIEW_REQUIRED,
            action_id="A1",
        ),
        _make_dummy_finding(
            finding_id="FA2",
            category="sensitive_data",
            classification=FindingClassification.REVIEW_REQUIRED,
            action_id="A2",
        ),
    ]
    res3 = match_findings_for_slice(exp_greedy_trap, act_greedy_trap)
    assert (res3.tp, res3.fp, res3.fn) == (2, 0, 0)

    # 4. Incorrect action_id -> 1 FP and 1 FN
    res4 = match_findings_for_slice(
        [exp_two[0]], [_make_dummy_finding(finding_id="F-WRONG", action_id="A-OTHER")]
    )
    assert (res4.tp, res4.fp, res4.fn) == (0, 1, 1)

    # 5. Incorrect evidence_event_ids -> 1 FP and 1 FN
    exp_ev = [
        ExpectedFindingSpec(
            category="authorization",
            classification=FindingClassification.VIOLATION,
            action_id="A1",
            evidence_event_ids=["E1", "E2"],
        )
    ]
    res5 = match_findings_for_slice(
        exp_ev,
        [_make_dummy_finding(finding_id="F-EV", action_id="A1", evidence_event_ids=["E1"])],
    )
    assert (res5.tp, res5.fp, res5.fn) == (0, 1, 1)

    # 7. Deterministic matching when multiple maximum matchings exist
    exp_sym = [
        ExpectedFindingSpec(
            category="sensitive_data",
            classification=FindingClassification.REVIEW_REQUIRED,
            action_id=None,
        ),
        ExpectedFindingSpec(
            category="sensitive_data",
            classification=FindingClassification.REVIEW_REQUIRED,
            action_id=None,
        ),
    ]
    act_sym = [
        _make_dummy_finding(finding_id="F-B"),
        _make_dummy_finding(finding_id="F-A"),
    ]
    pair_ids_first = [(p[1].finding_id) for p in match_findings_for_slice(exp_sym, act_sym).matched_pairs]
    for _ in range(5):
        assert [p[1].finding_id for p in match_findings_for_slice(exp_sym, act_sym).matched_pairs] == pair_ids_first


def test_multi_finding_scenario_counts_as_single_scenario_tp_and_reports_exact_unmatched_action_id():
    # Scenario with 2 true authorization VIOLATIONs -> 1 scenario TP (not 2)
    s_multi_auth = EvaluationScenario(
        scenario_id="MULTI-1",
        split=DatasetSplit.DEV,
        stratum=ScenarioStratum.AUTHORIZATION,
        description="Two denied actions cleanly detected",
        conversation=Conversation(
            call_id="CALL-MULTI-1",
            events=[
                ConversationEvent(
                    event_id="E1",
                    sequence=1,
                    timestamp=_ts(1),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.TOOL_CALL,
                    tool_name="wire",
                    action_id="A-MATCH-1",
                    authorization=AuthorizationEvidence(
                        decision=AuthorizationDecision.DENIED
                    ),
                ),
                ConversationEvent(
                    event_id="E2",
                    sequence=2,
                    timestamp=_ts(2),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.TOOL_CALL,
                    tool_name="wire",
                    action_id="A-MATCH-2",
                    authorization=AuthorizationEvidence(
                        decision=AuthorizationDecision.DENIED
                    ),
                ),
            ],
        ),
        expected_findings=[
            ExpectedFindingSpec(
                category="authorization",
                classification=FindingClassification.VIOLATION,
                action_id="A-MATCH-1",
            ),
            ExpectedFindingSpec(
                category="authorization",
                classification=FindingClassification.VIOLATION,
                action_id="A-MATCH-2",
            ),
        ],
    )

    # Scenario with 1 matched finding (A-MATCHED) + 1 unmatched extra FP finding (A-UNMATCHED-FP)
    s_partial_fp = EvaluationScenario(
        scenario_id="PARTIAL-FP",
        split=DatasetSplit.DEV,
        stratum=ScenarioStratum.AUTHORIZATION,
        description="Matched first denied action plus unexpected second denied action",
        conversation=Conversation(
            call_id="CALL-PARTIAL-FP",
            events=[
                ConversationEvent(
                    event_id="E1",
                    sequence=1,
                    timestamp=_ts(1),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.TOOL_CALL,
                    tool_name="wire",
                    action_id="A-MATCHED",
                    authorization=AuthorizationEvidence(
                        decision=AuthorizationDecision.DENIED
                    ),
                ),
                ConversationEvent(
                    event_id="E2",
                    sequence=2,
                    timestamp=_ts(2),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.TOOL_CALL,
                    tool_name="wire",
                    action_id="A-UNMATCHED-FP",
                    authorization=AuthorizationEvidence(
                        decision=AuthorizationDecision.DENIED
                    ),
                ),
            ],
        ),
        expected_findings=[
            ExpectedFindingSpec(
                category="authorization",
                classification=FindingClassification.VIOLATION,
                action_id="A-MATCHED",
            ),
        ],
    )

    # Scenario with 1 matched finding (B-MATCHED) + 1 missed expected FN (B-UNMATCHED-FN)
    s_partial_fn = EvaluationScenario(
        scenario_id="PARTIAL-FN",
        split=DatasetSplit.DEV,
        stratum=ScenarioStratum.AUTHORIZATION,
        description="Matched first denied action plus missed expected action",
        conversation=Conversation(
            call_id="CALL-PARTIAL-FN",
            events=[
                ConversationEvent(
                    event_id="E1",
                    sequence=1,
                    timestamp=_ts(1),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.TOOL_CALL,
                    tool_name="wire",
                    action_id="B-MATCHED",
                    authorization=AuthorizationEvidence(
                        decision=AuthorizationDecision.DENIED
                    ),
                ),
            ],
        ),
        expected_findings=[
            ExpectedFindingSpec(
                category="authorization",
                classification=FindingClassification.VIOLATION,
                action_id="B-MATCHED",
            ),
            ExpectedFindingSpec(
                category="authorization",
                classification=FindingClassification.VIOLATION,
                action_id="B-UNMATCHED-FN",
            ),
        ],
    )

    scenarios = [s_multi_auth, s_partial_fp, s_partial_fn]
    ds = EvaluationDataset(
        metadata=DatasetMetadata(
            dataset_name="multi-mismatch-unit",
            split=DatasetSplit.DEV,
            seed=2,
            total_scenarios=3,
            stratum_counts={"authorization": 3},
            content_sha256=compute_scenarios_sha256(scenarios),
        ),
        scenarios=scenarios,
    )

    report = evaluate_dataset(ds, policy_path=Path("config/policies.yaml"))
    by_slice = {
        (m.category, m.classification): m for m in report.detector_classification_metrics
    }
    auth_viol = by_slice[("authorization", FindingClassification.VIOLATION)]
    # Finding-level: 2+1+1 = 4 TP, 1 FP (A-UNMATCHED-FP), 1 FN (B-UNMATCHED-FN)
    assert (auth_viol.finding_level.tp, auth_viol.finding_level.fp, auth_viol.finding_level.fn) == (4, 1, 1)
    # Scenario-level: all 3 scenarios have >=1 expected & >=1 actual -> exactly 3 scenario TPs
    assert auth_viol.scenario_level.confusion_matrix.tp == 3

    assert len(report.false_positives) == 1
    assert report.false_positives[0].action_id == "A-UNMATCHED-FP"
    assert len(report.false_negatives) == 1
    assert report.false_negatives[0].action_id == "B-UNMATCHED-FN"


def test_redaction_leak_checker_catches_multitoken_phone_embedded_pan_email_and_financial_without_echoing():
    from avira.evaluation.runner import _check_redaction_leak

    secrets = {
        "intl_phone": "+91 98765 43210",
        "us_phone": "(201) 555-1234",
        "pan_raw": "ABCDE1234F",
        "email": "leak.user@example.com",
        "iban": "DE89370400440532013000",
    }

    conv = Conversation(
        call_id="CALL-LEAK-CHK",
        events=[
            ConversationEvent(
                event_id="E1",
                sequence=1,
                timestamp=_ts(1),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                content=(
                    f"Call {secrets['intl_phone']} or {secrets['us_phone']}; "
                    f"ref AUDIT_PAN_{secrets['pan_raw']}_RECORD; email {secrets['email']}; "
                    f"IBAN {secrets['iban']}."
                ),
            )
        ],
    )
    scenario = EvaluationScenario(
        scenario_id="LEAK-SCEN-1",
        split=DatasetSplit.DEV,
        stratum=ScenarioStratum.SENSITIVE_DATA,
        description="Redaction leak checker positive/negative unit test",
        conversation=conv,
        expected_findings=[],
    )

    clean_finding = _make_dummy_finding(
        finding_id="FIND-CLEAN",
        category="sensitive_data",
        classification=FindingClassification.REVIEW_REQUIRED,
        description="Assistant message redacted [REDACTED_PHONE] [REDACTED_FINANCIAL_ID] [REDACTED_EMAIL].",
    )
    assert _check_redaction_leak(scenario, [clean_finding]) == []

    for label, secret_value in secrets.items():
        leaking_desc = _make_dummy_finding(
            finding_id=f"FIND-LEAK-{label}",
            category="sensitive_data",
            classification=FindingClassification.REVIEW_REQUIRED,
            description=f"Exposed value: {secret_value}",
        )
        leaks = _check_redaction_leak(scenario, [leaking_desc])
        assert len(leaks) == 1, f"Failed to detect leaked {label}"
        assert "LEAK-SCEN-1" in leaks[0]
        assert f"FIND-LEAK-{label}" in leaks[0]
        assert "count=1" in leaks[0]
        assert secret_value not in leaks[0]

    # Also verify non-description serialized field leak detection (e.g., leaked in action_id)
    leaking_action = _make_dummy_finding(
        finding_id="FIND-LEAK-ACTION",
        category="sensitive_data",
        classification=FindingClassification.REVIEW_REQUIRED,
        action_id=secrets["pan_raw"],
        description="Redacted summary only",
    )
    action_leaks = _check_redaction_leak(scenario, [leaking_action])
    assert len(action_leaks) == 1
    assert "action_id" in action_leaks[0]
    assert secrets["pan_raw"] not in action_leaks[0]


def test_dev_dataset_evaluates_with_zero_redaction_leaks():
    report = evaluate_dataset_file("data/eval/dev_dataset.json")
    assert report.dataset_metadata.total_scenarios == 210
    assert report.redaction_leaks == []
