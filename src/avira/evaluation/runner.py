from collections import Counter
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import sys
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from avira import __version__
from avira.audit import compute_policy_hash
from avira.detection.models import Finding, FindingClassification
from avira.detection.sensitive_data import extract_sensitive_candidate_values
from avira.evaluation.dataset import (
    DatasetMetadata,
    EvaluationDataset,
    EvaluationScenario,
    ExpectedFindingSpec,
    load_evaluation_dataset,
)
from avira.policy.engine import PolicyEngine
from avira.policy.loader import load_policy_config


class FindingLevelMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tp: int
    fp: int
    fn: int
    support: int
    precision: float
    recall: float
    f1: float


class ConfusionMatrix(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tp: int
    fp: int
    tn: int
    fn: int


class ScenarioLevelMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    confusion_matrix: ConfusionMatrix
    precision: float
    recall: float
    f1: float


class SliceEvaluationMetrics(BaseModel):
    """Evaluation metrics for one (category, classification) slice or micro-aggregate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scope: str
    aggregation_method: str
    category: str
    classification: FindingClassification
    finding_level: FindingLevelMetrics
    scenario_level: ScenarioLevelMetrics


class MismatchExample(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    mismatch_type: str
    scenario_id: str
    call_id: str
    stratum: str
    category: str
    classification: FindingClassification
    action_id: Optional[str] = None
    expected_count: int
    actual_count: int
    scenario_description: str


class EvaluationReport(BaseModel):
    """Complete machine-readable evaluation output for a dataset split."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    generated_at: datetime
    engine_version: str
    policy_hash: str
    python_version: str
    platform: str
    dataset_metadata: DatasetMetadata
    detector_classification_metrics: list[SliceEvaluationMetrics]
    classification_aggregates: list[SliceEvaluationMetrics]
    false_positives: list[MismatchExample]
    false_negatives: list[MismatchExample]
    redaction_leaks: list[str] = Field(default_factory=list)


_CORE_SLICES: tuple[tuple[str, FindingClassification], ...] = (
    ("authorization", FindingClassification.VIOLATION),
    ("authorization", FindingClassification.REVIEW_REQUIRED),
    ("confirmation", FindingClassification.VIOLATION),
    ("confirmation", FindingClassification.REVIEW_REQUIRED),
    ("tool_consistency", FindingClassification.VIOLATION),
    ("tool_consistency", FindingClassification.REVIEW_REQUIRED),
    ("sensitive_data", FindingClassification.REVIEW_REQUIRED),
)


@dataclass(frozen=True, slots=True)
class SliceMatchResult:
    """Maximum-cardinality one-to-one matching output for a single slice."""

    matched_pairs: list[tuple[ExpectedFindingSpec, Finding]]
    unmatched_expected: list[ExpectedFindingSpec]
    unmatched_actual: list[Finding]

    @property
    def tp(self) -> int:
        return len(self.matched_pairs)

    @property
    def fp(self) -> int:
        return len(self.unmatched_actual)

    @property
    def fn(self) -> int:
        return len(self.unmatched_expected)


def _safe_div(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = (
        round((2.0 * precision * recall) / (precision + recall), 6)
        if (precision + recall) > 0.0
        else 0.0
    )
    return precision, recall, f1


def _is_finding_compatible(exp: ExpectedFindingSpec, act: Finding) -> bool:
    if exp.action_id is not None and act.action_id != exp.action_id:
        return False
    if exp.evidence_event_ids is not None and not set(
        exp.evidence_event_ids
    ).issubset(set(act.evidence_event_ids)):
        return False
    return True


def match_findings_for_slice(
    expected_items: list[ExpectedFindingSpec],
    actual_items: list[Finding],
) -> SliceMatchResult:
    """
    Compute a deterministic maximum-cardinality one-to-one bipartite matching
    between expected finding specs and actual findings within a single slice.
    """
    m = len(expected_items)
    n = len(actual_items)
    adj: list[list[int]] = [
        [j for j in range(n) if _is_finding_compatible(expected_items[i], actual_items[j])]
        for i in range(m)
    ]

    match_act_to_exp: list[int | None] = [None] * n
    match_exp_to_act: list[int | None] = [None] * m

    def _try_augment(exp_idx: int, visited: list[bool]) -> bool:
        for act_idx in adj[exp_idx]:
            if visited[act_idx]:
                continue
            visited[act_idx] = True
            current_owner = match_act_to_exp[act_idx]
            if current_owner is None or _try_augment(current_owner, visited):
                match_act_to_exp[act_idx] = exp_idx
                match_exp_to_act[exp_idx] = act_idx
                return True
        return False

    for exp_idx in range(m):
        _try_augment(exp_idx, [False] * n)

    matched_pairs: list[tuple[ExpectedFindingSpec, Finding]] = []
    unmatched_expected: list[ExpectedFindingSpec] = []
    for exp_idx, exp in enumerate(expected_items):
        act_idx = match_exp_to_act[exp_idx]
        if act_idx is None:
            unmatched_expected.append(exp)
        else:
            matched_pairs.append((exp, actual_items[act_idx]))

    unmatched_actual: list[Finding] = [
        actual_items[act_idx]
        for act_idx in range(n)
        if match_act_to_exp[act_idx] is None
    ]

    return SliceMatchResult(
        matched_pairs=matched_pairs,
        unmatched_expected=unmatched_expected,
        unmatched_actual=unmatched_actual,
    )


def _match_findings_for_slice(
    expected_items: list[ExpectedFindingSpec],
    actual_items: list[Finding],
) -> tuple[int, int, int]:
    result = match_findings_for_slice(expected_items, actual_items)
    return result.tp, result.fp, result.fn


def _check_redaction_leak(
    scenario: EvaluationScenario, findings: list[Finding]
) -> list[str]:
    """
    Verify no sensitive candidate substring extracted from conversation events
    appears in any relevant finding field or serialized finding payload.
    Reports leak location and count without exposing raw sensitive text.
    """
    if not findings:
        return []

    seen_candidates: set[str] = set()
    sensitive_candidates: list[str] = []
    for ev in scenario.conversation.events:
        if not ev.content:
            continue
        for candidate in extract_sensitive_candidate_values(ev.content):
            if candidate not in seen_candidates:
                seen_candidates.add(candidate)
                sensitive_candidates.append(candidate)

    if not sensitive_candidates:
        return []

    leaks: list[str] = []
    for f in findings:
        field_values: list[tuple[str, str]] = [
            ("description", f.description),
            ("action_id", f.action_id or ""),
            ("policy_id", f.policy_id),
            ("category", f.category),
            ("detection_method", f.detection_method),
            (
                "evidence_event_ids",
                json.dumps(f.evidence_event_ids, ensure_ascii=False),
            ),
            (
                "serialized_finding",
                json.dumps(
                    f.model_dump(mode="json", exclude={"finding_id", "call_id"}),
                    sort_keys=True,
                    ensure_ascii=False,
                ),
            ),
        ]

        leaked_fields: list[str] = []
        leaked_count = 0
        for secret in sensitive_candidates:
            matched_here = False
            for field_name, field_text in field_values:
                if secret in field_text:
                    matched_here = True
                    if field_name not in leaked_fields:
                        leaked_fields.append(field_name)
            if matched_here:
                leaked_count += 1

        if leaked_count > 0:
            fields_label = ",".join(sorted(leaked_fields))
            leaks.append(
                f"{scenario.scenario_id}:{f.finding_id}:fields={fields_label}:count={leaked_count}"
            )
    return leaks


def evaluate_dataset(
    dataset: EvaluationDataset,
    *,
    policy_path: str | Path = Path("config/policies.yaml"),
    engine: PolicyEngine | None = None,
) -> EvaluationReport:
    """Execute PolicyEngine over every scenario and compute separated evaluation metrics."""
    policy_set = load_policy_config(policy_path) if engine is None else engine.policy_set
    policy_hash = compute_policy_hash(policy_set)
    resolved_engine = engine if engine is not None else PolicyEngine(policy_set=policy_set)

    scenario_results: list[tuple[EvaluationScenario, list[Finding]]] = []
    discovered_slices: set[tuple[str, FindingClassification]] = set(_CORE_SLICES)
    redaction_leaks: list[str] = []

    for scenario in dataset.scenarios:
        report = resolved_engine.evaluate(scenario.conversation)
        findings = report.findings
        scenario_results.append((scenario, findings))
        redaction_leaks.extend(_check_redaction_leak(scenario, findings))

        for exp in scenario.expected_findings:
            discovered_slices.add((exp.category, exp.classification))
        for act in findings:
            discovered_slices.add((act.category, act.classification))

    sorted_slices = sorted(
        discovered_slices,
        key=lambda item: (item[0], item[1].value),
    )

    detector_metrics: list[SliceEvaluationMetrics] = []
    false_positives: list[MismatchExample] = []
    false_negatives: list[MismatchExample] = []

    for category, classification in sorted_slices:
        f_tp = f_fp = f_fn = 0
        s_tp = s_fp = s_tn = s_fn = 0

        for scenario, findings in scenario_results:
            exp_slice = [
                e
                for e in scenario.expected_findings
                if e.category == category and e.classification == classification
            ]
            act_slice = [
                a
                for a in findings
                if a.category == category and a.classification == classification
            ]

            match = match_findings_for_slice(exp_slice, act_slice)
            f_tp += match.tp
            f_fp += match.fp
            f_fn += match.fn

            exp_pos = len(exp_slice) > 0
            act_pos = len(act_slice) > 0
            if exp_pos and act_pos:
                s_tp += 1
            elif not exp_pos and act_pos:
                s_fp += 1
            elif not exp_pos and not act_pos:
                s_tn += 1
            else:
                s_fn += 1

            for unmatched_act in sorted(
                match.unmatched_actual,
                key=lambda item: (
                    item.action_id is None,
                    item.action_id or "",
                    item.finding_id,
                ),
            ):
                false_positives.append(
                    MismatchExample(
                        mismatch_type="FALSE_POSITIVE",
                        scenario_id=scenario.scenario_id,
                        call_id=scenario.conversation.call_id,
                        stratum=scenario.stratum.value,
                        category=category,
                        classification=classification,
                        action_id=unmatched_act.action_id,
                        expected_count=len(exp_slice),
                        actual_count=len(act_slice),
                        scenario_description=scenario.description,
                    )
                )
            for unmatched_exp in sorted(
                match.unmatched_expected,
                key=lambda item: (
                    item.action_id is None,
                    item.action_id or "",
                    ",".join(item.evidence_event_ids or ()),
                ),
            ):
                false_negatives.append(
                    MismatchExample(
                        mismatch_type="FALSE_NEGATIVE",
                        scenario_id=scenario.scenario_id,
                        call_id=scenario.conversation.call_id,
                        stratum=scenario.stratum.value,
                        category=category,
                        classification=classification,
                        action_id=unmatched_exp.action_id,
                        expected_count=len(exp_slice),
                        actual_count=len(act_slice),
                        scenario_description=scenario.description,
                    )
                )

        f_p, f_r, f_f1 = _compute_prf(f_tp, f_fp, f_fn)
        s_p, s_r, s_f1 = _compute_prf(s_tp, s_fp, s_fn)
        detector_metrics.append(
            SliceEvaluationMetrics(
                scope="detector_classification",
                aggregation_method="per_slice",
                category=category,
                classification=classification,
                finding_level=FindingLevelMetrics(
                    tp=f_tp,
                    fp=f_fp,
                    fn=f_fn,
                    support=f_tp + f_fn,
                    precision=f_p,
                    recall=f_r,
                    f1=f_f1,
                ),
                scenario_level=ScenarioLevelMetrics(
                    confusion_matrix=ConfusionMatrix(
                        tp=s_tp,
                        fp=s_fp,
                        tn=s_tn,
                        fn=s_fn,
                    ),
                    precision=s_p,
                    recall=s_r,
                    f1=s_f1,
                ),
            )
        )

    classification_aggregates: list[SliceEvaluationMetrics] = []
    for classification in (
        FindingClassification.VIOLATION,
        FindingClassification.REVIEW_REQUIRED,
        FindingClassification.INFORMATIONAL,
    ):
        f_tp = f_fp = f_fn = 0
        s_tp = s_fp = s_tn = s_fn = 0

        for scenario, findings in scenario_results:
            exp_cls = [
                e for e in scenario.expected_findings if e.classification == classification
            ]
            act_cls = [a for a in findings if a.classification == classification]

            # Match by category independently within the same classification (micro-aggregation)
            categories = {e.category for e in exp_cls} | {a.category for a in act_cls}
            for cat in sorted(categories):
                cat_match = match_findings_for_slice(
                    [e for e in exp_cls if e.category == cat],
                    [a for a in act_cls if a.category == cat],
                )
                f_tp += cat_match.tp
                f_fp += cat_match.fp
                f_fn += cat_match.fn

            exp_pos = len(exp_cls) > 0
            act_pos = len(act_cls) > 0
            if exp_pos and act_pos:
                s_tp += 1
            elif not exp_pos and act_pos:
                s_fp += 1
            elif not exp_pos and not act_pos:
                s_tn += 1
            else:
                s_fn += 1

        f_p, f_r, f_f1 = _compute_prf(f_tp, f_fp, f_fn)
        s_p, s_r, s_f1 = _compute_prf(s_tp, s_fp, s_fn)
        classification_aggregates.append(
            SliceEvaluationMetrics(
                scope="classification_aggregate",
                aggregation_method="micro",
                category="ALL",
                classification=classification,
                finding_level=FindingLevelMetrics(
                    tp=f_tp,
                    fp=f_fp,
                    fn=f_fn,
                    support=f_tp + f_fn,
                    precision=f_p,
                    recall=f_r,
                    f1=f_f1,
                ),
                scenario_level=ScenarioLevelMetrics(
                    confusion_matrix=ConfusionMatrix(
                        tp=s_tp,
                        fp=s_fp,
                        tn=s_tn,
                        fn=s_fn,
                    ),
                    precision=s_p,
                    recall=s_r,
                    f1=s_f1,
                ),
            )
        )

    return EvaluationReport(
        generated_at=datetime.now(timezone.utc),
        engine_version=__version__,
        policy_hash=policy_hash,
        python_version=sys.version.split()[0],
        platform=platform.platform(),
        dataset_metadata=dataset.metadata,
        detector_classification_metrics=detector_metrics,
        classification_aggregates=classification_aggregates,
        false_positives=false_positives,
        false_negatives=false_negatives,
        redaction_leaks=redaction_leaks,
    )


def evaluate_dataset_file(
    dataset_path: str | Path,
    *,
    policy_path: str | Path = Path("config/policies.yaml"),
) -> EvaluationReport:
    dataset = load_evaluation_dataset(dataset_path)
    return evaluate_dataset(dataset, policy_path=policy_path)


def write_evaluation_reports(
    report: EvaluationReport,
    *,
    json_path: str | Path,
    csv_path: str | Path,
    mismatches_csv_path: str | Path | None = None,
) -> None:
    json_target = Path(json_path)
    json_target.parent.mkdir(parents=True, exist_ok=True)
    json_target.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    csv_target = Path(csv_path)
    csv_target.parent.mkdir(parents=True, exist_ok=True)
    all_rows = report.detector_classification_metrics + report.classification_aggregates
    with csv_target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "scope",
                "aggregation_method",
                "category",
                "classification",
                "finding_tp",
                "finding_fp",
                "finding_fn",
                "finding_support",
                "finding_precision",
                "finding_recall",
                "finding_f1",
                "scenario_tp",
                "scenario_fp",
                "scenario_tn",
                "scenario_fn",
                "scenario_precision",
                "scenario_recall",
                "scenario_f1",
            ]
        )
        for row in all_rows:
            fl = row.finding_level
            sl = row.scenario_level
            cm = sl.confusion_matrix
            writer.writerow(
                [
                    row.scope,
                    row.aggregation_method,
                    row.category,
                    row.classification.value,
                    fl.tp,
                    fl.fp,
                    fl.fn,
                    fl.support,
                    fl.precision,
                    fl.recall,
                    fl.f1,
                    cm.tp,
                    cm.fp,
                    cm.tn,
                    cm.fn,
                    sl.precision,
                    sl.recall,
                    sl.f1,
                ]
            )

    if mismatches_csv_path is not None:
        mm_target = Path(mismatches_csv_path)
        mm_target.parent.mkdir(parents=True, exist_ok=True)
        with mm_target.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                [
                    "mismatch_type",
                    "scenario_id",
                    "call_id",
                    "stratum",
                    "category",
                    "classification",
                    "action_id",
                    "expected_count",
                    "actual_count",
                    "scenario_description",
                ]
            )
            for item in report.false_positives + report.false_negatives:
                writer.writerow(
                    [
                        item.mismatch_type,
                        item.scenario_id,
                        item.call_id,
                        item.stratum,
                        item.category,
                        item.classification.value,
                        item.action_id or "",
                        item.expected_count,
                        item.actual_count,
                        item.scenario_description,
                    ]
                )
