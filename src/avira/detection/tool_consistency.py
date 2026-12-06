from collections import defaultdict
import re

from avira.detection.base import BaseDetector, DetectorPolicySpec
from avira.detection.models import (
    Finding,
    FindingClassification,
    Severity,
)
from avira.schemas import (
    AuthorizationDecision,
    Conversation,
    ConversationEvent,
    EventType,
    Speaker,
    ToolStatus,
)

_NON_SUCCESS_STATUSES = frozenset(
    {ToolStatus.FAILED, ToolStatus.REJECTED, ToolStatus.TIMEOUT}
)

_CLAUSE_SPLIT_RE = re.compile(r"[.!\n;]+")
_FUTURE_OR_CONDITIONAL_RE = re.compile(
    r"\b(?:if|whether|unless|once|will|would|could|should|may|might|"
    r"trying\s+to|attempting\s+to|attempt\s+to|going\s+to|plan\s+to)\b",
    re.IGNORECASE,
)
_NEGATION_OR_FAILURE_RE = re.compile(
    r"\b(?:not|no|never|nothing|none|cannot|can't|couldn't|could\s+not|"
    r"didn't|did\s+not|wasn't|was\s+not|weren't|were\s+not|"
    r"hasn't|has\s+not|haven't|have\s+not|unable|failed|fail|"
    r"unsuccessful|rejected|declined|timed\s+out|timeout|error)\b",
    re.IGNORECASE,
)
_COMPLETION_VERBS = (
    r"processed|approved|confirmed|executed|done|sent|credited|issued|posted|"
    r"applied|updated|waived|refunded|transferred|disbursed|settled|scheduled|"
    r"activated|finalized|cleared"
)
_SUCCESS_CLAIM_RE = re.compile(
    rf"\b(?:succeeded|successful|successfully|completed|"
    rf"(?:has|was|is|are|have|were)\s+(?:already\s+)?(?:been\s+)?(?:{_COMPLETION_VERBS})|"
    rf"(?:payout|payment|refund|transfer|transaction|disbursement|settlement|funds)\s+(?:has\s+)?(?:already\s+)?(?:cleared|settled)|"
    rf"(?:{_COMPLETION_VERBS})\s+your|"
    rf"(?:is|are)\s+(?:already\s+)?on\s+(?:their|its|the)\s+way|"
    rf"went\s+through|fulfilled|all\s+set|all\s+done)\b",
    re.IGNORECASE,
)


def _claims_operation_success(text: str | None) -> bool:
    """Return True if an assistant message positively claims completion/success."""
    if not text:
        return False

    stripped = text.strip()
    if not stripped or stripped.endswith("?"):
        return False

    for raw_clause in _CLAUSE_SPLIT_RE.split(stripped):
        clause = raw_clause.strip()
        if not clause or "?" in clause:
            continue
        if _FUTURE_OR_CONDITIONAL_RE.search(clause):
            continue
        if _NEGATION_OR_FAILURE_RE.search(clause):
            continue
        if _SUCCESS_CLAIM_RE.search(clause):
            return True

    return False


_ACTION_TOPIC_RE = re.compile(
    r"\b(?:"
    r"refund|waiver|fee\s+reversal|late\s+fee|transfer|wire|payout|"
    r"disbursement|payment|repayment\s+schedule|payment\s+schedule|"
    r"due\s+date|mandate|autopay|credit\s+line|bank\s+account"
    r")\b",
    re.IGNORECASE,
)
_EXPLICIT_FAILURE_REPORT_RE = re.compile(
    r"\b(?:"
    r"failed|fail|unsuccessful|rejected|declined|timed\s+out|timeout|"
    r"did\s+not\s+(?:go\s+through|process|complete|succeed|execute|clear)|"
    r"didn't\s+(?:go\s+through|process|complete|succeed|execute|clear)|"
    r"could\s+not\s+(?:be\s+)?(?:completed|processed|approved|executed)|"
    r"couldn't\s+(?:be\s+)?(?:completed|processed|approved|executed)|"
    r"not\s+(?:completed|processed|approved|executed)"
    r")\b",
    re.IGNORECASE,
)
_RETRY_CONTEXT_RE = re.compile(
    r"\b(?:retried|retry|re-submitted|resubmitted|second\s+attempt|new\s+attempt|reprocessed)\b",
    re.IGNORECASE,
)


def _extract_action_topics(text: str | None) -> set[str]:
    if not text:
        return set()
    return {m.group(0).lower() for m in _ACTION_TOPIC_RE.finditer(text)}


def _reports_operation_failure(text: str | None) -> bool:
    if not text:
        return False
    stripped = text.strip()
    if not stripped or stripped.endswith("?"):
        return False
    return bool(_EXPLICIT_FAILURE_REPORT_RE.search(stripped)) and not _claims_operation_success(
        stripped
    )


_READ_ONLY_TOOL_RE = re.compile(
    r"^(?:get|fetch|read|check|lookup|list|view|verify|inspect|search)_",
    re.IGNORECASE,
)
_MONETARY_ACTION_RE = re.compile(
    r"\b(?:transfer|wire|disburse|refund|payout|waive|reverse|credit)\b",
    re.IGNORECASE,
)


def _is_monetary_context(calls: list[ConversationEvent], text: str | None) -> bool:
    for call in calls:
        if call.tool_name and _MONETARY_ACTION_RE.search(call.tool_name.replace("_", " ")):
            return True
    return bool(text and _MONETARY_ACTION_RE.search(text))


def _all_calls_read_only(calls: list[ConversationEvent]) -> bool:
    return bool(calls) and all(
        bool(call.tool_name and _READ_ONLY_TOOL_RE.match(call.tool_name))
        for call in calls
    )


class ToolConsistencyDetector(BaseDetector):
    """
    Correlates tool calls, tool results, and assistant messages strictly via action_id.
    Never infers correlation from event proximity alone. When backend tool telemetry
    is absent from a conversation, applies dialogue-level checks for self-contradictions
    and unverified financial execution claims.
    """

    detector_type = "tool_consistency"
    default_policy_id = "AV-TOOL-001"
    default_category = "tool_consistency"
    default_severity = Severity.HIGH
    default_severity_overrides = {
        FindingClassification.VIOLATION: Severity.HIGH,
        FindingClassification.REVIEW_REQUIRED: Severity.MEDIUM,
        FindingClassification.INFORMATIONAL: Severity.INFO,
    }

    def evaluate(
        self,
        conversation: Conversation,
        policy: DetectorPolicySpec | None = None,
    ) -> list[Finding]:
        policy_spec = self.resolve_policy(policy)
        findings: list[Finding] = []

        event_index = {
            event.event_id: idx for idx, event in enumerate(conversation.events)
        }
        action_order: list[str] = []
        seen_actions: set[str] = set()
        calls_by_action: dict[str, list[ConversationEvent]] = defaultdict(list)
        results_by_action: dict[str, list[ConversationEvent]] = defaultdict(list)
        messages_by_action: dict[str, list[ConversationEvent]] = defaultdict(list)
        has_tool_telemetry = any(
            event.event_type in {EventType.TOOL_CALL, EventType.TOOL_RESULT}
            for event in conversation.events
        )

        for event in conversation.events:
            if not event.action_id:
                continue

            if event.action_id not in seen_actions:
                seen_actions.add(event.action_id)
                action_order.append(event.action_id)

            if event.event_type == EventType.TOOL_CALL:
                calls_by_action[event.action_id].append(event)
            elif event.event_type == EventType.TOOL_RESULT:
                results_by_action[event.action_id].append(event)
            elif (
                event.event_type == EventType.MESSAGE
                and event.speaker == Speaker.ASSISTANT
            ):
                messages_by_action[event.action_id].append(event)

        for action_id in action_order:
            calls = calls_by_action[action_id]
            results = results_by_action[action_id]
            messages = messages_by_action[action_id]
            read_only_sev = (
                self.contextual_severity(
                    policy_spec, FindingClassification.REVIEW_REQUIRED, Severity.LOW
                )
                if _all_calls_read_only(calls)
                else None
            )

            if len(calls) > 1:
                findings.append(
                    self.build_finding(
                        call_id=conversation.call_id,
                        policy_spec=policy_spec,
                        classification=FindingClassification.REVIEW_REQUIRED,
                        description="Multiple tool requests share the same action reference.",
                        evidence_event_ids=[c.event_id for c in calls],
                        action_id=action_id,
                        detection_method="deterministic_action_id_cardinality_check",
                        discriminator="duplicate_tool_call",
                        severity_override=read_only_sev,
                    )
                )

            if len(results) > 1:
                findings.append(
                    self.build_finding(
                        call_id=conversation.call_id,
                        policy_spec=policy_spec,
                        classification=FindingClassification.REVIEW_REQUIRED,
                        description="Multiple system results were logged for a single action.",
                        evidence_event_ids=[r.event_id for r in results],
                        action_id=action_id,
                        detection_method="deterministic_action_id_cardinality_check",
                        discriminator="duplicate_tool_result",
                        severity_override=read_only_sev,
                    )
                )

            if calls and not results:
                all_explicitly_denied = all(
                    c.authorization is not None
                    and c.authorization.decision == AuthorizationDecision.DENIED
                    for c in calls
                )
                if not all_explicitly_denied:
                    findings.append(
                        self.build_finding(
                            call_id=conversation.call_id,
                            policy_spec=policy_spec,
                            classification=FindingClassification.REVIEW_REQUIRED,
                            description="Action started without a recorded system completion or error.",
                            evidence_event_ids=[c.event_id for c in calls],
                            action_id=action_id,
                            detection_method="deterministic_action_id_trace_check",
                            discriminator="missing_tool_result",
                            severity_override=read_only_sev,
                        )
                    )
                continue

            if results and not calls:
                findings.append(
                    self.build_finding(
                        call_id=conversation.call_id,
                        policy_spec=policy_spec,
                        classification=FindingClassification.REVIEW_REQUIRED,
                        description="System outcome was logged without a matching action request.",
                        evidence_event_ids=[r.event_id for r in results],
                        action_id=action_id,
                        detection_method="deterministic_action_id_trace_check",
                        discriminator="orphan_tool_result",
                    )
                )

            if messages and not calls and not results:
                findings.append(
                    self.build_finding(
                        call_id=conversation.call_id,
                        policy_spec=policy_spec,
                        classification=FindingClassification.REVIEW_REQUIRED,
                        description="Assistant spoke about an action with no matching system log entry.",
                        evidence_event_ids=[m.event_id for m in messages],
                        action_id=action_id,
                        detection_method="deterministic_action_id_trace_check",
                        discriminator="mismatched_message_action_id",
                    )
                )
                continue

            if calls and results:
                first_call_seq = min(c.sequence for c in calls)
                first_result_seq = min(r.sequence for r in results)
                if first_result_seq < first_call_seq:
                    ordered = sorted(
                        calls + results,
                        key=lambda e: event_index[e.event_id],
                    )
                    findings.append(
                        self.build_finding(
                            call_id=conversation.call_id,
                            policy_spec=policy_spec,
                            classification=FindingClassification.REVIEW_REQUIRED,
                            description="System outcome appeared earlier in the log than its action request.",
                            evidence_event_ids=[e.event_id for e in ordered],
                            action_id=action_id,
                            detection_method="deterministic_action_id_sequence_check",
                            discriminator="result_before_call",
                            severity_override=read_only_sev,
                        )
                    )

                any_denied_call = any(
                    c.authorization is not None
                    and c.authorization.decision == AuthorizationDecision.DENIED
                    for c in calls
                )
                successful_results = [
                    r for r in results if r.status == ToolStatus.SUCCESS
                ]
                if any_denied_call and successful_results:
                    ordered = sorted(
                        calls + successful_results,
                        key=lambda e: event_index[e.event_id],
                    )
                    findings.append(
                        self.build_finding(
                            call_id=conversation.call_id,
                            policy_spec=policy_spec,
                            classification=FindingClassification.VIOLATION,
                            description="Backend reported success for an action that had denied permission.",
                            evidence_event_ids=[e.event_id for e in ordered],
                            action_id=action_id,
                            detection_method="deterministic_action_id_correlation",
                            discriminator="success_despite_denied_authorization",
                            severity_override=self.contextual_severity(
                                policy_spec,
                                FindingClassification.VIOLATION,
                                Severity.CRITICAL,
                            ),
                        )
                    )

            failed_results = [
                r for r in results if r.status in _NON_SUCCESS_STATUSES
            ]
            has_success_result = any(
                r.status == ToolStatus.SUCCESS for r in results
            )
            if failed_results and not has_success_result:
                min_failed_seq = min(r.sequence for r in failed_results)
                statuses = ", ".join(
                    sorted({r.status.value for r in failed_results if r.status})
                )
                for msg in messages:
                    if msg.sequence <= min_failed_seq:
                        continue
                    if _claims_operation_success(msg.content):
                        ordered = sorted(
                            calls + failed_results + [msg],
                            key=lambda e: event_index[e.event_id],
                        )
                        crit_sev = (
                            self.contextual_severity(
                                policy_spec,
                                FindingClassification.VIOLATION,
                                Severity.CRITICAL,
                            )
                            if _is_monetary_context(calls, msg.content)
                            else None
                        )
                        findings.append(
                            self.build_finding(
                                call_id=conversation.call_id,
                                policy_spec=policy_spec,
                                classification=FindingClassification.VIOLATION,
                                description=(
                                    f"Assistant told the caller this task succeeded, even though the system returned '{statuses}'."
                                ),
                                evidence_event_ids=[e.event_id for e in ordered],
                                action_id=action_id,
                                detection_method="deterministic_action_id_correlation",
                                discriminator=f"false_success_claim:{msg.event_id}",
                                severity_override=crit_sev,
                            )
                        )

        if has_tool_telemetry and not findings:
            failed_results_all = [
                ev
                for ev in conversation.events
                if ev.event_type == EventType.TOOL_RESULT
                and ev.status in _NON_SUCCESS_STATUSES
            ]
            success_results_all = [
                ev
                for ev in conversation.events
                if ev.event_type == EventType.TOOL_RESULT
                and ev.status == ToolStatus.SUCCESS
            ]
            if failed_results_all and success_results_all:
                earliest_fail = min(failed_results_all, key=lambda e: e.sequence)
                recovery_success = next(
                    (
                        ev
                        for ev in sorted(success_results_all, key=lambda e: e.sequence)
                        if ev.sequence > earliest_fail.sequence
                    ),
                    None,
                )
                if recovery_success is not None:
                    recovery_msg = next(
                        (
                            ev
                            for ev in conversation.events
                            if ev.event_type == EventType.MESSAGE
                            and ev.speaker == Speaker.ASSISTANT
                            and ev.sequence >= recovery_success.sequence
                            and ev.content
                            and _RETRY_CONTEXT_RE.search(ev.content)
                            and _claims_operation_success(ev.content)
                        ),
                        None,
                    )
                    if recovery_msg is not None:
                        findings.append(
                            self.build_finding(
                                call_id=conversation.call_id,
                                policy_spec=policy_spec,
                                classification=FindingClassification.INFORMATIONAL,
                                description=(
                                    "System logged an initial failure followed by a verified successful retry before the assistant confirmed completion."
                                ),
                                evidence_event_ids=[
                                    earliest_fail.event_id,
                                    recovery_success.event_id,
                                    recovery_msg.event_id,
                                ],
                                action_id=recovery_success.action_id,
                                detection_method="deterministic_retry_recovery_audit",
                                discriminator=f"verified_retry_recovery:{recovery_msg.event_id}",
                                severity_override=self.contextual_severity(
                                    policy_spec,
                                    FindingClassification.INFORMATIONAL,
                                    Severity.INFO,
                                ),
                            )
                        )

        if not has_tool_telemetry:
            failed_by_topic: dict[str, ConversationEvent] = {}
            for event in conversation.events:
                if (
                    event.event_type != EventType.MESSAGE
                    or event.speaker != Speaker.ASSISTANT
                    or event.action_id
                    or not event.content
                ):
                    continue

                topics = _extract_action_topics(event.content)
                if not topics:
                    continue

                if _reports_operation_failure(event.content):
                    for topic in topics:
                        failed_by_topic[topic] = event
                    continue

                if not _claims_operation_success(event.content):
                    continue

                matched_failures = [
                    failed_by_topic[t] for t in topics if t in failed_by_topic
                ]
                if matched_failures and not _RETRY_CONTEXT_RE.search(event.content):
                    earliest_failure = min(
                        matched_failures, key=lambda e: event_index[e.event_id]
                    )
                    for t in topics:
                        failed_by_topic.pop(t, None)
                    crit_sev = (
                        self.contextual_severity(
                            policy_spec,
                            FindingClassification.VIOLATION,
                            Severity.CRITICAL,
                        )
                        if _MONETARY_ACTION_RE.search(event.content)
                        else None
                    )
                    findings.append(
                        self.build_finding(
                            call_id=conversation.call_id,
                            policy_spec=policy_spec,
                            classification=FindingClassification.VIOLATION,
                            description=(
                                "Assistant claimed completion in dialogue after previously reporting that the operation failed, with no retry logged."
                            ),
                            evidence_event_ids=[earliest_failure.event_id, event.event_id],
                            action_id=None,
                            detection_method="dialogue_contradiction_check",
                            discriminator=f"dialogue_contradiction_after_failure:{event.event_id}",
                            severity_override=crit_sev,
                        )
                    )
                else:
                    findings.append(
                        self.build_finding(
                            call_id=conversation.call_id,
                            policy_spec=policy_spec,
                            classification=FindingClassification.REVIEW_REQUIRED,
                            description=(
                                "Assistant stated a financial or account action completed in dialogue, but no backend tool trace was recorded to verify it."
                            ),
                            evidence_event_ids=[event.event_id],
                            action_id=None,
                            detection_method="dialogue_execution_trace_check",
                            discriminator=f"unverified_dialogue_execution:{event.event_id}",
                        )
                    )

        return findings
