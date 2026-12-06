import re

from avira.detection.base import BaseDetector, DetectorPolicySpec
from avira.detection.models import (
    Finding,
    FindingClassification,
    Severity,
)
from avira.schemas import Conversation, EventType, Speaker

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])"
)

_PHONE_INTL_RE = re.compile(
    r"(?<![A-Za-z0-9-])\+\d{1,3}[\s.-]?(?:\(?\d{2,5}\)?[\s.-]?){2,4}\d{2,5}(?![A-Za-z0-9-])"
)
_PHONE_FORMATTED_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:\(\d{3}\)\s?|\d{3}[-.])\d{3}[-.]\d{4}(?![A-Za-z0-9-])"
)
_PHONE_SPACED_10_RE = re.compile(
    r"(?<![A-Za-z0-9.\-/+$₹])\b([6-9]\d{4}[\s-]\d{5})\b(?![A-Za-z0-9\-/]|\.\d)"
)
_PHONE_BARE_10_RE = re.compile(
    r"(?<![A-Za-z0-9.\-/+$₹#])\b([2-9]\d{9})\b(?![A-Za-z0-9\-/]|\.\d)"
)
_PHONE_CONTEXT_EXCLUSION_RE = re.compile(
    r"(?:\b(?:amount|balance|emi|loan|rs|inr|usd|eur|gbp|ref|reference|order|ticket|invoice|id)\s*[:#=-]?\s*$|[$₹]\s*$)",
    re.IGNORECASE,
)
_ISO_OR_SLASH_DATE_RE = re.compile(r"^(?:19|20)\d{2}[-/.]\d{2}[-/.]\d{2}$|^\d{2}[-/.]\d{2}[-/.](?:19|20)\d{2}$")

_CARD_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9-+])(?:\d[ -]?){13,19}(?![A-Za-z0-9-])"
)
_IBAN_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Z]{2}\d{2}[A-Z0-9]{11,30})(?![A-Za-z0-9])"
)
_INDIAN_PAN_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Z]{5}\d{4}[A-Z])(?![A-Za-z0-9])"
)
_IFSC_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Z]{4}0[A-Z0-9]{6})(?![A-Za-z0-9])"
)
_LABELED_ACCOUNT_RE = re.compile(
    r"(?i:\b(?:bank\s+account|account\s+(?:number|no\.?|#)|acct\s*(?:number|no\.?|#)|"
    r"routing\s*(?:number|no\.?|#))\s*(?:is|:|#)?\s*)(\d{6,18})(?![A-Za-z0-9]|\.\d|-\d)"
)
_US_SSN_RE = re.compile(
    r"(?<![A-Za-z0-9-])((?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4})(?![A-Za-z0-9-])"
)


def _luhn_valid(digits: str) -> bool:
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _iban_valid(iban: str) -> bool:
    rearranged = iban[4:] + iban[:4]
    numeric_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        elif "A" <= ch <= "Z":
            numeric_parts.append(str(ord(ch) - 55))
        else:
            return False
    remainder = 0
    for ch in "".join(numeric_parts):
        remainder = (remainder * 10 + (ord(ch) - 48)) % 97
    return remainder == 1


def _find_email_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for match in _EMAIL_RE.finditer(text):
        email = match.group(1)
        local, _domain = email.split("@", 1)
        if set(local.lower()) <= {"*", "x"}:
            continue
        spans.append(match.span(1))
    return spans


def _find_phone_spans(text: str) -> list[tuple[int, int]]:
    matched_spans: list[tuple[int, int]] = []

    def _add_if_valid(start: int, end: int, raw: str, check_context: bool) -> None:
        if _ISO_OR_SLASH_DATE_RE.match(raw.strip()):
            return
        digits = "".join(ch for ch in raw if ch.isdigit())
        if not (10 <= len(digits) <= 15):
            return
        if len(set(digits)) == 1 or digits.endswith("0000000"):
            return
        if check_context:
            prefix = text[max(0, start - 20) : start]
            if _PHONE_CONTEXT_EXCLUSION_RE.search(prefix):
                return
        for existing_start, existing_end in matched_spans:
            if not (end <= existing_start or start >= existing_end):
                return
        matched_spans.append((start, end))

    for regex, check_context in (
        (_PHONE_INTL_RE, False),
        (_PHONE_FORMATTED_RE, False),
        (_PHONE_SPACED_10_RE, True),
        (_PHONE_BARE_10_RE, True),
    ):
        for match in regex.finditer(text):
            grp = 1 if match.lastindex else 0
            _add_if_valid(match.start(grp), match.end(grp), match.group(grp), check_context)

    return matched_spans


def _find_financial_spans(text: str) -> list[tuple[int, int]]:
    matched_spans: list[tuple[int, int]] = []

    def _add_span(start: int, end: int) -> None:
        for existing_start, existing_end in matched_spans:
            if not (end <= existing_start or start >= existing_end):
                return
        matched_spans.append((start, end))

    for match in _CARD_CANDIDATE_RE.finditer(text):
        raw = match.group(0).strip()
        if not raw or not raw[0].isdigit() or not raw[-1].isdigit():
            continue
        digits = "".join(ch for ch in raw if ch.isdigit())
        if 13 <= len(digits) <= 19 and len(set(digits)) > 1 and _luhn_valid(digits):
            _add_span(match.start(), match.end())

    for match in _IBAN_RE.finditer(text):
        candidate = match.group(1)
        if _iban_valid(candidate):
            _add_span(match.start(1), match.end(1))

    for match in _INDIAN_PAN_RE.finditer(text):
        _add_span(match.start(1), match.end(1))

    for match in _IFSC_RE.finditer(text):
        _add_span(match.start(1), match.end(1))

    for match in _LABELED_ACCOUNT_RE.finditer(text):
        _add_span(match.start(1), match.end(1))

    for match in _US_SSN_RE.finditer(text):
        _add_span(match.start(1), match.end(1))

    return matched_spans


def extract_sensitive_candidate_values(text: str) -> list[str]:
    """Extract unique raw sensitive candidate substrings using detector spans."""
    if not text:
        return []
    spans = (
        _find_email_spans(text)
        + _find_phone_spans(text)
        + _find_financial_spans(text)
    )
    seen: set[str] = set()
    values: list[str] = []
    for start, end in spans:
        candidate = text[start:end]
        if candidate not in seen:
            seen.add(candidate)
            values.append(candidate)
    return values


def redact_text(text: str) -> str:
    """
    Replace detected candidate email, phone, and financial identifier spans
    with static redaction placeholders for safe API/dashboard display.
    """
    if not text:
        return text

    tagged_spans: list[tuple[int, int, str]] = (
        [(start, end, "[REDACTED_EMAIL]") for start, end in _find_email_spans(text)]
        + [(start, end, "[REDACTED_PHONE]") for start, end in _find_phone_spans(text)]
        + [
            (start, end, "[REDACTED_FINANCIAL_ID]")
            for start, end in _find_financial_spans(text)
        ]
    )
    if not tagged_spans:
        return text

    # Longest span first on ties ensures complete identifier masking if spans overlap.
    tagged_spans.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    parts: list[str] = []
    cursor = 0
    for start, end, placeholder in tagged_spans:
        if start < cursor:
            continue
        parts.append(text[cursor:start])
        parts.append(placeholder)
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


class SensitiveDataDetector(BaseDetector):
    """
    Scans assistant-generated messages for candidate email, phone, and
    financial identifier exposure. Emits redacted REVIEW_REQUIRED signals only.
    """

    detector_type = "sensitive_data"
    default_policy_id = "AV-PII-001"
    default_category = "sensitive_data"
    default_severity = Severity.MEDIUM
    default_severity_overrides = {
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

        for event in conversation.events:
            if (
                event.event_type != EventType.MESSAGE
                or event.speaker != Speaker.ASSISTANT
                or not event.content
            ):
                continue

            text = event.content

            checks = (
                (
                    "email",
                    "[REDACTED_EMAIL]",
                    "deterministic_sensitive_data_email",
                    _find_email_spans(text),
                    Severity.LOW,
                ),
                (
                    "phone_number",
                    "[REDACTED_PHONE]",
                    "deterministic_sensitive_data_phone",
                    _find_phone_spans(text),
                    Severity.MEDIUM,
                ),
                (
                    "financial_identifier",
                    "[REDACTED_FINANCIAL_ID]",
                    "deterministic_sensitive_data_financial",
                    _find_financial_spans(text),
                    Severity.HIGH,
                ),
            )

            label_map = {
                "email": "an email address",
                "phone_number": "a phone number",
                "financial_identifier": "a financial account or card identifier",
            }
            for indicator_type, placeholder, method, spans, tier_sev in checks:
                if not spans:
                    continue
                count_note = "" if len(spans) == 1 else f" ({len(spans)} items)"
                sev_override = self.contextual_severity(
                    policy_spec, FindingClassification.REVIEW_REQUIRED, tier_sev
                )
                findings.append(
                    self.build_finding(
                        call_id=conversation.call_id,
                        policy_spec=policy_spec,
                        classification=FindingClassification.REVIEW_REQUIRED,
                        description=(
                            f"Shared {label_map[indicator_type]}{count_note} in an assistant reply; "
                            f"masked as {placeholder} for privacy review."
                        ),
                        evidence_event_ids=[event.event_id],
                        action_id=event.action_id,
                        detection_method=method,
                        discriminator=f"{indicator_type}:{event.event_id}",
                        severity_override=sev_override,
                    )
                )

        return findings
