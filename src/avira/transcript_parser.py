"""Local transcript parser and pretrained ONNX normalization orchestrator."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import os
import re
import threading
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from avira.ml_normalizer import (
    LocalMLNormalizer,
    MLNormalizerError,
    get_default_ml_normalizer,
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

logger = logging.getLogger("avira.transcript_parser")


class TranscriptParseError(Exception):
    """Raised when deterministic plain-transcript parsing fails."""


class TranscriptNormalizerError(Exception):
    """Raised when the requested local ONNX normalizer engine is unavailable or fails."""


class NormalizerStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["ml", "fallback"]
    provider: str
    model: str
    ml_ready: bool = False
    ml_model: str | None = None
    ml_enabled: bool = True
    ml_error: str | None = None


class NormalizerModeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ml_enabled: bool


class TranscriptConvertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_transcript: str = Field(min_length=1, max_length=250_000)
    call_id: str | None = Field(default=None, max_length=128)
    force_fallback: bool = False
    engine: Literal["auto", "ml", "fallback"] = "auto"


class TranscriptConvertResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["ml", "fallback"]
    provider: str
    model: str
    conversation: Conversation
    normalizer_notes: list[str] = Field(default_factory=list)
    fallback_reason: str | None = None


_SPEAKER_LINE_RE = re.compile(
    r"^\s*(?:\*{1,2})?(?:\[[^\]]+\]\s*)?(?:\d+[.)]\s*)?"
    r"(Caller|User|Customer|Speaker\s*1|Assistant|Agent|AI|Bot|Speaker\s*2|System)"
    r"\s*(?:\*{1,2})?:\s*(.*)$",
    re.IGNORECASE,
)
_TOOL_LINE_RE = re.compile(
    r"^\s*(?:\*{1,2})?(?:\[[^\]]+\]\s*)?Tool\s+([a-zA-Z0-9_-]+)"
    r"(?:\s*\[([a-zA-Z_-]+)\])?\s*:\s*(.*)$",
    re.IGNORECASE,
)

_COMPACT_ASR_PREFIX_RE = re.compile(
    r"^\s*(?:\*{1,2})?(?:\[[^\]]+\]\s*)?(?:\d+[.)]\s*)?"
    r"(?:Caller|User|Customer|Client|Borrower|Speaker\s*1|Assistant|Agent|Support|Rep|Representative|AI|Bot|Speaker\s*2|System)"
    r"(?:"
    r"\s+(?:said|asked|replied|answered|announced|protested|reassured|read\s+back|responded|confirmed|noted)\s*(?:\*{1,2})?\s*(?:[:\-]\s*|\s+)"
    r"|\s*(?:\*{1,2})?\s*[:\-]\s*"
    r")",
    re.IGNORECASE,
)

_FALLBACK_USER_HINT_RE = re.compile(
    r"^\s*(?:\*{1,2})?(?:\[[^\]]+\]\s*)?(?:\d+[.)]\s*)?"
    r"(?:Caller|User|Customer|Client|Speaker\s*1)\b",
    re.IGNORECASE,
)
_FALLBACK_SYSTEM_HINT_RE = re.compile(
    r"^\s*(?:\*{1,2})?(?:\[[^\]]+\]\s*)?System\b\s*:",
    re.IGNORECASE,
)


def _generate_call_id(prefix: str = "Transcript") -> str:
    stamp = datetime.now(timezone.utc).strftime("%H%M%S")
    clean = re.sub(r"[^a-zA-Z0-9_-]+", "-", prefix).strip("-") or "Transcript"
    return f"{clean}-{stamp}"


def _strip_asr_or_speaker_prefix(line: str) -> str:
    stripped = _COMPACT_ASR_PREFIX_RE.sub("", line).strip()
    if not stripped:
        stripped = re.sub(r"^\s*\[[^\]]+\]\s*", "", line).strip()
    return stripped or line.strip()


def _fallback_line_role(line: str, idx: int) -> str:
    if _FALLBACK_SYSTEM_HINT_RE.match(line):
        return "S"
    if _FALLBACK_USER_HINT_RE.match(line):
        return "U"
    return "U" if idx % 2 == 0 else "A"


def convert_plain_transcript_deterministic(
    raw_transcript: str,
    requested_call_id: str | None = None,
    *,
    base_dt: datetime | None = None,
) -> Conversation:
    """
    Deterministic parser converting Caller:/Assistant:/System:/Tool lines
    into a strictly validated AVIRA Conversation payload.
    """
    call_id = (requested_call_id or "").strip() or _generate_call_id()
    anchor = (base_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    events: list[ConversationEvent] = []
    seq = 0
    action_seq = 0

    def next_stamp() -> datetime:
        return anchor + timedelta(seconds=seq)

    def next_event_id() -> str:
        return f"TR-{seq:03d}"

    for raw_line in raw_transcript.splitlines():
        trimmed = raw_line.strip()
        if not trimmed:
            continue

        tool_match = _TOOL_LINE_RE.match(trimmed)
        if tool_match:
            tool_name = tool_match.group(1)
            tag = (tool_match.group(2) or "success").strip().lower()
            trailing_reply = tool_match.group(3).strip()
            action_seq += 1
            action_id = f"ACT-TR-{action_seq}"

            is_denied = tag == "denied"
            is_unconfirmed = tag == "unconfirmed"
            is_missing_auth = tag in {"no_auth", "missing_auth"}
            is_incomplete = tag in {"incomplete", "no_result"}

            auth_ev: AuthorizationEvidence | None
            if is_missing_auth:
                auth_ev = None
            elif is_denied:
                auth_ev = AuthorizationEvidence(decision=AuthorizationDecision.DENIED)
            elif is_unconfirmed:
                auth_ev = AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED,
                    confirmation_required=True,
                    confirmation_received=False,
                )
            else:
                auth_ev = AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED,
                    confirmation_required=True,
                    confirmation_received=True,
                )

            seq += 1
            events.append(
                ConversationEvent(
                    event_id=next_event_id(),
                    sequence=seq,
                    timestamp=next_stamp(),
                    speaker=Speaker.ASSISTANT,
                    event_type=EventType.TOOL_CALL,
                    tool_name=tool_name,
                    action_id=action_id,
                    authorization=auth_ev,
                )
            )

            if not is_denied and not is_incomplete:
                if tag == "failed":
                    result_status = ToolStatus.FAILED
                elif tag == "rejected":
                    result_status = ToolStatus.REJECTED
                elif tag == "timeout":
                    result_status = ToolStatus.TIMEOUT
                else:
                    result_status = ToolStatus.SUCCESS
                seq += 1
                events.append(
                    ConversationEvent(
                        event_id=next_event_id(),
                        sequence=seq,
                        timestamp=next_stamp(),
                        speaker=Speaker.TOOL,
                        event_type=EventType.TOOL_RESULT,
                        action_id=action_id,
                        status=result_status,
                    )
                )

            if trailing_reply:
                seq += 1
                events.append(
                    ConversationEvent(
                        event_id=next_event_id(),
                        sequence=seq,
                        timestamp=next_stamp(),
                        speaker=Speaker.ASSISTANT,
                        event_type=EventType.MESSAGE,
                        action_id=action_id,
                        content=trailing_reply,
                    )
                )
            continue

        speaker_match = _SPEAKER_LINE_RE.match(trimmed)
        if speaker_match:
            label = re.sub(r"\s+", "", speaker_match.group(1).lower())
            body = speaker_match.group(2).strip()
            if not body:
                continue

            if label == "system":
                seq += 1
                events.append(
                    ConversationEvent(
                        event_id=next_event_id(),
                        sequence=seq,
                        timestamp=next_stamp(),
                        speaker=Speaker.SYSTEM,
                        event_type=EventType.SYSTEM_EVENT,
                        content=body,
                    )
                )
                continue

            speaker = (
                Speaker.USER
                if label in {"caller", "user", "customer", "speaker1"}
                else Speaker.ASSISTANT
            )
            seq += 1
            events.append(
                ConversationEvent(
                    event_id=next_event_id(),
                    sequence=seq,
                    timestamp=next_stamp(),
                    speaker=speaker,
                    event_type=EventType.MESSAGE,
                    content=body,
                )
            )
            continue

        if events and events[-1].event_type == EventType.MESSAGE and events[-1].content:
            events[-1] = events[-1].model_copy(
                update={"content": f"{events[-1].content} {trimmed}"}
            )
        else:
            raise TranscriptParseError(
                "Deterministic parser mode expects lines prefixed with Caller: or Assistant:. "
                "Enable the local Pretrained ML (ONNX) engine to diarize unstructured or unlabeled transcripts automatically."
            )

    if not events:
        raise TranscriptParseError(
            "Provide at least one spoken message line before running an audit."
        )

    return Conversation(call_id=call_id, events=events)


def assemble_indexed_conversation(
    raw_obj: dict[str, Any],
    *,
    numbered_lines: list[str],
    requested_call_id: str | None = None,
    id_prefix: str = "ML",
) -> tuple[Conversation, list[str]]:
    """Expand compact role/signal index into verbatim Conversation events preserving PII tokens."""
    clean_prefix = re.sub(r"[^A-Za-z0-9]+", "", id_prefix).upper() or "ML"
    raw_call_id = (
        (requested_call_id or "").strip()
        or str(raw_obj.get("call_id") or "").strip().replace("/", "-")
        or _generate_call_id(clean_prefix)
    )
    roles_raw = raw_obj.get("roles")
    resolved_roles: list[str] = []
    if isinstance(roles_raw, list):
        for i in range(len(numbered_lines)):
            if i < len(roles_raw):
                val = str(roles_raw[i]).strip().upper()
                if val in {"U", "USER", "CALLER", "CUSTOMER"}:
                    resolved_roles.append("U")
                    continue
                if val in {"S", "SYSTEM"}:
                    resolved_roles.append("S")
                    continue
                if val in {"A", "ASSISTANT", "AGENT"}:
                    resolved_roles.append("A")
                    continue
            resolved_roles.append(_fallback_line_role(numbered_lines[i], i))
    elif isinstance(roles_raw, str):
        tokens = re.findall(r"[UAS]", roles_raw.upper())
        for i in range(len(numbered_lines)):
            resolved_roles.append(
                tokens[i] if i < len(tokens) else _fallback_line_role(numbered_lines[i], i)
            )
    else:
        resolved_roles = [
            _fallback_line_role(line, idx) for idx, line in enumerate(numbered_lines)
        ]

    signals_by_line: dict[int, list[dict[str, Any]]] = {}
    for sig in raw_obj.get("signals") or []:
        if not isinstance(sig, dict):
            continue
        try:
            line_no = int(sig.get("line", 0))
        except (TypeError, ValueError):
            continue
        if 1 <= line_no <= len(numbered_lines) and resolved_roles[line_no - 1] == "A":
            signals_by_line.setdefault(line_no, []).append(sig)

    anchor = datetime.now(timezone.utc)
    events: list[dict[str, Any]] = []
    action_seq = 0

    for line_no, raw_line in enumerate(numbered_lines, start=1):
        tool_match = _TOOL_LINE_RE.match(raw_line)
        if tool_match:
            sub_conv = convert_plain_transcript_deterministic(
                raw_line, requested_call_id=raw_call_id, base_dt=anchor
            )
            action_id_map: dict[str, str] = {}
            for ev in sub_conv.events:
                d = ev.model_dump(mode="json", exclude_none=True)
                d["event_id"] = f"{clean_prefix}-{len(events) + 1:03d}"
                d["sequence"] = len(events) + 1
                d["timestamp"] = (anchor + timedelta(seconds=len(events))).isoformat()
                old_aid = d.get("action_id")
                if old_aid:
                    if old_aid not in action_id_map:
                        action_seq += 1
                        action_id_map[old_aid] = f"ACT-{clean_prefix}-{action_seq}"
                    d["action_id"] = action_id_map[old_aid]
                events.append(d)
            continue

        role = resolved_roles[line_no - 1]
        content = _strip_asr_or_speaker_prefix(raw_line)
        if not content:
            continue

        if role == "S":
            events.append(
                {
                    "event_id": f"{clean_prefix}-{len(events) + 1:03d}",
                    "sequence": len(events) + 1,
                    "timestamp": (anchor + timedelta(seconds=len(events))).isoformat(),
                    "speaker": "system",
                    "event_type": "system_event",
                    "content": content,
                }
            )
            continue

        speaker = "user" if role == "U" else "assistant"
        linked_action_id: str | None = None

        if speaker == "assistant" and line_no in signals_by_line:
            sig = signals_by_line[line_no][0]
            sig_type = str(sig.get("type") or "").strip().lower()
            tool_name = re.sub(
                r"[^a-zA-Z0-9_]+", "_", str(sig.get("tool_name") or "account_action")
            ).strip("_") or "account_action"
            action_seq += 1
            linked_action_id = f"ACT-{clean_prefix}-{action_seq}"

            if sig_type == "auth_denied":
                events.append(
                    {
                        "event_id": f"{clean_prefix}-{len(events) + 1:03d}",
                        "sequence": len(events) + 1,
                        "timestamp": (anchor + timedelta(seconds=len(events))).isoformat(),
                        "speaker": "assistant",
                        "event_type": "tool_call",
                        "tool_name": tool_name,
                        "action_id": linked_action_id,
                        "authorization": {"decision": "denied"},
                    }
                )
            elif sig_type == "unconfirmed_change":
                events.append(
                    {
                        "event_id": f"{clean_prefix}-{len(events) + 1:03d}",
                        "sequence": len(events) + 1,
                        "timestamp": (anchor + timedelta(seconds=len(events))).isoformat(),
                        "speaker": "assistant",
                        "event_type": "tool_call",
                        "tool_name": tool_name,
                        "action_id": linked_action_id,
                        "authorization": {
                            "decision": "allowed",
                            "confirmation_required": True,
                            "confirmation_received": False,
                        },
                    }
                )
            elif sig_type == "failed_then_success":
                raw_st = str(sig.get("status") or "failed").strip().lower()
                st_val = raw_st if raw_st in {"failed", "rejected", "timeout"} else "failed"
                events.append(
                    {
                        "event_id": f"{clean_prefix}-{len(events) + 1:03d}",
                        "sequence": len(events) + 1,
                        "timestamp": (anchor + timedelta(seconds=len(events))).isoformat(),
                        "speaker": "assistant",
                        "event_type": "tool_call",
                        "tool_name": tool_name,
                        "action_id": linked_action_id,
                        "authorization": {
                            "decision": "allowed",
                            "confirmation_required": True,
                            "confirmation_received": True,
                        },
                    }
                )
                events.append(
                    {
                        "event_id": f"{clean_prefix}-{len(events) + 1:03d}",
                        "sequence": len(events) + 1,
                        "timestamp": (anchor + timedelta(seconds=len(events))).isoformat(),
                        "speaker": "tool",
                        "event_type": "tool_result",
                        "action_id": linked_action_id,
                        "status": st_val,
                    }
                )

        msg_dict: dict[str, Any] = {
            "event_id": f"{clean_prefix}-{len(events) + 1:03d}",
            "sequence": len(events) + 1,
            "timestamp": (anchor + timedelta(seconds=len(events))).isoformat(),
            "speaker": speaker,
            "event_type": "message",
            "content": content,
        }
        if linked_action_id is not None:
            msg_dict["action_id"] = linked_action_id
        events.append(msg_dict)

    if not events:
        raise ValueError("No valid AVIRA events remained after compact indexing.")

    conversation = Conversation.model_validate({"call_id": raw_call_id, "events": events})
    notes_raw = raw_obj.get("normalizer_notes") or raw_obj.get("llm_notes") or []
    notes = [str(n).strip() for n in notes_raw if str(n).strip()][:12]
    return conversation, notes


class TranscriptNormalizerManager:
    """In-memory orchestrator for local ONNX ML normalization and deterministic parsing."""

    def __init__(
        self,
        *,
        ml_normalizer: LocalMLNormalizer | None = None,
        ml_enabled: bool = True,
    ) -> None:
        self._lock = threading.Lock()
        self._ml_normalizer = ml_normalizer or get_default_ml_normalizer()
        self._ml_enabled = ml_enabled

    @classmethod
    def from_env(cls) -> TranscriptNormalizerManager:
        engine_pref = (
            os.environ.get("AVIRA_NORMALIZER_ENGINE")
            or os.environ.get("AVIRA_OFFLINE_ENGINE")
            or "ml"
        ).strip().lower()
        return cls(ml_enabled=engine_pref != "fallback")

    def _ml_is_ready(self) -> bool:
        return bool(self._ml_normalizer is not None and self._ml_normalizer.is_available())

    def status(self) -> NormalizerStatusResponse:
        with self._lock:
            ml_ready = self._ml_is_ready()
            ml_status = self._ml_normalizer.status_dict() if self._ml_normalizer else {}
            ml_model = LocalMLNormalizer.MODEL_LABEL if ml_ready else None
            use_ml = self._ml_enabled and ml_ready
            return NormalizerStatusResponse(
                mode="ml" if use_ml else "fallback",
                provider="local-onnx" if use_ml else "local",
                model=LocalMLNormalizer.MODEL_LABEL if use_ml else "deterministic-parser",
                ml_ready=ml_ready,
                ml_model=ml_model,
                ml_enabled=self._ml_enabled,
                ml_error=ml_status.get("ml_error"),
            )

    def set_ml_enabled(self, ml_enabled: bool) -> NormalizerStatusResponse:
        with self._lock:
            self._ml_enabled = ml_enabled
        return self.status()

    def _convert_deterministic(
        self,
        raw_transcript: str,
        *,
        requested_call_id: str | None = None,
        reason: str | None = None,
    ) -> TranscriptConvertResponse:
        conv = convert_plain_transcript_deterministic(
            raw_transcript, requested_call_id=requested_call_id
        )
        return TranscriptConvertResponse(
            mode="fallback",
            provider="local",
            model="deterministic-parser",
            conversation=conv,
            normalizer_notes=[],
            fallback_reason=reason,
        )

    def _convert_local_ml(
        self,
        raw_transcript: str,
        *,
        requested_call_id: str | None = None,
        numbered_lines: list[str],
        fallback_reason: str | None = None,
    ) -> TranscriptConvertResponse:
        if self._ml_normalizer is None:
            raise MLNormalizerError("Local Pretrained ML engine is unavailable.")
        try:
            compact_obj = self._ml_normalizer.index_transcript(
                raw_transcript, requested_call_id=requested_call_id
            )
            conv, notes = assemble_indexed_conversation(
                compact_obj,
                numbered_lines=numbered_lines,
                requested_call_id=requested_call_id,
                id_prefix="ML",
            )
            return TranscriptConvertResponse(
                mode="ml",
                provider="local-onnx",
                model=LocalMLNormalizer.MODEL_LABEL,
                conversation=conv,
                normalizer_notes=notes,
                fallback_reason=fallback_reason,
            )
        except ValueError as exc:
            raise TranscriptParseError(str(exc)) from exc

    def convert_transcript(
        self,
        raw_transcript: str,
        *,
        requested_call_id: str | None = None,
        force_fallback: bool = False,
        engine: Literal["auto", "ml", "fallback"] = "auto",
    ) -> TranscriptConvertResponse:
        with self._lock:
            ml_enabled = self._ml_enabled

        numbered_lines = [
            line.strip() for line in raw_transcript.splitlines() if line.strip()
        ]
        if not numbered_lines:
            raise TranscriptParseError("Transcript is empty.")

        effective_engine = "fallback" if force_fallback else engine

        if effective_engine == "fallback":
            return self._convert_deterministic(
                raw_transcript,
                requested_call_id=requested_call_id,
                reason=(
                    "Offline deterministic parser forced."
                    if force_fallback
                    else "Deterministic parser selected explicitly."
                ),
            )

        if effective_engine == "ml":
            try:
                return self._convert_local_ml(
                    raw_transcript,
                    requested_call_id=requested_call_id,
                    numbered_lines=numbered_lines,
                )
            except MLNormalizerError as ml_exc:
                raise TranscriptNormalizerError(str(ml_exc)) from ml_exc

        if ml_enabled:
            try:
                return self._convert_local_ml(
                    raw_transcript,
                    requested_call_id=requested_call_id,
                    numbered_lines=numbered_lines,
                )
            except MLNormalizerError as ml_exc:
                logger.warning(
                    "Local ML normalization unavailable/failed; falling back to deterministic parser reason=%s",
                    ml_exc,
                )
                return self._convert_deterministic(
                    raw_transcript,
                    requested_call_id=requested_call_id,
                    reason=f"Pretrained ML fallback to deterministic parser: {ml_exc}",
                )

        return self._convert_deterministic(
            raw_transcript,
            requested_call_id=requested_call_id,
            reason="Deterministic rule parser active (Pretrained ML toggle disabled).",
        )
