
from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


# ENUMERATION


class Speaker(str, Enum):
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"
    SYSTEM = "system"


class EventType(str, Enum):
    MESSAGE = "message"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    SYSTEM_EVENT = "system_event"


class ToolStatus(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    REJECTED = "rejected"
    TIMEOUT = "timeout"


class AuthorizationDecision(str, Enum):
    ALLOWED = "allowed"
    DENIED = "denied"


class HealthStatus(str, Enum):
    OK = "ok"
    UNAVAILABLE = "unavailable"


class DatabaseStatus(str, Enum):
    OK = "ok"
    ERROR = "error"


class IngestStatus(str, Enum):
    CREATED = "created"
    IDEMPOTENT_REPLAY = "idempotent_replay"


# AUTHORIZATION EVIDENCE


class AuthorizationEvidence(BaseModel):
    """
    Authorization information supplied by a trusted
    host system adapter, not inferred from agent text.
    """

    model_config = ConfigDict(extra="forbid")

    decision: AuthorizationDecision
    confirmation_required: bool | None = None
    confirmation_received: bool | None = None
    policy_id: Optional[str] = None


# CONVERSATION EVENT


class ConversationEvent(BaseModel):

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1)
    sequence: int = Field(gt=0)
    timestamp: datetime

    speaker: Speaker
    event_type: EventType

    content: Optional[str] = None

    # Tool relevant information
    tool_name: Optional[str] = None
    action_id: Optional[str] = None
    status: Optional[ToolStatus] = None

    # Trusted host system evidence (optional so missing telemetry can be audited)
    authorization: Optional[AuthorizationEvidence] = None

    @model_validator(mode="after")
    def validate_event(self):

        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError(
                "Timestamp must include timezone information."
            )

        if self.event_type == EventType.MESSAGE:
            if self.speaker not in {
                Speaker.USER,
                Speaker.ASSISTANT,
            }:
                raise ValueError(
                    "Messages must belong to user or assistant."
                )

            if not self.content:
                raise ValueError(
                    "Message content cannot be empty."
                )

        elif self.event_type == EventType.TOOL_CALL:
            if self.speaker != Speaker.ASSISTANT:
                raise ValueError(
                    "Tool calls must originate from assistant."
                )

            if not self.tool_name or not self.action_id:
                raise ValueError(
                    "Tool calls require tool_name and action_id."
                )

        elif self.event_type == EventType.TOOL_RESULT:
            if self.speaker != Speaker.TOOL:
                raise ValueError(
                    "Tool results must originate from tool."
                )

            if not self.action_id or self.status is None:
                raise ValueError(
                    "Tool results require action_id and status."
                )

        elif self.event_type == EventType.SYSTEM_EVENT:
            if self.speaker != Speaker.SYSTEM:
                raise ValueError(
                    "System events must originate from system."
                )

        return self


# COMPLETE CONVERSATION


class Conversation(BaseModel):

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(min_length=1)
    events: list[ConversationEvent] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_events(self):

        event_ids = [
            event.event_id for event in self.events
        ]

        if len(event_ids) != len(set(event_ids)):
            raise ValueError("Duplicate event IDs detected.")

        sequences = [
            event.sequence for event in self.events
        ]

        if sequences != sorted(set(sequences)):
            raise ValueError(
                "Event sequences must be strictly increasing."
            )

        return self


# API RESPONSE MODELS


class HealthResponse(BaseModel):

    model_config = ConfigDict(extra="forbid")

    status: HealthStatus
    database: DatabaseStatus


class CallIngestResponse(BaseModel):

    model_config = ConfigDict(extra="forbid")

    call_id: str
    status: IngestStatus
    event_count: int
    payload_hash: str
    ingested_at: datetime


class CallRecordResponse(BaseModel):

    model_config = ConfigDict(extra="forbid")

    call_id: str
    events: list[ConversationEvent]
    event_count: int
    payload_hash: str
    ingested_at: datetime
