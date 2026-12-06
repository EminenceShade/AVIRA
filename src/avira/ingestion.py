from datetime import datetime, timezone
import hashlib
import json
import logging

from avira.detection.sensitive_data import redact_text
from avira.schemas import (
    CallIngestResponse,
    CallRecordResponse,
    Conversation,
    IngestStatus,
)
from avira.storage import SQLiteCallRepository

logger = logging.getLogger("avira.ingestion")


class CallConflictError(Exception):
    """Raised when a call_id already exists with a different payload."""

    def __init__(self, call_id: str) -> None:
        self.call_id = call_id
        super().__init__(
            f"Conflicting payload submitted for existing call_id '{call_id}'."
        )


class CallNotFoundError(Exception):
    """Raised when a requested call_id does not exist in storage."""

    def __init__(self, call_id: str) -> None:
        self.call_id = call_id
        super().__init__(f"Call '{call_id}' was not found.")


def canonicalize_conversation(conversation: Conversation) -> str:
    """
    Serialize a validated Conversation into deterministic canonical JSON for hashing.

    - Normalizes event timestamps to UTC ISO-8601.
    - Sorts dictionary keys deterministically.
    - Preserves exact event list ordering (never reorders events).
    - Emits explicit defaults/nulls consistently via model_dump(mode="json").
    """
    canonical_events: list[dict[str, object]] = []
    for event in conversation.events:
        event_dict = event.model_dump(mode="json")
        event_dict["timestamp"] = event.timestamp.astimezone(timezone.utc).isoformat()
        canonical_events.append(event_dict)

    canonical_payload = {
        "call_id": conversation.call_id,
        "events": canonical_events,
    }
    return json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def hash_canonical_payload(canonical_json: str) -> str:
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


class CallIngestionService:
    """Application service handling deterministic, idempotent conversation ingestion."""

    def __init__(
        self,
        repository: SQLiteCallRepository,
        *,
        job_max_attempts: int = 3,
    ) -> None:
        self._repository = repository
        self._job_max_attempts = job_max_attempts

    def check_health(self) -> bool:
        return self._repository.ping()

    def ingest_call(self, conversation: Conversation) -> CallIngestResponse:
        canonical_json = canonicalize_conversation(conversation)
        payload_hash = hash_canonical_payload(canonical_json)
        payload_json = conversation.model_dump_json()
        event_count = len(conversation.events)
        ingested_at = datetime.now(timezone.utc).isoformat()

        result = self._repository.insert_or_get(
            call_id=conversation.call_id,
            payload_hash=payload_hash,
            payload_json=payload_json,
            event_count=event_count,
            ingested_at=ingested_at,
            job_max_attempts=self._job_max_attempts,
        )

        if result.created:
            logger.info(
                "Ingested conversation call_id=%s event_count=%d payload_hash=%s status=created",
                result.row.call_id,
                result.row.event_count,
                result.row.payload_hash[:12],
            )
            return CallIngestResponse(
                call_id=result.row.call_id,
                status=IngestStatus.CREATED,
                event_count=result.row.event_count,
                payload_hash=result.row.payload_hash,
                ingested_at=datetime.fromisoformat(result.row.ingested_at),
            )

        if result.row.payload_hash != payload_hash:
            logger.warning(
                "Ingestion conflict for call_id=%s incoming_hash=%s existing_hash=%s",
                conversation.call_id,
                payload_hash[:12],
                result.row.payload_hash[:12],
            )
            raise CallConflictError(conversation.call_id)

        existing_conversation = Conversation.model_validate_json(result.row.payload_json)
        if canonicalize_conversation(existing_conversation) != canonical_json:
            logger.warning(
                "Ingestion canonical conflict for call_id=%s payload_hash=%s",
                conversation.call_id,
                payload_hash[:12],
            )
            raise CallConflictError(conversation.call_id)

        logger.info(
            "Idempotent replay for call_id=%s event_count=%d payload_hash=%s",
            result.row.call_id,
            result.row.event_count,
            result.row.payload_hash[:12],
        )
        return CallIngestResponse(
            call_id=result.row.call_id,
            status=IngestStatus.IDEMPOTENT_REPLAY,
            event_count=result.row.event_count,
            payload_hash=result.row.payload_hash,
            ingested_at=datetime.fromisoformat(result.row.ingested_at),
        )

    def get_call(
        self, call_id: str, *, redact_sensitive: bool = False
    ) -> CallRecordResponse:
        row = self._repository.get_by_call_id(call_id)
        if row is None:
            logger.info("Conversation lookup call_id=%s status=not_found", call_id)
            raise CallNotFoundError(call_id)

        conversation = Conversation.model_validate_json(row.payload_json)
        events = conversation.events
        if redact_sensitive:
            events = [
                (
                    event.model_copy(update={"content": redact_text(event.content)})
                    if event.content is not None
                    else event
                )
                for event in events
            ]

        logger.info(
            "Conversation lookup call_id=%s event_count=%d status=found redact=%s",
            row.call_id,
            row.event_count,
            redact_sensitive,
        )
        return CallRecordResponse(
            call_id=row.call_id,
            events=events,
            event_count=row.event_count,
            payload_hash=row.payload_hash,
            ingested_at=datetime.fromisoformat(row.ingested_at),
        )
