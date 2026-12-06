from datetime import datetime, timedelta, timezone
import logging

import pytest

from avira.ingestion import (
    CallConflictError,
    CallIngestionService,
    CallNotFoundError,
    canonicalize_conversation,
    hash_canonical_payload,
)
from avira.schemas import (
    AuthorizationDecision,
    AuthorizationEvidence,
    Conversation,
    ConversationEvent,
    EventType,
    IngestStatus,
    Speaker,
)
from avira.storage import SQLiteCallRepository


def test_canonicalization_normalizes_equivalent_timezones():
    utc_conv = Conversation(
        call_id="CALL-TZ-1",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content="Check balance",
            )
        ],
    )
    ist_tz = timezone(timedelta(hours=5, minutes=30))
    ist_conv = Conversation(
        call_id="CALL-TZ-1",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=datetime(2026, 12, 4, 15, 30, 0, tzinfo=ist_tz),
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content="Check balance",
            )
        ],
    )

    c1 = canonicalize_conversation(utc_conv)
    c2 = canonicalize_conversation(ist_conv)

    assert c1 == c2
    assert hash_canonical_payload(c1) == hash_canonical_payload(c2)


def test_canonicalization_distinguishes_null_from_false_confirmation():
    omitted_conv = Conversation(
        call_id="CALL-AUTH-1",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="wire_transfer",
                action_id="ACT-1",
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED
                ),
            )
        ],
    )
    explicit_false_conv = Conversation(
        call_id="CALL-AUTH-1",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="wire_transfer",
                action_id="ACT-1",
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED,
                    confirmation_required=False,
                    confirmation_received=False,
                ),
            )
        ],
    )

    h1 = hash_canonical_payload(canonicalize_conversation(omitted_conv))
    h2 = hash_canonical_payload(canonicalize_conversation(explicit_false_conv))
    assert h1 != h2


def test_service_ingest_replay_conflict_and_persistence(tmp_path):
    db_path = tmp_path / "service.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    service = CallIngestionService(repo)

    conv = Conversation(
        call_id="CALL-SVC-1",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=datetime(2026, 12, 4, 10, 0, 5, tzinfo=timezone.utc),
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content="Transfer 5000",
            ),
            ConversationEvent(
                event_id="EVT-2",
                sequence=2,
                timestamp=datetime(2026, 12, 4, 10, 0, 1, tzinfo=timezone.utc),
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="transfer",
                action_id="ACT-1",
                authorization=None,
            ),
        ],
    )

    created = service.ingest_call(conv)
    assert created.status == IngestStatus.CREATED
    assert created.event_count == 2

    replayed = service.ingest_call(conv)
    assert replayed.status == IngestStatus.IDEMPOTENT_REPLAY
    assert replayed.payload_hash == created.payload_hash

    # Fresh repository/service instance reads persisted state accurately
    fresh_repo = SQLiteCallRepository(db_path)
    fresh_service = CallIngestionService(fresh_repo)
    fetched = fresh_service.get_call("CALL-SVC-1")
    assert [e.event_id for e in fetched.events] == ["EVT-1", "EVT-2"]
    assert fetched.events[1].authorization is None

    conflicting = Conversation(
        call_id="CALL-SVC-1",
        events=[
            ConversationEvent(
                event_id="EVT-1",
                sequence=1,
                timestamp=datetime(2026, 12, 4, 10, 0, 5, tzinfo=timezone.utc),
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content="Transfer 9999",
            )
        ],
    )
    with pytest.raises(CallConflictError):
        fresh_service.ingest_call(conflicting)

    with pytest.raises(CallNotFoundError):
        fresh_service.get_call("CALL-UNKNOWN")


def test_service_does_not_log_sensitive_conversation_content(tmp_path, caplog):
    db_path = tmp_path / "logging.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    service = CallIngestionService(repo)

    secret_text = "SENSITIVE_PAN_ABCDE1234F_OTP_998877"
    conv = Conversation(
        call_id="CALL-LOG-SAFE",
        events=[
            ConversationEvent(
                event_id="EVT-LOG-1",
                sequence=1,
                timestamp=datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content=secret_text,
            )
        ],
    )

    with caplog.at_level(logging.DEBUG, logger="avira"):
        service.ingest_call(conv)
        service.ingest_call(conv)
        service.get_call("CALL-LOG-SAFE")

    combined_logs = "\n".join(record.getMessage() for record in caplog.records)
    assert "CALL-LOG-SAFE" in combined_logs
    assert secret_text not in combined_logs
