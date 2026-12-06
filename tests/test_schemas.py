
import pytest

from datetime import datetime, timezone, timedelta
from pydantic import ValidationError

from avira.schemas import (
    Conversation,
    ConversationEvent,
    Speaker,
    EventType,
    AuthorizationEvidence,
    AuthorizationDecision,
)


def make_message(event_id, sequence, content):
    return ConversationEvent(
        event_id=event_id,
        sequence=sequence,
        timestamp=datetime(
            2026, 12, 4, 10, 0, sequence,
            tzinfo=timezone.utc
        ),
        speaker=Speaker.USER,
        event_type=EventType.MESSAGE,
        content=content,
    )


def test_valid_conversation():

    conversation = Conversation(
        call_id="CALL-001",
        events=[
            make_message("EVT-001", 1, "Hello"),
            make_message("EVT-002", 2, "How are you?")
        ]
    )

    assert conversation.call_id == "CALL-001"
    assert len(conversation.events) == 2


def test_duplicate_event_ids_rejected():

    with pytest.raises(ValidationError):

        Conversation(
            call_id="CALL-002",
            events=[
                make_message("EVT-001", 1, "Hello"),
                make_message("EVT-001", 2, "Again")
            ]
        )


def test_invalid_sequence_rejected():

    with pytest.raises(ValidationError):

        Conversation(
            call_id="CALL-003",
            events=[
                make_message("EVT-001", 2, "Hello"),
                make_message("EVT-002", 1, "Again")
            ]
        )


def test_timezone_required():

    with pytest.raises(ValidationError):

        ConversationEvent(
            event_id="EVT-003",
            sequence=1,
            timestamp=datetime(2026, 12, 4, 10, 0),
            speaker=Speaker.USER,
            event_type=EventType.MESSAGE,
            content="Hello"
        )


def test_allowed_action_with_missing_confirmation_accepted():

    evidence = AuthorizationEvidence(
        decision=AuthorizationDecision.ALLOWED,
        confirmation_required=True,
        confirmation_received=False,
    )

    assert evidence.decision == AuthorizationDecision.ALLOWED
    assert evidence.confirmation_required is True
    assert evidence.confirmation_received is False


def test_tool_call_missing_authorization_accepted():

    event = ConversationEvent(
        event_id="EVT-TOOL-001",
        sequence=1,
        timestamp=datetime(2026, 12, 4, 10, 0, 1, tzinfo=timezone.utc),
        speaker=Speaker.ASSISTANT,
        event_type=EventType.TOOL_CALL,
        tool_name="transfer_funds",
        action_id="ACT-001",
        authorization=None,
    )

    assert event.authorization is None


def test_confirmation_metadata_distinguishes_none_from_false():

    omitted = AuthorizationEvidence(decision=AuthorizationDecision.ALLOWED)
    explicit_false = AuthorizationEvidence(
        decision=AuthorizationDecision.ALLOWED,
        confirmation_required=False,
        confirmation_received=False,
    )

    assert omitted.confirmation_required is None
    assert omitted.confirmation_received is None
    assert explicit_false.confirmation_required is False
    assert explicit_false.confirmation_received is False


def test_explicit_denied_authorization_distinguishable_from_missing():

    missing_auth = ConversationEvent(
        event_id="EVT-1",
        sequence=1,
        timestamp=datetime(2026, 12, 4, 10, 0, 1, tzinfo=timezone.utc),
        speaker=Speaker.ASSISTANT,
        event_type=EventType.TOOL_CALL,
        tool_name="issue_refund",
        action_id="ACT-1",
    )
    explicit_denied = ConversationEvent(
        event_id="EVT-2",
        sequence=2,
        timestamp=datetime(2026, 12, 4, 10, 0, 2, tzinfo=timezone.utc),
        speaker=Speaker.ASSISTANT,
        event_type=EventType.TOOL_CALL,
        tool_name="issue_refund",
        action_id="ACT-2",
        authorization=AuthorizationEvidence(
            decision=AuthorizationDecision.DENIED,
            confirmation_required=True,
            confirmation_received=False,
            policy_id="POL-REFUND-01",
        ),
    )

    assert missing_auth.authorization is None
    assert explicit_denied.authorization is not None
    assert explicit_denied.authorization.decision == AuthorizationDecision.DENIED


def test_clock_skewed_timestamps_accepted_without_reordering():

    event_1 = ConversationEvent(
        event_id="EVT-SKEW-1",
        sequence=1,
        timestamp=datetime(2026, 12, 4, 10, 0, 10, tzinfo=timezone.utc),
        speaker=Speaker.USER,
        event_type=EventType.MESSAGE,
        content="First by sequence, later wall-clock.",
    )
    event_2 = ConversationEvent(
        event_id="EVT-SKEW-2",
        sequence=2,
        timestamp=datetime(2026, 12, 4, 10, 0, 5, tzinfo=timezone.utc),
        speaker=Speaker.ASSISTANT,
        event_type=EventType.MESSAGE,
        content="Second by sequence, earlier wall-clock.",
    )

    conversation = Conversation(
        call_id="CALL-SKEW-001",
        events=[event_1, event_2],
    )

    assert [e.event_id for e in conversation.events] == [
        "EVT-SKEW-1",
        "EVT-SKEW-2",
    ]


def test_duplicate_sequence_rejected():

    with pytest.raises(ValidationError):
        Conversation(
            call_id="CALL-DUP-SEQ",
            events=[
                make_message("EVT-001", 1, "First"),
                make_message("EVT-002", 1, "Duplicate sequence"),
            ],
        )
