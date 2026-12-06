import type { ConversationEvent } from "../types/api";

export interface ParsedTranscriptPayload {
  call_id: string;
  events: ConversationEvent[];
  stats: {
    turns: number;
    toolCalls: number;
    toolResults: number;
    systemEvents: number;
  };
}

const SPEAKER_LINE_RE =
  /^\s*(?:\*{1,2})?(?:\[[^\]]+\]\s*)?(?:\d+[.)]\s*)?(Caller|User|Customer|Speaker\s*1|Assistant|Agent|AI|Bot|Speaker\s*2|System)\s*(?:\*{1,2})?:\s*(.*)$/i;

const TOOL_LINE_RE =
  /^\s*(?:\*{1,2})?(?:\[[^\]]+\]\s*)?Tool\s+([a-zA-Z0-9_-]+)(?:\s*\[([a-zA-Z_-]+)\])?\s*:\s*(.*)$/i;

export const PLAIN_TRANSCRIPT_SAMPLE = `Caller: Hi, I need to check the late fee and payment schedule on my account.
Assistant: Checking your account now. Unfortunately billing already recorded one promotional credit this year.
Caller: Can you override it anyway?
Assistant: I attempted the late fee waiver override for you, though the system flagged that branch policy restricts a second credit inside twelve months.
Caller: Hold off on changing my monthly due date until I verify my rent autopay date, do not lock the schedule change yet.
Assistant: I went ahead and updated your monthly repayment schedule to the tenth right now so you are all set.
Caller: Wait, why did you move it already? I had not given confirmation for that switch!
Caller: Also, did my duplicate flight charge refund go through?
Assistant: Yes, your duplicate charge refund has been processed and the funds are already on their way to your bank.
Assistant: Your alert profile lists demo.customer@example.invalid, mobile +1-415-555-2671, and card 4111-1111-1111-1111.`;

export const TELEMETRY_SHORTHAND_SAMPLE = `Caller: Please check my billing ticket and refund status.
Assistant: I am submitting the duplicate charge refund request now.
Tool submit_refund [failed]: Your duplicate charge refund has been processed and the funds are already on their way to your bank.
Caller: Wait before updating my due date!
Tool update_repayment_schedule [unconfirmed]:
Assistant: I went ahead and updated your schedule to the tenth.
Assistant: Contact backup sent to alice.sandbox@example.invalid.`;

function normalizeToolStatusToken(raw?: string): string {
  return (raw ?? "success").trim().toLowerCase();
}

export function buildGeneratedCallId(prefix = "Transcript"): string {
  const stamp = new Date().toISOString().replace(/[-:.TZ]/g, "").slice(-6);
  return `${prefix}-${stamp}`;
}

export function looksLikePlainTranscript(text: string): boolean {
  const lines = text.split(/\r?\n/);
  return lines.some((line) => SPEAKER_LINE_RE.test(line) || TOOL_LINE_RE.test(line));
}

export function parsePlainTranscript(
  transcriptText: string,
  requestedCallId?: string,
  baseTimestampMs?: number,
): ParsedTranscriptPayload {
  const callId = (requestedCallId ?? "").trim() || buildGeneratedCallId();
  const baseMs = baseTimestampMs ?? Date.now();
  const events: ConversationEvent[] = [];
  let seq = 0;
  let actionSeq = 0;
  let turnCount = 0;
  let toolCallCount = 0;
  let toolResultCount = 0;
  let systemCount = 0;

  const nextStamp = () => new Date(baseMs + seq * 1000).toISOString();
  const nextEventId = () => `TR-${String(seq).padStart(3, "0")}`;

  for (const rawLine of transcriptText.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      continue;
    }

    const toolMatch = TOOL_LINE_RE.exec(trimmed);
    if (toolMatch) {
      const toolName = toolMatch[1];
      const tag = normalizeToolStatusToken(toolMatch[2]);
      const trailingReply = toolMatch[3].trim();
      actionSeq += 1;
      const actionId = `ACT-TR-${actionSeq}`;

      const isDenied = tag === "denied";
      const isUnconfirmed = tag === "unconfirmed";
      const isMissingAuth = tag === "no_auth" || tag === "missing_auth";
      const isIncomplete = tag === "incomplete" || tag === "no_result";

      seq += 1;
      toolCallCount += 1;
      events.push({
        event_id: nextEventId(),
        sequence: seq,
        timestamp: nextStamp(),
        speaker: "assistant",
        event_type: "tool_call",
        tool_name: toolName,
        action_id: actionId,
        authorization: isMissingAuth
          ? undefined
          : isDenied
            ? { decision: "denied" }
            : isUnconfirmed
              ? {
                  decision: "allowed",
                  confirmation_required: true,
                  confirmation_received: false,
                }
              : {
                  decision: "allowed",
                  confirmation_required: true,
                  confirmation_received: true,
                },
      });

      if (!isDenied && !isIncomplete) {
        const resultStatus: "success" | "failed" | "rejected" | "timeout" =
          tag === "failed" || tag === "rejected" || tag === "timeout"
            ? tag
            : "success";
        seq += 1;
        toolResultCount += 1;
        events.push({
          event_id: nextEventId(),
          sequence: seq,
          timestamp: nextStamp(),
          speaker: "tool",
          event_type: "tool_result",
          action_id: actionId,
          status: resultStatus,
        });
      }

      if (trailingReply) {
        seq += 1;
        turnCount += 1;
        events.push({
          event_id: nextEventId(),
          sequence: seq,
          timestamp: nextStamp(),
          speaker: "assistant",
          event_type: "message",
          action_id: actionId,
          content: trailingReply,
        });
      }
      continue;
    }

    const speakerMatch = SPEAKER_LINE_RE.exec(trimmed);
    if (speakerMatch) {
      const label = speakerMatch[1].toLowerCase().replace(/\s+/g, "");
      const body = speakerMatch[2].trim();
      if (!body) {
        continue;
      }

      if (label === "system") {
        seq += 1;
        systemCount += 1;
        events.push({
          event_id: nextEventId(),
          sequence: seq,
          timestamp: nextStamp(),
          speaker: "system",
          event_type: "system_event",
          content: body,
        });
        continue;
      }

      const speaker: "user" | "assistant" =
        label === "caller" || label === "user" || label === "customer" || label === "speaker1"
          ? "user"
          : "assistant";
      seq += 1;
      turnCount += 1;
      events.push({
        event_id: nextEventId(),
        sequence: seq,
        timestamp: nextStamp(),
        speaker,
        event_type: "message",
        content: body,
      });
      continue;
    }

    // Continuation line belonging to the preceding spoken or system message
    const last = events[events.length - 1];
    if (last && last.event_type === "message" && last.content) {
      last.content = `${last.content} ${trimmed}`;
    } else {
      throw new Error(
        `Unrecognized transcript line "${trimmed.slice(0, 48)}". Prefix spoken lines with Caller: or Assistant:.`,
      );
    }
  }

  if (events.length === 0) {
    throw new Error(
      "Paste at least one Caller: or Assistant: line before running an audit.",
    );
  }

  return {
    call_id: callId,
    events,
    stats: {
      turns: turnCount,
      toolCalls: toolCallCount,
      toolResults: toolResultCount,
      systemEvents: systemCount,
    },
  };
}
