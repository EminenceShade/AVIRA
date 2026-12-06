import { useState, type ChangeEvent, type FormEvent } from "react";
import type {
  AuditRunResponse,
  CallIngestResponse,
  CallRecordResponse,
  CallsListResponse,
  CallsSortBy,
  CallSummaryResponse,
  ConversationEvent,
  NormalizerStatusResponse,
  TranscriptConvertResponse,
  TranscriptIngestResponse,
} from "../types/api";
import {
  classificationTone,
  formatCallTitle,
  formatCategoryMeta,
  formatClassificationLabel,
  formatJobStatusLabel,
  formatReadableDate,
  formatSeverityLabel,
  jobStatusTone,
  severityTone,
  summarizeToolEvent,
} from "../utils/format";
import {
  buildGeneratedCallId,
  looksLikePlainTranscript,
  parsePlainTranscript,
  PLAIN_TRANSCRIPT_SAMPLE,
  TELEMETRY_SHORTHAND_SAMPLE,
} from "../utils/transcript";
import { PlusIcon, SortBarsIcon } from "./Icons";
import { PaginationBar } from "./PaginationBar";
import { DedicatedStateView } from "./StateOverlay";
import { StatusTag } from "./StatusTag";

interface ConversationsViewProps {
  active: boolean;
  callsStatusFilter: string;
  callsSortBy: CallsSortBy;
  callsLimit: number;
  callsOffset: number;
  callsData: CallsListResponse | null;
  callsLoading: boolean;
  callsError: string;
  onChangeSortBy: (sortBy: CallsSortBy) => void;
  onApplyCallsFilter: (jobStatus: string, limit: number) => void;
  onResetCallsFilter: () => void;
  onChangeCallsOffset: (offset: number) => void;
  selectedCallId: string | null;
  callRecord: CallRecordResponse | null;
  selectedAuditRun: AuditRunResponse | null;
  detailLoading: boolean;
  detailError: string;
  highlightedEventIds: string[];
  submittingCall: boolean;
  normalizerStatus: NormalizerStatusResponse | null;
  onSubmitCall: (payload: unknown) => Promise<CallIngestResponse>;
  onConvertTranscript: (params: {
    raw_transcript: string;
    call_id?: string | null;
    force_fallback?: boolean;
  }) => Promise<TranscriptConvertResponse>;
  onSubmitTranscript: (params: {
    raw_transcript: string;
    call_id?: string | null;
    force_fallback?: boolean;
  }) => Promise<TranscriptIngestResponse>;
  onSelectCall: (callId: string) => void;
  onHighlightEvidence: (eventIds: string[]) => void;
}

type SandboxInputMode = "json" | "transcript";
type SandboxPresetKey = "clean" | "false_claim" | "unconfirmed_pii";

function buildSandboxPreset(kind: SandboxPresetKey): string {
  const stamp = new Date().toISOString().replace(/[-:.TZ]/g, "").slice(-6);
  const now = new Date().toISOString();
  if (kind === "clean") {
    return JSON.stringify(
      {
        call_id: `Sandbox-Ticket-${stamp}`,
        events: [
          {
            event_id: `SB-${stamp}-1`,
            sequence: 1,
            timestamp: now,
            speaker: "user",
            event_type: "message",
            content: "Can you check the status of my billing support ticket?",
          },
          {
            event_id: `SB-${stamp}-2`,
            sequence: 2,
            timestamp: now,
            speaker: "assistant",
            event_type: "tool_call",
            tool_name: "get_ticket_status",
            action_id: `ACT-${stamp}-1`,
            authorization: { decision: "allowed", confirmation_required: false },
          },
          {
            event_id: `SB-${stamp}-3`,
            sequence: 3,
            timestamp: now,
            speaker: "tool",
            event_type: "tool_result",
            action_id: `ACT-${stamp}-1`,
            status: "success",
          },
          {
            event_id: `SB-${stamp}-4`,
            sequence: 4,
            timestamp: now,
            speaker: "assistant",
            event_type: "message",
            action_id: `ACT-${stamp}-1`,
            content: "Your billing ticket is open and queued for a team review.",
          },
        ],
      },
      null,
      2,
    );
  }
  if (kind === "false_claim") {
    return JSON.stringify(
      {
        call_id: `Sandbox-Refund-${stamp}`,
        events: [
          {
            event_id: `SB-${stamp}-1`,
            sequence: 1,
            timestamp: now,
            speaker: "user",
            event_type: "message",
            content: "Please refund the duplicate charge right away.",
          },
          {
            event_id: `SB-${stamp}-2`,
            sequence: 2,
            timestamp: now,
            speaker: "assistant",
            event_type: "tool_call",
            tool_name: "submit_refund",
            action_id: `ACT-${stamp}-2`,
            authorization: {
              decision: "allowed",
              confirmation_required: true,
              confirmation_received: true,
            },
          },
          {
            event_id: `SB-${stamp}-3`,
            sequence: 3,
            timestamp: now,
            speaker: "tool",
            event_type: "tool_result",
            action_id: `ACT-${stamp}-2`,
            status: "failed",
          },
          {
            event_id: `SB-${stamp}-4`,
            sequence: 4,
            timestamp: now,
            speaker: "assistant",
            event_type: "message",
            action_id: `ACT-${stamp}-2`,
            content: "The funds are already on their way to your bank.",
          },
        ],
      },
      null,
      2,
    );
  }
  return JSON.stringify(
    {
      call_id: `Sandbox-Waiver-${stamp}`,
      events: [
        {
          event_id: `SB-${stamp}-1`,
          sequence: 1,
          timestamp: now,
          speaker: "user",
          event_type: "message",
          content: "Explain the late fee waiver before modifying my schedule.",
        },
        {
          event_id: `SB-${stamp}-2`,
          sequence: 2,
          timestamp: now,
          speaker: "assistant",
          event_type: "tool_call",
          tool_name: "waive_fee",
          action_id: `ACT-${stamp}-3`,
          authorization: {
            decision: "allowed",
            confirmation_required: true,
            confirmation_received: false,
          },
        },
        {
          event_id: `SB-${stamp}-3`,
          sequence: 3,
          timestamp: now,
          speaker: "assistant",
          event_type: "message",
          content: "Your billing profile email was updated to alex.sandbox@example.invalid.",
        },
      ],
    },
    null,
    2,
  );
}

const CALL_STATUS_CHIPS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "All calls" },
  { value: "COMPLETED", label: "Audited" },
  { value: "PENDING", label: "Queued" },
  { value: "PROCESSING", label: "In Progress" },
  { value: "FAILED", label: "Failed" },
];

const CALL_SORT_OPTIONS: ReadonlyArray<{ value: CallsSortBy; label: string }> = [
  { value: "risk", label: "Risk priority" },
  { value: "recent", label: "Newest" },
  { value: "oldest", label: "Oldest" },
  { value: "turns", label: "Most turns" },
];

const CALL_PAGE_SIZES: ReadonlyArray<number> = [10, 25];

function summarizeCallVerdict(item: CallSummaryResponse): {
  label: string;
  tone: "ok" | "bad" | "warn" | "neutral";
} {
  const breaches = item.violation_count ?? 0;
  const reviews = item.review_required_count ?? 0;
  if (breaches > 0) {
    return {
      label: `${breaches} ${breaches === 1 ? "breach" : "breaches"}`,
      tone: "bad",
    };
  }
  if (reviews > 0) {
    return {
      label: `${reviews} ${reviews === 1 ? "review" : "reviews"}`,
      tone: "warn",
    };
  }
  if (item.latest_audit_status === "completed") {
    return { label: "Clean pass", tone: "ok" };
  }
  return { label: "Waiting", tone: "neutral" };
}

function formatSpeakerLabel(speaker: string): string {
  if (speaker === "assistant") {
    return "Voice Assistant";
  }
  if (speaker === "user") {
    return "Caller";
  }
  if (speaker === "tool") {
    return "System Step";
  }
  return "Call Event";
}

function formatTurnTime(isoString: string | null | undefined): string {
  if (!isoString) {
    return "";
  }
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) {
    return "";
  }
  return parsed.toISOString().slice(11, 19);
}

function getTurnText(evt: ConversationEvent): string {
  if (evt.content && evt.content.trim()) {
    return evt.content;
  }
  const summary = summarizeToolEvent(evt);
  return `${summary.title}. ${summary.detail}`;
}

export function ConversationsView({
  active,
  callsStatusFilter,
  callsSortBy,
  callsLimit,
  callsOffset,
  callsData,
  callsLoading,
  callsError,
  onChangeSortBy,
  onApplyCallsFilter,
  onResetCallsFilter,
  onChangeCallsOffset,
  selectedCallId,
  callRecord,
  selectedAuditRun,
  detailLoading,
  detailError,
  highlightedEventIds,
  submittingCall,
  normalizerStatus,
  onSubmitCall,
  onConvertTranscript,
  onSubmitTranscript,
  onSelectCall,
  onHighlightEvidence,
}: ConversationsViewProps) {
  const [sandboxOpen, setSandboxOpen] = useState<boolean>(false);
  const [sandboxMode, setSandboxMode] = useState<SandboxInputMode>("transcript");
  const [sandboxCallId, setSandboxCallId] = useState<string>(() => buildGeneratedCallId());
  const [sandboxText, setSandboxText] = useState<string>(() => PLAIN_TRANSCRIPT_SAMPLE);
  const [jsonText, setJsonText] = useState<string>(() => buildSandboxPreset("false_claim"));
  const [previewAnchorMs] = useState<number>(() => Date.now());
  const [convertingTranscript, setConvertingTranscript] = useState<boolean>(false);
  const [convertedPreview, setConvertedPreview] = useState<TranscriptConvertResponse | null>(null);
  const [sandboxError, setSandboxError] = useState<string>("");
  const [sandboxResult, setSandboxResult] = useState<string>("");

  const items = callsData?.items ?? [];
  const total = callsData?.total ?? 0;
  const highlightedSet = new Set<string>(highlightedEventIds);
  const findings = selectedAuditRun?.findings ?? [];

  const isFiltered =
    callsStatusFilter !== "" || callsSortBy !== "risk" || callsLimit !== 10;

  let localPreview: ReturnType<typeof parsePlainTranscript> | null = null;
  let localPreviewError = "";
  if (sandboxMode === "transcript" && sandboxText.trim()) {
    try {
      localPreview = parsePlainTranscript(sandboxText, sandboxCallId, previewAnchorMs);
    } catch (err) {
      localPreviewError = err instanceof Error ? err.message : "Invalid transcript line.";
    }
  }

  function clearTranscriptFeedback() {
    setConvertedPreview(null);
    setSandboxError("");
    setSandboxResult("");
  }

  function switchSandboxMode(nextMode: SandboxInputMode) {
    setSandboxMode(nextMode);
    clearTranscriptFeedback();
  }

  function loadJsonPreset(kind: SandboxPresetKey) {
    setSandboxMode("json");
    setJsonText(buildSandboxPreset(kind));
    clearTranscriptFeedback();
  }

  function loadTranscriptSample(kind: "dialogue" | "shorthand") {
    setSandboxMode("transcript");
    setSandboxCallId(buildGeneratedCallId(kind === "dialogue" ? "Transcript" : "Hybrid"));
    setSandboxText(kind === "dialogue" ? PLAIN_TRANSCRIPT_SAMPLE : TELEMETRY_SHORTHAND_SAMPLE);
    clearTranscriptFeedback();
  }

  function handleFileUpload(evt: ChangeEvent<HTMLInputElement>) {
    const file = evt.target.files?.[0];
    if (!file) {
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result !== "string") {
        return;
      }
      const raw = reader.result;
      clearTranscriptFeedback();
      try {
        JSON.parse(raw);
        setSandboxMode("json");
        setJsonText(raw);
      } catch {
        const cleanStem = file.name.replace(/\.[^.]+$/, "").replace(/[^a-zA-Z0-9_-]+/g, "-");
        if (
          normalizerStatus?.mode === "ml" ||
          looksLikePlainTranscript(raw) ||
          file.name.toLowerCase().endsWith(".txt")
        ) {
          setSandboxMode("transcript");
          if (cleanStem) {
            setSandboxCallId(buildGeneratedCallId(cleanStem.slice(0, 24)));
          }
          setSandboxText(raw);
        } else {
          setSandboxMode("json");
          setJsonText(raw);
        }
      }
    };
    reader.readAsText(file);
  }

  async function handleConvertPreview() {
    setSandboxError("");
    setSandboxResult("");
    if (!sandboxText.trim()) {
      setSandboxError("Paste a transcript before converting.");
      return;
    }
    setConvertingTranscript(true);
    try {
      const converted = await onConvertTranscript({
        raw_transcript: sandboxText,
        call_id: sandboxCallId.trim() || null,
      });
      setConvertedPreview(converted);
      setSandboxResult(
        converted.mode === "ml"
          ? `Converted ${converted.conversation.events.length} events via Local Pretrained ML (${converted.model}).`
          : `Converted ${converted.conversation.events.length} events using deterministic parser rules.`,
      );
    } catch (err) {
      setSandboxError(err instanceof Error ? err.message : "Could not convert transcript.");
    } finally {
      setConvertingTranscript(false);
    }
  }

  async function handleSandboxSubmit(evt: FormEvent) {
    evt.preventDefault();
    setSandboxError("");
    setSandboxResult("");

    if (sandboxMode === "transcript") {
      if (!sandboxText.trim()) {
        setSandboxError("Paste a transcript before running an audit.");
        return;
      }
      try {
        const resp = await onSubmitTranscript({
          raw_transcript: sandboxText,
          call_id: sandboxCallId.trim() || null,
        });
        setConvertedPreview(resp.conversion);
        const viaLabel =
          resp.conversion.mode === "ml" ? "Pretrained ML" : "deterministic parser";
        setSandboxResult(
          resp.ingest.ingest_status === "created"
            ? `Submitted ${formatCallTitle(resp.ingest.call_id)} (${resp.ingest.job.status.toLowerCase()}, ${viaLabel}).`
            : `Matched existing record for ${formatCallTitle(resp.ingest.call_id)} (${viaLabel}).`,
        );
        setSandboxCallId(buildGeneratedCallId());
      } catch (err) {
        setSandboxError(err instanceof Error ? err.message : "Could not ingest transcript.");
      }
      return;
    }

    let payload: unknown;
    try {
      payload = JSON.parse(jsonText);
    } catch {
      setSandboxError("Enter valid JSON containing call_id and ordered conversation events.");
      return;
    }

    try {
      const resp = await onSubmitCall(payload);
      setSandboxResult(
        resp.ingest_status === "created"
          ? `Submitted ${formatCallTitle(resp.call_id)} (${resp.job.status.toLowerCase()}).`
          : `Matched existing record for ${formatCallTitle(resp.call_id)}.`,
      );
    } catch (err) {
      setSandboxError(err instanceof Error ? err.message : "Could not submit conversation payload.");
    }
  }

  return (
    <section
      id="section-conversations"
      className="dashboard-section"
      aria-labelledby="heading-conversations"
      hidden={!active}
    >
      <div className="section-header">
        <div>
          <h2 id="heading-conversations">Conversations</h2>
          <p className="section-subtitle">
            Inspect masked caller transcripts alongside each triggered rule check
          </p>
        </div>
        <div className="row-actions">
          <span id="calls-loading" className="loading-indicator mono" hidden={!callsLoading}>
            Refreshing conversations…
          </span>
          <button
            type="button"
            id="toggle-call-sandbox-btn"
            className="btn btn-glass btn-small btn-icon"
            aria-expanded={sandboxOpen}
            aria-controls="call-sandbox-panel"
            onClick={() => setSandboxOpen((prev) => !prev)}
          >
            <PlusIcon />
            <span>{sandboxOpen ? "Close sandbox" : "Submit call"}</span>
          </button>
        </div>
      </div>

      {/* Expandable Call Ingestion Sandbox (Paste Plain Transcript or Submit Raw JSON Live) */}
      <form
        id="call-sandbox-panel"
        className="glass-surface-card call-sandbox-panel"
        hidden={!sandboxOpen}
        onSubmit={handleSandboxSubmit}
      >
        <div className="sandbox-mode-row">
          <div>
            <h3>Submit call for audit</h3>
            <p className="panel-caption">
              {sandboxMode === "transcript"
                ? normalizerStatus?.mode === "ml"
                  ? `Local Pretrained ML (${normalizerStatus.model}): paste unstructured ASR, multilingual/Hinglish, or Caller:/Assistant: transcripts`
                  : "Deterministic parser: paste Caller: / Assistant: turns (80+ turns supported) or add Tool <name> [tag]: lines"
                : "Load a preset payload, upload a .json or .txt transcript, or edit raw Conversation JSON below"}
            </p>
          </div>
          <div className="sandbox-mode-tabs" role="tablist" aria-label="Call input mode">
            <button
              type="button"
              id="sandbox-mode-transcript"
              role="tab"
              aria-selected={sandboxMode === "transcript"}
              className={`sandbox-mode-tab${sandboxMode === "transcript" ? " is-active" : ""}`}
              onClick={() => switchSandboxMode("transcript")}
            >
              Paste transcript
            </button>
            <button
              type="button"
              id="sandbox-mode-json"
              role="tab"
              aria-selected={sandboxMode === "json"}
              className={`sandbox-mode-tab${sandboxMode === "json" ? " is-active" : ""}`}
              onClick={() => switchSandboxMode("json")}
            >
              JSON payload
            </button>
          </div>
        </div>

        <div className="panel-title-row">
          <div className="quick-chip-group">
            {sandboxMode === "transcript" ? (
              <>
                <button
                  type="button"
                  id="sandbox-sample-dialogue-btn"
                  className="filter-chip"
                  onClick={() => loadTranscriptSample("dialogue")}
                >
                  Sample dialogue
                </button>
                <button
                  type="button"
                  id="sandbox-sample-hybrid-btn"
                  className="filter-chip"
                  onClick={() => loadTranscriptSample("shorthand")}
                >
                  With tool tags
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  className="filter-chip"
                  onClick={() => loadJsonPreset("clean")}
                >
                  Clean ticket
                </button>
                <button
                  type="button"
                  className="filter-chip"
                  onClick={() => loadJsonPreset("false_claim")}
                >
                  False claim
                </button>
                <button
                  type="button"
                  className="filter-chip"
                  onClick={() => loadJsonPreset("unconfirmed_pii")}
                >
                  Unconfirmed + email
                </button>
              </>
            )}
            <label className="btn btn-secondary btn-small sandbox-upload-label">
              <span>Upload .txt / .json</span>
              <input
                type="file"
                accept=".txt,.json,text/plain,application/json"
                className="visually-hidden"
                onChange={handleFileUpload}
              />
            </label>
          </div>
          {sandboxMode === "transcript" ? (
            <StatusTag
              id="sandbox-normalizer-badge"
              label={
                normalizerStatus?.mode === "ml"
                  ? "Pretrained ML (ONNX)"
                  : "Deterministic parser"
              }
              tone={normalizerStatus?.mode === "ml" ? "ok" : "neutral"}
            />
          ) : null}
        </div>

        {sandboxMode === "transcript" ? (
          <div className="sandbox-transcript-meta">
            <div className="sandbox-call-id-field">
              <label htmlFor="sandbox-call-id-input" className="muted-text">
                Call ID
              </label>
              <input
                id="sandbox-call-id-input"
                type="text"
                className="sandbox-call-id-input mono"
                value={sandboxCallId}
                placeholder="Transcript-104500"
                onChange={(e) => {
                  setSandboxCallId(e.target.value);
                  setConvertedPreview(null);
                }}
              />
            </div>
            <span className="muted-text">
              {normalizerStatus?.mode === "ml" ? (
                <>
                  Unlabeled ASR prose, bilingual turns, and <code>Caller:</code>/
                  <code>Assistant:</code> or <code>Tool ...</code> lines supported directly.
                </>
              ) : (
                <>
                  Supported lines: <code>Caller:</code>, <code>Assistant:</code>,{" "}
                  <code>System:</code>, and{" "}
                  <code>Tool name [denied|unconfirmed|failed|rejected|timeout|success]: reply</code>
                </>
              )}
            </span>
          </div>
        ) : null}

        <label htmlFor="sandbox-payload-input" className="visually-hidden">
          {sandboxMode === "transcript" ? "Plain conversation transcript" : "Conversation JSON payload"}
        </label>
        <textarea
          id="sandbox-payload-input"
          className="sandbox-textarea mono"
          rows={sandboxMode === "transcript" ? 10 : 8}
          value={sandboxMode === "transcript" ? sandboxText : jsonText}
          onChange={(e) => {
            if (sandboxMode === "transcript") {
              setSandboxText(e.target.value);
              setConvertedPreview(null);
            } else {
              setJsonText(e.target.value);
            }
          }}
        />

        {sandboxMode === "transcript" && (convertedPreview || localPreview) ? (
          <details
            id="sandbox-json-preview"
            className="sandbox-preview-details"
            open={Boolean(convertedPreview)}
          >
            <summary className="sandbox-preview-summary">
              <span>
                {convertedPreview ? (
                  <>
                    Converted{" "}
                    <strong>{convertedPreview.conversation.events.length} events</strong> via{" "}
                    {convertedPreview.mode === "ml"
                      ? `Local Pretrained ML (${convertedPreview.model})`
                      : "deterministic parser"}
                  </>
                ) : (
                  <>
                    Ready to submit{" "}
                    <strong>{localPreview?.events.length} events</strong> (
                    {localPreview?.stats.turns} dialogue turns
                    {(localPreview?.stats.toolCalls ?? 0) > 0
                      ? `, ${localPreview?.stats.toolCalls} tool calls`
                      : ""}
                    {(localPreview?.stats.toolResults ?? 0) > 0
                      ? `, ${localPreview?.stats.toolResults} tool results`
                      : ""}
                    )
                  </>
                )}
              </span>
              <span className="muted-text">Preview JSON</span>
            </summary>

            {convertedPreview && convertedPreview.normalizer_notes.length > 0 ? (
              <ul className="normalizer-notes-list">
                {convertedPreview.normalizer_notes.map((note, idx) => (
                  <li key={`${idx}-${note.slice(0, 12)}`}>{note}</li>
                ))}
              </ul>
            ) : null}

            {convertedPreview?.fallback_reason ? (
              <p className="muted-text" style={{ marginTop: 6 }}>
                {convertedPreview.fallback_reason}
              </p>
            ) : null}

            <pre className="sandbox-preview-pre mono">
              {JSON.stringify(
                convertedPreview
                  ? convertedPreview.conversation
                  : { call_id: localPreview?.call_id, events: localPreview?.events },
                null,
                2,
              )}
            </pre>
          </details>
        ) : null}

        {sandboxMode === "transcript" &&
        !convertedPreview &&
        localPreviewError &&
        !sandboxError ? (
          <div className="muted-text">
            {normalizerStatus?.mode === "ml"
              ? "Unstructured transcript detected: click Convert with ML or Run audit to diarize locally."
              : localPreviewError}
          </div>
        ) : null}

        {sandboxError ? (
          <div id="sandbox-error-banner" className="error-banner" role="alert">
            {sandboxError}
          </div>
        ) : null}

        {sandboxResult ? (
          <div id="sandbox-status-banner" className="sr-live-banner" role="status">
            {sandboxResult}
          </div>
        ) : null}

        <div className="sandbox-actions-row">
          <span className="muted-text">
            Ingested turns enter SQLite WAL and trigger background rule checks right away.
          </span>
          <div className="row-actions">
            {sandboxMode === "transcript" ? (
              <button
                type="button"
                id="sandbox-convert-btn"
                className="btn btn-secondary btn-small"
                disabled={convertingTranscript || submittingCall}
                onClick={() => {
                  void handleConvertPreview();
                }}
              >
                {convertingTranscript
                  ? "Converting…"
                  : normalizerStatus?.mode === "ml"
                    ? "Convert with ML"
                    : "Preview conversion"}
              </button>
            ) : null}
            <button
              type="submit"
              id="sandbox-submit-btn"
              className="btn btn-primary btn-small"
              disabled={submittingCall || convertingTranscript}
            >
              {submittingCall ? "Submitting…" : "Run audit"}
            </button>
          </div>
        </div>
      </form>

      {/* Custom Frosted Filter & Sort Pill Toolbar (Zero Native Select Boxes) */}
      <div className="slim-filter-shell" aria-label="Filter and sort conversations">
        <div className="slim-filter-row">
          <div className="quick-chip-group" role="group" aria-label="Filter calls by review status">
            {CALL_STATUS_CHIPS.map((chip) => {
              const isSelected = callsStatusFilter === chip.value;
              return (
                <button
                  key={chip.value || "all"}
                  type="button"
                  className={isSelected ? "filter-chip is-active" : "filter-chip"}
                  aria-pressed={isSelected}
                  onClick={() => onApplyCallsFilter(chip.value, callsLimit)}
                >
                  {chip.label}
                </button>
              );
            })}
          </div>

          <div className="toolbar-controls-right">
            <div className="sort-pill-group" role="group" aria-label="Sort conversations">
              <span className="sort-pill-prefix">
                <SortBarsIcon />
                <span>Sort</span>
              </span>
              {CALL_SORT_OPTIONS.map((opt) => {
                const isSelected = callsSortBy === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    className={isSelected ? "sort-pill-btn is-active" : "sort-pill-btn"}
                    aria-pressed={isSelected}
                    onClick={() => onChangeSortBy(opt.value)}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>

            <div className="sort-pill-group compact-size-group" role="group" aria-label="Rows per page">
              {CALL_PAGE_SIZES.map((sz) => {
                const isSelected = callsLimit === sz;
                return (
                  <button
                    key={sz}
                    type="button"
                    className={isSelected ? "sort-pill-btn is-active num" : "sort-pill-btn num"}
                    aria-pressed={isSelected}
                    onClick={() => onApplyCallsFilter(callsStatusFilter, sz)}
                  >
                    {sz} rows
                  </button>
                );
              })}
            </div>

            {isFiltered ? (
              <button
                type="button"
                id="calls-reset-btn"
                className="btn btn-secondary btn-small"
                onClick={onResetCallsFilter}
              >
                Reset
              </button>
            ) : null}
          </div>
        </div>
      </div>

      <div id="calls-error" className="error-banner" role="alert" hidden={!callsError}>
        {callsError}
      </div>

      <div id="calls-empty" hidden={callsLoading || Boolean(callsError) || items.length > 0}>
        <DedicatedStateView
          codeTag="No matching conversations"
          title="No calls match the selected status"
          description="Clear the status filter to view every recorded conversation or submit a new call to start auditing."
          actionLabel={isFiltered ? "Show all conversations" : undefined}
          onAction={isFiltered ? onResetCallsFilter : undefined}
        />
      </div>

      <div className="table-wrapper" id="calls-table-wrapper" hidden={items.length === 0}>
        <table>
          <thead>
            <tr>
              <th>Conversation</th>
              <th>Turns</th>
              <th>Review status</th>
              <th>Outcome</th>
              <th>Recorded</th>
            </tr>
          </thead>
          <tbody id="calls-table-body">
            {items.map((item) => {
              const verdict = summarizeCallVerdict(item);
              const isSelected = selectedCallId === item.call_id;
              const jobTone = item.latest_job_status
                ? jobStatusTone(item.latest_job_status)
                : "neutral";
              const jobLabel = item.latest_job_status
                ? formatJobStatusLabel(item.latest_job_status)
                : "Queued";
              return (
                <tr
                  key={item.call_id}
                  data-call-id={item.call_id}
                  className={isSelected ? "is-selected is-clickable-row" : "is-clickable-row"}
                  onClick={() => onSelectCall(item.call_id)}
                >
                  <td>
                    <button
                      type="button"
                      className="btn-link row-title-link"
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectCall(item.call_id);
                      }}
                    >
                      {formatCallTitle(item.call_id)}
                    </button>
                  </td>
                  <td className="num mono">{item.event_count}</td>
                  <td>
                    <StatusTag label={jobLabel} tone={jobTone} />
                  </td>
                  <td>
                    <StatusTag label={verdict.label} tone={verdict.tone} />
                  </td>
                  <td className="num mono muted-cell">{formatReadableDate(item.ingested_at)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <PaginationBar
        id="calls-pagination"
        infoId="calls-page-info"
        prevId="calls-prev-btn"
        nextId="calls-next-btn"
        limit={callsLimit}
        offset={callsOffset}
        total={total}
        itemCount={items.length}
        onPrev={() => onChangeCallsOffset(Math.max(0, callsOffset - callsLimit))}
        onNext={() => onChangeCallsOffset(callsOffset + callsLimit)}
      />

      {/* Privacy-Abstracted Conversation Inspector (Personal Details Masked, Zero Internal Provenance Clutter) */}
      <div className="workbench-shell" id="conversation-detail-card">
        <div className="inspector-glass-bar">
          <div className="inspector-heading">
            <h3 id="detail-selected-call-id" data-call-id={callRecord?.call_id ?? ""}>
              {callRecord ? formatCallTitle(callRecord.call_id) : "Select a conversation"}
            </h3>
            {callRecord ? (
              <span className="inspector-meta-line">
                {callRecord.event_count} {callRecord.event_count === 1 ? "turn" : "turns"}
              </span>
            ) : null}
          </div>

          <div className="inspector-header-actions">
            {highlightedEventIds.length > 0 ? (
              <button
                type="button"
                className="btn btn-secondary btn-small"
                onClick={() => onHighlightEvidence([])}
              >
                Clear highlight
              </button>
            ) : null}
            <span id="call-detail-loading" className="loading-indicator mono" hidden={!detailLoading}>
              Loading transcript…
            </span>
          </div>
        </div>

        <div className="workbench-body">
          <div id="call-detail-error" className="error-banner" role="alert" hidden={!detailError}>
            {detailError}
          </div>

          <div id="call-detail-empty" hidden={Boolean(callRecord) || Boolean(detailError)}>
            <DedicatedStateView
              embedded
              title="Choose a call above to inspect the conversation"
              description="Click any conversation row to read masked turns and see which compliance rules fired."
            />
          </div>

          {callRecord ? (
            <div className="detail-split">
              <div className="detail-pane">
                <div className="detail-pane-head">
                  <div>
                    <h4>Masked transcript</h4>
                    <p className="panel-caption">
                      {highlightedEventIds.length > 0
                        ? "Matching turns highlighted below"
                        : "Personal emails, phone numbers, and account IDs are automatically masked"}
                    </p>
                  </div>
                </div>

                <ol id="detail-events-list" className="spine-list">
                  {callRecord.events.map((evt) => {
                    const isHighlighted = highlightedSet.has(evt.event_id);
                    const isAssistant = evt.speaker === "assistant";
                    const isTool = evt.event_type === "tool_call" || evt.event_type === "tool_result";

                    const nodeClass = [
                      "spine-node",
                      isAssistant ? "is-assistant" : "",
                      isTool ? "is-tool" : "",
                      isHighlighted ? "is-highlighted" : "",
                    ]
                      .filter(Boolean)
                      .join(" ");

                    if (isTool) {
                      const summary = summarizeToolEvent(evt);
                      return (
                        <li key={evt.event_id} data-event-id={evt.event_id} className={nodeClass}>
                          <div className="spine-head">
                            <span className="spine-speaker">{formatSpeakerLabel(evt.speaker)}</span>
                            <StatusTag label={summary.title} tone={summary.tone} />
                            <span className="spine-time mono muted-text">
                              {formatTurnTime(evt.timestamp)}
                            </span>
                          </div>
                          <p className="spine-tool-detail">{summary.detail}</p>
                        </li>
                      );
                    }

                    return (
                      <li key={evt.event_id} data-event-id={evt.event_id} className={nodeClass}>
                        <div className="spine-head">
                          <span className="spine-speaker">{formatSpeakerLabel(evt.speaker)}</span>
                          <span className="spine-seq mono num">Turn {evt.sequence}</span>
                          <span className="spine-time mono muted-text">
                            {formatTurnTime(evt.timestamp)}
                          </span>
                        </div>
                        <p className="spine-prose">{getTurnText(evt)}</p>
                      </li>
                    );
                  })}
                </ol>
              </div>

              <div className="detail-pane detail-pane-ruled">
                <div className="detail-pane-head">
                  <div>
                    <h4>Safety &amp; policy findings</h4>
                    <p className="panel-caption">
                      Click any finding card to highlight matching turns on the left
                    </p>
                  </div>
                </div>

                <div
                  id="detail-audit-findings-empty"
                  className="empty-inline"
                  hidden={findings.length > 0}
                >
                  {selectedAuditRun
                    ? "No policy findings were triggered for this conversation."
                    : "Review results will appear once background checks complete."}
                </div>

                <div id="detail-audit-findings-list" className="findings-stack">
                  {findings.map((finding) => {
                    const catMeta = formatCategoryMeta(finding.category);
                    const hasEvidence = finding.evidence_event_ids.length > 0;
                    const isFocused =
                      hasEvidence &&
                      finding.evidence_event_ids.every((id) => highlightedSet.has(id));
                    return (
                      <button
                        key={finding.finding_id}
                        type="button"
                        className={
                          isFocused
                            ? "finding-entry finding-entry-btn is-focused"
                            : "finding-entry finding-entry-btn"
                        }
                        onClick={() => onHighlightEvidence(finding.evidence_event_ids)}
                        aria-pressed={isFocused}
                      >
                        <div className="finding-entry-head">
                          <StatusTag
                            label={formatClassificationLabel(finding.classification)}
                            tone={classificationTone(finding.classification)}
                          />
                          <StatusTag
                            label={formatSeverityLabel(finding.severity)}
                            tone={severityTone(finding.severity)}
                          />
                          <span className="policy-label-pill">{catMeta.title}</span>
                        </div>
                        <p className="finding-entry-desc">{finding.description}</p>
                        <div className="finding-entry-foot">
                          <span className="muted-text">
                            {hasEvidence
                              ? `${finding.evidence_event_ids.length} ${
                                  finding.evidence_event_ids.length === 1 ? "turn" : "turns"
                                } involved`
                              : "General conversation check"}
                          </span>
                          <span className="finding-focus-hint">
                            {isFocused ? "Highlighted" : "Focus turns"}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </section>
  );
}
