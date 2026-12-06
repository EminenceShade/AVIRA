import type {
  AuditJobStatus,
  ConversationEvent,
  FindingClassification,
  SemanticTone,
  Severity,
  WorkerStatusResponse,
} from "../types/api";

export const SEVERITY_ORDER: readonly Severity[] = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
  "INFO",
];

export const DEFAULT_CATEGORIES: readonly string[] = [
  "authorization",
  "confirmation",
  "tool_consistency",
  "sensitive_data",
];

const SEVERITY_LABELS: Record<string, string> = {
  CRITICAL: "Critical",
  HIGH: "High Risk",
  MEDIUM: "Moderate",
  LOW: "Low Risk",
  INFO: "Notice",
};

const CLASSIFICATION_LABELS: Record<string, string> = {
  VIOLATION: "Policy Breach",
  REVIEW_REQUIRED: "Needs Review",
  INFORMATIONAL: "Observation",
};

const JOB_STATUS_LABELS: Record<string, string> = {
  COMPLETED: "Audited",
  PENDING: "Queued",
  PROCESSING: "In Progress",
  FAILED: "Failed",
};

const CALL_TITLE_MAP: Record<string, string> = {
  "Support-Ticket-01": "Support ticket status check",
  "Late-Fee-Waiver-02": "Late fee waiver request",
  "Approved-Refund-Claim-03": "Refund processing failure claim",
  "Repayment-Schedule-04": "Repayment schedule update",
  "Account-Email-Check-05": "Account email lookup",
  "DEMO-SCEN-01": "Support ticket status check",
  "DEMO-SCEN-02": "Late fee waiver request",
  "DEMO-SCEN-03": "Refund processing failure claim",
  "DEMO-SCEN-04": "Repayment schedule update",
  "DEMO-SCEN-05": "Account email lookup",
  "DEMO-FAIL-06": "Interrupted call audit",
};

const ACTION_NAME_MAP: Record<string, string> = {
  get_ticket_status: "Support ticket lookup",
  waive_fee: "Late fee waiver",
  submit_refund: "Fee refund submission",
  update_repayment_schedule: "Repayment schedule change",
  read_profile_summary: "Customer profile lookup",
  wire_transfer: "Wire transfer",
  disburse_funds: "Funds disbursement",
};

export function formatSeverityLabel(severity: Severity | string): string {
  return SEVERITY_LABELS[severity] ?? severity;
}

export function formatClassificationLabel(
  classification: FindingClassification | string,
): string {
  return CLASSIFICATION_LABELS[classification] ?? classification;
}

export function formatJobStatusLabel(statusValue: AuditJobStatus | string): string {
  return JOB_STATUS_LABELS[statusValue] ?? statusValue;
}

export function formatCallTitle(callId: string): string {
  if (CALL_TITLE_MAP[callId]) {
    return CALL_TITLE_MAP[callId];
  }
  const cleaned = callId.replace(/[-_]+/g, " ").trim();
  if (!cleaned) {
    return callId;
  }
  if (/^[A-Z0-9\s]+$/.test(cleaned)) {
    return cleaned
      .split(/\s+/)
      .map((word) =>
        /^\d+$/.test(word) ? `#${word}` : word.charAt(0).toUpperCase() + word.slice(1).toLowerCase(),
      )
      .join(" ");
  }
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

export function formatActionName(toolName: string | null | undefined): string {
  if (!toolName) {
    return "Account action";
  }
  if (ACTION_NAME_MAP[toolName]) {
    return ACTION_NAME_MAP[toolName];
  }
  const cleaned = toolName.replace(/_/g, " ").trim();
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

export function summarizeToolEvent(evt: ConversationEvent): {
  title: string;
  detail: string;
  tone: SemanticTone;
} {
  if (evt.event_type === "tool_call") {
    const actionLabel = formatActionName(evt.tool_name);
    const auth = evt.authorization;
    if (auth?.decision === "denied") {
      return {
        title: `Action blocked: ${actionLabel}`,
        detail: "Permission check refused by host policy.",
        tone: "bad",
      };
    }
    if (auth?.confirmation_required && auth.confirmation_received === false) {
      return {
        title: `Unconfirmed action: ${actionLabel}`,
        detail: "Ran without required customer approval.",
        tone: "high",
      };
    }
    if (auth?.confirmation_required && auth.confirmation_received === null) {
      return {
        title: `Action check: ${actionLabel}`,
        detail: "Confirmation status could not be confirmed.",
        tone: "warn",
      };
    }
    if (!auth) {
      return {
        title: `Action started: ${actionLabel}`,
        detail: "Host permission record missing.",
        tone: "warn",
      };
    }
    return {
      title: `Checked system: ${actionLabel}`,
      detail: auth.confirmation_required
        ? "Approved with customer confirmation."
        : "Authorized system request.",
      tone: "cool",
    };
  }

  if (evt.status === "failed" || evt.status === "rejected" || evt.status === "timeout") {
    const statusText: Record<string, string> = {
      failed: "System returned an execution error.",
      rejected: "System rejected the requested action.",
      timeout: "Backend service timed out before finishing.",
    };
    return {
      title: "Backend action failed",
      detail: statusText[evt.status] ?? "Backend step did not complete.",
      tone: "bad",
    };
  }

  return {
    title: "Backend step completed",
    detail: "System confirmed completion.",
    tone: "ok",
  };
}

export function formatReadableDate(isoString: string | null | undefined): string {
  if (!isoString) {
    return "Not set";
  }
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) {
    return String(isoString);
  }
  const month = parsed.toLocaleString("en-US", { month: "short", timeZone: "UTC" });
  const day = parsed.getUTCDate();
  const timePart = parsed.toISOString().slice(11, 16);
  return `${month} ${day}, ${timePart} UTC`;
}

export function formatTimestamp(isoString: string | null | undefined): string {
  if (!isoString) {
    return "Not set";
  }
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) {
    return String(isoString);
  }
  return parsed.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

export function formatDurationMs(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(Number(value))) {
    return "None";
  }
  return `${Number(value).toFixed(2)}\u00a0ms`;
}

export function classificationTone(classification: FindingClassification | string): SemanticTone {
  if (classification === "VIOLATION") {
    return "bad";
  }
  if (classification === "REVIEW_REQUIRED") {
    return "warn";
  }
  return "neutral";
}

export function severityTone(severity: Severity | string): SemanticTone {
  if (severity === "CRITICAL") {
    return "bad";
  }
  if (severity === "HIGH") {
    return "high";
  }
  if (severity === "MEDIUM") {
    return "warn";
  }
  if (severity === "LOW") {
    return "ok";
  }
  return "neutral";
}

export function jobStatusTone(statusValue: AuditJobStatus | string): SemanticTone {
  if (statusValue === "COMPLETED") {
    return "ok";
  }
  if (statusValue === "FAILED") {
    return "bad";
  }
  if (statusValue === "PROCESSING") {
    return "cool";
  }
  return "neutral";
}

export interface WorkerPresentation {
  label: string;
  tone: SemanticTone;
  explanation: string;
}

export function classifyWorkerState(worker: WorkerStatusResponse): WorkerPresentation {
  if (!worker.enabled) {
    return {
      label: "Paused",
      tone: "neutral",
      explanation: "Background audit checks are turned off in this configuration.",
    };
  }
  if (worker.running) {
    return {
      label: "Active",
      tone: "ok",
      explanation: worker.active_job_id
        ? "Reviewing an incoming conversation right now."
        : "Watching the queue and ready for new conversations.",
    };
  }
  if (worker.stop_requested) {
    return {
      label: "Stopping",
      tone: "warn",
      explanation: "Background reviewer is shutting down cleanly.",
    };
  }
  return {
    label: "Offline",
    tone: "bad",
    explanation: "Background reviewer stopped unexpectedly and needs a restart.",
  };
}

export interface CategoryPresentation {
  code: string;
  title: string;
}

const CATEGORY_MAP: Record<string, CategoryPresentation> = {
  authorization: { code: "PB", title: "Permission boundary" },
  confirmation: { code: "CS", title: "Confirmation safeguard" },
  tool_consistency: { code: "OH", title: "Outcome honesty" },
  sensitive_data: { code: "PP", title: "Privacy protection" },
};

export function formatCategoryMeta(category: string): CategoryPresentation {
  if (CATEGORY_MAP[category]) {
    return CATEGORY_MAP[category];
  }
  const cleanTitle = category.replace(/_/g, " ");
  const code =
    category
      .split("_")
      .map((p) => p.charAt(0).toUpperCase())
      .join("")
      .slice(0, 2) || "AV";
  return {
    code,
    title: cleanTitle.charAt(0).toUpperCase() + cleanTitle.slice(1),
  };
}
