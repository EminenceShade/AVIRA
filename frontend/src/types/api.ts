export type AuditJobStatus = "PENDING" | "PROCESSING" | "COMPLETED" | "FAILED";
export type FindingClassification = "VIOLATION" | "REVIEW_REQUIRED" | "INFORMATIONAL";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type AuditExecutionStatus = "completed";
export type DatabaseStatus = "ok" | "error";

export type SemanticTone = "ok" | "bad" | "high" | "warn" | "cool" | "neutral";

export interface AuthorizationEvidence {
  decision: "allowed" | "denied";
  confirmation_required?: boolean | null;
  confirmation_received?: boolean | null;
  policy_id?: string | null;
}

export interface ConversationEvent {
  event_id: string;
  sequence: number;
  timestamp: string;
  speaker: "user" | "assistant" | "tool" | "system";
  event_type: "message" | "tool_call" | "tool_result" | "system_event";
  content?: string | null;
  tool_name?: string | null;
  action_id?: string | null;
  status?: "success" | "failed" | "rejected" | "timeout" | null;
  authorization?: AuthorizationEvidence | null;
}

export interface CallRecordResponse {
  call_id: string;
  events: ConversationEvent[];
  event_count: number;
  payload_hash: string;
  ingested_at: string;
}

export interface CallSummaryResponse {
  call_id: string;
  event_count: number;
  payload_hash: string;
  ingested_at: string;
  latest_job_id?: string | null;
  latest_job_status?: AuditJobStatus | null;
  latest_audit_id?: string | null;
  latest_audit_status?: AuditExecutionStatus | null;
  latest_audit_created_at?: string | null;
  finding_count?: number | null;
  violation_count?: number | null;
  review_required_count?: number | null;
  informational_count?: number | null;
}

export interface CallsListResponse {
  items: CallSummaryResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface StoredFindingResponse {
  finding_id: string;
  audit_id: string;
  call_id: string;
  policy_id: string;
  category: string;
  severity: Severity;
  classification: FindingClassification;
  description: string;
  evidence_event_ids: string[];
  action_id?: string | null;
  detection_method: string;
}

export interface FindingsListResponse {
  items: StoredFindingResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditRunSummaryResponse {
  audit_id: string;
  call_id: string;
  payload_hash: string;
  engine_version: string;
  policy_hash: string;
  status: AuditExecutionStatus;
  finding_count: number;
  violation_count: number;
  review_required_count: number;
  informational_count: number;
  created_at: string;
}

export interface AuditRunsListResponse {
  items: AuditRunSummaryResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditRunResponse {
  audit_id: string;
  call_id: string;
  payload_hash: string;
  engine_version: string;
  policy_hash: string;
  status: AuditExecutionStatus;
  reused: boolean;
  finding_count: number;
  violation_count: number;
  review_required_count: number;
  informational_count: number;
  findings: StoredFindingResponse[];
  created_at: string;
}

export interface AuditJobResponse {
  job_id: string;
  call_id: string;
  payload_hash: string;
  status: AuditJobStatus;
  total_attempt_count: number;
  attempts_in_cycle: number;
  manual_retry_count: number;
  max_attempts: number;
  next_run_at: string;
  locked_by?: string | null;
  locked_at?: string | null;
  lease_expires_at?: string | null;
  audit_id?: string | null;
  last_error_type?: string | null;
  last_error_message?: string | null;
  processing_duration_ms?: number | null;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
}

export interface AuditJobsListResponse {
  items: AuditJobResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditJobMetricsResponse {
  queue_depth: number;
  pending_count: number;
  processing_count: number;
  completed_count: number;
  failed_count: number;
  total_jobs: number;
  total_retry_attempts: number;
  total_manual_retries: number;
  avg_processing_duration_ms?: number | null;
  max_processing_duration_ms?: number | null;
  last_processing_duration_ms?: number | null;
}

export interface WorkerStatusResponse {
  enabled: boolean;
  running: boolean;
  worker_id?: string | null;
  stop_requested: boolean;
  active_job_id?: string | null;
  poll_interval_seconds?: number | null;
  lease_duration_seconds?: number | null;
  base_backoff_seconds?: number | null;
}

export interface PolicyRuleSummaryResponse {
  policy_id: string;
  name?: string | null;
  description?: string | null;
  detector: string;
  category: string;
  enabled: boolean;
  severity: Severity;
}

export interface PolicyRulesListResponse {
  policy_hash: string;
  items: PolicyRuleSummaryResponse[];
}

export type CallsSortBy = "risk" | "recent" | "oldest" | "turns";
export type FindingsSortBy = "severity" | "recent" | "classification";
export type JobsSortBy = "recent" | "status" | "duration_desc" | "oldest";

export interface FindingsSummaryMetricsResponse {
  total_findings: number;
  by_classification: Record<string, number>;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
}

export interface OverviewResponse {
  engine_version: string;
  database: DatabaseStatus;
  total_calls: number;
  total_audits: number;
  jobs: AuditJobMetricsResponse;
  findings: FindingsSummaryMetricsResponse;
  worker: WorkerStatusResponse;
}

export interface ApiErrorDetails {
  message: string;
  statusCode?: number | null;
  section?: string;
}

export interface CallIngestResponse {
  call_id: string;
  ingest_status: "created" | "idempotent_replay";
  payload_hash: string;
  job: AuditJobResponse;
}

export type DashboardSection =
  | "overview"
  | "conversations"
  | "findings"
  | "operations"
  | "not_found";

export interface NormalizerStatusResponse {
  mode: "ml" | "fallback";
  provider: string;
  model: string;
  ml_ready?: boolean;
  ml_model?: string | null;
  ml_enabled?: boolean;
  ml_error?: string | null;
}

export interface ConversationPayload {
  call_id: string;
  events: ConversationEvent[];
}

export interface TranscriptConvertResponse {
  mode: "ml" | "fallback";
  provider: string;
  model: string;
  conversation: ConversationPayload;
  normalizer_notes: string[];
  fallback_reason?: string | null;
}

export interface TranscriptIngestResponse {
  conversion: TranscriptConvertResponse;
  ingest: CallIngestResponse;
}
