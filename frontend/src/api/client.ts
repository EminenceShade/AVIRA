import type {
  AuditJobMetricsResponse,
  AuditJobResponse,
  AuditJobsListResponse,
  AuditRunResponse,
  AuditRunsListResponse,
  CallIngestResponse,
  CallRecordResponse,
  CallsListResponse,
  CallsSortBy,
  DatabaseStatus,
  FindingsListResponse,
  FindingsSortBy,
  JobsSortBy,
  NormalizerStatusResponse,
  OverviewResponse,
  PolicyRulesListResponse,
  Severity,
  TranscriptConvertResponse,
  TranscriptIngestResponse,
  WorkerStatusResponse,
} from "../types/api";

const REQUEST_TIMEOUT_MS = 8000;
const NORMALIZER_REQUEST_TIMEOUT_MS = 30000;
const controllers = new Map<string, AbortController>();

export class ApiError extends Error {
  statusCode?: number;

  constructor(message: string, statusCode?: number) {
    super(message);
    this.name = "ApiError";
    this.statusCode = statusCode;
  }
}

export function isJobRetryEligible(
  job: Pick<AuditJobResponse, "status"> | null | undefined,
): boolean {
  return Boolean(job && job.status === "FAILED");
}

function safeErrorMessage(statusCode: number, fallback: string): string {
  if (statusCode === 404) {
    return "The requested record could not be found.";
  }
  if (statusCode === 409) {
    return "This action is unavailable because the record state has changed.";
  }
  if (statusCode === 422) {
    return "One or more fields or filter options could not be validated.";
  }
  if (statusCode === 503) {
    return "The database or background service is temporarily unavailable.";
  }
  if (statusCode >= 500) {
    return "The AVIRA server ran into an unexpected error.";
  }
  return fallback;
}

function createAbortSignal(
  key: string,
  timeoutMs = REQUEST_TIMEOUT_MS,
): { signal: AbortSignal; cleanup: () => void } {
  const existing = controllers.get(key);
  if (existing) {
    existing.abort();
  }
  const controller = new AbortController();
  controllers.set(key, controller);
  const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);
  return {
    signal: controller.signal,
    cleanup() {
      window.clearTimeout(timeoutId);
      if (controllers.get(key) === controller) {
        controllers.delete(key);
      }
    },
  };
}

async function apiRequest<T>(
  key: string,
  path: string,
  options: RequestInit = {},
  timeoutMs = REQUEST_TIMEOUT_MS,
): Promise<T> {
  const { signal, cleanup } = createAbortSignal(key, timeoutMs);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (options.body) {
    headers["Content-Type"] = "application/json";
  }
  try {
    const response = await fetch(path, {
      method: options.method ?? "GET",
      headers,
      body: options.body,
      signal,
    });
    if (!response.ok) {
      let detailMsg = safeErrorMessage(
        response.status,
        `Request returned status ${response.status}.`,
      );
      if (response.status >= 400 && response.status < 500) {
        const body = (await response.json().catch(() => null)) as { detail?: unknown } | null;
        if (body && typeof body.detail === "string" && body.detail.trim()) {
          detailMsg = body.detail.trim();
        }
      }
      throw new ApiError(detailMsg, response.status);
    }
    return (await response.json()) as T;
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    if (err instanceof ApiError) {
      throw err;
    }
    throw new ApiError("Cannot reach the AVIRA server. Check that it is running locally.");
  } finally {
    cleanup();
  }
}

export async function fetchHealthStatus(): Promise<DatabaseStatus> {
  const { signal, cleanup } = createAbortSignal("health");
  try {
    const response = await fetch("/health", {
      method: "GET",
      headers: { Accept: "application/json" },
      signal,
    });
    const payload = (await response.json().catch(() => null)) as { database?: string } | null;
    if (response.ok && payload && payload.database === "ok") {
      return "ok";
    }
    return "error";
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    return "error";
  } finally {
    cleanup();
  }
}

export function getOverview(key = "overview"): Promise<OverviewResponse> {
  return apiRequest<OverviewResponse>(key, "/v1/overview");
}

export function getWorkerStatus(key = "worker"): Promise<WorkerStatusResponse> {
  return apiRequest<WorkerStatusResponse>(key, "/v1/worker");
}

export function getPolicies(): Promise<PolicyRulesListResponse> {
  return apiRequest<PolicyRulesListResponse>("policies", "/v1/policies");
}

export function getCalls(params: {
  limit: number;
  offset: number;
  jobStatus?: string;
  sortBy?: CallsSortBy;
}): Promise<CallsListResponse> {
  const query = new URLSearchParams();
  query.set("limit", String(params.limit));
  query.set("offset", String(params.offset));
  if (params.jobStatus) {
    query.set("job_status", params.jobStatus);
  }
  if (params.sortBy) {
    query.set("sort_by", params.sortBy);
  }
  return apiRequest<CallsListResponse>("calls", `/v1/calls?${query.toString()}`);
}

export function getRedactedCall(
  callId: string,
  cacheKey = "callDetail",
): Promise<CallRecordResponse> {
  return apiRequest<CallRecordResponse>(
    cacheKey,
    `/v1/calls/${encodeURIComponent(callId)}?redact_sensitive=true`,
  );
}

export function getCallAudits(callId: string): Promise<AuditRunsListResponse> {
  return apiRequest<AuditRunsListResponse>(
    "callAudits",
    `/v1/calls/${encodeURIComponent(callId)}/audits?limit=50&offset=0`,
  );
}

export function getAuditDetail(auditId: string): Promise<AuditRunResponse> {
  return apiRequest<AuditRunResponse>("auditDetail", `/v1/audits/${encodeURIComponent(auditId)}`);
}

export function getAudits(params: { limit: number; offset: number }): Promise<AuditRunsListResponse> {
  const query = new URLSearchParams();
  query.set("limit", String(params.limit));
  query.set("offset", String(params.offset));
  return apiRequest<AuditRunsListResponse>("auditsList", `/v1/audits?${query.toString()}`);
}

function buildFindingsSearchParams(params: {
  limit?: number;
  offset?: number;
  category?: string;
  severity?: string;
  classification?: string;
  callId?: string;
  auditId?: string;
  policyId?: string;
  q?: string;
  sortBy?: FindingsSortBy;
}): URLSearchParams {
  const query = new URLSearchParams();
  if (params.limit !== undefined) {
    query.set("limit", String(params.limit));
  }
  if (params.offset !== undefined) {
    query.set("offset", String(params.offset));
  }
  if (params.category) {
    query.set("category", params.category);
  }
  if (params.severity) {
    query.set("severity", params.severity);
  }
  if (params.classification) {
    query.set("classification", params.classification);
  }
  if (params.callId) {
    query.set("call_id", params.callId);
  }
  if (params.auditId) {
    query.set("audit_id", params.auditId);
  }
  if (params.policyId) {
    query.set("policy_id", params.policyId);
  }
  if (params.q && params.q.trim()) {
    query.set("q", params.q.trim());
  }
  if (params.sortBy) {
    query.set("sort_by", params.sortBy);
  }
  return query;
}

export function getFindings(params: {
  limit: number;
  offset: number;
  category?: string;
  severity?: string;
  classification?: string;
  callId?: string;
  auditId?: string;
  policyId?: string;
  q?: string;
  sortBy?: FindingsSortBy;
}): Promise<FindingsListResponse> {
  const query = buildFindingsSearchParams(params);
  return apiRequest<FindingsListResponse>("findings", `/v1/findings?${query.toString()}`);
}

export function buildFindingsExportUrl(params: {
  category?: string;
  severity?: string;
  classification?: string;
  callId?: string;
  auditId?: string;
  policyId?: string;
  q?: string;
  sortBy?: FindingsSortBy;
}): string {
  const query = buildFindingsSearchParams(params);
  return `/v1/findings/export?${query.toString()}`;
}

export function submitCall(payload: unknown): Promise<CallIngestResponse> {
  return apiRequest<CallIngestResponse>("submitCall", "/v1/calls", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function updatePolicy(
  policyId: string,
  patch: { enabled?: boolean; severity?: Severity },
): Promise<PolicyRulesListResponse> {
  return apiRequest<PolicyRulesListResponse>(
    `policy:${policyId}`,
    `/v1/policies/${encodeURIComponent(policyId)}`,
    {
      method: "PATCH",
      body: JSON.stringify(patch),
    },
  );
}

export function getJobMetrics(): Promise<AuditJobMetricsResponse> {
  return apiRequest<AuditJobMetricsResponse>("jobMetrics", "/v1/audit-jobs/metrics");
}

export function getJobs(params: {
  limit: number;
  offset: number;
  status?: string;
  callId?: string;
  sortBy?: JobsSortBy;
}): Promise<AuditJobsListResponse> {
  const query = new URLSearchParams();
  query.set("limit", String(params.limit));
  query.set("offset", String(params.offset));
  if (params.status) {
    query.set("status", params.status);
  }
  if (params.callId) {
    query.set("call_id", params.callId);
  }
  if (params.sortBy) {
    query.set("sort_by", params.sortBy);
  }
  return apiRequest<AuditJobsListResponse>("jobsList", `/v1/audit-jobs?${query.toString()}`);
}

export function getJobDetail(jobId: string): Promise<AuditJobResponse> {
  return apiRequest<AuditJobResponse>("jobDetail", `/v1/audit-jobs/${encodeURIComponent(jobId)}`);
}

export function retryJob(jobId: string): Promise<AuditJobResponse> {
  return apiRequest<AuditJobResponse>(
    `retry:${jobId}`,
    `/v1/audit-jobs/${encodeURIComponent(jobId)}/retry`,
    { method: "POST" },
  );
}

export function getNormalizerStatus(
  key = "normalizerStatus",
): Promise<NormalizerStatusResponse> {
  return apiRequest<NormalizerStatusResponse>(key, "/v1/normalizer/status");
}

export function setNormalizerMode(
  mlEnabled: boolean,
): Promise<NormalizerStatusResponse> {
  return apiRequest<NormalizerStatusResponse>("normalizerMode", "/v1/normalizer/mode", {
    method: "POST",
    body: JSON.stringify({ ml_enabled: mlEnabled }),
  });
}

export function convertTranscript(params: {
  raw_transcript: string;
  call_id?: string | null;
  force_fallback?: boolean;
}): Promise<TranscriptConvertResponse> {
  return apiRequest<TranscriptConvertResponse>(
    "transcriptConvert",
    "/v1/transcripts/convert",
    {
      method: "POST",
      body: JSON.stringify(params),
    },
    NORMALIZER_REQUEST_TIMEOUT_MS,
  );
}

export function ingestTranscript(params: {
  raw_transcript: string;
  call_id?: string | null;
  force_fallback?: boolean;
}): Promise<TranscriptIngestResponse> {
  return apiRequest<TranscriptIngestResponse>(
    "transcriptIngest",
    "/v1/transcripts/ingest",
    {
      method: "POST",
      body: JSON.stringify(params),
    },
    NORMALIZER_REQUEST_TIMEOUT_MS,
  );
}

