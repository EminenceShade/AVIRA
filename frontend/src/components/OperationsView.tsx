import { useState } from "react";
import { isJobRetryEligible } from "../api/client";
import type { JobsFilterValues } from "../state/useDashboardController";
import type {
  AuditJobMetricsResponse,
  AuditJobResponse,
  AuditJobsListResponse,
  JobsSortBy,
  NormalizerStatusResponse,
  PolicyRulesListResponse,
  Severity,
  WorkerStatusResponse,
} from "../types/api";
import {
  classifyWorkerState,
  formatCallTitle,
  formatCategoryMeta,
  formatDurationMs,
  formatJobStatusLabel,
  formatSeverityLabel,
  formatTimestamp,
  jobStatusTone,
} from "../utils/format";
import { ChevronDownIcon, RefreshCwIcon, SortBarsIcon } from "./Icons";
import { PaginationBar } from "./PaginationBar";
import { DedicatedStateView } from "./StateOverlay";
import { StatusTag } from "./StatusTag";

interface OperationsViewProps {
  active: boolean;
  worker: WorkerStatusResponse | null;
  metrics: AuditJobMetricsResponse | null;
  policies: PolicyRulesListResponse | null;
  normalizerStatus: NormalizerStatusResponse | null;
  normalizerBusy: boolean;
  normalizerError: string;
  jobsFilters: JobsFilterValues;
  jobsSortBy: JobsSortBy;
  jobsLimit: number;
  jobsOffset: number;
  jobsData: AuditJobsListResponse | null;
  selectedJob: AuditJobResponse | null;
  loading: boolean;
  error: string;
  retryingJobIds: Record<string, boolean>;
  updatingPolicyIds: Record<string, boolean>;
  onRefreshNow: () => void;
  onToggleNormalizerEngine: (mlEnabled: boolean) => Promise<void>;
  onChangeSortBy: (sortBy: JobsSortBy) => void;
  onApplyJobsFilters: (filters: JobsFilterValues) => void;
  onResetJobsFilters: () => void;
  onChangeJobsOffset: (offset: number) => void;
  onInspectJob: (jobId: string) => void;
  onRetryJob: (job: AuditJobResponse) => void;
  onUpdatePolicy: (policyId: string, patch: { enabled?: boolean; severity?: Severity }) => void;
}

const POLICY_SEVERITY_OPTIONS: readonly Severity[] = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
];

const JOB_STATUS_CHIPS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "All jobs" },
  { value: "COMPLETED", label: "Audited" },
  { value: "PENDING", label: "Queued" },
  { value: "PROCESSING", label: "In Progress" },
  { value: "FAILED", label: "Failed" },
];

const JOB_SORT_OPTIONS: ReadonlyArray<{ value: JobsSortBy; label: string }> = [
  { value: "recent", label: "Newest" },
  { value: "status", label: "Status" },
  { value: "duration_desc", label: "Longest run" },
  { value: "oldest", label: "Oldest" },
];

export function OperationsView({
  active,
  worker,
  metrics,
  policies,
  normalizerStatus,
  normalizerBusy,
  normalizerError,
  jobsFilters,
  jobsSortBy,
  jobsLimit,
  jobsOffset,
  jobsData,
  selectedJob,
  loading,
  error,
  retryingJobIds,
  updatingPolicyIds,
  onRefreshNow,
  onToggleNormalizerEngine,
  onChangeSortBy,
  onApplyJobsFilters,
  onResetJobsFilters,
  onChangeJobsOffset,
  onInspectJob,
  onRetryJob,
  onUpdatePolicy,
}: OperationsViewProps) {
  const [showWorkerConfig, setShowWorkerConfig] = useState<boolean>(false);

  const workerMeta = worker ? classifyWorkerState(worker) : null;
  const jobsItems = jobsData?.items ?? [];
  const policyItems = policies?.items ?? [];
  const isFiltered = Boolean(jobsFilters.status || jobsFilters.callId || jobsSortBy !== "recent");

  return (
    <section
      id="section-operations"
      className="dashboard-section"
      aria-labelledby="heading-operations"
      hidden={!active}
    >
      <div className="section-header">
        <div>
          <h2 id="heading-operations">Operations &amp; Guardrails</h2>
          <p className="section-subtitle">
            Monitor background audit processing, recover failed jobs, and verify active rules
          </p>
        </div>
        <div className="row-actions">
          <span id="operations-loading" className="loading-indicator mono" hidden={!loading}>
            Refreshing operations…
          </span>
          <button
            type="button"
            className="btn btn-glass btn-small btn-icon"
            onClick={onRefreshNow}
            aria-label="Refresh operations telemetry"
          >
            <RefreshCwIcon className={loading ? "spin-icon" : undefined} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div id="operations-error" className="error-banner" role="alert" hidden={!error}>
        {error}
      </div>

      {/* Runtime Health & Queue Throughput */}
      <div className="overview-lower-grid">
        <div className="glass-surface-card">
          <div className="panel-title-row">
            <div>
              <h3>Background reviewer</h3>
              <p className="panel-caption">Automatic call processing service</p>
            </div>
            <StatusTag
              id="ops-worker-badge"
              label={workerMeta?.label ?? "Checking"}
              tone={workerMeta?.tone ?? "neutral"}
            />
          </div>

          <p className="panel-note" id="ops-worker-explanation">
            {workerMeta?.explanation ?? "Checking background reviewer status…"}
          </p>

          <dl className="definition-grid">
            <div>
              <dt>Reviewer mode</dt>
              <dd>{worker?.enabled ? "Enabled" : "Paused"}</dd>
            </div>
            <div>
              <dt>Active loop</dt>
              <dd>{worker?.running ? "Running" : "Stopped"}</dd>
            </div>
            <div>
              <dt>Current job</dt>
              <dd className="mono">{worker?.active_job_id ? "Processing" : "Idle"}</dd>
            </div>
          </dl>

          <div>
            <button
              type="button"
              className="btn-link compact-toggle-link"
              aria-expanded={showWorkerConfig}
              aria-controls="ops-worker-config-panel"
              onClick={() => setShowWorkerConfig((prev) => !prev)}
            >
              <span>{showWorkerConfig ? "Hide timing settings" : "Timing settings"}</span>
              <ChevronDownIcon className={showWorkerConfig ? "rotated-chevron" : undefined} />
            </button>

            <div id="ops-worker-config-panel" hidden={!showWorkerConfig} style={{ marginTop: 12 }}>
              <dl className="definition-grid">
                <div>
                  <dt>Worker instance</dt>
                  <dd className="mono">{worker?.worker_id ?? "None"}</dd>
                </div>
                <div>
                  <dt>Poll interval</dt>
                  <dd className="num mono">
                    {worker?.poll_interval_seconds !== null &&
                    worker?.poll_interval_seconds !== undefined
                      ? `${worker.poll_interval_seconds} s`
                      : "Default"}
                  </dd>
                </div>
                <div>
                  <dt>Lease duration</dt>
                  <dd className="num mono">
                    {worker?.lease_duration_seconds !== null &&
                    worker?.lease_duration_seconds !== undefined
                      ? `${worker.lease_duration_seconds} s`
                      : "Default"}
                  </dd>
                </div>
              </dl>
            </div>
          </div>
        </div>

        <div className="glass-surface-card">
          <div className="panel-title-row">
            <div>
              <h3>Queue throughput</h3>
              <p className="panel-caption">Totals across queued, completed, and retried checks</p>
            </div>
          </div>

          <dl className="definition-grid definition-grid-4">
            <div>
              <dt>Backlog</dt>
              <dd className="num mono" id="ops-queue-depth">
                {metrics?.queue_depth ?? 0}
              </dd>
            </div>
            <div>
              <dt>Queued</dt>
              <dd className="num mono" id="ops-pending-count">
                {metrics?.pending_count ?? 0}
              </dd>
            </div>
            <div>
              <dt>In progress</dt>
              <dd className="num mono" id="ops-processing-count">
                {metrics?.processing_count ?? 0}
              </dd>
            </div>
            <div>
              <dt>Audited</dt>
              <dd className="num mono" id="ops-completed-count">
                {metrics?.completed_count ?? 0}
              </dd>
            </div>
            <div>
              <dt>Failed</dt>
              <dd className="num mono" id="ops-failed-count">
                {metrics?.failed_count ?? 0}
              </dd>
            </div>
            <div>
              <dt>Auto retries</dt>
              <dd className="num mono" id="ops-auto-retries">
                {metrics?.total_retry_attempts ?? 0}
              </dd>
            </div>
            <div>
              <dt>Manual retries</dt>
              <dd className="num mono" id="ops-manual-retries">
                {metrics?.total_manual_retries ?? 0}
              </dd>
            </div>
            <div>
              <dt>Avg duration</dt>
              <dd className="num mono" id="ops-avg-duration">
                {formatDurationMs(metrics?.avg_processing_duration_ms)}
              </dd>
            </div>
          </dl>
        </div>
      </div>

      {/* Local Pretrained ML & Deterministic Transcript Normalization Settings */}
      <div id="ops-normalizer-card" className="glass-surface-card">
        <div className="panel-title-row">
          <div>
            <h3>Transcript normalizer engine</h3>
            <p className="panel-caption">
              Runs locally via quantized int8 ONNX transformers with automatic deterministic parser fallback and zero external API dependencies
            </p>
          </div>
          <StatusTag
            id="ops-normalizer-status-badge"
            label={
              normalizerStatus?.mode === "ml"
                ? "Pretrained ML active"
                : "Deterministic parser"
            }
            tone={normalizerStatus?.mode === "ml" ? "ok" : "neutral"}
          />
        </div>

        <dl className="definition-grid">
          <div>
            <dt>Active mode</dt>
            <dd>
              {normalizerStatus?.mode === "ml"
                ? "Local Pretrained ML (ONNX)"
                : "Deterministic Rule Parser"}
            </dd>
          </div>
          <div>
            <dt>Provider / Model</dt>
            <dd className="mono">
              {normalizerStatus
                ? `${normalizerStatus.provider} / ${normalizerStatus.model}`
                : "local / deterministic-parser"}
            </dd>
          </div>
          <div>
            <dt>ONNX weights</dt>
            <dd className="mono">
              {normalizerStatus?.ml_ready ? "Cached locally (ready)" : "Pending / unavailable"}
            </dd>
          </div>
          {normalizerStatus?.ml_ready ? (
            <div>
              <dt>Normalizer tier</dt>
              <dd>
                <div className="quick-chip-group" role="group" aria-label="Transcript normalizer tier">
                  <button
                    type="button"
                    id="ops-normalizer-ml-btn"
                    className={`filter-chip${normalizerStatus.ml_enabled ? " is-active" : ""}`}
                    disabled={normalizerBusy}
                    onClick={() => {
                      void onToggleNormalizerEngine(true);
                    }}
                  >
                    Pretrained ML (ONNX)
                  </button>
                  <button
                    type="button"
                    id="ops-normalizer-fallback-btn"
                    className={`filter-chip${!normalizerStatus.ml_enabled ? " is-active" : ""}`}
                    disabled={normalizerBusy}
                    onClick={() => {
                      void onToggleNormalizerEngine(false);
                    }}
                  >
                    Deterministic parser
                  </button>
                </div>
              </dd>
            </div>
          ) : null}
        </dl>

        {normalizerError ? (
          <div id="ops-normalizer-error" className="error-banner" role="alert">
            {normalizerError}
          </div>
        ) : null}
      </div>

      {/* Audit Queue Jobs Section */}
      <div className="section-block">
        <div className="panel-title-row">
          <div>
            <h3>Audit queue</h3>
            <p className="panel-caption">
              Only jobs with a Failed state can be re-queued manually
            </p>
          </div>
        </div>

        <div className="slim-filter-shell" aria-label="Filter and sort audit jobs">
          <div className="slim-filter-row">
            <div className="quick-chip-group" role="group" aria-label="Filter jobs by status">
              {JOB_STATUS_CHIPS.map((chip) => {
                const isSelected = jobsFilters.status === chip.value;
                return (
                  <button
                    key={chip.value || "all"}
                    type="button"
                    className={isSelected ? "filter-chip is-active" : "filter-chip"}
                    aria-pressed={isSelected}
                    onClick={() => onApplyJobsFilters({ ...jobsFilters, status: chip.value })}
                  >
                    {chip.label}
                  </button>
                );
              })}
            </div>

            <div className="toolbar-controls-right">
              <div className="sort-pill-group" role="group" aria-label="Sort audit jobs">
                <span className="sort-pill-prefix">
                  <SortBarsIcon />
                  <span>Sort</span>
                </span>
                {JOB_SORT_OPTIONS.map((opt) => {
                  const isSelected = jobsSortBy === opt.value;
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

              {isFiltered ? (
                <button
                  type="button"
                  id="jobs-reset-btn"
                  className="btn btn-secondary btn-small"
                  onClick={onResetJobsFilters}
                >
                  Reset
                </button>
              ) : null}
            </div>
          </div>
        </div>

        <div id="jobs-empty" hidden={loading || Boolean(error) || jobsItems.length > 0}>
          <DedicatedStateView
            codeTag="Queue empty"
            title="No audit jobs match the filter"
            description="Reset the job filter or submit new conversations for processing."
            actionLabel={isFiltered ? "Show all jobs" : undefined}
            onAction={isFiltered ? onResetJobsFilters : undefined}
          />
        </div>

        <div className="table-wrapper" id="jobs-table-wrapper" hidden={jobsItems.length === 0}>
          <table>
            <thead>
              <tr>
                <th>Call</th>
                <th>Status</th>
                <th>Attempts</th>
                <th>Duration</th>
                <th>Error summary</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody id="jobs-table-body">
              {jobsItems.map((job) => {
                const retryAllowed = isJobRetryEligible(job);
                const retryPending = Boolean(retryingJobIds[job.job_id]);
                const errorSummary = job.last_error_message
                  ? job.last_error_message
                  : job.last_error_type || "None";

                return (
                  <tr
                    key={job.job_id}
                    data-job-id={job.job_id}
                    className={selectedJob?.job_id === job.job_id ? "is-selected" : undefined}
                  >
                    <td className="row-title-cell">{formatCallTitle(job.call_id)}</td>
                    <td>
                      <StatusTag
                        label={formatJobStatusLabel(job.status)}
                        tone={jobStatusTone(job.status)}
                      />
                    </td>
                    <td className="num mono">
                      {job.attempts_in_cycle} / {job.max_attempts}
                    </td>
                    <td className="num mono">{formatDurationMs(job.processing_duration_ms)}</td>
                    <td className="job-error-cell muted-cell">{errorSummary}</td>
                    <td>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-small inspect-job-btn"
                          onClick={() => onInspectJob(job.job_id)}
                        >
                          Inspect
                        </button>
                        {retryAllowed ? (
                          <button
                            type="button"
                            className="btn btn-primary btn-small retry-job-btn"
                            disabled={retryPending}
                            onClick={() => onRetryJob(job)}
                          >
                            {retryPending ? "Retrying…" : "Retry"}
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <PaginationBar
          id="jobs-pagination"
          infoId="jobs-page-info"
          prevId="jobs-prev-btn"
          nextId="jobs-next-btn"
          limit={jobsLimit}
          offset={jobsOffset}
          total={jobsData?.total ?? 0}
          itemCount={jobsItems.length}
          onPrev={() => onChangeJobsOffset(Math.max(0, jobsOffset - jobsLimit))}
          onNext={() => onChangeJobsOffset(jobsOffset + jobsLimit)}
        />

        {/* Selected Job Inspector */}
        <div className="glass-surface-card job-inspector" id="job-detail-card" hidden={!selectedJob}>
          {selectedJob ? (
            <>
              <div className="panel-title-row">
                <div>
                  <h4 id="job-detail-title">Job diagnostics: {formatCallTitle(selectedJob.call_id)}</h4>
                  <p className="panel-caption">Live timing, attempt counter, and failure notes</p>
                </div>
                <StatusTag
                  label={formatJobStatusLabel(selectedJob.status)}
                  tone={jobStatusTone(selectedJob.status)}
                />
              </div>

              <dl className="definition-grid definition-grid-4">
                <div>
                  <dt>Total attempts</dt>
                  <dd className="num mono">{selectedJob.total_attempt_count}</dd>
                </div>
                <div>
                  <dt>Manual retries</dt>
                  <dd className="num mono">{selectedJob.manual_retry_count}</dd>
                </div>
                <div>
                  <dt>Duration</dt>
                  <dd className="num mono">{formatDurationMs(selectedJob.processing_duration_ms)}</dd>
                </div>
                <div>
                  <dt>Updated</dt>
                  <dd className="num mono">{formatTimestamp(selectedJob.updated_at)}</dd>
                </div>
              </dl>

              {selectedJob.last_error_message || selectedJob.last_error_type ? (
                <div className="error-banner" role="status">
                  {selectedJob.last_error_type ? `${selectedJob.last_error_type}: ` : ""}
                  {selectedJob.last_error_message ?? ""}
                </div>
              ) : null}
            </>
          ) : null}
        </div>
      </div>

      {/* Active Safety Guardrails Configuration Table (Zero Conversation Redirects) */}
      <div className="section-block">
        <div className="panel-title-row">
          <div>
            <h3>Active safety guardrails</h3>
            <p className="panel-caption">
              Updates apply to upcoming audits while keeping historical audit records immutable
            </p>
          </div>
          {policies ? (
            <span className="glass-badge mono num" id="ops-policy-hash-badge">
              {policyItems.length} rules · snapshot {policies.policy_hash.slice(0, 8)}
            </span>
          ) : null}
        </div>

        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Guardrail</th>
                <th>Area</th>
                <th>Risk level</th>
                <th>Enforcement</th>
                <th>What it checks</th>
              </tr>
            </thead>
            <tbody id="ops-policies-body">
              {policyItems.map((rule) => {
                const area = formatCategoryMeta(rule.category);
                const isSaving = Boolean(updatingPolicyIds[rule.policy_id]);
                return (
                  <tr key={rule.policy_id} data-policy-id={rule.policy_id}>
                    <td className="row-title-cell">{rule.name ?? area.title}</td>
                    <td>{area.title}</td>
                    <td>
                      <div
                        className="sort-pill-group policy-sev-group"
                        role="group"
                        aria-label={`Risk level for ${rule.name ?? area.title}`}
                      >
                        {POLICY_SEVERITY_OPTIONS.map((sev) => {
                          const isSelected = rule.severity === sev;
                          return (
                            <button
                              key={sev}
                              type="button"
                              className={
                                isSelected ? "sort-pill-btn is-active" : "sort-pill-btn"
                              }
                              aria-pressed={isSelected}
                              disabled={isSaving}
                              onClick={() => onUpdatePolicy(rule.policy_id, { severity: sev })}
                            >
                              {formatSeverityLabel(sev)}
                            </button>
                          );
                        })}
                      </div>
                    </td>
                    <td>
                      <button
                        type="button"
                        className={
                          rule.enabled
                            ? "policy-toggle-btn is-enabled"
                            : "policy-toggle-btn is-paused"
                        }
                        aria-pressed={rule.enabled}
                        disabled={isSaving}
                        onClick={() =>
                          onUpdatePolicy(rule.policy_id, { enabled: !rule.enabled })
                        }
                      >
                        {isSaving ? "Saving…" : rule.enabled ? "Active" : "Paused"}
                      </button>
                    </td>
                    <td className="job-error-cell muted-cell">
                      {rule.description ?? "Evaluated during background call checks."}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
