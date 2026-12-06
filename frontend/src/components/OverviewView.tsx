import lavenderAtmosphereUrl from "../assets/lavender-atmosphere.jpg";
import type { DashboardSection, OverviewResponse, WorkerStatusResponse } from "../types/api";
import {
  classifyWorkerState,
  formatCategoryMeta,
  formatDurationMs,
  formatSeverityLabel,
  SEVERITY_ORDER,
  severityTone,
} from "../utils/format";
import { AviraSignalCanvas } from "./AviraSignalCanvas";
import { ArrowRightIcon, RefreshCwIcon } from "./Icons";
import { PolicySignalGraph } from "./PolicySignalGraph";
import { SeverityRing } from "./SeverityRing";
import { DedicatedStateView } from "./StateOverlay";
import { StatusTag } from "./StatusTag";

interface OverviewViewProps {
  active: boolean;
  overview: OverviewResponse | null;
  worker: WorkerStatusResponse | null;
  engineVersion: string | null;
  loading: boolean;
  error: string;
  onSelectCategory: (category: string) => void;
  onNavigateSection: (section: DashboardSection) => void;
  onRefreshNow: () => void;
}

export function OverviewView({
  active,
  overview,
  worker,
  engineVersion,
  loading,
  error,
  onSelectCategory,
  onNavigateSection,
  onRefreshNow,
}: OverviewViewProps) {
  const hasCalls = Boolean(overview && overview.total_calls > 0);
  const workerMeta = worker ? classifyWorkerState(worker) : null;
  const totalFindings = overview?.findings.total_findings ?? 0;
  const categoryEntries = Object.entries(overview?.findings.by_category ?? {});

  const violations = overview?.findings.by_classification.VIOLATION ?? 0;
  const reviewRequired = overview?.findings.by_classification.REVIEW_REQUIRED ?? 0;
  const informational = overview?.findings.by_classification.INFORMATIONAL ?? 0;
  const avgMsValue = overview?.jobs.avg_processing_duration_ms;

  return (
    <section
      id="section-overview"
      className="dashboard-section"
      aria-labelledby="heading-overview"
      hidden={!active}
    >
      {/* Borderless Edge-to-Edge White & Lavender Hero Stage with Pointer-Reactive Signal Waves */}
      <div className="hero-stage-fullbleed">
        <div className="hero-atmosphere-layer" aria-hidden="true">
          <img src={lavenderAtmosphereUrl} alt="" className="hero-atmosphere-img" />
          <AviraSignalCanvas
            callCount={overview?.total_calls ?? 0}
            violationCount={violations}
            active={active}
          />
          <div className="hero-scrim" />
        </div>

        <div className="hero-grid">
          <div className="hero-copy-col">
            <h2 id="heading-overview" className="hero-display">
              Check every voice call against policy rules.
            </h2>

            <p className="hero-lead">
              {hasCalls
                ? `Audited ${overview?.total_audits ?? 0} of ${overview?.total_calls ?? 0} recorded calls with ${violations} confirmed ${violations === 1 ? "breach" : "breaches"} and ${reviewRequired} ${reviewRequired === 1 ? "item" : "items"} needing privacy review.`
                : "Audits assistant voice calls for unauthorized actions, missed customer confirmation, false promises, and exposed personal data."}
            </p>

            <div className="hero-cta-row">
              <button
                type="button"
                className="btn btn-primary btn-pill"
                onClick={() => onNavigateSection("conversations")}
              >
                <span>Open conversations</span>
                <ArrowRightIcon />
              </button>
              <button
                type="button"
                className="btn btn-glass btn-pill"
                onClick={() => onNavigateSection(hasCalls ? "findings" : "operations")}
              >
                <span>{hasCalls ? `Review ${totalFindings} findings` : "Open queue monitor"}</span>
              </button>
            </div>

            <div className="ticks-grid" aria-label="Core summary counts" hidden={Boolean(error)}>
              <div className="metric-glass-tile">
                <span className="tick-label">Calls logged</span>
                <span className="tick-reading num" id="ov-total-calls">
                  {overview?.total_calls ?? 0}
                </span>
              </div>
              <div className="metric-glass-tile">
                <span className="tick-label">Audits done</span>
                <span className="tick-reading num" id="ov-total-audits">
                  {overview?.total_audits ?? 0}
                </span>
              </div>
              <div
                className={violations > 0 ? "metric-glass-tile is-alert" : "metric-glass-tile"}
              >
                <span className="tick-label">Breaches</span>
                <span className="tick-reading num">{violations}</span>
              </div>
              <div className="metric-glass-tile">
                <span className="tick-label">Avg audit</span>
                <span className="tick-reading num" id="ov-avg-duration">
                  {avgMsValue !== null && avgMsValue !== undefined ? (
                    <>
                      {Number(avgMsValue).toFixed(2)}
                      <span className="unit"> ms</span>
                    </>
                  ) : (
                    "None"
                  )}
                </span>
              </div>
            </div>
          </div>

          <div className="hero-glass-col">
            <div id="overview-error" className="error-banner" role="alert" hidden={!error}>
              {error}
            </div>

            <div
              id="overview-empty"
              className="dusk-glass-panel empty-glass-panel"
              hidden={!overview || hasCalls || Boolean(error)}
            >
              <DedicatedStateView
                embedded
                title="No calls recorded yet"
                description="Send call transcripts to the API or run the five sample scenarios to inspect live findings."
                commandSnippet="python -m avira.demo --serve"
                actionLabel="Open queue monitor"
                onAction={() => onNavigateSection("operations")}
              >
                <div className="empty-worker-meta">
                  <StatusTag
                    id="ov-empty-worker-pill"
                    label={error ? "Unavailable" : workerMeta ? workerMeta.label : "Checking"}
                    tone={error ? "bad" : workerMeta ? workerMeta.tone : "neutral"}
                  />
                  <p className="panel-note" id="ov-empty-worker-note">
                    {error
                      ? "Background status cannot be checked while the server is offline."
                      : workerMeta?.explanation ?? "Checking background reviewer status…"}
                  </p>
                </div>
              </DedicatedStateView>
            </div>

            {hasCalls ? (
              <div className="dusk-glass-panel">
                <div className="dusk-panel-head">
                  <div>
                    <h3>Rule triggers by severity</h3>
                    <p className="panel-caption">Hover across points to lock each severity count</p>
                  </div>
                  <span className="glass-badge mono num">
                    {overview?.jobs.completed_count ?? 0} checks done
                  </span>
                </div>

                <PolicySignalGraph overview={overview} />

                <div className="dusk-account-list" id="ov-category-list">
                  {categoryEntries.length === 0 ? (
                    <p className="muted-text">No rules have triggered yet.</p>
                  ) : (
                    categoryEntries.map(([category, count]) => {
                      const meta = formatCategoryMeta(category);
                      const ratio = totalFindings > 0 ? count / totalFindings : 0;
                      const pct = totalFindings > 0 ? Math.round(ratio * 100) : 0;
                      return (
                        <button
                          key={category}
                          type="button"
                          className="dusk-row-btn"
                          onClick={() => onSelectCategory(category)}
                        >
                          <span className="dusk-monogram mono">{meta.code}</span>
                          <span className="dusk-row-meta">
                            <span className="dusk-row-title">{meta.title}</span>
                          </span>
                          <span className="dusk-row-bar" aria-hidden="true">
                            <span
                              className="dusk-row-bar-fill"
                              style={{ transform: `scaleX(${Math.max(ratio, 0.04)})` }}
                            />
                          </span>
                          <span className="dusk-row-val num mono">
                            {count} ({pct}%)
                          </span>
                        </button>
                      );
                    })
                  )}
                </div>

                <div className="dusk-action-strip">
                  <span>
                    {violations} policy {violations === 1 ? "breach" : "breaches"} and{" "}
                    {reviewRequired} privacy{" "}
                    {reviewRequired === 1 ? "check" : "checks"} flagged
                  </span>
                  <button
                    type="button"
                    className="dusk-strip-cta"
                    onClick={() => onNavigateSection("findings")}
                  >
                    <span>Inspect findings</span>
                    <ArrowRightIcon />
                  </button>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      </div>

      {/* Balanced Lower Summary Cards */}
      <div id="overview-content" hidden={!hasCalls}>
        <div className="overview-lower-grid">
          <div className="glass-surface-card">
            <div className="panel-title-row">
              <div>
                <h3>Outcome &amp; risk breakdown</h3>
                <p className="panel-caption">
                  Confirmed breaches separated from masked privacy items needing review
                </p>
              </div>
            </div>

            <SeverityRing
              violations={violations}
              reviewRequired={reviewRequired}
              informational={informational}
              totalFindings={totalFindings}
            />

            <div className="ruled-list severity-list" id="ov-severity-list">
              {SEVERITY_ORDER.map((sev) => {
                const count = overview?.findings.by_severity[sev] ?? 0;
                const tone = severityTone(sev);
                const ratio = totalFindings > 0 ? count / totalFindings : 0;
                const pct = totalFindings > 0 ? Math.round(ratio * 100) : 0;
                return (
                  <div key={sev} className="ruled-meter-row">
                    <StatusTag label={formatSeverityLabel(sev)} tone={tone} />
                    <span className="meter-track" aria-hidden="true">
                      <span
                        className={`meter-fill meter-fill-${tone}`}
                        style={{
                          transform: `scaleX(${count > 0 ? Math.max(ratio, 0.03) : 0})`,
                        }}
                      />
                    </span>
                    <span className="meter-count num mono">
                      {totalFindings > 0 ? `${count} (${pct}%)` : String(count)}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="glass-surface-card runtime-summary-card">
            <div className="panel-title-row">
              <div>
                <h3>Review engine &amp; queue health</h3>
                <p className="panel-caption">
                  Background call processing speed and queue status
                </p>
              </div>
              <div className="row-actions">
                <span id="overview-loading" className="loading-indicator mono" hidden={!loading}>
                  Updating…
                </span>
                <StatusTag
                  id="ov-worker-badge"
                  label={workerMeta?.label ?? "Checking"}
                  tone={workerMeta?.tone ?? "neutral"}
                />
                <button
                  type="button"
                  className="btn btn-glass btn-small btn-icon"
                  onClick={onRefreshNow}
                  aria-label="Refresh overview telemetry"
                >
                  <RefreshCwIcon className={loading ? "spin-icon" : undefined} />
                  <span>Refresh</span>
                </button>
              </div>
            </div>

            <p className="panel-note" id="ov-worker-explanation">
              {workerMeta?.explanation ?? "Checking background reviewer status…"}
            </p>

            <dl className="definition-grid runtime-metrics-grid">
              <div>
                <dt>Queue backlog</dt>
                <dd className="num mono" id="ov-queue-depth">
                  {overview?.jobs.queue_depth ?? 0}
                </dd>
              </div>
              <div>
                <dt>Waiting in queue</dt>
                <dd className="num mono" id="ov-jobs-pending">
                  {overview?.jobs.pending_count ?? 0}
                </dd>
              </div>
              <div>
                <dt>In progress</dt>
                <dd className="num mono" id="ov-jobs-processing">
                  {overview?.jobs.processing_count ?? 0}
                </dd>
              </div>
              <div>
                <dt>Audited cleanly</dt>
                <dd className="num mono" id="ov-jobs-completed">
                  {overview?.jobs.completed_count ?? 0}
                </dd>
              </div>
              <div>
                <dt>Failed checks</dt>
                <dd className="num mono" id="ov-jobs-failed">
                  {overview?.jobs.failed_count ?? 0}
                </dd>
              </div>
              <div>
                <dt>Peak check time</dt>
                <dd className="num mono" id="ov-max-duration">
                  {formatDurationMs(overview?.jobs.max_processing_duration_ms)}
                </dd>
              </div>
              <div>
                <dt>Latest check time</dt>
                <dd className="num mono" id="ov-last-duration">
                  {formatDurationMs(overview?.jobs.last_processing_duration_ms)}
                </dd>
              </div>
              <div>
                <dt>Release</dt>
                <dd className="mono">{engineVersion ?? "0.1.2"}</dd>
              </div>
            </dl>

            <div className="runtime-card-footer">
              <span className="muted-text">
                {overview?.jobs.failed_count
                  ? `${overview.jobs.failed_count} failed check waiting in queue monitor`
                  : "All submitted calls processed without queue errors."}
              </span>
              <button
                type="button"
                className="btn btn-glass btn-small btn-pill"
                onClick={() => onNavigateSection("operations")}
              >
                <span>Manage queue</span>
                <ArrowRightIcon />
              </button>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
