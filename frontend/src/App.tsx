import { AppShellHeader } from "./components/AppShellHeader";
import { ConversationsView } from "./components/ConversationsView";
import { FindingsView } from "./components/FindingsView";
import { OperationsView } from "./components/OperationsView";
import { OverviewView } from "./components/OverviewView";
import { DedicatedStateView, ErrorRecoveryOverlay } from "./components/StateOverlay";
import { useDashboardController } from "./state/useDashboardController";

export function App() {
  const ctrl = useDashboardController();
  const isAnyBusy =
    ctrl.overviewLoading || ctrl.callsLoading || ctrl.findingsLoading || ctrl.opsLoading;

  return (
    <>
      <a className="skip-link" href="#main-content">
        Skip to content
      </a>

      <AppShellHeader
        activeSection={ctrl.activeSection}
        onSelectSection={(sec) => ctrl.switchSection(sec)}
      />

      <main id="main-content" className="workspace" tabIndex={-1}>
        <div
          id="global-status-region"
          className="sr-live-banner"
          aria-live="polite"
          hidden={!ctrl.globalNotice}
        >
          {ctrl.globalNotice}
        </div>

        {ctrl.activeSection === "not_found" ? (
          <section id="section-not-found" className="dashboard-section" aria-label="404 Not Found">
            <DedicatedStateView
              id="route-not-found-view"
              codeTag="Page not found"
              title="This view does not exist"
              description="Choose a section from the top bar or return to Overview."
              actionLabel="Back to Overview"
              onAction={() => ctrl.switchSection("overview")}
            />
          </section>
        ) : null}

        <OverviewView
          active={ctrl.activeSection === "overview"}
          overview={ctrl.overviewData}
          worker={ctrl.overviewWorker}
          engineVersion={ctrl.header.engineVersion}
          loading={ctrl.overviewLoading}
          error={ctrl.overviewError}
          onSelectCategory={(cat) => ctrl.openFindingsFiltered(cat)}
          onNavigateSection={(sec) => ctrl.switchSection(sec)}
          onRefreshNow={() => {
            void ctrl.refreshActiveSection();
          }}
        />

        <ConversationsView
          active={ctrl.activeSection === "conversations"}
          callsStatusFilter={ctrl.callsStatusFilter}
          callsSortBy={ctrl.callsSortBy}
          callsLimit={ctrl.callsLimit}
          callsOffset={ctrl.callsOffset}
          callsData={ctrl.callsData}
          callsLoading={ctrl.callsLoading}
          callsError={ctrl.callsError}
          onChangeSortBy={ctrl.setCallsSortBy}
          onApplyCallsFilter={ctrl.applyCallsFilter}
          onResetCallsFilter={ctrl.resetCallsFilter}
          onChangeCallsOffset={ctrl.setCallsOffset}
          selectedCallId={ctrl.selectedCallId}
          callRecord={ctrl.callRecord}
          selectedAuditRun={ctrl.selectedAuditRun}
          detailLoading={ctrl.detailLoading}
          detailError={ctrl.detailError}
          highlightedEventIds={ctrl.highlightedEventIds}
          submittingCall={ctrl.submittingCall}
          normalizerStatus={ctrl.normalizerStatus}
          onSubmitCall={ctrl.submitCallPayload}
          onConvertTranscript={ctrl.convertTranscriptPayload}
          onSubmitTranscript={ctrl.submitTranscriptPayload}
          onSelectCall={(callId) => {
            void ctrl.selectConversation(callId);
          }}
          onHighlightEvidence={ctrl.highlightEvidenceEvents}
        />

        <FindingsView
          active={ctrl.activeSection === "findings"}
          filters={ctrl.findingsFilters}
          sortBy={ctrl.findingsSortBy}
          limit={ctrl.findingsLimit}
          offset={ctrl.findingsOffset}
          data={ctrl.findingsData}
          policies={ctrl.policiesData}
          overview={ctrl.overviewData}
          callPreviews={ctrl.callPreviews}
          knownCategories={ctrl.knownCategories}
          exportCsvUrl={ctrl.exportFindingsCsvUrl}
          loading={ctrl.findingsLoading}
          error={ctrl.findingsError}
          onChangeSortBy={ctrl.setFindingsSortBy}
          onApplyFilters={ctrl.applyFindingsFilters}
          onResetFilters={ctrl.resetFindingsFilters}
          onChangeOffset={ctrl.setFindingsOffset}
          onLoadCallPreview={(callId) => {
            void ctrl.loadCallPreview(callId);
          }}
          onOpenAudit={(callId, auditId) => ctrl.openConversation(callId, auditId)}
        />

        <OperationsView
          active={ctrl.activeSection === "operations"}
          worker={ctrl.opsWorker}
          metrics={ctrl.opsMetrics}
          policies={ctrl.policiesData}
          normalizerStatus={ctrl.normalizerStatus}
          normalizerBusy={ctrl.normalizerBusy}
          normalizerError={ctrl.normalizerError}
          jobsFilters={ctrl.jobsFilters}
          jobsSortBy={ctrl.jobsSortBy}
          jobsLimit={ctrl.jobsLimit}
          jobsOffset={ctrl.jobsOffset}
          jobsData={ctrl.jobsData}
          selectedJob={ctrl.selectedJob}
          loading={ctrl.opsLoading}
          error={ctrl.opsError}
          retryingJobIds={ctrl.retryingJobIds}
          updatingPolicyIds={ctrl.updatingPolicyIds}
          onRefreshNow={() => {
            void ctrl.refreshActiveSection("operations");
          }}
          onToggleNormalizerEngine={ctrl.toggleNormalizerEngine}
          onChangeSortBy={ctrl.setJobsSortBy}
          onApplyJobsFilters={ctrl.applyJobsFilters}
          onResetJobsFilters={ctrl.resetJobsFilters}
          onChangeJobsOffset={ctrl.setJobsOffset}
          onInspectJob={(jobId) => {
            void ctrl.inspectJobDetails(jobId);
          }}
          onRetryJob={(job) => {
            void ctrl.triggerRetryJob(job);
          }}
          onUpdatePolicy={(policyId, patch) => {
            void ctrl.updatePolicyRule(policyId, patch);
          }}
        />
      </main>

      <ErrorRecoveryOverlay
        error={ctrl.activeErrorDetails}
        dismissed={ctrl.errorOverlayDismissed}
        countdownSec={ctrl.recoveryCountdownSec}
        retrying={isAnyBusy}
        onRetryNow={() => {
          void ctrl.refreshActiveSection();
        }}
        onDismiss={ctrl.dismissErrorOverlay}
        onGoHome={() => {
          ctrl.dismissErrorOverlay();
          ctrl.switchSection("overview");
        }}
      />
    </>
  );
}
