import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  buildFindingsExportUrl,
  convertTranscript,
  fetchHealthStatus,
  getAuditDetail,
  getCallAudits,
  getCalls,
  getFindings,
  getJobDetail,
  getJobMetrics,
  getJobs,
  getNormalizerStatus,
  getOverview,
  getPolicies,
  getRedactedCall,
  getWorkerStatus,
  ingestTranscript,
  isJobRetryEligible,
  retryJob,
  setNormalizerMode,
  submitCall,
  updatePolicy,
} from "../api/client";
import type {
  ApiErrorDetails,
  AuditJobMetricsResponse,
  AuditJobResponse,
  AuditJobsListResponse,
  AuditRunResponse,
  AuditRunsListResponse,
  CallIngestResponse,
  CallRecordResponse,
  CallsListResponse,
  CallsSortBy,
  DashboardSection,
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
import { DEFAULT_CATEGORIES } from "../utils/format";

const REFRESH_INTERVAL_MS = 5000;
const ERROR_RECOVERY_INTERVAL_SEC = 3;

export interface HeaderHealthState {
  engineVersion: string | null;
  dbStatus: DatabaseStatus | "checking";
  worker: WorkerStatusResponse | null;
}

export interface FindingsFilterValues {
  category: string;
  severity: string;
  classification: string;
  callId: string;
  auditId: string;
  policyId: string;
  q: string;
}

export interface JobsFilterValues {
  status: string;
  callId: string;
}

const EMPTY_FINDINGS_FILTERS: FindingsFilterValues = {
  category: "",
  severity: "",
  classification: "",
  callId: "",
  auditId: "",
  policyId: "",
  q: "",
};

const EMPTY_JOBS_FILTERS: JobsFilterValues = {
  status: "",
  callId: "",
};

function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError";
}

function errorMessageOf(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return fallback;
}

function errorStatusOf(err: unknown): number | null {
  if (err instanceof ApiError && typeof err.statusCode === "number") {
    return err.statusCode;
  }
  return null;
}

function readSectionFromHash(): DashboardSection {
  if (typeof window === "undefined") {
    return "overview";
  }
  const hash = window.location.hash.replace(/^#/, "");
  if (!hash) {
    return "overview";
  }
  if (
    hash === "overview" ||
    hash === "conversations" ||
    hash === "findings" ||
    hash === "operations"
  ) {
    return hash;
  }
  return "not_found";
}

export function useDashboardController() {
  const [activeSection, setActiveSectionState] = useState<DashboardSection>(readSectionFromHash);
  const [globalNotice, setGlobalNotice] = useState<string>("");
  const [recoveryCountdownSec, setRecoveryCountdownSec] = useState<number>(
    ERROR_RECOVERY_INTERVAL_SEC,
  );
  const [errorOverlayDismissed, setErrorOverlayDismissed] = useState<boolean>(false);

  const [header, setHeader] = useState<HeaderHealthState>({
    engineVersion: null,
    dbStatus: "checking",
    worker: null,
  });

  // Overview state
  const [overviewData, setOverviewData] = useState<OverviewResponse | null>(null);
  const [overviewWorker, setOverviewWorker] = useState<WorkerStatusResponse | null>(null);
  const [overviewLoading, setOverviewLoading] = useState<boolean>(false);
  const [overviewError, setOverviewError] = useState<string>("");
  const [overviewErrorCode, setOverviewErrorCode] = useState<number | null>(null);
  const [knownCategories, setKnownCategories] = useState<string[]>([...DEFAULT_CATEGORIES]);

  // Conversations & Inspector state
  const [callsStatusFilter, setCallsStatusFilter] = useState<string>("");
  const [callsSortBy, setCallsSortBy] = useState<CallsSortBy>("risk");
  const [callsLimit, setCallsLimit] = useState<number>(10);
  const [callsOffset, setCallsOffset] = useState<number>(0);
  const [callsData, setCallsData] = useState<CallsListResponse | null>(null);
  const [callsLoading, setCallsLoading] = useState<boolean>(false);
  const [callsError, setCallsError] = useState<string>("");
  const [callsErrorCode, setCallsErrorCode] = useState<number | null>(null);

  const [selectedCallId, setSelectedCallId] = useState<string | null>(null);
  const [callRecord, setCallRecord] = useState<CallRecordResponse | null>(null);
  const [callAuditHistory, setCallAuditHistory] = useState<AuditRunsListResponse | null>(null);
  const [selectedAuditId, setSelectedAuditId] = useState<string | null>(null);
  const [selectedAuditRun, setSelectedAuditRun] = useState<AuditRunResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [detailError, setDetailError] = useState<string>("");
  const [detailErrorCode, setDetailErrorCode] = useState<number | null>(null);
  const [highlightedEventIds, setHighlightedEventIds] = useState<string[]>([]);

  // Findings Policy Workbench state
  const [findingsFilters, setFindingsFilters] = useState<FindingsFilterValues>(EMPTY_FINDINGS_FILTERS);
  const [findingsSortBy, setFindingsSortBy] = useState<FindingsSortBy>("severity");
  const [findingsLimit] = useState<number>(20);
  const [findingsOffset, setFindingsOffset] = useState<number>(0);
  const [findingsData, setFindingsData] = useState<FindingsListResponse | null>(null);
  const [policiesData, setPoliciesData] = useState<PolicyRulesListResponse | null>(null);
  const [callPreviews, setCallPreviews] = useState<Record<string, CallRecordResponse>>({});
  const [findingsLoading, setFindingsLoading] = useState<boolean>(false);
  const [findingsError, setFindingsError] = useState<string>("");
  const [findingsErrorCode, setFindingsErrorCode] = useState<number | null>(null);

  // Operations state
  const [opsWorker, setOpsWorker] = useState<WorkerStatusResponse | null>(null);
  const [opsMetrics, setOpsMetrics] = useState<AuditJobMetricsResponse | null>(null);
  const [jobsFilters, setJobsFilters] = useState<JobsFilterValues>(EMPTY_JOBS_FILTERS);
  const [jobsSortBy, setJobsSortBy] = useState<JobsSortBy>("recent");
  const [jobsLimit] = useState<number>(15);
  const [jobsOffset, setJobsOffset] = useState<number>(0);
  const [jobsData, setJobsData] = useState<AuditJobsListResponse | null>(null);
  const [selectedJob, setSelectedJob] = useState<AuditJobResponse | null>(null);
  const [opsLoading, setOpsLoading] = useState<boolean>(false);
  const [opsError, setOpsError] = useState<string>("");
  const [opsErrorCode, setOpsErrorCode] = useState<number | null>(null);
  const [retryingJobIds, setRetryingJobIds] = useState<Record<string, boolean>>({});
  const [updatingPolicyIds, setUpdatingPolicyIds] = useState<Record<string, boolean>>({});
  const [submittingCall, setSubmittingCall] = useState<boolean>(false);

  const [normalizerStatus, setNormalizerStatus] = useState<NormalizerStatusResponse | null>(null);
  const [normalizerBusy, setNormalizerBusy] = useState<boolean>(false);
  const [normalizerError, setNormalizerError] = useState<string>("");

  const refreshInProgressRef = useRef<boolean>(false);

  const syncCategories = useCallback((byCategory: Record<string, number> | undefined) => {
    const merged = new Set<string>(DEFAULT_CATEGORIES);
    if (byCategory) {
      for (const cat of Object.keys(byCategory)) {
        merged.add(cat);
      }
    }
    setKnownCategories(Array.from(merged));
  }, []);

  const markHeaderUnavailable = useCallback(() => {
    setHeader((prev) => ({
      engineVersion: prev.engineVersion,
      dbStatus: "error",
      worker: null,
    }));
  }, []);

  const loadHeaderSummary = useCallback(async () => {
    try {
      const [overview, worker] = await Promise.all([
        getOverview("overviewHeader"),
        getWorkerStatus("workerHeader"),
      ]);
      syncCategories(overview.findings.by_category);
      setHeader({
        engineVersion: overview.engine_version,
        dbStatus: overview.database,
        worker,
      });
    } catch (err) {
      if (!isAbortError(err)) {
        markHeaderUnavailable();
      }
    }
  }, [markHeaderUnavailable, syncCategories]);

  const loadOverview = useCallback(async () => {
    setOverviewLoading(true);
    setOverviewError("");
    setOverviewErrorCode(null);
    try {
      const [overview, worker] = await Promise.all([
        getOverview("overview"),
        getWorkerStatus("worker"),
      ]);
      setOverviewData(overview);
      setOverviewWorker(worker);
      syncCategories(overview.findings.by_category);
      setHeader({
        engineVersion: overview.engine_version,
        dbStatus: overview.database,
        worker,
      });
      setErrorOverlayDismissed(false);
    } catch (err) {
      if (isAbortError(err)) {
        return;
      }
      markHeaderUnavailable();
      setOverviewErrorCode(errorStatusOf(err));
      setOverviewError(errorMessageOf(err, "Unable to load summary metrics."));
    } finally {
      setOverviewLoading(false);
    }
  }, [markHeaderUnavailable, syncCategories]);

  const loadCalls = useCallback(
    async (opts?: {
      limit?: number;
      offset?: number;
      jobStatus?: string;
      sortBy?: CallsSortBy;
    }) => {
      const effectiveLimit = opts?.limit ?? callsLimit;
      const effectiveOffset = opts?.offset ?? callsOffset;
      const effectiveStatus = opts?.jobStatus ?? callsStatusFilter;
      const effectiveSort = opts?.sortBy ?? callsSortBy;
      setCallsLoading(true);
      setCallsError("");
      setCallsErrorCode(null);
      try {
        const data = await getCalls({
          limit: effectiveLimit,
          offset: effectiveOffset,
          jobStatus: effectiveStatus,
          sortBy: effectiveSort,
        });
        setCallsData(data);
        setErrorOverlayDismissed(false);
      } catch (err) {
        if (!isAbortError(err)) {
          setCallsErrorCode(errorStatusOf(err));
          setCallsError(errorMessageOf(err, "Unable to load recorded conversations."));
        }
      } finally {
        setCallsLoading(false);
      }
    },
    [callsLimit, callsOffset, callsSortBy, callsStatusFilter],
  );

  const selectAuditRun = useCallback(async (auditId: string) => {
    setSelectedAuditId(auditId);
    setDetailError("");
    setDetailErrorCode(null);
    try {
      const auditRun = await getAuditDetail(auditId);
      setSelectedAuditRun(auditRun);
      setHighlightedEventIds([]);
    } catch (err) {
      if (!isAbortError(err)) {
        setDetailErrorCode(errorStatusOf(err));
        setDetailError(errorMessageOf(err, "Unable to load review findings."));
      }
    }
  }, []);

  const selectConversation = useCallback(
    async (callId: string, preferredAuditId: string | null = null) => {
      setSelectedCallId(callId);
      setDetailLoading(true);
      setDetailError("");
      setDetailErrorCode(null);
      setHighlightedEventIds([]);
      try {
        const [record, history] = await Promise.all([
          getRedactedCall(callId),
          getCallAudits(callId),
        ]);
        setCallRecord(record);
        setCallAuditHistory(history);

        const targetAuditId =
          preferredAuditId ??
          (history.items.length > 0 ? history.items[0].audit_id : null);
        if (targetAuditId) {
          await selectAuditRun(targetAuditId);
        } else {
          setSelectedAuditId(null);
          setSelectedAuditRun(null);
        }
      } catch (err) {
        if (!isAbortError(err)) {
          setDetailErrorCode(errorStatusOf(err));
          setDetailError(errorMessageOf(err, "Unable to load conversation transcript."));
        }
      } finally {
        setDetailLoading(false);
      }
    },
    [selectAuditRun],
  );

  const loadCallPreview = useCallback(
    async (callId: string) => {
      if (callPreviews[callId]) {
        return;
      }
      try {
        const record = await getRedactedCall(callId, `preview:${callId}`);
        setCallPreviews((prev) => ({ ...prev, [callId]: record }));
      } catch {
        // Ignore silent inline preview prefetch errors cleanly
      }
    },
    [callPreviews],
  );

  const loadFindings = useCallback(
    async (opts?: {
      filters?: FindingsFilterValues;
      offset?: number;
      sortBy?: FindingsSortBy;
    }) => {
      const activeFilters = opts?.filters ?? findingsFilters;
      const activeOffset = opts?.offset ?? findingsOffset;
      const activeSort = opts?.sortBy ?? findingsSortBy;
      setFindingsLoading(true);
      setFindingsError("");
      setFindingsErrorCode(null);
      try {
        const [data, policies, overview] = await Promise.all([
          getFindings({
            limit: findingsLimit,
            offset: activeOffset,
            sortBy: activeSort,
            ...activeFilters,
          }),
          getPolicies(),
          getOverview("overviewFindingsCount"),
        ]);
        setFindingsData(data);
        setPoliciesData(policies);
        setOverviewData(overview);
        setErrorOverlayDismissed(false);
      } catch (err) {
        if (!isAbortError(err)) {
          setFindingsErrorCode(errorStatusOf(err));
          setFindingsError(errorMessageOf(err, "Unable to load policy findings."));
        }
      } finally {
        setFindingsLoading(false);
      }
    },
    [findingsFilters, findingsLimit, findingsOffset, findingsSortBy],
  );

  const loadOperations = useCallback(
    async (opts?: {
      jobsFilters?: JobsFilterValues;
      jobsOffset?: number;
      sortBy?: JobsSortBy;
    }) => {
      const effectiveJobsFilters = opts?.jobsFilters ?? jobsFilters;
      const effectiveJobsOffset = opts?.jobsOffset ?? jobsOffset;
      const effectiveJobsSort = opts?.sortBy ?? jobsSortBy;
      setOpsLoading(true);
      setOpsError("");
      setOpsErrorCode(null);
      try {
        const [dbStatus, worker, metrics, jobs, policies] = await Promise.all([
          fetchHealthStatus(),
          getWorkerStatus("workerOps"),
          getJobMetrics(),
          getJobs({
            limit: jobsLimit,
            offset: effectiveJobsOffset,
            status: effectiveJobsFilters.status,
            callId: effectiveJobsFilters.callId,
            sortBy: effectiveJobsSort,
          }),
          getPolicies(),
        ]);
        setOpsWorker(worker);
        setOpsMetrics(metrics);
        setJobsData(jobs);
        setPoliciesData(policies);
        setHeader((prev) => ({
          engineVersion: prev.engineVersion,
          dbStatus,
          worker,
        }));
        setErrorOverlayDismissed(false);
      } catch (err) {
        if (isAbortError(err)) {
          return;
        }
        markHeaderUnavailable();
        setOpsErrorCode(errorStatusOf(err));
        setOpsError(errorMessageOf(err, "Unable to load queue operations."));
      } finally {
        setOpsLoading(false);
      }
    },
    [jobsFilters, jobsLimit, jobsOffset, jobsSortBy, markHeaderUnavailable],
  );

  const refreshActiveSection = useCallback(
    async (sectionOverride?: DashboardSection) => {
      const target = sectionOverride ?? activeSection;
      if (refreshInProgressRef.current) {
        return;
      }
      refreshInProgressRef.current = true;
      try {
        if (target === "overview") {
          await loadOverview();
        } else if (target === "conversations") {
          await Promise.all([loadCalls(), loadHeaderSummary()]);
        } else if (target === "findings") {
          await Promise.all([loadFindings(), loadHeaderSummary()]);
        } else if (target === "operations") {
          await loadOperations();
        } else {
          await loadHeaderSummary();
        }
      } finally {
        refreshInProgressRef.current = false;
      }
    },
    [activeSection, loadCalls, loadFindings, loadHeaderSummary, loadOperations, loadOverview],
  );

  const switchSection = useCallback(
    (section: DashboardSection, options?: { skipResetScroll?: boolean }) => {
      setGlobalNotice("");
      setActiveSectionState(section);
      if (typeof window !== "undefined") {
        window.history.replaceState(null, "", `#${section}`);
        if (!options?.skipResetScroll) {
          window.scrollTo({ top: 0, behavior: "auto" });
        }
      }
    },
    [],
  );

  const openConversation = useCallback(
    (callId: string, preferredAuditId: string | null = null) => {
      switchSection("conversations", { skipResetScroll: true });
      void selectConversation(callId, preferredAuditId);
      if (typeof window !== "undefined") {
        window.requestAnimationFrame(() => {
          const panel = document.getElementById("conversation-detail-card");
          if (panel && "scrollIntoView" in panel) {
            panel.scrollIntoView({ behavior: "smooth", block: "start" });
          }
        });
      }
    },
    [selectConversation, switchSection],
  );

  const openFindingsFiltered = useCallback(
    (category: string) => {
      const updated = { ...EMPTY_FINDINGS_FILTERS, category };
      setFindingsFilters(updated);
      setFindingsOffset(0);
      switchSection("findings");
    },
    [switchSection],
  );

  const inspectJobDetails = useCallback(async (jobId: string) => {
    try {
      const job = await getJobDetail(jobId);
      setSelectedJob(job);
    } catch (err) {
      if (!isAbortError(err)) {
        setOpsError(errorMessageOf(err, "Unable to load check details."));
      }
    }
  }, []);

  const triggerRetryJob = useCallback(
    async (job: AuditJobResponse) => {
      if (!isJobRetryEligible(job)) {
        return;
      }
      setRetryingJobIds((prev) => ({ ...prev, [job.job_id]: true }));
      setOpsError("");
      try {
        const updated = await retryJob(job.job_id);
        setGlobalNotice("Queued manual retry for failed check.");
        setSelectedJob((current) => (current?.job_id === job.job_id ? updated : current));
        await loadOperations();
      } catch (err) {
        if (!isAbortError(err)) {
          setOpsError(errorMessageOf(err, "Unable to retry failed check."));
        }
      } finally {
        setRetryingJobIds((prev) => {
          const next = { ...prev };
          delete next[job.job_id];
          return next;
        });
      }
    },
    [loadOperations],
  );

  const submitCallPayload = useCallback(
    async (payload: unknown): Promise<CallIngestResponse> => {
      setSubmittingCall(true);
      try {
        const resp = await submitCall(payload);
        setGlobalNotice(
          resp.ingest_status === "created"
            ? "Conversation queued for background audit."
            : "Matching call payload already stored; showing existing record.",
        );
        await Promise.all([loadCalls(), loadOverview()]);
        void selectConversation(resp.call_id);
        return resp;
      } finally {
        setSubmittingCall(false);
      }
    },
    [loadCalls, loadOverview, selectConversation],
  );

  const loadNormalizerStatus = useCallback(async () => {
    try {
      const st = await getNormalizerStatus();
      setNormalizerStatus(st);
    } catch {
      // Initial status check stays silent so deterministic parsing remains usable.
    }
  }, []);

  const toggleNormalizerEngine = useCallback(async (mlEnabled: boolean) => {
    setNormalizerBusy(true);
    setNormalizerError("");
    try {
      const updated = await setNormalizerMode(mlEnabled);
      setNormalizerStatus(updated);
      setGlobalNotice(
        updated.mode === "ml"
          ? `Local Pretrained ML enabled (${updated.model}).`
          : "Switched to deterministic transcript parser.",
      );
    } catch (err) {
      setNormalizerError(errorMessageOf(err, "Could not switch normalizer engine."));
    } finally {
      setNormalizerBusy(false);
    }
  }, []);

  const convertTranscriptPayload = useCallback(
    async (params: {
      raw_transcript: string;
      call_id?: string | null;
      force_fallback?: boolean;
    }): Promise<TranscriptConvertResponse> => {
      return convertTranscript(params);
    },
    [],
  );

  const submitTranscriptPayload = useCallback(
    async (params: {
      raw_transcript: string;
      call_id?: string | null;
      force_fallback?: boolean;
    }): Promise<TranscriptIngestResponse> => {
      setSubmittingCall(true);
      try {
        const resp = await ingestTranscript(params);
        setGlobalNotice(
          resp.ingest.ingest_status === "created"
            ? resp.conversion.mode === "ml"
              ? "Normalized locally via Pretrained ML (ONNX) and queued for audit."
              : "Converted with deterministic parser rules and queued for audit."
            : "Matching call payload already stored; showing existing record.",
        );
        await Promise.all([loadCalls(), loadOverview()]);
        void selectConversation(resp.ingest.call_id);
        return resp;
      } finally {
        setSubmittingCall(false);
      }
    },
    [loadCalls, loadOverview, selectConversation],
  );

  const exportFindingsCsvUrl = useMemo(
    () =>
      buildFindingsExportUrl({
        sortBy: findingsSortBy,
        ...findingsFilters,
      }),
    [findingsFilters, findingsSortBy],
  );

  const updatePolicyRule = useCallback(
    async (policyId: string, patch: { enabled?: boolean; severity?: Severity }) => {
      setUpdatingPolicyIds((prev) => ({ ...prev, [policyId]: true }));
      setOpsError("");
      try {
        const updatedPolicies = await updatePolicy(policyId, patch);
        setPoliciesData(updatedPolicies);
        setGlobalNotice("Saved updated guardrail settings for upcoming audits.");
      } catch (err) {
        if (!isAbortError(err)) {
          setOpsError(errorMessageOf(err, "Unable to update policy rule."));
        }
      } finally {
        setUpdatingPolicyIds((prev) => {
          const next = { ...prev };
          delete next[policyId];
          return next;
        });
      }
    },
    [],
  );

  useEffect(() => {
    void loadNormalizerStatus();
  }, [loadNormalizerStatus]);

  useEffect(() => {
    void refreshActiveSection(activeSection);
  }, [
    activeSection,
    callsLimit,
    callsOffset,
    callsSortBy,
    callsStatusFilter,
    findingsFilters,
    findingsOffset,
    findingsSortBy,
    jobsFilters,
    jobsOffset,
    jobsSortBy,
  ]); // eslint-disable-line react-hooks/exhaustive-deps

  // Silent background auto-refresh with tab-visibility pause
  useEffect(() => {
    let timerId: number | null = null;

    const schedule = () => {
      if (document.hidden) {
        return;
      }
      timerId = window.setTimeout(() => {
        void refreshActiveSection().then(schedule);
      }, REFRESH_INTERVAL_MS);
    };

    const handleVisibility = () => {
      if (document.hidden) {
        if (timerId !== null) {
          window.clearTimeout(timerId);
          timerId = null;
        }
      } else {
        void refreshActiveSection().then(schedule);
      }
    };

    schedule();
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, [refreshActiveSection]);

  // Listen for browser hash changes so invalid routes show the dedicated 404 screen cleanly
  useEffect(() => {
    const handleHashChange = () => {
      const next = readSectionFromHash();
      setActiveSectionState(next);
      if (next === "not_found" && document.activeElement instanceof HTMLElement) {
        document.activeElement.blur();
      }
    };
    window.addEventListener("hashchange", handleHashChange);
    return () => window.removeEventListener("hashchange", handleHashChange);
  }, []);

  const activeErrorDetails = useMemo<ApiErrorDetails | null>(() => {
    if (activeSection === "overview" && overviewError) {
      return { message: overviewError, statusCode: overviewErrorCode, section: "overview" };
    }
    if (activeSection === "conversations") {
      if (callsError) {
        return { message: callsError, statusCode: callsErrorCode, section: "conversations" };
      }
      if (detailError) {
        return { message: detailError, statusCode: detailErrorCode, section: "conversation detail" };
      }
    }
    if (activeSection === "findings" && findingsError) {
      return { message: findingsError, statusCode: findingsErrorCode, section: "findings" };
    }
    if (activeSection === "operations" && opsError) {
      return { message: opsError, statusCode: opsErrorCode, section: "operations" };
    }
    return null;
  }, [
    activeSection,
    callsError,
    callsErrorCode,
    detailError,
    detailErrorCode,
    findingsError,
    findingsErrorCode,
    opsError,
    opsErrorCode,
    overviewError,
    overviewErrorCode,
  ]);

  // Fast 3-second automatic recovery countdown when transient errors occur
  useEffect(() => {
    const transient = Boolean(activeErrorDetails && activeErrorDetails.statusCode !== 404);
    if (!transient) {
      setRecoveryCountdownSec(ERROR_RECOVERY_INTERVAL_SEC);
      return undefined;
    }

    setRecoveryCountdownSec(ERROR_RECOVERY_INTERVAL_SEC);
    const intervalId = window.setInterval(() => {
      if (document.hidden) {
        return;
      }
      setRecoveryCountdownSec((prev) => {
        if (prev <= 1) {
          void refreshActiveSection();
          return ERROR_RECOVERY_INTERVAL_SEC;
        }
        return prev - 1;
      });
    }, 1000);

    return () => window.clearInterval(intervalId);
  }, [activeErrorDetails, refreshActiveSection]);

  const highlightEvidenceEvents = useCallback((eventIds: string[]) => {
    setHighlightedEventIds(eventIds);
    if (eventIds.length === 0) {
      return;
    }
    window.requestAnimationFrame(() => {
      const targetEl = document.querySelector(`[data-event-id="${CSS.escape(eventIds[0])}"]`);
      if (targetEl && "scrollIntoView" in targetEl) {
        targetEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    });
  }, []);

  return useMemo(
    () => ({
      activeSection,
      switchSection,
      globalNotice,
      header,
      knownCategories,
      refreshActiveSection,

      activeErrorDetails,
      errorOverlayDismissed,
      dismissErrorOverlay: () => setErrorOverlayDismissed(true),
      reopenErrorOverlay: () => setErrorOverlayDismissed(false),
      recoveryCountdownSec,

      overviewData,
      overviewWorker,
      overviewLoading,
      overviewError,
      overviewErrorCode,
      openFindingsFiltered,

      callsStatusFilter,
      callsSortBy,
      callsLimit,
      callsOffset,
      callsData,
      callsLoading,
      callsError,
      callsErrorCode,
      setCallsSortBy: (sortBy: CallsSortBy) => {
        setCallsSortBy(sortBy);
        setCallsOffset(0);
      },
      applyCallsFilter: (jobStatus: string, limit: number) => {
        setCallsStatusFilter(jobStatus);
        setCallsLimit(limit);
        setCallsOffset(0);
      },
      resetCallsFilter: () => {
        setCallsStatusFilter("");
        setCallsSortBy("risk");
        setCallsLimit(10);
        setCallsOffset(0);
      },
      setCallsOffset,

      selectedCallId,
      callRecord,
      callAuditHistory,
      selectedAuditId,
      selectedAuditRun,
      detailLoading,
      detailError,
      detailErrorCode,
      highlightedEventIds,
      submittingCall,
      submitCallPayload,
      selectConversation,
      openConversation,
      selectAuditRun,
      highlightEvidenceEvents,

      findingsFilters,
      findingsSortBy,
      findingsLimit,
      findingsOffset,
      findingsData,
      policiesData,
      callPreviews,
      loadCallPreview,
      exportFindingsCsvUrl,
      findingsLoading,
      findingsError,
      findingsErrorCode,
      setFindingsSortBy: (sortBy: FindingsSortBy) => {
        setFindingsSortBy(sortBy);
        setFindingsOffset(0);
      },
      applyFindingsFilters: (filters: FindingsFilterValues) => {
        setFindingsFilters(filters);
        setFindingsOffset(0);
      },
      resetFindingsFilters: () => {
        setFindingsFilters(EMPTY_FINDINGS_FILTERS);
        setFindingsSortBy("severity");
        setFindingsOffset(0);
      },
      setFindingsOffset,

      opsWorker,
      opsMetrics,
      jobsFilters,
      jobsSortBy,
      jobsLimit,
      jobsOffset,
      jobsData,
      selectedJob,
      opsLoading,
      opsError,
      opsErrorCode,
      retryingJobIds,
      updatingPolicyIds,
      setJobsSortBy: (sortBy: JobsSortBy) => {
        setJobsSortBy(sortBy);
        setJobsOffset(0);
      },
      applyJobsFilters: (filters: JobsFilterValues) => {
        setJobsFilters(filters);
        setJobsOffset(0);
      },
      resetJobsFilters: () => {
        setJobsFilters(EMPTY_JOBS_FILTERS);
        setJobsSortBy("recent");
        setJobsOffset(0);
      },
      setJobsOffset,
      inspectJobDetails,
      triggerRetryJob,
      updatePolicyRule,

      normalizerStatus,
      normalizerBusy,
      normalizerError,
      toggleNormalizerEngine,
      convertTranscriptPayload,
      submitTranscriptPayload,
    }),
    [
      activeErrorDetails,
      activeSection,
      callAuditHistory,
      callPreviews,
      callRecord,
      callsData,
      callsError,
      callsErrorCode,
      callsLimit,
      callsLoading,
      callsOffset,
      callsSortBy,
      callsStatusFilter,
      convertTranscriptPayload,
      detailError,
      detailErrorCode,
      detailLoading,
      errorOverlayDismissed,
      exportFindingsCsvUrl,
      findingsData,
      findingsError,
      findingsErrorCode,
      findingsFilters,
      findingsLimit,
      findingsLoading,
      findingsOffset,
      findingsSortBy,
      globalNotice,
      header,
      highlightEvidenceEvents,
      highlightedEventIds,
      inspectJobDetails,
      jobsData,
      jobsFilters,
      jobsLimit,
      jobsOffset,
      jobsSortBy,
      knownCategories,
      loadCallPreview,
      normalizerBusy,
      normalizerError,
      normalizerStatus,
      openConversation,
      openFindingsFiltered,
      opsError,
      opsErrorCode,
      opsLoading,
      opsMetrics,
      opsWorker,
      overviewData,
      overviewError,
      overviewErrorCode,
      overviewLoading,
      overviewWorker,
      policiesData,
      recoveryCountdownSec,
      refreshActiveSection,
      retryingJobIds,
      selectAuditRun,
      selectConversation,
      selectedAuditId,
      selectedAuditRun,
      selectedCallId,
      selectedJob,
      submitCallPayload,
      submitTranscriptPayload,
      submittingCall,
      switchSection,
      toggleNormalizerEngine,
      triggerRetryJob,
      updatePolicyRule,
      updatingPolicyIds,
    ],
  );
}
