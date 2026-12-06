import { useEffect, useMemo, useState } from "react";
import type { FindingsFilterValues } from "../state/useDashboardController";
import type {
  CallRecordResponse,
  ConversationEvent,
  FindingsListResponse,
  FindingsSortBy,
  OverviewResponse,
  PolicyRuleSummaryResponse,
  PolicyRulesListResponse,
  StoredFindingResponse,
} from "../types/api";
import {
  classificationTone,
  formatCallTitle,
  formatCategoryMeta,
  formatClassificationLabel,
  formatSeverityLabel,
  severityTone,
  summarizeToolEvent,
} from "../utils/format";
import { ArrowRightIcon, ChevronDownIcon, DownloadIcon, SearchIcon, SortBarsIcon } from "./Icons";
import { PaginationBar } from "./PaginationBar";
import { DedicatedStateView } from "./StateOverlay";
import { StatusTag } from "./StatusTag";

interface FindingsViewProps {
  active: boolean;
  filters: FindingsFilterValues;
  sortBy: FindingsSortBy;
  limit: number;
  offset: number;
  data: FindingsListResponse | null;
  policies: PolicyRulesListResponse | null;
  overview: OverviewResponse | null;
  callPreviews: Record<string, CallRecordResponse>;
  knownCategories: string[];
  exportCsvUrl: string;
  loading: boolean;
  error: string;
  onChangeSortBy: (sortBy: FindingsSortBy) => void;
  onApplyFilters: (filters: FindingsFilterValues) => void;
  onResetFilters: () => void;
  onChangeOffset: (offset: number) => void;
  onLoadCallPreview: (callId: string) => void;
  onOpenAudit: (callId: string, auditId: string | null) => void;
}

const FINDINGS_SORT_OPTIONS: ReadonlyArray<{ value: FindingsSortBy; label: string }> = [
  { value: "severity", label: "Highest risk" },
  { value: "recent", label: "Newest" },
  { value: "classification", label: "Outcome type" },
];

function formatSpeakerShort(speaker: string): string {
  if (speaker === "assistant") {
    return "Voice Assistant";
  }
  if (speaker === "user") {
    return "Caller";
  }
  if (speaker === "tool") {
    return "System Step";
  }
  return "Event";
}

function selectEvidenceSlice(
  callRecord: CallRecordResponse | undefined,
  evidenceIds: string[],
): ConversationEvent[] {
  if (!callRecord) {
    return [];
  }
  if (evidenceIds.length === 0) {
    return callRecord.events.slice(0, 3);
  }
  const evSet = new Set(evidenceIds);
  const directMatches = callRecord.events.filter((e) => evSet.has(e.event_id));
  if (directMatches.length >= 2) {
    return directMatches;
  }
  // Include surrounding turn for clear conversational context when only one moment matched
  const firstIdx = callRecord.events.findIndex((e) => evSet.has(e.event_id));
  if (firstIdx < 0) {
    return callRecord.events.slice(0, 3);
  }
  const start = Math.max(0, firstIdx - 1);
  const end = Math.min(callRecord.events.length, firstIdx + 2);
  return callRecord.events.slice(start, end);
}

export function FindingsView({
  active,
  filters,
  sortBy,
  limit,
  offset,
  data,
  policies,
  overview,
  callPreviews,
  knownCategories,
  exportCsvUrl,
  loading,
  error,
  onChangeSortBy,
  onApplyFilters,
  onResetFilters,
  onChangeOffset,
  onLoadCallPreview,
  onOpenAudit,
}: FindingsViewProps) {
  const [openCompareIds, setOpenCompareIds] = useState<Record<string, boolean>>({});
  const [searchInput, setSearchInput] = useState<string>(filters.q);

  useEffect(() => {
    setSearchInput(filters.q);
  }, [filters.q]);

  useEffect(() => {
    const trimmed = searchInput.trim();
    if (trimmed === filters.q) {
      return undefined;
    }
    const timerId = window.setTimeout(() => {
      onApplyFilters({ ...filters, q: trimmed });
    }, 240);
    return () => window.clearTimeout(timerId);
  }, [searchInput, filters, onApplyFilters]);

  const items = data?.items ?? [];
  const total = data?.total ?? 0;

  const rulesByCategory = useMemo(() => {
    const map = new Map<string, PolicyRuleSummaryResponse>();
    for (const rule of policies?.items ?? []) {
      map.set(rule.category, rule);
    }
    return map;
  }, [policies]);

  const rulesByPolicyId = useMemo(() => {
    const map = new Map<string, PolicyRuleSummaryResponse>();
    for (const rule of policies?.items ?? []) {
      map.set(rule.policy_id, rule);
    }
    return map;
  }, [policies]);

  const guardrailCards = useMemo(() => {
    const policyList = policies?.items ?? [];
    if (policyList.length > 0) {
      return policyList;
    }
    return knownCategories.map((cat) => {
      const meta = formatCategoryMeta(cat);
      return {
        policy_id: meta.code,
        name: meta.title,
        description: "Active call compliance guardrail",
        detector: cat,
        category: cat,
        enabled: true,
        severity: "MEDIUM" as const,
      };
    });
  }, [knownCategories, policies]);

  const isFiltered = Boolean(
    filters.category ||
      filters.severity ||
      filters.classification ||
      filters.callId ||
      filters.auditId ||
      filters.policyId ||
      filters.q ||
      sortBy !== "severity",
  );

  function toggleCategoryCard(category: string) {
    onApplyFilters({
      ...filters,
      category: filters.category === category ? "" : category,
    });
  }

  function applyQuickPreset(preset: "all" | "VIOLATION" | "REVIEW_REQUIRED" | "CRITICAL") {
    if (preset === "all") {
      onResetFilters();
      return;
    }
    if (preset === "CRITICAL") {
      onApplyFilters({
        ...filters,
        severity: filters.severity === "CRITICAL" ? "" : "CRITICAL",
        classification: "",
      });
      return;
    }
    onApplyFilters({
      ...filters,
      classification: filters.classification === preset ? "" : preset,
      severity: "",
    });
  }

  function handleToggleCompare(finding: StoredFindingResponse) {
    const nextOpen = !openCompareIds[finding.finding_id];
    setOpenCompareIds((prev) => ({
      ...prev,
      [finding.finding_id]: nextOpen,
    }));
    if (nextOpen) {
      onLoadCallPreview(finding.call_id);
    }
  }

  const presetAllActive = !filters.classification && !filters.severity && !filters.category;
  const presetViolationActive = filters.classification === "VIOLATION";
  const presetReviewActive = filters.classification === "REVIEW_REQUIRED";
  const presetCriticalActive = filters.severity === "CRITICAL";

  return (
    <section
      id="section-findings"
      className="dashboard-section"
      aria-labelledby="heading-findings"
      hidden={!active}
    >
      <div className="section-header">
        <div>
          <h2 id="heading-findings">Findings &amp; Guardrails</h2>
          <p className="section-subtitle">
            Review each triggered guardrail side by side against the masked call moment
          </p>
        </div>
        <div className="row-actions">
          <span id="findings-loading" className="loading-indicator mono" hidden={!loading}>
            Updating findings…
          </span>
          <a
            id="findings-export-btn"
            className="btn btn-glass btn-small btn-icon"
            href={exportCsvUrl}
            download="avira-findings-export.csv"
          >
            <DownloadIcon />
            <span>Export CSV</span>
          </a>
        </div>
      </div>

      {/* Interactive Guardrail Rule Deck (Option A: Triage Guardrails Directly) */}
      <div className="policy-deck-grid" role="group" aria-label="Filter findings by policy guardrail">
        {guardrailCards.map((rule) => {
          const catMeta = formatCategoryMeta(rule.category);
          const count = overview?.findings.by_category[rule.category] ?? 0;
          const isSelected = filters.category === rule.category;
          const sevTone = severityTone(rule.severity);
          return (
            <button
              key={rule.policy_id}
              type="button"
              className={isSelected ? "policy-deck-card is-selected" : "policy-deck-card"}
              aria-pressed={isSelected}
              onClick={() => toggleCategoryCard(rule.category)}
            >
              <div className="policy-deck-top">
                <span className="dusk-monogram mono">{catMeta.code}</span>
                <StatusTag label={formatSeverityLabel(rule.severity)} tone={sevTone} />
              </div>
              <div className="policy-deck-body">
                <h3 className="policy-deck-title">{rule.name ?? catMeta.title}</h3>
                <p className="policy-deck-desc">
                  {rule.description ?? "Active conversation compliance guardrail."}
                </p>
              </div>
              <div className="policy-deck-foot">
                <span className="num mono">
                  {count} {count === 1 ? "finding" : "findings"}
                </span>
                <span className="policy-deck-action">
                  {isSelected ? "Clear filter" : "Filter rule"}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Frosted Outcome Filter & Sort Pill Toolbar */}
      <div className="slim-filter-shell" aria-label="Filter and sort findings">
        <div className="slim-filter-row">
          <div className="quick-chip-group" role="group" aria-label="Filter by outcome">
            <button
              type="button"
              className={presetAllActive ? "filter-chip is-active" : "filter-chip"}
              aria-pressed={presetAllActive}
              onClick={() => applyQuickPreset("all")}
            >
              All findings
            </button>
            <button
              type="button"
              className={presetViolationActive ? "filter-chip is-active" : "filter-chip"}
              aria-pressed={presetViolationActive}
              onClick={() => applyQuickPreset("VIOLATION")}
            >
              Policy Breaches
            </button>
            <button
              type="button"
              className={presetReviewActive ? "filter-chip is-active" : "filter-chip"}
              aria-pressed={presetReviewActive}
              onClick={() => applyQuickPreset("REVIEW_REQUIRED")}
            >
              Needs Review
            </button>
            <button
              type="button"
              className={presetCriticalActive ? "filter-chip is-active" : "filter-chip"}
              aria-pressed={presetCriticalActive}
              onClick={() => applyQuickPreset("CRITICAL")}
            >
              Critical risk
            </button>
          </div>

          <div className="toolbar-controls-right">
            <div className="search-pill-wrap">
              <SearchIcon />
              <label htmlFor="findings-search-input" className="visually-hidden">
                Search findings
              </label>
              <input
                id="findings-search-input"
                type="search"
                className="search-pill-input"
                placeholder="Search calls or rules…"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    onApplyFilters({ ...filters, q: searchInput.trim() });
                  }
                }}
              />
            </div>

            <div className="sort-pill-group" role="group" aria-label="Sort findings">
              <span className="sort-pill-prefix">
                <SortBarsIcon />
                <span>Sort</span>
              </span>
              {FINDINGS_SORT_OPTIONS.map((opt) => {
                const isSelected = sortBy === opt.value;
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
                id="findings-reset-btn"
                className="btn btn-secondary btn-small"
                onClick={onResetFilters}
              >
                Reset
              </button>
            ) : null}
          </div>
        </div>
      </div>

      <div id="findings-error" className="error-banner" role="alert" hidden={!error}>
        {error}
      </div>

      <div id="findings-empty" hidden={loading || Boolean(error) || items.length > 0}>
        <DedicatedStateView
          codeTag="No matching findings"
          title="No findings match this filter"
          description="Select another guardrail above or clear active filters to see all flagged items."
          actionLabel={isFiltered ? "Show all findings" : undefined}
          onAction={isFiltered ? onResetFilters : undefined}
        />
      </div>

      {/* Inline Side-by-Side Triage List */}
      <div className="findings-feed" id="findings-table-body" hidden={items.length === 0}>
        {items.map((item) => {
          const catMeta = formatCategoryMeta(item.category);
          const rule =
            rulesByPolicyId.get(item.policy_id) ?? rulesByCategory.get(item.category);
          const isCompared = Boolean(openCompareIds[item.finding_id]);
          const callPreview = callPreviews[item.call_id];
          const excerptEvents = selectEvidenceSlice(callPreview, item.evidence_event_ids);

          return (
            <article key={item.finding_id} className="finding-feed-card">
              <div className="finding-card-top">
                <div className="finding-card-main">
                  <div className="finding-card-badges">
                    <StatusTag
                      label={formatClassificationLabel(item.classification)}
                      tone={classificationTone(item.classification)}
                    />
                    <StatusTag
                      label={formatSeverityLabel(item.severity)}
                      tone={severityTone(item.severity)}
                    />
                    <span className="policy-label-pill">{rule?.name ?? catMeta.title}</span>
                    <span className="finding-call-chip">{formatCallTitle(item.call_id)}</span>
                  </div>
                  <p className="finding-card-summary">{item.description}</p>
                </div>

                <div className="finding-card-actions">
                  <button
                    type="button"
                    className="btn btn-glass btn-small btn-icon"
                    aria-expanded={isCompared}
                    onClick={() => handleToggleCompare(item)}
                  >
                    <span>{isCompared ? "Hide excerpt" : "Compare excerpt"}</span>
                    <ChevronDownIcon className={isCompared ? "rotated-chevron" : undefined} />
                  </button>
                </div>
              </div>

              {isCompared ? (
                <div className="triage-comparison-grid">
                  <div className="triage-pane">
                    <h4 className="triage-rule-name">{rule?.name ?? catMeta.title}</h4>
                    <p className="triage-rule-copy">
                      {rule?.description ??
                        "Evaluates conversation turns and system requests against active safety rules."}
                    </p>
                    <p className="triage-verdict-meta">
                      Flagged outcome:{" "}
                      <strong>{formatClassificationLabel(item.classification)}</strong> at{" "}
                      <strong>{formatSeverityLabel(item.severity)}</strong> severity.
                    </p>
                  </div>

                  <div className="triage-pane">
                    <div className="triage-pane-head">
                      <h4 className="triage-rule-name">Masked call moment</h4>
                      <button
                        type="button"
                        className="btn-link compact-toggle-link"
                        onClick={() => onOpenAudit(item.call_id, item.audit_id)}
                      >
                        <span>Open full call</span>
                        <ArrowRightIcon />
                      </button>
                    </div>

                    {!callPreview ? (
                      <p className="muted-text">Loading redacted excerpt…</p>
                    ) : excerptEvents.length === 0 ? (
                      <p className="muted-text">No individual turn excerpt available.</p>
                    ) : (
                      <ul className="excerpt-list">
                        {excerptEvents.map((evt) => {
                          const isTool =
                            evt.event_type === "tool_call" || evt.event_type === "tool_result";
                          const isFlagged = item.evidence_event_ids.includes(evt.event_id);
                          const toolSummary = isTool ? summarizeToolEvent(evt) : null;
                          return (
                            <li
                              key={evt.event_id}
                              className={
                                isFlagged ? "excerpt-turn is-flagged" : "excerpt-turn"
                              }
                            >
                              <div className="excerpt-turn-head">
                                <span className="excerpt-speaker">
                                  {formatSpeakerShort(evt.speaker)}
                                </span>
                                <span className="mono muted-text">Turn {evt.sequence}</span>
                              </div>
                              <p className="excerpt-turn-text">
                                {isTool && toolSummary
                                  ? `${toolSummary.title}. ${toolSummary.detail}`
                                  : evt.content || "No spoken message recorded."}
                              </p>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </div>
                </div>
              ) : null}
            </article>
          );
        })}
      </div>

      <PaginationBar
        id="findings-pagination"
        infoId="findings-page-info"
        prevId="findings-prev-btn"
        nextId="findings-next-btn"
        limit={limit}
        offset={offset}
        total={total}
        itemCount={items.length}
        onPrev={() => onChangeOffset(Math.max(0, offset - limit))}
        onNext={() => onChangeOffset(offset + limit)}
      />
    </section>
  );
}
