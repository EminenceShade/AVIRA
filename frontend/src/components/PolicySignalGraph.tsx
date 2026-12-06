import { useState, type MouseEvent } from "react";
import type { OverviewResponse, Severity } from "../types/api";
import { formatDurationMs, formatSeverityLabel, SEVERITY_ORDER } from "../utils/format";

interface PolicySignalGraphProps {
  overview: OverviewResponse | null;
}

const CHART_W = 460;
const CHART_H = 148;
const PAD_L = 34;
const PAD_R = 26;
const PAD_T = 22;
const PAD_B = 30;

const SHORT_AXIS_LABELS: Record<Severity, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Moderate",
  LOW: "Low",
  INFO: "Notice",
};

function buildSmoothPath(points: { x: number; y: number }[]): string {
  if (points.length === 0) {
    return "";
  }
  if (points.length === 1) {
    return `M ${points[0].x} ${points[0].y}`;
  }
  let d = `M ${points[0].x.toFixed(2)} ${points[0].y.toFixed(2)}`;
  for (let i = 0; i < points.length - 1; i += 1) {
    const p0 = points[i];
    const p1 = points[i + 1];
    const midX = ((p0.x + p1.x) / 2).toFixed(2);
    d += ` C ${midX} ${p0.y.toFixed(2)}, ${midX} ${p1.y.toFixed(2)}, ${p1.x.toFixed(2)} ${p1.y.toFixed(2)}`;
  }
  return d;
}

export function PolicySignalGraph({ overview }: PolicySignalGraphProps) {
  const [focusedSev, setFocusedSev] = useState<Severity | null>(null);

  const counts = SEVERITY_ORDER.map((sev) => ({
    sev,
    count: overview?.findings.by_severity[sev] ?? 0,
  }));
  const maxCount = Math.max(1, ...counts.map((c) => c.count));
  const totalFindings = overview?.findings.total_findings ?? 0;

  const usableW = CHART_W - PAD_L - PAD_R;
  const usableH = CHART_H - PAD_T - PAD_B;
  const baselineY = PAD_T + usableH;

  const points = counts.map((item, idx) => {
    const x = PAD_L + (usableW * idx) / (counts.length - 1);
    const norm = totalFindings > 0 ? item.count / maxCount : 0;
    const y = baselineY - norm * (usableH - 6);
    return { ...item, x, y };
  });

  const linePath = buildSmoothPath(points);
  const areaPath =
    points.length > 0
      ? `${linePath} L ${points[points.length - 1].x.toFixed(2)} ${baselineY.toFixed(2)} L ${points[0].x.toFixed(2)} ${baselineY.toFixed(2)} Z`
      : "";

  const activePoint =
    points.find((p) => p.sev === focusedSev) ??
    points.reduce((best, cur) => (cur.count > best.count ? cur : best), points[0]);

  function handlePointerSweep(evt: MouseEvent<SVGSVGElement>) {
    const rect = evt.currentTarget.getBoundingClientRect();
    if (rect.width <= 0) {
      return;
    }
    const relX = ((evt.clientX - rect.left) / rect.width) * CHART_W;
    let nearest = points[0];
    let minDiff = Math.abs(relX - nearest.x);
    for (let i = 1; i < points.length; i += 1) {
      const d = Math.abs(relX - points[i].x);
      if (d < minDiff) {
        minDiff = d;
        nearest = points[i];
      }
    }
    setFocusedSev(nearest.sev);
  }

  return (
    <div className="signal-graph-wrap">
      <div className="signal-graph-meta">
        <span className="signal-graph-focus mono num">
          {formatSeverityLabel(activePoint.sev)}: {activePoint.count}{" "}
          {totalFindings > 0 ? `(${Math.round((activePoint.count / totalFindings) * 100)}%)` : ""}
        </span>
        <span className="muted-text num mono">
          Avg {formatDurationMs(overview?.jobs.avg_processing_duration_ms)} / Max{" "}
          {formatDurationMs(overview?.jobs.max_processing_duration_ms)}
        </span>
      </div>

      {/* Continuous SVG pointer tracking retains the last hovered point smoothly after cursor exits */}
      <svg
        className="signal-graph-svg"
        viewBox={`0 0 ${CHART_W} ${CHART_H}`}
        role="img"
        aria-label="Findings severity chart across Critical, High Risk, Moderate, Low Risk, and Notice"
        onMouseMove={handlePointerSweep}
      >
        <defs>
          <linearGradient id="avira-signal-area" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--color-accent)" stopOpacity="0.28" />
            <stop offset="75%" stopColor="var(--color-cool)" stopOpacity="0.06" />
            <stop offset="100%" stopColor="var(--color-cool)" stopOpacity="0" />
          </linearGradient>
          <linearGradient id="avira-signal-stroke" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="var(--color-bad)" />
            <stop offset="44%" stopColor="var(--color-accent)" />
            <stop offset="100%" stopColor="var(--color-cool)" />
          </linearGradient>
        </defs>

        {[0.25, 0.5, 0.75, 1].map((frac) => {
          const gy = (PAD_T + usableH * (1 - frac)).toFixed(1);
          return (
            <line
              key={frac}
              x1={PAD_L}
              y1={gy}
              x2={CHART_W - PAD_R}
              y2={gy}
              stroke="var(--glass-grid-line)"
              strokeWidth="1"
            />
          );
        })}

        <line
          x1={PAD_L}
          y1={baselineY}
          x2={CHART_W - PAD_R}
          y2={baselineY}
          stroke="var(--color-rule)"
          strokeWidth="1"
        />

        {areaPath ? <path d={areaPath} fill="url(#avira-signal-area)" /> : null}
        {linePath ? (
          <path
            d={linePath}
            fill="none"
            stroke="url(#avira-signal-stroke)"
            strokeWidth="2.1"
            strokeLinecap="round"
          />
        ) : null}

        <line
          className="signal-active-guide"
          x1={activePoint.x}
          y1={activePoint.y}
          x2={activePoint.x}
          y2={baselineY}
          stroke="var(--color-accent)"
          strokeDasharray="2 3"
          strokeWidth="1.25"
        />

        {points.map((pt) => {
          const isSelected = activePoint.sev === pt.sev;
          return (
            <g
              key={pt.sev}
              className="signal-node-group"
              tabIndex={0}
              role="button"
              aria-label={`Select ${formatSeverityLabel(pt.sev)}: ${pt.count}`}
              onFocus={() => setFocusedSev(pt.sev)}
              onClick={() => setFocusedSev(pt.sev)}
            >
              <circle
                cx={pt.x}
                cy={pt.y}
                r={isSelected ? 5.2 : 3.2}
                className="signal-node-dot"
                fill={isSelected ? "var(--color-accent)" : "var(--color-paper-2)"}
                stroke={isSelected ? "var(--color-ink)" : "var(--color-accent)"}
                strokeWidth="1.6"
              />
              <text
                x={pt.x}
                y={CHART_H - 7}
                textAnchor="middle"
                fill={isSelected ? "var(--color-ink)" : "var(--color-muted)"}
                className="signal-axis-label"
              >
                {SHORT_AXIS_LABELS[pt.sev]}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
