interface SeverityRingProps {
  violations: number;
  reviewRequired: number;
  informational: number;
  totalFindings: number;
}

export function SeverityRing({
  violations,
  reviewRequired,
  informational,
  totalFindings,
}: SeverityRingProps) {
  const size = 128;
  const strokeWidth = 10;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;

  const segments = [
    { label: "Policy breaches", value: violations, color: "var(--color-bad)" },
    { label: "Needs review", value: reviewRequired, color: "var(--color-warn)" },
    { label: "Observation", value: informational, color: "var(--color-cool)" },
  ];

  let offset = 0;

  return (
    <div className="ring-summary">
      <div className="ring-visual">
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          role="img"
          aria-label={`Outcome distribution across ${totalFindings} total findings`}
        >
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="var(--color-paper-3)"
            strokeWidth={strokeWidth}
          />
          {totalFindings > 0
            ? segments.map((seg) => {
                if (seg.value <= 0) {
                  return null;
                }
                const arcLength = (seg.value / totalFindings) * circumference;
                const dashOffset = -offset;
                offset += arcLength;
                return (
                  <circle
                    key={seg.label}
                    cx={size / 2}
                    cy={size / 2}
                    r={radius}
                    fill="none"
                    stroke={seg.color}
                    strokeWidth={strokeWidth}
                    strokeDasharray={`${Math.max(0, arcLength - 2)} ${circumference}`}
                    strokeDashoffset={dashOffset}
                    strokeLinecap="butt"
                    transform={`rotate(-90 ${size / 2} ${size / 2})`}
                  />
                );
              })
            : null}
        </svg>
        <div className="ring-center">
          <span className="ring-total num" id="ov-total-findings">
            {totalFindings}
          </span>
          <span className="ring-caption">Findings</span>
        </div>
      </div>

      <div className="ring-legend">
        <div className="ring-legend-row">
          <span className="ring-dot ring-dot-bad" aria-hidden="true" />
          <span className="ring-legend-label">Policy breaches</span>
          <span className="ring-legend-val num mono" id="ov-violations">
            {violations}
          </span>
        </div>
        <div className="ring-legend-row">
          <span className="ring-dot ring-dot-warn" aria-hidden="true" />
          <span className="ring-legend-label">Needs review</span>
          <span className="ring-legend-val num mono" id="ov-review-required">
            {reviewRequired}
          </span>
        </div>
        <div className="ring-legend-row">
          <span className="ring-dot ring-dot-cool" aria-hidden="true" />
          <span className="ring-legend-label">Observations</span>
          <span className="ring-legend-val num mono" id="ov-informational">
            {informational}
          </span>
        </div>
      </div>
    </div>
  );
}
