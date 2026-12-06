import type { ReactNode } from "react";
import type { ApiErrorDetails } from "../types/api";
import { ArrowRightIcon, OrbitEmptyGraphic, RefreshCwIcon } from "./Icons";

interface ErrorRecoveryOverlayProps {
  error: ApiErrorDetails | null;
  dismissed: boolean;
  countdownSec: number;
  retrying: boolean;
  onRetryNow: () => void;
  onDismiss: () => void;
  onGoHome: () => void;
}

export function ErrorRecoveryOverlay({
  error,
  dismissed,
  countdownSec,
  retrying,
  onRetryNow,
  onDismiss,
  onGoHome,
}: ErrorRecoveryOverlayProps) {
  if (!error || dismissed) {
    return null;
  }

  const is404 = error.statusCode === 404;
  const is503 = error.statusCode === 503;

  let badgeLabel = "Connection lost";
  let title = "AVIRA server unreachable";
  if (is404) {
    badgeLabel = "Not found";
    title = "Requested record missing";
  } else if (is503) {
    badgeLabel = "Service paused";
    title = "Database temporarily unavailable";
  }

  return (
    <div
      id="error-recovery-overlay"
      className="error-overlay-backdrop"
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="overlay-error-title"
    >
      <div className="error-overlay-card">
        <div className="error-overlay-head">
          <span className="status-tag status-bad">{badgeLabel}</span>
          {!is404 ? (
            <span className="auto-retry-pill mono num">
              {retrying ? "Checking connection…" : `Auto-retry in ${countdownSec}s`}
            </span>
          ) : null}
        </div>

        <h3 id="overlay-error-title" className="error-overlay-title">
          {title}
        </h3>

        <p className="error-overlay-message">{error.message}</p>

        {!is404 ? (
          <div className="recovery-progress-track" aria-hidden="true">
            <div
              className="recovery-progress-fill"
              style={{
                transform: `scaleX(${retrying ? 1 : Math.max(0.15, (4 - countdownSec) / 3)})`,
              }}
            />
          </div>
        ) : null}

        <div className="error-overlay-actions">
          {is404 ? (
            <button type="button" className="btn btn-primary btn-pill" onClick={onGoHome}>
              <span>Back to Overview</span>
              <ArrowRightIcon />
            </button>
          ) : (
            <button type="button" className="btn btn-primary btn-pill" onClick={onRetryNow}>
              <RefreshCwIcon className={retrying ? "spin-icon" : undefined} />
              <span>Retry now</span>
            </button>
          )}
          <button type="button" className="btn btn-secondary btn-pill" onClick={onDismiss}>
            Dismiss
          </button>
        </div>
      </div>
    </div>
  );
}

interface DedicatedStateViewProps {
  id?: string;
  codeTag?: string;
  title: string;
  description: string;
  commandSnippet?: string;
  actionLabel?: string;
  onAction?: () => void;
  secondaryLabel?: string;
  onSecondaryAction?: () => void;
  embedded?: boolean;
  children?: ReactNode;
}

export function DedicatedStateView({
  id,
  codeTag,
  title,
  description,
  commandSnippet,
  actionLabel,
  onAction,
  secondaryLabel,
  onSecondaryAction,
  embedded = false,
  children,
}: DedicatedStateViewProps) {
  return (
    <div
      id={id}
      className={embedded ? "dedicated-state-page is-embedded" : "dedicated-state-page"}
    >
      <div className="dedicated-state-inner">
        <OrbitEmptyGraphic className="state-orbit-svg" />
        {codeTag ? <span className="status-tag status-cool">{codeTag}</span> : null}
        <h3 className="dedicated-state-title">{title}</h3>
        <p className="dedicated-state-desc">{description}</p>
        {commandSnippet ? <div className="code-command mono">{commandSnippet}</div> : null}
        {children}
        {actionLabel || secondaryLabel ? (
          <div className="dedicated-state-actions">
            {actionLabel && onAction ? (
              <button type="button" className="btn btn-primary btn-pill" onClick={onAction}>
                <span>{actionLabel}</span>
                <ArrowRightIcon />
              </button>
            ) : null}
            {secondaryLabel && onSecondaryAction ? (
              <button type="button" className="btn btn-glass btn-pill" onClick={onSecondaryAction}>
                <span>{secondaryLabel}</span>
              </button>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  );
}
