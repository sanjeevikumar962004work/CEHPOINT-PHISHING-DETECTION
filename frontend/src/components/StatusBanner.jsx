import { AlertTriangle, KeyRound, ShieldAlert } from 'lucide-react';

export function StatusBanner({
  health,
  modelStatus,
  onNavigateModel,
  onOpenAuth,
  hasApiKey,
}) {
  const showModelUnavailable = modelStatus && !modelStatus.available;
  const showAuthWarning = health && health.admin_auth_enabled === false;
  const showAuthNeeded = health && health.admin_auth_enabled === true && !hasApiKey;

  if (!showModelUnavailable && !showAuthWarning && !showAuthNeeded) {
    return null;
  }

  return (
    <div className="space-y-2">
      {showModelUnavailable && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warning/35 bg-warning/10 px-4 py-2.5 text-xs text-crisp"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
            <p className="leading-relaxed">
              <span className="font-semibold text-warning-soft">ML Detection Unavailable</span>
              {' — '}
              No production-approved ML model is currently deployed. Scans check
              allowlist/blocklist rules and configured threat intelligence only; unmatched URLs
              return <code className="font-mono text-crisp">UNVERIFIED</code> /{' '}
              <code className="font-mono text-crisp">uncertain</code> (never treated as safe or
              phishing by ML).
            </p>
          </div>
          {onNavigateModel && (
            <button
              type="button"
              onClick={onNavigateModel}
              className="shrink-0 rounded-lg border border-warning/40 bg-warning/12 px-2.5 py-1 text-[11px] font-medium text-warning-soft transition hover:bg-warning/20"
            >
              View Model Status
            </button>
          )}
        </div>
      )}

      {showAuthWarning && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border-graphite bg-card px-4 py-2 text-xs text-slate-text"
        >
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
            <p>
              <span className="font-medium text-warning-soft">Unprotected Local Dev Mode:</span>{' '}
              <code className="font-mono text-crisp">CEHPOINT_ADMIN_API_KEY</code> is not set
              on the backend. Admin routes accept unauthenticated requests until configured.
            </p>
          </div>
        </div>
      )}

      {showAuthNeeded && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border-graphite bg-card px-4 py-2 text-xs text-crisp"
        >
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-4 w-4 shrink-0 text-slate-text" aria-hidden="true" />
            <p>
              Admin API authentication is enabled on the backend. Enter your{' '}
              <code className="font-mono text-crisp">X-API-Key</code> in memory to unlock stats,
              history, lists, and feedback.
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenAuth}
            className="shrink-0 rounded-lg bg-crisp px-3 py-1 text-[11px] font-semibold text-obsidian transition hover:bg-white"
          >
            Enter Admin Key
          </button>
        </div>
      )}
    </div>
  );
}
