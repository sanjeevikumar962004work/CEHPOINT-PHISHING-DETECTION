import { AlertTriangle, Inbox, KeyRound, RefreshCw } from 'lucide-react';

export function SkeletonBlock({ className = '' }) {
  return (
    <div
      aria-hidden="true"
      className={`animate-pulse rounded-lg bg-elevated ${className}`}
    />
  );
}

export function CardGridSkeleton({ count = 4 }) {
  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4" role="status" aria-label="Loading metrics">
      {Array.from({ length: count }).map((_, idx) => (
        <div key={idx} className="soc-card rounded-lg p-5">
          <div className="flex items-start justify-between">
            <div className="space-y-3">
              <SkeletonBlock className="h-3 w-24" />
              <SkeletonBlock className="h-8 w-16" />
            </div>
            <SkeletonBlock className="h-9 w-9 rounded-lg" />
          </div>
          <SkeletonBlock className="mt-4 h-3 w-32" />
        </div>
      ))}
    </div>
  );
}

export function TableSkeleton({ rows = 6, cols = 5 }) {
  return (
    <div className="space-y-2.5 p-5" role="status" aria-label="Loading table records">
      {Array.from({ length: rows }).map((_, rIdx) => (
        <div
          key={rIdx}
          className="grid gap-4 rounded-lg border border-border-graphite bg-charcoal px-4 py-3"
          style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}
        >
          {Array.from({ length: cols }).map((__, cIdx) => (
            <SkeletonBlock key={cIdx} className="h-4 w-full max-w-[180px]" />
          ))}
        </div>
      ))}
    </div>
  );
}

export function EmptyState({ icon: Icon = Inbox, title, description, action = null }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
      <div className="flex h-12 w-12 items-center justify-center rounded-lg border border-border-graphite bg-elevated text-slate-text">
        <Icon className="h-5 w-5" aria-hidden="true" />
      </div>
      <h3 className="mt-4 text-sm font-semibold text-crisp">{title}</h3>
      {description && (
        <p className="mt-1.5 max-w-md text-xs leading-relaxed text-slate-text">
          {description}
        </p>
      )}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function ErrorState({
  error,
  title = 'Unable to load data',
  onRetry = null,
  onOpenAuth = null,
}) {
  const isAuth = error?.isUnauthorized;
  const Icon = isAuth ? KeyRound : AlertTriangle;

  return (
    <div
      role="alert"
      className={`soc-card flex flex-col items-center justify-center rounded-lg px-6 py-12 text-center ${
        isAuth ? 'border-warning/40' : 'border-danger/45'
      }`}
    >
      <div
        className={`flex h-12 w-12 items-center justify-center rounded-lg border ${
          isAuth
            ? 'border-warning/40 bg-warning/12 text-warning-soft'
            : 'border-danger/45 bg-danger/12 text-danger'
        }`}
      >
        <Icon className="h-5 w-5" aria-hidden="true" />
      </div>
      <h3 className="mt-4 text-sm font-semibold text-crisp">
        {isAuth ? 'Admin API Key Required' : title}
      </h3>
      <p className="mt-1.5 max-w-lg text-xs leading-relaxed text-slate-text">
        {error?.message || 'An unexpected error occurred while contacting the API.'}
      </p>
      {error?.status > 0 && (
        <span className="mt-2 inline-flex rounded border border-border-graphite bg-input-bg px-2 py-0.5 font-mono text-[11px] text-slate-text">
          HTTP {error.status}
        </span>
      )}
      <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
        {isAuth && onOpenAuth && (
          <button
            type="button"
            onClick={onOpenAuth}
            className="inline-flex items-center gap-2 rounded-lg bg-crisp px-3.5 py-2 text-xs font-semibold text-obsidian transition hover:bg-white"
          >
            <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
            Configure X-API-Key
          </button>
        )}
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex items-center gap-2 rounded-lg border border-border-graphite bg-elevated px-3.5 py-2 text-xs font-medium text-crisp transition hover:border-muted-text"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        )}
      </div>
    </div>
  );
}
