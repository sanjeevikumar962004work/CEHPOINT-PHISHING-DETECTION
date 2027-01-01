import { KeyRound, Menu, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { NAV_ITEMS } from './Sidebar.jsx';

export function Topbar({
  activePage,
  health,
  healthError,
  modelStatus,
  hasApiKey,
  onOpenMobileMenu,
  onOpenAuth,
  onRefresh,
  refreshing,
}) {
  const activeMeta = NAV_ITEMS.find((item) => item.id === activePage) || NAV_ITEMS[0];

  const backendOnline = Boolean(health && health.status === 'ok' && !healthError);
  const authEnabled = health?.admin_auth_enabled === true;

  return (
    <header className="sticky top-0 z-30 flex h-16 shrink-0 items-center justify-between gap-3 border-b border-border-graphite bg-charcoal/95 px-4 backdrop-blur-md sm:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="rounded-lg border border-border-graphite bg-card p-2 text-crisp transition hover:border-muted-text hover:bg-elevated lg:hidden"
        >
          <Menu className="h-4 w-4" aria-hidden="true" />
        </button>

        <div className="min-w-0">
          <h1 className="truncate text-base font-semibold tracking-tight text-crisp sm:text-lg">
            {activeMeta.label}
          </h1>
          <p className="hidden truncate text-[11px] text-slate-text sm:block">
            {activeMeta.description}
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2">
        {/* Live backend connectivity pill */}
        <div
          className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium md:inline-flex ${
            backendOnline
              ? 'border-safe/35 bg-safe/10 text-safe-soft'
              : 'border-danger/45 bg-danger/12 text-danger-soft'
          }`}
        >
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              backendOnline ? 'bg-safe' : 'bg-danger'
            }`}
            aria-hidden="true"
          />
          {backendOnline ? 'API Connected' : 'API Unreachable'}
        </div>

        {/* Model state pill */}
        {modelStatus && (() => {
          const isExp = Boolean(
            modelStatus.is_experimental || modelStatus.status === 'experimental_ready',
          );
          const isProdReady = Boolean(
            modelStatus.available && modelStatus.production_ready === true && !isExp,
          );
          const pillClass = isProdReady
            ? 'border-safe/40 bg-safe/12 text-safe-soft'
            : isExp
              ? 'border-warning/40 bg-warning/12 text-warning-soft'
              : 'border-border-graphite bg-elevated text-neutral';
          const pillLabel = isProdReady
            ? 'Model Ready'
            : isExp
              ? 'Experimental ML'
              : 'Model Unavailable';
          return (
            <div
              className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium xl:inline-flex ${pillClass}`}
              title={
                isExp
                  ? 'Experimental benchmark ML model loaded (production_ready=false)'
                  : isProdReady
                    ? modelStatus.status
                    : modelStatus.reason || 'No production-approved ML model is currently deployed.'
              }
            >
              {isProdReady ? (
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              {pillLabel}
            </div>
          );
        })()}

        {/* Admin API key trigger */}
        <button
          type="button"
          onClick={onOpenAuth}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
            hasApiKey
              ? 'border-safe/40 bg-safe/10 text-safe-soft hover:bg-safe/20'
              : authEnabled
                ? 'border-warning/45 bg-warning/10 text-warning-soft hover:bg-warning/20'
                : 'border-border-graphite bg-card text-crisp hover:border-muted-text hover:bg-elevated'
          }`}
        >
          <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
          <span className="hidden sm:inline">
            {hasApiKey ? 'Key Active' : authEnabled ? 'Auth Key' : 'API Key'}
          </span>
        </button>

        {/* Global refresh */}
        <button
          type="button"
          onClick={onRefresh}
          disabled={refreshing}
          aria-label="Refresh data"
          className="inline-flex items-center gap-1.5 rounded-lg border border-border-graphite bg-card p-2 text-xs font-medium text-crisp transition hover:border-muted-text hover:bg-elevated disabled:opacity-50 sm:px-3 sm:py-1.5"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span className="hidden sm:inline">Refresh</span>
        </button>
      </div>
    </header>
  );
}
