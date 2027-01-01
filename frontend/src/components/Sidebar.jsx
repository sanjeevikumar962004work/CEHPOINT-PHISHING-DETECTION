import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Cpu,
  History,
  ListChecks,
  MessageSquareWarning,
  ScanSearch,
  Shield,
  X,
} from 'lucide-react';

export const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: Activity, description: 'Telemetry & KPIs' },
  { id: 'scanner', label: 'URL Scanner', icon: ScanSearch, description: 'Live API check' },
  { id: 'history', label: 'Scan History', icon: History, description: 'Audit log' },
  { id: 'lists', label: 'Lists', icon: ListChecks, description: 'Allow / Block rules' },
  { id: 'feedback', label: 'Feedback Queue', icon: MessageSquareWarning, description: 'False positives' },
  { id: 'model', label: 'Model Intel', icon: Cpu, description: 'Status & benchmarks' },
];

export function Sidebar({
  activePage,
  onSelectPage,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  pendingFeedbackCount = 0,
  backendVersion = null,
}) {
  const handleSelect = (id) => {
    onSelectPage(id);
    onCloseMobile();
  };

  const renderContent = (isMobile = false) => {
    const compact = collapsed && !isMobile;

    return (
      <div className="flex h-full flex-col border-r border-border-graphite bg-charcoal">
        {/* Brand header */}
        <div
          className={`flex h-16 shrink-0 items-center border-b border-border-graphite ${
            compact ? 'justify-center px-2' : 'justify-between px-4'
          }`}
        >
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-border-graphite bg-elevated text-crisp">
              <Shield className="h-4.5 w-4.5" aria-hidden="true" />
            </div>
            {!compact && (
              <div className="min-w-0">
                <p className="truncate text-sm font-bold tracking-wider text-crisp">
                  CEHPOINT
                </p>
                <p className="truncate text-[10px] font-semibold tracking-widest text-slate-text uppercase">
                  Threat Console
                </p>
              </div>
            )}
          </div>

          {isMobile && (
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Close navigation menu"
              className="rounded-lg p-1.5 text-slate-text transition hover:bg-elevated hover:text-crisp"
            >
              <X className="h-5 w-5" aria-hidden="true" />
            </button>
          )}
        </div>

        {/* Navigation links */}
        <nav aria-label="Main navigation" className="flex-1 space-y-1 overflow-y-auto px-2.5 py-4">
          {!compact && (
            <p className="mb-2 px-2.5 text-[10px] font-semibold tracking-widest text-muted-text uppercase">
              Operations
            </p>
          )}
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activePage === item.id;
            const showBadge = item.id === 'feedback' && pendingFeedbackCount > 0;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.id)}
                title={compact ? item.label : undefined}
                aria-current={isActive ? 'page' : undefined}
                className={`group relative flex w-full items-center rounded-lg transition ${
                  compact ? 'justify-center px-2 py-2.5' : 'gap-3 px-3 py-2.5 text-left'
                } ${
                  isActive
                    ? 'border border-border-graphite bg-elevated text-crisp'
                    : 'border border-transparent text-slate-text hover:bg-card hover:text-crisp'
                }`}
              >
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute inset-y-2 left-0 w-0.5 rounded-r bg-crisp"
                  />
                )}
                <Icon
                  className={`h-4.5 w-4.5 shrink-0 ${
                    isActive ? 'text-crisp' : 'text-muted-text group-hover:text-crisp'
                  }`}
                  aria-hidden="true"
                />
                {!compact && (
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-[13px] font-medium">{item.label}</span>
                      {showBadge && (
                        <span className="inline-flex min-w-[1.25rem] items-center justify-center rounded-full border border-warning/40 bg-warning/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-warning-soft tabular-nums">
                          {pendingFeedbackCount}
                        </span>
                      )}
                    </div>
                  </div>
                )}
                {compact && showBadge && (
                  <span
                    aria-label={`${pendingFeedbackCount} pending feedback reports`}
                    className="absolute top-1.5 right-1.5 h-2 w-2 rounded-full bg-warning"
                  />
                )}
              </button>
            );
          })}
        </nav>

        {/* Footer + collapse toggle */}
        <div className="shrink-0 border-t border-border-graphite p-3">
          {!compact && (
            <div className="mb-2.5 rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-[11px] text-slate-text">
              <div className="flex items-center justify-between">
                <span>API Version</span>
                <span className="font-mono text-crisp">
                  {backendVersion ? `v${backendVersion}` : '—'}
                </span>
              </div>
              <div className="mt-1 flex items-center justify-between">
                <span>Mode</span>
                <span className="font-mono text-warning-soft">Audit / SOC</span>
              </div>
            </div>
          )}

          {!isMobile && (
            <button
              type="button"
              onClick={onToggleCollapse}
              aria-label={compact ? 'Expand sidebar' : 'Collapse sidebar'}
              className={`flex w-full items-center rounded-lg border border-border-graphite bg-card py-2 text-xs font-medium text-slate-text transition hover:border-muted-text hover:bg-elevated hover:text-crisp ${
                compact ? 'justify-center px-2' : 'justify-center gap-2 px-3'
              }`}
            >
              {compact ? (
                <ChevronRight className="h-4 w-4" aria-hidden="true" />
              ) : (
                <>
                  <ChevronLeft className="h-4 w-4" aria-hidden="true" />
                  <span>Collapse</span>
                </>
              )}
            </button>
          )}
        </div>
      </div>
    );
  };

  return (
    <>
      {/* Desktop persistent sidebar */}
      <aside
        className={`hidden shrink-0 transition-[width] duration-200 ease-out lg:block ${
          collapsed ? 'w-[72px]' : 'w-60'
        }`}
      >
        <div className="sticky top-0 h-screen">{renderContent(false)}</div>
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-50 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
        >
          <div
            className="fixed inset-0 bg-obsidian/85 backdrop-blur-xs"
            onClick={onCloseMobile}
          />
          <div className="relative z-10 h-full w-64 max-w-[82vw]">
            {renderContent(true)}
          </div>
        </div>
      )}
    </>
  );
}
