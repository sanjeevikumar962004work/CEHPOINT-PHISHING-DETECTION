const ACCENT_STYLES = {
  neutral: {
    iconWrap: 'border-border-graphite bg-elevated text-slate-text',
    bar: 'bg-border-graphite',
    valueText: 'text-crisp',
  },
  primary: {
    iconWrap: 'border-border-graphite bg-elevated text-crisp',
    bar: 'bg-crisp',
    valueText: 'text-crisp',
  },
  danger: {
    iconWrap: 'border-danger/45 bg-danger/12 text-danger',
    bar: 'bg-danger',
    valueText: 'text-danger-soft',
  },
  warning: {
    iconWrap: 'border-warning/40 bg-warning/12 text-warning-soft',
    bar: 'bg-warning',
    valueText: 'text-warning-soft',
  },
  success: {
    iconWrap: 'border-safe/40 bg-safe/12 text-safe-soft',
    bar: 'bg-safe',
    valueText: 'text-safe-soft',
  },
};

export function MetricCard({
  label,
  value,
  sublabel,
  icon: Icon,
  accent = 'neutral',
  badge = null,
}) {
  const styles = ACCENT_STYLES[accent] || ACCENT_STYLES.neutral;

  return (
    <div className="soc-card soc-card-interactive relative overflow-hidden rounded-lg p-4 sm:p-5">
      <div
        aria-hidden="true"
        className={`pointer-events-none absolute inset-x-0 top-0 h-0.5 ${styles.bar}`}
      />
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[11px] font-semibold tracking-wider text-slate-text uppercase">
            {label}
          </p>
          <p className={`mt-2 text-2xl font-semibold tracking-tight tabular-nums sm:text-3xl ${styles.valueText}`}>
            {value}
          </p>
        </div>
        {Icon && (
          <div className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${styles.iconWrap}`}>
            <Icon className="h-4 w-4" aria-hidden="true" />
          </div>
        )}
      </div>
      {(sublabel || badge) && (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-text">
          <span className="truncate">{sublabel}</span>
          {badge}
        </div>
      )}
    </div>
  );
}
