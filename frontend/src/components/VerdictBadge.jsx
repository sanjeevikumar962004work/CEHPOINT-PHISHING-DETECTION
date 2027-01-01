import {
  DISPLAY_VERDICT_META,
  FEEDBACK_STATUS_META,
  REPUTATION_STATUS_META,
  VERDICT_META,
  VERDICT_SOURCE_CATEGORY_META,
  formatDecisionSource,
  formatProbabilityPercent,
} from '../utils/format.js';

export function VerdictBadge({ verdict, size = 'sm' }) {
  const meta = VERDICT_META[verdict] || {
    label: verdict || 'Unknown',
    badgeClass: 'bg-elevated text-neutral border-border-graphite',
    dotClass: 'bg-neutral',
  };
  const sizing = size === 'md' ? 'px-2.5 py-1 text-xs' : 'px-2 py-0.5 text-[11px]';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium whitespace-nowrap ${sizing} ${meta.badgeClass}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} aria-hidden="true" />
      {meta.label}
    </span>
  );
}

export function DisplayVerdictBadge({
  displayVerdict,
  size = 'sm',
  labelOverride = null,
}) {
  const meta = DISPLAY_VERDICT_META[displayVerdict] || DISPLAY_VERDICT_META.UNVERIFIED;
  const sizing = size === 'md' ? 'px-3 py-1 text-xs font-semibold tracking-wide' : 'px-2 py-0.5 text-[11px] font-semibold tracking-wide';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border whitespace-nowrap ${sizing} ${meta.badgeClass}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} aria-hidden="true" />
      {labelOverride || meta.label}
    </span>
  );
}

export function VerdictSourceCategoryBadge({ category }) {
  const meta = VERDICT_SOURCE_CATEGORY_META[category] || VERDICT_SOURCE_CATEGORY_META.unavailable;
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

export function ProbabilityGauge({
  percent,
  displayVerdict,
  mlVerdict,
  isExperimental = false,
  overrideApplied = false,
  invalidProbability = false,
}) {
  const validPercent =
    typeof percent === 'number' && Number.isFinite(percent) && percent >= 0 && percent <= 100
      ? percent
      : null;
  const mlBandMeta =
    DISPLAY_VERDICT_META[mlVerdict || displayVerdict] || DISPLAY_VERDICT_META.UNVERIFIED;

  return (
    <div className="rounded-lg border border-border-graphite bg-input-bg p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <p className="text-[10px] font-semibold tracking-wider text-slate-text uppercase">
            {isExperimental
              ? 'Experimental ML-Estimated Phishing Probability'
              : 'ML-Estimated Phishing Probability'}
          </p>
          <p className="mt-0.5 text-[10px] text-muted-text">
            ML estimate only — not proven real-world accuracy
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className={`font-mono text-2xl font-bold tabular-nums ${mlBandMeta.textClass}`}>
            {validPercent !== null ? formatProbabilityPercent(validPercent) : 'N/A'}
          </span>
          {isExperimental && validPercent !== null && mlVerdict && mlVerdict !== 'UNVERIFIED' && (
            <span
              className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold tracking-wide uppercase ${mlBandMeta.badgeClass}`}
            >
              Experimental ML Prediction: {mlVerdict}
            </span>
          )}
          {isExperimental && (
            <span className="rounded-full border border-warning/40 bg-warning/12 px-2 py-0.5 text-[10px] font-semibold text-warning-soft uppercase">
              Not Production-Ready
            </span>
          )}
        </div>
      </div>

      <div
        role="progressbar"
        aria-label="ML-estimated phishing probability"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={validPercent !== null ? validPercent : undefined}
        className="relative mt-3 h-3 w-full overflow-hidden rounded-full border border-border-graphite bg-charcoal"
      >
        {/* Subtle band dividers matching 10% and 90% backend mapping thresholds */}
        <span
          className="pointer-events-none absolute top-0 bottom-0 left-[10%] z-10 w-px bg-muted-text/60"
          aria-hidden="true"
        />
        <span
          className="pointer-events-none absolute top-0 bottom-0 left-[90%] z-10 w-px bg-muted-text/60"
          aria-hidden="true"
        />
        {validPercent !== null && (
          <div
            className={`h-full transition-all duration-300 ${mlBandMeta.barClass}`}
            style={{ width: `${validPercent}%` }}
          />
        )}
      </div>

      <div className="mt-1.5 flex items-center justify-between font-mono text-[10px] text-muted-text">
        <span>0% · Low ≤ 10%</span>
        <span>Moderate (10%–90%)</span>
        <span>High ≥ 90% · 100%</span>
      </div>

      {(invalidProbability || validPercent === null) && (
        <p className="mt-2 text-[11px] text-warning-soft">
          {invalidProbability
            ? 'Model returned an invalid probability; treated as UNVERIFIED (not LOW RISK).'
            : 'No ML probability available; verdict cannot be treated as LOW RISK from ML.'}
        </p>
      )}
      {isExperimental && displayVerdict === 'UNVERIFIED' && validPercent !== null && (
        <p className="mt-2 text-[11px] text-warning-soft">
          Overall security assessment remains UNVERIFIED / CAUTION because this prediction comes
          from an experimental model without independent security verification.
        </p>
      )}
      {overrideApplied && validPercent !== null && (
        <p className="mt-2 text-[11px] text-crisp">
          Security rule / authoritative override applied (raw ML band: {mlVerdict || 'N/A'}).
        </p>
      )}
      {(displayVerdict === 'LOW RISK' || mlVerdict === 'LOW RISK') && (
        <p className="mt-2 text-[11px] text-safe-soft">
          LOW RISK is not verified safe — continue applying normal caution.
        </p>
      )}
    </div>
  );
}

export function DecisionSourcePill({ source }) {
  return (
    <span className="inline-flex items-center rounded-md border border-border-graphite bg-input-bg px-2 py-0.5 font-mono text-[11px] text-crisp whitespace-nowrap">
      {formatDecisionSource(source)}
    </span>
  );
}

export function FeedbackStatusBadge({ status }) {
  const meta = FEEDBACK_STATUS_META[status] || {
    label: status || 'Unknown',
    badgeClass: 'bg-elevated text-neutral border-border-graphite',
  };
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

export function ReputationBadge({ status }) {
  const meta = REPUTATION_STATUS_META[status] || {
    label: status || 'Unknown',
    badgeClass: 'bg-elevated text-neutral border-border-graphite',
  };
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}
