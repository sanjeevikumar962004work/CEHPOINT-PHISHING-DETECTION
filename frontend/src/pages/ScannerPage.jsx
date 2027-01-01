import { useState } from 'react';
import {
  AlertCircle,
  Database,
  Eye,
  Loader2,
  ScanSearch,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../api/client.js';
import {
  DecisionSourcePill,
  DisplayVerdictBadge,
  ProbabilityGauge,
  ReputationBadge,
  VerdictSourceCategoryBadge,
} from '../components/VerdictBadge.jsx';
import { formatDateTime } from '../utils/format.js';

export function ScannerPage({ modelStatus = null, onScanCompleted, onInspectLiveResult }) {
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);
  const mlUnavailable = Boolean(modelStatus && !modelStatus.available);

  const handleSubmit = async (event) => {
    event.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setError('Enter an http:// or https:// URL to scan.');
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const response = await api.scanUrl(trimmed);
      setResult(response);
      if (onScanCompleted) onScanCompleted(response);
    } catch (err) {
      setError(err.message || 'Scan request failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="animate-fade-in space-y-6">
      {/* Input card */}
      <section className="soc-card soc-grid-bg rounded-lg p-6">
        <div className="max-w-2xl">
          <div className="inline-flex items-center gap-1.5 rounded-full border border-border-graphite bg-elevated px-2.5 py-0.5 text-[11px] font-medium text-crisp">
            <ScanSearch className="h-3.5 w-3.5" aria-hidden="true" />
            Offline Lexical & Policy Engine
          </div>
          <h2 className="mt-3 text-lg font-semibold tracking-tight text-crisp">
            Live URL Inspection
          </h2>
          <p className="mt-1 text-xs leading-relaxed text-slate-text">
            Submits the URL string to <code className="font-mono text-crisp">POST /api/v1/scan</code>{' '}
            with <code className="font-mono text-crisp">client_source: &quot;admin_console&quot;</code>.
            Submitted URLs are never fetched, opened, or DNS-resolved by the backend.
          </p>
          {mlUnavailable && (
            <div
              role="status"
              className="mt-3 flex items-start gap-2 rounded-lg border border-warning/35 bg-warning/10 px-3.5 py-2.5 text-xs text-warning-soft"
            >
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
              <p className="leading-relaxed">
                <strong className="font-semibold">ML detection is offline:</strong> No
                production-approved ML model is currently deployed. Scans evaluate
                allowlist/blocklist rules and configured threat intelligence only; unmatched URLs
                return <code className="font-mono text-crisp">UNVERIFIED</code> /{' '}
                <code className="font-mono text-crisp">uncertain</code>.
              </p>
            </div>
          )}
        </div>

        <form onSubmit={handleSubmit} className="mt-5 flex flex-col gap-3 sm:flex-row">
          <label htmlFor="live-scan-url-input" className="sr-only">
            URL to scan
          </label>
          <input
            id="live-scan-url-input"
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://example.org/docs?page=2"
            spellCheck="false"
            autoComplete="off"
            className="flex-1 rounded-lg border border-border-graphite bg-input-bg px-4 py-3 font-mono text-xs text-crisp placeholder-muted-text transition focus:border-crisp focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-crisp px-5 py-3 text-xs font-semibold text-obsidian transition hover:bg-white disabled:opacity-60"
          >
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                Scanning…
              </>
            ) : (
              <>
                <ScanSearch className="h-4 w-4" aria-hidden="true" />
                Scan URL
              </>
            )}
          </button>
        </form>

        {error && (
          <div
            role="alert"
            className="mt-4 space-y-2 rounded-lg border border-danger/45 bg-danger/12 px-4 py-3 text-xs text-danger-text"
          >
            <div className="flex flex-wrap items-center gap-2">
              <DisplayVerdictBadge displayVerdict="UNVERIFIED" size="sm" />
              <VerdictSourceCategoryBadge category="unavailable" />
            </div>
            <div className="flex items-start gap-2">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-danger" aria-hidden="true" />
              <span>
                {error} — Backend verification did not complete, so this URL is UNVERIFIED (not LOW RISK).
              </span>
            </div>
          </div>
        )}
      </section>

      {/* Result card */}
      {result && (
        <section className="soc-card rounded-lg p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <DisplayVerdictBadge
                  displayVerdict={result.display_verdict}
                  size="md"
                  labelOverride={
                    result.display_verdict === 'UNVERIFIED' &&
                    result.ml_assessment?.is_experimental &&
                    result.recommended_action === 'caution'
                      ? 'UNVERIFIED / CAUTION'
                      : null
                  }
                />
                <VerdictSourceCategoryBadge category={result.verdict_source_category} />
                <DecisionSourcePill source={result.decision_source} />
                <ReputationBadge status={result.reputation?.status} />
                {result.ml_assessment?.is_experimental && (
                  <span className="inline-flex items-center rounded-full border border-warning/40 bg-warning/12 px-2 py-0.5 text-[10px] font-semibold tracking-wide text-warning-soft uppercase">
                    Experimental · Not Production-Ready
                  </span>
                )}
                {result.cached && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-border-graphite bg-elevated px-2 py-0.5 text-[11px] font-medium text-crisp">
                    <Database className="h-3 w-3" aria-hidden="true" />
                    Cache Hit
                    {result.cache_age_seconds !== null && result.cache_age_seconds !== undefined
                      ? ` · ${Number(result.cache_age_seconds).toFixed(1)}s`
                      : ''}
                  </span>
                )}
              </div>
              <p className="mt-3 font-mono text-xs break-all text-crisp">
                {result.normalized_url}
              </p>
              <p className="mt-1 text-[11px] text-slate-text">
                Scan ID: <code className="font-mono text-crisp">{result.scan_id}</code> ·{' '}
                {formatDateTime(result.created_at)}
              </p>
            </div>

            <button
              type="button"
              onClick={() => onInspectLiveResult(result)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border-graphite bg-elevated px-3.5 py-2 text-xs font-medium text-crisp transition hover:border-muted-text"
            >
              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
              Inspect Full Evidence
            </button>
          </div>

          <div className="mt-5">
            <ProbabilityGauge
              percent={result.ml_assessment?.phishing_probability_percent}
              displayVerdict={result.display_verdict}
              mlVerdict={result.ml_assessment?.ml_verdict}
              isExperimental={Boolean(result.ml_assessment?.is_experimental)}
              overrideApplied={Boolean(result.override_applied)}
              invalidProbability={Boolean(result.ml_assessment?.invalid_probability)}
            />
          </div>

          <div className="mt-4 rounded-lg border border-border-graphite bg-input-bg p-4">
            <p className="text-xs font-medium text-crisp">{result.explanation_summary}</p>
            <p className="mt-2 flex items-start gap-2 text-[11px] leading-relaxed text-warning-soft">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warning" aria-hidden="true" />
              <span>{result.safety_disclaimer}</span>
            </p>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="rounded-lg border border-border-graphite bg-charcoal p-3 text-xs">
              <span className="text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                Recommended Action
              </span>
              <p className="mt-1 font-mono font-semibold text-crisp uppercase">
                {result.recommended_action}
              </p>
            </div>
            <div className="rounded-lg border border-border-graphite bg-charcoal p-3 text-xs">
              <span className="text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                ML Model Status / Orientation
              </span>
              <p
                className={`mt-1 font-mono ${
                  result.ml_assessment?.is_experimental ||
                  result.ml_assessment?.status === 'experimental_ready'
                    ? 'text-warning-soft'
                    : result.ml_assessment?.available &&
                        result.ml_assessment?.production_ready === true
                      ? 'text-safe-soft'
                      : 'text-neutral'
                }`}
              >
                {result.ml_assessment?.status || '—'}
                {result.ml_assessment?.model_id ? ` · ${result.ml_assessment.model_id}` : ''}
              </p>
              {result.ml_assessment?.probability_orientation && (
                <p className="mt-1 font-mono text-[10px] text-slate-text">
                  Class orientation: {result.ml_assessment.probability_orientation}
                </p>
              )}
            </div>
            <div className="rounded-lg border border-border-graphite bg-charcoal p-3 text-xs">
              <span className="text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                Evidence Entries
              </span>
              <p className="mt-1 font-mono text-crisp tabular-nums">
                {Array.isArray(result.evidence) ? result.evidence.length : 0}
              </p>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
