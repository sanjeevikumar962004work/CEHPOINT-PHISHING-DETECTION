import { useEffect, useMemo, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Database,
  Eye,
  Filter,
  Search,
  X,
} from 'lucide-react';
import { api } from '../api/client.js';
import { EmptyState, ErrorState, TableSkeleton } from '../components/StateViews.jsx';
import { DecisionSourcePill, VerdictBadge } from '../components/VerdictBadge.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import {
  formatClientSource,
  formatDateTime,
  formatNumber,
  truncateMiddle,
} from '../utils/format.js';

const PAGE_SIZE = 20;

const VERDICT_OPTIONS = [
  { value: '', label: 'All Verdicts' },
  { value: 'high_risk', label: 'High Risk' },
  { value: 'uncertain', label: 'Uncertain' },
  { value: 'low_risk', label: 'Low Risk' },
];

const SOURCE_OPTIONS = [
  { value: '', label: 'All Decision Sources' },
  { value: 'blocklist_override', label: 'Blocklist Override' },
  { value: 'allowlist_override', label: 'Allowlist Override' },
  { value: 'threat_intelligence', label: 'Threat Intelligence' },
  { value: 'ml_model', label: 'ML Model' },
  { value: 'ml_plus_reputation', label: 'ML + Reputation' },
  { value: 'policy_fallback', label: 'Policy Fallback' },
];

export function HistoryTable({ items, onInspectScan }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[780px] text-left text-xs">
        <thead className="border-b border-border-graphite bg-charcoal text-[10px] font-semibold tracking-wider text-slate-text uppercase">
          <tr>
            <th className="px-5 py-3">Normalized URL</th>
            <th className="px-4 py-3">Domain</th>
            <th className="px-4 py-3">Verdict</th>
            <th className="px-4 py-3">Decision Source</th>
            <th className="px-4 py-3">Client</th>
            <th className="px-4 py-3">Cache</th>
            <th className="px-4 py-3">Timestamp</th>
            <th className="px-5 py-3 text-right">Details</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border-graphite/70">
          {items.map((row) => (
            <tr
              key={row.scan_id}
              onClick={() => onInspectScan(row.scan_id)}
              className="cursor-pointer transition hover:bg-elevated/60"
            >
              <td className="px-5 py-3 font-mono text-crisp" title={row.normalized_url}>
                {truncateMiddle(row.normalized_url, 56)}
              </td>
              <td className="px-4 py-3 font-mono text-[11px] text-slate-text">
                {row.group_domain}
              </td>
              <td className="px-4 py-3">
                <VerdictBadge verdict={row.verdict} />
              </td>
              <td className="px-4 py-3">
                <DecisionSourcePill source={row.decision_source} />
              </td>
              <td className="px-4 py-3 text-crisp">
                {formatClientSource(row.client_source)}
              </td>
              <td className="px-4 py-3">
                {row.cached ? (
                  <span className="inline-flex items-center gap-1 font-mono text-[10px] text-crisp">
                    <Database className="h-3 w-3" aria-hidden="true" />
                    HIT
                  </span>
                ) : (
                  <span className="font-mono text-[10px] text-muted-text">MISS</span>
                )}
              </td>
              <td className="px-4 py-3 font-mono text-[11px] text-slate-text whitespace-nowrap tabular-nums">
                {formatDateTime(row.created_at)}
              </td>
              <td className="px-5 py-3 text-right">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onInspectScan(row.scan_id);
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-border-graphite bg-elevated px-2.5 py-1 text-[11px] font-medium text-crisp transition hover:border-muted-text"
                >
                  <Eye className="h-3 w-3" aria-hidden="true" />
                  Inspect
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function HistoryPage({ refreshToken, onInspectScan }) {
  const { apiKey, authRevision, promptForAuth } = useAuth();
  const [verdict, setVerdict] = useState('');
  const [decisionSource, setDecisionSource] = useState('');
  const [pageQuery, setPageQuery] = useState('');
  const [offset, setOffset] = useState(0);

  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [retryCount, setRetryCount] = useState(0);

  useEffect(() => {
    setData(null);
  }, [authRevision]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);

    api
      .getHistory(apiKey, {
        limit: PAGE_SIZE,
        offset,
        verdict: verdict || undefined,
        decisionSource: decisionSource || undefined,
        signal: controller.signal,
      })
      .then((res) => {
        setData(res);
        setLoading(false);
      })
      .catch((err) => {
        if (err.code === 'aborted') return;
        setError(err);
        setLoading(false);
      });

    return () => controller.abort();
  }, [apiKey, authRevision, refreshToken, retryCount, offset, verdict, decisionSource]);

  const items = data?.items || [];
  const total = data?.total ?? 0;

  // Honest client-side filter scoped strictly to the loaded page (backend has no text query param).
  const filteredItems = useMemo(() => {
    const q = pageQuery.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (row) =>
        row.normalized_url?.toLowerCase().includes(q) ||
        row.group_domain?.toLowerCase().includes(q) ||
        row.scan_id?.toLowerCase().includes(q),
    );
  }, [items, pageQuery]);

  const startRow = total === 0 ? 0 : offset + 1;
  const endRow = Math.min(offset + items.length, total);
  const hasPrev = offset > 0;
  const hasNext = offset + PAGE_SIZE < total;

  const handleVerdictChange = (next) => {
    setVerdict(next);
    setOffset(0);
  };

  const handleSourceChange = (next) => {
    setDecisionSource(next);
    setOffset(0);
  };

  const clearFilters = () => {
    setVerdict('');
    setDecisionSource('');
    setPageQuery('');
    setOffset(0);
  };

  const hasActiveFilters = Boolean(verdict || decisionSource || pageQuery.trim());

  return (
    <div className="space-y-4">
      {/* Filter bar */}
      <section className="soc-card rounded-lg p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-1 flex-col gap-3 sm:flex-row sm:items-center">
            <div className="relative flex-1 max-w-sm">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-text"
                aria-hidden="true"
              />
              <label htmlFor="history-page-search" className="sr-only">
                Filter loaded page by URL, domain, or scan ID
              </label>
              <input
                id="history-page-search"
                type="text"
                value={pageQuery}
                onChange={(e) => setPageQuery(e.target.value)}
                placeholder="Filter loaded page (URL, domain, ID)…"
                className="w-full rounded-lg border border-border-graphite bg-input-bg py-2 pr-3 pl-9 text-xs text-crisp placeholder-muted-text transition focus:border-crisp focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Filter className="hidden h-3.5 w-3.5 text-slate-text sm:block" aria-hidden="true" />
              <label htmlFor="history-verdict-filter" className="sr-only">
                Filter by verdict
              </label>
              <select
                id="history-verdict-filter"
                value={verdict}
                onChange={(e) => handleVerdictChange(e.target.value)}
                className="rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs text-crisp focus:border-crisp focus:outline-none"
              >
                {VERDICT_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>

              <label htmlFor="history-source-filter" className="sr-only">
                Filter by decision source
              </label>
              <select
                id="history-source-filter"
                value={decisionSource}
                onChange={(e) => handleSourceChange(e.target.value)}
                className="rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs text-crisp focus:border-crisp focus:outline-none"
              >
                {SOURCE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>

              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={clearFilters}
                  className="inline-flex items-center gap-1 rounded-lg border border-border-graphite px-2.5 py-2 text-xs text-crisp transition hover:bg-elevated"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                  Clear
                </button>
              )}
            </div>
          </div>

          <span className="font-mono text-[11px] text-slate-text tabular-nums">
            Showing {formatNumber(startRow)}–{formatNumber(endRow)} of {formatNumber(total)}
          </span>
        </div>
        {pageQuery.trim() && (
          <p className="mt-2 text-[11px] text-muted-text">
            Note: Text search filters the {items.length} records currently loaded on this page. Use
            Verdict and Decision Source dropdowns for server-side database filtering.
          </p>
        )}
      </section>

      {/* Main table */}
      {error && (
        <ErrorState
          error={error}
          title="Unable to load scan history"
          onRetry={() => setRetryCount((c) => c + 1)}
          onOpenAuth={() => promptForAuth(error.message)}
        />
      )}

      {!error && (
        <section className="soc-card overflow-hidden rounded-lg">
          {loading ? (
            <TableSkeleton rows={7} cols={6} />
          ) : filteredItems.length === 0 ? (
            <EmptyState
              title={hasActiveFilters ? 'No matching scans found' : 'Scan history is empty'}
              description={
                hasActiveFilters
                  ? 'Try clearing or adjusting your verdict, decision source, or page filter.'
                  : 'Submitted URL scans from the API, extension, or admin console will appear here.'
              }
              action={
                hasActiveFilters && (
                  <button
                    type="button"
                    onClick={clearFilters}
                    className="rounded-lg border border-border-graphite bg-elevated px-3 py-1.5 text-xs text-crisp hover:border-muted-text"
                  >
                    Reset filters
                  </button>
                )
              }
            />
          ) : (
            <HistoryTable items={filteredItems} onInspectScan={onInspectScan} />
          )}

          {/* Pagination footer */}
          {!loading && total > 0 && (
            <div className="flex items-center justify-between border-t border-border-graphite px-5 py-3 text-xs">
              <span className="font-mono text-[11px] text-slate-text tabular-nums">
                Page {Math.floor(offset / PAGE_SIZE) + 1} of{' '}
                {Math.max(1, Math.ceil(total / PAGE_SIZE))}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!hasPrev}
                  onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
                  className="inline-flex items-center gap-1 rounded-lg border border-border-graphite bg-elevated px-3 py-1.5 text-xs font-medium text-crisp transition hover:border-muted-text disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  Previous
                </button>
                <button
                  type="button"
                  disabled={!hasNext}
                  onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
                  className="inline-flex items-center gap-1 rounded-lg border border-border-graphite bg-elevated px-3 py-1.5 text-xs font-medium text-crisp transition hover:border-muted-text disabled:cursor-not-allowed disabled:opacity-40"
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
