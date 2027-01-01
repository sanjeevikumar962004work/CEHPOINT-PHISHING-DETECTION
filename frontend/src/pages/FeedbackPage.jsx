import { useEffect, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Info,
  Loader2,
  MessageSquareWarning,
  Save,
  X,
} from 'lucide-react';
import { api } from '../api/client.js';
import { EmptyState, ErrorState, TableSkeleton } from '../components/StateViews.jsx';
import { FeedbackStatusBadge } from '../components/VerdictBadge.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import {
  FEEDBACK_REASON_LABELS,
  formatClientSource,
  formatDateTime,
  formatNumber,
  truncateMiddle,
} from '../utils/format.js';

const PAGE_SIZE = 20;

const STATUS_TABS = [
  { value: '', label: 'All' },
  { value: 'pending', label: 'Pending' },
  { value: 'reviewed', label: 'Reviewed' },
  { value: 'confirmed_false_positive', label: 'Confirmed FP' },
  { value: 'dismissed', label: 'Dismissed' },
];

export function FeedbackPage({
  refreshToken,
  onInspectScan,
  onPendingCountChange,
  onToast,
}) {
  const { apiKey, authRevision, promptForAuth } = useAuth();
  const [statusFilter, setStatusFilter] = useState('');
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [retryCount, setRetryCount] = useState(0);

  // Triage drawer/modal state
  const [selected, setSelected] = useState(null);
  const [draftStatus, setDraftStatus] = useState('reviewed');
  const [draftNotes, setDraftNotes] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);

    api
      .getFeedback(apiKey, {
        limit: PAGE_SIZE,
        offset,
        status: statusFilter || undefined,
        signal: controller.signal,
      })
      .then((res) => {
        setData(res);
        setLoading(false);
        // Keep sidebar badge synced if viewing unfiltered or pending.
        if (onPendingCountChange && statusFilter === 'pending') {
          onPendingCountChange(res.total);
        }
      })
      .catch((err) => {
        if (err.code === 'aborted') return;
        setError(err);
        setLoading(false);
      });

    return () => controller.abort();
  }, [apiKey, authRevision, refreshToken, retryCount, statusFilter, offset, onPendingCountChange]);

  const items = data?.items || [];
  const total = data?.total ?? 0;
  const startRow = total === 0 ? 0 : offset + 1;
  const endRow = Math.min(offset + items.length, total);

  const openTriage = (item) => {
    setSelected(item);
    setDraftStatus(item.status);
    setDraftNotes(item.admin_notes || '');
  };

  const handleSaveTriage = async (event) => {
    event.preventDefault();
    if (!selected) return;

    setSaving(true);
    try {
      const updated = await api.updateFeedbackStatus(apiKey, selected.feedback_id, {
        status: draftStatus,
        admin_notes: draftNotes.trim(),
      });
      setData((prev) => {
        if (!prev) return prev;
        const nextItems = statusFilter && updated.status !== statusFilter
          ? prev.items.filter((row) => row.feedback_id !== updated.feedback_id)
          : prev.items.map((row) =>
              row.feedback_id === updated.feedback_id ? updated : row,
            );
        const delta = nextItems.length - prev.items.length;
        return {
          ...prev,
          total: Math.max(0, prev.total + delta),
          items: nextItems,
        };
      });
      onToast(
        'success',
        `Feedback report updated to "${updated.status.replaceAll('_', ' ')}". No allowlist rule was created automatically.`,
      );
      setSelected(null);
      // Refresh pending count from stats quietly.
      api
        .getStats(apiKey, { recentLimit: 1 })
        .then((stats) => onPendingCountChange?.(stats?.feedback?.pending ?? 0))
        .catch(() => {});
    } catch (err) {
      if (err.isUnauthorized) {
        promptForAuth(err.message);
      }
      onToast('error', err.message || 'Failed to update feedback status.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Safety notice */}
      <div className="flex items-start gap-2.5 rounded-lg border border-border-graphite bg-card px-4 py-2.5 text-xs text-slate-text">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-crisp" aria-hidden="true" />
        <p className="leading-relaxed">
          Confirming a false-positive report records your triage decision only. It{' '}
          <strong className="font-semibold text-crisp">never</strong> automatically adds the URL or
          domain to the allowlist.
        </p>
      </div>

      {/* Filter Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Filter feedback by status"
          className="flex flex-wrap gap-1 rounded-lg border border-border-graphite bg-charcoal p-1"
        >
          {STATUS_TABS.map((tab) => (
            <button
              key={tab.value || 'all'}
              type="button"
              role="tab"
              aria-selected={statusFilter === tab.value}
              onClick={() => {
                setStatusFilter(tab.value);
                setOffset(0);
              }}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                statusFilter === tab.value
                  ? 'border border-border-graphite bg-elevated text-crisp'
                  : 'border border-transparent text-slate-text hover:text-crisp'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <span className="font-mono text-[11px] text-slate-text tabular-nums">
          Showing {formatNumber(startRow)}–{formatNumber(endRow)} of {formatNumber(total)}
        </span>
      </div>

      {error && (
        <ErrorState
          error={error}
          title="Unable to load feedback queue"
          onRetry={() => setRetryCount((c) => c + 1)}
          onOpenAuth={() => promptForAuth(error.message)}
        />
      )}

      {!error && (
        <section className="soc-card overflow-hidden rounded-lg">
          {loading ? (
            <TableSkeleton rows={5} cols={5} />
          ) : items.length === 0 ? (
            <EmptyState
              icon={MessageSquareWarning}
              title={
                statusFilter
                  ? `No "${statusFilter.replaceAll('_', ' ')}" feedback reports`
                  : 'No feedback reports submitted'
              }
              description="User and browser extension false-positive reports submitted via POST /api/v1/feedback will appear here for analyst review."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-xs">
                <thead className="border-b border-border-graphite bg-charcoal text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                  <tr>
                    <th className="px-5 py-3">Reported URL</th>
                    <th className="px-4 py-3">Reason</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Client</th>
                    <th className="px-4 py-3">Submitted</th>
                    <th className="px-5 py-3 text-right">Review</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-graphite/70">
                  {items.map((item) => (
                    <tr key={item.feedback_id} className="transition hover:bg-elevated/60">
                      <td className="px-5 py-3 font-mono text-crisp">
                        <span title={item.normalized_url}>
                          {truncateMiddle(item.normalized_url, 48)}
                        </span>
                        {item.description && (
                          <p className="mt-0.5 max-w-xs truncate font-sans text-[11px] text-slate-text">
                            {item.description}
                          </p>
                        )}
                      </td>
                      <td className="px-4 py-3 text-crisp">
                        {FEEDBACK_REASON_LABELS[item.reason] || item.reason}
                      </td>
                      <td className="px-4 py-3">
                        <FeedbackStatusBadge status={item.status} />
                      </td>
                      <td className="px-4 py-3 text-slate-text">
                        {formatClientSource(item.client_source)}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-text whitespace-nowrap tabular-nums">
                        {formatDateTime(item.created_at)}
                      </td>
                      <td className="px-5 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          {item.scan_id && (
                            <button
                              type="button"
                              onClick={() => onInspectScan(item.scan_id)}
                              title="Inspect linked scan record"
                              className="inline-flex items-center gap-1 rounded-lg border border-border-graphite px-2 py-1 text-[11px] text-slate-text transition hover:border-muted-text hover:text-crisp"
                            >
                              <ExternalLink className="h-3 w-3" aria-hidden="true" />
                              Scan
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => openTriage(item)}
                            className="rounded-lg border border-border-graphite bg-elevated px-2.5 py-1 text-[11px] font-medium text-crisp transition hover:border-muted-text"
                          >
                            Triage
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {!loading && total > 0 && (
            <div className="flex items-center justify-between border-t border-border-graphite px-5 py-3 text-xs">
              <span className="font-mono text-[11px] text-slate-text tabular-nums">
                Page {Math.floor(offset / PAGE_SIZE) + 1} of{' '}
                {Math.max(1, Math.ceil(total / PAGE_SIZE))}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={offset === 0}
                  onClick={() => setOffset((p) => Math.max(0, p - PAGE_SIZE))}
                  className="inline-flex items-center gap-1 rounded-lg border border-border-graphite bg-elevated px-3 py-1.5 text-xs font-medium text-crisp transition hover:border-muted-text disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  Previous
                </button>
                <button
                  type="button"
                  disabled={offset + PAGE_SIZE >= total}
                  onClick={() => setOffset((p) => p + PAGE_SIZE)}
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

      {/* Triage modal */}
      {selected && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-obsidian/80 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="triage-dialog-title"
          onClick={() => {
            if (!saving) setSelected(null);
          }}
        >
          <div
            className="soc-card w-full max-w-lg rounded-lg border-border-graphite p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 id="triage-dialog-title" className="text-base font-semibold text-crisp">
                  Triage Feedback Report
                </h2>
                <p className="mt-0.5 font-mono text-[11px] text-slate-text">
                  ID: {selected.feedback_id}
                </p>
              </div>
              <button
                type="button"
                disabled={saving}
                onClick={() => setSelected(null)}
                aria-label="Close triage modal"
                className="rounded-lg p-1 text-slate-text hover:bg-elevated hover:text-crisp"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="mt-4 rounded-lg border border-border-graphite bg-input-bg p-3.5 text-xs">
              <p className="font-mono break-all text-crisp">{selected.normalized_url}</p>
              <p className="mt-1.5 text-slate-text">
                Reason:{' '}
                <span className="font-medium text-crisp">
                  {FEEDBACK_REASON_LABELS[selected.reason] || selected.reason}
                </span>
              </p>
              {selected.description && (
                <p className="mt-1.5 text-slate-text">{selected.description}</p>
              )}
            </div>

            <form onSubmit={handleSaveTriage} className="mt-4 space-y-4">
              <div>
                <label
                  htmlFor="triage-status-select"
                  className="block text-xs font-medium text-crisp"
                >
                  Review Status
                </label>
                <select
                  id="triage-status-select"
                  value={draftStatus}
                  onChange={(e) => setDraftStatus(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs text-crisp focus:border-crisp focus:outline-none"
                >
                  <option value="pending">Pending</option>
                  <option value="reviewed">Reviewed</option>
                  <option value="confirmed_false_positive">Confirmed False Positive</option>
                  <option value="dismissed">Dismissed</option>
                </select>
              </div>

              <div>
                <label
                  htmlFor="triage-notes-textarea"
                  className="block text-xs font-medium text-crisp"
                >
                  Analyst Notes
                </label>
                <textarea
                  id="triage-notes-textarea"
                  rows={3}
                  maxLength={1000}
                  value={draftNotes}
                  onChange={(e) => setDraftNotes(e.target.value)}
                  placeholder="Document verification findings (no automatic allowlisting occurs)…"
                  className="mt-1 w-full resize-none rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs text-crisp placeholder-muted-text focus:border-crisp focus:outline-none"
                />
              </div>

              <p className="text-[11px] text-warning-soft">
                Reminder: Saving status never modifies the allowlist automatically. Add an explicit
                rule in <strong>Lists</strong> only after independent review.
              </p>

              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => setSelected(null)}
                  className="rounded-lg border border-border-graphite bg-elevated px-3.5 py-2 text-xs font-medium text-crisp hover:border-muted-text"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-crisp px-4 py-2 text-xs font-semibold text-obsidian transition hover:bg-white disabled:opacity-60"
                >
                  {saving ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Save className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  Save Decision
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
