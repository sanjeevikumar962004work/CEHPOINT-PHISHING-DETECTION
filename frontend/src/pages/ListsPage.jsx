import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Loader2,
  Plus,
  ShieldBan,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { api } from '../api/client.js';
import { ConfirmDialog } from '../components/ConfirmDialog.jsx';
import { EmptyState, ErrorState, TableSkeleton } from '../components/StateViews.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { formatDateTime } from '../utils/format.js';

export function ListsPage({ refreshToken, onToast }) {
  const { apiKey, authRevision, promptForAuth } = useAuth();
  const [activeKind, setActiveKind] = useState('blocklist');
  const [lists, setLists] = useState({ allowlist: [], blocklist: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [retryCount, setRetryCount] = useState(0);

  // Add-entry form state
  const [value, setValue] = useState('');
  const [matchType, setMatchType] = useState('domain');
  const [reason, setReason] = useState('');
  const [addedBy, setAddedBy] = useState('admin');
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState(null);

  // Delete confirmation modal state
  const [pendingDelete, setPendingDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);

  const loadBothLists = useCallback(
    (signal) => {
      setLoading(true);
      setError(null);
      return Promise.all([
        api.getListEntries(apiKey, 'blocklist', { signal }),
        api.getListEntries(apiKey, 'allowlist', { signal }),
      ])
        .then(([blocklist, allowlist]) => {
          setLists({
            blocklist: Array.isArray(blocklist) ? blocklist : [],
            allowlist: Array.isArray(allowlist) ? allowlist : [],
          });
          setLoading(false);
        })
        .catch((err) => {
          if (err.code === 'aborted') return;
          setError(err);
          setLoading(false);
        });
    },
    [apiKey],
  );

  useEffect(() => {
    const controller = new AbortController();
    loadBothLists(controller.signal);
    return () => controller.abort();
  }, [loadBothLists, authRevision, refreshToken, retryCount]);

  const entries = lists[activeKind] || [];

  const handleAdd = async (event) => {
    event.preventDefault();
    const trimmedValue = value.trim();
    const trimmedReason = reason.trim();
    if (!trimmedValue || !trimmedReason) {
      setFormError('Both value and reason are required.');
      return;
    }

    setSubmitting(true);
    setFormError(null);
    try {
      const created = await api.createListEntry(apiKey, activeKind, {
        value: trimmedValue,
        match_type: matchType,
        reason: trimmedReason,
        added_by: addedBy.trim() || 'admin',
      });
      setLists((prev) => {
        const filtered = prev[activeKind].filter((row) => row.entry_id !== created.entry_id);
        return { ...prev, [activeKind]: [created, ...filtered] };
      });
      setValue('');
      setReason('');
      onToast(
        'success',
        `Added ${created.entry_value} to ${activeKind}. Matching cached scans were invalidated.`,
      );
    } catch (err) {
      if (err.isUnauthorized) {
        promptForAuth(err.message);
      }
      setFormError(err.message || 'Failed to add entry.');
      onToast('error', err.message || 'Failed to add entry.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await api.deleteListEntry(apiKey, activeKind, pendingDelete.entry_id);
      setLists((prev) => ({
        ...prev,
        [activeKind]: prev[activeKind].filter((row) => row.entry_id !== pendingDelete.entry_id),
      }));
      onToast(
        'success',
        `Removed ${pendingDelete.entry_value} from ${activeKind}. Cache invalidated.`,
      );
      setPendingDelete(null);
    } catch (err) {
      if (err.isUnauthorized) {
        promptForAuth(err.message);
      }
      onToast('error', err.message || 'Failed to delete entry.');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="animate-fade-in space-y-5">
      {/* Segmented tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Policy list type"
          className="inline-flex rounded-lg border border-border-graphite bg-charcoal p-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeKind === 'blocklist'}
            onClick={() => {
              setActiveKind('blocklist');
              setFormError(null);
            }}
            className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-medium transition ${
              activeKind === 'blocklist'
                ? 'border border-danger/50 bg-danger/12 text-danger-soft'
                : 'border border-transparent text-slate-text hover:text-crisp'
            }`}
          >
            <ShieldBan className="h-3.5 w-3.5" aria-hidden="true" />
            Blocklist
            <span className="rounded-full bg-input-bg px-1.5 py-0.5 font-mono text-[10px] tabular-nums">
              {lists.blocklist.length}
            </span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeKind === 'allowlist'}
            onClick={() => {
              setActiveKind('allowlist');
              setFormError(null);
            }}
            className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-medium transition ${
              activeKind === 'allowlist'
                ? 'border border-safe/40 bg-safe/12 text-safe-soft'
                : 'border border-transparent text-slate-text hover:text-crisp'
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            Allowlist
            <span className="rounded-full bg-input-bg px-1.5 py-0.5 font-mono text-[10px] tabular-nums">
              {lists.allowlist.length}
            </span>
          </button>
        </div>

        <p className="text-[11px] text-slate-text">
          Mutations atomically invalidate matching cached verdicts. Verified malicious threat intel
          always overrides allowlist entries.
        </p>
      </div>

      {error && (
        <ErrorState
          error={error}
          title="Unable to load policy lists"
          onRetry={() => setRetryCount((c) => c + 1)}
          onOpenAuth={() => promptForAuth(error.message)}
        />
      )}

      {!error && (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          {/* Add Rule Form */}
          <section className="soc-card h-fit rounded-lg p-5 xl:col-span-4">
            <h2 className="text-sm font-semibold text-crisp">
              Add {activeKind === 'blocklist' ? 'Blocklist' : 'Allowlist'} Rule
            </h2>
            <p className="mt-1 text-xs text-slate-text">
              Normalized server-side before saving to SQLite.
            </p>

            <form onSubmit={handleAdd} className="mt-4 space-y-3.5">
              <div>
                <label
                  htmlFor="list-match-type"
                  className="block text-xs font-medium text-crisp"
                >
                  Match Type
                </label>
                <select
                  id="list-match-type"
                  value={matchType}
                  onChange={(e) => setMatchType(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs text-crisp focus:border-crisp focus:outline-none"
                >
                  <option value="domain">Domain (exact host / registrable domain)</option>
                  <option value="url">Exact URL (http:// or https://)</option>
                </select>
              </div>

              <div>
                <label
                  htmlFor="list-value-input"
                  className="block text-xs font-medium text-crisp"
                >
                  {matchType === 'domain' ? 'Domain' : 'Full URL'}
                </label>
                <input
                  id="list-value-input"
                  type="text"
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  placeholder={
                    matchType === 'domain' ? 'example.org' : 'https://example.org/login'
                  }
                  spellCheck="false"
                  className="mt-1 w-full rounded-lg border border-border-graphite bg-input-bg px-3 py-2 font-mono text-xs text-crisp placeholder-muted-text focus:border-crisp focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="list-reason-input"
                  className="block text-xs font-medium text-crisp"
                >
                  Reason
                </label>
                <textarea
                  id="list-reason-input"
                  rows={2}
                  maxLength={500}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Document why this rule exists for the audit log…"
                  className="mt-1 w-full resize-none rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs text-crisp placeholder-muted-text focus:border-crisp focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="list-added-by-input"
                  className="block text-xs font-medium text-crisp"
                >
                  Added By
                </label>
                <input
                  id="list-added-by-input"
                  type="text"
                  maxLength={100}
                  value={addedBy}
                  onChange={(e) => setAddedBy(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs text-crisp focus:border-crisp focus:outline-none"
                />
              </div>

              {formError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-danger/45 bg-danger/12 px-3 py-2 text-xs text-danger-text"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{formError}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className={`inline-flex w-full items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-xs font-semibold transition disabled:opacity-60 ${
                  activeKind === 'blocklist'
                    ? 'bg-danger text-white hover:brightness-95'
                    : 'bg-safe text-obsidian hover:brightness-95'
                }`}
              >
                {submitting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                {submitting
                  ? 'Saving…'
                  : `Add to ${activeKind === 'blocklist' ? 'Blocklist' : 'Allowlist'}`}
              </button>
            </form>
          </section>

          {/* Entries Table */}
          <section className="soc-card overflow-hidden rounded-lg xl:col-span-8">
            <div className="flex items-center justify-between border-b border-border-graphite px-5 py-4">
              <div>
                <h2 className="text-sm font-semibold text-crisp capitalize">
                  {activeKind} Entries
                </h2>
                <p className="text-xs text-slate-text">
                  {entries.length} active rule{entries.length === 1 ? '' : 's'}
                </p>
              </div>
            </div>

            {loading ? (
              <TableSkeleton rows={5} cols={4} />
            ) : entries.length === 0 ? (
              <EmptyState
                icon={activeKind === 'blocklist' ? ShieldBan : ShieldCheck}
                title={`No ${activeKind} rules configured`}
                description={`Add a domain or exact URL on the left to explicitly ${
                  activeKind === 'blocklist' ? 'block' : 'allow'
                } traffic through the decision engine.`}
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[600px] text-left text-xs">
                  <thead className="border-b border-border-graphite bg-charcoal text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                    <tr>
                      <th className="px-5 py-3">Value</th>
                      <th className="px-4 py-3">Type</th>
                      <th className="px-4 py-3">Reason / Actor</th>
                      <th className="px-4 py-3">Created</th>
                      <th className="px-5 py-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-graphite/70">
                    {entries.map((entry) => (
                      <tr key={entry.entry_id} className="transition hover:bg-elevated/60">
                        <td className="px-5 py-3 font-mono text-xs break-all text-crisp">
                          {entry.entry_value}
                        </td>
                        <td className="px-4 py-3">
                          <span className="rounded border border-border-graphite bg-input-bg px-2 py-0.5 font-mono text-[10px] text-slate-text uppercase">
                            {entry.match_type}
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          <p className="text-crisp">{entry.reason}</p>
                          <p className="mt-0.5 text-[10px] text-muted-text">by {entry.added_by}</p>
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] text-slate-text whitespace-nowrap tabular-nums">
                          {formatDateTime(entry.created_at)}
                        </td>
                        <td className="px-5 py-3 text-right">
                          <button
                            type="button"
                            onClick={() => setPendingDelete(entry)}
                            aria-label={`Delete ${entry.entry_value} from ${activeKind}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-border-graphite px-2.5 py-1 text-[11px] font-medium text-slate-text transition hover:border-danger/50 hover:bg-danger/12 hover:text-danger-soft"
                          >
                            <Trash2 className="h-3 w-3" aria-hidden="true" />
                            Delete
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(pendingDelete)}
        title={`Remove ${activeKind} entry?`}
        description="Deleting this rule immediately invalidates any matching entries in the backend scan cache."
        detail={pendingDelete?.entry_value}
        confirmLabel="Delete Rule"
        loading={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setPendingDelete(null)}
      />
    </div>
  );
}
