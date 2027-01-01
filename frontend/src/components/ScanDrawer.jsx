import { useEffect, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Database,
  Info,
  Loader2,
  MessageSquarePlus,
  Send,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api } from '../api/client.js';
import { useAuth } from '../context/AuthContext.jsx';
import {
  formatClientSource,
  formatDateTime,
  formatDecisionSource,
  formatPercent,
  truncateHash,
} from '../utils/format.js';
import { ErrorState, SkeletonBlock } from './StateViews.jsx';
import {
  DecisionSourcePill,
  DisplayVerdictBadge,
  ProbabilityGauge,
  ReputationBadge,
  VerdictBadge,
  VerdictSourceCategoryBadge,
} from './VerdictBadge.jsx';

export function getFeedbackOptionsForVerdict(verdict) {
  if (verdict === 'high_risk') {
    return {
      title: 'Report False Positive / Verdict Feedback',
      helper:
        'Flag this high-risk result for analyst review. Reporting never automatically adds a URL to the allowlist.',
      options: [
        { value: 'legitimate_site_flagged', label: 'Legitimate site flagged as high risk' },
        { value: 'safe_documentation_or_app', label: 'Known safe documentation or application' },
        { value: 'wrong_explanation', label: 'Explanation or evidence is inaccurate' },
        { value: 'other', label: 'Other feedback' },
      ],
    };
  }
  if (verdict === 'low_risk') {
    return {
      title: 'Submit Verdict Feedback',
      helper:
        'This scan is Low Risk (not proof of safety). Report inaccurate explanations or suspected missed risks for review.',
      options: [
        { value: 'wrong_explanation', label: 'Explanation or evidence is inaccurate' },
        { value: 'other', label: 'Other verdict feedback (e.g. suspected missed threat)' },
      ],
    };
  }
  return {
    title: 'Submit Verdict Feedback',
    helper:
      'This scan is marked Uncertain (not flagged as phishing). Provide analyst context for review; it will not auto-allowlist the URL.',
    options: [
      { value: 'safe_documentation_or_app', label: 'Known documentation or internal application' },
      { value: 'wrong_explanation', label: 'Explanation or evidence needs clarification' },
      { value: 'other', label: 'Other verdict feedback' },
    ],
  };
}

export function ScanDrawer({
  scanId = null,
  liveRecord = null,
  onClose,
  onFeedbackSubmitted = null,
}) {
  const { apiKey, promptForAuth } = useAuth();
  const [record, setRecord] = useState(liveRecord);
  const [loading, setLoading] = useState(Boolean(scanId && !liveRecord));
  const [error, setError] = useState(null);
  const [copiedKey, setCopiedKey] = useState(null);

  const [feedbackOpen, setFeedbackOpen] = useState(false);
  const [feedbackReason, setFeedbackReason] = useState('safe_documentation_or_app');
  const [feedbackDescription, setFeedbackDescription] = useState('');
  const [feedbackSubmitting, setFeedbackSubmitting] = useState(false);
  const [feedbackError, setFeedbackError] = useState(null);
  const [feedbackResult, setFeedbackResult] = useState(null);

  const open = Boolean(scanId || liveRecord);

  useEffect(() => {
    setFeedbackOpen(false);
    setFeedbackDescription('');
    setFeedbackError(null);
    setFeedbackResult(null);
  }, [scanId, liveRecord]);

  useEffect(() => {
    if (!record?.verdict) return;
    const cfg = getFeedbackOptionsForVerdict(record.verdict);
    setFeedbackReason(cfg.options[0].value);
  }, [record?.scan_id, record?.verdict]);

  useEffect(() => {
    if (!open) return undefined;
    const onKeyDown = (event) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  useEffect(() => {
    if (liveRecord) {
      setRecord(liveRecord);
      setLoading(false);
      setError(null);
      return undefined;
    }
    if (!scanId) {
      setRecord(null);
      return undefined;
    }

    const controller = new AbortController();
    setLoading(true);
    setError(null);
    api
      .getHistoryItem(apiKey, scanId, { signal: controller.signal })
      .then((data) => {
        setRecord(data);
        setLoading(false);
      })
      .catch((err) => {
        if (err.code === 'aborted') return;
        setError(err);
        setLoading(false);
      });
    return () => controller.abort();
  }, [scanId, liveRecord, apiKey]);

  if (!open) return null;

  const handleCopy = async (label, value) => {
    if (!value || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(label);
      window.setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // Clipboard may be blocked in restricted browser contexts.
    }
  };

  // Normalize differences between ScanVerdictResponse and ScanHistoryItem.
  const reputationStatus = record?.reputation?.status ?? record?.reputation_status ?? null;
  const reputationProvider =
    record?.reputation?.provider ?? record?.reputation_provider ?? null;
  const reputationNote = record?.reputation?.note ?? null;
  const mlScore = record?.ml_assessment?.ml_risk_score ?? record?.ml_risk_score ?? null;
  const mlStatus = record?.ml_assessment?.status ?? null;
  const modelId = record?.ml_assessment?.model_id ?? record?.model_id ?? null;
  const modelSha = record?.ml_assessment?.model_sha256 ?? record?.model_sha256 ?? null;
  const thresholds = record?.thresholds || {
    high_risk_threshold: record?.ml_assessment?.high_risk_threshold,
    low_risk_threshold: record?.ml_assessment?.low_risk_threshold,
  };
  const mlExp = record?.ml_explanation || null;
  const evidence = Array.isArray(record?.evidence) ? record.evidence : [];

  const handleSubmitFeedback = async (event) => {
    event.preventDefault();
    if (!record) return;
    setFeedbackSubmitting(true);
    setFeedbackError(null);
    try {
      const created = await api.submitFeedback({
        url: record.normalized_url || record.submitted_url,
        scan_id: record.scan_id,
        reason: feedbackReason,
        description: feedbackDescription.trim() || undefined,
        client_source: 'admin_console',
      });
      setFeedbackResult(created);
      setFeedbackDescription('');
      if (onFeedbackSubmitted) onFeedbackSubmitted(created);
    } catch (err) {
      setFeedbackError(err.message || 'Failed to submit feedback report.');
    } finally {
      setFeedbackSubmitting(false);
    }
  };

  const feedbackConfig = getFeedbackOptionsForVerdict(record?.verdict);

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-obsidian/80 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label="Scan inspection details"
      onClick={onClose}
    >
      <div
        className="flex h-full w-full max-w-2xl flex-col border-l border-border-graphite bg-charcoal shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex shrink-0 items-start justify-between gap-4 border-b border-border-graphite px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-semibold text-crisp">Scan Inspection</h2>
              {record?.display_verdict ? (
                <DisplayVerdictBadge
                  displayVerdict={record.display_verdict}
                  size="md"
                  labelOverride={
                    record.display_verdict === 'UNVERIFIED' &&
                    record.ml_assessment?.is_experimental &&
                    record.recommended_action === 'caution'
                      ? 'UNVERIFIED / CAUTION'
                      : null
                  }
                />
              ) : (
                record?.verdict && <VerdictBadge verdict={record.verdict} size="md" />
              )}
              {record?.verdict_source_category && (
                <VerdictSourceCategoryBadge category={record.verdict_source_category} />
              )}
              {record?.cached && (
                <span className="inline-flex items-center gap-1 rounded-full border border-border-graphite bg-elevated px-2 py-0.5 text-[11px] font-medium text-crisp">
                  <Database className="h-3 w-3" aria-hidden="true" />
                  Cache Hit
                </span>
              )}
            </div>
            <p className="mt-1 font-mono text-[11px] text-slate-text">
              ID: {record?.scan_id || scanId}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspection drawer"
            className="rounded-lg border border-border-graphite p-1.5 text-slate-text transition hover:bg-elevated hover:text-crisp"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-5 overflow-y-auto px-6 py-5">
          {loading && (
            <div className="space-y-4">
              <SkeletonBlock className="h-20 w-full" />
              <SkeletonBlock className="h-28 w-full" />
              <SkeletonBlock className="h-40 w-full" />
            </div>
          )}

          {!loading && error && (
            <ErrorState
              error={error}
              title="Failed to load scan details"
              onOpenAuth={() => promptForAuth(error.message)}
            />
          )}

          {!loading && !error && record && (
            <>
              {/* Submitted / normalized URL block */}
              <section className="rounded-lg border border-border-graphite bg-input-bg p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                    Normalized URL
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopy('url', record.normalized_url)}
                    className="inline-flex items-center gap-1 rounded border border-border-graphite px-2 py-0.5 text-[10px] text-crisp transition hover:bg-elevated"
                  >
                    {copiedKey === 'url' ? (
                      <>
                        <Check className="h-3 w-3 text-safe" aria-hidden="true" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
                <p className="mt-1.5 font-mono text-xs break-all text-crisp">
                  {record.normalized_url}
                </p>
                {record.submitted_url && record.submitted_url !== record.normalized_url && (
                  <p className="mt-2 border-t border-border-graphite pt-2 font-mono text-[11px] break-all text-slate-text">
                    Submitted: {record.submitted_url}
                  </p>
                )}
                <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1.5 text-[11px] text-slate-text">
                  <span>
                    Domain:{' '}
                    <code className="font-mono text-crisp">{record.group_domain}</code>
                  </span>
                  <span>
                    Action:{' '}
                    <code className="font-mono text-crisp">{record.recommended_action}</code>
                  </span>
                  {record.client_source && (
                    <span>
                      Client:{' '}
                      <span className="text-crisp">
                        {formatClientSource(record.client_source)}
                      </span>
                    </span>
                  )}
                  <span>
                    Timestamp:{' '}
                    <span className="text-crisp">{formatDateTime(record.created_at)}</span>
                  </span>
                </div>
              </section>

              {/* Plain-English explanation summary */}
              {record.explanation_summary && (
                <section className="rounded-lg border border-border-graphite bg-card p-4">
                  <div className="flex items-center gap-2 text-xs font-semibold text-crisp">
                    <Info className="h-4 w-4 text-slate-text" aria-hidden="true" />
                    Decision Summary
                  </div>
                  <p className="mt-2 text-sm leading-relaxed text-crisp">
                    {record.explanation_summary}
                  </p>
                  {record.safety_disclaimer && (
                    <p className="mt-2.5 rounded-lg border border-warning/35 bg-warning/10 px-3 py-2 text-[11px] leading-relaxed text-warning-soft">
                      {record.safety_disclaimer}
                    </p>
                  )}
                </section>
              )}

              {/* Metadata grid */}
              <section className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-lg border border-border-graphite bg-card p-3.5">
                  <p className="text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                    Decision Source
                  </p>
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <DecisionSourcePill source={record.decision_source} />
                    {record.is_verified_threat_intel ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-safe/40 bg-safe/12 px-2 py-0.5 text-[10px] font-medium text-safe-soft">
                        <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                        Verified Intel
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full border border-border-graphite bg-input-bg px-2 py-0.5 text-[10px] text-slate-text">
                        Not verified TI
                      </span>
                    )}
                  </div>
                  <p className="mt-2 text-[11px] text-slate-text">
                    {formatDecisionSource(record.decision_source)}
                  </p>
                </div>

                <div className="rounded-lg border border-border-graphite bg-card p-3.5">
                  <p className="text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                    Threat Intelligence
                  </p>
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <ReputationBadge status={reputationStatus} />
                    {reputationProvider && (
                      <span className="font-mono text-[11px] text-crisp">
                        {reputationProvider}
                      </span>
                    )}
                  </div>
                  {reputationNote && (
                    <p className="mt-2 text-[11px] leading-relaxed text-slate-text">
                      {reputationNote}
                    </p>
                  )}
                </div>

                <div className="rounded-lg border border-border-graphite bg-card p-3.5 sm:col-span-2">
                  <ProbabilityGauge
                    percent={
                      typeof record.ml_assessment?.phishing_probability_percent === 'number'
                        ? record.ml_assessment.phishing_probability_percent
                        : typeof mlScore === 'number'
                          ? Math.round(mlScore * 1000) / 10
                          : null
                    }
                    displayVerdict={record.display_verdict || (mlScore === null ? 'UNVERIFIED' : undefined)}
                    mlVerdict={record.ml_assessment?.ml_verdict}
                    isExperimental={Boolean(
                      record.ml_assessment?.is_experimental ||
                        record.ml_assessment?.status === 'experimental_ready' ||
                        (mlScore !== null && record.ml_assessment?.production_ready === false),
                    )}
                    overrideApplied={Boolean(record.override_applied)}
                    invalidProbability={Boolean(record.ml_assessment?.invalid_probability)}
                  />
                  <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-text">
                    <span>
                      {modelId ? `Model: ${modelId}` : mlStatus || 'No production model loaded'}
                      {record.ml_assessment?.probability_orientation
                        ? ` · ${record.ml_assessment.probability_orientation}`
                        : ''}
                    </span>
                    {modelSha && (
                      <span className="font-mono text-[10px] text-muted-text">
                        SHA-256: {truncateHash(modelSha)}
                      </span>
                    )}
                  </div>
                </div>

                <div className="rounded-lg border border-border-graphite bg-card p-3.5">
                  <p className="text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                    Active Thresholds & Cache
                  </p>
                  <div className="mt-2 space-y-1 font-mono text-[11px] text-crisp tabular-nums">
                    <p>High Risk ≥ {thresholds.high_risk_threshold ?? '—'}</p>
                    <p>Low Risk ≤ {thresholds.low_risk_threshold ?? '—'}</p>
                    <p className="text-slate-text">
                      Cached: {record.cached ? 'yes' : 'no'}
                      {record.cache_age_seconds !== null && record.cache_age_seconds !== undefined
                        ? ` (age ${Number(record.cache_age_seconds).toFixed(1)}s)`
                        : ''}
                    </p>
                  </div>
                </div>
              </section>

              {/* Rule / System Evidence */}
              <section>
                <h3 className="flex items-center gap-2 text-xs font-semibold tracking-wider text-crisp uppercase">
                  <ShieldAlert className="h-3.5 w-3.5 text-slate-text" aria-hidden="true" />
                  Structured Evidence ({evidence.length})
                </h3>
                {evidence.length === 0 ? (
                  <p className="mt-2 rounded-lg border border-border-graphite bg-card p-4 text-xs text-slate-text">
                    No evidence entries were attached to this record.
                  </p>
                ) : (
                  <ul className="mt-2.5 space-y-2">
                    {evidence.map((item, idx) => (
                      <li
                        key={`${item.code}-${idx}`}
                        className="rounded-lg border border-border-graphite bg-card px-4 py-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-[11px] font-medium text-crisp">
                            {item.code}
                          </span>
                          <span className="rounded border border-border-graphite bg-input-bg px-1.5 py-0.5 font-mono text-[10px] text-slate-text">
                            {item.category}
                          </span>
                        </div>
                        <p className="mt-1.5 text-xs leading-relaxed text-crisp">
                          {item.detail}
                        </p>
                        {item.value !== null && item.value !== undefined && (
                          <p className="mt-1 font-mono text-[10px] text-muted-text">
                            Value: {String(item.value)}
                          </p>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              {/* Exact ML Saabas explanation (if a production model generated it) */}
              {mlExp && (
                <section>
                  <h3 className="text-xs font-semibold tracking-wider text-crisp uppercase">
                    ML Feature Contributions ({mlExp.method})
                  </h3>
                  <div className="mt-2.5 rounded-lg border border-border-graphite bg-input-bg p-4">
                    <p className="text-xs leading-relaxed text-crisp">{mlExp.summary}</p>
                    <p className="mt-1.5 text-[11px] text-slate-text">{mlExp.limitation}</p>
                    <div className="mt-3 flex flex-wrap gap-4 font-mono text-[11px] text-crisp tabular-nums">
                      <span>Baseline: {Number(mlExp.baseline_probability).toFixed(4)}</span>
                      <span>Predicted: {Number(mlExp.predicted_probability).toFixed(4)}</span>
                      <span>Error: {Number(mlExp.reconciliation_error).toExponential(2)}</span>
                    </div>
                    {Array.isArray(mlExp.contributions) && mlExp.contributions.length > 0 && (
                      <div className="mt-3 max-h-60 space-y-1.5 overflow-y-auto pr-1">
                        {mlExp.contributions.map((c) => {
                          const isRisk = c.direction === 'increases_risk';
                          const isProt = c.direction === 'decreases_risk';
                          return (
                            <div
                              key={c.feature}
                              className="flex items-center justify-between gap-3 rounded-lg border border-border-graphite bg-card px-3 py-2 text-xs"
                            >
                              <div className="min-w-0">
                                <p className="font-mono text-[11px] text-crisp">
                                  {c.feature} = {c.value}
                                </p>
                                <p className="truncate text-[11px] text-slate-text">{c.reason}</p>
                              </div>
                              <span
                                className={`shrink-0 font-mono text-[11px] font-semibold tabular-nums ${
                                  isRisk
                                    ? 'text-danger-soft'
                                    : isProt
                                      ? 'text-safe-soft'
                                      : 'text-slate-text'
                                }`}
                              >
                                {c.contribution >= 0 ? '+' : ''}
                                {Number(c.contribution).toFixed(4)}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                </section>
              )}

              {/* Verdict-aware feedback submission linked to scan_id */}
              <section className="rounded-lg border border-border-graphite bg-card p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3 className="flex items-center gap-2 text-xs font-semibold text-crisp">
                      <MessageSquarePlus className="h-4 w-4 text-slate-text" aria-hidden="true" />
                      {feedbackConfig.title}
                    </h3>
                    <p className="mt-1 text-[11px] leading-relaxed text-slate-text">
                      {feedbackConfig.helper}
                    </p>
                  </div>
                  {!feedbackOpen && !feedbackResult && (
                    <button
                      type="button"
                      onClick={() => setFeedbackOpen(true)}
                      className="shrink-0 rounded-lg border border-border-graphite bg-elevated px-3 py-1.5 text-xs font-medium text-crisp transition hover:border-muted-text"
                    >
                      {record.verdict === 'high_risk' ? 'Report False Positive' : 'Submit Feedback'}
                    </button>
                  )}
                </div>

                {feedbackResult && (
                  <div
                    role="status"
                    className="mt-3 flex items-start gap-2 rounded-lg border border-safe/40 bg-safe/12 px-3.5 py-2.5 text-xs text-safe-soft"
                  >
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-safe" aria-hidden="true" />
                    <div>
                      <p className="font-medium">
                        Feedback recorded ({feedbackResult.status})
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-safe-soft/90">
                        Feedback ID: {feedbackResult.feedback_id} · Linked Scan: {feedbackResult.scan_id}
                      </p>
                    </div>
                  </div>
                )}

                {feedbackOpen && !feedbackResult && (
                  <form onSubmit={handleSubmitFeedback} className="mt-4 space-y-3 border-t border-border-graphite pt-3.5">
                    <div>
                      <label
                        htmlFor="drawer-feedback-reason"
                        className="block text-xs font-medium text-crisp"
                      >
                        Feedback Reason
                      </label>
                      <select
                        id="drawer-feedback-reason"
                        value={feedbackReason}
                        onChange={(e) => setFeedbackReason(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs text-crisp focus:border-crisp focus:outline-none"
                      >
                        {feedbackConfig.options.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label
                        htmlFor="drawer-feedback-description"
                        className="block text-xs font-medium text-crisp"
                      >
                        Details (optional)
                      </label>
                      <textarea
                        id="drawer-feedback-description"
                        rows={2}
                        maxLength={1000}
                        value={feedbackDescription}
                        onChange={(e) => setFeedbackDescription(e.target.value)}
                        placeholder="Add context for the analyst reviewing this verdict…"
                        className="mt-1 w-full resize-none rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs text-crisp placeholder-muted-text focus:border-crisp focus:outline-none"
                      />
                    </div>

                    {feedbackError && (
                      <div
                        role="alert"
                        className="flex items-start gap-2 rounded-lg border border-danger/45 bg-danger/12 px-3 py-2 text-xs text-danger-text"
                      >
                        <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-danger" aria-hidden="true" />
                        <span>{feedbackError}</span>
                      </div>
                    )}

                    <div className="flex items-center justify-end gap-2">
                      <button
                        type="button"
                        disabled={feedbackSubmitting}
                        onClick={() => {
                          setFeedbackOpen(false);
                          setFeedbackError(null);
                        }}
                        className="rounded-lg border border-border-graphite bg-elevated px-3 py-1.5 text-xs font-medium text-crisp hover:border-muted-text"
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        disabled={feedbackSubmitting}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-crisp px-3.5 py-1.5 text-xs font-semibold text-obsidian transition hover:bg-white disabled:opacity-60"
                      >
                        {feedbackSubmitting ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        ) : (
                          <Send className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                        Submit Feedback
                      </button>
                    </div>
                  </form>
                )}
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
