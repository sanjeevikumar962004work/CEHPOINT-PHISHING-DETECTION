import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FlaskConical,
  ShieldAlert,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api/client.js';
import { CardGridSkeleton, EmptyState, ErrorState } from '../components/StateViews.jsx';
import { formatNumber, formatPercent, truncateHash } from '../utils/format.js';

function MetricTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-border-graphite bg-card px-3 py-2 text-xs shadow-xl">
      <p className="font-medium text-crisp">{label}</p>
      <div className="mt-1 space-y-0.5 font-mono tabular-nums">
        {payload.map((item) => (
          <p key={item.dataKey} style={{ color: item.color }}>
            {item.name}: {formatPercent(item.value, 2)}
          </p>
        ))}
      </div>
    </div>
  );
}

function ImportanceTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-border-graphite bg-card px-3 py-2 text-xs shadow-xl">
      <p className="font-mono text-crisp">{label}</p>
      <p className="mt-0.5 font-mono text-slate-text tabular-nums">
        {(Number(payload[0].value) * 100).toFixed(2)}% impurity importance
      </p>
    </div>
  );
}

function ConfusionHeatmap({ cm, modelId }) {
  const tn = Number(cm.tn ?? 0);
  const fp = Number(cm.fp ?? 0);
  const fn = Number(cm.fn ?? 0);
  const tp = Number(cm.tp ?? 0);
  const actualNeg = tn + fp;
  const actualPos = fn + tp;
  const total = actualNeg + actualPos;
  const maxVal = Math.max(tn, fp, fn, tp, 1);

  const cellStyle = (rgb, count) => {
    const ratio = Math.min(1, Math.max(0.12, Math.sqrt(count / maxVal) * 0.45));
    return {
      backgroundColor: `rgba(${rgb}, ${ratio.toFixed(3)})`,
      borderColor: `rgba(${rgb}, ${Math.min(0.85, ratio + 0.25).toFixed(3)})`,
    };
  };

  const cells = [
    {
      row: 0,
      col: 0,
      key: 'TN',
      title: 'True Negative',
      count: tn,
      rowPct: actualNeg > 0 ? tn / actualNeg : 0,
      totalPct: total > 0 ? tn / total : 0,
      rgb: '32, 216, 120',
      accentText: 'text-safe-soft',
    },
    {
      row: 0,
      col: 1,
      key: 'FP',
      title: 'False Positive',
      count: fp,
      rowPct: actualNeg > 0 ? fp / actualNeg : 0,
      totalPct: total > 0 ? fp / total : 0,
      rgb: '245, 200, 76',
      accentText: 'text-warning-soft',
    },
    {
      row: 1,
      col: 0,
      key: 'FN',
      title: 'False Negative',
      count: fn,
      rowPct: actualPos > 0 ? fn / actualPos : 0,
      totalPct: total > 0 ? fn / total : 0,
      rgb: '255, 52, 63',
      accentText: 'text-danger-text',
    },
    {
      row: 1,
      col: 1,
      key: 'TP',
      title: 'True Positive',
      count: tp,
      rowPct: actualPos > 0 ? tp / actualPos : 0,
      totalPct: total > 0 ? tp / total : 0,
      rgb: '160, 170, 183',
      accentText: 'text-crisp',
    },
  ];

  return (
    <div className="mt-4">
      <div className="mb-2 grid grid-cols-[72px_1fr_1fr] items-end gap-2 text-center text-[10px] font-semibold tracking-wider text-slate-text uppercase sm:grid-cols-[92px_1fr_1fr]">
        <div className="text-left text-[9px] text-muted-text">Actual \ Pred</div>
        <div className="truncate rounded-md bg-charcoal px-1 py-1 text-crisp">
          Pred: Legit (0)
        </div>
        <div className="truncate rounded-md bg-charcoal px-1 py-1 text-crisp">
          Pred: Phish (1)
        </div>
      </div>

      <div className="space-y-2">
        {[0, 1].map((rowIdx) => (
          <div
            key={rowIdx}
            className="grid grid-cols-[72px_1fr_1fr] items-stretch gap-2 sm:grid-cols-[92px_1fr_1fr]"
          >
            <div className="flex flex-col justify-center rounded-md bg-charcoal px-2 py-2 text-left text-[10px] font-semibold text-crisp">
              <span>{rowIdx === 0 ? 'Legit (0)' : 'Phish (1)'}</span>
              <span className="mt-0.5 font-mono text-[9px] font-normal text-muted-text tabular-nums">
                n={formatNumber(rowIdx === 0 ? actualNeg : actualPos)}
              </span>
            </div>

            {cells
              .filter((c) => c.row === rowIdx)
              .map((cell) => (
                <div
                  key={cell.key}
                  style={cellStyle(cell.rgb, cell.count)}
                  title={`${modelId} · ${cell.title} (${cell.key}): ${formatNumber(cell.count)} (${formatPercent(cell.rowPct, 2)} of actual class, ${formatPercent(cell.totalPct, 2)} of test set)`}
                  className="rounded-lg border p-3 text-center transition duration-150 hover:ring-1 hover:ring-crisp/60 sm:p-4"
                >
                  <span className={`text-[10px] font-semibold tracking-wider uppercase ${cell.accentText}`}>
                    {cell.key} · {cell.title}
                  </span>
                  <p className="mt-1.5 font-mono text-xl font-bold text-crisp tabular-nums sm:text-2xl">
                    {formatNumber(cell.count)}
                  </p>
                  <p className="mt-1 font-mono text-[10px] text-crisp/85 tabular-nums">
                    {formatPercent(cell.rowPct, 1)} of class · {formatPercent(cell.totalPct, 1)} total
                  </p>
                </div>
              ))}
          </div>
        ))}
      </div>

      {/* Intensity scale key */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-text">
        <span>Total held-out rows: {formatNumber(total)}</span>
        <div className="flex items-center gap-1.5">
          <span>Lower count</span>
          <span
            aria-hidden="true"
            className="h-2 w-20 rounded-full"
            style={{
              background:
                'linear-gradient(90deg, rgba(160,170,183,0.16) 0%, rgba(160,170,183,0.62) 100%)',
            }}
          />
          <span>Higher count</span>
        </div>
      </div>
    </div>
  );
}

export function ModelPage({ refreshToken }) {
  const [statusData, setStatusData] = useState(null);
  const [metricsData, setMetricsData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [retryCount, setRetryCount] = useState(0);
  const [selectedExpId, setSelectedExpId] = useState(null);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);

    Promise.all([
      api.getModelStatus({ signal: controller.signal }),
      api.getModelMetrics({ signal: controller.signal }),
    ])
      .then(([statusRes, metricsRes]) => {
        setStatusData(statusRes);
        setMetricsData(metricsRes);
        const exps = metricsRes?.experiments || [];
        setSelectedExpId((prev) =>
          prev && exps.some((e) => e.model_id === prev)
            ? prev
            : exps[0]?.model_id || null,
        );
        setLoading(false);
      })
      .catch((err) => {
        if (err.code === 'aborted') return;
        setError(err);
        setLoading(false);
      });

    return () => controller.abort();
  }, [refreshToken, retryCount]);

  if (loading && !statusData) {
    return (
      <div className="space-y-5">
        <CardGridSkeleton count={4} />
        <div className="soc-card h-80 animate-pulse rounded-xl" />
      </div>
    );
  }

  if (error && !statusData) {
    return (
      <ErrorState
        error={error}
        title="Unable to load model status and metrics"
        onRetry={() => setRetryCount((c) => c + 1)}
      />
    );
  }

  const experiments = metricsData?.experiments || [];
  const selectedExp =
    experiments.find((e) => e.model_id === selectedExpId) || experiments[0] || null;
  const cm = selectedExp?.metrics?.confusion_matrix || null;

  // Real cross-experiment benchmark comparison: Precision, Recall, F1.
  const comparisonData = experiments.map((exp) => ({
    name: exp.model_id,
    Precision: exp.metrics?.precision ?? 0,
    Recall: exp.metrics?.recall ?? 0,
    F1: exp.metrics?.f1 ?? 0,
  }));

  // Real baseline comparison for the selected experiment.
  const baselineData = selectedExp
    ? [
        ...Object.entries(selectedExp.baselines || {}).map(([name, m]) => ({
          name:
            name === 'dummy_most_frequent'
              ? 'Dummy (Majority)'
              : name === 'logistic_regression'
                ? 'Logistic Regression'
                : name,
          Precision: m.precision ?? 0,
          Recall: m.recall ?? 0,
          F1: m.f1 ?? 0,
        })),
        {
          name: 'Random Forest',
          Precision: selectedExp.metrics?.precision ?? 0,
          Recall: selectedExp.metrics?.recall ?? 0,
          F1: selectedExp.metrics?.f1 ?? 0,
        },
      ]
    : [];

  const featureData = (selectedExp?.top_features || []).slice(0, 10).map((f) => ({
    feature: f.feature,
    importance: f.importance,
    pctLabel: `${(Number(f.importance) * 100).toFixed(1)}%`,
  }));

  return (
    <div className="animate-fade-in space-y-6">
      {/* Runtime Model Status Header Card */}
      <section className="soc-card rounded-xl p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            {(() => {
              const isExp = Boolean(
                statusData?.is_experimental || statusData?.status === 'experimental_ready',
              );
              const isProdReady = Boolean(
                statusData?.available && statusData?.production_ready === true && !isExp,
              );
              return (
                <>
                  <div
                    className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border ${
                      isProdReady
                        ? 'border-safe/40 bg-safe/12 text-safe-soft'
                        : isExp
                          ? 'border-warning/40 bg-warning/12 text-warning-soft'
                          : 'border-border-graphite bg-elevated text-neutral'
                    }`}
                  >
                    {isProdReady ? (
                      <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
                    ) : isExp ? (
                      <FlaskConical className="h-5 w-5" aria-hidden="true" />
                    ) : (
                      <Cpu className="h-5 w-5" aria-hidden="true" />
                    )}
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-base font-semibold text-crisp">
                        {isProdReady
                          ? 'Live Production Model Active'
                          : isExp
                            ? 'Experimental ML Model Active'
                            : 'No Production ML Model Deployed'}
                      </h2>
                      <span
                        className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-medium ${
                          isProdReady
                            ? 'border-safe/40 bg-safe/12 text-safe-soft'
                            : isExp
                              ? 'border-warning/40 bg-warning/12 text-warning-soft'
                              : 'border-border-graphite bg-elevated text-neutral'
                        }`}
                      >
                        {statusData?.status || 'unknown'}
                      </span>
                      <span className="rounded-full border border-border-graphite bg-input-bg px-2.5 py-0.5 font-mono text-[10px] text-crisp">
                        production_ready: {String(Boolean(statusData?.production_ready === true))}
                      </span>
                      {isExp && (
                        <span className="rounded-full border border-warning/40 bg-warning/12 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-warning-soft">
                          EXPERIMENTAL / NOT PRODUCTION-READY
                        </span>
                      )}
                      <span className="rounded-full border border-border-graphite bg-elevated px-2.5 py-0.5 font-mono text-[10px] text-slate-text">
                        benchmark_only: {String(Boolean(metricsData?.benchmark_only))}
                      </span>
                    </div>
                    <p className="mt-1.5 max-w-3xl text-xs leading-relaxed text-slate-text">
                      {statusData?.reason ||
                        'Approved production model loaded and verified via SHA-256.'}
                    </p>
                    {statusData?.model_sha256 && (
                      <p className="mt-1 font-mono text-[10px] text-muted-text">
                        SHA-256: {truncateHash(statusData.model_sha256)}
                        {statusData.model_version ? ` · version: ${statusData.model_version}` : ''}
                      </p>
                    )}
                  </div>
                </>
              );
            })()}
          </div>

          <div className="flex flex-wrap gap-3 font-mono text-[11px] text-crisp tabular-nums">
            <div className="rounded-lg border border-border-graphite bg-input-bg px-3 py-2">
              <span className="block text-[9px] text-slate-text uppercase">High Risk ≥</span>
              {statusData?.high_risk_threshold ?? '—'}
            </div>
            <div className="rounded-lg border border-border-graphite bg-input-bg px-3 py-2">
              <span className="block text-[9px] text-slate-text uppercase">Low Risk ≤</span>
              {statusData?.low_risk_threshold ?? '—'}
            </div>
            {statusData?.model_id && (
              <div className="rounded-lg border border-border-graphite bg-input-bg px-3 py-2">
                <span className="block text-[9px] text-slate-text uppercase">Model ID</span>
                {statusData.model_id}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Shortcut-bias warning */}
      {metricsData?.shortcut_bias_warning && (
        <section
          role="note"
          className="rounded-lg border border-danger/45 bg-danger/[0.08] p-4"
        >
          <div className="flex items-start gap-3">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-danger" aria-hidden="true" />
            <div>
              <h3 className="text-xs font-semibold tracking-wider text-danger-soft uppercase">
                Critical Benchmark Caveat — Not Production-Ready
              </h3>
              <p className="mt-1 text-xs leading-relaxed text-danger-text">
                {metricsData.shortcut_bias_warning}
              </p>
              <p className="mt-1.5 text-[11px] text-slate-text">{metricsData.note}</p>
            </div>
          </div>
        </section>
      )}

      {/* Unavailable state */}
      {metricsData?.status === 'unavailable' || experiments.length === 0 ? (
        <section className="soc-card rounded-lg">
          <EmptyState
            icon={FlaskConical}
            title="No benchmark metrics available"
            description="No model_metadata.json files were found in the backend experiments directory."
          />
        </section>
      ) : (
        <>
          {/* Cross-Experiment Comparison Bar Chart: Precision, Recall, F1 */}
          <section className="soc-card min-w-0 rounded-lg p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-crisp">
                  Model Experiment Comparison — Precision, Recall &amp; F1
                </h2>
                <p className="text-xs text-slate-text">
                  Read strictly from saved JSON metadata — never loaded for live inference
                </p>
              </div>
              <span className="inline-flex items-center gap-1 rounded-full border border-warning/35 bg-warning/12 px-2.5 py-0.5 text-[10px] font-medium text-warning-soft">
                <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                Benchmark Only · Not Production-Ready
              </span>
            </div>

            <div className="mt-4 min-w-0 w-full">
              <ResponsiveContainer width="100%" height={300} minWidth={0}>
                <BarChart data={comparisonData} margin={{ top: 20, right: 16, left: 0, bottom: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(232,237,243,0.08)" vertical={false} />
                  <XAxis
                    dataKey="name"
                    tick={{ fill: '#E8EDF3', fontSize: 11 }}
                    axisLine={{ stroke: '#29313B' }}
                    tickLine={false}
                  />
                  <YAxis
                    domain={[0.75, 1]}
                    tickFormatter={(v) => `${Math.round(v * 100)}%`}
                    tick={{ fill: '#A0AAB7', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<MetricTooltip />} cursor={{ fill: 'rgba(232,237,243,0.05)' }} />
                  <Legend wrapperStyle={{ fontSize: 11, color: '#E8EDF3' }} />
                  <Bar dataKey="Precision" fill="#A0AAB7" radius={[5, 5, 0, 0]} maxBarSize={44}>
                    <LabelList
                      dataKey="Precision"
                      position="top"
                      formatter={(v) => `${(Number(v) * 100).toFixed(1)}%`}
                      style={{ fill: '#A0AAB7', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' }}
                    />
                  </Bar>
                  <Bar dataKey="Recall" fill="#20D878" radius={[5, 5, 0, 0]} maxBarSize={44}>
                    <LabelList
                      dataKey="Recall"
                      position="top"
                      formatter={(v) => `${(Number(v) * 100).toFixed(1)}%`}
                      style={{ fill: '#4CE896', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' }}
                    />
                  </Bar>
                  <Bar dataKey="F1" fill="#E8EDF3" radius={[5, 5, 0, 0]} maxBarSize={44}>
                    <LabelList
                      dataKey="F1"
                      position="top"
                      formatter={(v) => `${(Number(v) * 100).toFixed(1)}%`}
                      style={{ fill: '#E8EDF3', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' }}
                    />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
            <p className="mt-1 text-[10px] text-muted-text">
              Note: Y-axis zooms to 75%–100% to make experiment differences visible; hover any bar
              for exact held-out benchmark percentages.
            </p>
          </section>

          {/* Experiment Inspector Selector */}
          <div className="flex flex-wrap gap-2" role="tablist" aria-label="Select experiment">
            {experiments.map((exp) => {
              const active = selectedExp?.model_id === exp.model_id;
              return (
                <button
                  key={exp.model_id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setSelectedExpId(exp.model_id)}
                  className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition ${
                    active
                      ? 'border-crisp/40 bg-elevated text-crisp'
                      : 'border-border-graphite bg-charcoal text-slate-text hover:border-muted-text hover:text-crisp'
                  }`}
                >
                  <FlaskConical
                    className={`h-3.5 w-3.5 ${active ? 'text-crisp' : ''}`}
                    aria-hidden="true"
                  />
                  <span className="font-mono">{exp.model_id}</span>
                  <span className="text-[10px] opacity-75">({exp.feature_count} feats)</span>
                </button>
              );
            })}
          </div>

          {selectedExp && (
            <div className="space-y-4">
              {/* Selected experiment KPI strip */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
                {[
                  { label: 'Precision', value: formatPercent(selectedExp.metrics?.precision, 2), key: false },
                  { label: 'Recall', value: formatPercent(selectedExp.metrics?.recall, 2), key: false },
                  { label: 'F1 Score', value: formatPercent(selectedExp.metrics?.f1, 2), key: true },
                  { label: 'ROC-AUC', value: formatPercent(selectedExp.metrics?.roc_auc, 2), key: false },
                  { label: 'PR-AUC', value: formatPercent(selectedExp.metrics?.pr_auc, 2), key: false },
                  {
                    label: 'False Positive Rate',
                    value: formatPercent(selectedExp.metrics?.false_positive_rate, 2),
                    key: false,
                  },
                ].map((kpi) => (
                  <div key={kpi.label} className="soc-card rounded-lg p-4">
                    <p className="text-[10px] font-semibold tracking-wider text-slate-text uppercase">
                      {kpi.label}
                    </p>
                    <p
                      className={`mt-1.5 font-mono text-xl font-semibold tabular-nums ${
                        kpi.key ? 'text-crisp' : 'text-crisp'
                      }`}
                    >
                      {kpi.value}
                    </p>
                    <p className="mt-0.5 text-[10px] text-warning-soft/85">benchmark only</p>
                  </div>
                ))}
              </div>

              {/* Confusion Matrix Heatmap + Baseline Comparison */}
              <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
                {/* Confusion Matrix 2x2 Heatmap */}
                <section className="soc-card min-w-0 rounded-lg p-5 xl:col-span-6">
                  <h3 className="text-sm font-semibold text-crisp">
                    Confusion Matrix Heatmap (2×2)
                  </h3>
                  <p className="text-xs text-slate-text">
                    Held-out test partition ({selectedExp.model_id}) — intensity scales by cell count
                  </p>

                  {cm ? (
                    <ConfusionHeatmap cm={cm} modelId={selectedExp.model_id} />
                  ) : (
                    <p className="mt-4 text-xs text-slate-text">No confusion matrix recorded.</p>
                  )}

                  {selectedExp.dropped_features?.length > 0 && (
                    <p className="mt-3 text-[11px] text-slate-text">
                      Dropped features:{' '}
                      <code className="font-mono text-crisp">
                        {selectedExp.dropped_features.join(', ')}
                      </code>
                    </p>
                  )}
                </section>

                {/* Baseline comparison */}
                <section className="soc-card min-w-0 rounded-lg p-5 xl:col-span-6">
                  <h3 className="text-sm font-semibold text-crisp">
                    Baseline Comparison ({selectedExp.model_id})
                  </h3>
                  <p className="text-xs text-slate-text">
                    Random Forest vs Dummy &amp; Logistic Regression baselines
                  </p>
                  <div className="mt-4 min-w-0 w-full">
                    <ResponsiveContainer width="100%" height={260} minWidth={0}>
                      <BarChart data={baselineData} margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(232,237,243,0.08)" vertical={false} />
                        <XAxis
                          dataKey="name"
                          tick={{ fill: '#E8EDF3', fontSize: 11 }}
                          axisLine={{ stroke: '#29313B' }}
                          tickLine={false}
                        />
                        <YAxis
                          domain={[0, 1]}
                          tickFormatter={(v) => `${Math.round(v * 100)}%`}
                          tick={{ fill: '#A0AAB7', fontSize: 11 }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <Tooltip content={<MetricTooltip />} cursor={{ fill: 'rgba(232,237,243,0.05)' }} />
                        <Legend wrapperStyle={{ fontSize: 11, color: '#E8EDF3' }} />
                        <Bar dataKey="Precision" fill="#A0AAB7" radius={[4, 4, 0, 0]} maxBarSize={36} />
                        <Bar dataKey="Recall" fill="#20D878" radius={[4, 4, 0, 0]} maxBarSize={36} />
                        <Bar dataKey="F1" fill="#E8EDF3" radius={[4, 4, 0, 0]} maxBarSize={36} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </section>
              </div>

              {/* Top 10 Feature Importance Horizontal Bar Chart + Metadata */}
              <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
                <section className="soc-card min-w-0 rounded-lg p-5 xl:col-span-7">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-crisp">
                        Top 10 Feature Importances
                      </h3>
                      <p className="text-xs text-slate-text">
                        Global Random Forest split importance during training (not per-URL explanations)
                      </p>
                    </div>
                    <span className="rounded border border-border-graphite bg-elevated px-2 py-0.5 font-mono text-[10px] text-crisp">
                      #1 highlighted
                    </span>
                  </div>

                  {featureData.length === 0 ? (
                    <EmptyState
                      title="No feature importance data"
                      description="This experiment metadata did not include global feature importances."
                    />
                  ) : (
                    <div className="mt-4 min-w-0 w-full">
                      <ResponsiveContainer width="100%" height={340} minWidth={0}>
                        <BarChart
                          data={featureData}
                          layout="vertical"
                          margin={{ top: 4, right: 48, bottom: 4, left: 10 }}
                        >
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(232,237,243,0.08)" horizontal={false} />
                          <XAxis
                            type="number"
                            tickFormatter={(v) => `${Math.round(v * 100)}%`}
                            tick={{ fill: '#A0AAB7', fontSize: 11 }}
                            axisLine={{ stroke: '#29313B' }}
                            tickLine={false}
                          />
                          <YAxis
                            type="category"
                            dataKey="feature"
                            width={165}
                            tick={{ fill: '#E8EDF3', fontSize: 11 }}
                            axisLine={false}
                            tickLine={false}
                          />
                          <Tooltip content={<ImportanceTooltip />} cursor={{ fill: 'rgba(232,237,243,0.05)' }} />
                          <Bar dataKey="importance" radius={[0, 5, 5, 0]} maxBarSize={22}>
                            {featureData.map((entry, idx) => (
                              <Cell
                                key={entry.feature}
                                fill={idx === 0 ? '#E8EDF3' : '#A0AAB7'}
                              />
                            ))}
                            <LabelList
                              dataKey="pctLabel"
                              position="right"
                              style={{
                                fill: '#E8EDF3',
                                fontSize: 10,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                            />
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </section>

                <section className="soc-card min-w-0 rounded-lg p-5 xl:col-span-5">
                  <h3 className="text-sm font-semibold text-crisp">Artifact Metadata</h3>
                  <p className="text-xs text-slate-text">Recorded provenance and hyperparameters</p>
                  <dl className="mt-4 space-y-2.5 text-xs">
                    <div className="flex justify-between gap-3 border-b border-border-graphite pb-2">
                      <dt className="text-slate-text">Model Type</dt>
                      <dd className="font-mono text-crisp">{selectedExp.model_type || '—'}</dd>
                    </div>
                    <div className="flex justify-between gap-3 border-b border-border-graphite pb-2">
                      <dt className="text-slate-text">Trained At</dt>
                      <dd className="font-mono text-crisp">{selectedExp.trained_at || '—'}</dd>
                    </div>
                    <div className="flex justify-between gap-3 border-b border-border-graphite pb-2">
                      <dt className="text-slate-text">Artifact SHA-256</dt>
                      <dd className="font-mono text-crisp">
                        {truncateHash(selectedExp.model_sha256)}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-3 border-b border-border-graphite pb-2">
                      <dt className="text-slate-text">Target F1 (≥ 0.92)</dt>
                      <dd className="font-mono text-crisp">
                        {selectedExp.target_evaluation?.status || '—'} (
                        {formatPercent(selectedExp.target_evaluation?.observed_test_f1, 2)})
                      </dd>
                    </div>
                    <div className="flex justify-between gap-3 border-b border-border-graphite pb-2">
                      <dt className="text-slate-text">Train / Test Split</dt>
                      <dd className="font-mono text-crisp tabular-nums">
                        {formatNumber(selectedExp.class_imbalance?.train?.total)} /{' '}
                        {formatNumber(selectedExp.class_imbalance?.test?.total)}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-3 border-b border-border-graphite pb-2">
                      <dt className="text-slate-text">Trees / Class Weight</dt>
                      <dd className="font-mono text-crisp">
                        {selectedExp.hyperparameters?.n_estimators ?? '—'} ·{' '}
                        {selectedExp.hyperparameters?.class_weight ?? 'none'}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-3">
                      <dt className="text-slate-text">Production Ready</dt>
                      <dd className="font-mono font-semibold text-danger-soft">
                        {String(selectedExp.production_ready)}
                      </dd>
                    </div>
                  </dl>
                </section>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
