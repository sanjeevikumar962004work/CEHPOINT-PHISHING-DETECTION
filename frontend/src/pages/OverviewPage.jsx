import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ArrowUpRight,
  Database,
  HelpCircle,
  MessageSquareWarning,
  ShieldCheck,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api/client.js';
import { MetricCard } from '../components/MetricCard.jsx';
import { CardGridSkeleton, EmptyState, ErrorState } from '../components/StateViews.jsx';
import { DecisionSourcePill, VerdictBadge } from '../components/VerdictBadge.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import {
  CLIENT_SOURCE_META,
  DECISION_SOURCE_META,
  VERDICT_META,
  formatClientSource,
  formatDecisionSource,
  formatNumber,
  formatPercent,
  formatRelativeTime,
  truncateMiddle,
} from '../utils/format.js';

const FEEDBACK_CHART_META = [
  { key: 'pending', label: 'Pending', color: '#F5C84C' },
  { key: 'reviewed', label: 'Reviewed', color: '#A0AAB7' },
  { key: 'confirmed_false_positive', label: 'Confirmed FP', color: '#20D878' },
  { key: 'dismissed', label: 'Dismissed', color: '#737E8C' },
];

function CountTooltip({ active, payload, label, unit = 'scan' }) {
  if (!active || !payload?.length) return null;
  const entry = payload[0];
  const value = Number(entry.value ?? 0);
  return (
    <div className="rounded-lg border border-border-graphite bg-card px-3 py-2 text-xs shadow-xl">
      <p className="font-medium text-crisp">{label || entry.name}</p>
      <p className="mt-0.5 font-mono text-slate-text tabular-nums">
        {formatNumber(value)} {unit}
        {value === 1 ? '' : 's'}
      </p>
    </div>
  );
}

function TimelineTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-border-graphite bg-card px-3 py-2 text-xs shadow-xl">
      <p className="font-mono text-[11px] text-slate-text">{label}</p>
      <div className="mt-1 space-y-0.5 font-mono tabular-nums">
        {payload.map((item) => (
          <p key={item.dataKey} style={{ color: item.color }}>
            {item.name}: {formatNumber(item.value)}
          </p>
        ))}
      </div>
    </div>
  );
}

/**
 * Bucket real timestamped scan history records into chronological series.
 * Returns { points, granularityLabel } without fabricating empty or sample points.
 */
function buildScanTimeline(records) {
  const valid = (records || [])
    .map((item) => ({
      ts: new Date(item.created_at).getTime(),
      verdict: item.verdict,
    }))
    .filter((item) => Number.isFinite(item.ts))
    .sort((a, b) => a.ts - b.ts);

  if (valid.length === 0) {
    return { points: [], granularityLabel: null };
  }

  const spanMs = valid[valid.length - 1].ts - valid[0].ts;
  const twoHoursMs = 2 * 60 * 60 * 1000;
  const twoDaysMs = 48 * 60 * 60 * 1000;

  let mode = 'day';
  let granularityLabel = 'Daily buckets';
  if (spanMs <= twoHoursMs) {
    mode = 'minute';
    granularityLabel = 'Per-minute buckets';
  } else if (spanMs <= twoDaysMs) {
    mode = 'hour';
    granularityLabel = 'Hourly buckets';
  }

  const buckets = new Map();
  valid.forEach((item) => {
    const d = new Date(item.ts);
    let key;
    let label;
    if (mode === 'minute') {
      const bucketDate = new Date(d);
      bucketDate.setSeconds(0, 0);
      key = bucketDate.getTime();
      label = bucketDate.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
    } else if (mode === 'hour') {
      const bucketDate = new Date(d);
      bucketDate.setMinutes(0, 0, 0);
      key = bucketDate.getTime();
      label = bucketDate.toLocaleString(undefined, {
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
      });
    } else {
      const bucketDate = new Date(d);
      bucketDate.setHours(0, 0, 0, 0);
      key = bucketDate.getTime();
      label = bucketDate.toLocaleDateString(undefined, { month: 'short', day: '2-digit' });
    }

    const existing = buckets.get(key) || { key, label, total: 0, high_risk: 0 };
    existing.total += 1;
    if (item.verdict === 'high_risk') existing.high_risk += 1;
    buckets.set(key, existing);
  });

  const points = Array.from(buckets.values()).sort((a, b) => a.key - b.key);
  return { points, granularityLabel };
}

export function RecentActivityTable({ recent, onInspectScan }) {
  if (recent.length === 0) {
    return (
      <EmptyState
        title="No recent scans"
        description="Your SQLite scan audit log is currently empty."
      />
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[680px] text-left text-xs">
        <thead className="border-b border-border-graphite bg-charcoal text-[10px] font-semibold tracking-wider text-slate-text uppercase">
          <tr>
            <th className="px-5 py-3">Normalized URL</th>
            <th className="px-4 py-3">Domain</th>
            <th className="px-4 py-3">Verdict</th>
            <th className="px-4 py-3">Decision Source</th>
            <th className="px-4 py-3">Client</th>
            <th className="px-4 py-3">Cache</th>
            <th className="px-5 py-3 text-right">Time</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border-graphite/70">
          {recent.map((row) => (
            <tr
              key={row.scan_id}
              onClick={() => onInspectScan(row.scan_id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onInspectScan(row.scan_id);
                }
              }}
              tabIndex={0}
              role="button"
              aria-label={`Inspect scan for ${row.normalized_url}`}
              className="cursor-pointer transition hover:bg-elevated/60 focus-visible:bg-elevated"
            >
              <td className="px-5 py-3 font-mono text-crisp" title={row.normalized_url}>
                {truncateMiddle(row.normalized_url, 52)}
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
              <td className="px-4 py-3 font-mono text-[11px] text-muted-text">
                {row.cached ? (
                  <span className="text-crisp">HIT</span>
                ) : (
                  <span>MISS</span>
                )}
              </td>
              <td className="px-5 py-3 text-right font-mono text-[11px] text-slate-text whitespace-nowrap tabular-nums">
                {formatRelativeTime(row.created_at)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function OverviewPage({
  refreshToken,
  onNavigate,
  onInspectScan,
  onPendingCountChange,
}) {
  const { apiKey, authRevision, promptForAuth } = useAuth();
  const [stats, setStats] = useState(null);
  const [historyItems, setHistoryItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [retryCount, setRetryCount] = useState(0);

  useEffect(() => {
    setStats(null);
    setHistoryItems([]);
  }, [authRevision]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);

    Promise.all([
      api.getStats(apiKey, { recentLimit: 10, signal: controller.signal }),
      api.getHistory(apiKey, { limit: 200, offset: 0, signal: controller.signal }),
    ])
      .then(([statsData, historyData]) => {
        setStats(statsData);
        setHistoryItems(Array.isArray(historyData?.items) ? historyData.items : []);
        setLoading(false);
        if (onPendingCountChange) {
          onPendingCountChange(statsData?.feedback?.pending ?? 0);
        }
      })
      .catch((err) => {
        if (err.code === 'aborted') return;
        setError(err);
        setLoading(false);
      });

    return () => controller.abort();
  }, [apiKey, authRevision, refreshToken, retryCount, onPendingCountChange]);

  const { points: timelinePoints, granularityLabel } = useMemo(
    () => buildScanTimeline(historyItems),
    [historyItems],
  );

  if (loading && !stats) {
    return (
      <div className="space-y-6">
        <CardGridSkeleton count={6} />
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <div className="soc-card h-80 animate-pulse rounded-xl" />
          <div className="soc-card h-80 animate-pulse rounded-xl" />
        </div>
      </div>
    );
  }

  if (error && !stats) {
    return (
      <ErrorState
        error={error}
        title="Unable to load dashboard telemetry"
        onRetry={() => setRetryCount((c) => c + 1)}
        onOpenAuth={() => promptForAuth(error.message)}
      />
    );
  }

  const totalScans = stats?.total_scans ?? 0;
  const highRisk = stats?.by_verdict?.high_risk ?? 0;
  const uncertain = stats?.by_verdict?.uncertain ?? 0;
  const lowRisk = stats?.by_verdict?.low_risk ?? 0;
  const cacheHits = stats?.cache_stats?.hits ?? 0;
  const cacheMisses = stats?.cache_stats?.misses ?? 0;
  const hitRate = stats?.cache_stats?.hit_rate ?? null;
  const pendingFeedback = stats?.feedback?.pending ?? 0;
  const totalFeedback = stats?.feedback?.total ?? 0;
  const recent = Array.isArray(stats?.recent_activity) ? stats.recent_activity : [];

  const verdictData = Object.entries(stats?.by_verdict || {})
    .filter(([, count]) => count > 0)
    .map(([key, count]) => ({
      key,
      name: VERDICT_META[key]?.label || key,
      value: count,
      color: VERDICT_META[key]?.color || '#8993A1',
    }));

  const decisionData = Object.entries(stats?.by_decision_source || {})
    .map(([key, count]) => ({
      key,
      name: formatDecisionSource(key),
      value: count,
      color: DECISION_SOURCE_META[key]?.color || '#A0AAB7',
    }))
    .sort((a, b) => b.value - a.value);

  const clientData = Object.entries(stats?.by_client_source || {})
    .filter(([, count]) => count > 0)
    .map(([key, count]) => ({
      key,
      name: formatClientSource(key),
      value: count,
      color: CLIENT_SOURCE_META[key]?.color || '#737E8C',
    }))
    .sort((a, b) => b.value - a.value);

  const feedbackByStatus = stats?.feedback?.by_status || {};
  const feedbackChartData = FEEDBACK_CHART_META.map((item) => ({
    key: item.key,
    name: item.label,
    value: Number(feedbackByStatus[item.key] ?? 0),
    color: item.color,
  }));

  return (
    <div className="animate-fade-in space-y-6">
      {error && (
        <ErrorState
          error={error}
          title="Telemetry refresh failed"
          onRetry={() => setRetryCount((c) => c + 1)}
          onOpenAuth={() => promptForAuth(error.message)}
        />
      )}

      {/* KPI Row */}
      <section
        aria-label="Key telemetry metrics"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3"
      >
        <MetricCard
          label="Total Scans"
          value={formatNumber(totalScans)}
          sublabel={
            totalScans === 0
              ? 'No scans recorded yet'
              : `${formatNumber(cacheMisses)} fresh · ${formatNumber(cacheHits)} cached`
          }
          icon={Activity}
          accent="primary"
        />
        <MetricCard
          label="High Risk"
          value={formatNumber(highRisk)}
          sublabel={
            totalScans > 0
              ? `${formatPercent(highRisk / totalScans)} of recorded scans`
              : 'Blocklist, intel, or high-risk ML'
          }
          icon={AlertOctagon}
          accent="danger"
        />
        <MetricCard
          label="Uncertain"
          value={formatNumber(uncertain)}
          sublabel={
            totalScans > 0
              ? `${formatPercent(uncertain / totalScans)} treated cautiously`
              : 'Policy fallback or mid-band'
          }
          icon={HelpCircle}
          accent="warning"
        />
        <MetricCard
          label="Low Risk"
          value={formatNumber(lowRisk)}
          sublabel={
            totalScans > 0
              ? `${formatPercent(lowRisk / totalScans)} — not proof of safety`
              : 'No proof of safety implied'
          }
          icon={ShieldCheck}
          accent="success"
        />
        <MetricCard
          label="Cache Hit Rate"
          value={hitRate !== null ? formatPercent(hitRate, 1) : '—'}
          sublabel={`${formatNumber(cacheHits)} hits / ${formatNumber(cacheMisses)} misses`}
          icon={Database}
          accent="neutral"
        />
        <MetricCard
          label="Pending Feedback"
          value={formatNumber(pendingFeedback)}
          sublabel={`${formatNumber(totalFeedback)} total report${totalFeedback === 1 ? '' : 's'} submitted`}
          icon={MessageSquareWarning}
          accent={pendingFeedback > 0 ? 'warning' : 'neutral'}
          badge={
            pendingFeedback > 0 ? (
              <button
                type="button"
                onClick={() => onNavigate('feedback')}
                className="inline-flex items-center gap-1 font-medium text-warning-soft hover:text-crisp"
              >
                Triage
                <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
              </button>
            ) : null
          }
        />
      </section>

      {/* Row 1: Scan Activity Line Chart (full width) */}
      <section className="soc-card min-w-0 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-crisp">Scan Activity Over Time</h2>
            <p className="text-xs text-slate-text">
              Chronological scan volume from stored timestamps
              {granularityLabel ? ` (${granularityLabel})` : ''}
              {totalScans > 200 ? ' — latest 200 scans shown' : ''}
            </p>
          </div>
          <span className="rounded border border-border-graphite bg-input-bg px-2 py-0.5 font-mono text-[10px] text-slate-text">
            GET /api/v1/history
          </span>
        </div>

        {timelinePoints.length === 0 ? (
          <EmptyState
            title="No timestamped scan activity yet"
            description="Run scans via the URL Scanner or API to plot real scan volume over time. No placeholder series are generated."
            action={
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="rounded-lg bg-crisp px-3.5 py-1.5 text-xs font-semibold text-obsidian transition hover:bg-white"
              >
                Open URL Scanner
              </button>
            }
          />
        ) : (
          <div className="mt-4 min-w-0 w-full">
            <ResponsiveContainer width="100%" height={260} minWidth={0}>
              <LineChart data={timelinePoints} margin={{ top: 10, right: 20, bottom: 8, left: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(232,237,243,0.08)" vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: '#A0AAB7', fontSize: 11 }}
                  axisLine={{ stroke: '#29313B' }}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: '#A0AAB7', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<TimelineTooltip />} />
                <Legend wrapperStyle={{ fontSize: 11, color: '#E8EDF3' }} />
                <Line
                  type="monotone"
                  dataKey="total"
                  name="Total Scans"
                  stroke="#A0AAB7"
                  strokeWidth={2.5}
                  dot={{ r: 4, fill: '#A0AAB7', stroke: '#080A0D', strokeWidth: 1.5 }}
                  activeDot={{ r: 6, fill: '#E8EDF3', stroke: '#080A0D', strokeWidth: 2 }}
                />
                <Line
                  type="monotone"
                  dataKey="high_risk"
                  name="High Risk"
                  stroke="#FF343F"
                  strokeWidth={2}
                  dot={{ r: 3.5, fill: '#FF343F', stroke: '#080A0D', strokeWidth: 1.5 }}
                  activeDot={{ r: 5.5, fill: '#FF343F', stroke: '#080A0D', strokeWidth: 2 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        )}
      </section>

      {/* Row 2: Verdict Distribution Donut + Detection Sources Bar Chart */}
      <section className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Verdict Distribution Donut */}
        <div className="soc-card min-w-0 rounded-lg p-5 xl:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-crisp">Verdict Distribution</h2>
              <p className="text-xs text-slate-text">
                Low Risk, Uncertain, and High Risk counts (Low Risk ≠ verified safe)
              </p>
            </div>
            <span className="shrink-0 rounded border border-border-graphite bg-input-bg px-2 py-0.5 font-mono text-[10px] text-crisp">
              {formatNumber(totalScans)} total
            </span>
          </div>

          {verdictData.length === 0 ? (
            <EmptyState
              title="No verdicts recorded"
              description="Run a scan from the URL Scanner or submit traffic through POST /api/v1/scan to populate real verdict counts."
            />
          ) : (
            <div className="mt-4 flex flex-col items-center gap-4 sm:flex-row">
              <div className="relative h-[220px] w-[220px] shrink-0">
                <ResponsiveContainer width="100%" height={220} minWidth={0}>
                  <PieChart>
                    <Pie
                      data={verdictData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={58}
                      outerRadius={86}
                      paddingAngle={verdictData.length > 1 ? 3 : 0}
                      stroke="#15191F"
                      strokeWidth={2}
                    >
                      {verdictData.map((entry) => (
                        <Cell key={entry.key} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip content={<CountTooltip />} />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="font-mono text-2xl font-semibold text-crisp tabular-nums">
                    {formatNumber(totalScans)}
                  </span>
                  <span className="text-[10px] tracking-wider text-slate-text uppercase">Scans</span>
                </div>
              </div>

              <div className="w-full min-w-0 space-y-2.5">
                {verdictData.map((item) => (
                  <div
                    key={item.key}
                    className="flex items-center justify-between gap-3 rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className="h-2.5 w-2.5 shrink-0 rounded-full"
                        style={{ backgroundColor: item.color }}
                        aria-hidden="true"
                      />
                      <span className="truncate text-crisp">{item.name}</span>
                    </div>
                    <div className="shrink-0 font-mono tabular-nums">
                      <span className="font-semibold text-crisp">{formatNumber(item.value)}</span>
                      <span className="ml-2 text-slate-text">
                        {formatPercent(item.value / totalScans)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Detection Sources Bar Chart */}
        <div className="soc-card min-w-0 rounded-lg p-5 xl:col-span-7">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-crisp">Detection Sources</h2>
              <p className="text-xs text-slate-text">
                Which defense layer issued each verdict (overrides, threat intel, ML, fallback)
              </p>
            </div>
          </div>

          {decisionData.length === 0 ? (
            <EmptyState
              title="No decision telemetry yet"
              description="Once scans are stored in SQLite, this chart reflects the exact count per decision layer."
            />
          ) : (
            <div className="mt-4 min-w-0 w-full">
              <ResponsiveContainer width="100%" height={250} minWidth={0}>
                <BarChart
                  data={decisionData}
                  layout="vertical"
                  margin={{ top: 4, right: 24, bottom: 4, left: 10 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(232,237,243,0.08)" horizontal={false} />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    tick={{ fill: '#A0AAB7', fontSize: 11 }}
                    axisLine={{ stroke: '#29313B' }}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={136}
                    tick={{ fill: '#E8EDF3', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<CountTooltip />} cursor={{ fill: 'rgba(232,237,243,0.05)' }} />
                  <Bar dataKey="value" name="Scans" radius={[0, 6, 6, 0]} maxBarSize={28}>
                    {decisionData.map((entry) => (
                      <Cell key={entry.key} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </section>

      {/* Row 3: Client Source Distribution Donut + Feedback Status Bar Chart */}
      <section className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Client Source Distribution Donut */}
        <div className="soc-card min-w-0 rounded-lg p-5 xl:col-span-6">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-crisp">Client Source Distribution</h2>
              <p className="text-xs text-slate-text">
                Origin breakdown across API, browser extension, and admin console
              </p>
            </div>
          </div>

          {clientData.length === 0 ? (
            <EmptyState
              title="No client telemetry yet"
              description="Submit scans through the dashboard, API, or extension to view origin distribution."
            />
          ) : (
            <div className="mt-4 flex flex-col items-center gap-4 sm:flex-row">
              <div className="relative h-[220px] w-[220px] shrink-0">
                <ResponsiveContainer width="100%" height={220} minWidth={0}>
                  <PieChart>
                    <Pie
                      data={clientData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={56}
                      outerRadius={84}
                      paddingAngle={clientData.length > 1 ? 3 : 0}
                      stroke="#15191F"
                      strokeWidth={2}
                    >
                      {clientData.map((entry) => (
                        <Cell key={entry.key} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip content={<CountTooltip />} />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="font-mono text-2xl font-semibold text-crisp tabular-nums">
                    {formatNumber(clientData.length)}
                  </span>
                  <span className="text-[10px] tracking-wider text-slate-text uppercase">
                    Source{clientData.length === 1 ? '' : 's'}
                  </span>
                </div>
              </div>

              <div className="w-full min-w-0 space-y-2.5">
                {clientData.map((item) => (
                  <div
                    key={item.key}
                    className="flex items-center justify-between gap-3 rounded-lg border border-border-graphite bg-input-bg px-3 py-2 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className="h-2.5 w-2.5 shrink-0 rounded-full"
                        style={{ backgroundColor: item.color }}
                        aria-hidden="true"
                      />
                      <span className="truncate text-crisp">{item.name}</span>
                    </div>
                    <div className="shrink-0 font-mono tabular-nums">
                      <span className="font-semibold text-crisp">{formatNumber(item.value)}</span>
                      <span className="ml-2 text-slate-text">
                        {formatPercent(item.value / Math.max(1, totalScans))}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Feedback Status Bar Chart */}
        <div className="soc-card min-w-0 rounded-lg p-5 xl:col-span-6">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-crisp">Feedback Status Breakdown</h2>
              <p className="text-xs text-slate-text">
                False-positive triage reports by review state ({formatNumber(totalFeedback)} total)
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('feedback')}
              className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-border-graphite bg-elevated px-2.5 py-1 text-[11px] font-medium text-crisp transition hover:border-muted-text"
            >
              Queue
              <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
            </button>
          </div>

          {totalFeedback === 0 ? (
            <EmptyState
              icon={MessageSquareWarning}
              title="No feedback reports submitted"
              description="User and extension false-positive reports from POST /api/v1/feedback will chart here automatically."
            />
          ) : (
            <div className="mt-4 min-w-0 w-full">
              <ResponsiveContainer width="100%" height={220} minWidth={0}>
                <BarChart data={feedbackChartData} margin={{ top: 8, right: 16, bottom: 8, left: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(232,237,243,0.08)" vertical={false} />
                  <XAxis
                    dataKey="name"
                    tick={{ fill: '#E8EDF3', fontSize: 11 }}
                    axisLine={{ stroke: '#29313B' }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#A0AAB7', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    content={<CountTooltip unit="report" />}
                    cursor={{ fill: 'rgba(232,237,243,0.05)' }}
                  />
                  <Bar dataKey="value" name="Reports" radius={[6, 6, 0, 0]} maxBarSize={48}>
                    {feedbackChartData.map((entry) => (
                      <Cell key={entry.key} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </section>

      {/* Recent Scan Activity Table */}
      <section className="soc-card overflow-hidden rounded-lg">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-graphite px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-crisp">Recent Scan Activity</h2>
            <p className="text-xs text-slate-text">
              Select any row to inspect stored evidence and metadata
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="inline-flex items-center gap-1 rounded-lg border border-border-graphite bg-elevated px-3 py-1.5 text-xs font-medium text-crisp transition hover:border-muted-text"
          >
            View Full History
            <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        <RecentActivityTable recent={recent} onInspectScan={onInspectScan} />
      </section>
    </div>
  );
}
