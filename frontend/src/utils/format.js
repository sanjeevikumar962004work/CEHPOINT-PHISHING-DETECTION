/** Formatting helpers and semantic metadata dictionaries (no fake data). */

export const VERDICT_META = {
  high_risk: {
    label: 'High Risk',
    short: 'High',
    color: '#FF343F',
    badgeClass: 'bg-danger/12 text-danger-soft border-danger/45',
    dotClass: 'bg-danger',
  },
  uncertain: {
    label: 'Uncertain',
    short: 'Uncertain',
    color: '#F5C84C',
    badgeClass: 'bg-warning/12 text-warning-soft border-warning/40',
    dotClass: 'bg-warning',
  },
  low_risk: {
    label: 'Low Risk',
    short: 'Low',
    color: '#20D878',
    badgeClass: 'bg-safe/12 text-safe-soft border-safe/40',
    dotClass: 'bg-safe',
  },
};

export const DISPLAY_VERDICT_META = {
  'HIGH RISK': {
    label: 'HIGH RISK',
    barClass: 'bg-danger',
    textClass: 'text-danger-soft',
    badgeClass: 'bg-danger/12 text-danger-soft border-danger/45',
    dotClass: 'bg-danger',
  },
  MODERATE: {
    label: 'MODERATE',
    barClass: 'bg-warning',
    textClass: 'text-warning-soft',
    badgeClass: 'bg-warning/12 text-warning-soft border-warning/40',
    dotClass: 'bg-warning',
  },
  'LOW RISK': {
    label: 'LOW RISK',
    barClass: 'bg-safe',
    textClass: 'text-safe-soft',
    badgeClass: 'bg-safe/12 text-safe-soft border-safe/40',
    dotClass: 'bg-safe',
  },
  UNVERIFIED: {
    label: 'UNVERIFIED',
    barClass: 'bg-neutral',
    textClass: 'text-neutral',
    badgeClass: 'bg-elevated text-neutral border-border-graphite',
    dotClass: 'bg-neutral',
  },
};

export const VERDICT_SOURCE_CATEGORY_META = {
  ml: {
    label: 'Source: ML Model',
    badgeClass: 'border-border-graphite bg-elevated text-crisp',
  },
  security_rules: {
    label: 'Source: Security Rules',
    badgeClass: 'border-warning/40 bg-warning/10 text-warning-soft',
  },
  ml_and_rules: {
    label: 'Source: ML + Security Rules',
    badgeClass: 'border-warning/40 bg-warning/10 text-warning-soft',
  },
  unavailable: {
    label: 'Source: Unavailable',
    badgeClass: 'border-border-graphite bg-elevated text-neutral',
  },
};

export function formatProbabilityPercent(percentValue) {
  if (typeof percentValue !== 'number' || !Number.isFinite(percentValue)) return 'N/A';
  if (percentValue < 0 || percentValue > 100) return 'N/A';
  return `${percentValue.toFixed(1)}%`;
}

export const DECISION_SOURCE_META = {
  blocklist_override: { label: 'Blocklist Override', color: '#FF343F' },
  allowlist_override: { label: 'Allowlist Override', color: '#20D878' },
  threat_intelligence: { label: 'Threat Intel', color: '#FF343F' },
  ml_model: { label: 'ML Model', color: '#A0AAB7' },
  ml_plus_reputation: { label: 'ML + Reputation', color: '#E8EDF3' },
  policy_fallback: { label: 'Policy Fallback', color: '#F5C84C' },
};

export const CLIENT_SOURCE_META = {
  api: { label: 'Direct API', color: '#737E8C' },
  extension: { label: 'Browser Extension', color: '#A0AAB7' },
  admin_console: { label: 'Admin Console', color: '#E8EDF3' },
};

export const FEEDBACK_STATUS_META = {
  pending: {
    label: 'Pending',
    badgeClass: 'bg-warning/12 text-warning-soft border-warning/40',
  },
  reviewed: {
    label: 'Reviewed',
    badgeClass: 'bg-elevated text-crisp border-border-graphite',
  },
  confirmed_false_positive: {
    label: 'Confirmed FP',
    badgeClass: 'bg-safe/12 text-safe-soft border-safe/40',
  },
  dismissed: {
    label: 'Dismissed',
    badgeClass: 'bg-elevated text-muted-text border-border-graphite',
  },
};

export const FEEDBACK_REASON_LABELS = {
  legitimate_site_flagged: 'Legitimate site flagged',
  safe_documentation_or_app: 'Safe documentation or app',
  wrong_explanation: 'Inaccurate explanation',
  other: 'Other',
};

export const REPUTATION_STATUS_META = {
  clean: {
    label: 'Clean',
    badgeClass: 'bg-safe/12 text-safe-soft border-safe/40',
  },
  malicious: {
    label: 'Malicious',
    badgeClass: 'bg-danger/12 text-danger-soft border-danger/45',
  },
  not_configured: {
    label: 'Not Configured',
    badgeClass: 'bg-elevated text-neutral border-border-graphite',
  },
  unavailable: {
    label: 'Unavailable',
    badgeClass: 'bg-warning/12 text-warning-soft border-warning/40',
  },
  timeout: {
    label: 'Timeout',
    badgeClass: 'bg-warning/12 text-warning-soft border-warning/40',
  },
};

export function formatDecisionSource(source) {
  return DECISION_SOURCE_META[source]?.label || source || 'Unknown';
}

export function formatClientSource(source) {
  return CLIENT_SOURCE_META[source]?.label || source || 'Unknown';
}

export function formatDateTime(isoString) {
  if (!isoString) return '—';
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) return isoString;
  return parsed.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatRelativeTime(isoString) {
  if (!isoString) return '—';
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) return isoString;
  const diffSec = Math.round((Date.now() - parsed.getTime()) / 1000);
  if (Math.abs(diffSec) < 5) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatPercent(value, digits = 1) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) {
    return '—';
  }
  return `${(Number(value) * 100).toFixed(digits)}%`;
}

export function formatNumber(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) {
    return '—';
  }
  return Number(value).toLocaleString();
}

export function truncateMiddle(text, maxLen = 48) {
  if (!text) return '—';
  const str = String(text);
  if (str.length <= maxLen) return str;
  const head = Math.ceil((maxLen - 1) * 0.65);
  const tail = maxLen - 1 - head;
  return `${str.slice(0, head)}…${str.slice(str.length - tail)}`;
}

export function truncateHash(hash) {
  if (!hash) return '—';
  if (hash.length <= 18) return hash;
  return `${hash.slice(0, 10)}…${hash.slice(-8)}`;
}
