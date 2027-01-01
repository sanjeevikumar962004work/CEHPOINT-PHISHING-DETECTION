/**
 * CEHPOINT MV3 warning / caution / unverified interstitial page controller.
 *
 * Security guarantees:
 * - Renders 100% of dynamic backend text via `textContent` and safe DOM APIs.
 * - Never permits bypass on verified_threat_intel or blocklist_override.
 * - Never claims low_risk means safe or that an unavailable model verified a URL.
 * - Never labels uncertain or low_risk verdicts as false positives.
 * - Prevents duplicate feedback submissions.
 */

import { BYPASS_FORBIDDEN_CODES } from './shared/navigation.js';

const DECISION_LABELS = Object.freeze({
  threat_intelligence: 'Verified Threat Intelligence',
  blocklist_override: 'Administrative Blocklist Rule',
  allowlist_override: 'Administrative Allowlist Rule (Not ML)',
  ml_model: 'ML Lexical Model',
  ml_plus_reputation: 'ML Model + Reputation Check',
  policy_fallback: 'Policy Fallback',
});

const EVIDENCE_CATEGORY_LABELS = Object.freeze({
  override: 'Administrative List',
  threat_intel: 'Threat Intelligence',
  lexical_feature: 'URL Signal',
  model_caveat: 'Model Status',
  ml_explanation: 'ML Risk Factor',
});

const EVIDENCE_CODE_LABELS = Object.freeze({
  reputation_not_configured: 'Threat Intel Not Configured',
  reputation_unavailable: 'Threat Intel Unavailable',
  reputation_timeout: 'Threat Intel Timed Out',
  reputation_clean: 'Threat Intel Clean',
  reputation_malicious: 'Threat Intel Match',
  reputation_note: 'Threat Intel Note',
  threat_intel_malicious: 'Verified Malicious Threat Intel',
  threat_intel_clean: 'Threat Intel Clean Match',
  blocklist_match: 'Blocklist Match',
  blocklist_exact_match: 'Blocklist Exact URL Match',
  blocklist_domain_match: 'Blocklist Domain Match',
  allowlist_match: 'Allowlist Match',
  allowlist_exact_match: 'Allowlist Exact URL Match',
  allowlist_domain_match: 'Allowlist Domain Match',
  model_unavailable: 'ML Model Unavailable',
  experimental_model_active: 'Experimental ML Model Active',
  experimental_ml_advisory_signal: 'Experimental ML Advisory Score',
  model_high_risk: 'High-Risk ML Score',
  model_uncertain: 'Uncertain ML Score',
  model_low_risk: 'Low-Risk ML Score',
  ip_literal_host: 'IP Address Hostname',
  has_ip_address: 'IP Address Hostname',
  has_punycode: 'Punycode / IDN Domain',
  suspicious_tld: 'Uncommon / Risky TLD Signal',
  brand_impersonation_indicator: 'Brand Lookalike Signal',
  suspicious_keyword_count: 'Suspicious URL Keywords',
});

const ACRONYMS = new Set(['url', 'ip', 'http', 'https', 'tld', 'ml', 'ti', 'api', 'id', 'idn']);

const REDUNDANT_STATUS_VALUES = new Set([
  'not_configured',
  'unavailable',
  'timeout',
  'model_unavailable',
]);

/**
 * Convert a snake_case identifier into human-readable Title Case words.
 *
 * @param {string} raw
 * @returns {string}
 */
export function formatSnakeCaseLabel(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    return 'Signal';
  }
  const mlMatch = /^ml_risk_factor_(\d+)$/i.exec(raw.trim());
  if (mlMatch) {
    return `ML Risk Factor #${mlMatch[1]}`;
  }
  return raw
    .trim()
    .split(/[_-]+/)
    .filter(Boolean)
    .map((part) => {
      const lower = part.toLowerCase();
      if (ACRONYMS.has(lower)) return lower.toUpperCase();
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .join(' ');
}

export function formatEvidenceCategoryLabel(category) {
  if (typeof category === 'string' && EVIDENCE_CATEGORY_LABELS[category]) {
    return EVIDENCE_CATEGORY_LABELS[category];
  }
  return formatSnakeCaseLabel(category || 'signal');
}

export function formatEvidenceCodeLabel(code) {
  if (typeof code === 'string' && EVIDENCE_CODE_LABELS[code]) {
    return EVIDENCE_CODE_LABELS[code];
  }
  return formatSnakeCaseLabel(code || 'evidence');
}

/**
 * Format an evidence value concisely when present and non-redundant.
 *
 * @param {object} item
 * @returns {string | null}
 */
export function formatEvidenceValue(item) {
  const val = item?.value;
  if (val === null || val === undefined) return null;

  if (typeof val === 'boolean') {
    return val ? 'Detected: Yes' : 'Detected: No';
  }
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) return null;
    return `Value: ${val}`;
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (!trimmed) return null;
    const lower = trimmed.toLowerCase();
    const code = String(item?.code || '').toLowerCase();
    if (REDUNDANT_STATUS_VALUES.has(lower) || lower === code || code === `reputation_${lower}`) {
      return null;
    }
    if (item?.category === 'override') {
      return `Matched rule: ${trimmed}`;
    }
    if (/^[A-Z0-9_]+$/.test(trimmed) && trimmed.includes('_')) {
      return `Signal: ${formatSnakeCaseLabel(trimmed)}`;
    }
    return `Observed: ${trimmed}`;
  }
  return null;
}

/**
 * Format a genuine backend evidence entry for safe DOM (`textContent`) rendering.
 *
 * @param {object} item
 */
export function formatEvidenceItem(item) {
  return {
    codeLabel: formatEvidenceCodeLabel(item?.code),
    categoryLabel: formatEvidenceCategoryLabel(item?.category),
    valueLabel: formatEvidenceValue(item),
    detail: typeof item?.detail === 'string' ? item.detail : '',
  };
}

/**
 * Validate a warning record retrieved from `chrome.storage.session`.
 *
 * @param {unknown} record
 * @param {{ nowMs?: number, maxAgeMs?: number }} [options]
 */
export function validateWarningRecord(
  record,
  { nowMs = Date.now(), maxAgeMs = 15 * 60 * 1000 } = {},
) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    return { ok: false, error: 'Warning record is missing or malformed.' };
  }
  if (typeof record.id !== 'string' || !record.id.trim()) {
    return { ok: false, error: 'Warning record is missing a valid ID.' };
  }
  if (typeof record.destinationUrl !== 'string' || !/^https?:\/\//i.test(record.destinationUrl)) {
    return { ok: false, error: 'Warning record contains an invalid destination URL.' };
  }
  if (!record.policy || typeof record.policy !== 'object' || typeof record.policy.code !== 'string') {
    return { ok: false, error: 'Warning record is missing verdict policy metadata.' };
  }
  if (typeof record.createdAt === 'number' && Number.isFinite(record.createdAt)) {
    if (nowMs - record.createdAt > maxAgeMs) {
      return { ok: false, error: 'This warning record has expired. Click the link again to re-scan.' };
    }
  }
  return { ok: true, record };
}

/**
 * Return exact UI presentation and strict action permissions for all 7 policy states.
 *
 * @param {object} policy
 */
export function getWarningPresentation(policy) {
  const code = policy?.code;
  const allowBypass = Boolean(policy?.allowBypass) && !BYPASS_FORBIDDEN_CODES.has(code);

  switch (code) {
    case 'verified_threat_intel':
      return {
        cardClass: 'card-danger',
        badgeClass: 'badge-danger',
        disclaimerClass: 'notice-danger',
        title: 'Blocked: Verified Malicious Threat',
        subtitle: 'Confirmed malicious by independent threat intelligence. Bypass is disabled.',
        verdictLabel: 'High Risk (Verified Threat Intel)',
        proceedLabel: null,
        showRetry: false,
        allowBypass: false,
        bypassNote: 'Bypass is disabled for confirmed malicious threat-intelligence verdicts.',
      };
    case 'blocklist_override':
      return {
        cardClass: 'card-danger',
        badgeClass: 'badge-danger',
        disclaimerClass: 'notice-danger',
        title: 'Blocked by Administrative Rule',
        subtitle: 'This destination matched an explicit blocklist override. Bypass is disabled.',
        verdictLabel: 'High Risk (Blocklist Override)',
        proceedLabel: null,
        showRetry: false,
        allowBypass: false,
        bypassNote: 'Bypass is disabled for explicit blocklist overrides.',
      };
    case 'high_risk_ml': {
      const isExp = Boolean(policy?.isExperimentalMl);
      return {
        cardClass: 'card-danger',
        badgeClass: 'badge-danger',
        disclaimerClass: 'notice-danger',
        title: isExp
          ? 'Warning: Experimental ML Flag (Not Production-Ready)'
          : 'Warning: High-Risk URL Assessment',
        subtitle: isExp
          ? 'Scored by an experimental benchmark ML model with known shortcut-bias limitations — not verified protection or threat intelligence.'
          : 'Flagged by ML/heuristic analysis (not verified threat intelligence).',
        verdictLabel: isExp
          ? 'High Risk (Experimental ML)'
          : 'High Risk (ML / Heuristic)',
        proceedLabel: 'Proceed at Own Risk',
        showRetry: false,
        allowBypass,
        bypassNote: 'Proceeding creates a single-use, 30-second bypass for this exact URL.',
      };
    }
    case 'uncertain': {
      const isExp = Boolean(policy?.isExperimentalMl);
      return {
        cardClass: 'card-caution',
        badgeClass: 'badge-caution',
        disclaimerClass: 'notice-amber',
        title: isExp
          ? 'Caution: Experimental ML Advisory (Not Verified)'
          : 'Caution: URL Risk Is Uncertain',
        subtitle: isExp
          ? 'Experimental ML model (not production-ready; shortcut-bias caveat). Score is advisory only — neither confirmed phishing nor verified safe.'
          : 'Neither confirmed phishing nor verified safe based on available backend checks.',
        verdictLabel: isExp ? 'Uncertain (Advisory Experimental ML)' : 'Uncertain',
        proceedLabel: 'Continue at Own Risk',
        showRetry: true,
        allowBypass,
        bypassNote: 'Continuing creates a single-use, 30-second bypass for this exact URL.',
      };
    }
    case 'allowlist_override':
      return {
        cardClass: 'card-low',
        badgeClass: 'badge-low',
        disclaimerClass: 'notice-green',
        title: 'Allowlist Override Applied',
        subtitle: 'Matched an administrative allowlist rule — NOT ML verification or guaranteed safety.',
        verdictLabel: 'Low Risk (Allowlist Override)',
        proceedLabel: 'Continue to Site',
        showRetry: false,
        allowBypass,
        bypassNote: 'Explicit allowlist rules never override confirmed malicious threat intelligence.',
      };
    case 'low_risk': {
      const isExp = Boolean(policy?.isExperimentalMl);
      return {
        cardClass: isExp ? 'card-caution' : 'card-low',
        badgeClass: isExp ? 'badge-caution' : 'badge-low',
        disclaimerClass: isExp ? 'notice-amber' : 'notice-green',
        title: isExp
          ? 'Low Risk — Experimental ML (Not Verified)'
          : 'Low Risk Assessment',
        subtitle: isExp
          ? 'Experimental ML model (not production-ready; shortcut-bias caveat). Not verified protection or guaranteed safe.'
          : 'Fewer syntactic indicators were detected. Low Risk is not guaranteed safe.',
        verdictLabel: isExp ? 'Low Risk (Experimental ML)' : 'Low Risk',
        proceedLabel: 'Continue to Site',
        showRetry: false,
        allowBypass,
        bypassNote: isExp
          ? 'Experimental ML scores are not verified protection.'
          : null,
      };
    }
    case 'unverified_unavailable':
    default:
      return {
        cardClass: 'card-unverified',
        badgeClass: 'badge-unverified',
        disclaimerClass: 'notice-neutral',
        title: 'Unverified: Backend Service Unavailable',
        subtitle: 'CEHPOINT could not verify this link. Do not assume it is safe.',
        verdictLabel: 'Unverified / Unavailable',
        proceedLabel: 'Continue Unverified',
        showRetry: true,
        allowBypass,
        bypassNote: 'Continuing unverified creates a single-use, 30-second bypass for this exact URL.',
      };
  }
}

/**
 * Verdict-appropriate feedback options (never labels uncertain or low_risk as false positive).
 *
 * @param {object} policy
 */
export function getFeedbackOptionsForPolicy(policy) {
  const code = policy?.code;
  if (code === 'verified_threat_intel' || code === 'blocklist_override' || code === 'high_risk_ml') {
    return {
      title: 'Report False Positive / Verdict Feedback',
      helper:
        'Flag this high-risk result for review. Reporting never automatically allowlists a URL.',
      options: [
        { value: 'legitimate_site_flagged', label: 'Legitimate site flagged as high risk' },
        { value: 'safe_documentation_or_app', label: 'Known safe documentation or application' },
        { value: 'wrong_explanation', label: 'Explanation or evidence is inaccurate' },
        { value: 'other', label: 'Other feedback' },
      ],
    };
  }
  if (code === 'uncertain') {
    return {
      title: 'Submit Verdict Feedback',
      helper:
        'This scan is Uncertain (not flagged as phishing). Provide context for review; no auto-allowlisting occurs.',
      options: [
        { value: 'safe_documentation_or_app', label: 'Known documentation or internal application' },
        { value: 'wrong_explanation', label: 'Explanation or evidence needs clarification' },
        { value: 'other', label: 'Other verdict feedback' },
      ],
    };
  }
  if (code === 'low_risk' || code === 'allowlist_override') {
    return {
      title: 'Submit Verdict Feedback',
      helper:
        'Low Risk and allowlist overrides are not guaranteed safe. Report inaccurate explanations or suspected missed risks.',
      options: [
        { value: 'wrong_explanation', label: 'Explanation or evidence is inaccurate' },
        { value: 'other', label: 'Other verdict feedback (e.g. suspected missed risk)' },
      ],
    };
  }
  return {
    title: 'Report Service / Unverified Link Issue',
    helper:
      'Verification did not complete. Submit a service issue report if the backend remains unreachable.',
    options: [{ value: 'other', label: 'Backend unavailable / service issue' }],
  };
}

function sendRuntimeMessage(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (response) => {
      const err = chrome.runtime.lastError;
      if (err) {
        resolve({ ok: false, error: err.message || 'Extension messaging failed.' });
        return;
      }
      resolve(response || { ok: false, error: 'Empty response from background service worker.' });
    });
  });
}

function showErrorState(title, message) {
  const errCard = document.getElementById('error-card');
  const verdictCard = document.getElementById('verdict-card');
  const feedbackCard = document.getElementById('feedback-card');
  verdictCard.classList.add('hidden');
  feedbackCard.classList.add('hidden');
  errCard.classList.remove('hidden');
  document.getElementById('error-title').textContent = title;
  document.getElementById('error-message').textContent = message;
}

function handleGoBack() {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.close();
  }
}

async function initWarningPage() {
  document.getElementById('error-back-btn').addEventListener('click', handleGoBack);
  document.getElementById('back-btn').addEventListener('click', handleGoBack);
  document.getElementById('settings-btn').addEventListener('click', () => {
    if (chrome?.runtime?.openOptionsPage) {
      chrome.runtime.openOptionsPage();
    }
  });

  const params = new URLSearchParams(window.location.search);
  const warningId = (params.get('id') || '').trim();
  if (!warningId) {
    showErrorState('Missing Warning Reference', 'No warning record ID was provided in the page URL.');
    return;
  }

  const res = await sendRuntimeMessage({ type: 'GET_WARNING', id: warningId });
  if (!res?.ok) {
    showErrorState('Warning Expired or Unavailable', res?.error || 'Unable to load scan record.');
    return;
  }

  const checked = validateWarningRecord(res.record);
  if (!checked.ok) {
    showErrorState('Invalid Warning Record', checked.error);
    return;
  }

  const record = checked.record;
  const policy = record.policy;
  const scan = record.scanResponse;
  const pres = getWarningPresentation(policy);

  const card = document.getElementById('verdict-card');
  card.classList.remove('hidden', 'card-danger', 'card-caution', 'card-low');
  card.classList.add(pres.cardClass);

  const badge = document.getElementById('status-badge');
  badge.classList.remove('badge-danger', 'badge-caution', 'badge-low');
  badge.classList.add(pres.badgeClass);
  document.getElementById('status-badge-text').textContent = policy.badgeText || policy.label;

  document.getElementById('verdict-title').textContent = pres.title;
  document.getElementById('verdict-subtitle').textContent = pres.subtitle;
  document.getElementById('destination-url').textContent = record.destinationUrl;

  document.getElementById('meta-verdict').textContent = pres.verdictLabel;
  document.getElementById('meta-source').textContent =
    DECISION_LABELS[scan?.decision_source] || scan?.decision_source || policy.errorCode || 'Unavailable';
  document.getElementById('meta-domain').textContent = scan?.group_domain || '—';

  const repStatus = scan?.reputation?.status || 'unavailable';
  const mlStatus = scan?.ml_assessment?.status || 'unavailable';
  const mlScoreVal = scan?.ml_assessment?.ml_risk_score;
  const mlScoreText =
    typeof mlScoreVal === 'number' && Number.isFinite(mlScoreVal)
      ? `${(mlScoreVal * 100).toFixed(1)}%`
      : null;
  document.getElementById('meta-status').textContent = mlScoreText
    ? `ML: ${mlScoreText} (${mlStatus}) · TI: ${repStatus}`
    : `TI: ${repStatus} · ML: ${mlStatus}`;

  const expBanner = document.getElementById('experimental-banner');
  if (expBanner) {
    if (policy.isExperimentalMl || scan?.ml_assessment?.is_experimental) {
      const modelLabel =
        scan?.ml_assessment?.model_id || policy.modelId || 'experimental model';
      expBanner.textContent =
        `EXPERIMENTAL ML MODEL ACTIVE (${modelLabel}, production_ready=false): ` +
        'Scores come from a benchmark model with known shortcut-bias limitations and are NOT verified protection.';
      expBanner.classList.remove('hidden');
    } else {
      expBanner.classList.add('hidden');
    }
  }

  document.getElementById('explanation-summary').textContent = policy.summary || '—';
  const discNotice = document.getElementById('disclaimer-notice');
  discNotice.classList.remove('notice-danger', 'notice-amber', 'notice-green', 'notice-neutral');
  discNotice.classList.add(pres.disclaimerClass);
  document.getElementById('safety-disclaimer').textContent = policy.disclaimer || '—';

  // Render genuine backend evidence strictly with safe DOM APIs.
  const evidenceList = document.getElementById('evidence-list');
  const evidenceEmpty = document.getElementById('evidence-empty');
  evidenceList.textContent = '';
  const reasons = Array.isArray(policy.reasons) ? policy.reasons : [];
  if (reasons.length === 0) {
    evidenceEmpty.textContent =
      policy.code === 'unverified_unavailable'
        ? 'No verdict evidence is available because the backend scan did not complete.'
        : 'No additional evidence items were returned by the backend.';
    evidenceEmpty.classList.remove('hidden');
  } else {
    evidenceEmpty.classList.add('hidden');
    for (const item of reasons) {
      const formatted = formatEvidenceItem(item);
      const li = document.createElement('li');
      li.className = 'evidence-item';

      const meta = document.createElement('div');
      meta.className = 'evidence-meta';

      const codeEl = document.createElement('span');
      codeEl.className = 'evidence-code';
      codeEl.textContent = formatted.codeLabel;

      const catEl = document.createElement('span');
      catEl.className = 'evidence-cat';
      catEl.textContent = formatted.categoryLabel;

      meta.appendChild(codeEl);
      meta.appendChild(catEl);

      const detail = document.createElement('p');
      detail.className = 'evidence-detail';
      detail.textContent = formatted.detail;

      li.appendChild(meta);
      li.appendChild(detail);

      if (formatted.valueLabel) {
        const valueEl = document.createElement('p');
        valueEl.className = 'evidence-value';
        valueEl.textContent = formatted.valueLabel;
        li.appendChild(valueEl);
      }

      evidenceList.appendChild(li);
    }
  }

  // Action buttons obeying strict navigation policy.
  const actionError = document.getElementById('action-error');
  const retryBtn = document.getElementById('retry-btn');
  const proceedBtn = document.getElementById('proceed-btn');
  const bypassNote = document.getElementById('bypass-note');

  if (pres.showRetry) {
    retryBtn.classList.remove('hidden');
    retryBtn.addEventListener('click', async () => {
      retryBtn.disabled = true;
      actionError.classList.add('hidden');
      const retryRes = await sendRuntimeMessage({ type: 'RETRY_WARNING', id: warningId });
      if (!retryRes || retryRes.ok === false) {
        actionError.textContent = retryRes?.error || 'Retry scan failed.';
        actionError.classList.remove('hidden');
        retryBtn.disabled = false;
      }
    });
  }

  if (pres.allowBypass && pres.proceedLabel) {
    proceedBtn.textContent = pres.proceedLabel;
    proceedBtn.classList.remove('hidden');
    proceedBtn.addEventListener('click', async () => {
      proceedBtn.disabled = true;
      actionError.classList.add('hidden');
      const procRes = await sendRuntimeMessage({ type: 'PROCEED_WARNING', id: warningId });
      if (!procRes?.ok) {
        actionError.textContent = procRes?.error || 'Unable to proceed.';
        actionError.classList.remove('hidden');
        proceedBtn.disabled = false;
      }
    });
  }

  if (pres.bypassNote) {
    bypassNote.textContent = pres.bypassNote;
    bypassNote.classList.remove('hidden');
  }

  // Verdict-aware feedback form (no duplicate submissions, no admin credentials).
  const feedbackCfg = getFeedbackOptionsForPolicy(policy);
  const feedbackCard = document.getElementById('feedback-card');
  const reasonSelect = document.getElementById('feedback-reason');
  const descInput = document.getElementById('feedback-description');
  const statusEl = document.getElementById('feedback-status');
  const submitBtn = document.getElementById('feedback-submit-btn');

  document.getElementById('feedback-title').textContent = feedbackCfg.title;
  document.getElementById('feedback-helper').textContent = feedbackCfg.helper;
  reasonSelect.textContent = '';
  for (const opt of feedbackCfg.options) {
    const optionEl = document.createElement('option');
    optionEl.value = opt.value;
    optionEl.textContent = opt.label;
    reasonSelect.appendChild(optionEl);
  }
  feedbackCard.classList.remove('hidden');

  let submitted = false;
  document.getElementById('feedback-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (submitted) return;
    submitBtn.disabled = true;
    statusEl.classList.add('hidden');

    const fbRes = await sendRuntimeMessage({
      type: 'SUBMIT_FEEDBACK',
      url: record.destinationUrl,
      scan_id: scan?.scan_id || undefined,
      reason: reasonSelect.value,
      description: descInput.value.trim() || undefined,
    });

    if (fbRes?.ok) {
      submitted = true;
      reasonSelect.disabled = true;
      descInput.disabled = true;
      statusEl.className = 'notice notice-green';
      statusEl.textContent =
        `Feedback submitted (ID: ${fbRes.data?.feedback_id || 'recorded'}). No allowlist rule was added automatically.`;
    } else {
      submitBtn.disabled = false;
      statusEl.className = 'notice notice-danger';
      statusEl.textContent = fbRes?.error || 'Feedback submission failed. Please try again.';
    }
    statusEl.classList.remove('hidden');
  });
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', initWarningPage);
}
