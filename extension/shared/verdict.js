/**
 * Strict ScanVerdictResponse validation, genuine evidence extraction, and
 * verdict policy classification for the CEHPOINT MV3 extension.
 *
 * Integrity invariants:
 * - Never invents evidence or filler reasons when the backend supplies fewer than two.
 * - Never describes low_risk as guaranteed safe or allowlist_override as ML verification.
 * - Never labels uncertain or low_risk verdicts as false positives.
 * - Distinguishes verified malicious threat intelligence from blocklist overrides and ML flags.
 */

import { BRAND_PALETTE } from './config.js';

export const VALID_VERDICTS = Object.freeze(new Set(['high_risk', 'uncertain', 'low_risk']));
export const VALID_ACTIONS = Object.freeze(new Set(['block', 'warn', 'caution', 'allow']));
export const VALID_DECISION_SOURCES = Object.freeze(
  new Set([
    'blocklist_override',
    'allowlist_override',
    'threat_intelligence',
    'ml_model',
    'ml_plus_reputation',
    'policy_fallback',
  ]),
);
export const VALID_REPUTATION_STATUSES = Object.freeze(
  new Set(['clean', 'malicious', 'not_configured', 'unavailable', 'timeout']),
);
export const VALID_EVIDENCE_CATEGORIES = Object.freeze(
  new Set(['override', 'threat_intel', 'lexical_feature', 'model_caveat']),
);

const EVIDENCE_PRIORITY = Object.freeze({
  override: 0,
  threat_intel: 1,
  lexical_feature: 2,
  model_caveat: 3,
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

/**
 * Parse FastAPI error payloads (either string `detail` or Pydantic validation array).
 *
 * @param {unknown} payload
 * @param {string} fallbackMessage
 * @returns {string}
 */
export function parseApiErrorDetail(payload, fallbackMessage = 'Request failed.') {
  if (!payload) return fallbackMessage;
  if (typeof payload === 'string' && payload.trim()) return payload.trim();
  if (!isPlainObject(payload)) return fallbackMessage;

  const { detail } = payload;
  if (typeof detail === 'string' && detail.trim()) {
    return detail.trim();
  }
  if (Array.isArray(detail) && detail.length > 0) {
    const parts = detail
      .map((item) => {
        if (typeof item === 'string' && item.trim()) return item.trim();
        if (!isPlainObject(item)) return null;
        const field = Array.isArray(item.loc)
          ? item.loc.filter((seg) => seg !== 'body' && seg !== 'query' && seg !== 'path').join('.')
          : '';
        const msg = isNonEmptyString(item.msg) ? item.msg.trim() : 'Invalid value';
        return field ? `${field}: ${msg}` : msg;
      })
      .filter(Boolean);
    if (parts.length > 0) return parts.join(' · ');
  }
  return fallbackMessage;
}

/**
 * Strictly validate an untrusted backend JSON payload against `ScanVerdictResponse`.
 *
 * @param {unknown} payload
 * @returns {{ ok: true, data: object } | { ok: false, error: string }}
 */
export function validateScanResponse(payload) {
  if (!isPlainObject(payload)) {
    return { ok: false, error: 'Backend response must be a JSON object.' };
  }

  const requiredStrings = [
    'scan_id',
    'submitted_url',
    'normalized_url',
    'group_domain',
    'safety_disclaimer',
    'explanation_summary',
    'created_at',
  ];
  for (const field of requiredStrings) {
    if (!isNonEmptyString(payload[field])) {
      return { ok: false, error: `Missing or invalid string field: "${field}".` };
    }
  }

  if (!VALID_VERDICTS.has(payload.verdict)) {
    return { ok: false, error: `Invalid verdict value: ${String(payload.verdict)}.` };
  }
  if (!VALID_ACTIONS.has(payload.recommended_action)) {
    return {
      ok: false,
      error: `Invalid recommended_action value: ${String(payload.recommended_action)}.`,
    };
  }
  if (!VALID_DECISION_SOURCES.has(payload.decision_source)) {
    return {
      ok: false,
      error: `Invalid decision_source value: ${String(payload.decision_source)}.`,
    };
  }
  if (typeof payload.is_verified_threat_intel !== 'boolean') {
    return { ok: false, error: 'Field "is_verified_threat_intel" must be a boolean.' };
  }

  // Reputation object
  if (!isPlainObject(payload.reputation)) {
    return { ok: false, error: 'Missing or invalid "reputation" object.' };
  }
  if (!VALID_REPUTATION_STATUSES.has(payload.reputation.status)) {
    return {
      ok: false,
      error: `Invalid reputation.status value: ${String(payload.reputation.status)}.`,
    };
  }

  // ML assessment object
  if (!isPlainObject(payload.ml_assessment)) {
    return { ok: false, error: 'Missing or invalid "ml_assessment" object.' };
  }
  if (typeof payload.ml_assessment.available !== 'boolean') {
    return { ok: false, error: 'Field "ml_assessment.available" must be a boolean.' };
  }
  if (!isNonEmptyString(payload.ml_assessment.status)) {
    return { ok: false, error: 'Field "ml_assessment.status" must be a non-empty string.' };
  }
  const mlScore = payload.ml_assessment.ml_risk_score;
  if (mlScore !== null && mlScore !== undefined) {
    if (typeof mlScore !== 'number' || !Number.isFinite(mlScore) || mlScore < 0 || mlScore > 1) {
      return { ok: false, error: 'Field "ml_assessment.ml_risk_score" must be null or in [0, 1].' };
    }
  }

  // Evidence array
  if (!Array.isArray(payload.evidence)) {
    return { ok: false, error: 'Field "evidence" must be an array.' };
  }
  for (let i = 0; i < payload.evidence.length; i += 1) {
    const item = payload.evidence[i];
    if (!isPlainObject(item)) {
      return { ok: false, error: `Evidence item at index ${i} must be an object.` };
    }
    if (!VALID_EVIDENCE_CATEGORIES.has(item.category)) {
      return {
        ok: false,
        error: `Evidence item ${i} has invalid category: ${String(item.category)}.`,
      };
    }
    if (!isNonEmptyString(item.code) || !isNonEmptyString(item.detail)) {
      return { ok: false, error: `Evidence item ${i} must include non-empty "code" and "detail".` };
    }
  }

  // Optional ml_explanation shape check
  if (payload.ml_explanation !== null && payload.ml_explanation !== undefined) {
    if (!isPlainObject(payload.ml_explanation)) {
      return { ok: false, error: 'Field "ml_explanation" must be an object or null.' };
    }
    if (
      payload.ml_explanation.top_risk_factors !== undefined &&
      !Array.isArray(payload.ml_explanation.top_risk_factors)
    ) {
      return { ok: false, error: 'Field "ml_explanation.top_risk_factors" must be an array.' };
    }
  }

  return { ok: true, data: payload };
}

const NON_ACTIONABLE_REP_STATUSES = Object.freeze(
  new Set(['not_configured', 'unavailable', 'timeout']),
);

function normalizeEvidenceValue(value) {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === 'boolean') {
    return value;
  }
  return null;
}

function isEquivalentReputationEvidence(collected, reputation) {
  const status = String(reputation?.status || '').trim().toLowerCase();
  const note = typeof reputation?.note === 'string' ? reputation.note.trim().toLowerCase() : '';
  const intelItems = collected.filter(
    (item) => item.source === 'evidence' && item.category === 'threat_intel',
  );
  if (intelItems.length === 0) return false;

  return intelItems.some((item) => {
    const code = String(item.code || '').toLowerCase();
    const val = item.value !== null && item.value !== undefined
      ? String(item.value).trim().toLowerCase()
      : '';
    const detail = String(item.detail || '').toLowerCase();

    if (status && (code === `reputation_${status}` || val === status)) {
      return true;
    }
    if (NON_ACTIONABLE_REP_STATUSES.has(status) && code.startsWith('reputation_')) {
      return true;
    }
    if (note && (detail.includes(note) || note.includes(detail))) {
      return true;
    }
    return false;
  });
}

/**
 * Extract genuine, deduplicated evidence reasons strictly from backend output.
 * Never fabricates reasons to meet a minimum count.
 *
 * @param {object} response - Validated `ScanVerdictResponse`
 * @returns {Array<{ source: 'evidence' | 'ml_explanation' | 'reputation_note', category: string, code: string, detail: string, value: string | number | boolean | null }>}
 */
export function extractGenuineEvidence(response) {
  if (!isPlainObject(response)) return [];

  const collected = [];
  const seenDetails = new Set();

  const pushUnique = (item) => {
    const text = typeof item.detail === 'string' ? item.detail.trim() : '';
    if (!text) return;
    const key = text.toLowerCase();
    if (seenDetails.has(key)) return;
    seenDetails.add(key);
    collected.push({
      ...item,
      detail: text,
      value: normalizeEvidenceValue(item.value),
    });
  };

  if (Array.isArray(response.evidence)) {
    const sorted = [...response.evidence].sort((a, b) => {
      const pa = EVIDENCE_PRIORITY[a?.category] ?? 99;
      const pb = EVIDENCE_PRIORITY[b?.category] ?? 99;
      return pa - pb;
    });
    for (const item of sorted) {
      if (isPlainObject(item) && isNonEmptyString(item.detail)) {
        pushUnique({
          source: 'evidence',
          category: String(item.category || 'unknown'),
          code: String(item.code || 'evidence'),
          detail: item.detail,
          value: item.value,
        });
      }
    }
  }

  if (isPlainObject(response.ml_explanation) && Array.isArray(response.ml_explanation.top_risk_factors)) {
    for (let i = 0; i < response.ml_explanation.top_risk_factors.length; i += 1) {
      const factor = response.ml_explanation.top_risk_factors[i];
      if (isNonEmptyString(factor)) {
        pushUnique({
          source: 'ml_explanation',
          category: 'ml_explanation',
          code: `ml_risk_factor_${i + 1}`,
          detail: factor,
          value: null,
        });
      }
    }
  }

  if (
    isPlainObject(response.reputation) &&
    isNonEmptyString(response.reputation.note) &&
    !isEquivalentReputationEvidence(collected, response.reputation)
  ) {
    pushUnique({
      source: 'reputation_note',
      category: 'threat_intel',
      code: `reputation_${response.reputation.status || 'note'}`,
      detail: response.reputation.note,
      value: response.reputation.provider || response.reputation.threat_type || null,
    });
  }

  return collected;
}

/**
 * Map a validated backend `ScanVerdictResponse` into an explicit UI & navigation policy.
 *
 * Clearly distinguishes:
 * - verified malicious threat intelligence
 * - blocklist override
 * - high-risk ML/heuristic warning
 * - uncertain caution (not verified safe, not confirmed phishing)
 * - allowlist override (NOT ML verification, NOT proof of safety)
 * - low-risk ML/reputation allow (NOT guaranteed safe)
 *
 * @param {object} response - Validated `ScanVerdictResponse`
 */
export function classifyVerdictPolicy(response) {
  const checked = validateScanResponse(response);
  if (!checked.ok) {
    return buildUnavailablePolicy({
      reason: `Invalid backend verdict payload: ${checked.error}`,
      errorCode: 'invalid_response',
    });
  }

  const data = checked.data;
  const reasons = extractGenuineEvidence(data);
  const disclaimer = data.safety_disclaimer;
  const mlReady = Boolean(data.ml_assessment.available);
  const mlProductionReady = data.ml_assessment.production_ready === true;
  const isExperimentalMl = Boolean(
    mlReady && (
      data.ml_assessment.is_experimental === true ||
      data.ml_assessment.status === 'experimental_ready' ||
      !mlProductionReady
    ),
  );
  const isMlVerified = Boolean(mlReady && mlProductionReady);
  const mlScore =
    typeof data.ml_assessment.ml_risk_score === 'number' &&
    Number.isFinite(data.ml_assessment.ml_risk_score)
      ? data.ml_assessment.ml_risk_score
      : null;
  const modelMeta = {
    isExperimentalMl,
    mlScore,
    modelId: data.ml_assessment.model_id || null,
    modelVersion: data.ml_assessment.model_version || data.ml_assessment.model_id || null,
    modelStatus: data.ml_assessment.status || null,
    productionReady: data.ml_assessment.production_ready ?? null,
  };

  if (data.is_verified_threat_intel || data.decision_source === 'threat_intelligence') {
    return {
      code: 'verified_threat_intel',
      label: 'High Risk — Verified Threat Intelligence',
      badgeText: 'BLOCKED · VERIFIED THREAT',
      interstitial: 'block',
      severity: 'danger',
      accentColor: BRAND_PALETTE.warningRed,
      allowBypass: false,
      isVerifiedThreatIntel: true,
      isMlVerified: false,
      allowsFalsePositiveOption: true,
      feedbackTitle: 'Report False Positive / Verdict Feedback',
      summary: data.explanation_summary,
      disclaimer,
      reasons,
    };
  }

  if (data.decision_source === 'blocklist_override') {
    return {
      code: 'blocklist_override',
      label: 'High Risk — Blocklist Override',
      badgeText: 'BLOCKED · BLOCKLIST RULE',
      interstitial: 'block',
      severity: 'danger',
      accentColor: BRAND_PALETTE.warningRed,
      allowBypass: false,
      isVerifiedThreatIntel: false,
      isMlVerified: false,
      allowsFalsePositiveOption: true,
      feedbackTitle: 'Report False Positive / Rule Feedback',
      summary: data.explanation_summary,
      disclaimer,
      reasons,
    };
  }

  if (data.decision_source === 'allowlist_override') {
    return {
      code: 'allowlist_override',
      label: 'Low Risk — Allowlist Override',
      badgeText: 'ALLOWED · ADMIN RULE (NOT ML)',
      interstitial: 'allow',
      severity: 'low_risk',
      accentColor: BRAND_PALETTE.lowRiskGreen,
      allowBypass: true,
      isVerifiedThreatIntel: false,
      isMlVerified: false,
      allowsFalsePositiveOption: false,
      feedbackTitle: 'Submit Verdict Feedback',
      summary: data.explanation_summary,
      disclaimer:
        'Allowed by an explicit administrative allowlist rule — not ML verification and not proof that this URL is guaranteed safe.',
      reasons,
    };
  }

  // Defense-in-depth: an unapproved experimental ML model must never produce a
  // silent allow or a confirmed high-risk phishing warning on its own, even if
  // an upstream response reports high_risk or low_risk.
  if (isExperimentalMl) {
    return {
      code: 'uncertain',
      label: 'Uncertain — Experimental ML Advisory (Not Verified)',
      badgeText: 'ADVISORY · EXPERIMENTAL ML',
      interstitial: 'caution',
      severity: 'caution',
      accentColor: BRAND_PALETTE.cautionAmber,
      allowBypass: true,
      isVerifiedThreatIntel: false,
      isMlVerified: false,
      allowsFalsePositiveOption: false,
      feedbackTitle: 'Submit Verdict Feedback',
      summary: data.explanation_summary,
      disclaimer:
        'Experimental ML model (not production-ready; shortcut-bias caveat). Score is advisory only — neither confirmed phishing nor verified safe.',
      reasons,
      ...modelMeta,
    };
  }

  if (data.verdict === 'high_risk') {
    return {
      code: 'high_risk_ml',
      label: 'High Risk — ML / Heuristic Warning',
      badgeText: 'HIGH RISK · NOT VERIFIED INTEL',
      interstitial: 'warn',
      severity: 'danger',
      accentColor: BRAND_PALETTE.warningRed,
      allowBypass: true,
      isVerifiedThreatIntel: false,
      isMlVerified,
      allowsFalsePositiveOption: true,
      feedbackTitle: 'Report False Positive / Verdict Feedback',
      summary: data.explanation_summary,
      disclaimer,
      reasons,
      ...modelMeta,
    };
  }

  if (data.verdict === 'uncertain') {
    return {
      code: 'uncertain',
      label: isExperimentalMl
        ? 'Uncertain — Experimental ML Advisory (Not Verified)'
        : 'Uncertain — Caution Advised',
      badgeText: isExperimentalMl
        ? 'ADVISORY · EXPERIMENTAL ML'
        : 'UNCERTAIN · NOT VERIFIED SAFE',
      interstitial: 'caution',
      severity: 'caution',
      accentColor: BRAND_PALETTE.cautionAmber,
      allowBypass: true,
      isVerifiedThreatIntel: false,
      isMlVerified: false,
      allowsFalsePositiveOption: false,
      feedbackTitle: 'Submit Verdict Feedback',
      summary: data.explanation_summary,
      disclaimer: isExperimentalMl
        ? 'Experimental ML model (not production-ready; shortcut-bias caveat). Score is advisory only — neither confirmed phishing nor verified safe.'
        : 'This URL is marked Uncertain (neither confirmed phishing nor verified safe). Treat it cautiously.',
      reasons,
      ...modelMeta,
    };
  }

  // low_risk from ML model (with or without clean reputation): never claim guaranteed safe.
  return {
    code: 'low_risk',
    label: isExperimentalMl
      ? 'Low Risk — Experimental ML Model (Not Production-Ready)'
      : 'Low Risk',
    badgeText: isExperimentalMl
      ? 'EXPERIMENTAL ML · NOT VERIFIED'
      : 'LOW RISK · NOT GUARANTEED SAFE',
    interstitial: 'allow',
    severity: 'low_risk',
    accentColor: BRAND_PALETTE.lowRiskGreen,
    allowBypass: true,
    isVerifiedThreatIntel: false,
    isMlVerified,
    allowsFalsePositiveOption: false,
    feedbackTitle: 'Submit Verdict Feedback',
    summary: data.explanation_summary,
    disclaimer: isExperimentalMl
      ? `${disclaimer.includes('EXPERIMENTAL') ? disclaimer : `EXPERIMENTAL / NOT PRODUCTION-READY: ${disclaimer}`} Experimental ML is not verified protection or guaranteed safe.`
      : disclaimer.toLowerCase().includes('not proof') || disclaimer.toLowerCase().includes('not guaranteed')
        ? disclaimer
        : `${disclaimer} Low Risk is not guaranteed safe.`,
    reasons,
    ...modelMeta,
  };
}

/**
 * Policy returned when the backend is unreachable, times out, rate-limits, or returns invalid data.
 * Never claims the URL is safe and never invents phishing evidence.
 *
 * @param {{ reason?: string, errorCode?: string, status?: number }} [options]
 */
export function buildUnavailablePolicy({
  reason = 'The CEHPOINT backend could not be reached to evaluate this link.',
  errorCode = 'service_unavailable',
  status = 0,
} = {}) {
  return {
    code: 'unverified_unavailable',
    label: 'Unverified — Service Unavailable',
    badgeText: 'UNVERIFIED · BACKEND UNAVAILABLE',
    interstitial: 'unverified',
    severity: 'caution',
    accentColor: BRAND_PALETTE.neutralUnverified,
    allowBypass: true,
    isVerifiedThreatIntel: false,
    isMlVerified: false,
    allowsFalsePositiveOption: false,
    feedbackTitle: 'Submit Verdict Feedback',
    errorCode,
    httpStatus: status,
    summary: reason,
    disclaimer:
      'Because backend verification did not complete, this URL is unverified. Do not treat it as safe.',
    reasons: [],
  };
}
