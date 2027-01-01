/**
 * CEHPOINT Chromium Manifest V3 background service worker.
 *
 * Responsibilities:
 * - Performs all backend API requests (/health, POST /api/v1/scan, POST /api/v1/feedback).
 * - Never requests, stores, or transmits admin API credentials.
 * - Strictly validates responses via Phase 1 `shared/verdict.js`.
 * - Manages session-scoped warning payloads and single-use 30s exact-URL bypass tokens.
 * - Deduplicates rapid clicks and discards stale async scan responses.
 */

import {
  BRAND_PALETTE,
  BYPASS_TTL_MS,
  CLIENT_SOURCE,
  DEFAULT_API_BASE_URL,
  DEFAULT_SCAN_TIMEOUT_MS,
  STORAGE_KEYS,
  validateApiBaseUrl,
  validateHttpUrl,
} from './shared/config.js';
import {
  BYPASS_FORBIDDEN_CODES,
  bypassStorageKey,
  createBypassToken,
  createRequestTracker,
  isBypassTokenValid,
  normalizeDisposition,
  warningStorageKey,
} from './shared/navigation.js';
import {
  buildUnavailablePolicy,
  classifyVerdictPolicy,
  parseApiErrorDetail,
  validateScanResponse,
} from './shared/verdict.js';

const tracker = createRequestTracker();

export const WARNING_MAX_AGE_MS = 15 * 60 * 1000;
export const VALID_FEEDBACK_REASONS = Object.freeze(
  new Set([
    'legitimate_site_flagged',
    'safe_documentation_or_app',
    'wrong_explanation',
    'other',
  ]),
);

const inFlightFeedback = new Set();
const submittedFeedback = new Set();

export function isExtensionSender(sender, runtimeId = chrome?.runtime?.id) {
  if (!sender || typeof sender !== 'object') return false;
  if (!runtimeId) return false;
  return sender.id === runtimeId;
}

export function isExtensionPageSender(
  sender,
  runtimeId = chrome?.runtime?.id,
  extensionBaseUrl = chrome?.runtime?.getURL?.(''),
) {
  if (!isExtensionSender(sender, runtimeId)) return false;
  if (typeof sender.url !== 'string' || !extensionBaseUrl) return false;
  return sender.url.startsWith(extensionBaseUrl);
}

async function getConfiguredApiBaseUrl(storageLocal = chrome.storage.local) {
  try {
    const data = await storageLocal.get([STORAGE_KEYS.apiBaseUrl]);
    const raw = data?.[STORAGE_KEYS.apiBaseUrl];
    if (raw) {
      const checked = validateApiBaseUrl(raw);
      if (checked.ok) return checked.baseUrl;
    }
  } catch {
    // Fall back safely to default local endpoint.
  }
  return DEFAULT_API_BASE_URL;
}

async function consumeValidBypassToken(
  normalizedUrl,
  { storageSession = chrome.storage.session, nowMs = Date.now() } = {},
) {
  const key = bypassStorageKey(normalizedUrl);
  const stored = await storageSession.get([key]);
  const token = stored?.[key];
  if (!token) return null;

  // Always remove expired, used, or matched tokens immediately (single-use guarantee).
  const valid = isBypassTokenValid(token, normalizedUrl, nowMs);
  await storageSession.remove(key);
  return valid ? token : null;
}

async function storeBypassToken(
  normalizedUrl,
  policyCode,
  { storageSession = chrome.storage.session, nowMs = Date.now(), ttlMs = BYPASS_TTL_MS } = {},
) {
  const token = createBypassToken({ url: normalizedUrl, policyCode, nowMs, ttlMs });
  if (!token) return null;
  const key = bypassStorageKey(normalizedUrl);
  await storageSession.set({ [key]: token });
  return token;
}

/**
 * Call POST /api/v1/scan with timeout, schema validation, and fail-safe Unverified policy.
 * Injectable `fetchImpl` supports deterministic Node unit tests without mock server responses.
 */
export async function fetchScanVerdict(
  url,
  {
    apiBaseUrl = DEFAULT_API_BASE_URL,
    timeoutMs = DEFAULT_SCAN_TIMEOUT_MS,
    fetchImpl = fetch,
  } = {},
) {
  const baseCheck = validateApiBaseUrl(apiBaseUrl);
  if (!baseCheck.ok) {
    return {
      policy: buildUnavailablePolicy({
        reason: `Configured backend URL is invalid: ${baseCheck.error}`,
        errorCode: 'invalid_config',
      }),
      scanResponse: null,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let response;
  try {
    response = await fetchImpl(`${baseCheck.baseUrl}/api/v1/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        url,
        client_source: CLIENT_SOURCE,
      }),
      signal: controller.signal,
    });
  } catch (err) {
    const isTimeout = err?.name === 'AbortError';
    return {
      policy: buildUnavailablePolicy({
        reason: isTimeout
          ? `Backend scan timed out after ${(timeoutMs / 1000).toFixed(1)}s.`
          : 'Unable to reach the CEHPOINT backend service.',
        errorCode: isTimeout ? 'timeout' : 'network_error',
        status: 0,
      }),
      scanResponse: null,
    };
  } finally {
    clearTimeout(timer);
  }

  const rawText = await response.text().catch(() => '');
  let parsed = null;
  if (rawText) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return {
        policy: buildUnavailablePolicy({
          reason: 'Backend returned malformed non-JSON data.',
          errorCode: 'invalid_json',
          status: response.status,
        }),
        scanResponse: null,
      };
    }
  }

  if (!response.ok) {
    let errorCode = 'http_error';
    let fallback = `Backend returned HTTP ${response.status}.`;
    if (response.status === 429) {
      errorCode = 'rate_limited';
      fallback = 'Scan rate limit exceeded (HTTP 429). Please retry shortly.';
    } else if (response.status >= 500) {
      errorCode = 'server_error';
      fallback = `Backend service error (HTTP ${response.status}).`;
    }
    return {
      policy: buildUnavailablePolicy({
        reason: parseApiErrorDetail(parsed, fallback),
        errorCode,
        status: response.status,
      }),
      scanResponse: null,
    };
  }

  const validated = validateScanResponse(parsed);
  if (!validated.ok) {
    return {
      policy: buildUnavailablePolicy({
        reason: `Backend response failed schema validation: ${validated.error}`,
        errorCode: 'invalid_response',
        status: response.status,
      }),
      scanResponse: null,
    };
  }

  return {
    policy: classifyVerdictPolicy(validated.data),
    scanResponse: validated.data,
  };
}

async function updateTabBadge(tabId, policy) {
  if (typeof tabId !== 'number' || !chrome?.action?.setBadgeText) return;
  try {
    if (policy.severity === 'danger') {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: BRAND_PALETTE.warningRed });
      await chrome.action.setBadgeText({ tabId, text: '!' });
    } else if (policy.severity === 'caution') {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: BRAND_PALETTE.cautionAmber });
      await chrome.action.setBadgeText({ tabId, text: '?' });
    } else {
      await chrome.action.setBadgeText({ tabId, text: '' });
    }
  } catch {
    // Tab may have closed before badge update.
  }
}

async function navigateByDisposition({ url, tabId, disposition, tabsApi = chrome.tabs, windowsApi = chrome.windows }) {
  if (disposition === 'new_window') {
    await windowsApi.create({ url });
    return;
  }
  if (disposition === 'new_tab') {
    await tabsApi.create({ url, active: true, openerTabId: tabId });
    return;
  }
  if (disposition === 'new_tab_bg') {
    await tabsApi.create({ url, active: false, openerTabId: tabId });
    return;
  }
  if (typeof tabId === 'number') {
    await tabsApi.update(tabId, { url });
  } else {
    await tabsApi.create({ url, active: true });
  }
}

/**
 * Core scan-and-route handler exported for deterministic Node unit testing.
 */
export async function handleScanLink(
  message,
  sender,
  deps = {},
) {
  const {
    storageLocal = chrome.storage.local,
    storageSession = chrome.storage.session,
    tabsApi = chrome.tabs,
    windowsApi = chrome.windows,
    runtimeApi = chrome.runtime,
    fetchImpl = fetch,
    requestTracker = tracker,
    nowMs = Date.now(),
    timeoutMs = DEFAULT_SCAN_TIMEOUT_MS,
    badgeUpdater = updateTabBadge,
    idFactory = () => crypto.randomUUID(),
  } = deps;

  const urlCheck = validateHttpUrl(message?.url);
  if (!urlCheck.ok) {
    return { status: 'invalid_url', error: urlCheck.error };
  }

  const tabId = typeof sender?.tab?.id === 'number' ? sender.tab.id : -1;
  const frameId = typeof sender?.frameId === 'number' ? sender.frameId : 0;
  const disposition = normalizeDisposition(message?.disposition);
  const destinationUrl = urlCheck.normalizedUrl;

  // Check single-use exact-URL bypass token (only ever minted for bypass-eligible outcomes).
  const bypassToken = await consumeValidBypassToken(destinationUrl, { storageSession, nowMs });
  if (bypassToken) {
    if (disposition === 'same_frame' && frameId > 0) {
      return { status: 'allow_in_frame', url: destinationUrl, bypassed: true };
    }
    await navigateByDisposition({ url: destinationUrl, tabId, disposition, tabsApi, windowsApi });
    return { status: 'bypassed', url: destinationUrl, disposition };
  }

  const start = requestTracker.startRequest(tabId, destinationUrl);
  if (!start.accepted) {
    return { status: 'duplicate_ignored', url: destinationUrl };
  }

  const { requestId } = start;
  try {
    const apiBaseUrl = await getConfiguredApiBaseUrl(storageLocal);
    const { policy, scanResponse } = await fetchScanVerdict(destinationUrl, {
      apiBaseUrl,
      timeoutMs,
      fetchImpl,
    });

    // Drop stale response if the user clicked a different link in this tab meanwhile.
    if (!requestTracker.isLatest(tabId, requestId)) {
      return { status: 'stale_ignored', url: destinationUrl };
    }

    await badgeUpdater(tabId, policy);

    if (policy.interstitial === 'allow') {
      const targetUrl = scanResponse?.normalized_url || destinationUrl;
      if (disposition === 'same_frame' && frameId > 0) {
        return { status: 'allow_in_frame', url: targetUrl, policy };
      }
      await navigateByDisposition({ url: targetUrl, tabId, disposition, tabsApi, windowsApi });
      return { status: 'allowed', url: targetUrl, disposition, policy };
    }

    const warningId = idFactory();
    const record = {
      id: warningId,
      destinationUrl: scanResponse?.normalized_url || destinationUrl,
      submittedUrl: destinationUrl,
      disposition,
      tabId,
      frameId,
      policy,
      scanResponse,
      createdAt: nowMs,
    };
    await storageSession.set({ [warningStorageKey(warningId)]: record });

    const warningPageUrl = runtimeApi.getURL(`warning.html?id=${encodeURIComponent(warningId)}`);
    await navigateByDisposition({
      url: warningPageUrl,
      tabId,
      disposition: disposition === 'same_frame' ? 'current_tab' : disposition,
      tabsApi,
      windowsApi,
    });
    return { status: 'interstitial', warningId, policy, disposition };
  } finally {
    requestTracker.finishRequest(tabId, requestId);
  }
}

/**
 * Explicitly authorize a single-use 30s bypass for an eligible warning/caution record.
 * Strictly refuses `verified_threat_intel` and `blocklist_override`.
 */
export async function handleProceedWarning(message, deps = {}) {
  const {
    storageSession = chrome.storage.session,
    tabsApi = chrome.tabs,
    windowsApi = chrome.windows,
    nowMs = Date.now(),
    ttlMs = BYPASS_TTL_MS,
  } = deps;

  const warningId = typeof message?.id === 'string' ? message.id.trim() : '';
  if (!warningId) {
    return { ok: false, error: 'Missing warning ID.' };
  }

  const key = warningStorageKey(warningId);
  const stored = await storageSession.get([key]);
  const record = stored?.[key];
  if (!record) {
    return { ok: false, error: 'Warning record expired or not found.' };
  }

  const policyCode = record.policy?.code;
  if (typeof record.createdAt === 'number' && Number.isFinite(record.createdAt)) {
    if (nowMs - record.createdAt > WARNING_MAX_AGE_MS) {
      await storageSession.remove(key);
      return { ok: false, error: 'Warning record expired. Click the link again to re-scan.' };
    }
  }
  if (!record.policy?.allowBypass || BYPASS_FORBIDDEN_CODES.has(policyCode)) {
    return {
      ok: false,
      error: 'Bypass is disabled for verified malicious threat intelligence and blocklist overrides.',
    };
  }

  const token = await storeBypassToken(record.destinationUrl, policyCode, {
    storageSession,
    nowMs,
    ttlMs,
  });
  if (!token) {
    return { ok: false, error: 'Unable to issue bypass token for this verdict policy.' };
  }

  await storageSession.remove(key);
  await navigateByDisposition({
    url: record.destinationUrl,
    tabId: record.tabId,
    disposition: record.disposition === 'same_frame' ? 'current_tab' : record.disposition,
    tabsApi,
    windowsApi,
  });
  return { ok: true, url: record.destinationUrl, expiresAt: token.expiresAt };
}

export async function handleCheckHealth(deps = {}) {
  const {
    storageLocal = typeof chrome !== 'undefined' ? chrome?.storage?.local : undefined,
    fetchImpl = fetch,
    timeoutMs = DEFAULT_SCAN_TIMEOUT_MS,
  } = deps;
  const apiBaseUrl = await getConfiguredApiBaseUrl(storageLocal);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${apiBaseUrl}/health`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data) {
      return { ok: false, status: res.status, error: parseApiErrorDetail(data, 'Health check failed.') };
    }
    return { ok: true, status: res.status, apiBaseUrl, health: data };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      apiBaseUrl,
      error: err?.name === 'AbortError' ? 'Health check timed out.' : 'Backend unreachable.',
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function handleSubmitFeedback(message, deps = {}) {
  const {
    storageLocal = chrome.storage.local,
    fetchImpl = fetch,
    timeoutMs = DEFAULT_SCAN_TIMEOUT_MS,
    inFlightSet = inFlightFeedback,
    submittedSet = submittedFeedback,
  } = deps;

  const urlCheck = validateHttpUrl(message?.url);
  if (!urlCheck.ok) {
    return { ok: false, error: urlCheck.error };
  }
  if (!VALID_FEEDBACK_REASONS.has(message?.reason)) {
    return { ok: false, error: 'Invalid feedback reason.' };
  }
  const scanId = typeof message?.scan_id === 'string' && message.scan_id.trim()
    ? message.scan_id.trim()
    : undefined;
  const description = typeof message?.description === 'string'
    ? message.description.trim()
    : '';
  if (description.length > 1000) {
    return { ok: false, error: 'Feedback description must be 1000 characters or fewer.' };
  }

  const dedupKey = scanId ? `scan:${scanId}` : `url:${urlCheck.normalizedUrl}:${message.reason}`;
  if (inFlightSet.has(dedupKey)) {
    return { ok: false, error: 'Feedback submission is already in progress.' };
  }
  if (submittedSet.has(dedupKey)) {
    return { ok: false, error: 'Feedback has already been submitted for this record.' };
  }

  inFlightSet.add(dedupKey);
  const apiBaseUrl = await getConfiguredApiBaseUrl(storageLocal);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${apiBaseUrl}/api/v1/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        url: urlCheck.normalizedUrl,
        scan_id: scanId,
        reason: message.reason,
        description: description || undefined,
        client_source: CLIENT_SOURCE,
      }),
      signal: controller.signal,
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      return { ok: false, status: res.status, error: parseApiErrorDetail(data, `Feedback failed (HTTP ${res.status}).`) };
    }
    submittedSet.add(dedupKey);
    return { ok: true, status: res.status, data };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err?.name === 'AbortError' ? 'Feedback request timed out.' : 'Backend unreachable.',
    };
  } finally {
    inFlightSet.delete(dedupKey);
    clearTimeout(timer);
  }
}

/**
 * Authorize and dispatch incoming MV3 runtime messages.
 * Exported for deterministic integration testing.
 */
export async function routeRuntimeMessage(message, sender, deps = {}) {
  if (!message || typeof message !== 'object' || typeof message.type !== 'string') {
    return { ok: false, error: 'Malformed message payload.' };
  }

  const runtimeId = deps.runtimeId ?? (typeof chrome !== 'undefined' ? chrome?.runtime?.id : undefined);
  const extensionBaseUrl =
    deps.extensionBaseUrl ?? (typeof chrome !== 'undefined' ? chrome?.runtime?.getURL?.('') : undefined);
  const storageSession =
    deps.storageSession ?? (typeof chrome !== 'undefined' ? chrome?.storage?.session : undefined);
  const nowMs = deps.nowMs ?? Date.now();

  if (!isExtensionSender(sender, runtimeId)) {
    return { ok: false, error: 'Unauthorized message sender.' };
  }

  const pageOnlyTypes = new Set([
    'GET_WARNING',
    'PROCEED_WARNING',
    'RETRY_WARNING',
    'CHECK_HEALTH',
    'SUBMIT_FEEDBACK',
  ]);
  if (pageOnlyTypes.has(message.type) && !isExtensionPageSender(sender, runtimeId, extensionBaseUrl)) {
    return { ok: false, error: 'Message restricted to extension pages.' };
  }

  switch (message.type) {
    case 'SCAN_LINK':
      return handleScanLink(message, sender, deps);
    case 'GET_WARNING': {
      const id = typeof message.id === 'string' ? message.id.trim() : '';
      if (!id) return { ok: false, error: 'Missing warning ID.' };
      const key = warningStorageKey(id);
      const stored = await storageSession.get([key]);
      const record = stored?.[key];
      if (!record) return { ok: false, error: 'Warning not found or expired.' };
      if (typeof record.createdAt === 'number' && nowMs - record.createdAt > WARNING_MAX_AGE_MS) {
        await storageSession.remove(key);
        return { ok: false, error: 'Warning expired. Click the link again to re-scan.' };
      }
      return { ok: true, record };
    }
    case 'PROCEED_WARNING':
      return handleProceedWarning(message, deps);
    case 'RETRY_WARNING': {
      const id = typeof message.id === 'string' ? message.id.trim() : '';
      if (!id) return { ok: false, error: 'Missing warning ID.' };
      const key = warningStorageKey(id);
      const stored = await storageSession.get([key]);
      const record = stored?.[key];
      if (!record) return { ok: false, error: 'Warning not found or expired.' };
      await storageSession.remove(key);
      return handleScanLink(
        { url: record.destinationUrl, disposition: record.disposition },
        { tab: { id: record.tabId }, frameId: record.frameId },
        deps,
      );
    }
    case 'CHECK_HEALTH':
      return handleCheckHealth(deps);
    case 'SUBMIT_FEEDBACK':
      return handleSubmitFeedback(message, deps);
    default:
      return { ok: false, error: `Unsupported message type: ${message.type}` };
  }
}

// Register Chrome runtime listeners only when running inside the MV3 extension runtime.
if (typeof chrome !== 'undefined' && chrome?.runtime?.onMessage) {
  chrome.tabs?.onRemoved?.addListener((tabId) => {
    tracker.clearTab(tabId);
  });

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || typeof message.type !== 'string') {
      return false;
    }

    routeRuntimeMessage(message, sender)
      .then((result) => sendResponse(result))
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  });
}
