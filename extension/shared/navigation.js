/**
 * Pure navigation, bypass-token, and per-tab request-race helpers for CEHPOINT MV3.
 *
 * Security invariants:
 * - Verified malicious threat intelligence and explicit blocklist overrides MUST NEVER
 *   receive a bypass token.
 * - Bypass tokens are exact-URL-bound, expire after BYPASS_TTL_MS (30s), and are single-use.
 * - Per-tab monotonic requestIds ensure stale async scan responses never override a newer click.
 */

import { BYPASS_TTL_MS, STORAGE_KEYS } from './config.js';

export const BYPASS_FORBIDDEN_CODES = Object.freeze(
  new Set(['verified_threat_intel', 'blocklist_override']),
);

export const VALID_DISPOSITIONS = Object.freeze(
  new Set(['current_tab', 'same_frame', 'new_tab', 'new_tab_bg', 'new_window']),
);

/**
 * Compute a compact, deterministic storage key suffix for a URL without storing huge keys.
 * Uses FNV-1a 32-bit twice with different seeds (64-bit hex) — not a cryptographic secret.
 *
 * @param {string} value
 * @returns {string}
 */
export function compactKeySuffix(value) {
  const str = String(value || '');
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + (i & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`;
}

export function bypassStorageKey(normalizedUrl) {
  return `${STORAGE_KEYS.bypassPrefix}${compactKeySuffix(normalizedUrl)}`;
}

export function warningStorageKey(warningId) {
  return `${STORAGE_KEYS.warningPrefix}${warningId}`;
}

/**
 * Create a single-use, exact-URL-bound, 30s bypass token.
 * Returns `null` for forbidden policy codes (`verified_threat_intel`, `blocklist_override`).
 *
 * @param {{ url: string, policyCode: string, nowMs?: number, ttlMs?: number }} params
 */
export function createBypassToken({
  url,
  policyCode,
  nowMs = Date.now(),
  ttlMs = BYPASS_TTL_MS,
}) {
  if (!url || typeof url !== 'string') return null;
  if (BYPASS_FORBIDDEN_CODES.has(policyCode)) return null;
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) return null;

  return {
    url,
    policyCode: String(policyCode || 'unknown'),
    createdAt: nowMs,
    expiresAt: nowMs + ttlMs,
    used: false,
  };
}

/**
 * Validate a stored bypass token against an exact URL and current clock.
 *
 * @param {unknown} token
 * @param {string} requestedUrl
 * @param {number} [nowMs]
 * @returns {boolean}
 */
export function isBypassTokenValid(token, requestedUrl, nowMs = Date.now()) {
  if (!token || typeof token !== 'object') return false;
  if (token.used === true) return false;
  if (BYPASS_FORBIDDEN_CODES.has(token.policyCode)) return false;
  if (typeof token.url !== 'string' || token.url !== requestedUrl) return false;
  if (typeof token.expiresAt !== 'number' || !Number.isFinite(token.expiresAt)) return false;
  return nowMs < token.expiresAt;
}

/**
 * Tracks in-flight scan requests per tab with monotonic requestIds and URL deduplication.
 */
export function createRequestTracker() {
  let seq = 0;
  /** @type {Map<number, { url: string, requestId: number }>} */
  const activeByTab = new Map();

  return {
    startRequest(tabId, url) {
      const existing = activeByTab.get(tabId);
      if (existing && existing.url === url) {
        return { accepted: false, reason: 'duplicate_in_flight', requestId: existing.requestId };
      }
      seq += 1;
      const requestId = seq;
      activeByTab.set(tabId, { url, requestId });
      return { accepted: true, requestId };
    },

    isLatest(tabId, requestId) {
      const existing = activeByTab.get(tabId);
      return Boolean(existing && existing.requestId === requestId);
    },

    finishRequest(tabId, requestId) {
      const existing = activeByTab.get(tabId);
      if (existing && existing.requestId === requestId) {
        activeByTab.delete(tabId);
      }
    },

    clearTab(tabId) {
      activeByTab.delete(tabId);
    },
  };
}

/**
 * Normalize an incoming navigation disposition safely, never downgrading a new-tab
 * or new-window intent to current-tab navigation.
 *
 * @param {unknown} raw
 * @returns {'current_tab' | 'same_frame' | 'new_tab' | 'new_tab_bg' | 'new_window'}
 */
export function normalizeDisposition(raw) {
  if (typeof raw === 'string' && VALID_DISPOSITIONS.has(raw)) {
    return raw;
  }
  return 'current_tab';
}
