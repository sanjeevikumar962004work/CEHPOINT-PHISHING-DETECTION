/**
 * Shared runtime configuration and strict URL validators for the CEHPOINT MV3 extension.
 *
 * Security invariants:
 * - Zero admin API keys or secrets exist anywhere in extension code.
 * - Only explicit http:// and https:// URLs are accepted (never synthesizes a scheme).
 * - Never fetches, opens, or resolves submitted URLs.
 */

export const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000';
export const DEFAULT_SCAN_TIMEOUT_MS = 3000;
export const BYPASS_TTL_MS = 30000;
export const MAX_URL_LENGTH = 8192;
export const CLIENT_SOURCE = 'extension';

export const BRAND_PALETTE = Object.freeze({
  primaryBg: '#080A0D',
  secondaryBg: '#101318',
  cardBg: '#15191F',
  elevatedBg: '#1C222B',
  inputBg: '#11151B',
  primaryText: '#E8EDF3',
  secondaryText: '#A0AAB7',
  mutedText: '#737E8C',
  border: '#29313B',
  neutralUnverified: '#8993A1',
  warningRed: '#FF343F',
  cautionAmber: '#F5C84C',
  lowRiskGreen: '#20D878',
  verifiedGreen: '#20D878',
});

export const STORAGE_KEYS = Object.freeze({
  apiBaseUrl: 'cehpoint_api_base_url',
  warningPrefix: 'cehpoint_warning_',
  bypassPrefix: 'cehpoint_bypass_',
});

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

function hasControlOrWhitespace(value) {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 32 || code === 127) {
      return true;
    }
  }
  return false;
}

/**
 * Strictly validate an HTTP or HTTPS URL string without modifying or fetching it.
 *
 * @param {unknown} rawUrl
 * @param {{ maxLength?: number }} [options]
 * @returns {{ ok: true, url: string, normalizedUrl: string, origin: string, hostname: string, port: number | null } | { ok: false, error: string }}
 */
export function validateHttpUrl(rawUrl, { maxLength = MAX_URL_LENGTH } = {}) {
  if (typeof rawUrl !== 'string') {
    return { ok: false, error: 'URL must be a string.' };
  }

  const cleaned = rawUrl.trim();
  if (!cleaned) {
    return { ok: false, error: 'URL must not be empty.' };
  }
  if (cleaned.length > maxLength) {
    return { ok: false, error: `URL exceeds maximum allowed length of ${maxLength} characters.` };
  }
  if (hasControlOrWhitespace(cleaned)) {
    return { ok: false, error: 'URL must not contain whitespace or control characters.' };
  }
  if (!cleaned.includes('://')) {
    return { ok: false, error: 'URL must include an explicit http:// or https:// scheme.' };
  }

  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    return { ok: false, error: 'Malformed URL syntax.' };
  }

  const scheme = parsed.protocol.toLowerCase();
  if (scheme !== 'http:' && scheme !== 'https:') {
    return { ok: false, error: `Unsupported URL scheme "${scheme}"; only http and https are allowed.` };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!hostname) {
    return { ok: false, error: 'URL must contain a valid hostname.' };
  }

  let port = null;
  if (parsed.port) {
    const parsedPort = Number(parsed.port);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      return { ok: false, error: `URL port out of range: ${parsed.port}` };
    }
    port = parsedPort;
  }

  return {
    ok: true,
    url: cleaned,
    normalizedUrl: parsed.toString(),
    origin: parsed.origin,
    hostname,
    port,
  };
}

/**
 * Validate and normalize the configured CEHPOINT backend API base URL.
 * Rejects embedded credentials, queries, and fragments, and warns on non-loopback HTTP.
 *
 * @param {unknown} rawUrl
 * @returns {{ ok: true, baseUrl: string, originPattern: string, isLoopback: boolean, warning: string | null } | { ok: false, error: string }}
 */
export function validateApiBaseUrl(rawUrl) {
  const checked = validateHttpUrl(rawUrl, { maxLength: 512 });
  if (!checked.ok) {
    return checked;
  }

  const parsed = new URL(checked.url);
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Backend API URL must not embed credentials.' };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, error: 'Backend API URL must not include a query string or fragment.' };
  }

  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  const baseUrl = `${parsed.origin}${cleanPath}`;
  const isLoopback = LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  const warning =
    parsed.protocol === 'http:' && !isLoopback
      ? 'Insecure HTTP is configured for a non-loopback host; prefer HTTPS for remote backends.'
      : null;

  return {
    ok: true,
    baseUrl,
    originPattern: `${parsed.origin}/*`,
    isLoopback,
    warning,
  };
}

/**
 * Build a Chromium match pattern (`<origin>/*`) for optional host permission requests.
 *
 * @param {unknown} apiBaseUrl
 * @returns {string | null}
 */
export function toOriginPattern(apiBaseUrl) {
  const checked = validateApiBaseUrl(apiBaseUrl);
  return checked.ok ? checked.originPattern : null;
}
