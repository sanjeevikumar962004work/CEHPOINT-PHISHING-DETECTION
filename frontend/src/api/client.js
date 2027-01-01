/**
 * Centralized API client for the CEHPOINT FastAPI backend.
 *
 * Security notes:
 * - Admin API key is passed per request strictly from in-memory React state.
 * - Never reads or persists secrets in localStorage, sessionStorage, or VITE_* env vars.
 * - Handles both string and FastAPI/Pydantic validation-array `detail` error shapes.
 */

const RAW_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').trim();
export const API_BASE_URL = RAW_BASE_URL.replace(/\/+$/, '');

export class ApiError extends Error {
  constructor(message, { status = 0, code = 'unknown', rawDetail = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.rawDetail = rawDetail;
  }

  get isUnauthorized() {
    return this.status === 401;
  }

  get isRateLimited() {
    return this.status === 429;
  }

  get isNetworkError() {
    return this.code === 'network' || this.code === 'timeout';
  }
}

/**
 * Safely parse FastAPI `detail` payloads (string, validation array, or fallback).
 */
export function parseApiErrorDetail(payload, fallbackMessage) {
  if (!payload) return fallbackMessage;
  if (typeof payload === 'string') return payload;

  const { detail } = payload;
  if (typeof detail === 'string' && detail.trim()) {
    return detail.trim();
  }

  if (Array.isArray(detail) && detail.length > 0) {
    const messages = detail
      .map((item) => {
        if (typeof item === 'string') return item;
        if (!item || typeof item !== 'object') return null;
        const fieldPath = Array.isArray(item.loc)
          ? item.loc
              .filter((part) => part !== 'body' && part !== 'query' && part !== 'path')
              .join('.')
          : '';
        const msg = item.msg || item.message || 'Invalid value';
        return fieldPath ? `${fieldPath}: ${msg}` : msg;
      })
      .filter(Boolean);
    if (messages.length > 0) {
      return messages.join(' · ');
    }
  }

  if (typeof payload.message === 'string' && payload.message.trim()) {
    return payload.message.trim();
  }

  return fallbackMessage;
}

function buildUrl(path, query) {
  const fullPath = `${API_BASE_URL}${path}`;
  if (!query) return fullPath;
  const params = new URLSearchParams();
  Object.entries(query).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, String(value));
    }
  });
  const qs = params.toString();
  return qs ? `${fullPath}?${qs}` : fullPath;
}

async function request(
  path,
  {
    method = 'GET',
    query = null,
    body = undefined,
    apiKey = '',
    requiresAuth = false,
    timeoutMs = 10000,
    signal = undefined,
  } = {},
) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (requiresAuth && apiKey && apiKey.trim()) {
    headers['X-API-Key'] = apiKey.trim();
  }

  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  const handleExternalAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) {
      window.clearTimeout(timer);
      throw new ApiError('Request cancelled.', { code: 'aborted' });
    }
    signal.addEventListener('abort', handleExternalAbort, { once: true });
  }

  try {
    const response = await fetch(buildUrl(path, query), {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: 'no-store',
      signal: controller.signal,
    });

    if (response.status === 204) {
      return null;
    }

    const contentType = response.headers.get('content-type') || '';
    let data = null;
    if (contentType.includes('application/json')) {
      data = await response.json().catch(() => null);
    } else {
      const text = await response.text().catch(() => '');
      data = text ? { detail: text } : null;
    }

    if (!response.ok) {
      const fallback =
        response.status === 401
          ? 'Admin authentication required. Enter a valid X-API-Key.'
          : response.status === 404
            ? 'The requested resource was not found.'
            : response.status === 429
              ? 'Rate limit exceeded. Please wait briefly and try again.'
              : `Request failed with HTTP ${response.status}.`;
      throw new ApiError(parseApiErrorDetail(data, fallback), {
        status: response.status,
        code: response.status === 401 ? 'unauthorized' : 'http_error',
        rawDetail: data?.detail ?? null,
      });
    }

    return data;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err?.name === 'AbortError') {
      if (signal?.aborted) {
        throw new ApiError('Request cancelled.', { code: 'aborted' });
      }
      throw new ApiError(
        `Backend did not respond within ${(timeoutMs / 1000).toFixed(0)}s.`,
        { code: 'timeout' },
      );
    }
    throw new ApiError(
      'Unable to reach the CEHPOINT backend API. Confirm FastAPI is running on http://127.0.0.1:8000.',
      { code: 'network' },
    );
  } finally {
    window.clearTimeout(timer);
    if (signal) {
      signal.removeEventListener('abort', handleExternalAbort);
    }
  }
}

export const api = {
  // Public endpoints
  getHealth: (opts) => request('/health', opts),
  getModelStatus: (opts) => request('/api/v1/model/status', opts),
  getModelMetrics: (opts) => request('/api/v1/model/metrics', opts),
  scanUrl: (url, opts) =>
    request('/api/v1/scan', {
      ...opts,
      method: 'POST',
      body: { url, client_source: 'admin_console' },
    }),

  submitFeedback: (payload, opts) =>
    request('/api/v1/feedback', {
      ...opts,
      method: 'POST',
      body: {
        client_source: 'admin_console',
        ...payload,
      },
    }),

  // Admin-protected endpoints (X-API-Key sent only from memory)
  getStats: (apiKey, { recentLimit = 10, signal } = {}) =>
    request('/api/v1/stats', {
      apiKey,
      requiresAuth: true,
      query: { recent_limit: recentLimit },
      signal,
    }),

  getHistory: (apiKey, { limit = 20, offset = 0, verdict, decisionSource, signal } = {}) =>
    request('/api/v1/history', {
      apiKey,
      requiresAuth: true,
      query: {
        limit,
        offset,
        verdict,
        decision_source: decisionSource,
      },
      signal,
    }),

  getHistoryItem: (apiKey, scanId, { signal } = {}) =>
    request(`/api/v1/history/${encodeURIComponent(scanId)}`, {
      apiKey,
      requiresAuth: true,
      signal,
    }),

  getListEntries: (apiKey, listKind, { signal } = {}) =>
    request(`/api/v1/lists/${encodeURIComponent(listKind)}`, {
      apiKey,
      requiresAuth: true,
      signal,
    }),

  createListEntry: (apiKey, listKind, payload) =>
    request(`/api/v1/lists/${encodeURIComponent(listKind)}`, {
      method: 'POST',
      apiKey,
      requiresAuth: true,
      body: payload,
    }),

  deleteListEntry: (apiKey, listKind, entryId) =>
    request(`/api/v1/lists/${encodeURIComponent(listKind)}/${encodeURIComponent(entryId)}`, {
      method: 'DELETE',
      apiKey,
      requiresAuth: true,
    }),

  getFeedback: (apiKey, { limit = 20, offset = 0, status, signal } = {}) =>
    request('/api/v1/feedback', {
      apiKey,
      requiresAuth: true,
      query: { limit, offset, status },
      signal,
    }),

  updateFeedbackStatus: (apiKey, feedbackId, payload) =>
    request(`/api/v1/feedback/${encodeURIComponent(feedbackId)}`, {
      method: 'PATCH',
      apiKey,
      requiresAuth: true,
      body: payload,
    }),
};
