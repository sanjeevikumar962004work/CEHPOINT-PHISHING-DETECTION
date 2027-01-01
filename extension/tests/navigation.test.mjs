import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  fetchScanVerdict,
  handleProceedWarning,
  handleScanLink,
} from '../background.js';
import {
  bypassStorageKey,
  createBypassToken,
  createRequestTracker,
  isBypassTokenValid,
  normalizeDisposition,
  warningStorageKey,
} from '../shared/navigation.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(__dirname, '..');

function createMemoryStorage() {
  const store = new Map();
  return {
    _store: store,
    async get(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      const out = {};
      for (const k of list) {
        if (store.has(k)) out[k] = store.get(k);
      }
      return out;
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) store.set(k, v);
    },
    async remove(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) store.delete(k);
    },
  };
}

function createFakeNav() {
  const calls = [];
  return {
    calls,
    tabsApi: {
      async update(tabId, info) {
        calls.push({ kind: 'update', tabId, ...info });
      },
      async create(info) {
        calls.push({ kind: 'create', ...info });
      },
    },
    windowsApi: {
      async create(info) {
        calls.push({ kind: 'window', ...info });
      },
    },
    runtimeApi: {
      getURL: (rel) => `chrome-extension://test-id/${rel}`,
    },
  };
}

test('bypass tokens enforce exact URL, 30s expiry, single-use, and block forbidden codes', () => {
  const now = 1_000_000;
  // Forbidden for verified malicious threat intelligence and blocklist overrides.
  assert.equal(
    createBypassToken({ url: 'https://bad.example/', policyCode: 'verified_threat_intel', nowMs: now }),
    null,
  );
  assert.equal(
    createBypassToken({ url: 'https://bad.example/', policyCode: 'blocklist_override', nowMs: now }),
    null,
  );

  // Eligible for uncertain / high_risk_ml / unverified.
  const token = createBypassToken({
    url: 'https://example.org/docs?page=2',
    policyCode: 'uncertain',
    nowMs: now,
    ttlMs: 30_000,
  });
  assert.ok(token);
  assert.equal(isBypassTokenValid(token, 'https://example.org/docs?page=2', now + 29_999), true);
  // Exact URL mismatch rejected.
  assert.equal(isBypassTokenValid(token, 'https://example.org/docs?page=3', now + 1000), false);
  assert.equal(isBypassTokenValid(token, 'https://example.org/docs', now + 1000), false);
  // Expiry rejected.
  assert.equal(isBypassTokenValid(token, 'https://example.org/docs?page=2', now + 30_000), false);
  // Used token rejected.
  assert.equal(
    isBypassTokenValid({ ...token, used: true }, 'https://example.org/docs?page=2', now + 1000),
    false,
  );
  // Forged forbidden token rejected.
  assert.equal(
    isBypassTokenValid(
      { ...token, policyCode: 'blocklist_override' },
      'https://example.org/docs?page=2',
      now + 1000,
    ),
    false,
  );
});

test('request tracker deduplicates identical clicks and supersedes stale async races', () => {
  const tr = createRequestTracker();
  const a1 = tr.startRequest(7, 'https://a.example/');
  assert.equal(a1.accepted, true);

  // Duplicate click on same URL while in-flight ignored.
  const aDup = tr.startRequest(7, 'https://a.example/');
  assert.equal(aDup.accepted, false);
  assert.equal(aDup.reason, 'duplicate_in_flight');

  // New click on different URL supersedes A1.
  const b1 = tr.startRequest(7, 'https://b.example/');
  assert.equal(b1.accepted, true);
  assert.equal(tr.isLatest(7, a1.requestId), false);
  assert.equal(tr.isLatest(7, b1.requestId), true);

  // Finishing stale A1 must NOT clear B1.
  tr.finishRequest(7, a1.requestId);
  assert.equal(tr.isLatest(7, b1.requestId), true);

  tr.finishRequest(7, b1.requestId);
  assert.equal(tr.isLatest(7, b1.requestId), false);
});

test('fetchScanVerdict handles timeout, network error, 429, 5xx, invalid JSON, and invalid schema safely', async () => {
  // Timeout
  const timeoutRes = await fetchScanVerdict('https://example.org/', {
    timeoutMs: 25,
    fetchImpl: () =>
      new Promise((_, reject) => {
        const err = new Error('aborted');
        err.name = 'AbortError';
        setTimeout(() => reject(err), 5);
      }),
  });
  assert.equal(timeoutRes.policy.code, 'unverified_unavailable');
  assert.equal(timeoutRes.policy.errorCode, 'timeout');
  assert.equal(timeoutRes.policy.reasons.length, 0);

  // Network failure
  const netRes = await fetchScanVerdict('https://example.org/', {
    fetchImpl: async () => {
      throw new TypeError('Failed to fetch');
    },
  });
  assert.equal(netRes.policy.code, 'unverified_unavailable');
  assert.equal(netRes.policy.errorCode, 'network_error');

  // HTTP 429
  const rlRes = await fetchScanVerdict('https://example.org/', {
    fetchImpl: async () => new Response(JSON.stringify({ detail: 'Rate limit exceeded.' }), { status: 429 }),
  });
  assert.equal(rlRes.policy.code, 'unverified_unavailable');
  assert.equal(rlRes.policy.errorCode, 'rate_limited');
  assert.equal(rlRes.policy.httpStatus, 429);

  // HTTP 500
  const srvRes = await fetchScanVerdict('https://example.org/', {
    fetchImpl: async () => new Response(JSON.stringify({ detail: 'Boom' }), { status: 500 }),
  });
  assert.equal(srvRes.policy.code, 'unverified_unavailable');
  assert.equal(srvRes.policy.errorCode, 'server_error');

  // Invalid JSON
  const badJsonRes = await fetchScanVerdict('https://example.org/', {
    fetchImpl: async () => new Response('<html>oops</html>', { status: 200 }),
  });
  assert.equal(badJsonRes.policy.code, 'unverified_unavailable');
  assert.equal(badJsonRes.policy.errorCode, 'invalid_json');

  // Invalid response schema
  const badSchemaRes = await fetchScanVerdict('https://example.org/', {
    fetchImpl: async () => new Response(JSON.stringify({ verdict: 'safe' }), { status: 200 }),
  });
  assert.equal(badSchemaRes.policy.code, 'unverified_unavailable');
  assert.equal(badSchemaRes.policy.errorCode, 'invalid_response');
});

test('handleProceedWarning refuses bypass for verified threat intel and blocklist overrides', async () => {
  const storageSession = createMemoryStorage();
  const nav = createFakeNav();

  for (const code of ['verified_threat_intel', 'blocklist_override']) {
    const id = `warn-${code}`;
    await storageSession.set({
      [warningStorageKey(id)]: {
        id,
        destinationUrl: 'https://bad.example/',
        disposition: 'new_tab',
        tabId: 1,
        policy: { code, allowBypass: false },
      },
    });
    const res = await handleProceedWarning({ id }, { storageSession, ...nav });
    assert.equal(res.ok, false);
    assert.equal(storageSession._store.has(bypassStorageKey('https://bad.example/')), false);
    assert.equal(nav.calls.length, 0);
  }
});

test('handleProceedWarning mints single-use 30s token preserving new_tab disposition', async () => {
  const storageSession = createMemoryStorage();
  const storageLocal = createMemoryStorage();
  const nav = createFakeNav();
  const url = 'https://example.org/docs';
  const id = 'warn-uncertain-1';
  const now = 2_000_000;

  await storageSession.set({
    [warningStorageKey(id)]: {
      id,
      destinationUrl: url,
      disposition: 'new_tab',
      tabId: 42,
      policy: { code: 'uncertain', allowBypass: true },
    },
  });

  // Proceed mints token and opens destination in NEW tab (not tabs.update!).
  const proceed = await handleProceedWarning(
    { id },
    { storageSession, ...nav, nowMs: now },
  );
  assert.equal(proceed.ok, true);
  assert.equal(nav.calls.length, 1);
  assert.equal(nav.calls[0].kind, 'create');
  assert.equal(nav.calls[0].active, true);
  assert.equal(nav.calls[0].url, url);

  // First click consumes single-use token without hitting backend fetchImpl.
  let fetchCalled = 0;
  const firstClick = await handleScanLink(
    { url, disposition: 'new_tab_bg' },
    { tab: { id: 42 }, frameId: 0 },
    {
      storageLocal,
      storageSession,
      ...nav,
      nowMs: now + 5_000,
      requestTracker: createRequestTracker(),
      badgeUpdater: async () => {},
      fetchImpl: async () => {
        fetchCalled += 1;
        throw new Error('Should not be called while token valid');
      },
    },
  );
  assert.equal(firstClick.status, 'bypassed');
  assert.equal(fetchCalled, 0);
  assert.equal(nav.calls[1].kind, 'create');
  assert.equal(nav.calls[1].active, false);

  // Second click finds token already consumed -> calls backend -> fails safely to Unverified.
  const secondClick = await handleScanLink(
    { url, disposition: 'current_tab' },
    { tab: { id: 42 }, frameId: 0 },
    {
      storageLocal,
      storageSession,
      ...nav,
      nowMs: now + 6_000,
      requestTracker: createRequestTracker(),
      badgeUpdater: async () => {},
      fetchImpl: async () => {
        fetchCalled += 1;
        throw new TypeError('offline');
      },
    },
  );
  assert.equal(fetchCalled, 1);
  assert.equal(secondClick.status, 'interstitial');
  assert.equal(secondClick.policy.code, 'unverified_unavailable');
});

test('normalizeDisposition preserves new-tab and new-window behavior', () => {
  assert.equal(normalizeDisposition('new_tab'), 'new_tab');
  assert.equal(normalizeDisposition('new_tab_bg'), 'new_tab_bg');
  assert.equal(normalizeDisposition('new_window'), 'new_window');
  assert.equal(normalizeDisposition('same_frame'), 'same_frame');
  assert.equal(normalizeDisposition('bogus'), 'current_tab');
});

test('Phase 2 files contain no innerHTML, no admin keys, and no content-script fetch', () => {
  for (const rel of ['background.js', 'content.js', 'shared/navigation.js']) {
    const src = fs.readFileSync(path.join(EXT_ROOT, rel), 'utf-8');
    assert.equal(/innerHTML|outerHTML|document\.write/i.test(src), false, rel);
    assert.equal(/CEHPOINT_ADMIN_API_KEY|X-API-Key/i.test(src), false, rel);
  }
  const contentSrc = fs.readFileSync(path.join(EXT_ROOT, 'content.js'), 'utf-8');
  assert.equal(/\bfetch\s*\(/.test(contentSrc), false, 'content.js must never call fetch()');
});
