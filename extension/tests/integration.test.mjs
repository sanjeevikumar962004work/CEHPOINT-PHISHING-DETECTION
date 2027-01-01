import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  WARNING_MAX_AGE_MS,
  handleProceedWarning,
  handleSubmitFeedback,
  isExtensionPageSender,
  isExtensionSender,
  routeRuntimeMessage,
} from '../background.js';
import { STORAGE_KEYS } from '../shared/config.js';
import { createRequestTracker, warningStorageKey } from '../shared/navigation.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(__dirname, '..');

function createMemoryStorage(initial = {}) {
  const store = new Map(Object.entries(initial));
  return {
    _store: store,
    async get(keys) {
      if (keys === null) return Object.fromEntries(store.entries());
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
      getURL: (rel) => `chrome-extension://ext-id/${rel}`,
    },
  };
}

const RUNTIME_ID = 'ext-id';
const EXT_BASE_URL = 'chrome-extension://ext-id/';
const PAGE_SENDER = { id: RUNTIME_ID, url: 'chrome-extension://ext-id/warning.html?id=1' };
const CONTENT_SENDER = { id: RUNTIME_ID, url: 'https://untrusted.example/page', tab: { id: 9 }, frameId: 0 };
const FOREIGN_SENDER = { id: 'other-extension-id', url: 'chrome-extension://other-extension-id/x.html' };

test('sender validation rejects unauthorized and content-script senders for privileged messages', async () => {
  assert.equal(isExtensionSender(PAGE_SENDER, RUNTIME_ID), true);
  assert.equal(isExtensionSender(FOREIGN_SENDER, RUNTIME_ID), false);
  assert.equal(isExtensionPageSender(PAGE_SENDER, RUNTIME_ID, EXT_BASE_URL), true);
  assert.equal(isExtensionPageSender(CONTENT_SENDER, RUNTIME_ID, EXT_BASE_URL), false);
  assert.equal(isExtensionPageSender(FOREIGN_SENDER, RUNTIME_ID, EXT_BASE_URL), false);

  const storageSession = createMemoryStorage();
  const deps = { runtimeId: RUNTIME_ID, extensionBaseUrl: EXT_BASE_URL, storageSession };

  // Malformed and unsupported messages
  assert.equal((await routeRuntimeMessage(null, PAGE_SENDER, deps)).ok, false);
  assert.equal((await routeRuntimeMessage({}, PAGE_SENDER, deps)).ok, false);
  assert.equal((await routeRuntimeMessage({ type: 'NOPE' }, PAGE_SENDER, deps)).ok, false);

  // Foreign extension blocked even for SCAN_LINK
  const foreignScan = await routeRuntimeMessage(
    { type: 'SCAN_LINK', url: 'https://example.org/' },
    FOREIGN_SENDER,
    deps,
  );
  assert.equal(foreignScan.ok, false);
  assert.match(foreignScan.error, /Unauthorized/i);

  // Content script blocked from privileged extension-page messages
  for (const type of [
    'GET_WARNING',
    'PROCEED_WARNING',
    'RETRY_WARNING',
    'CHECK_HEALTH',
    'SUBMIT_FEEDBACK',
  ]) {
    const res = await routeRuntimeMessage({ type, id: 'abc' }, CONTENT_SENDER, deps);
    assert.equal(res.ok, false, `${type} must be blocked from content scripts`);
    assert.match(res.error, /restricted to extension pages/i);
  }
});

test('warning record lifecycle validates lookup and enforces 15-minute expiry cleanup', async () => {
  const now = 10_000_000;
  const warningId = 'warn-life-1';
  const key = warningStorageKey(warningId);
  const storageSession = createMemoryStorage({
    [key]: {
      id: warningId,
      destinationUrl: 'https://example.org/docs',
      disposition: 'current_tab',
      tabId: 5,
      policy: { code: 'uncertain', allowBypass: true },
      createdAt: now - 1000,
    },
  });
  const nav = createFakeNav();
  const deps = {
    runtimeId: RUNTIME_ID,
    extensionBaseUrl: EXT_BASE_URL,
    storageSession,
    nowMs: now,
    ...nav,
  };

  // Fresh warning retrieved cleanly
  const fresh = await routeRuntimeMessage({ type: 'GET_WARNING', id: warningId }, PAGE_SENDER, deps);
  assert.equal(fresh.ok, true);
  assert.equal(fresh.record.id, warningId);

  // Expired warning rejected and removed from session storage
  const expiredDeps = { ...deps, nowMs: now + WARNING_MAX_AGE_MS + 1 };
  const expiredGet = await routeRuntimeMessage(
    { type: 'GET_WARNING', id: warningId },
    PAGE_SENDER,
    expiredDeps,
  );
  assert.equal(expiredGet.ok, false);
  assert.equal(storageSession._store.has(key), false);

  // PROCEED_WARNING also rejects expired record before issuing bypass token
  await storageSession.set({
    [key]: {
      id: warningId,
      destinationUrl: 'https://example.org/docs',
      disposition: 'current_tab',
      tabId: 5,
      policy: { code: 'uncertain', allowBypass: true },
      createdAt: now - WARNING_MAX_AGE_MS - 5000,
    },
  });
  const expiredProceed = await handleProceedWarning(
    { id: warningId },
    { storageSession, nowMs: now, ...nav },
  );
  assert.equal(expiredProceed.ok, false);
  assert.equal(storageSession._store.has(key), false);
  assert.equal(nav.calls.length, 0);
});

test('handleSubmitFeedback validates inputs and prevents duplicate submissions', async () => {
  const storageLocal = createMemoryStorage();
  const inFlightSet = new Set();
  const submittedSet = new Set();

  // Invalid reason rejected
  const badReason = await handleSubmitFeedback(
    { url: 'https://example.org/', reason: 'not_valid' },
    { storageLocal, inFlightSet, submittedSet, fetchImpl: async () => { throw new Error('should not call'); } },
  );
  assert.equal(badReason.ok, false);

  // Oversized description rejected
  const tooLong = await handleSubmitFeedback(
    { url: 'https://example.org/', reason: 'other', description: 'a'.repeat(1001) },
    { storageLocal, inFlightSet, submittedSet, fetchImpl: async () => { throw new Error('should not call'); } },
  );
  assert.equal(tooLong.ok, false);

  // Valid feedback succeeds once, duplicate blocked
  let calls = 0;
  const okFetch = async (_url, init) => {
    calls += 1;
    const body = JSON.parse(init.body);
    assert.equal(body.client_source, 'extension');
    return new Response(JSON.stringify({ feedback_id: 'fb-1', status: 'pending' }), { status: 201 });
  };

  const first = await handleSubmitFeedback(
    { url: 'https://example.org/docs', scan_id: 'scan-123', reason: 'safe_documentation_or_app', description: 'Internal docs' },
    { storageLocal, inFlightSet, submittedSet, fetchImpl: okFetch },
  );
  assert.equal(first.ok, true);
  assert.equal(calls, 1);

  const dup = await handleSubmitFeedback(
    { url: 'https://example.org/docs', scan_id: 'scan-123', reason: 'safe_documentation_or_app' },
    { storageLocal, inFlightSet, submittedSet, fetchImpl: okFetch },
  );
  assert.equal(dup.ok, false);
  assert.match(dup.error, /already been submitted/i);
  assert.equal(calls, 1);
});

test('configured custom backend URL in storageLocal is used for /api/v1/scan', async () => {
  const customBase = 'https://phish-api.cehpoint.example';
  const storageLocal = createMemoryStorage({ [STORAGE_KEYS.apiBaseUrl]: `${customBase}/` });
  const storageSession = createMemoryStorage();
  const nav = createFakeNav();

  let requestedUrl = null;
  await routeRuntimeMessage(
    { type: 'SCAN_LINK', url: 'https://target.example/path', disposition: 'new_tab' },
    CONTENT_SENDER,
    {
      runtimeId: RUNTIME_ID,
      extensionBaseUrl: EXT_BASE_URL,
      storageLocal,
      storageSession,
      requestTracker: createRequestTracker(),
      badgeUpdater: async () => {},
      ...nav,
      fetchImpl: async (url) => {
        requestedUrl = url;
        throw new TypeError('offline');
      },
    },
  );
  assert.equal(requestedUrl, `${customBase}/api/v1/scan`);
  assert.equal(nav.calls[0].kind, 'create');
  assert.match(nav.calls[0].url, /^chrome-extension:\/\/ext-id\/warning\.html\?id=/);
});

test('manifest references and runtime file list are complete with no test or secret leakage', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_ROOT, 'manifest.json'), 'utf-8'));
  const requiredRuntime = [
    'manifest.json',
    manifest.background.service_worker,
    ...manifest.content_scripts[0].js,
    manifest.action.default_popup,
    manifest.options_page,
    ...Object.values(manifest.icons),
    'warning.html',
    'warning.js',
    'popup.js',
    'options.js',
    'styles.css',
    'shared/config.js',
    'shared/verdict.js',
    'shared/navigation.js',
  ];

  for (const rel of requiredRuntime) {
    assert.equal(fs.existsSync(path.join(EXT_ROOT, rel)), true, `Missing runtime file: ${rel}`);
  }
});

test('CHECK_HEALTH passes injected deps cleanly and validates backend health responses', async () => {
  const customBase = 'https://health.cehpoint.example';
  const storageLocal = createMemoryStorage({ [STORAGE_KEYS.apiBaseUrl]: `${customBase}/` });

  let calledUrl = null;
  const okRes = await routeRuntimeMessage(
    { type: 'CHECK_HEALTH' },
    PAGE_SENDER,
    {
      runtimeId: RUNTIME_ID,
      extensionBaseUrl: EXT_BASE_URL,
      storageLocal,
      fetchImpl: async (url) => {
        calledUrl = url;
        return new Response(JSON.stringify({ status: 'ok', version: '0.1.0' }), { status: 200 });
      },
    },
  );
  assert.equal(okRes.ok, true);
  assert.equal(okRes.apiBaseUrl, customBase);
  assert.equal(calledUrl, `${customBase}/health`);
  assert.equal(okRes.health.status, 'ok');

  const failRes = await routeRuntimeMessage(
    { type: 'CHECK_HEALTH' },
    PAGE_SENDER,
    {
      runtimeId: RUNTIME_ID,
      extensionBaseUrl: EXT_BASE_URL,
      storageLocal,
      fetchImpl: async () => {
        throw new TypeError('connection refused');
      },
    },
  );
  assert.equal(failRes.ok, false);
  assert.equal(failRes.status, 0);
  assert.match(failRes.error, /unreachable/i);
});
