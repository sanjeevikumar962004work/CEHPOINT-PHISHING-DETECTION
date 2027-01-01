/**
 * CEHPOINT MV3 options page controller.
 * Strictly validates custom backend origins, requests optional host permissions
 * via chrome.permissions.request, saves to chrome.storage.local, and tests
 * live connectivity through the background service worker.
 */

import {
  DEFAULT_API_BASE_URL,
  STORAGE_KEYS,
  validateApiBaseUrl,
} from './shared/config.js';

const DEFAULT_GRANTED_ORIGINS = Object.freeze(
  new Set(['http://127.0.0.1:8000/*', 'http://localhost:8000/*']),
);

/**
 * Pure validation helper for options input (unit-testable in Node).
 *
 * @param {unknown} rawValue
 */
export function evaluateOptionsInput(rawValue) {
  const checked = validateApiBaseUrl(rawValue);
  if (!checked.ok) {
    return {
      ok: false,
      error: checked.error,
      needsOptionalPermission: false,
    };
  }
  return {
    ok: true,
    baseUrl: checked.baseUrl,
    originPattern: checked.originPattern,
    isLoopback: checked.isLoopback,
    warning: checked.warning,
    needsOptionalPermission: !DEFAULT_GRANTED_ORIGINS.has(checked.originPattern),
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
      resolve(response || { ok: false, error: 'Empty response from background worker.' });
    });
  });
}

function setBanner(el, tone, message) {
  el.className = `notice ${tone}`;
  el.textContent = message;
  el.classList.remove('hidden');
}

async function initOptionsPage() {
  const input = document.getElementById('api-url-input');
  const warningEl = document.getElementById('url-warning');
  const saveStatusEl = document.getElementById('save-status');
  const testResultEl = document.getElementById('test-result');
  const saveBtn = document.getElementById('save-btn');
  const testBtn = document.getElementById('test-btn');
  const restoreBtn = document.getElementById('restore-btn');

  const stored = await chrome.storage.local.get([STORAGE_KEYS.apiBaseUrl]);
  input.value = stored?.[STORAGE_KEYS.apiBaseUrl] || DEFAULT_API_BASE_URL;

  const updateLiveWarning = () => {
    const res = evaluateOptionsInput(input.value);
    if (res.ok && res.warning) {
      setBanner(warningEl, 'notice-amber', res.warning);
    } else {
      warningEl.classList.add('hidden');
    }
  };
  input.addEventListener('input', updateLiveWarning);
  updateLiveWarning();

  document.getElementById('options-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    saveStatusEl.classList.add('hidden');

    const res = evaluateOptionsInput(input.value);
    if (!res.ok) {
      setBanner(saveStatusEl, 'notice-danger', res.error);
      return;
    }

    saveBtn.disabled = true;
    try {
      if (res.needsOptionalPermission && chrome?.permissions?.request) {
        const alreadyGranted = await chrome.permissions.contains({ origins: [res.originPattern] });
        if (!alreadyGranted) {
          const granted = await chrome.permissions.request({ origins: [res.originPattern] });
          if (!granted) {
            setBanner(
              saveStatusEl,
              'notice-amber',
              `Host permission denied for ${res.originPattern}. Settings were not saved.`,
            );
            return;
          }
        }
      }

      await chrome.storage.local.set({ [STORAGE_KEYS.apiBaseUrl]: res.baseUrl });
      input.value = res.baseUrl;
      updateLiveWarning();
      setBanner(saveStatusEl, 'notice-green', `Saved backend URL: ${res.baseUrl}`);
    } catch (err) {
      setBanner(
        saveStatusEl,
        'notice-danger',
        `Unable to save settings: ${err?.message || String(err)}`,
      );
    } finally {
      saveBtn.disabled = false;
    }
  });

  testBtn.addEventListener('click', async () => {
    testBtn.disabled = true;
    testResultEl.classList.add('hidden');
    try {
      const res = await sendRuntimeMessage({ type: 'CHECK_HEALTH' });
      if (res?.ok) {
        const version = res.health?.version || 'unknown';
        const modelStatus = res.health?.model_status || 'unknown';
        const authFlag = res.health?.admin_auth_enabled ? 'enabled' : 'disabled (local dev)';
        setBanner(
          testResultEl,
          modelStatus === 'ready' ? 'notice-green' : 'notice-amber',
          `Connected to ${res.apiBaseUrl} · API v${version} · model_status: ${modelStatus} · admin auth: ${authFlag}`,
        );
      } else {
        setBanner(
          testResultEl,
          'notice-danger',
          `Connection failed for ${res?.apiBaseUrl || 'configured backend'}: ${res?.error || 'unreachable'}`,
        );
      }
    } finally {
      testBtn.disabled = false;
    }
  });

  restoreBtn.addEventListener('click', async () => {
    await chrome.storage.local.set({ [STORAGE_KEYS.apiBaseUrl]: DEFAULT_API_BASE_URL });
    input.value = DEFAULT_API_BASE_URL;
    updateLiveWarning();
    testResultEl.classList.add('hidden');
    setBanner(saveStatusEl, 'notice-green', `Restored default backend URL: ${DEFAULT_API_BASE_URL}`);
  });
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', initOptionsPage);
}
