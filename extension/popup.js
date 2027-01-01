/**
 * CEHPOINT MV3 popup controller.
 * Displays live backend health, protection state, model status, and genuine
 * session warning records — never invents scan statistics or stores admin keys.
 */

import { DEFAULT_API_BASE_URL, STORAGE_KEYS } from './shared/config.js';

function sendRuntimeMessage(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (response) => {
      const err = chrome.runtime.lastError;
      if (err) {
        resolve({ ok: false, error: err.message || 'Extension messaging failed.' });
        return;
      }
      resolve(response || { ok: false, error: 'No response from background service worker.' });
    });
  });
}

async function loadRecentSessionAlerts() {
  const listEl = document.getElementById('recent-list');
  const emptyEl = document.getElementById('recent-empty');
  listEl.textContent = '';

  try {
    const all = await chrome.storage.session.get(null);
    const records = Object.entries(all || {})
      .filter(([key, val]) => key.startsWith(STORAGE_KEYS.warningPrefix) && val?.destinationUrl)
      .map(([, val]) => val)
      .sort((a, b) => Number(b.createdAt || 0) - Number(a.createdAt || 0))
      .slice(0, 3);

    if (records.length === 0) {
      emptyEl.textContent = 'No warning or caution alerts recorded in this browser session.';
      emptyEl.classList.remove('hidden');
      return;
    }

    emptyEl.classList.add('hidden');
    for (const rec of records) {
      const box = document.createElement('div');
      box.className = 'recent-item';

      const urlEl = document.createElement('p');
      urlEl.className = 'recent-url';
      urlEl.textContent = rec.destinationUrl;
      urlEl.title = rec.destinationUrl;

      const meta = document.createElement('div');
      meta.className = 'row small muted';

      const labelEl = document.createElement('span');
      labelEl.textContent = rec.policy?.label || 'Check';

      const timeEl = document.createElement('span');
      timeEl.className = 'mono';
      timeEl.textContent = rec.createdAt ? new Date(rec.createdAt).toLocaleTimeString() : '—';

      meta.appendChild(labelEl);
      meta.appendChild(timeEl);
      box.appendChild(urlEl);
      box.appendChild(meta);
      listEl.appendChild(box);
    }
  } catch {
    emptyEl.textContent = 'Session alert history is currently unavailable.';
    emptyEl.classList.remove('hidden');
  }
}

async function refreshPopup() {
  const badge = document.getElementById('protection-badge');
  const badgeText = document.getElementById('protection-text');
  const healthEl = document.getElementById('health-status');
  const urlEl = document.getElementById('backend-url');
  const modelEl = document.getElementById('model-status');
  const detailEl = document.getElementById('health-detail');

  badge.className = 'badge badge-caution';
  badgeText.textContent = 'Checking…';
  detailEl.classList.add('hidden');

  const stored = await chrome.storage.local.get([STORAGE_KEYS.apiBaseUrl]);
  urlEl.textContent = stored?.[STORAGE_KEYS.apiBaseUrl] || DEFAULT_API_BASE_URL;

  const res = await sendRuntimeMessage({ type: 'CHECK_HEALTH' });
  if (res?.ok) {
    const modelStatus = res.health?.model_status || 'unknown';
    healthEl.textContent = `Connected (v${res.health?.version || '?'})`;
    modelEl.textContent = modelStatus;
    urlEl.textContent = res.apiBaseUrl || urlEl.textContent;

    if (modelStatus === 'ready') {
      badge.className = 'badge badge-low';
      badgeText.textContent = 'Active';
    } else if (modelStatus === 'experimental_ready') {
      badge.className = 'badge badge-caution';
      badgeText.textContent = 'Experimental';
      detailEl.className = 'notice notice-amber small';
      detailEl.textContent =
        'Backend is running an EXPERIMENTAL benchmark ML model (production_ready=false) with known shortcut-bias limitations. Not verified protection.';
      detailEl.classList.remove('hidden');
    } else {
      badge.className = 'badge badge-caution';
      badgeText.textContent = 'Limited';
      detailEl.className = 'notice notice-amber small';
      detailEl.textContent =
        'Backend is online, but no approved production ML model is loaded (model_unavailable). Non-listed links trigger Uncertain / Caution.';
      detailEl.classList.remove('hidden');
    }
  } else {
    badge.className = 'badge badge-danger';
    badgeText.textContent = 'Offline';
    healthEl.textContent = 'Unreachable';
    modelEl.textContent = 'unavailable';
    detailEl.className = 'notice notice-danger small';
    detailEl.textContent = res?.error || 'Unable to reach backend. Clicks will show Unverified.';
    detailEl.classList.remove('hidden');
  }

  await loadRecentSessionAlerts();
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('options-btn').addEventListener('click', () => {
      if (chrome?.runtime?.openOptionsPage) {
        chrome.runtime.openOptionsPage();
      }
    });
    document.getElementById('refresh-btn').addEventListener('click', refreshPopup);
    refreshPopup();
  });
}
