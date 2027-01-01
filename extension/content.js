/**
 * CEHPOINT Chromium Manifest V3 content script.
 *
 * Security & navigation guarantees:
 * - Runs at `document_start` with capture-phase `click` and `auxclick` listeners.
 * - Resolves anchors inside open Shadow DOM trees via `event.composedPath()`.
 * - Preserves original tab/window behavior (`target="_blank"`, Ctrl/Cmd-click,
 *   middle-click, Shift-click) — never converts new-tab actions into current-tab navigation.
 * - Never performs network requests directly; delegates all API calls to background.js.
 * - Never uses unsafe HTML injection; status toast renders text-only inside a closed Shadow DOM.
 * - Suppresses duplicate clicks and ignores stale scan responses.
 */

(() => {
  'use strict';

  // Skip browser-internal or restricted pages cleanly.
  const proto = window.location?.protocol;
  if (proto !== 'http:' && proto !== 'https:') {
    return;
  }

  let toastHost = null;
  let toastTextEl = null;
  let toastTimer = null;
  let activeClickSeq = 0;
  const inFlightUrls = new Map();

  function ensureToast() {
    if (toastHost && toastHost.isConnected) {
      return toastTextEl;
    }
    toastHost = document.createElement('div');
    toastHost.setAttribute('data-cehpoint-toast', 'true');
    const shadow = toastHost.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = [
      '.cehpoint-toast {',
      '  position: fixed;',
      '  bottom: 18px;',
      '  right: 18px;',
      '  z-index: 2147483647;',
      '  display: inline-flex;',
      '  align-items: center;',
      '  gap: 8px;',
      '  padding: 9px 14px;',
      '  border-radius: 10px;',
      '  background: #15191F;',
      '  color: #E8EDF3;',
      '  border: 1px solid #29313B;',
      '  box-shadow: 0 10px 28px rgba(0, 0, 0, 0.65);',
      '  font: 600 12px/1.3 system-ui, -apple-system, Segoe UI, sans-serif;',
      '  pointer-events: none;',
      '  max-width: 340px;',
      '}',
      '.cehpoint-dot {',
      '  width: 8px;',
      '  height: 8px;',
      '  border-radius: 999px;',
      '  background: #E8EDF3;',
      '  flex-shrink: 0;',
      '}',
      '.cehpoint-toast[data-tone="error"] {',
      '  border-color: rgba(255, 52, 63, 0.7);',
      '  color: #FFE4E6;',
      '}',
      '.cehpoint-toast[data-tone="error"] .cehpoint-dot {',
      '  background: #FF343F;',
      '}',
    ].join('\n');

    const box = document.createElement('div');
    box.className = 'cehpoint-toast';
    box.setAttribute('role', 'status');
    box.setAttribute('aria-live', 'polite');

    const dot = document.createElement('span');
    dot.className = 'cehpoint-dot';
    dot.setAttribute('aria-hidden', 'true');

    toastTextEl = document.createElement('span');
    box.appendChild(dot);
    box.appendChild(toastTextEl);

    shadow.appendChild(style);
    shadow.appendChild(box);
    (document.documentElement || document.body)?.appendChild(toastHost);
    return toastTextEl;
  }

  function showToast(message, { tone = 'info', autoHideMs = 0 } = {}) {
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    const textEl = ensureToast();
    if (!textEl) return;
    textEl.parentElement?.setAttribute('data-tone', tone);
    textEl.textContent = message;
    if (autoHideMs > 0) {
      toastTimer = setTimeout(hideToast, autoHideMs);
    }
  }

  function hideToast() {
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    if (toastHost) {
      toastHost.remove();
      toastHost = null;
      toastTextEl = null;
    }
  }

  function findAnchorFromEvent(event) {
    if (typeof event.composedPath === 'function') {
      const path = event.composedPath();
      for (let i = 0; i < path.length; i += 1) {
        const node = path[i];
        if (
          node &&
          node.nodeType === 1 &&
          String(node.tagName).toLowerCase() === 'a' &&
          node.hasAttribute('href')
        ) {
          return node;
        }
      }
    }
    const target = event.target;
    if (target && typeof target.closest === 'function') {
      return target.closest('a[href]');
    }
    return null;
  }

  function isSameDocumentHashJump(parsed) {
    return (
      parsed.origin === window.location.origin &&
      parsed.pathname === window.location.pathname &&
      parsed.search === window.location.search &&
      Boolean(parsed.hash)
    );
  }

  function resolveDisposition(event, anchor) {
    const rawTarget = (anchor.getAttribute('target') || '').trim().toLowerCase();
    const inSubframe = window !== window.top;

    if (event.type === 'auxclick' && event.button === 1) {
      return 'new_tab_bg';
    }
    if (event.metaKey || event.ctrlKey) {
      return 'new_tab_bg';
    }
    if (event.shiftKey) {
      return 'new_window';
    }
    if (rawTarget === '_blank') {
      return 'new_tab';
    }
    if (rawTarget === '_top') {
      return 'current_tab';
    }
    if (inSubframe && (rawTarget === '' || rawTarget === '_self')) {
      return 'same_frame';
    }
    return 'current_tab';
  }

  function onLinkEvent(event) {
    if (event.defaultPrevented) return;
    if (event.type === 'click' && event.button !== 0) return;
    if (event.type === 'auxclick' && event.button !== 1) return;
    if (event.altKey) return; // Preserve browser Alt+click download behavior.

    const anchor = findAnchorFromEvent(event);
    if (!anchor) return;

    const rawHref = anchor.getAttribute('href');
    if (!rawHref || !rawHref.trim()) return;

    let parsed;
    try {
      parsed = new URL(rawHref, window.location.href);
    } catch {
      return;
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return;
    }
    if (isSameDocumentHashJump(parsed)) {
      return;
    }

    const destinationUrl = parsed.toString();
    const disposition = resolveDisposition(event, anchor);

    // Block native browser navigation immediately before asynchronous backend scan.
    event.preventDefault();
    event.stopImmediatePropagation();

    if (inFlightUrls.has(destinationUrl)) {
      showToast('Already checking this link…', { tone: 'info', autoHideMs: 1800 });
      return;
    }

    activeClickSeq += 1;
    const mySeq = activeClickSeq;
    inFlightUrls.set(destinationUrl, mySeq);
    showToast('Checking link with CEHPOINT…', { tone: 'info' });

    try {
      chrome.runtime.sendMessage(
        {
          type: 'SCAN_LINK',
          url: destinationUrl,
          disposition,
        },
        (response) => {
          if (inFlightUrls.get(destinationUrl) === mySeq) {
            inFlightUrls.delete(destinationUrl);
          }
          // Ignore stale responses if the user clicked a different link meanwhile.
          if (mySeq !== activeClickSeq) {
            return;
          }

          const lastErr = chrome.runtime.lastError;
          if (lastErr) {
            showToast('CEHPOINT extension error — link was not opened.', {
              tone: 'error',
              autoHideMs: 4000,
            });
            return;
          }

          if (!response || response.status === 'invalid_url') {
            showToast('Link could not be validated and was not opened.', {
              tone: 'error',
              autoHideMs: 3500,
            });
            return;
          }

          if (response.status === 'allow_in_frame' && response.url) {
            hideToast();
            window.location.assign(response.url);
            return;
          }

          if (response.status === 'stale_ignored' || response.status === 'duplicate_ignored') {
            return;
          }

          hideToast();
        },
      );
    } catch {
      if (inFlightUrls.get(destinationUrl) === mySeq) {
        inFlightUrls.delete(destinationUrl);
      }
      showToast('CEHPOINT unavailable — reload this page before retrying.', {
        tone: 'error',
        autoHideMs: 4000,
      });
    }
  }

  document.addEventListener('click', onLinkEvent, true);
  document.addEventListener('auxclick', onLinkEvent, true);
})();
