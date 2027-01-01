import { useEffect, useRef, useState } from 'react';
import { Eye, EyeOff, KeyRound, Lock, ShieldCheck, Trash2, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext.jsx';

export function AuthModal({ adminAuthEnabled }) {
  const {
    apiKey,
    hasApiKey,
    authModalOpen,
    authError,
    setApiKey,
    clearApiKey,
    closeAuthModal,
  } = useAuth();

  const [draft, setDraft] = useState('');
  const [reveal, setReveal] = useState(false);
  const inputRef = useRef(null);

  useEffect(() => {
    if (!authModalOpen) return undefined;
    setDraft(apiKey);
    setReveal(false);
    const id = window.setTimeout(() => inputRef.current?.focus(), 40);
    const onKeyDown = (event) => {
      if (event.key === 'Escape') closeAuthModal();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.clearTimeout(id);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [authModalOpen, apiKey, closeAuthModal]);

  if (!authModalOpen) return null;

  const handleSubmit = (event) => {
    event.preventDefault();
    setApiKey(draft);
    closeAuthModal();
  };

  const handleClear = () => {
    setDraft('');
    clearApiKey();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-obsidian/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
      onClick={closeAuthModal}
    >
      <div
        className="soc-card w-full max-w-md rounded-lg border-border-graphite p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-border-graphite bg-elevated text-crisp">
              <KeyRound className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h2 id="auth-modal-title" className="text-base font-semibold text-crisp">
                Admin API Key
              </h2>
              <p className="text-xs text-slate-text">
                Sent via <code className="font-mono text-crisp">X-API-Key</code> on admin routes
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={closeAuthModal}
            aria-label="Close authentication modal"
            className="rounded-lg p-1 text-slate-text transition hover:bg-elevated hover:text-crisp"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-4 rounded-lg border border-border-graphite bg-charcoal px-3.5 py-2.5 text-xs text-slate-text">
          <div className="flex items-center gap-2 font-medium text-crisp">
            <Lock className="h-3.5 w-3.5 text-slate-text" aria-hidden="true" />
            Memory-only credential handling
          </div>
          <p className="mt-1 leading-relaxed text-slate-text">
            This key lives solely in JavaScript runtime memory for this tab session. It is never
            written to <code className="font-mono text-crisp">localStorage</code>, cookies,
            Vite env vars, or shared with the browser extension.
          </p>
        </div>

        {adminAuthEnabled === false && (
          <div className="mt-3 rounded-lg border border-warning/35 bg-warning/10 px-3.5 py-2 text-xs text-warning-soft">
            Backend reports <code className="font-mono">admin_auth_enabled: false</code> (local
            dev mode). Set <code className="font-mono">CEHPOINT_ADMIN_API_KEY</code> on the server
            to enforce protection.
          </div>
        )}

        {authError && (
          <div
            role="alert"
            className="mt-3 rounded-lg border border-danger/45 bg-danger/12 px-3.5 py-2 text-xs text-danger-text"
          >
            {authError}
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          <div>
            <label
              htmlFor="admin-api-key-input"
              className="block text-xs font-medium text-crisp"
            >
              CEHPOINT_ADMIN_API_KEY value
            </label>
            <div className="relative mt-1.5">
              <input
                ref={inputRef}
                id="admin-api-key-input"
                type={reveal ? 'text' : 'password'}
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                autoComplete="off"
                spellCheck="false"
                placeholder="Paste admin API key…"
                className="w-full rounded-lg border border-border-graphite bg-input-bg py-2.5 pr-10 pl-3 font-mono text-xs text-crisp placeholder-muted-text transition focus:border-crisp focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setReveal((prev) => !prev)}
                aria-label={reveal ? 'Hide API key' : 'Show API key'}
                className="absolute inset-y-0 right-2 flex items-center text-slate-text hover:text-crisp"
              >
                {reveal ? (
                  <EyeOff className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Eye className="h-4 w-4" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            {hasApiKey ? (
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center gap-1.5 rounded-lg border border-border-graphite px-3 py-2 text-xs font-medium text-slate-text transition hover:border-danger/50 hover:bg-danger/12 hover:text-danger-soft"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                Clear from memory
              </button>
            ) : (
              <span className="text-[11px] text-muted-text">Cleared automatically on refresh</span>
            )}

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={closeAuthModal}
                className="rounded-lg border border-border-graphite bg-elevated px-3.5 py-2 text-xs font-medium text-crisp transition hover:border-muted-text"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="inline-flex items-center gap-1.5 rounded-lg bg-crisp px-3.5 py-2 text-xs font-semibold text-obsidian transition hover:bg-white"
              >
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                Apply Key
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
