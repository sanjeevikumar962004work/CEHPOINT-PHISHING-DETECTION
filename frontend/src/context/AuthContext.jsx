import { createContext, useCallback, useContext, useMemo, useState } from 'react';

const AuthContext = createContext(null);

/**
 * Holds the Admin X-API-Key strictly in React memory.
 * Never persists to localStorage, sessionStorage, cookies, or Vite env variables.
 */
export function AuthProvider({ children }) {
  const [apiKey, setApiKeyState] = useState('');
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authError, setAuthError] = useState(null);
  const [authRevision, setAuthRevision] = useState(0);

  const setApiKey = useCallback((nextKey) => {
    setApiKeyState((nextKey || '').trim());
    setAuthError(null);
    setAuthRevision((rev) => rev + 1);
  }, []);

  const clearApiKey = useCallback(() => {
    setApiKeyState('');
    setAuthError(null);
    setAuthRevision((rev) => rev + 1);
  }, []);

  const promptForAuth = useCallback((message = null) => {
    if (message) setAuthError(message);
    setAuthModalOpen(true);
  }, []);

  const closeAuthModal = useCallback(() => {
    setAuthModalOpen(false);
  }, []);

  const value = useMemo(
    () => ({
      apiKey,
      hasApiKey: apiKey.length > 0,
      authRevision,
      authModalOpen,
      authError,
      setAuthError,
      setApiKey,
      clearApiKey,
      promptForAuth,
      closeAuthModal,
    }),
    [
      apiKey,
      authRevision,
      authModalOpen,
      authError,
      setApiKey,
      clearApiKey,
      promptForAuth,
      closeAuthModal,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside <AuthProvider>.');
  }
  return ctx;
}
