import { useCallback, useEffect, useState } from 'react';
import { api } from './api/client.js';
import { AuthModal } from './components/AuthModal.jsx';
import { ScanDrawer } from './components/ScanDrawer.jsx';
import { Sidebar } from './components/Sidebar.jsx';
import { StatusBanner } from './components/StatusBanner.jsx';
import { ToastStack } from './components/Toast.jsx';
import { Topbar } from './components/Topbar.jsx';
import { useAuth } from './context/AuthContext.jsx';
import { FeedbackPage } from './pages/FeedbackPage.jsx';
import { HistoryPage } from './pages/HistoryPage.jsx';
import { ListsPage } from './pages/ListsPage.jsx';
import { ModelPage } from './pages/ModelPage.jsx';
import { OverviewPage } from './pages/OverviewPage.jsx';
import { ScannerPage } from './pages/ScannerPage.jsx';

export default function App() {
  const { hasApiKey, promptForAuth } = useAuth();

  const [activePage, setActivePage] = useState('overview');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState(null);
  const [modelStatus, setModelStatus] = useState(null);
  const [refreshToken, setRefreshToken] = useState(0);
  const [refreshing, setRefreshing] = useState(false);
  const [pendingFeedbackCount, setPendingFeedbackCount] = useState(0);

  // Slide-over scan inspection drawer state (by ID from history OR live scan object)
  const [inspectedScanId, setInspectedScanId] = useState(null);
  const [inspectedLiveRecord, setInspectedLiveRecord] = useState(null);

  // Toast notifications
  const [toasts, setToasts] = useState([]);

  const addToast = useCallback((type, message) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, type, message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 4500);
  }, []);

  const dismissToast = useCallback((id) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const fetchSystemStatus = useCallback((signal) => {
    return Promise.all([
      api.getHealth({ signal }),
      api.getModelStatus({ signal }),
    ])
      .then(([healthRes, modelRes]) => {
        setHealth(healthRes);
        setHealthError(null);
        setModelStatus(modelRes);
      })
      .catch((err) => {
        if (err.code === 'aborted') return;
        setHealthError(err);
      });
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    fetchSystemStatus(controller.signal);
    return () => controller.abort();
  }, [fetchSystemStatus, refreshToken]);

  useEffect(() => {
    let lastSync = Date.now();
    const handleVisibility = () => {
      if (document.visibilityState === 'visible' && Date.now() - lastSync > 3000) {
        lastSync = Date.now();
        setRefreshToken((t) => t + 1);
      }
    };
    document.addEventListener('visibilitychange', handleVisibility);
    return () => document.removeEventListener('visibilitychange', handleVisibility);
  }, []);

  const handleRefresh = () => {
    setRefreshing(true);
    setRefreshToken((t) => t + 1);
    window.setTimeout(() => setRefreshing(false), 450);
  };

  const handleInspectScanId = useCallback((scanId) => {
    setInspectedLiveRecord(null);
    setInspectedScanId(scanId);
  }, []);

  const handleInspectLiveRecord = useCallback((record) => {
    setInspectedScanId(null);
    setInspectedLiveRecord(record);
  }, []);

  const handleCloseDrawer = useCallback(() => {
    setInspectedScanId(null);
    setInspectedLiveRecord(null);
  }, []);

  const handleScanCompleted = useCallback(
    (result) => {
      addToast('info', `Scan completed: ${result.verdict.replace('_', ' ')} (${result.decision_source.replaceAll('_', ' ')})`);
      setRefreshToken((t) => t + 1);
    },
    [addToast],
  );

  const handleFeedbackSubmitted = useCallback(() => {
    addToast('success', 'Feedback submitted for analyst review (allowlist unchanged).');
    setRefreshToken((t) => t + 1);
  }, [addToast]);

  return (
    <div className="flex min-h-screen bg-obsidian text-crisp">
      <Sidebar
        activePage={activePage}
        onSelectPage={setActivePage}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        pendingFeedbackCount={pendingFeedbackCount}
        backendVersion={health?.version || null}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          activePage={activePage}
          health={health}
          healthError={healthError}
          modelStatus={modelStatus}
          hasApiKey={hasApiKey}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onOpenAuth={() => promptForAuth(null)}
          onRefresh={handleRefresh}
          refreshing={refreshing}
        />

        <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-5 px-4 py-5 sm:px-6 sm:py-6">
          {healthError && (
            <div
              role="alert"
              className="rounded-xl border border-danger/45 bg-danger/12 px-4 py-3 text-xs text-danger-text"
            >
              <strong className="font-semibold text-danger-soft">Backend unreachable:</strong>{' '}
              {healthError.message}
            </div>
          )}

          <StatusBanner
            health={health}
            modelStatus={modelStatus}
            hasApiKey={hasApiKey}
            onNavigateModel={() => setActivePage('model')}
            onOpenAuth={() => promptForAuth(null)}
          />

          {activePage === 'overview' && (
            <OverviewPage
              refreshToken={refreshToken}
              onNavigate={setActivePage}
              onInspectScan={handleInspectScanId}
              onPendingCountChange={setPendingFeedbackCount}
            />
          )}

          {activePage === 'scanner' && (
            <ScannerPage
              modelStatus={modelStatus}
              onScanCompleted={handleScanCompleted}
              onInspectLiveResult={handleInspectLiveRecord}
            />
          )}

          {activePage === 'history' && (
            <HistoryPage
              refreshToken={refreshToken}
              onInspectScan={handleInspectScanId}
            />
          )}

          {activePage === 'lists' && (
            <ListsPage refreshToken={refreshToken} onToast={addToast} />
          )}

          {activePage === 'feedback' && (
            <FeedbackPage
              refreshToken={refreshToken}
              onInspectScan={handleInspectScanId}
              onPendingCountChange={setPendingFeedbackCount}
              onToast={addToast}
            />
          )}

          {activePage === 'model' && <ModelPage refreshToken={refreshToken} />}
        </main>

        <footer className="border-t border-border-graphite px-6 py-3 text-[11px] text-muted-text">
          <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-2">
            <span>
              CEHPOINT Phishing Detection Platform · Offline Lexical & Policy Console
            </span>
            <span>
              Low risk is never proof of safety · Benchmark metrics are not production guarantees
            </span>
          </div>
        </footer>
      </div>

      <ScanDrawer
        scanId={inspectedScanId}
        liveRecord={inspectedLiveRecord}
        onClose={handleCloseDrawer}
        onFeedbackSubmitted={handleFeedbackSubmitted}
      />

      <AuthModal adminAuthEnabled={health?.admin_auth_enabled ?? null} />
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
