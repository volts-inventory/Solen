import { Navigate, NavLink, Route, Routes, useLocation } from 'react-router-dom';
import type { ReactNode } from 'react';

import { useAuth } from './auth';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { AgentsPage } from './pages/AgentsPage';
import { AgentDossierPage } from './pages/AgentDossierPage';
import { AlertsPage } from './pages/AlertsPage';
import { AlertDetailPage } from './pages/AlertDetailPage';
import { SettingsPage } from './pages/SettingsPage';

function RequireAuth({ children }: { children: ReactNode }) {
  const { token, ready } = useAuth();
  const location = useLocation();
  if (!ready) {
    return <div className="center muted">Loading…</div>;
  }
  if (!token) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  return <>{children}</>;
}

function Shell({ children }: { children: ReactNode }) {
  const { signOut } = useAuth();
  return (
    <div className="app-shell">
      <nav className="top">
        <span className="brand">Solen</span>
        <NavLink to="/" end>Overview</NavLink>
        <NavLink to="/agents">Agents</NavLink>
        <NavLink to="/alerts">Alerts</NavLink>
        <NavLink to="/settings">Settings</NavLink>
        <span className="spacer" />
        <button className="secondary" onClick={signOut}>Sign out</button>
      </nav>
      <main className="page">{children}</main>
    </div>
  );
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/"
        element={
          <RequireAuth>
            <Shell>
              <OverviewPage />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/agents"
        element={
          <RequireAuth>
            <Shell>
              <AgentsPage />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/agents/:id"
        element={
          <RequireAuth>
            <Shell>
              <AgentDossierPage />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/alerts"
        element={
          <RequireAuth>
            <Shell>
              <AlertsPage />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/alerts/:id"
        element={
          <RequireAuth>
            <Shell>
              <AlertDetailPage />
            </Shell>
          </RequireAuth>
        }
      />
      <Route
        path="/settings"
        element={
          <RequireAuth>
            <Shell>
              <SettingsPage />
            </Shell>
          </RequireAuth>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
