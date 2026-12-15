/**
 * Vite + React example showcasing Ace ID v0.2.6 capabilities:
 * - Cross-tab sync & resilient storage fallback
 * - Session health introspection & expiry warnings
 * - Origin-restricted authorized API fetch
 * - Silent session recovery on mount
 */
import { StrictMode, useEffect } from 'react';
import { createRoot } from 'react-dom/client';
import { AID, createSafeBrowserStorage } from 'ace-id';
import {
  AceIDProvider,
  useAceID,
  useAceIDActions,
  useAceIDSessionInfo,
} from 'ace-id/react';

const client = new AID({
  issuer: import.meta.env.VITE_ACE_ID_ISSUER ?? 'https://identity.ace-base.cc',
  clientId: import.meta.env.VITE_ACE_ID_CLIENT_ID ?? 'your-public-client-id',
  redirectUri: `${window.location.origin}/callback`,
  storage: createSafeBrowserStorage('local'),
  syncTabs: true,
  autoRefresh: true,
  expiryWarningSeconds: 60,
  debug: import.meta.env.DEV,
  hooks: {
    onExpiring: ({ remainingMs }) => {
      console.info(`Session expiring in ${Math.round(remainingMs / 1000)}s`);
    },
    onLogout: ({ reason }) => {
      console.info(`Signed out (${reason})`);
    },
  },
});

const apiFetch = client.createAuthorizedFetch({
  allowedOrigins: [import.meta.env.VITE_API_ORIGIN ?? window.location.origin],
});

function Dashboard() {
  const { user, isAuthenticated, isRefreshing, error } = useAceID();
  const info = useAceIDSessionInfo();
  const { signIn, signOut, recoverSession } = useAceIDActions();

  useEffect(() => {
    void recoverSession();
  }, [recoverSession]);

  if (!isAuthenticated) {
    return (
      <main>
        <h1>Ace ID + Vite</h1>
        {error && <p role="alert">{error.message}</p>}
        <button type="button" onClick={() => void signIn({ returnTo: '/' })}>
          Sign in
        </button>
      </main>
    );
  }

  return (
    <main>
      <h1>Welcome, {user?.name ?? user?.email ?? user?.sub}</h1>
      <p>
        Health: <strong>{info.health}</strong> ({isRefreshing ? 'refreshing…' : info.status})
      </p>
      <button
        type="button"
        onClick={() => void apiFetch('/api/me').then((r) => r.json()).then(console.log)}
      >
        Call protected API
      </button>
      <button type="button" onClick={() => void signOut()}>
        Sign out
      </button>
    </main>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <AceIDProvider client={client}>
      <Dashboard />
    </AceIDProvider>
  </StrictMode>,
);
