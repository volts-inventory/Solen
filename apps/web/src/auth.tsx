// Org-token auth context.
//
// The console is single-tenant per browser session — one operator, one
// org token at a time. We store it in localStorage so a refresh keeps the
// session, and expose it via context so components don't reach into
// localStorage directly.

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { ApiError, getStoredToken, probeToken, setStoredToken } from './api/client';

interface AuthContextValue {
  token: string | null;
  ready: boolean;
  signIn: (token: string) => Promise<void>;
  signOut: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(() => getStoredToken());
  const [ready, setReady] = useState(false);

  // Validate any *stored* token exactly once on mount so we don't render the
  // app shell with a stale token (e.g. one rotated out from under us). We
  // deliberately run this only on mount (empty deps): a token set via signIn
  // has already been validated by probeToken, and re-probing it here would be
  // redundant — worse, a transient 401 on that second probe could sign the
  // operator straight back out.
  useEffect(() => {
    let cancelled = false;
    const stored = getStoredToken();
    if (!stored) {
      setReady(true);
      return;
    }
    probeToken(stored)
      .then((ok) => {
        if (cancelled) return;
        if (!ok) {
          setStoredToken(null);
          setToken(null);
        }
        setReady(true);
      })
      .catch((e) => {
        if (cancelled) return;
        // A genuine NETWORK failure (fetch throws a TypeError when it can't
        // reach the backend at all) or a TRANSIENT server condition — a 5xx
        // (e.g. a gateway 502/503 in front of a restarting backend) or a 429
        // (rate-limited/overloaded) — means the session couldn't be verified,
        // not that the token is bad: keep it and let the calling page surface
        // the failure on a real request. A genuine 4xx (e.g. 404/400 from a
        // misconfigured proxy) IS a failed validation — sign out so a bad token
        // can't silently linger. (401/403 already resolve to ok=false above,
        // clearing the token.)
        const transient = e instanceof ApiError && (e.status >= 500 || e.status === 429);
        if (e instanceof TypeError || transient) {
          setReady(true);
          return;
        }
        setStoredToken(null);
        setToken(null);
        setReady(true);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const signIn = useCallback(async (next: string) => {
    const ok = await probeToken(next);
    if (!ok) {
      throw new Error('Unknown org token.');
    }
    setStoredToken(next);
    setToken(next);
  }, []);

  const signOut = useCallback(() => {
    setStoredToken(null);
    setToken(null);
  }, []);

  const value = useMemo(
    () => ({ token, ready, signIn, signOut }),
    [token, ready, signIn, signOut],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}
