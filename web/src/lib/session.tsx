// Who is signed in, in this browser tab.
//
// The unlocked keys and the login token are kept in sessionStorage: they
// survive a page reload, belong to this tab only, and are gone when the tab
// closes or the user signs out. They are never written to localStorage.

import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { configure, sendJson, setToken } from './api';
import { fromSecrets, Identity, toSecrets } from './keys';

const STORE = 'secureshare.session';

interface SessionValue {
  identity: Identity | null;
  ready: boolean;
  start: (identity: Identity, token: string) => void;
  end: (everywhere?: boolean) => Promise<void>;
}

const SessionContext = createContext<SessionValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [ready, setReady] = useState(false);

  const clear = useCallback(() => {
    sessionStorage.removeItem(STORE);
    setToken(null);
    setIdentity(null);
  }, []);

  useEffect(() => {
    // An expired or discarded token locks the session.
    configure({ onUnauthorized: clear });
    const saved = sessionStorage.getItem(STORE);
    if (!saved) { setReady(true); return; }
    const { secrets, token } = JSON.parse(saved);
    fromSecrets(secrets)
      .then((restored) => { setToken(token); setIdentity(restored); })
      .catch(clear)
      .finally(() => setReady(true));
  }, [clear]);

  const start = useCallback((next: Identity, token: string) => {
    sessionStorage.setItem(STORE, JSON.stringify({ secrets: toSecrets(next), token }));
    setToken(token);
    setIdentity(next);
  }, []);

  const end = useCallback(async (everywhere = false) => {
    try { await sendJson('/api/auth/logout/', { everywhere }); } catch { /* the token may already be gone */ }
    clear();
  }, [clear]);

  const value = useMemo(() => ({ identity, ready, start, end }), [identity, ready, start, end]);
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error('useSession outside SessionProvider');
  return value;
}

/** The signed-in identity. Only for pages behind the sign-in check. */
export function useIdentity(): Identity {
  const { identity } = useSession();
  if (!identity) throw new Error('not signed in');
  return identity;
}
