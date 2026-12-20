import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { ApiError, setCsrfToken, setUnauthorizedHandler } from '@/api/client';
import { authLogout, authMe } from '@/api/endpoints';
import type { AuthMeResponse } from '@/api/types';

interface AuthContextValue {
  session: AuthMeResponse | null;
  isAdmin: boolean;
  loading: boolean;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [session, setSession] = useState<AuthMeResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const clearSession = useCallback(() => {
    setCsrfToken(null);
    setSession(null);
    queryClient.clear();
  }, [queryClient]);

  const refreshSession = useCallback(async () => {
    try {
      const me = await authMe();
      setCsrfToken(me.csrf_token);
      setSession(me);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        clearSession();
      } else {
        setCsrfToken(null);
        setSession(null);
      }
    } finally {
      setLoading(false);
    }
  }, [clearSession]);

  useEffect(() => {
    setUnauthorizedHandler(clearSession);
    void refreshSession();
    return () => setUnauthorizedHandler(null);
  }, [clearSession, refreshSession]);

  const logout = useCallback(async () => {
    let endSessionUrl: string | null | undefined;
    try {
      const res = await authLogout();
      endSessionUrl = res?.end_session_url;
    } finally {
      clearSession();
    }
    if (endSessionUrl) {
      window.location.assign(endSessionUrl);
    }
  }, [clearSession]);

  const isAdmin = session?.role === 'admin';

  return (
    <AuthContext.Provider value={{ session, isAdmin, loading, logout, refreshSession }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
