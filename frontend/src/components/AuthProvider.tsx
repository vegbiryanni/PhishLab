import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { ApiError, api } from '../lib/api';
import { AuthContext, type AuthContextValue } from '../lib/auth-context';
import type { Me } from '../types';

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const profile = await api.get<Me>('/auth/me');
      setMe(profile);
    } catch (error) {
      if (!(error instanceof ApiError) || error.status === 401 || error.status === 403) {
        setMe(null);
      } else {
        setMe(null);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const onExpired = () => setMe(null);
    window.addEventListener('phishlab:auth-expired', onExpired);
    return () => window.removeEventListener('phishlab:auth-expired', onExpired);
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    await api.post('/auth/login', { username, password });
    const profile = await api.get<Me>('/auth/me');
    setMe(profile);
    setLoading(false);
    return profile;
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout');
    } finally {
      setMe(null);
    }
  }, []);

  const can = useCallback(
    (permission: string) => {
      if (!me) return false;
      if (me.role === 'admin') return true;
      return Boolean(me.permissions?.[permission]);
    },
    [me],
  );

  const value = useMemo<AuthContextValue>(
    () => ({ me, loading, login, logout, refresh, can }),
    [me, loading, login, logout, refresh, can],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
