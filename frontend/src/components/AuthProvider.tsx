import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api';
import { AuthContext, type AuthContextValue } from '../lib/auth-context';
import type { Me } from '../types';

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const client = useQueryClient();
  const generation = useRef(0);
  const clearSession = useCallback(() => {
    generation.current++;
    client.clear();
    setMe(null);
    setLoading(false);
  }, [client]);

  const refresh = useCallback(async () => {
    const current = ++generation.current;
    try {
      const profile = await api.get<Me>('/auth/me');
      if (current !== generation.current) return;
      setMe(profile);
      setLoading(false);
    } catch {
      if (current === generation.current) clearSession();
    }
  }, [clearSession]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    window.addEventListener('phishlab:auth-expired', clearSession);
    return () => window.removeEventListener('phishlab:auth-expired', clearSession);
  }, [clearSession]);

  const login = useCallback(async (username: string, password: string) => {
    const current = ++generation.current;
    await api.post('/auth/login', { username, password });
    const profile = await api.get<Me>('/auth/me');
    if (current !== generation.current) throw new Error('Session changed. Sign in again.');
    client.clear();
    setMe(profile);
    setLoading(false);
    return profile;
  }, [client]);

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout');
    } finally {
      clearSession();
    }
  }, [clearSession]);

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
