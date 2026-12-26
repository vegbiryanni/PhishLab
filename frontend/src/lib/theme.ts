import { useSyncExternalStore } from 'react';

export const THEME_STORAGE_KEY = 'phishlab.theme';

export type Theme = 'dark' | 'light';

const listeners = new Set<() => void>();

function isTheme(value: unknown): value is Theme {
  return value === 'dark' || value === 'light';
}

export function getStoredTheme(): Theme | null {
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    return isTheme(stored) ? stored : null;
  } catch {
    return null;
  }
}

export function getTheme(): Theme {
  const attribute = document.documentElement.getAttribute('data-theme');
  if (isTheme(attribute)) return attribute;
  return getStoredTheme() ?? 'dark';
}

export function applyTheme(theme: Theme): void {
  document.documentElement.setAttribute('data-theme', theme);
}

export function setTheme(theme: Theme): void {
  applyTheme(theme);
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // The theme still applies for this page when storage is blocked.
  }
  listeners.forEach((listener) => listener());
}

export function toggleTheme(): void {
  setTheme(getTheme() === 'dark' ? 'light' : 'dark');
}

export function subscribeTheme(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Resolve the persisted theme onto the document before React renders. */
export function initTheme(): Theme {
  const theme = getStoredTheme() ?? 'dark';
  applyTheme(theme);
  return theme;
}

export function useTheme(): { theme: Theme; setTheme: (theme: Theme) => void; toggleTheme: () => void } {
  const theme = useSyncExternalStore(
    subscribeTheme,
    getTheme,
    () => 'dark' as Theme,
  );
  return { theme, setTheme, toggleTheme };
}
