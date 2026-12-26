import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  THEME_STORAGE_KEY,
  applyTheme,
  getStoredTheme,
  getTheme,
  initTheme,
  setTheme,
  subscribeTheme,
  toggleTheme,
} from './theme';

describe('theme helpers', () => {
  beforeEach(() => {
    document.documentElement.removeAttribute('data-theme');
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.documentElement.removeAttribute('data-theme');
    window.localStorage.clear();
  });

  it('defaults to dark when nothing is stored', () => {
    expect(getStoredTheme()).toBeNull();
    expect(getTheme()).toBe('dark');
    expect(initTheme()).toBe('dark');
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
  });

  it('uses a stored light preference', () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, 'light');
    expect(getStoredTheme()).toBe('light');
    expect(initTheme()).toBe('light');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
  });

  it('ignores unknown stored values', () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, 'sepia');
    expect(getStoredTheme()).toBeNull();
    expect(initTheme()).toBe('dark');
  });

  it('persists updates, reflects them in the DOM, and notifies subscribers', () => {
    const listener = vi.fn();
    const unsubscribe = subscribeTheme(listener);

    setTheme('light');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');
    expect(getTheme()).toBe('light');
    expect(listener).toHaveBeenCalledTimes(1);

    toggleTheme();
    expect(getTheme()).toBe('dark');
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark');
    expect(listener).toHaveBeenCalledTimes(2);

    unsubscribe();
    applyTheme('light');
    setTheme('dark');
    expect(listener).toHaveBeenCalledTimes(2);
  });

  it('still applies the theme when storage is unavailable', () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('storage blocked');
    });
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('storage blocked');
    });

    expect(getStoredTheme()).toBeNull();
    expect(() => setTheme('light')).not.toThrow();
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(initTheme()).toBe('dark');
  });
});
