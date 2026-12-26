import { createElement, type ReactElement } from 'react';
import { render } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RouterProvider, createMemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';
import { AuthContext, type AuthContextValue } from '../../lib/auth-context';
import type { Me } from '../../types';
import { INVESTIGATION_ID } from './workspace-fixtures';

export function makeAuth(role: Me['role'] = 'analyst'): AuthContextValue {
  const writer = role !== 'viewer';
  const me: Me = {
    id: 'user-1',
    username: role === 'admin' ? 'admin' : 'analyst',
    email: `${role}@example.org`,
    role,
    is_active: true,
    last_login_at: null,
    created_at: null,
    updated_at: null,
    csrf_token: 'token',
    permissions: {
      manage_users: role === 'admin',
      manage_settings: role === 'admin',
      view_audit_logs: role === 'admin',
      upload_email: writer,
      update_investigations: writer,
      write_notes: writer,
      run_intelligence_lookup: writer,
      generate_reports: writer,
      manage_campaigns: writer,
      delete_data: role === 'admin',
    },
  };
  return {
    me,
    loading: false,
    login: vi.fn().mockResolvedValue(undefined),
    logout: vi.fn().mockResolvedValue(undefined),
    refresh: vi.fn().mockResolvedValue(undefined),
    can: (permission: string) =>
      role === 'admin' ? true : Boolean((me.permissions as Record<string, boolean>)[permission]),
  };
}

/** jsdom gaps shared by the Radix dialogs, tab strip and copy controls. */
export function installDomStubs() {
  class ResizeObserverStub {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  if (!('ResizeObserver' in globalThis)) {
    Object.defineProperty(globalThis, 'ResizeObserver', { value: ResizeObserverStub, configurable: true });
  }
  if (!Element.prototype.hasPointerCapture) Element.prototype.hasPointerCapture = () => false;
  if (!Element.prototype.releasePointerCapture) Element.prototype.releasePointerCapture = () => undefined;
  if (!Element.prototype.scrollIntoView) Element.prototype.scrollIntoView = () => undefined;
}

/** Installs a deterministic async clipboard and returns its write spy. */
export function stubClipboard() {
  const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText },
  });
  return writeText;
}

export function renderTab(
  element: ReactElement,
  options: { role?: Me['role']; path?: string } = {},
) {
  const { role = 'analyst', path = `/investigations/${INVESTIGATION_ID}/tab` } = options;
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  const router = createMemoryRouter(
    [{ path: '/investigations/:investigationId/:tab', element }],
    { initialEntries: [path] },
  );
  const view = render(
    createElement(
      QueryClientProvider,
      { client: queryClient },
      createElement(
        AuthContext.Provider,
        { value: makeAuth(role) },
        createElement(RouterProvider, { router }),
      ),
    ),
  );
  return { ...view, queryClient, router };
}
