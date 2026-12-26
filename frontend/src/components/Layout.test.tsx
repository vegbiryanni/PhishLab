import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useSearchParams } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthContext, type AuthContextValue } from '../lib/auth-context';
import { THEME_STORAGE_KEY } from '../lib/theme';
import type { Me } from '../types';
import { Layout } from './Layout';

const ALL_PERMISSIONS = [
  'manage_users',
  'manage_settings',
  'view_audit_logs',
  'upload_email',
  'update_investigations',
  'write_notes',
  'run_intelligence_lookup',
  'generate_reports',
  'manage_campaigns',
  'delete_data',
];

const ANALYST_PERMISSIONS = [
  'upload_email',
  'update_investigations',
  'write_notes',
  'run_intelligence_lookup',
  'generate_reports',
  'manage_campaigns',
];

function makeAuth(role: Me['role'], permissions: string[] = []): AuthContextValue {
  const me: Me = {
    id: 'user-1',
    username: role,
    email: `${role}@example.org`,
    role,
    is_active: true,
    last_login_at: null,
    created_at: null,
    updated_at: null,
    csrf_token: 'token',
    permissions: {
      manage_users: permissions.includes('manage_users'),
      manage_settings: permissions.includes('manage_settings'),
      view_audit_logs: permissions.includes('view_audit_logs'),
      upload_email: permissions.includes('upload_email'),
      update_investigations: permissions.includes('update_investigations'),
      write_notes: permissions.includes('write_notes'),
      run_intelligence_lookup: permissions.includes('run_intelligence_lookup'),
      generate_reports: permissions.includes('generate_reports'),
      manage_campaigns: permissions.includes('manage_campaigns'),
      delete_data: permissions.includes('delete_data'),
    },
  };
  return {
    me,
    loading: false,
    login: vi.fn().mockResolvedValue(undefined),
    logout: vi.fn().mockResolvedValue(undefined),
    refresh: vi.fn().mockResolvedValue(undefined),
    can: (permission: string) => permissions.includes(permission),
  };
}

function SearchResults() {
  const [params] = useSearchParams();
  return <div>Search results for {params.get('q')}</div>;
}

function renderLayout(auth: AuthContextValue, initialEntry = '/') {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const result = render(
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={auth}>
        <MemoryRouter initialEntries={[initialEntry]}>
          <Routes>
            <Route path="/login" element={<div>Login screen</div>} />
            <Route path="/" element={<Layout />}>
              <Route index element={<div>Overview content</div>} />
              <Route path="search" element={<SearchResults />} />
              <Route path="investigations" element={<div>Investigations content</div>} />
              <Route path="investigations/:investigationId" element={<div>Investigation detail content</div>} />
              <Route path="analysis" element={<div>Email analysis content</div>} />
              <Route path="campaigns" element={<div>Campaigns content</div>} />
              <Route path="*" element={<div>Other content</div>} />
            </Route>
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  return { ...result, queryClient };
}

function navLinkNames() {
  const nav = screen.getByRole('navigation', { name: /primary/i });
  return within(nav)
    .getAllByRole('link')
    .map((link) => link.textContent?.trim());
}

beforeAll(() => {
  class ResizeObserverStub {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  if (!('ResizeObserver' in globalThis)) {
    Object.defineProperty(globalThis, 'ResizeObserver', { value: ResizeObserverStub, configurable: true });
  }
  if (!Element.prototype.hasPointerCapture) {
    Element.prototype.hasPointerCapture = () => false;
  }
  if (!Element.prototype.releasePointerCapture) {
    Element.prototype.releasePointerCapture = () => undefined;
  }
  if (!Element.prototype.scrollIntoView) {
    Element.prototype.scrollIntoView = () => undefined;
  }
});

beforeEach(() => {
  window.localStorage.clear();
  document.documentElement.setAttribute('data-theme', 'dark');
});

afterEach(() => {
  window.localStorage.clear();
  document.documentElement.setAttribute('data-theme', 'dark');
});

describe('Layout navigation', () => {
  it('shows read-only users only the workspace links available to them', () => {
    renderLayout(makeAuth('viewer'), '/');
    expect(screen.getByText('Overview content')).toBeInTheDocument();

    expect(navLinkNames()).toEqual([
      'Security Overview',
      'Investigations',
      'Threat Intelligence',
      'IOC Explorer',
      'Campaign Intelligence',
      'Reports',
    ]);
    const nav = screen.getByRole('navigation', { name: /primary/i });
    expect(within(nav).queryByRole('link', { name: /email analysis/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole('link', { name: /audit logs/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole('link', { name: /user & access/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole('link', { name: /^settings$/i })).not.toBeInTheDocument();
  });

  it('adds analysis access for analysts without exposing admin links', () => {
    renderLayout(makeAuth('analyst', ANALYST_PERMISSIONS), '/');

    expect(navLinkNames()).toEqual([
      'Security Overview',
      'Email Analysis',
      'Investigations',
      'Threat Intelligence',
      'IOC Explorer',
      'Campaign Intelligence',
      'Reports',
    ]);
    const nav = screen.getByRole('navigation', { name: /primary/i });
    expect(within(nav).queryByRole('link', { name: /audit logs/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole('link', { name: /user & access/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole('link', { name: /^settings$/i })).not.toBeInTheDocument();
  });

  it('shows the administration group to administrators', () => {
    renderLayout(makeAuth('admin', ALL_PERMISSIONS), '/');

    expect(navLinkNames()).toEqual([
      'Security Overview',
      'Email Analysis',
      'Investigations',
      'Threat Intelligence',
      'IOC Explorer',
      'Campaign Intelligence',
      'Reports',
      'Audit Logs',
      'User & Access',
      'Settings',
    ]);
  });
});

describe('Layout global search', () => {
  it('navigates to search results for a query of at least two characters', async () => {
    const user = userEvent.setup();
    renderLayout(makeAuth('analyst', ANALYST_PERMISSIONS), '/');

    const input = screen.getByRole('searchbox', { name: /global search/i });
    await user.type(input, 'phish');
    fireEvent.submit(input.closest('form') as HTMLFormElement);

    expect(await screen.findByText('Search results for phish')).toBeInTheDocument();
    await waitFor(() => expect(input).toHaveValue('phish'));
  });

  it('ignores queries shorter than two characters', async () => {
    const user = userEvent.setup();
    renderLayout(makeAuth('analyst', ANALYST_PERMISSIONS), '/');

    const input = screen.getByRole('searchbox', { name: /global search/i });
    await user.type(input, 'a');
    fireEvent.submit(input.closest('form') as HTMLFormElement);

    expect(screen.getByText('Overview content')).toBeInTheDocument();
    expect(screen.queryByText(/search results for/i)).not.toBeInTheDocument();
  });

  it('syncs the search box with the search URL and offers a clear control', async () => {
    const user = userEvent.setup();
    renderLayout(makeAuth('analyst', ANALYST_PERMISSIONS), '/search?q=campaign');

    const input = screen.getByRole('searchbox', { name: /global search/i });
    await waitFor(() => expect(input).toHaveValue('campaign'));

    await user.click(screen.getByRole('button', { name: /clear search/i }));
    expect(input).toHaveValue('');
    expect(input).toHaveFocus();
  });

  it('focuses global search when "/" is pressed outside a field', async () => {
    const user = userEvent.setup();
    renderLayout(makeAuth('analyst', ANALYST_PERMISSIONS), '/');

    const input = screen.getByRole('searchbox', { name: /global search/i });
    expect(input).not.toHaveFocus();
    await user.keyboard('/');
    expect(input).toHaveFocus();
  });
});

describe('Layout phased theme scope', () => {
  it.each([
    '/',
    '/investigations',
    '/investigations/abc-123',
    '/investigations/abc-123/urls',
    '/analysis',
    '/intelligence',
    '/iocs',
    '/iocs/abc-123',
    '/campaigns',
    '/campaigns/abc-123',
    '/reports',
  ])(
    'uses the migrated semantic theme scope on %s',
    (path) => {
      const { container, unmount } = renderLayout(makeAuth('analyst', ANALYST_PERMISSIONS), path);
      expect(container.querySelector('.theme-legacy-light')).toBeNull();
      unmount();
    },
  );

  it.each(['/campaigns-other', '/reports-other', '/investigations-other'])(
    'keeps the legacy light scope for the not-yet-migrated route %s',
    (path) => {
      const { container, unmount } = renderLayout(makeAuth('admin', ALL_PERMISSIONS), path);
      expect(container.querySelector('.theme-legacy-light')).not.toBeNull();
      unmount();
    },
  );
});

describe('Layout shell actions', () => {
  it('links the brand to the home dashboard', () => {
    renderLayout(makeAuth('analyst', ANALYST_PERMISSIONS), '/analysis');
    expect(screen.getByRole('link', {name:'PhishLab home'})).toHaveAttribute('href','/');
  });
  it('toggles and persists the theme from the top bar', async () => {
    const user = userEvent.setup();
    renderLayout(makeAuth('analyst', ANALYST_PERMISSIONS), '/');

    await user.click(screen.getByRole('button', { name: /switch to light theme/i }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');

    await user.click(screen.getByRole('button', { name: /switch to dark theme/i }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark');
  });

  it('logs out, clears cached queries and returns to the login screen', async () => {
    const user = userEvent.setup();
    const auth = makeAuth('admin', ALL_PERMISSIONS);
    const { queryClient } = renderLayout(auth, '/');
    const clearSpy = vi.spyOn(queryClient, 'clear');

    await user.click(screen.getByRole('button', { name: /account menu/i }));
    expect(await screen.findByRole('menuitem', { name: /user management/i })).toBeInTheDocument();
    await user.click(screen.getByRole('menuitem', { name: /sign out/i }));

    await waitFor(() => expect(auth.logout).toHaveBeenCalledTimes(1));
    expect(clearSpy).toHaveBeenCalledTimes(1);
    expect(await screen.findByText('Login screen')).toBeInTheDocument();
  });
});
