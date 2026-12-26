import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { AuthContext, type AuthContextValue } from '../lib/auth-context';
import { api } from '../lib/api';
import { formatDate } from '../lib/format';
import type { CompareResponse, InvestigationSummary, Me, Paginated } from '../types';
import { InvestigationsPage } from './InvestigationsPage';

function makeAuth(role: Me['role'] = 'analyst'): AuthContextValue {
  const upload = role !== 'viewer';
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
      manage_users: role === 'admin',
      manage_settings: role === 'admin',
      view_audit_logs: role === 'admin',
      upload_email: upload,
      update_investigations: upload,
      write_notes: upload,
      run_intelligence_lookup: upload,
      generate_reports: upload,
      manage_campaigns: upload,
      delete_data: role === 'admin',
    },
  };
  return {
    me,
    loading: false,
    login: vi.fn().mockResolvedValue(undefined),
    logout: vi.fn().mockResolvedValue(undefined),
    refresh: vi.fn().mockResolvedValue(undefined),
    can: (permission: string) => (role === 'admin' ? true : Boolean((me.permissions as Record<string, boolean>)[permission])),
  };
}

function makeInvestigation(overrides: Partial<InvestigationSummary> = {}): InvestigationSummary {
  return {
    id: 'inv-1',
    investigation_number: 'PHL-2026-000001',
    email_subject: 'Quarterly invoice attached',
    sender: 'billing@example.net',
    recipient: 'finance@example.org',
    sender_domain: 'example.net',
    reply_to: '',
    risk_score: 71,
    risk_confidence: 0.82,
    severity: 'high',
    status: 'new',
    priority: 'medium',
    assigned_user: null,
    submitted_by: null,
    analysis_status: 'completed',
    analysis_error: null,
    tags: [],
    campaign: null,
    closure_reason: null,
    created_at: '2026-12-20T10:00:00Z',
    updated_at: '2026-12-20T10:05:00Z',
    resolved_at: null,
    ...overrides,
  };
}

const INV_1 = makeInvestigation({
  id: 'inv-1',
  investigation_number: 'PHL-2026-000001',
  email_subject: 'Urgent payroll update',
  sender: 'payroll@payroll-secure.test',
  sender_domain: 'payroll-secure.test',
  risk_score: 94,
  severity: 'critical',
  status: 'new',
  priority: 'urgent',
  analysis_status: 'completed',
  campaign: {
    id: 'camp-1',
    campaign_number: 'CMP-2026-000001',
    campaign_name: 'Payroll cluster',
    status: 'potential',
    severity: 'critical',
    confidence: 0.72,
    member_count: 2,
  },
  created_at: '2026-12-20T10:00:00Z',
});
const INV_2 = makeInvestigation({
  id: 'inv-2',
  investigation_number: 'PHL-2026-000002',
  email_subject: 'Shared document requires sign-in',
  sender: 'docs@files-share.test',
  sender_domain: 'files-share.test',
  risk_score: 72,
  severity: 'high',
  status: 'investigating',
  priority: 'high',
  analysis_status: 'completed_with_warnings',
  assigned_user: { id: 'user-2', username: 'triage.analyst', role: 'analyst' },
  created_at: '2026-12-19T09:15:00Z',
});
const INV_3 = makeInvestigation({
  id: 'inv-3',
  investigation_number: 'PHL-2026-000003',
  email_subject: 'Overdue invoice #8821',
  sender: 'accounts@vendor-billing.test',
  sender_domain: 'vendor-billing.test',
  risk_score: 45,
  severity: 'medium',
  status: 'resolved',
  priority: 'low',
  analysis_status: 'failed',
  analysis_error: 'Parser failed on malformed header',
  created_at: '2026-12-18T08:00:00Z',
});

function paginated(
  items: InvestigationSummary[],
  overrides: Partial<Paginated<InvestigationSummary>> = {},
): Paginated<InvestigationSummary> {
  return {
    items,
    total: items.length,
    page: 1,
    page_size: 20,
    pages: 1,
    ...overrides,
  };
}

function makeCompare(): CompareResponse {
  return {
    left: INV_1,
    right: INV_2,
    similarity: {
      score: 0.5,
      threshold: 0.6,
      qualifies_for_campaign: false,
      shared_categories: ['url'],
      signals: [],
      reason: 'Two shared technical signals are below the grouping threshold.',
      signal_labels: ['Shared URL host'],
    },
    shared: { domains: ['files-share.test'] },
    only_left: {},
    only_right: {},
    findings: { shared_rules: ['URL_SHORTENER'], only_left_rules: [], only_right_rules: [] },
    risk_delta: 22,
    grouped_together: false,
    methodology: 'Comparison uses stored static findings only.',
  };
}

function LocationProbe() {
  const location = useLocation();
  return <div data-testid="location-search">{location.search}</div>;
}

interface RenderOptions {
  role?: Me['role'];
  entry?: string;
  getImpl?: (path: string) => Promise<unknown>;
}

function renderQueue(options: RenderOptions = {}) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const getSpy = vi.spyOn(api, 'get').mockImplementation((path: string) => {
    if (options.getImpl) return options.getImpl(path) as never;
    if (path.startsWith('/investigations/compare')) return Promise.resolve(makeCompare()) as never;
    if (path.startsWith('/investigations')) {
      return Promise.resolve(
        paginated([INV_1, INV_2, INV_3], { total: 43, page: 1, page_size: 20, pages: 3 }),
      ) as never;
    }
    return Promise.reject(new Error(`Unexpected request: ${path}`)) as never;
  });
  const result = render(
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={makeAuth(options.role ?? 'analyst')}>
        <MemoryRouter initialEntries={[options.entry ?? '/investigations']}>
          <InvestigationsPage />
          <LocationProbe />
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  return { ...result, getSpy };
}

function locationSearch(): string {
  return screen.getByTestId('location-search').textContent ?? '';
}

function requestedPath(getSpy: ReturnType<typeof renderQueue>['getSpy'], index = -1): string {
  const calls = getSpy.mock.calls.filter(([path]) => String(path).startsWith('/investigations?'));
  const call = index < 0 ? calls.at(index) : calls[index];
  return String(call?.[0] ?? '');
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

afterEach(() => {
  vi.restoreAllMocks();
});

describe('InvestigationsPage queue', () => {
  it('shows a loading state and then renders investigations with useful fields and counts', async () => {
    let resolveRequest: ((value: Paginated<InvestigationSummary>) => void) | undefined;
    const { getSpy } = renderQueue({
      getImpl: () => new Promise((resolve) => (resolveRequest = resolve as never)),
    });

    expect(screen.getByRole('status')).toHaveTextContent('Loading investigations…');
    resolveRequest?.(paginated([INV_1, INV_2, INV_3], { total: 43, page: 1, page_size: 20, pages: 3 }));

    const table = await screen.findByRole('table', { name: /^investigations$/i });
    expect(within(table).getByRole('link', { name: 'PHL-2026-000001' })).toHaveAttribute('href', '/investigations/inv-1');
    expect(within(table).getByText('Urgent payroll update')).toBeInTheDocument();
    expect(within(table).getByText('payroll@payroll-secure.test')).toBeInTheDocument();
    expect(within(table).getByText('payroll-secure.test')).toBeInTheDocument();
    expect(within(table).getByText('94')).toBeInTheDocument();
    expect(within(table).getByText('Critical')).toBeInTheDocument();
    expect(within(table).getByText('New')).toBeInTheDocument();
    expect(within(table).getByText('Completed')).toBeInTheDocument();
    expect(within(table).getByText('triage.analyst')).toBeInTheDocument();
    expect(within(table).getByText(formatDate(INV_1.created_at, false))).toBeInTheDocument();
    expect(within(table).getByRole('link', { name: /CMP-2026-000001/i })).toHaveAttribute('href', '/campaigns/camp-1');
    expect(screen.getByText(/Showing 1–3 of 43 investigations/i)).toBeInTheDocument();
    expect(screen.getByText(/Page 1 of 3/i)).toBeInTheDocument();

    const firstRequest = requestedPath(getSpy, 0);
    expect(firstRequest).toContain('/investigations?');
    expect(firstRequest).toContain('page=1');
    expect(firstRequest).toContain('page_size=20');
    expect(firstRequest).toContain('sort=created_at');
    expect(firstRequest).toContain('order=desc');
  });

  it('hydrates controls and active filter indicators from the URL', async () => {
    const { getSpy } = renderQueue({
      entry: '/investigations?q=payroll&severity=critical&status=open&analysis_status=completed&priority=urgent&assigned=me&sort=risk_score&order=asc&page=2&page_size=10',
    });

    await screen.findByRole('table', { name: /^investigations$/i });
    const request = requestedPath(getSpy, 0);
    expect(request).toContain('q=payroll');
    expect(request).toContain('severity=critical');
    expect(request).toContain('status=open');
    expect(request).toContain('analysis_status=completed');
    expect(request).toContain('priority=urgent');
    expect(request).toContain('assigned=me');
    expect(request).toContain('sort=risk_score');
    expect(request).toContain('order=asc');
    expect(request).toContain('page=2');
    expect(request).toContain('page_size=10');

    expect(screen.getByLabelText('Search')).toHaveValue('payroll');
    expect(screen.getByLabelText('Severity')).toHaveValue('critical');
    expect(screen.getByLabelText('Workflow status')).toHaveValue('open');
    expect(screen.getByLabelText('Analysis status')).toHaveValue('completed');
    expect(screen.getByLabelText('Priority')).toHaveValue('urgent');
    expect(screen.getByLabelText('Assignment')).toHaveValue('me');
    expect(screen.getByLabelText('Sort')).toHaveValue('risk_score:asc');

    expect(screen.getByRole('button', { name: /remove search filter payroll/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /remove severity filter critical/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /remove status filter open/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /remove priority filter urgent/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /clear all filters/i })).toBeInTheDocument();
  });

  it('updates the URL and refetches when filters, sorting and column sort controls change', async () => {
    const user = userEvent.setup();
    const { getSpy } = renderQueue({ entry: '/investigations?page=2&severity=high' });
    await screen.findByRole('table', { name: /^investigations$/i });

    await user.selectOptions(screen.getByLabelText('Severity'), 'critical');
    await waitFor(() => expect(locationSearch()).toContain('severity=critical'));
    expect(locationSearch()).not.toContain('page=2');
    await waitFor(() => expect(requestedPath(getSpy)).toContain('severity=critical'));
    expect(requestedPath(getSpy)).not.toContain('severity=high');

    await user.selectOptions(screen.getByLabelText('Sort'), 'risk_score:desc');
    await waitFor(() => expect(locationSearch()).toContain('sort=risk_score'));
    expect(locationSearch()).toContain('order=desc');
    await waitFor(() => expect(requestedPath(getSpy)).toContain('sort=risk_score'));

    await user.click(screen.getByRole('button', { name: /sort by risk score/i }));
    await waitFor(() => expect(locationSearch()).toContain('order=asc'));
    await waitFor(() => expect(requestedPath(getSpy)).toContain('order=asc'));

    await user.click(screen.getByRole('button', { name: /sort by received date/i }));
    await waitFor(() => expect(locationSearch()).toContain('sort=created_at'));
    expect(locationSearch()).toContain('order=desc');

    await user.click(screen.getByRole('button', { name: /next/i }));
    await waitFor(() => expect(locationSearch()).toContain('page=2'));
  });

  it('submits trimmed search queries and clears individual or all filters', async () => {
    const user = userEvent.setup();
    renderQueue({ entry: '/investigations?page=2&severity=high' });
    await screen.findByRole('table', { name: /^investigations$/i });

    const search = screen.getByLabelText('Search');
    await user.type(search, '  invoice #8821  ');
    await user.click(screen.getByRole('button', { name: /^search$/i }));
    await waitFor(() => expect(locationSearch()).toContain('q=invoice'));
    expect(locationSearch()).toContain('%238821');
    expect(locationSearch()).not.toContain('page=2');

    await user.click(screen.getByRole('button', { name: /remove search filter/i }));
    await waitFor(() => expect(locationSearch()).not.toContain('q='));
    expect(screen.getByLabelText('Search')).toHaveValue('');

    await user.click(screen.getByRole('button', { name: /remove severity filter high/i }));
    await waitFor(() => expect(locationSearch()).toBe(''));

    await user.selectOptions(screen.getByLabelText('Severity'), 'medium');
    await waitFor(() => expect(locationSearch()).toContain('severity=medium'));
    await user.type(screen.getByLabelText('Search'), 'invoice');
    await user.click(screen.getByRole('button', { name: /^search$/i }));
    await waitFor(() => expect(locationSearch()).toContain('q=invoice'));

    await user.click(screen.getByRole('button', { name: /clear all filters/i }));
    await waitFor(() => expect(locationSearch()).toBe(''));
    expect(screen.getByLabelText('Search')).toHaveValue('');
    expect(screen.getByLabelText('Severity')).toHaveValue('');
  });

  it('shows a distinct empty state when no investigations exist and adapts actions to role', async () => {
    const { getSpy } = renderQueue({
      getImpl: (path) => {
        if (path.startsWith('/investigations')) return Promise.resolve(paginated([]));
        return Promise.reject(new Error(`Unexpected request: ${path}`));
      },
    });
    await waitFor(() => expect(getSpy).toHaveBeenCalled());

    const empty = await screen.findByText('No investigations yet');
    expect(empty).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /analyze an email/i })).toHaveAttribute('href', '/analysis');
    expect(screen.queryByText('No investigations match these filters')).not.toBeInTheDocument();
  });

  it('shows an honest read-only empty state for viewers without upload access', async () => {
    renderQueue({
      role: 'viewer',
      getImpl: (path) => {
        if (path.startsWith('/investigations')) return Promise.resolve(paginated([]));
        return Promise.reject(new Error(`Unexpected request: ${path}`));
      },
    });

    expect(await screen.findByText('No investigations yet')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /analyze an email/i })).not.toBeInTheDocument();
    expect(screen.getByText(/ask an analyst or administrator to upload an email/i)).toBeInTheDocument();
  });

  it('distinguishes a filtered empty result from an empty workspace and can clear filters', async () => {
    const user = userEvent.setup();
    renderQueue({
      entry: '/investigations?q=nomatch&severity=critical',
      getImpl: (path) => {
        if (path.startsWith('/investigations')) return Promise.resolve(paginated([]));
        return Promise.reject(new Error(`Unexpected request: ${path}`));
      },
    });

    expect(await screen.findByText('No investigations match these filters')).toBeInTheDocument();
    expect(screen.queryByText('No investigations yet')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /^clear all filters$/i }));
    await waitFor(() => expect(locationSearch()).toBe(''));
    expect(screen.getByLabelText('Search')).toHaveValue('');
  });

  it('renders an error with retry and recovers', async () => {
    const user = userEvent.setup();
    let attempts = 0;
    renderQueue({
      getImpl: (path) => {
        if (path.startsWith('/investigations')) {
          attempts += 1;
          if (attempts === 1) return Promise.reject(new Error('Queue unavailable'));
          return Promise.resolve(paginated([INV_1]));
        }
        return Promise.reject(new Error(`Unexpected request: ${path}`));
      },
    });

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Request failed');
    expect(alert).toHaveTextContent('Queue unavailable');
    await user.click(within(alert).getByRole('button', { name: /retry/i }));

    const recoveredTable = await screen.findByRole('table', { name: /^investigations$/i });
    expect(within(recoveredTable).getByText('Urgent payroll update')).toBeInTheDocument();
    expect(attempts).toBe(2);
  });

  it('limits comparison selection to two investigations and gates the compare action', async () => {
    const user = userEvent.setup();
    const { getSpy } = renderQueue();
    const table = await screen.findByRole('table', { name: /^investigations$/i });

    const compare = screen.getByRole('button', { name: /compare selected \(0\/2\)/i });
    expect(compare).toBeDisabled();

    const first = within(table).getByRole('checkbox', { name: /select PHL-2026-000001 for comparison/i });
    const second = within(table).getByRole('checkbox', { name: /select PHL-2026-000002 for comparison/i });
    const third = within(table).getByRole('checkbox', { name: /select PHL-2026-000003 for comparison/i });

    await user.click(first);
    expect(compare).toBeDisabled();
    expect(screen.getByRole('button', { name: /compare selected \(1\/2\)/i })).toBeDisabled();
    expect(third).toBeEnabled();

    await user.click(second);
    expect(screen.getByRole('button', { name: /compare selected \(2\/2\)/i })).toBeEnabled();
    expect(third).toBeDisabled();
    expect(screen.getByText(/2 selected for comparison/i)).toBeInTheDocument();

    await user.click(first);
    expect(screen.getByRole('button', { name: /compare selected \(1\/2\)/i })).toBeDisabled();
    expect(third).toBeEnabled();

    await user.click(third);
    await user.click(screen.getByRole('button', { name: /compare selected \(2\/2\)/i }));

    await waitFor(() =>
      expect(getSpy.mock.calls.some(([path]) => String(path).startsWith('/investigations/compare'))).toBe(true),
    );
    const compareCall = getSpy.mock.calls.find(([path]) => String(path).startsWith('/investigations/compare'));
    const compareUrl = String(compareCall?.[0] ?? '');
    expect(compareUrl).toContain('left_id=inv-2');
    expect(compareUrl).toContain('right_id=inv-3');
    expect(await screen.findByRole('dialog', { name: /compare investigations/i })).toBeInTheDocument();
    expect(await screen.findByText(/Correlation similarity: 50%/i)).toBeInTheDocument();
  });

  it('clears the selection when filters change', async () => {
    const user = userEvent.setup();
    renderQueue();
    const table = await screen.findByRole('table', { name: /^investigations$/i });

    await user.click(within(table).getByRole('checkbox', { name: /select PHL-2026-000001 for comparison/i }));
    expect(screen.getByRole('button', { name: /compare selected \(1\/2\)/i })).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Severity'), 'critical');
    await waitFor(() => expect(locationSearch()).toContain('severity=critical'));
    expect(screen.getByRole('button', { name: /compare selected \(0\/2\)/i })).toBeDisabled();
  });

  it('renders a dedicated compact layout for small screens without shrinking the desktop table', async () => {
    renderQueue();
    const table = await screen.findByRole('table', { name: /^investigations$/i });
    const compact = screen.getByRole('list', { name: /investigation results compact view/i });

    expect(table.closest('div')?.className).toContain('hidden');
    expect(compact.className).toContain('lg:hidden');
    const cards = within(compact).getAllByRole('listitem');
    expect(cards).toHaveLength(3);
    expect(within(cards[0]).getByRole('link', { name: 'PHL-2026-000001' })).toHaveAttribute('href', '/investigations/inv-1');
    expect(within(cards[0]).getByText('Urgent payroll update')).toBeInTheDocument();
    expect(within(cards[0]).getByText('payroll@payroll-secure.test')).toBeInTheDocument();
    expect(within(cards[0]).getByText('94')).toBeInTheDocument();
    expect(within(cards[0]).getByText('Critical')).toBeInTheDocument();
    expect(within(cards[0]).getByText('New')).toBeInTheDocument();
    expect(within(cards[0]).getByRole('checkbox', { name: /select PHL-2026-000001 for comparison/i })).toBeInTheDocument();
    expect(within(cards[0]).queryByRole('button')).not.toBeInTheDocument();
  });

  it('uses semantic design tokens only on the migrated queue page', async () => {
    const { container } = renderQueue();
    await screen.findByRole('table', { name: /^investigations$/i });
    expect(container.innerHTML).not.toMatch(
      /\b(?:bg|text|border|divide|ring|from|via|to)-(?:slate|sky|rose|orange|amber|emerald|indigo|violet|gray|zinc|neutral|stone)-\d/,
    );
    expect(container.querySelector('.theme-legacy-light')).toBeNull();
  });
});
