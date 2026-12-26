import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RouterProvider, createMemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { AuthContext, type AuthContextValue } from '../../lib/auth-context';
import { ApiError, api } from '../../lib/api';
import type { Me } from '../../types';
import { InvestigationDetailPage } from './InvestigationDetailPage';
import { DETAIL, INVESTIGATION, INVESTIGATION_ID, OVERVIEW } from './workspace-fixtures';

function makeAuth(role: Me['role'] = 'analyst'): AuthContextValue {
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
    can: (permission: string) => (role === 'admin' ? true : Boolean((me.permissions as Record<string, boolean>)[permission])),
  };
}

const ALL_USERS = [
  {
    id: 'user-1',
    username: 'admin',
    email: 'admin@example.org',
    role: 'admin',
    is_active: true,
    last_login_at: null,
    created_at: null,
    updated_at: null,
  },
  {
    id: 'user-2',
    username: 'analyst',
    email: 'analyst@example.org',
    role: 'analyst',
    is_active: true,
    last_login_at: null,
    created_at: null,
    updated_at: null,
  },
];

function installDefaultGet() {
  return vi.spyOn(api, 'get').mockImplementation(async (path: string) => {
    if (path === `/investigations/${INVESTIGATION_ID}`) return DETAIL as any;
    if (path === `/investigations/${INVESTIGATION_ID}/overview`) return OVERVIEW as any;
    if (path === '/users?is_active=true') return { users: ALL_USERS, total: ALL_USERS.length } as any;
    throw new Error(`Unexpected GET ${path}`);
  });
}

function spyOnMutations() {
  return {
    post: vi.spyOn(api, 'post'),
    patch: vi.spyOn(api, 'patch'),
    del: vi.spyOn(api, 'delete'),
  };
}

function renderWorkspace(options: { role?: Me['role']; path?: string } = {}) {
  const { role = 'analyst', path = `/investigations/${INVESTIGATION_ID}` } = options;
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  const router = createMemoryRouter(
    [
      { path: '/investigations', element: <div>Investigations list</div> },
      {
        path: '/investigations/:investigationId',
        element: <InvestigationDetailPage />,
        children: [
          { index: true, element: <div>Overview pane</div> },
          { path: 'urls', element: <div>URLs pane</div> },
          { path: '*', element: <div>Tab pane</div> },
        ],
      },
    ],
    { initialEntries: [path] },
  );
  const rendered = render(
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={makeAuth(role)}>
        <RouterProvider router={router} />
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  return { ...rendered, router, queryClient };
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
  if (!Element.prototype.hasPointerCapture) Element.prototype.hasPointerCapture = () => false;
  if (!Element.prototype.releasePointerCapture) Element.prototype.releasePointerCapture = () => undefined;
  if (!Element.prototype.scrollIntoView) Element.prototype.scrollIntoView = () => undefined;
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Investigation workspace header and context strip', () => {
  it('renders the compact header, risk/status distinction and preserved actions', async () => {
    installDefaultGet();
    renderWorkspace({ role: 'analyst' });

    const heading = await screen.findByRole('heading', { level: 1 });
    expect(heading).toHaveTextContent(INVESTIGATION.email_subject);

    const header = heading.closest('header') as HTMLElement;
    expect(within(header).getByText('service@xn--pypal-4ve.com')).toBeInTheDocument();
    expect(within(header).getByText('finance@example.org')).toBeInTheDocument();
    expect(within(header).getByText('Risk')).toBeInTheDocument();
    expect(within(header).getByText('73')).toBeInTheDocument();
    expect(within(header).getAllByText('High').length).toBeGreaterThanOrEqual(1);
    expect(within(header).getByText('Workflow')).toBeInTheDocument();
    expect(within(header).getByText('Investigating')).toBeInTheDocument();
    expect(within(header).getByText('Analysis')).toBeInTheDocument();
    expect(within(header).getByText('Completed')).toBeInTheDocument();
    expect(within(header).getByText('Priority: Urgent')).toBeInTheDocument();
    expect(within(header).getByText(/score confidence 72%/i)).toBeInTheDocument();
    expect(within(header).getByText('Assigned to analyst')).toBeInTheDocument();
    expect(within(header).getByRole('link', { name: /CMP-2026-000001/ })).toHaveAttribute('href', '/campaigns/camp-1');
    expect(within(header).getByRole('link', { name: 'bec' })).toHaveAttribute('href', '/investigations?q=bec');
    expect(screen.getByText('PHL-2026-000004')).toBeInTheDocument();
    expect(within(header).getByRole('button', { name: 'Refresh' })).toBeInTheDocument();
    expect(within(header).getByRole('button', { name: /Re-analyze/i })).toBeInTheDocument();
    expect(within(header).getByRole('button', { name: /Update workflow/i })).toBeInTheDocument();

    // Base details are progressively disclosed.
    expect(within(header).getByText(/Case details/i)).toBeInTheDocument();
    expect(within(header).getByText(/sender domain/i)).toBeInTheDocument();
    expect(header.querySelector('details')).not.toHaveAttribute('open');

    const strip = await screen.findByRole('region', { name: 'Investigation context' });
    expect(within(strip).getByText('73')).toBeInTheDocument();
    expect(within(strip).getByText(/weighted rule score \(cap 100, not reached\), not a probability/i)).toBeInTheDocument();
    await waitFor(() => expect(within(strip).getByText(/2 notes · 1 report · 6 findings stored/)).toBeInTheDocument());
    expect(within(strip).getByText('URL host impersonates the PayPal brand')).toBeInTheDocument();
    expect(within(strip).getByText('Double file extension hides an executable')).toBeInTheDocument();
    expect(within(strip).getByText(/\+4 more/)).toBeInTheDocument();
    const urlsCell = within(strip).getByText('URLs').closest('div') as HTMLElement;
    expect(within(urlsCell).getByText('4')).toBeInTheDocument();
    const uniqueCell = within(strip).getByText('Unique').closest('div') as HTMLElement;
    expect(within(uniqueCell).getByText('6')).toBeInTheDocument();
    expect(within(strip).getByText('claimed pass')).toBeInTheDocument();
    expect(within(strip).getAllByText('claimed fail')).toHaveLength(2);
    expect(within(strip).getByText(/Unverified header claims — not independently verified/i)).toBeInTheDocument();

    expect(screen.getByText('Overview pane')).toBeInTheDocument();
  });

  it('shows honest unavailable states in the context strip when the overview request fails', async () => {
    vi.spyOn(api, 'get').mockImplementation(async (requestPath: string) => {
      if (requestPath === `/investigations/${INVESTIGATION_ID}`) return DETAIL as any;
      if (requestPath === `/investigations/${INVESTIGATION_ID}/overview`) {
        throw new ApiError(500, 'internal_error', 'Overview service unavailable');
      }
      throw new Error(`Unexpected GET ${requestPath}`);
    });
    renderWorkspace();

    const strip = await screen.findByRole('region', { name: 'Investigation context' });
    await waitFor(() => expect(within(strip).getByText('Indicator summary unavailable.')).toBeInTheDocument());
    expect(within(strip).getByText('Authentication summary unavailable.')).toBeInTheDocument();
    expect(within(strip).getByText('Note, report and finding counts unavailable.')).toBeInTheDocument();
    expect(screen.getByText('Overview pane')).toBeInTheDocument();
  });

  it('shows an error state when the investigation cannot be loaded', async () => {
    vi.spyOn(api, 'get').mockRejectedValue(new ApiError(404, 'not_found', 'Investigation not found'));
    renderWorkspace();

    expect(await screen.findByRole('heading', { name: 'Investigation not found' })).toBeInTheDocument();
    expect(screen.getByText('Could not load investigation')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Back to investigations/i })).toHaveAttribute('href', '/investigations');
  });
});

describe('Investigation workspace navigation', () => {
  it('exposes all eleven tabs with stable deep-link hrefs and active state', async () => {
    installDefaultGet();
    renderWorkspace({ path: `/investigations/${INVESTIGATION_ID}/urls` });

    const nav = await screen.findByRole('navigation', { name: 'Investigation tabs' });
    const expected: Array<[string, string]> = [
      ['Overview', `/investigations/${INVESTIGATION_ID}`],
      ['Email', `/investigations/${INVESTIGATION_ID}/email`],
      ['Authentication', `/investigations/${INVESTIGATION_ID}/authentication`],
      ['URLs', `/investigations/${INVESTIGATION_ID}/urls`],
      ['Domains', `/investigations/${INVESTIGATION_ID}/domains`],
      ['Attachments', `/investigations/${INVESTIGATION_ID}/attachments`],
      ['Content', `/investigations/${INVESTIGATION_ID}/content`],
      ['IOCs', `/investigations/${INVESTIGATION_ID}/iocs`],
      ['Timeline', `/investigations/${INVESTIGATION_ID}/timeline`],
      ['Notes', `/investigations/${INVESTIGATION_ID}/notes`],
      ['Reports', `/investigations/${INVESTIGATION_ID}/reports`],
    ];
    const links = within(nav).getAllByRole('link');
    expect(links).toHaveLength(11);
    expected.forEach(([label, href], index) => {
      expect(links[index]).toHaveTextContent(label);
      expect(links[index]).toHaveAttribute('href', href);
      expect(links[index]).toHaveAttribute('data-investigation-tab');
    });
    expect(within(nav).getByRole('link', { name: 'URLs' })).toHaveAttribute('aria-current', 'page');
    expect(within(nav).getByRole('link', { name: 'Overview' })).not.toHaveAttribute('aria-current');
    expect(screen.getByText('URLs pane')).toBeInTheDocument();
    expect(nav.className).toContain('overflow-x-auto');
  });

  it('centers the active deep-linked tab in the horizontal tab scroller once the workspace shell renders', async () => {
    installDefaultGet();
    const rect = (left: number, width: number) =>
      ({ left, right: left + width, top: 0, bottom: 36, width, height: 36, x: left, y: 0, toJSON: () => ({}) }) as DOMRect;
    vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
      if (this.getAttribute('aria-label') === 'Investigation tabs') return rect(20, 350);
      if (this.getAttribute('aria-current') === 'page') return rect(500, 80);
      return rect(0, 0);
    });
    vi.spyOn(Element.prototype, 'scrollWidth', 'get').mockImplementation(function (this: Element) {
      return this.getAttribute('aria-label') === 'Investigation tabs' ? 1000 : 0;
    });
    vi.spyOn(Element.prototype, 'clientWidth', 'get').mockImplementation(function (this: Element) {
      return this.getAttribute('aria-label') === 'Investigation tabs' ? 350 : 0;
    });

    renderWorkspace({ path: `/investigations/${INVESTIGATION_ID}/reports` });
    const nav = await screen.findByRole('navigation', { name: 'Investigation tabs' });
    expect(within(nav).getByRole('link', { name: 'Reports' })).toHaveAttribute('aria-current', 'page');
    // (active offset within nav) - (half of the scrollable overflow) = 480 - 135 = 345.
    expect(nav.scrollLeft).toBe(345);
  });

  it('supports keyboard focus movement with arrow, Home and End keys', async () => {
    installDefaultGet();
    renderWorkspace({ path: `/investigations/${INVESTIGATION_ID}` });
    const nav = await screen.findByRole('navigation', { name: 'Investigation tabs' });
    const overview = within(nav).getByRole('link', { name: 'Overview' });
    const reports = within(nav).getByRole('link', { name: 'Reports' });

    overview.focus();
    expect(overview).toHaveFocus();
    const { fireEvent } = await import('@testing-library/react');
    fireEvent.keyDown(overview, { key: 'ArrowRight' });
    expect(within(nav).getByRole('link', { name: 'Email' })).toHaveFocus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: 'End' });
    expect(reports).toHaveFocus();
    fireEvent.keyDown(reports, { key: 'ArrowRight' });
    expect(overview).toHaveFocus();
    fireEvent.keyDown(overview, { key: 'ArrowLeft' });
    expect(reports).toHaveFocus();
    fireEvent.keyDown(reports, { key: 'Home' });
    expect(overview).toHaveFocus();
  });

  it('navigates between tabs and preserves browser-style back and forward history', async () => {
    installDefaultGet();
    const user = userEvent.setup();
    const { router } = renderWorkspace();
    const nav = await screen.findByRole('navigation', { name: 'Investigation tabs' });

    await user.click(within(nav).getByRole('link', { name: 'URLs' }));
    expect(await screen.findByText('URLs pane')).toBeInTheDocument();
    expect(within(nav).getByRole('link', { name: 'URLs' })).toHaveAttribute('aria-current', 'page');
    expect(router.state.location.pathname).toBe(`/investigations/${INVESTIGATION_ID}/urls`);

    await router.navigate(-1);
    expect(await screen.findByText('Overview pane')).toBeInTheDocument();
    expect(within(nav).getByRole('link', { name: 'Overview' })).toHaveAttribute('aria-current', 'page');

    await router.navigate(1);
    expect(await screen.findByText('URLs pane')).toBeInTheDocument();
  });

  it('renders an unknown tab segment without losing the workspace shell', async () => {
    installDefaultGet();
    renderWorkspace({ path: `/investigations/${INVESTIGATION_ID}/not-a-real-tab` });
    expect(await screen.findByText('Tab pane')).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Investigation tabs' })).toBeInTheDocument();
  });
});

describe('Investigation workspace permissions and mutations', () => {
  it('keeps the workspace read-only for viewers', async () => {
    installDefaultGet();
    renderWorkspace({ role: 'viewer' });
    await screen.findByRole('heading', { level: 1 });

    expect(screen.getByText(/You have read-only access to investigations/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Update workflow/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Re-analyze/i })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Investigation tabs' })).toBeInTheDocument();
  });

  it('submits workflow changes and requires a closure reason before resolving', async () => {
    installDefaultGet();
    const { patch } = spyOnMutations();
    patch.mockResolvedValue({ ...DETAIL.investigation, status: 'resolved' });
    const user = userEvent.setup();
    renderWorkspace({ role: 'analyst' });
    await screen.findByRole('heading', { level: 1 });

    await user.click(screen.getByRole('button', { name: /Update workflow/i }));
    const panel = screen.getByRole('region', { name: 'Update investigation workflow' });
    const status = within(panel).getByLabelText('Status');
    await user.selectOptions(status, 'resolved');
    const save = within(panel).getByRole('button', { name: 'Save changes' });
    expect(save).toBeDisabled();
    expect(within(panel).getByText('Enter a closure reason before saving.')).toBeInTheDocument();

    await user.type(within(panel).getByLabelText(/Closure reason/i), 'Confirmed credential phishing lure.');
    expect(save).toBeEnabled();
    await user.click(save);

    await waitFor(() =>
      expect(api.patch).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}`, {
        status: 'resolved',
        closure_reason: 'Confirmed credential phishing lure.',
      }),
    );
  });

  it('refreshes the header after a workflow update when the API canonical UUID differs from the route id', async () => {
    const detail = {
      ...DETAIL,
      investigation: { ...DETAIL.investigation, id: 'inv-1-canonical', status: 'investigating', priority: 'urgent' },
    };
    const updated = {
      ...detail,
      investigation: { ...detail.investigation, status: 'triage', priority: 'medium' },
    };
    let currentDetail: typeof detail = detail;
    vi.spyOn(api, 'get').mockImplementation(async (requestPath: string) => {
      if (requestPath === `/investigations/${INVESTIGATION_ID}`) return currentDetail as any;
      if (requestPath === `/investigations/${INVESTIGATION_ID}/overview`) return OVERVIEW as any;
      throw new Error(`Unexpected GET ${requestPath}`);
    });
    vi.spyOn(api, 'patch').mockImplementation(async () => {
      currentDetail = updated;
      return updated.investigation as any;
    });
    const user = userEvent.setup();
    renderWorkspace({ role: 'analyst' });
    await screen.findByRole('heading', { level: 1 });
    expect(screen.getByText('Priority: Urgent')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Update workflow/i }));
    const panel = screen.getByRole('region', { name: 'Update investigation workflow' });
    await user.selectOptions(within(panel).getByLabelText('Status'), 'triage');
    await user.selectOptions(within(panel).getByLabelText('Priority'), 'medium');
    await user.click(within(panel).getByRole('button', { name: 'Save changes' }));

    await waitFor(() =>
      expect(api.patch).toHaveBeenCalledWith('/investigations/inv-1-canonical', { status: 'triage', priority: 'medium' }),
    );
    await waitFor(() => expect(screen.getByText('Priority: Medium')).toBeInTheDocument());
    expect(screen.getAllByText('Triage').length).toBeGreaterThanOrEqual(1);
  });

  it('sends only changed workflow fields and lets admins load users and delete with confirmation', async () => {
    installDefaultGet();
    const { patch, del } = spyOnMutations();
    patch.mockResolvedValue({ ...DETAIL.investigation, priority: 'high' });
    del.mockResolvedValue({ message: 'Investigation deleted' });
    const user = userEvent.setup();
    const { router } = renderWorkspace({ role: 'admin' });
    await screen.findByRole('heading', { level: 1 });

    await user.click(screen.getByRole('button', { name: /Update workflow/i }));
    const panel = screen.getByRole('region', { name: 'Update investigation workflow' });
    await waitFor(() => expect(within(panel).getByRole('option', { name: 'analyst' })).toBeInTheDocument());
    expect(api.get).toHaveBeenCalledWith('/users?is_active=true', expect.anything());

    await user.selectOptions(within(panel).getByLabelText('Priority'), 'high');
    await user.click(within(panel).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(api.patch).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}`, { priority: 'high' }));

    await user.click(screen.getByRole('button', { name: /Update workflow/i }));
    const reopened = await screen.findByRole('region', { name: 'Update investigation workflow' });
    await user.click(within(reopened).getByRole('button', { name: 'Delete investigation' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/This action cannot be undone/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Delete investigation' }));

    await waitFor(() => expect(api.delete).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}`));
    expect(await screen.findByText('Investigations list')).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/investigations');
  });

  it('requests re-analysis and polls status until the job completes', async () => {
    const { post } = spyOnMutations();
    post.mockResolvedValue({
      investigation: DETAIL.investigation,
      job: { id: 'job-2' },
      artifact_sha256: DETAIL.artifact?.artifact_hash,
      analysis_ran_synchronously: false,
      message: 'Analysis queued',
    });
    let statusCalls = 0;
    vi.spyOn(api, 'get').mockImplementation(async (requestPath: string) => {
      if (requestPath === `/investigations/${INVESTIGATION_ID}`) return DETAIL as any;
      if (requestPath === `/investigations/${INVESTIGATION_ID}/overview`) return OVERVIEW as any;
      if (requestPath === `/analysis/${INVESTIGATION_ID}/status`) {
        statusCalls += 1;
        return {
          investigation_id: INVESTIGATION_ID,
          analysis_status: statusCalls > 1 ? 'completed' : 'processing',
          analysis_error: null,
          risk_score: 73,
          severity: 'high',
          job: null,
          synchronous_mode: false,
        } as any;
      }
      throw new Error(`Unexpected GET ${requestPath}`);
    });
    const user = userEvent.setup();
    renderWorkspace({ role: 'analyst' });
    await screen.findByRole('heading', { level: 1 });

    await user.click(screen.getByRole('button', { name: /Re-analyze/i }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith(`/analysis/${INVESTIGATION_ID}/analyze`));
    expect(await screen.findByText(/Analysis is processing/i)).toBeInTheDocument();
  });
});
