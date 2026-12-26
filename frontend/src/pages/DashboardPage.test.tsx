import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReactElement } from 'react';
import { AuthContext, type AuthContextValue } from '../lib/auth-context';
import { api } from '../lib/api';
import { formatDate } from '../lib/format';
import type {
  Campaign,
  DashboardData,
  Indicator,
  InvestigationSummary,
  Me,
  Paginated,
} from '../types';
import { DashboardPage } from './DashboardPage';

vi.mock('recharts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('recharts')>();
  const React = await import('react');
  return {
    ...actual,
    ResponsiveContainer: ({ children }: { children: ReactElement<{ width?: number; height?: number }> }) =>
      React.cloneElement(children, { width: 720, height: 260 }),
  };
});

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
    can: (permission: string) => (role === 'admin' ? true : Boolean(me.permissions[permission])),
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
    risk_score: 64,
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

function makeDashboard(overrides: Partial<DashboardData> = {}): DashboardData {
  const trends = Array.from({ length: 14 }, (_, index) => {
    const day = index + 1;
    return {
      date: `2026-12-${String(day).padStart(2, '0')}`,
      total: day === 13 ? 4 : day === 14 ? 3 : 1,
      high_risk: day === 13 ? 2 : day === 14 ? 1 : 0,
      critical: day === 13 ? 1 : 0,
    };
  });
  return {
    generated_at: '2026-12-14T12:00:00Z',
    stats: {
      total_emails_analyzed: 42,
      total_investigations: 46,
      critical_threats: 3,
      high_risk_emails: 7,
      suspicious_urls: 18,
      suspicious_domains: 11,
      flagged_attachments: 9,
      open_investigations: 5,
      resolved_investigations: 6,
      potential_campaigns: 4,
      confirmed_campaigns: 1,
      total_indicators: 57,
      pending_jobs: 1,
      failed_jobs: 2,
    },
    severity_distribution: [
      { severity: 'critical', count: 3 },
      { severity: 'high', count: 4 },
      { severity: 'medium', count: 5 },
      { severity: 'low', count: 2 },
      { severity: 'informational', count: 0 },
    ],
    status_distribution: [
      { status: 'new', count: 6 },
      { status: 'investigating', count: 2 },
      { status: 'resolved', count: 4 },
    ],
    threat_categories: [
      { category: 'credential_harvesting', count: 4 },
      { category: 'malicious_attachment', count: 2 },
    ],
    risk_bands: [
      { band: 'Informational (0-19)', min: 0, max: 19, count: 1 },
      { band: 'Low (20-39)', min: 20, max: 39, count: 2 },
      { band: 'Medium (40-59)', min: 40, max: 59, count: 5 },
      { band: 'High (60-79)', min: 60, max: 79, count: 4 },
      { band: 'Critical (80-100)', min: 80, max: 100, count: 3 },
    ],
    trends,
    trend_days: 14,
    recent_investigations: [
      makeInvestigation({
        id: 'recent-1',
        investigation_number: 'PHL-2026-000020',
        email_subject: 'Latest suspicious payroll notice',
        sender: 'payroll@example.org',
        sender_domain: 'example.org',
        risk_score: 71,
        severity: 'high',
        status: 'new',
        analysis_status: 'completed',
        created_at: '2026-12-14T09:00:00Z',
      }),
      makeInvestigation({
        id: 'recent-2',
        investigation_number: 'PHL-2026-000019',
        email_subject: 'Older message with no subject',
        sender: 'noreply@example.com',
        sender_domain: 'example.com',
        risk_score: 22,
        severity: 'low',
        status: 'resolved',
        analysis_status: 'completed_with_warnings',
        created_at: '2026-12-13T08:30:00Z',
      }),
    ],
    recent_campaigns: [
      {
        id: 'camp-1',
        campaign_number: 'CMP-2026-000001',
        campaign_name: 'Credential harvesting cluster',
        description: '',
        severity: 'high',
        confidence: 0.72,
        status: 'potential',
        first_seen: '2026-12-10T00:00:00Z',
        last_seen: '2026-12-14T00:00:00Z',
        correlation_summary: {},
        member_count: 3,
        created_at: '2026-12-10T00:00:00Z',
        updated_at: '2026-12-14T00:00:00Z',
      } satisfies Campaign,
    ],
    top_indicators: [
      {
        id: 'ind-1',
        indicator_type: 'url',
        indicator_value: 'https://login.example-phish.test/verify',
        normalized_value: 'https://login.example-phish.test/verify',
        first_seen: '2026-12-10T00:00:00Z',
        last_seen: '2026-12-14T00:00:00Z',
        occurrences: 4,
        risk_level: 'high',
        enrichment_status: 'not_enriched',
        created_at: null,
        updated_at: null,
      } satisfies Indicator,
    ],
    top_sender_domains: [{ domain: 'example.net', count: 3, avg_risk_score: 71.5 }],
    definitions: {
      total_emails_analyzed: 'Investigations whose analysis status is completed or completed with warnings.',
      high_risk_emails: 'Investigations with risk score >= 60 (high or critical band).',
      critical_threats: 'Investigations in the critical severity band (score >= 80).',
      suspicious_urls: 'Distinct URL indicators assessed medium risk or higher by static URL analysis.',
      suspicious_domains: 'Distinct domain indicators assessed medium risk or higher.',
      flagged_attachments: 'Attachment instances assessed medium risk or higher.',
      potential_campaigns: 'Campaign groupings not marked closed (confirmed campaigns remain included).',
    },
    ...overrides,
  };
}

function paginated(items: InvestigationSummary[], total = items.length): Paginated<InvestigationSummary> {
  return { items, total, page: 1, page_size: 4, pages: Math.max(1, Math.ceil(total / 4)) };
}

interface RenderOptions {
  role?: Me['role'];
  critical?: InvestigationSummary[] | Error;
  high?: InvestigationSummary[] | Error;
  criticalTotal?: number;
  highTotal?: number;
}

function renderDashboard(auth: AuthContextValue, options: RenderOptions = {}) {
  const critical = options.critical ?? [];
  const high = options.high ?? [];
  const getSpy = vi.spyOn(api, 'get').mockImplementation((path: string) => {
    if (path.startsWith('/dashboard')) return Promise.resolve(makeDashboard()) as never;
    if (path.startsWith('/investigations') && path.includes('severity=critical')) {
      if (critical instanceof Error) return Promise.reject(critical) as never;
      return Promise.resolve(paginated(critical, options.criticalTotal ?? critical.length)) as never;
    }
    if (path.startsWith('/investigations') && path.includes('severity=high')) {
      if (high instanceof Error) return Promise.reject(high) as never;
      return Promise.resolve(paginated(high, options.highTotal ?? high.length)) as never;
    }
    return Promise.reject(new Error(`Unexpected request: ${path}`)) as never;
  });
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const result = render(
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={auth}>
        <MemoryRouter initialEntries={['/']}>
          <DashboardPage />
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  return { ...result, getSpy };
}

const CRITICAL_1 = makeInvestigation({
  id: 'critical-1',
  investigation_number: 'PHL-2026-000101',
  email_subject: 'Urgent payroll update — verify now',
  sender: 'payroll@payroll-secure.test',
  sender_domain: 'payroll-secure.test',
  risk_score: 94,
  severity: 'critical',
  status: 'investigating',
  created_at: '2026-12-14T11:00:00Z',
});
const CRITICAL_2 = makeInvestigation({
  id: 'critical-2',
  investigation_number: 'PHL-2026-000102',
  email_subject: 'Password expires today',
  sender: 'it-help@example-login.test',
  sender_domain: 'example-login.test',
  risk_score: 86,
  severity: 'critical',
  status: 'new',
  created_at: '2026-12-13T11:00:00Z',
});
const HIGH_1 = makeInvestigation({
  id: 'high-1',
  investigation_number: 'PHL-2026-000103',
  email_subject: 'Shared document requires sign-in',
  sender: 'docs@files-share.test',
  sender_domain: 'files-share.test',
  risk_score: 72,
  severity: 'high',
  status: 'triage',
  created_at: '2026-12-12T11:00:00Z',
});
const HIGH_2 = makeInvestigation({
  id: 'high-2',
  investigation_number: 'PHL-2026-000104',
  email_subject: 'Overdue invoice #8821',
  sender: 'accounts@vendor-billing.test',
  sender_domain: 'vendor-billing.test',
  risk_score: 65,
  severity: 'high',
  status: 'new',
  created_at: '2026-12-11T11:00:00Z',
});

describe('DashboardPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows a loading state while the overview is fetched', () => {
    vi.spyOn(api, 'get').mockImplementation(() => new Promise(() => undefined) as never);
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={queryClient}>
        <AuthContext.Provider value={makeAuth('analyst')}>
          <MemoryRouter initialEntries={['/']}>
            <DashboardPage />
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>,
    );

    expect(screen.getByRole('heading', { name: /threat posture at a glance/i })).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('Loading dashboard metrics…');
  });

  it('renders a distinct, ordered priority section with direct investigation links', async () => {
    renderDashboard(makeAuth('analyst'), {
      critical: [CRITICAL_1, CRITICAL_2],
      high: [HIGH_1, HIGH_2],
      criticalTotal: 2,
      highTotal: 2,
    });

    const attention = await screen.findByRole('region', { name: /needs attention/i });
    expect(within(attention).getByRole('link', { name: '2 critical' })).toHaveAttribute(
      'href',
      '/investigations?severity=critical&sort=risk_score&order=desc',
    );
    expect(within(attention).getByRole('link', { name: '2 high' })).toHaveAttribute(
      'href',
      '/investigations?severity=high&sort=risk_score&order=desc',
    );

    const items = within(attention).getAllByRole('listitem');
    expect(items).toHaveLength(4);
    expect(within(items[0]).getByText('Urgent payroll update — verify now')).toBeInTheDocument();
    expect(within(items[0]).getByRole('link', { name: /PHL-2026-000101/ })).toHaveAttribute('href', '/investigations/critical-1');
    expect(within(items[0]).getByRole('link', { name: 'Urgent payroll update — verify now' })).toHaveAttribute(
      'href',
      '/investigations/critical-1',
    );
    expect(within(items[0]).getByText('payroll@payroll-secure.test')).toBeInTheDocument();
    expect(within(items[0]).getByText('94')).toBeInTheDocument();
    expect(within(items[0]).getByText('Critical')).toBeInTheDocument();
    expect(within(items[0]).getByText('Investigating')).toBeInTheDocument();
    expect(within(items[0]).getByText(formatDate(CRITICAL_1.created_at, false))).toBeInTheDocument();
    expect(within(items[1]).getByText('PHL-2026-000102')).toBeInTheDocument();
    expect(within(items[2]).getByText('Shared document requires sign-in')).toBeInTheDocument();
    expect(within(items[3]).getByText('Overdue invoice #8821')).toBeInTheDocument();
  });

  it('caps the priority list while reporting full API totals', async () => {
    const criticalTotal = 9;
    const critical = Array.from({ length: 6 }, (_, index) =>
      makeInvestigation({
        id: `crit-${index}`,
        investigation_number: `PHL-2026-0002${String(index).padStart(2, '0')}`,
        email_subject: `Critical subject ${index}`,
        risk_score: 95 - index,
        severity: 'critical',
      }),
    );
    renderDashboard(makeAuth('analyst'), { critical, high: [HIGH_1, HIGH_2], criticalTotal, highTotal: 2 });

    const attention = await screen.findByRole('region', { name: /needs attention/i });
    expect(within(attention).getByRole('link', { name: '9 critical' })).toBeInTheDocument();
    expect(within(attention).getByRole('link', { name: '2 high' })).toBeInTheDocument();
    expect(within(attention).getAllByRole('listitem')).toHaveLength(5);
    expect(within(attention).getByText('Critical subject 4')).toBeInTheDocument();
    expect(within(attention).queryByText('Critical subject 5')).not.toBeInTheDocument();
    expect(within(attention).queryByText('Shared document requires sign-in')).not.toBeInTheDocument();
  });

  it('shows an honest empty state when nothing is critical or high risk', async () => {
    renderDashboard(makeAuth('analyst'), { critical: [], high: [] });
    const attention = await screen.findByRole('region', { name: /needs attention/i });

    expect(within(attention).getByText('No critical or high-risk investigations')).toBeInTheDocument();
    expect(within(attention).getByRole('link', { name: /browse investigation queue/i })).toHaveAttribute('href', '/investigations');
  });

  it('keeps the rest of the dashboard usable when the priority request fails', async () => {
    renderDashboard(makeAuth('analyst'), { critical: new Error('Priority feed unavailable'), high: [] });

    expect(await screen.findByText('Priority investigations unavailable')).toBeInTheDocument();
    expect(screen.getByText('Priority feed unavailable')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /posture metrics/i })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /investigation volume & risk trend/i })).toBeInTheDocument();
  });

  it('presents primary and secondary metrics with definitions and counts', async () => {
    renderDashboard(makeAuth('analyst'), { critical: [CRITICAL_1], high: [HIGH_1] });

    const metrics = await screen.findByRole('region', { name: /posture metrics/i });
    expect(within(metrics).getByText('Emails analyzed')).toBeInTheDocument();
    expect(within(metrics).getByText('42')).toBeInTheDocument();
    expect(within(metrics).getByText('Critical threats')).toBeInTheDocument();
    expect(within(metrics).getByText('3')).toBeInTheDocument();
    expect(within(metrics).getByText('High-risk emails')).toBeInTheDocument();
    expect(within(metrics).getByText('7')).toBeInTheDocument();
    expect(within(metrics).getByText('Open investigations')).toBeInTheDocument();
    expect(within(metrics).getByText('5')).toBeInTheDocument();
    expect(
      within(metrics).getByRole('button', {
        name: 'Investigations whose analysis status is completed or completed with warnings.',
      }),
    ).toBeInTheDocument();
    expect(within(metrics).getByText('1 confirmed')).toBeInTheDocument();
    for (const label of [
      'Suspicious URLs',
      'Suspicious domains',
      'Flagged attachments',
      'Potential campaigns',
      'Resolved investigations',
      'Total indicators',
      'Pending analysis jobs',
      'Failed analysis jobs',
    ]) {
      expect(within(metrics).getByText(label)).toBeInTheDocument();
    }
    expect(within(metrics).getByText('57')).toBeInTheDocument();
    expect(within(metrics).getByText('18')).toBeInTheDocument();
    expect(within(metrics).getByText('11')).toBeInTheDocument();
    expect(within(metrics).getByText('9')).toBeInTheDocument();
  });

  it('links job alerts to Email Analysis only for roles that can upload', async () => {
    const { unmount } = renderDashboard(makeAuth('analyst'), { critical: [CRITICAL_1], high: [] });
    const jobAlert = await screen.findByRole('status', { name: /analysis job attention/i });
    expect(within(jobAlert).getByText(/1 queued or processing/)).toBeInTheDocument();
    expect(within(jobAlert).getByText(/2 failed/)).toBeInTheDocument();
    expect(within(jobAlert).getByRole('link', { name: /open email analysis/i })).toHaveAttribute('href', '/analysis');
    unmount();

    renderDashboard(makeAuth('viewer'), { critical: [CRITICAL_1], high: [] });
    const viewerAlert = await screen.findByRole('status', { name: /analysis job attention/i });
    expect(within(viewerAlert).queryByRole('link', { name: /open email analysis/i })).not.toBeInTheDocument();
    expect(within(viewerAlert).getByText(/ask an analyst or administrator to review the queue/i)).toBeInTheDocument();
  });

  it('renders the trend chart legend, data table and populated series', async () => {
    renderDashboard(makeAuth('analyst'), { critical: [CRITICAL_1], high: [] });
    const trend = await screen.findByRole('region', { name: /investigation volume & risk trend/i });

    expect(within(trend).getByRole('img', { name: /daily uploads and risk counts for the last 14 days/i })).toBeInTheDocument();
    expect(within(trend).getByText('Total uploads')).toBeInTheDocument();
    expect(within(trend).getByText('High risk (score ≥ 60)')).toBeInTheDocument();
    expect(within(trend).getByText('Critical severity')).toBeInTheDocument();
    expect(within(trend).getByText('View daily data table')).toBeInTheDocument();
    expect(within(trend).getByText('2026-12-13')).toBeInTheDocument();
    expect(within(trend).queryByText(/Only 1 day has uploads/i)).not.toBeInTheDocument();
  });

  it('shows empty and insufficient-data handling for trends from the same API data', async () => {
    const emptyTrends = Array.from({ length: 14 }, (_, index) => ({
      date: `2026-12-${String(index + 1).padStart(2, '0')}`,
      total: 0,
      high_risk: 0,
      critical: 0,
    }));
    const { unmount } = (() => {
      vi.spyOn(api, 'get').mockImplementation((path: string) => {
        if (path.startsWith('/dashboard')) return Promise.resolve(makeDashboard({ trends: emptyTrends })) as never;
        return Promise.resolve(paginated([])) as never;
      });
      const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      const result = render(
        <QueryClientProvider client={queryClient}>
          <AuthContext.Provider value={makeAuth('analyst')}>
            <MemoryRouter initialEntries={['/']}>
              <DashboardPage />
            </MemoryRouter>
          </AuthContext.Provider>
        </QueryClientProvider>,
      );
      return result;
    })();

    const trend = await screen.findByRole('region', { name: /investigation volume & risk trend/i });
    expect(within(trend).getByText('No uploads in this window')).toBeInTheDocument();
    expect(within(trend).queryByRole('img')).not.toBeInTheDocument();
    unmount();
    vi.restoreAllMocks();

    const oneDay = emptyTrends.map((row, index) => (index === 13 ? { ...row, total: 2, high_risk: 1 } : row));
    vi.spyOn(api, 'get').mockImplementation((path: string) => {
      if (path.startsWith('/dashboard')) return Promise.resolve(makeDashboard({ trends: oneDay })) as never;
      return Promise.resolve(paginated([])) as never;
    });
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={queryClient}>
        <AuthContext.Provider value={makeAuth('analyst')}>
          <MemoryRouter initialEntries={['/']}>
            <DashboardPage />
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>,
    );
    const caveatTrend = await screen.findByRole('region', { name: /investigation volume & risk trend/i });
    expect(within(caveatTrend).getByText(/Only 1 day has uploads in this window/i)).toBeInTheDocument();
    expect(within(caveatTrend).getByRole('img')).toBeInTheDocument();
  });

  it('renders severity, workload, risk bands, intelligence and recent activity from API data', async () => {
    renderDashboard(makeAuth('analyst'), { critical: [CRITICAL_1], high: [] });

    const severity = await screen.findByRole('region', { name: /severity distribution/i });
    expect(within(severity).getByText('Critical')).toBeInTheDocument();
    expect(within(severity).getByText('High')).toBeInTheDocument();
    expect(within(severity).queryByText('Informational')).not.toBeInTheDocument();

    const workload = screen.getByRole('region', { name: /workload by status/i });
    expect(within(workload).getByText('New')).toBeInTheDocument();
    expect(within(workload).getByText('Investigating')).toBeInTheDocument();
    expect(within(workload).getByText('Resolved')).toBeInTheDocument();

    const bands = screen.getByRole('region', { name: /risk score bands/i });
    expect(within(bands).getByText('Critical (80-100)')).toBeInTheDocument();
    expect(within(bands).getByText('5')).toBeInTheDocument();

    const categories = screen.getByRole('region', { name: /threat categories/i });
    expect(within(categories).getByText('credential harvesting')).toBeInTheDocument();
    expect(within(categories).getByText('malicious attachment')).toBeInTheDocument();

    const domains = screen.getByRole('region', { name: /top sender domains/i });
    expect(within(domains).getByRole('link', { name: 'example.net' })).toHaveAttribute('href', '/investigations?q=example.net');
    expect(within(domains).getByText(/avg 72/i)).toBeInTheDocument();

    const recent = screen.getByRole('region', { name: /recent investigations/i });
    expect(within(recent).getByRole('link', { name: /PHL-2026-000020/ })).toHaveAttribute('href', '/investigations/recent-1');
    expect(within(recent).getByText('Latest suspicious payroll notice')).toBeInTheDocument();
    expect(within(recent).getByText('Older message with no subject')).toBeInTheDocument();
    expect(within(recent).getByRole('link', { name: /view all/i })).toHaveAttribute('href', '/investigations');

    const campaigns = screen.getByRole('region', { name: /recent campaigns/i });
    expect(within(campaigns).getByText('Credential harvesting cluster')).toBeInTheDocument();
    expect(within(campaigns).getByRole('link', { name: /credential harvesting cluster/i })).toHaveAttribute(
      'href',
      '/campaigns/camp-1',
    );

    const indicators = screen.getByRole('region', { name: /top risky indicators/i });
    expect(within(indicators).getByText('https://login.example-phish.test/verify')).toBeInTheDocument();
    expect(within(indicators).getByRole('link', { name: /explore iocs/i })).toHaveAttribute('href', '/iocs');
  });

  it('shows a role-aware onboarding empty state when the workspace has no investigations', async () => {
    const empty = makeDashboard({
      stats: {
        total_emails_analyzed: 0,
        total_investigations: 0,
        critical_threats: 0,
        high_risk_emails: 0,
        suspicious_urls: 0,
        suspicious_domains: 0,
        flagged_attachments: 0,
        open_investigations: 0,
        resolved_investigations: 0,
        potential_campaigns: 0,
        confirmed_campaigns: 0,
        total_indicators: 0,
        pending_jobs: 0,
        failed_jobs: 0,
      },
      severity_distribution: [],
      status_distribution: [],
      threat_categories: [],
      risk_bands: [],
      recent_investigations: [],
      recent_campaigns: [],
      top_indicators: [],
      top_sender_domains: [],
      trends: Array.from({ length: 14 }, (_, index) => ({
        date: `2026-12-${String(index + 1).padStart(2, '0')}`,
        total: 0,
        high_risk: 0,
        critical: 0,
      })),
    });
    const getSpy = vi.spyOn(api, 'get').mockImplementation((path: string) => {
      if (path.startsWith('/dashboard')) return Promise.resolve(empty) as never;
      return Promise.resolve(paginated([])) as never;
    });
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { unmount } = render(
      <QueryClientProvider client={queryClient}>
        <AuthContext.Provider value={makeAuth('analyst')}>
          <MemoryRouter initialEntries={['/']}>
            <DashboardPage />
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>,
    );

    expect(await screen.findByText('No investigations yet')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /analyze an email/i })).toHaveAttribute('href', '/analysis');
    expect(screen.queryByRole('region', { name: /severity distribution/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('region', { name: /investigation volume & risk trend/i })).not.toBeInTheDocument();
    expect(getSpy).toHaveBeenCalledWith('/dashboard?days=14', expect.any(AbortSignal));
    unmount();
    vi.restoreAllMocks();

    vi.spyOn(api, 'get').mockImplementation((path: string) => {
      if (path.startsWith('/dashboard')) return Promise.resolve(empty) as never;
      return Promise.resolve(paginated([])) as never;
    });
    const viewerClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={viewerClient}>
        <AuthContext.Provider value={makeAuth('viewer')}>
          <MemoryRouter initialEntries={['/']}>
            <DashboardPage />
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>,
    );
    expect(await screen.findByText('No investigations yet')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /analyze an email/i })).not.toBeInTheDocument();
    expect(screen.getByText(/ask an analyst or administrator to upload an email/i)).toBeInTheDocument();
  });

  it('shows an error with retry, refreshes on demand and reloads for a new trend window', async () => {
    const user = userEvent.setup();
    let dashboardAttempts = 0;
    const getSpy = vi.spyOn(api, 'get').mockImplementation((path: string) => {
      if (path.startsWith('/dashboard')) {
        dashboardAttempts += 1;
        if (dashboardAttempts === 1) return Promise.reject(new Error('Dashboard unavailable')) as never;
        return Promise.resolve(makeDashboard()) as never;
      }
      return Promise.resolve(paginated([])) as never;
    });
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={queryClient}>
        <AuthContext.Provider value={makeAuth('analyst')}>
          <MemoryRouter initialEntries={['/']}>
            <DashboardPage />
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>,
    );

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Request failed');
    expect(alert).toHaveTextContent('Dashboard unavailable');
    await user.click(within(alert).getByRole('button', { name: /retry/i }));

    expect(await screen.findByRole('heading', { name: /posture metrics/i })).toBeInTheDocument();
    expect(dashboardAttempts).toBe(2);

    const beforeRefresh = getSpy.mock.calls.length;
    await user.click(screen.getByRole('button', { name: /refresh/i }));
    await waitFor(() => expect(getSpy.mock.calls.length).toBeGreaterThan(beforeRefresh));
    await waitFor(() =>
      expect(getSpy.mock.calls.some(([path]) => String(path).startsWith('/investigations'))).toBe(true),
    );

    await user.selectOptions(screen.getByRole('combobox', { name: /trend window/i }), '30');
    await waitFor(() => expect(getSpy).toHaveBeenCalledWith('/dashboard?days=30', expect.any(AbortSignal)));
  });

  it('renders only semantic design-token classes, not the legacy palette', async () => {
    const { container } = renderDashboard(makeAuth('analyst'), { critical: [CRITICAL_1], high: [HIGH_1] });
    await screen.findByRole('heading', { name: /posture metrics/i });

    expect(container.innerHTML).not.toMatch(
      /\b(?:bg|text|border|divide|ring|from|via|to)-(?:slate|sky|rose|orange|amber|emerald|indigo|violet|gray|zinc|neutral|stone)-\d/,
    );
  });
});
