import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { AuthContext } from '../lib/auth-context';
import { ApiError, api } from '../lib/api';
import type { HealthCheckResponse, IntelligenceResultsResponse, Me, ProvidersResponse } from '../types';
import { ThreatIntelligencePage } from './ThreatIntelligencePage';
import {
  DNS_ERROR_RESULT,
  URLHAUS_MALICIOUS_RESULT,
  deferred,
  makeHealthCheck,
  makeIndicator,
  makeProvider,
  makeProvidersResponse,
  makeResultsResponse,
  makeTiResult,
  makeTypesResponse,
} from '../test/intel-fixtures';
import { installDomStubs, makeAuth } from './investigation/workspace-test-utils';

beforeAll(installDomStubs);

afterEach(() => {
  vi.restoreAllMocks();
});

type GetImpl = (path: string) => unknown | Promise<unknown>;

const ACTIVITY_ITEMS = [
  {
    ...URLHAUS_MALICIOUS_RESULT,
    indicator: makeIndicator({
      id: 'ind-url',
      indicator_type: 'url',
      indicator_value: 'https://amazon-promo.example/claim?token=[REDACTED]',
      risk_level: 'high',
    }),
  },
  DNS_ERROR_RESULT,
];

function defaultGet(path: string): unknown {
  if (path === '/intelligence/providers') return makeProvidersResponse();
  if (path.startsWith('/intelligence/results')) return makeResultsResponse(ACTIVITY_ITEMS as any);
  if (path === '/indicators/types') return makeTypesResponse();
  throw new Error(`Unexpected GET ${path}`);
}

function renderPage(options: { role?: Me['role']; getImpl?: GetImpl } = {}) {
  const { role = 'analyst', getImpl = defaultGet } = options;
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  const get = vi.spyOn(api, 'get').mockImplementation(async (path: string) => (await getImpl(path)) as any);
  const view = render(
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={makeAuth(role)}>
        <MemoryRouter initialEntries={['/intelligence']}>
          <Routes>
            <Route path="/intelligence" element={<ThreatIntelligencePage />} />
            <Route path="/iocs/:indicatorId" element={<div>Indicator detail route</div>} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  return { ...view, get, queryClient };
}

describe('ThreatIntelligencePage overview and providers', () => {
  it('reports configuration, last recorded outcomes and coverage only from the API responses', async () => {
    renderPage();

    const overview = await screen.findByRole('region', { name: 'Intelligence overview' });
    await within(overview).findByText('3 of 5');
    expect(within(overview).getByText('None recorded')).toBeInTheDocument();
    expect(within(overview).getAllByText('2').length).toBeGreaterThanOrEqual(1);
    expect(within(overview).getByText(/1 succeeded, 1 failed/)).toBeInTheDocument();
    expect(
      within(overview).getByText(/The API does not expose a global lookup count/),
    ).toBeInTheDocument();
    await within(overview).findByText('5 of 9 indicator types');
    expect(within(overview).getByText(/Server-side configuration only/)).toBeInTheDocument();
    expect(within(overview).getByText(/Not an uptime measurement/)).toBeInTheDocument();

    const cards = screen.getAllByRole('article');
    expect(cards).toHaveLength(5);

    const urlhaus = screen.getByRole('article', { name: 'URLhaus provider' });
    expect(within(urlhaus).getByText('urlhaus')).toBeInTheDocument();
    expect(within(urlhaus).getByText('Configured')).toBeInTheDocument();
    expect(within(urlhaus).getByText('Not yet checked')).toBeInTheDocument();
    expect(
      within(urlhaus).getByText(/Configured, but no health check or lookup outcome has been recorded/),
    ).toBeInTheDocument();
    expect(within(urlhaus).getByText('No API key required')).toBeInTheDocument();
    expect(within(urlhaus).getByText('Indicator value leaves PhishLab when queried')).toBeInTheDocument();
    expect(within(urlhaus).getByText('1 hour for repeat lookups')).toBeInTheDocument();
    expect(within(urlhaus).getByText('Never checked or looked up')).toBeInTheDocument();
    for (const label of ['URL', 'Domain', 'SHA-256']) {
      expect(within(urlhaus).getByText(label)).toBeInTheDocument();
    }

    const rdap = screen.getByRole('article', { name: 'RDAP provider' });
    expect(within(rdap).getByText('Queried against public registry data')).toBeInTheDocument();
    expect(within(rdap).getByText('24 hours for repeat lookups')).toBeInTheDocument();

    const virusTotal = screen.getByRole('article', { name: 'VirusTotal provider' });
    expect(within(virusTotal).getByText('Not configured')).toBeInTheDocument();
    expect(
      within(virusTotal).getByText('API key from server variable VIRUSTOTAL_API_KEY'),
    ).toBeInTheDocument();
    expect(
      within(virusTotal).getByText(/Skipped during lookups until configured on the server/),
    ).toBeInTheDocument();
    expect(within(virusTotal).queryByText('Configured')).not.toBeInTheDocument();

    // Analysts cannot run admin-only health checks.
    expect(screen.queryByRole('button', { name: /Run health check/ })).not.toBeInTheDocument();
    expect(screen.getAllByText('Admin-only health check')).toHaveLength(5);
  });

  it('derives lookup coverage by indicator type and keeps the consent policy visible', async () => {
    renderPage();

    const coverage = await screen.findByRole('region', { name: 'Lookup coverage by indicator type' });
    const rows = await within(coverage).findAllByRole('row');
    expect(rows).toHaveLength(10);
    const urlRow = within(coverage).getByRole('rowheader', { name: 'URL' }).closest('tr') as HTMLElement;
    expect(within(urlRow).getByText('Configured provider available')).toBeInTheDocument();
    expect(within(urlRow).getByText('URLhaus')).toBeInTheDocument();
    expect(within(urlRow).getByText('VirusTotal, URLhaus')).toBeInTheDocument();

    const sha1Row = within(coverage).getByRole('rowheader', { name: 'SHA-1 hash' }).closest('tr') as HTMLElement;
    expect(within(sha1Row).getByText('No configured provider')).toBeInTheDocument();
    expect(within(sha1Row).getByText('None')).toBeInTheDocument();

    const emailRow = within(coverage).getByRole('rowheader', { name: 'Email address' }).closest('tr') as HTMLElement;
    expect(within(emailRow).getByText('Not sent externally')).toBeInTheDocument();

    expect(screen.getByText(/Every manual lookup and enrichment requires the analyst to confirm explicit consent/)).toBeInTheDocument();
    expect(screen.getByText(/auto_enrich \(disabled by default; administrator-controlled\)/)).toBeInTheDocument();
    expect(
      screen.getByText(/URL indicators are sent in full \(including query values\) to URL-focused providers after consent/),
    ).toBeInTheDocument();
    // API keys are never displayed as values, only the variable name.
    expect(screen.queryByText(/sk-[A-Za-z0-9]/)).not.toBeInTheDocument();
  });

  it('shows explicit last-recorded-outcome states for healthy, failed and rate-limited providers', async () => {
    const providers: ProvidersResponse = makeProvidersResponse({
      providers: [
        makeProvider({
          provider: 'urlhaus',
          last_health_check: '2026-12-25T09:00:00Z',
          last_health_status: 'healthy',
          last_health_message: 'example.com resolved for probe.',
        }),
        makeProvider({
          provider: 'dns',
          last_health_check: '2026-12-25T09:05:00Z',
          last_health_status: 'error',
          last_health_message: 'Probe <script>window.__phase4Xss=1</script> failed.',
        }),
        makeProvider({
          provider: 'rdap',
          last_health_check: '2026-12-25T09:10:00Z',
          last_health_status: 'rate_limited',
          last_health_message: 'Health probe skipped: retry in 60s.',
        }),
      ],
    });
    renderPage({
      getImpl: (path) => {
        if (path === '/intelligence/providers') return providers;
        return defaultGet(path);
      },
    });

    const urlhaus = await screen.findByRole('article', { name: 'URLhaus provider' });
    expect(within(urlhaus).getByText('Last check or lookup succeeded')).toBeInTheDocument();
    expect(within(urlhaus).getByText('example.com resolved for probe.')).toBeInTheDocument();
    expect(within(urlhaus).getByText('Outcome: Health probe succeeded')).toBeInTheDocument();

    const dns = screen.getByRole('article', { name: 'DNS provider' });
    expect(within(dns).getByText('Last check or lookup failed')).toBeInTheDocument();
    expect(within(dns).getByText('Probe <script>window.__phase4Xss=1</script> failed.')).toBeInTheDocument();
    expect(within(dns).getByText('Outcome: Health probe failed')).toBeInTheDocument();

    const rdap = screen.getByRole('article', { name: 'RDAP provider' });
    expect(within(rdap).getByText('Rate limited at last check')).toBeInTheDocument();
    expect(within(rdap).getByText('Outcome: Health probe skipped — rate limited')).toBeInTheDocument();

    // Provider messages are rendered as text, never as HTML.
    expect(document.querySelector('script')).toBeNull();

    const overview = screen.getByRole('region', { name: 'Intelligence overview' });
    expect(within(overview).getByText('1 succeeded · 1 failed')).toBeInTheDocument();
    expect(within(overview).getByText(/1 rate limited/)).toBeInTheDocument();
  });
});

describe('ThreatIntelligencePage recent activity', () => {
  it('lists stored provider results newest first with escaped untrusted text and indicator links', async () => {
    const xss = makeTiResult({
      id: 'ti-xss',
      provider: 'custom-provider',
      status: 'error',
      verdict: 'unknown',
      summary: '<img src=x onerror="window.__phase4Xss=1"> raw provider text',
      error: '<svg onload="window.__phase4Xss=2"> upstream error',
      lookup_timestamp: '2026-12-24T14:00:00Z',
    });
    renderPage({
      getImpl: (path) => {
        if (path === '/intelligence/providers') return makeProvidersResponse();
        if (path.startsWith('/intelligence/results')) return makeResultsResponse([xss, ...ACTIVITY_ITEMS] as any);
        return defaultGet(path);
      },
    });

    const activity = await screen.findByRole('region', { name: 'Recent intelligence activity' });
    const rows = await within(activity).findAllByRole('row');
    expect(rows).toHaveLength(4);

    // Newest first: custom-provider (14:00), DNS failure (13:00), URLhaus (12:00).
    expect(rows[1]).toHaveTextContent('Custom Provider');
    expect(rows[1]).toHaveTextContent('Lookup failed');
    expect(rows[1]).toHaveTextContent('<img src=x onerror="window.__phase4Xss=1"> raw provider text');
    expect(rows[1]).toHaveTextContent('<svg onload="window.__phase4Xss=2"> upstream error');
    expect(rows[1]).toHaveTextContent('Indicator details unavailable');

    expect(rows[2]).toHaveTextContent('DNS');
    expect(rows[2]).toHaveTextContent('Lookup failed');
    expect(rows[2]).toHaveTextContent('Unknown');
    expect(rows[2]).toHaveTextContent('<img src=x onerror="window.__phase4Xss=1"> DNS resolver returned SERVFAIL.');

    expect(rows[3]).toHaveTextContent('URLhaus');
    expect(rows[3]).toHaveTextContent('Lookup succeeded');
    expect(rows[3]).toHaveTextContent('Malicious');
    const link = within(rows[3]).getByRole('link');
    expect(link).toHaveAttribute('href', '/iocs/ind-url');
    expect(within(rows[3]).getByText('High')).toBeInTheDocument();
    expect(within(rows[3]).getByRole('button', { name: 'Copy indicator value' })).toBeInTheDocument();

    const container = activity.parentElement as HTMLElement;
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('svg[onload]')).toBeNull();
    expect(container.querySelector('script')).toBeNull();
    expect((window as any).__phase4Xss).toBeUndefined();

    expect(within(activity).getByText(/Cached provider results are shown newest first/)).toBeInTheDocument();
    expect(within(activity).getByText(/no complete lookup-attempt history endpoint is exposed/)).toBeInTheDocument();
  });

  it('applies provider and verdict filters through API query parameters', async () => {
    const getImpl = vi.fn((path: string) => {
      if (path === '/intelligence/providers') return Promise.resolve(makeProvidersResponse());
      if (path.startsWith('/intelligence/results')) {
        if (path.includes('provider=urlhaus')) return Promise.resolve(makeResultsResponse([]));
        return Promise.resolve(makeResultsResponse(ACTIVITY_ITEMS as any));
      }
      return Promise.resolve(makeTypesResponse());
    });
    const { get } = renderPage({ getImpl });
    const user = userEvent.setup();

    const activity = await screen.findByRole('region', { name: 'Recent intelligence activity' });
    await within(activity).findAllByRole('row');

    await user.selectOptions(screen.getByLabelText('Provider'), 'urlhaus');
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith('/intelligence/results?limit=100&provider=urlhaus', expect.anything()),
    );
    expect(await within(activity).findByText('No stored results match these filters')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Verdict'), 'malicious');
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith(
        '/intelligence/results?limit=100&provider=urlhaus&verdict=malicious',
        expect.anything(),
      ),
    );
  });

  it('shows honest empty states with no stored results and for read-only viewers', async () => {
    renderPage({
      role: 'viewer',
      getImpl: (path) => {
        if (path.startsWith('/intelligence/results')) return makeResultsResponse([]);
        return defaultGet(path);
      },
    });

    const activity = await screen.findByRole('region', { name: 'Recent intelligence activity' });
    expect(await within(activity).findByText('No provider results stored yet')).toBeInTheDocument();
    expect(
      within(activity).getByText(/Analyst or administrator access is required to run lookups/),
    ).toBeInTheDocument();
    // Viewer still sees provider and coverage data, read-only.
    expect(await screen.findByRole('region', { name: 'Intelligence overview' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Run health check/ })).not.toBeInTheDocument();
  });

  it('handles an empty provider list without inventing counts', async () => {
    renderPage({
      getImpl: (path) => {
        if (path === '/intelligence/providers') return makeProvidersResponse({ providers: [] });
        if (path.startsWith('/intelligence/results')) return makeResultsResponse([]);
        return makeTypesResponse();
      },
    });

    expect(await screen.findByText('No intelligence providers reported')).toBeInTheDocument();
    const overview = screen.getByRole('region', { name: 'Intelligence overview' });
    expect(within(overview).getAllByText('—').length).toBeGreaterThanOrEqual(2);
    expect(within(overview).queryByText(/0 of/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Run health check/ })).not.toBeInTheDocument();
  });
});

describe('ThreatIntelligencePage errors and admin health checks', () => {
  it('shows retryable error alerts for providers, results and coverage requests', async () => {
    let providersFail = true;
    const get = vi.fn((path: string) => {
      if (path === '/intelligence/providers') {
        return providersFail
          ? Promise.reject(new ApiError(503, 'unavailable', 'Providers service unavailable.'))
          : Promise.resolve(makeProvidersResponse());
      }
      if (path.startsWith('/intelligence/results')) {
        return Promise.reject(new ApiError(500, 'server_error', 'Results service unavailable.'));
      }
      if (path === '/indicators/types') {
        return Promise.reject(new ApiError(500, 'server_error', 'Coverage service unavailable.'));
      }
      return Promise.reject(new Error(`Unexpected GET ${path}`));
    });
    renderPage({ getImpl: get });
    const user = userEvent.setup();

    expect(await screen.findByText('Providers service unavailable.')).toBeInTheDocument();
    expect(await screen.findByText('Results service unavailable.')).toBeInTheDocument();
    expect(await screen.findByText('Coverage service unavailable.')).toBeInTheDocument();
    // Recent activity section still renders even when providers failed.
    expect(screen.getByRole('region', { name: 'Recent intelligence activity' })).toBeInTheDocument();

    providersFail = false;
    const alerts = screen.getAllByRole('alert');
    const providersAlert = alerts.find((alert) => alert.textContent?.includes('Providers service unavailable.')) as HTMLElement;
    await user.click(within(providersAlert).getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('region', { name: 'Intelligence overview' })).toBeInTheDocument();
    expect(screen.queryByText('Providers service unavailable.')).not.toBeInTheDocument();
  });

  it('lets administrators run one health check at a time and announces the recorded outcome', async () => {
    const pending = deferred<HealthCheckResponse>();
    const post = vi.spyOn(api, 'post').mockReturnValue(pending.promise as any);
    const { get } = renderPage({ role: 'admin' });
    const user = userEvent.setup();

    const urlhausButton = await screen.findByRole('button', { name: 'Run health check for URLhaus' });
    expect(screen.getAllByRole('button', { name: /Run health check/ })).toHaveLength(5);
    await user.click(urlhausButton);

    expect(post).toHaveBeenCalledWith('/intelligence/providers/urlhaus/health');
    await waitFor(() => expect(urlhausButton).toHaveAttribute('aria-busy', 'true'));
    // Every health check is disabled while one is in flight, preventing duplicate probes.
    for (const button of screen.getAllByRole('button', { name: /Run health check/ })) {
      expect(button).toBeDisabled();
    }
    await user.click(urlhausButton);
    expect(post).toHaveBeenCalledTimes(1);

    const providerCallsBefore = get.mock.calls.filter(([path]) => path === '/intelligence/providers').length;
    pending.resolve(makeHealthCheck());
    expect(await screen.findByText(/URLhaus:/)).toBeInTheDocument();
    expect(screen.getByText(/Health probe succeeded — URLhaus domain lookup succeeded\./)).toBeInTheDocument();
    await waitFor(() =>
      expect(
        get.mock.calls.filter(([path]) => path === '/intelligence/providers').length,
      ).toBeGreaterThan(providerCallsBefore),
    );
    await waitFor(() => expect(urlhausButton).not.toBeDisabled());
  });

  it('reports a failed health check without marking the provider healthy', async () => {
    const post = vi
      .spyOn(api, 'post')
      .mockRejectedValue(new ApiError(502, 'provider_error', 'Health probe transport error.'));
    renderPage({ role: 'admin' });
    const user = userEvent.setup();

    await user.click(await screen.findByRole('button', { name: 'Run health check for DNS' }));
    expect(post).toHaveBeenCalledWith('/intelligence/providers/dns/health');
    expect(await screen.findByText('Health check failed')).toBeInTheDocument();
    expect(screen.getByText('Health probe transport error.')).toBeInTheDocument();
    expect(screen.queryByText('Health probe succeeded')).not.toBeInTheDocument();
    // The URLhaus card still reports its real state: configured but not yet checked.
    const urlhaus = screen.getByRole('article', { name: 'URLhaus provider' });
    expect(within(urlhaus).getByText('Not yet checked')).toBeInTheDocument();
  });
});
