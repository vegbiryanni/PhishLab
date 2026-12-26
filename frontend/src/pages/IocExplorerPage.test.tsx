import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { AuthContext } from '../lib/auth-context';
import { ApiError, api } from '../lib/api';
import type { EnrichmentResult, IndicatorListResponse, Me } from '../types';
import { IocExplorerPage } from './IocExplorerPage';
import {
  DOMAIN_INDICATOR,
  HASH_INDICATOR,
  URL_INDICATOR,
  deferred,
  makeEnrichmentResult,
  makeListResponse,
  makeTypesResponse,
} from '../test/intel-fixtures';
import { installDomStubs, makeAuth, stubClipboard } from './investigation/workspace-test-utils';

beforeAll(installDomStubs);

afterEach(() => {
  vi.restoreAllMocks();
});

type GetImpl = (path: string) => unknown | Promise<unknown>;

function LocationProbe() {
  const location = useLocation();
  return <div data-testid="location">{`${location.pathname}${location.search}`}</div>;
}

function defaultGet(path: string): unknown {
  if (path === '/indicators/types') return makeTypesResponse();
  if (path.startsWith('/indicators')) return makeListResponse();
  throw new Error(`Unexpected GET ${path}`);
}

function renderExplorer(options: { role?: Me['role']; path?: string; getImpl?: GetImpl } = {}) {
  const { role = 'analyst', path = '/iocs', getImpl = defaultGet } = options;
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  const get = vi.spyOn(api, 'get').mockImplementation(async (target: string) => (await getImpl(target)) as any);
  const view = render(
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={makeAuth(role)}>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route
              path="/iocs"
              element={
                <>
                  <IocExplorerPage />
                  <LocationProbe />
                </>
              }
            />
            <Route path="/iocs/:indicatorId" element={<><div>Indicator detail route</div><LocationProbe /></>} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  return { ...view, get, queryClient };
}

function location(): string {
  return screen.getByTestId('location').textContent ?? '';
}

function listCalls(get: ReturnType<typeof renderExplorer>['get']): string[] {
  return get.mock.calls
    .map(([path]) => String(path))
    .filter((path) => path.startsWith('/indicators?') || path === '/indicators');
}

describe('IocExplorerPage inventory', () => {
  it('renders typed indicators with server-side defaults, facet counts and safe value previews', async () => {
    const user = userEvent.setup();
    const writeText = stubClipboard();
    const { get } = renderExplorer();

    const rows = await screen.findAllByRole('row');
    expect(rows).toHaveLength(4);
    expect(get).toHaveBeenCalledWith('/indicators?page=1&page_size=25&sort=last_seen&order=desc', expect.anything());
    expect(screen.getByText(/Showing 1–3 of 3 indicators/)).toBeInTheDocument();
    expect(screen.getByText('Sorted by Last seen — newest first')).toBeInTheDocument();
    expect(screen.getByText(/URL query secrets are redacted in display values/)).toBeInTheDocument();

    const lastSeenHeader = screen.getByRole('columnheader', { name: /Last seen/ });
    expect(lastSeenHeader).toHaveAttribute('aria-sort', 'descending');
    expect(screen.getByRole('columnheader', { name: /Occurrences/ })).toHaveAttribute('aria-sort', 'none');

    // Facet counts come from the API response, not from client-side computation.
    expect(within(screen.getByLabelText('Type')).getByRole('option', { name: 'Domain (46)' })).toBeInTheDocument();
    expect(within(screen.getByLabelText('Risk level')).getByRole('option', { name: 'High (22)' })).toBeInTheDocument();
    expect(
      within(screen.getByLabelText('Enrichment (external)')).getByRole('option', { name: 'Not enriched (132)' }),
    ).toBeInTheDocument();

    // URL row: redacted preview, badge, link to detail, expandable without breaking layout.
    const urlRow = rows[1];
    const urlLink = within(urlRow).getByRole('link');
    expect(urlLink).toHaveAttribute('href', '/iocs/ind-url');
    expect(within(urlRow).getByText('Redacted')).toBeInTheDocument();
    expect(within(urlRow).getByText('URL')).toBeInTheDocument();
    expect(within(urlRow).getByText('High')).toBeInTheDocument();
    expect(within(urlRow).getByText('Not enriched')).toBeInTheDocument();
    expect(within(urlRow).queryByText(/normalized:/)).not.toBeInTheDocument();
    expect(urlLink.textContent).not.toBe(URL_INDICATOR.indicator_value);
    await user.click(within(urlRow).getByRole('button', { name: 'Show full value' }));
    expect(within(urlRow).getByRole('link')).toHaveTextContent(URL_INDICATOR.indicator_value);
    expect(within(urlRow).getByRole('button', { name: 'Show less' })).toHaveAttribute('aria-expanded', 'true');

    // Hash row: middle-truncated preview, show full, copy copies the full stored value.
    const hashRow = rows[2];
    const hashLink = within(hashRow).getByRole('link');
    expect(hashLink).toHaveAttribute('href', '/iocs/ind-hash');
    expect(hashLink.textContent).toContain('…');
    expect(hashLink.textContent?.length).toBeLessThan(HASH_INDICATOR.indicator_value.length);
    await user.click(within(hashRow).getByRole('button', { name: 'Show full value' }));
    expect(hashLink).toHaveTextContent(HASH_INDICATOR.indicator_value);
    await user.click(within(hashRow).getByRole('button', { name: 'Copy indicator value' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(HASH_INDICATOR.indicator_value));

    // Domain row: display and normalized values differ, so the normalized value is shown as secondary text.
    const domainRow = rows[3];
    expect(within(domainRow).getByRole('link')).toHaveTextContent(DOMAIN_INDICATOR.indicator_value);
    expect(within(domainRow).getByText('normalized: mx.phishlab.example')).toBeInTheDocument();
    await user.click(within(domainRow).getByRole('button', { name: 'Copy indicator value' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(DOMAIN_INDICATOR.indicator_value));

    // Indicator values are never rendered as navigable URLs.
    const anchors = Array.from(document.querySelectorAll('a'));
    expect(anchors.every((anchor) => (anchor.getAttribute('href') ?? '').startsWith('/iocs/'))).toBe(true);
  });

  it('hydrates URL state, reports ignored parameters and never forwards unsupported parameters to the API', async () => {
    const user = userEvent.setup();
    const { get } = renderExplorer({
      path:
        '/iocs?q=invoice&indicator_type=domain&risk_level=high&enrichment_status=error&investigation_id=inv-9' +
        '&sort=occurrences&order=asc&page=2&page_size=50&weird=1&risk_level2=low',
    });

    await screen.findAllByRole('row');
    expect(get).toHaveBeenCalledWith(
      '/indicators?page=2&page_size=50&sort=occurrences&order=asc&q=invoice&indicator_type=domain&risk_level=high&enrichment_status=error&investigation_id=inv-9',
      expect.anything(),
    );
    expect(screen.getByLabelText('Search display value')).toHaveValue('invoice');
    expect(screen.getByLabelText('Type')).toHaveValue('domain');
    expect(screen.getByLabelText('Risk level')).toHaveValue('high');
    expect(screen.getByLabelText('Enrichment (external)')).toHaveValue('error');
    expect(screen.getByLabelText('Sort')).toHaveValue('occurrences:asc');
    expect(screen.getByLabelText('Rows per page')).toHaveValue('50');

    const notice = screen.getByText(/Ignored unsupported URL parameters/).closest('div') as HTMLElement;
    expect(notice).toHaveTextContent('weird');
    expect(notice).toHaveTextContent('risk_level2');

    await user.click(screen.getByRole('button', { name: 'Remove unsupported parameters' }));
    expect(location()).not.toContain('weird');
    expect(location()).not.toContain('risk_level2');
    expect(screen.queryByText(/Ignored unsupported URL parameters/)).not.toBeInTheDocument();

    // Removing the investigation filter keeps the other URL state but resets paging.
    expect(screen.getByText('Linked investigation filter:')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Remove investigation filter' }));
    expect(location()).not.toContain('investigation_id');
    expect(location()).toContain('q=invoice');
    await waitFor(() => {
      const latest = listCalls(get).at(-1) ?? '';
      expect(latest).not.toContain('investigation_id');
      expect(latest).not.toContain('weird');
    });
  });

  it('treats invalid filter and paging values as ignored instead of forwarding them', async () => {
    const { get } = renderExplorer({
      path: '/iocs?indicator_type=phone&risk_level=extreme&sort=sideways&order=up&page=0&page_size=7',
    });

    await screen.findAllByRole('row');
    expect(get).toHaveBeenCalledWith('/indicators?page=1&page_size=25&sort=last_seen&order=desc', expect.anything());
    const notice = screen.getByText(/Ignored unsupported URL parameters/).closest('div') as HTMLElement;
    for (const key of ['indicator_type', 'risk_level', 'sort', 'order', 'page', 'page_size']) {
      expect(notice).toHaveTextContent(key);
    }
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('applies search, filters, sorting and clearing through the URL with server-side parameters', async () => {
    const user = userEvent.setup();
    const { get } = renderExplorer({ path: '/iocs?page=2' });
    await screen.findAllByRole('row');

    const search = screen.getByLabelText('Search display value');
    await user.type(search, 'invoice');
    await user.click(screen.getByRole('button', { name: 'Search' }));
    expect(location()).toBe('/iocs?q=invoice');
    await waitFor(() =>
      expect(listCalls(get).at(-1)).toBe('/indicators?page=1&page_size=25&sort=last_seen&order=desc&q=invoice'),
    );

    await user.selectOptions(screen.getByLabelText('Type'), 'url');
    await user.selectOptions(screen.getByLabelText('Risk level'), 'high');
    await user.selectOptions(screen.getByLabelText('Enrichment (external)'), 'not_enriched');
    expect(location()).toContain('indicator_type=url');
    expect(location()).toContain('risk_level=high');
    expect(location()).toContain('enrichment_status=not_enriched');
    expect(location()).not.toContain('page=');
    await waitFor(() =>
      expect(listCalls(get).at(-1)).toBe(
        '/indicators?page=1&page_size=25&sort=last_seen&order=desc&q=invoice&indicator_type=url&risk_level=high&enrichment_status=not_enriched',
      ),
    );

    // Sortable table headers update URL state and aria-sort; clicking twice flips direction.
    await user.click(screen.getByRole('button', { name: 'Occurrences' }));
    expect(location()).toContain('sort=occurrences');
    expect(location()).toContain('order=desc');
    expect(screen.getByRole('columnheader', { name: /Occurrences/ })).toHaveAttribute('aria-sort', 'descending');
    await user.click(screen.getByRole('button', { name: 'Occurrences' }));
    expect(location()).toContain('order=asc');
    expect(screen.getByRole('columnheader', { name: /Occurrences/ })).toHaveAttribute('aria-sort', 'ascending');

    await user.selectOptions(screen.getByLabelText('Sort'), 'risk_level:desc');
    expect(location()).toContain('sort=risk_level');
    expect(location()).toContain('order=desc');

    // Returning to the default sort removes the explicit sort/order parameters.
    await user.selectOptions(screen.getByLabelText('Sort'), 'last_seen:desc');
    expect(location()).not.toContain('sort=');
    expect(location()).not.toContain('order=');

    await user.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(location()).toBe('/iocs');
    await waitFor(() => expect(listCalls(get).at(-1)).toBe('/indicators?page=1&page_size=25&sort=last_seen&order=desc'));
    expect(screen.getByLabelText('Search display value')).toHaveValue('');
  });

  it('keeps pagination server-side and resets the page when filters or page size change', async () => {
    const total = 60;
    const pageItems = [URL_INDICATOR, HASH_INDICATOR, DOMAIN_INDICATOR];
    const getImpl = vi.fn((path: string) => {
      if (path === '/indicators/types') return makeTypesResponse();
      const parsed = new URL(`http://localhost${path}`);
      const page = Number(parsed.searchParams.get('page') ?? '1');
      const pageSize = Number(parsed.searchParams.get('page_size') ?? '25');
      const pages = Math.max(1, Math.ceil(total / pageSize));
      return makeListResponse({
        items: pageItems,
        total,
        page,
        page_size: pageSize,
        pages,
      }) satisfies IndicatorListResponse;
    });
    const { get } = renderExplorer({ getImpl });
    const user = userEvent.setup();

    expect(await screen.findByText(/Showing 1–3 of 60 indicators/)).toBeInTheDocument();
    expect(screen.getByText('Page 1 of 3 · 60 total · 25 per page')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Prev/ })).toBeDisabled();

    await user.click(screen.getByRole('button', { name: /Next/ }));
    expect(location()).toBe('/iocs?page=2');
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith('/indicators?page=2&page_size=25&sort=last_seen&order=desc', expect.anything()),
    );
    expect(await screen.findByText(/Showing 26–28 of 60 indicators/)).toBeInTheDocument();
    expect(screen.getByText('Page 2 of 3 · 60 total · 25 per page')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Rows per page'), '10');
    expect(location()).toBe('/iocs?page_size=10');
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith('/indicators?page=1&page_size=10&sort=last_seen&order=desc', expect.anything()),
    );
    expect(await screen.findByText('Page 1 of 6 · 60 total · 10 per page')).toBeInTheDocument();
  });

  it('shows distinct empty states for an empty repository and for filters with no matches', async () => {
    const user = userEvent.setup();
    const empty = makeListResponse({ items: [], total: 0, page: 1, page_size: 25, pages: 1 });

    const first = renderExplorer({
      getImpl: (path) => (path.startsWith('/indicators?') ? empty : defaultGet(path)),
    });
    expect(await screen.findByText('No indicators stored yet')).toBeInTheDocument();
    expect(screen.getByText('No indicators match the current view')).toBeInTheDocument();
    expect(screen.getByText(/Indicators are extracted statically from analyzed emails/)).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    first.unmount();

    const { get } = renderExplorer({
      path: '/iocs?q=does-not-exist',
      getImpl: (path) => (path.startsWith('/indicators?') ? empty : defaultGet(path)),
    });
    expect(await screen.findByText('No indicators match these filters')).toBeInTheDocument();
    expect(
      screen.getByText(/Adjust the search or filters above, or clear them to see the full indicator repository/),
    ).toBeInTheDocument();
    const listCountBefore = listCalls(get).length;
    await user.click(screen.getByRole('button', { name: 'Clear all filters' }));
    expect(location()).toBe('/iocs');
    await waitFor(() => expect(listCalls(get).length).toBeGreaterThan(listCountBefore));
    expect(await screen.findByText('No indicators stored yet')).toBeInTheDocument();
  });

  it('shows a retryable error instead of a table when the list request fails', async () => {
    let fail = true;
    renderExplorer({
      getImpl: (path) => {
        if (path.startsWith('/indicators?')) {
          if (fail) throw new ApiError(500, 'server_error', 'Indicator service unavailable.');
          return makeListResponse();
        }
        return defaultGet(path);
      },
    });
    const user = userEvent.setup();

    expect(await screen.findByText('Indicator service unavailable.')).toBeInTheDocument();
    expect(screen.getByText('Could not load indicators')).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Search display value')).toBeInTheDocument();

    fail = false;
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText(/Showing 1–3 of 3 indicators/)).toBeInTheDocument();
  });

  it('is read-only for viewers: inventory stays visible, lookups and manual actions are hidden', async () => {
    renderExplorer({ role: 'viewer' });
    const rows = await screen.findAllByRole('row');
    expect(rows).toHaveLength(4);
    expect(screen.queryByRole('button', { name: /Look up indicator/ })).not.toBeInTheDocument();
    expect(screen.getByText(/Analyst or administrator access is required to run manual lookups/)).toBeInTheDocument();
  });
});

describe('IocExplorerPage manual lookup', () => {
  async function openLookupAndFill(value = 'evil.example') {
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: /Look up indicator/ }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText('Indicator value'), value);
    return { user, dialog };
  }

  it('requires explicit consent, blocks duplicate submissions, sends force only when chosen and navigates on success', async () => {
    const { queryClient } = renderExplorer();
    const invalidate = vi.spyOn(queryClient, 'invalidateQueries');
    const pending = deferred<EnrichmentResult>();
    const post = vi.spyOn(api, 'post').mockReturnValue(pending.promise as any);
    const { user, dialog } = await openLookupAndFill();

    // Nothing was transmitted on open or while typing.
    expect(post).not.toHaveBeenCalled();
    expect(within(dialog).getByText('Providers queried for Domain:')).toBeInTheDocument();
    expect(dialog).toHaveTextContent('URLhaus, DNS, RDAP');
    expect(within(dialog).getByText(/Third-party transmission:/)).toBeInTheDocument();

    const runButton = within(dialog).getByRole('button', { name: /Run lookup/ });
    expect(runButton).toBeDisabled();
    const consentBox = within(dialog).getByRole('checkbox', {
      name: /I consent to sending this indicator value/,
    });
    await user.click(consentBox);
    expect(runButton).toBeEnabled();

    // Bypass cache checkbox is opt-in.
    await user.click(within(dialog).getByRole('checkbox', { name: /Bypass cached provider results/ }));

    // Two synchronous clicks before React re-renders must still send exactly one request.
    fireEvent.click(runButton);
    fireEvent.click(runButton);
    await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
    expect(post).toHaveBeenCalledWith('/indicators/lookup', {
      indicator_type: 'domain',
      value: 'evil.example',
      consent: true,
      force: true,
      providers: ['urlhaus', 'dns', 'rdap'],
    });
    await waitFor(() => expect(runButton).toBeDisabled());
    expect(runButton).toHaveAttribute('aria-busy', 'true');
    expect(within(dialog).getByText(/Duplicate submissions are blocked until the request completes/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();

    pending.resolve(makeEnrichmentResult({ indicator: { ...DOMAIN_INDICATOR, id: 'ind-new' } }));
    expect(await screen.findByText('Indicator detail route')).toBeInTheDocument();
    expect(location()).toBe('/iocs/ind-new');
    for (const key of [['indicators'], ['dashboard'], ['intelligence-results'], ['intelligence-providers']]) {
      expect(invalidate).toHaveBeenCalledWith({ queryKey: key });
    }
  });

  it('shows provider coverage for the selected type and disables non-eligible types', async () => {
    renderExplorer();
    const post = vi.spyOn(api, 'post');
    const { user, dialog } = await openLookupAndFill('someone@example.org');

    await user.selectOptions(within(dialog).getByLabelText('Indicator type'), 'email');
    expect(within(dialog).getByText(/Email address indicators are not sent to external providers/)).toBeInTheDocument();
    expect(within(dialog).getByRole('checkbox', { name: /I consent to sending/ })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: /Run lookup/ })).toBeDisabled();

    await user.selectOptions(within(dialog).getByLabelText('Indicator type'), 'url');
    expect(within(dialog).getByText('Providers queried for URL:')).toBeInTheDocument();
    expect(within(dialog).getByText(/Supporting providers: VirusTotal, URLhaus/)).toBeInTheDocument();
    expect(within(dialog).getByText(/Unconfigured providers are skipped/)).toBeInTheDocument();
    expect(post).not.toHaveBeenCalled();
  });

  it('reports lookup failures inside the dialog and allows closing without losing the page', async () => {
    renderExplorer();
    vi.spyOn(api, 'post').mockRejectedValue(
      new ApiError(422, 'validation_error', 'Indicator lookup failed: value rejected.'),
    );
    const { user, dialog } = await openLookupAndFill('bad..example');
    await user.click(within(dialog).getByRole('checkbox', { name: /I consent to sending this indicator value/ }));
    await user.click(within(dialog).getByRole('button', { name: /Run lookup/ }));

    expect(await within(dialog).findByText('Lookup failed')).toBeInTheDocument();
    expect(within(dialog).getByText('Indicator lookup failed: value rejected.')).toBeInTheDocument();
    expect(location()).toBe('/iocs');
    expect(within(dialog).getByRole('button', { name: /Run lookup/ })).toBeDisabled();
    await user.click(within(dialog).getByLabelText(/I consent/));
    expect(within(dialog).getByRole('button', { name: /Run lookup/ })).toBeEnabled();

    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('closes and refreshes the inventory when a lookup succeeds without a stored indicator id', async () => {
    const pending = deferred<EnrichmentResult>();
    vi.spyOn(api, 'post').mockReturnValue(pending.promise as any);
    const { get } = renderExplorer();
    const listCallsBefore = listCalls(get).length;
    const { user, dialog } = await openLookupAndFill();
    await user.click(within(dialog).getByRole('checkbox', { name: /I consent to sending this indicator value/ }));
    const runButton = within(dialog).getByRole('button', { name: /Run lookup/ });
    fireEvent.click(runButton);
    pending.resolve({ ...makeEnrichmentResult(), indicator: undefined });

    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(location()).toBe('/iocs');
    await waitFor(() => expect(listCalls(get).length).toBeGreaterThan(listCallsBefore));
    // Reopening the dialog resets consent and value.
    await user.click(screen.getByRole('button', { name: /Look up indicator/ }));
    const reopened = await screen.findByRole('dialog');
    expect(within(reopened).getByLabelText('Indicator value')).toHaveValue('');
    expect(within(reopened).getByRole('checkbox', { name: /I consent to sending/ })).not.toBeChecked();
  });

  it('shows configured-provider targeting in the dialog only when providers are reported', async () => {
    renderExplorer();
    const post = vi.spyOn(api, 'post');
    const { user, dialog } = await openLookupAndFill('evil.example');
    const consent = within(dialog).getByLabelText(/I consent/);
    await user.click(consent);
    await user.type(within(dialog).getByLabelText('Indicator value'), 'x');
    expect(consent).not.toBeChecked();
    await user.selectOptions(within(dialog).getByLabelText('Indicator type'), 'sha1');
    expect(consent).toBeDisabled();
    expect(
      within(dialog).getByText(/No configured provider currently supports SHA-1 hash lookups/),
    ).toBeInTheDocument();
    await user.selectOptions(within(dialog).getByLabelText('Indicator type'), 'sha256');
    expect(within(dialog).getByText('Providers queried for SHA-256 hash:')).toBeInTheDocument();
    expect(dialog).toHaveTextContent('URLhaus');
    expect(post).not.toHaveBeenCalled();
  });
});
