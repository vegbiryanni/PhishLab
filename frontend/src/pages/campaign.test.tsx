import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { afterEach, beforeAll, expect, it, vi } from 'vitest';
import { api } from '../lib/api';
import { AuthContext } from '../lib/auth-context';
import { installDomStubs, makeAuth } from './investigation/workspace-test-utils';
import { makeInvestigation, URL_INDICATOR } from '../test/intel-fixtures';
import { CampaignsPage } from './CampaignsPage';
import { CampaignDetailPage } from './CampaignDetailPage';

beforeAll(installDomStubs);
afterEach(() => vi.restoreAllMocks());
const campaign = {
  id: 'c1',
  campaign_number: 'CMP-1',
  campaign_name: 'Payroll review',
  status: 'potential',
  severity: 'high',
  member_count: 2,
  confidence: 0.74,
  description: 'Review sender',
  correlation_summary: {},
};
const members = ['a', 'b'].map((id, i) => ({
  investigation_id: id,
  correlation_reason: `Reason ${id}`,
  confidence: 0.64,
  signals: i ? { manual: true, added_at: '2026-12-21T12:00:00Z' } : { seed: true },
  investigation: makeInvestigation({
    id,
    investigation_number: `INV-${id}`,
    created_at: `2026-12-2${i}T10:00:00Z`,
  }),
}));
const graph = {
  campaign_id: 'c1',
  campaign_number: 'CMP-1',
  campaign_name: 'Payroll review',
  legend: { campaign: 'Campaign', investigation: 'Investigation', ioc: 'Indicator' },
  note: 'Shared evidence',
  nodes: [
    { id: 'c', type: 'campaign', label: 'Payroll review', data: { campaign_number: 'CMP-1' } },
    ...members.map((m) => ({
      id: m.investigation_id,
      type: 'investigation',
      label: m.investigation.investigation_number,
      data: { investigation_id: m.investigation_id },
    })),
    {
      id: 'i',
      type: 'ioc',
      label: 'claim',
      data: { indicator_type: 'url', indicator_id: 'ind-url', value: URL_INDICATOR.indicator_value },
    },
  ],
  edges: [
    ['c', 'a'],
    ['c', 'b'],
    ['a', 'i'],
    ['b', 'i'],
  ].map(([source, target]) => ({ id: source + target, source, target, data: {} })),
};
function mount(path: string, role: 'admin' | 'analyst' | 'viewer' = 'viewer', single = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const get = vi.spyOn(api, 'get').mockImplementation(async (p) => {
    if (p.endsWith('/graph')) return graph as any;
    if (p.startsWith('/campaigns?'))
      return {
        items: [campaign],
        status_counts: { potential: 1 },
        total: 1,
        page: 1,
        pages: 1,
        page_size: 20,
        threshold: 0.55,
      } as any;
    return {
      campaign,
      members: single ? members.slice(0, 1) : members,
      shared_indicators: single ? [] : [{ ...URL_INDICATOR, investigation_ids: ['a', 'b'], member_count: 2 }],
      risk_summary: { avg_risk_score: 74, max_risk_score: 74 },
      grouping_notice: 'Shared artifacts do not establish attribution.',
    } as any;
  });
  const router = createMemoryRouter(
    [
      { path: '/campaigns', element: <CampaignsPage /> },
      { path: '/campaigns/:campaignId', element: <CampaignDetailPage /> },
    ],
    { initialEntries: [path] },
  );
  render(
    <QueryClientProvider client={client}>
      <AuthContext.Provider value={makeAuth(role)}>
        <RouterProvider router={router} />
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  return { router, get };
}
it('applies server filters, resets paging and links to graph', async () => {
  const { router, get } = mount('/campaigns?page=2');
  expect(await screen.findByRole('link', { name: 'Graph for CMP-1' })).toHaveAttribute(
    'href',
    '/campaigns/c1?view=graph',
  );
  fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'high' } });
  await waitFor(() =>
    expect(get.mock.calls.some(([p]) => p.includes('severity=high') && p.includes('page=1'))).toBe(true),
  );
  expect(router.state.location.search).toBe('?severity=high');
  expect(screen.queryByText('Rebuild campaigns')).toBeNull();
});
it('reserves rebuild for admins and blocks invalid thresholds', async () => {
  const post = vi.spyOn(api, 'post').mockResolvedValue({ message: 'Rebuilt' });
  mount('/campaigns', 'admin');
  fireEvent.click(await screen.findByText('Rebuild campaigns'));
  expect(screen.getByRole('dialog')).toHaveTextContent(/reset/);
  fireEvent.change(screen.getByLabelText(/custom correlation/), { target: { value: '0.1' } });
  expect(screen.getByText('Confirm rebuild')).toBeDisabled();
  expect(post).not.toHaveBeenCalled();
});
it('distinguishes single-member seeds from corroboration', async () => {
  mount('/campaigns/c1', 'viewer', true);
  expect(await screen.findByText(/Awaiting corroboration/)).toBeVisible();
  expect(screen.queryByText('Edit campaign')).toBeNull();
});
it('shows manual evidence and preserves edit, add and remove permissions', async () => {
  mount('/campaigns/c1?view=members', 'analyst');
  expect(await screen.findByText('Manual')).toBeVisible();
  expect(screen.getAllByText('Remove')).toHaveLength(2);
  fireEvent.click(screen.getByText('Add member'));
  expect(screen.getByRole('dialog')).toHaveTextContent('Investigation UUID');
});
it('links only to stored indicators and their member investigations', async () => {
  mount('/campaigns/c1?view=indicators');
  expect(await screen.findByText(URL_INDICATOR.indicator_value)).toHaveAttribute('href', '/iocs/ind-url');
  expect(screen.getByText('INV-b')).toHaveAttribute('href', '/investigations/b');
  expect(document.querySelector('a[href^="http"]')).toBeNull();
});
it('orders timestamped investigation and manual membership events', async () => {
  mount('/campaigns/c1?view=timeline');
  expect(await screen.findByRole('list')).toHaveTextContent(/INV-a.*INV-b.*Manually added/);
});
it('shows stored edges and limits search to direct neighbors in the accessible table', async () => {
  mount('/campaigns/c1?view=graph');
  fireEvent.click(await screen.findByText('Table'));
  expect(screen.getAllByRole('row')).toHaveLength(5);
  fireEvent.change(screen.getByLabelText('Search nodes'), { target: { value: 'INV-a' } });
  expect(screen.getAllByRole('row')).toHaveLength(3);
  expect(screen.queryByText('INV-b')).toBeNull();
});
