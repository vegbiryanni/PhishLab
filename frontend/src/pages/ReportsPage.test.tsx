import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { afterEach, beforeAll, it, expect, vi } from 'vitest';
import { AuthContext } from '../lib/auth-context';
import { api, downloadFile } from '../lib/api';
import { ReportsPage } from './ReportsPage';
import { REPORT_PDF, REPORTS_TAB } from './investigation/workspace-fixtures';
import { installDomStubs, makeAuth } from './investigation/workspace-test-utils';

beforeAll(installDomStubs);
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});
function mount(role: 'viewer' | 'analyst' = 'viewer') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  vi.spyOn(api, 'get').mockImplementation(async (p) =>
    p.startsWith('/investigations?')
      ? ({
          items: [
            { id: 'case1', investigation_number: 'INV1', analysis_status: 'completed_with_warnings' },
            { id: 'case2', investigation_number: 'INV2', analysis_status: 'running' },
          ],
          page: 1,
          pages: 1,
          total: 2,
        } as any)
      : ({
          ...REPORTS_TAB,
          items: [{ ...REPORT_PDF, metadata: { file_size: 123, sha256: 'a'.repeat(64), indicator_count: 0 } }],
        } as any),
  );
  const router = createMemoryRouter([{ path: '/reports', element: <ReportsPage /> }], {
    initialEntries: ['/reports'],
  });
  render(
    <QueryClientProvider client={client}>
      <AuthContext.Provider value={makeAuth(role)}>
        <RouterProvider router={router} />
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  return router;
}
it('lets viewers inspect stored checksums without granting write access', async () => {
  mount();
  fireEvent.click(await screen.findByText('Details'));
  expect(screen.getByRole('dialog')).toHaveTextContent('a'.repeat(64));
  expect(screen.queryByText('Generate report')).toBeNull();
  expect(screen.queryByText('Delete')).toBeNull();
});
it('uses persistent server filters', async () => {
  const router = mount();
  fireEvent.click(await screen.findByRole('button', { name: 'Filter by PDF' }));
  expect(router.state.location.search).toContain('report_type=pdf');
  fireEvent.click(await screen.findByText('Clear filters'));
  expect(router.state.location.search).toBe('');
});
it('requires a completed case and a format before generating', async () => {
  const post = vi.spyOn(api, 'post').mockResolvedValue({ reports: [REPORT_PDF] });
  mount('analyst');
  await screen.findByText('Details');
  fireEvent.click(screen.getByText('Generate report'));
  const modal = within(screen.getByRole('dialog'));
  expect(await modal.findByRole('option', { name: /INV2/ })).toBeDisabled();
  const submit = modal.getByText('Generate (1)');
  expect(submit).toBeDisabled();
  fireEvent.change(modal.getByLabelText('Investigation'), { target: { value: 'case1' } });
  fireEvent.click(modal.getByRole('checkbox', { name: /PDF/ }));
  expect(modal.getByText('Generate (0)')).toBeDisabled();
  fireEvent.click(modal.getByRole('checkbox', { name: /PDF/ }));
  fireEvent.click(modal.getByText('Generate (1)'));
  await waitFor(() =>
    expect(post).toHaveBeenCalledWith('/reports/generate', { investigation_id: 'case1', formats: ['pdf'] }),
  );
});
it('blocks the file before saving when its digest differs', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('abc')));
  vi.stubGlobal('crypto', { subtle: { digest: async () => new Uint8Array(32).buffer } });
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  await expect(downloadFile('/reports/a/download', 'test.pdf', 'a'.repeat(64))).rejects.toThrow(/mismatch/i);
  expect(click).not.toHaveBeenCalled();
});
