import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../../lib/api';
import type { Report } from '../../types';
import { ReportsTab } from './ReportsTab';
import { INVESTIGATION_ID, REPORT_PDF, REPORTS_TAB } from './workspace-fixtures';
import { installDomStubs, renderTab } from './workspace-test-utils';

const downloadFileMock = vi.hoisted(() =>
  vi.fn<(path: string, filename?: string) => Promise<void>>(),
);

vi.mock('../../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api')>();
  return { ...actual, downloadFile: downloadFileMock };
});

beforeAll(installDomStubs);

beforeEach(() => {
  downloadFileMock.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
});

const NOTES_PATH = `/investigations/${INVESTIGATION_ID}/reports`;

function mockReportsGet(data: unknown = REPORTS_TAB) {
  return vi.spyOn(api, 'get').mockResolvedValue(data as any);
}

describe('Reports tab', () => {
  it('lists generated reports with metadata and exposes format selection only to roles with report permission', async () => {
    const get = mockReportsGet();
    renderTab(<ReportsTab />, { path: NOTES_PATH });

    expect(await screen.findByText('Generated reports (1)')).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith(
      `/reports?investigation_id=${INVESTIGATION_ID}&page_size=100`,
      expect.anything(),
    );
    expect(screen.getByText(/Reports are generated from stored analysis output only/)).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Generate reports' })).toBeInTheDocument();
    expect(screen.getByText('PDF report · PHL-2026-000004')).toBeInTheDocument();
    expect(screen.getByText(/Generated .* by analyst · risk score 73 · confidence 72% · format Pdf/)).toBeInTheDocument();
    expect(screen.getByText(/Available formats: PDF, JSON, CSV, STIX 2.1/)).toBeInTheDocument();

    const pdf = screen.getByRole('checkbox', { name: /PDF/ });
    const json = screen.getByRole('checkbox', { name: /JSON/ });
    const csv = screen.getByRole('checkbox', { name: /CSV/ });
    const stix = screen.getByRole('checkbox', { name: /STIX 2\.1/ });
    expect(pdf).toBeChecked();
    expect(json).not.toBeChecked();
    expect(csv).not.toBeChecked();
    expect(stix).not.toBeChecked();
    expect(screen.getByText('1 format selected: PDF')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Generate (1)' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Download' })).toBeEnabled();
    expect(screen.getAllByRole('button', { name: 'Delete' })).toHaveLength(1);
  });

  it('shows generation as pending until the API confirms, then reports success and invalidates related queries', async () => {
    mockReportsGet();
    let resolvePost: (value: { reports: Report[]; message: string }) => void = () => undefined;
    const pending = new Promise<{ reports: Report[]; message: string }>((resolve) => {
      resolvePost = resolve;
    });
    const post = vi.spyOn(api, 'post').mockReturnValue(pending);
    const user = userEvent.setup();
    const { queryClient } = renderTab(<ReportsTab />, { path: NOTES_PATH });
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');

    expect(await screen.findByText('Generated reports (1)')).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: /JSON/ }));
    expect(screen.getByRole('checkbox', { name: /PDF/ })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: /JSON/ })).toBeChecked();
    expect(screen.getByText('2 formats selected: PDF, JSON')).toBeInTheDocument();

    const generate = screen.getByRole('button', { name: 'Generate (2)' });
    await user.click(generate);

    await waitFor(() =>
      expect(post).toHaveBeenCalledWith('/reports/generate', {
        investigation_id: INVESTIGATION_ID,
        formats: ['pdf', 'json'],
      }),
    );
    expect(post).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/Generating PDF, JSON…/)).toBeInTheDocument();
    expect(screen.getByText(/Report records appear below only after the API confirms creation/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Generate/ })).toBeDisabled();
    expect(screen.getByRole('checkbox', { name: /PDF/ })).toBeDisabled();
    expect(screen.getByRole('checkbox', { name: /JSON/ })).toBeDisabled();
    expect(screen.queryByText('Report generation confirmed.')).not.toBeInTheDocument();

    await act(async () => {
      resolvePost({
        reports: [REPORT_PDF],
        message: 'Reports queued and stored (2 formats).',
      });
    });

    expect(await screen.findByText('Report generation confirmed.')).toBeInTheDocument();
    expect(screen.getByText(/Reports queued and stored \(2 formats\)\./)).toBeInTheDocument();
    expect(screen.queryByText(/Generating PDF, JSON…/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Generate (2)' })).toBeEnabled();

    await waitFor(() =>
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: ['investigation-tab', INVESTIGATION_ID, 'reports'],
      }),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ['investigation-overview', INVESTIGATION_ID],
    });
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['reports'] });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ['investigation-timeline', INVESTIGATION_ID],
    });
  });

  it('explains when report generation is blocked because analysis is not complete', async () => {
    mockReportsGet();
    const post = vi
      .spyOn(api, 'post')
      .mockRejectedValue(
        new ApiError(422, 'analysis_not_complete', 'Analysis must finish before reports can be generated.'),
      );
    const user = userEvent.setup();
    renderTab(<ReportsTab />, { path: NOTES_PATH });

    expect(await screen.findByText('Generated reports (1)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Generate (1)' }));

    expect(post).toHaveBeenCalledWith('/reports/generate', {
      investigation_id: INVESTIGATION_ID,
      formats: ['pdf'],
    });
    expect(await screen.findByText('Analysis not complete')).toBeInTheDocument();
    expect(screen.getByText('Analysis must finish before reports can be generated.')).toBeInTheDocument();
    expect(screen.queryByText('Report generation confirmed.')).not.toBeInTheDocument();
    expect(screen.queryByText(/Generating/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Generate (1)' })).toBeEnabled();
  });

  it('uses the generic failure title for non-analysis generation errors', async () => {
    mockReportsGet();
    vi.spyOn(api, 'post').mockRejectedValue(new ApiError(500, 'report_failed', 'Report renderer crashed'));
    const user = userEvent.setup();
    renderTab(<ReportsTab />, { path: NOTES_PATH });

    expect(await screen.findByText('Generated reports (1)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Generate (1)' }));

    expect(await screen.findByText('Report generation failed')).toBeInTheDocument();
    expect(screen.getByText('Report renderer crashed')).toBeInTheDocument();
    expect(screen.queryByText('Analysis not complete')).not.toBeInTheDocument();
    expect(screen.queryByText('Report generation confirmed.')).not.toBeInTheDocument();
  });

  it('shows download progress, calls the download API with the expected filename and confirms completion', async () => {
    mockReportsGet();
    let resolveDownload: () => void = () => undefined;
    const pending = new Promise<void>((resolve) => {
      resolveDownload = resolve;
    });
    downloadFileMock.mockReturnValue(pending);
    const user = userEvent.setup();
    renderTab(<ReportsTab />, { path: NOTES_PATH });

    expect(await screen.findByText('Generated reports (1)')).toBeInTheDocument();
    const download = screen.getByRole('button', { name: 'Download' });
    await user.click(download);

    expect(downloadFileMock).toHaveBeenCalledWith(
      '/reports/report-1/download',
      'phishlab-PHL-2026-000004-pdf.pdf',
      undefined,
    );
    expect(screen.getByText('Requesting PDF report from the API and preparing the download…')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Download/ })).toBeDisabled();
    expect(screen.queryByText(/Download started for the PDF report/)).not.toBeInTheDocument();

    await act(async () => {
      resolveDownload();
    });

    expect(await screen.findByText('Download started for the PDF report (PHL-2026-000004).')).toBeInTheDocument();
    expect(screen.queryByText('Download failed')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Download' })).toBeEnabled();
  });

  it('surfaces download API errors without claiming success', async () => {
    mockReportsGet();
    downloadFileMock.mockRejectedValue(new ApiError(404, 'report_file_missing', 'Report file is no longer available'));
    const user = userEvent.setup();
    renderTab(<ReportsTab />, { path: NOTES_PATH });

    expect(await screen.findByText('Generated reports (1)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Download' }));

    expect(await screen.findByText('Download failed')).toBeInTheDocument();
    expect(screen.getByText('Report file is no longer available')).toBeInTheDocument();
    expect(screen.queryByText(/Download started for the PDF report/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Download' })).toBeEnabled();
  });

  it('deletes a report only after confirming and invalidates report and overview data', async () => {
    mockReportsGet();
    const del = vi.spyOn(api, 'delete').mockResolvedValue({ message: 'Report deleted' } as any);
    const user = userEvent.setup();
    const { queryClient } = renderTab(<ReportsTab />, { path: NOTES_PATH });
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');

    expect(await screen.findByText('Generated reports (1)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Delete' }));

    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Delete this report?')).toBeInTheDocument();
    expect(del).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole('button', { name: 'Delete report' }));

    await waitFor(() => expect(del).toHaveBeenCalledWith('/reports/report-1'));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(() =>
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: ['investigation-tab', INVESTIGATION_ID, 'reports'],
      }),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ['investigation-overview', INVESTIGATION_ID],
    });
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['reports'] });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ['investigation-timeline', INVESTIGATION_ID],
    });
  });

  it('keeps viewers read-only: they can download but cannot generate or delete reports', async () => {
    mockReportsGet();
    downloadFileMock.mockResolvedValue(undefined);
    const user = userEvent.setup();
    renderTab(<ReportsTab />, { role: 'viewer', path: NOTES_PATH });

    expect(await screen.findByText('Generated reports (1)')).toBeInTheDocument();
    expect(
      screen.getByText('Your role can view and download reports but cannot generate new ones.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Generate reports' })).not.toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Generate/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Download' }));
    await waitFor(() => expect(downloadFileMock).toHaveBeenCalledTimes(1));
    expect(await screen.findByText('Download started for the PDF report (PHL-2026-000004).')).toBeInTheDocument();
  });

  it('shows an empty state with format selection for analysts and a read-only explanation for viewers', async () => {
    mockReportsGet({ ...REPORTS_TAB, items: [], total: 0 });
    const first = renderTab(<ReportsTab />, { path: NOTES_PATH });
    expect(await screen.findByText('No reports have been generated for this investigation yet')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Generate reports' })).toBeInTheDocument();
    first.unmount();

    mockReportsGet({ ...REPORTS_TAB, items: [], total: 0 });
    renderTab(<ReportsTab />, { role: 'viewer', path: NOTES_PATH });
    expect(await screen.findByText('No reports have been generated for this investigation yet')).toBeInTheDocument();
    expect(
      screen.getByText(
        'A user with report-generation permission must create reports for this investigation before they can be downloaded.',
      ),
    ).toBeInTheDocument();
  });

  it('does not expose generation controls when the API generates zero selected formats', async () => {
    mockReportsGet();
    const post = vi.spyOn(api, 'post');
    const user = userEvent.setup();
    renderTab(<ReportsTab />, { path: NOTES_PATH });

    expect(await screen.findByText('Generated reports (1)')).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: /PDF/ }));
    expect(screen.getByText('0 formats selected')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Generate/ })).toBeDisabled();
    expect(post).not.toHaveBeenCalled();
  });
});
