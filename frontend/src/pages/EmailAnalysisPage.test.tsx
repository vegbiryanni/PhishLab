import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../lib/api';
import { AuthContext, type AuthContextValue } from '../lib/auth-context';
import type {
  AnalysisStatusResponse,
  AnalysisUploadResponse,
  InvestigationSummary,
  Job,
  JobsResponse,
  Me,
  Severity,
  SystemInfo,
} from '../types';
import { EmailAnalysisPage } from './EmailAnalysisPage';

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
    id: 'inv-new',
    investigation_number: 'PHL-2026-000500',
    email_subject: 'Urgent payroll update — verify now',
    sender: 'payroll@payroll-secure.test',
    recipient: 'finance@example.org',
    sender_domain: 'payroll-secure.test',
    reply_to: '',
    risk_score: 91,
    risk_confidence: 0.9,
    severity: 'critical',
    status: 'new',
    priority: 'urgent',
    assigned_user: null,
    submitted_by: null,
    analysis_status: 'queued',
    analysis_error: null,
    tags: [],
    campaign: null,
    closure_reason: null,
    created_at: '2026-12-24T10:00:00Z',
    updated_at: '2026-12-24T10:00:00Z',
    resolved_at: null,
    ...overrides,
  };
}

function makeJob(overrides: Partial<Job> = {}): Job {
  return {
    id: 'job-1',
    investigation_id: 'inv-new',
    status: 'queued',
    error: null,
    started_at: null,
    completed_at: null,
    created_at: '2026-12-24T10:00:00Z',
    investigation_number: 'PHL-2026-000500',
    email_subject: 'Urgent payroll update — verify now',
    ...overrides,
  };
}

function makeUploadResponse(overrides: Partial<AnalysisUploadResponse> = {}): AnalysisUploadResponse {
  const investigation = makeInvestigation();
  return {
    investigation,
    job: makeJob(),
    artifact_sha256: 'a'.repeat(64),
    analysis_ran_synchronously: false,
    message: 'Email accepted and queued for analysis.',
    ...overrides,
  };
}

function makeStatus(overrides: Partial<AnalysisStatusResponse> = {}): AnalysisStatusResponse {
  return {
    investigation_id: 'inv-new',
    analysis_status: 'queued',
    analysis_error: null,
    risk_score: 0,
    severity: 'informational' as Severity,
    job: makeJob(),
    synchronous_mode: false,
    ...overrides,
  };
}

const SYSTEM_INFO = {
  app: { name: 'PhishLab', version: '1.0.0', environment: 'test', api_prefix: '/api/v1' },
  capabilities: { upload_limit_mb: 2 },
  providers: { configured: [], not_configured: [], note: '' },
  counts: {},
  analysis_guarantees: {},
} as unknown as SystemInfo;

function LocationProbe() {
  const location = useLocation();
  return <div data-testid="location-path">{location.pathname}</div>;
}

interface RenderOptions {
  role?: Me['role'];
  jobs?: JobsResponse | (() => Promise<JobsResponse>);
  status?: AnalysisStatusResponse | (() => Promise<AnalysisStatusResponse>);
  upload?: (path: string, form: FormData) => Promise<AnalysisUploadResponse>;
  system?: SystemInfo | (() => Promise<SystemInfo>);
}

function renderPage(options: RenderOptions = {}) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const getSpy = vi.spyOn(api, 'get').mockImplementation((path: string) => {
    if (path === '/system/info') {
      if (typeof options.system === 'function') return options.system() as never;
      return Promise.resolve(options.system ?? SYSTEM_INFO) as never;
    }
    if (path.startsWith('/analysis/jobs')) {
      if (typeof options.jobs === 'function') return options.jobs() as never;
      return Promise.resolve(options.jobs ?? { items: [], total: 0 }) as never;
    }
    const statusMatch = /^\/analysis\/([^/]+)\/status$/.exec(path);
    if (statusMatch) {
      if (typeof options.status === 'function') return options.status() as never;
      return Promise.resolve(options.status ?? makeStatus()) as never;
    }
    return Promise.reject(new Error(`Unexpected request: ${path}`)) as never;
  });
  const uploadSpy = vi.spyOn(api, 'upload').mockImplementation((path: string, form: FormData) => {
    if (options.upload) return options.upload(path, form) as never;
    return Promise.resolve(makeUploadResponse()) as never;
  });
  const result = render(
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={makeAuth(options.role ?? 'analyst')}>
        <MemoryRouter initialEntries={['/analysis']}>
          <Routes>
            <Route path="/analysis" element={<EmailAnalysisPage />} />
            <Route path="/investigations/:id" element={<div>Investigation detail probe</div>} />
          </Routes>
          <LocationProbe />
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>,
  );
  return { ...result, getSpy, uploadSpy };
}

function emlFile(name = 'sample.eml', content = 'From: attacker@example.test\r\nSubject: Test\r\n\r\nHello\r\n') {
  return new File([content], name, { type: 'message/rfc822' });
}

function uploadButton() {
  return screen.getByRole('button', { name: /upload & analyze/i });
}

function fileInput(): HTMLInputElement {
  return screen.getByLabelText('Email file') as HTMLInputElement;
}

beforeAll(() => {
  if (!Element.prototype.scrollIntoView) {
    Element.prototype.scrollIntoView = () => undefined;
  }
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('EmailAnalysisPage upload experience', () => {
  it('states accepted .eml types and upload limits, and lists recent jobs', async () => {
    const succeededJob = makeJob({
      id: 'job-old',
      status: 'success',
      stage: 'complete',
      progress: 100,
      completed_at: '2026-12-24T09:05:00Z',
      investigation_number: 'PHL-2026-000020',
      email_subject: 'Latest suspicious payroll notice',
    });
    renderPage({ jobs: { items: [succeededJob], total: 1 } });

    expect(screen.getByRole('heading', { name: /analyze a suspicious email/i })).toBeInTheDocument();
    expect(
      await screen.findByText(/Accepted: \.eml email messages \(message\/rfc822\)\. Maximum size 2 MB\./i),
    ).toBeInTheDocument();
    expect(screen.getByText(/original files are never downloadable/i)).toBeInTheDocument();
    expect(screen.getByText(/nothing is fetched, opened, or executed/i)).toBeInTheDocument();

    const jobs = await screen.findByRole('region', { name: /recent analysis jobs/i });
    expect(within(jobs).getByRole('link', { name: 'PHL-2026-000020' })).toHaveAttribute(
      'href',
      '/investigations/inv-new',
    );
    expect(within(jobs).getByText('Latest suspicious payroll notice')).toBeInTheDocument();
    expect(within(jobs).getByText('Success')).toBeInTheDocument();
    expect(within(jobs).getByText(/stage: complete/i)).toBeInTheDocument();
    expect(within(jobs).getByText('100%')).toBeInTheDocument();
  });

  it('blocks uploads for read-only roles and explains why', async () => {
    renderPage({ role: 'viewer' });

    expect(await screen.findByText(/your role is read-only/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /choose file/i })).toBeDisabled();
    expect(uploadButton()).toBeDisabled();
    expect(fileInput()).toBeDisabled();
    expect(screen.getByLabelText(/if this exact email was already uploaded/i)).toBeDisabled();
  });

  it('accepts a dropped or chosen .eml file, shows its name/size and submits duplicates as reject by default', async () => {
    const user = userEvent.setup();
    let resolveUpload: ((value: AnalysisUploadResponse) => void) | undefined;
    const { uploadSpy } = renderPage({
      upload: () =>
        new Promise<AnalysisUploadResponse>((resolve) => {
          resolveUpload = resolve;
        }),
    });
    await screen.findByText(/Maximum size 2 MB/i);

    const file = emlFile();
    await user.upload(fileInput(), file);

    expect(screen.getByText('sample.eml')).toBeInTheDocument();
    expect(screen.getByText(new RegExp(`${file.size} B · Ready to upload`, 'i'))).toBeInTheDocument();

    await user.click(uploadButton());
    expect(uploadSpy).toHaveBeenCalledTimes(1);
    expect(uploadSpy.mock.calls[0][0]).toBe('/analysis/upload');
    const form = uploadSpy.mock.calls[0][1] as FormData;
    expect((form.get('file') as File).name).toBe('sample.eml');
    expect(form.get('duplicate_action')).toBe('reject');

    expect(uploadButton()).toBeDisabled();
    expect(uploadButton()).toHaveAttribute('aria-busy', 'true');
    expect(fileInput()).toBeDisabled();
    expect(screen.getByRole('button', { name: /choose file/i })).toBeDisabled();

    // A quick second submit while the request is still pending must not create a duplicate upload.
    const formElement = uploadButton().closest('form') as HTMLFormElement;
    fireEvent.submit(formElement);
    fireEvent.submit(formElement);
    expect(uploadSpy).toHaveBeenCalledTimes(1);

    await act(async () => {
      resolveUpload?.(makeUploadResponse());
    });
    const accepted = await screen.findByText(/Upload accepted/i);
    expect(accepted).toBeInTheDocument();
    expect(screen.getByText('Email accepted and queued for analysis.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /view investigation/i })).toHaveAttribute(
      'href',
      '/investigations/inv-new',
    );
  });

  it('supports drag-and-drop of an .eml file', async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByText(/Maximum size 2 MB/i);

    const dropzone = screen.getByTestId('upload-dropzone');
    const file = emlFile('dropped.eml');
    fireEvent.dragOver(dropzone, { dataTransfer: { files: [file] } });
    expect(dropzone.className).toContain('border-accent');
    fireEvent.drop(dropzone, { dataTransfer: { files: [file] } });

    expect(await screen.findByText('dropped.eml')).toBeInTheDocument();
    expect(dropzone.className).not.toContain('border-accent');
    expect(uploadButton()).toBeEnabled();
    await user.click(screen.getByRole('button', { name: /remove/i }));
    expect(screen.queryByText('dropped.eml')).not.toBeInTheDocument();
  });

  it('validates unsupported file types, oversize files and empty files without calling the API', async () => {
    const user = userEvent.setup();
    const { uploadSpy } = renderPage();
    await screen.findByText(/Maximum size 2 MB/i);

    await user.upload(fileInput(), new File(['plain text'], 'notes.txt', { type: 'text/plain' }));
    let alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('File not accepted');
    expect(alert).toHaveTextContent(/only \.eml email messages are accepted/i);
    expect(screen.queryByText('notes.txt')).not.toBeInTheDocument();
    expect(uploadButton()).toBeDisabled();

    const oversize = new File([new Uint8Array(2 * 1024 * 1024 + 64)], 'too-big.eml', { type: 'message/rfc822' });
    await user.upload(fileInput(), oversize);
    alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('File not accepted');
    expect(alert).toHaveTextContent(/exceeds the 2 MB upload limit/i);
    expect(screen.queryByText('too-big.eml')).not.toBeInTheDocument();

    await user.upload(fileInput(), new File([], 'empty.eml', { type: 'message/rfc822' }));
    alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/empty/i);
    expect(uploadSpy).not.toHaveBeenCalled();

    // A subsequent valid file clears the validation error.
    await user.upload(fileInput(), emlFile('valid.eml'));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByText('valid.eml')).toBeInTheDocument();
    expect(uploadButton()).toBeEnabled();
  });

  it('explains that a file is required when submitting with no selection', async () => {
    const { uploadSpy } = renderPage();
    await screen.findByText(/Maximum size 2 MB/i);

    fireEvent.submit(uploadButton().closest('form') as HTMLFormElement);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/choose an \.eml file/i);
    expect(uploadSpy).not.toHaveBeenCalled();
  });

  it('handles duplicate-email conflicts and can analyze the same file as a new investigation', async () => {
    const user = userEvent.setup();
    let attempts = 0;
    const { uploadSpy } = renderPage({
      upload: () => {
        attempts += 1;
        if (attempts === 1) {
          return Promise.reject(
            new ApiError(409, 'duplicate_email', 'An identical email has already been uploaded.', {
              existing_investigation_id: 'inv-existing',
              existing_investigation_number: 'PHL-2026-000077',
              existing_subject: 'Urgent payroll update — verify now',
              existing_analysis_status: 'completed',
              existing_created_at: '2026-12-20T10:00:00Z',
            }),
          );
        }
        return Promise.resolve(makeUploadResponse({ message: 'New investigation queued.' }));
      },
      status: makeStatus({ analysis_status: 'completed', risk_score: 91, severity: 'critical' }),
    });
    await screen.findByText(/Maximum size 2 MB/i);

    await user.upload(fileInput(), emlFile());
    await user.click(uploadButton());

    const duplicatePanel = await screen.findByRole('region', { name: /duplicate email detected/i });
    expect(within(duplicatePanel).getByText('This exact email has already been uploaded')).toBeInTheDocument();
    expect(within(duplicatePanel).getByText('PHL-2026-000077')).toBeInTheDocument();
    expect(within(duplicatePanel).getByText('Urgent payroll update — verify now')).toBeInTheDocument();
    expect(within(duplicatePanel).getByText('Completed')).toBeInTheDocument();
    expect(within(duplicatePanel).getByRole('button', { name: /open existing investigation/i })).toBeEnabled();
    expect(screen.getByRole('button', { name: /upload & analyze/i })).toBeEnabled();
    expect(uploadSpy).toHaveBeenCalledTimes(1);

    await user.click(within(duplicatePanel).getByRole('button', { name: /analyze as new investigation/i }));
    expect(await screen.findByText(/Upload accepted/i)).toBeInTheDocument();
    expect(screen.getByText('New investigation queued.')).toBeInTheDocument();
    expect(uploadSpy).toHaveBeenCalledTimes(2);
    const secondForm = uploadSpy.mock.calls[1][1] as FormData;
    expect(secondForm.get('duplicate_action')).toBe('new');
    expect(screen.queryByRole('region', { name: /duplicate email detected/i })).not.toBeInTheDocument();
  });

  it('opens the existing investigation from the duplicate warning', async () => {
    const user = userEvent.setup();
    renderPage({
      upload: () =>
        Promise.reject(
          new ApiError(409, 'duplicate_email', 'An identical email has already been uploaded.', {
            existing_investigation_id: 'inv-existing',
            existing_investigation_number: 'PHL-2026-000077',
            existing_subject: 'Existing message',
            existing_analysis_status: 'completed',
            existing_created_at: '2026-12-20T10:00:00Z',
          }),
        ),
    });
    await screen.findByText(/Maximum size 2 MB/i);
    await user.upload(fileInput(), emlFile());
    await user.click(uploadButton());

    const duplicatePanel = await screen.findByRole('region', { name: /duplicate email detected/i });
    await user.click(within(duplicatePanel).getByRole('button', { name: /open existing investigation/i }));
    expect(screen.getByText('Investigation detail probe')).toBeInTheDocument();
    expect(screen.getByTestId('location-path')).toHaveTextContent('/investigations/inv-existing');
  });

  it('shows API failures without losing the selected file', async () => {
    const user = userEvent.setup();
    renderPage({
      upload: () =>
        Promise.reject(new ApiError(503, 'storage_unavailable', 'The artifact store is temporarily unavailable.')),
    });
    await screen.findByText(/Maximum size 2 MB/i);

    await user.upload(fileInput(), emlFile('retry-me.eml'));
    await user.click(uploadButton());

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Upload failed');
    expect(alert).toHaveTextContent('The artifact store is temporarily unavailable.');
    expect(screen.getByText('retry-me.eml')).toBeInTheDocument();
    expect(uploadButton()).toBeEnabled();
    expect(screen.queryByRole('region', { name: /analysis job status/i })).not.toBeInTheDocument();
  });

  it('shows queued status without inventing progress when the backend has none', async () => {
    const user = userEvent.setup();
    const queued = makeStatus({
      analysis_status: 'queued',
      job: makeJob({ progress: undefined, stage: 'queued' }),
    });
    renderPage({
      upload: () => Promise.resolve(makeUploadResponse()),
      status: queued,
    });
    await screen.findByText(/Maximum size 2 MB/i);

    await user.upload(fileInput(), emlFile());
    await user.click(uploadButton());

    const jobStatus = await screen.findByRole('region', { name: /analysis job status/i });
    expect(await within(jobStatus).findByText(/waiting for analysis status/i)).toBeInTheDocument();
    expect(within(jobStatus).getByText('Queued')).toBeInTheDocument();
    expect(within(jobStatus).getByText(/stage: queued/i)).toBeInTheDocument();
    expect(within(jobStatus).queryByRole('progressbar')).not.toBeInTheDocument();
    expect(within(jobStatus).queryByText(/\d+%/)).not.toBeInTheDocument();
    expect(within(jobStatus).queryByText(/analysis complete/i)).not.toBeInTheDocument();
  });

  it('shows backend-reported progress and stage while processing', async () => {
    const user = userEvent.setup();
    renderPage({
      upload: () => Promise.resolve(makeUploadResponse()),
      status: makeStatus({
        analysis_status: 'processing',
        job: makeJob({ status: 'processing', stage: 'parsing', progress: 40 }),
      }),
    });
    await screen.findByText(/Maximum size 2 MB/i);

    await user.upload(fileInput(), emlFile());
    await user.click(uploadButton());

    const jobStatus = await screen.findByRole('region', { name: /analysis job status/i });
    const progress = await within(jobStatus).findByRole('progressbar', { name: /analysis job progress/i });
    expect(progress).toHaveAttribute('aria-valuenow', '40');
    expect(within(jobStatus).getByText('40%')).toBeInTheDocument();
    expect(within(jobStatus).getByText(/stage: parsing/i)).toBeInTheDocument();
    expect(within(jobStatus).getByText('Processing')).toBeInTheDocument();
  });

  it('shows completion feedback with the risk result and a path to the resulting investigation', async () => {
    const user = userEvent.setup();
    renderPage({
      upload: () => Promise.resolve(makeUploadResponse()),
      status: makeStatus({
        analysis_status: 'completed',
        risk_score: 91,
        severity: 'critical',
        job: makeJob({ status: 'success', stage: 'complete', progress: 100, completed_at: '2026-12-24T10:01:00Z' }),
      }),
    });
    await screen.findByText(/Maximum size 2 MB/i);

    await user.upload(fileInput(), emlFile());
    await user.click(uploadButton());

    const jobStatus = await screen.findByRole('region', { name: /analysis job status/i });
    expect(await within(jobStatus).findByText('Analysis complete')).toBeInTheDocument();
    expect(within(jobStatus).getByText('91')).toBeInTheDocument();
    expect(within(jobStatus).getByText('Critical')).toBeInTheDocument();
    expect(within(jobStatus).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '100');

    await user.click(within(jobStatus).getByRole('button', { name: /open investigation/i }));
    expect(screen.getByText('Investigation detail probe')).toBeInTheDocument();
    expect(screen.getByTestId('location-path')).toHaveTextContent('/investigations/inv-new');
  });

  it('reports failed analysis with the backend error and allows starting over', async () => {
    const user = userEvent.setup();
    renderPage({
      upload: () => Promise.resolve(makeUploadResponse()),
      status: makeStatus({
        analysis_status: 'failed',
        analysis_error: 'Parser could not read the message headers.',
        job: makeJob({ status: 'failed', stage: 'parsing', error: 'Malformed header block', completed_at: '2026-12-24T10:01:00Z' }),
      }),
    });
    await screen.findByText(/Maximum size 2 MB/i);

    await user.upload(fileInput(), emlFile());
    await user.click(uploadButton());

    const jobStatus = await screen.findByRole('region', { name: /analysis job status/i });
    expect(await within(jobStatus).findByText('Analysis failed')).toBeInTheDocument();
    expect(within(jobStatus).getByText('Parser could not read the message headers.')).toBeInTheDocument();
    expect(within(jobStatus).getByText('Malformed header block')).toBeInTheDocument();
    expect(within(jobStatus).getByRole('button', { name: /open investigation/i })).toBeEnabled();

    await user.click(within(jobStatus).getByRole('button', { name: /start over/i }));
    expect(screen.queryByRole('region', { name: /analysis job status/i })).not.toBeInTheDocument();
    expect(screen.queryByText('sample.eml')).not.toBeInTheDocument();
    expect(uploadButton()).toBeDisabled();
  });

  it('shows a jobs error with retry and refreshes the job list on demand', async () => {
    const user = userEvent.setup();
    let jobAttempts = 0;
    const { getSpy } = renderPage({
      jobs: () => {
        jobAttempts += 1;
        if (jobAttempts === 1) return Promise.reject(new Error('Jobs feed unavailable'));
        return Promise.resolve({
          items: [
            makeJob({
              id: 'job-failed',
              status: 'failed',
              stage: 'parsing',
              error: 'Worker crashed',
              investigation_number: 'PHL-2026-000099',
              email_subject: 'Broken message',
            }),
          ],
          total: 1,
        });
      },
    });

    const jobs = await screen.findByRole('region', { name: /recent analysis jobs/i });
    const alert = await within(jobs).findByRole('alert');
    expect(alert).toHaveTextContent('Jobs feed unavailable');
    await user.click(within(alert).getByRole('button', { name: /retry/i }));

    expect(await within(jobs).findByText('PHL-2026-000099')).toBeInTheDocument();
    expect(within(jobs).getByText('Failed')).toBeInTheDocument();
    expect(within(jobs).getByText('Worker crashed')).toBeInTheDocument();
    expect(within(jobs).getByText(/stage: parsing/i)).toBeInTheDocument();
    expect(within(jobs).queryByText(/\d+%/)).not.toBeInTheDocument();

    const before = getSpy.mock.calls.filter(([path]) => String(path).startsWith('/analysis/jobs')).length;
    await user.click(screen.getByRole('button', { name: /refresh jobs/i }));
    await waitFor(() =>
      expect(getSpy.mock.calls.filter(([path]) => String(path).startsWith('/analysis/jobs')).length).toBeGreaterThan(before),
    );
  });

  it('renders with semantic design tokens only', async () => {
    const { container } = renderPage({
      jobs: { items: [makeJob({ status: 'success', progress: 100, stage: 'complete' })], total: 1 },
    });
    await screen.findByText('PHL-2026-000500');
    expect(container.innerHTML).not.toMatch(
      /\b(?:bg|text|border|divide|ring|from|via|to)-(?:slate|sky|rose|orange|amber|emerald|indigo|violet|gray|zinc|neutral|stone)-\d/,
    );
  });
});
