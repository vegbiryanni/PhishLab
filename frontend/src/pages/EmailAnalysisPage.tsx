import { useEffect, useRef, useState, type ChangeEvent, type DragEvent, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  Clock,
  FileUp,
  History,
  Info,
  Loader2,
  RefreshCw,
  ShieldAlert,
  UploadCloud,
  X,
  XCircle,
} from 'lucide-react';
import { ApiError, api, errorMessage } from '../lib/api';
import { formatBytes, formatDate, formatRelative, humanize } from '../lib/format';
import { cn } from '../lib/cn';
import type { AnalysisStatusResponse, AnalysisUploadResponse, Job, JobsResponse, SystemInfo } from '../types';
import { useAuth } from '../lib/auth-context';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ErrorAlert,
  Label,
  LoadingState,
  Notice,
  PageHeader,
  Select,
} from '../components/ui';
import { RiskScoreBadge, StatusBadge } from '../components/shared';

const ACTIVE_STATUSES = new Set(['queued', 'processing']);

interface DuplicateDetails {
  existing_investigation_id?: string;
  existing_investigation_number?: string;
  existing_subject?: string;
  existing_created_at?: string | null;
  existing_analysis_status?: string;
  message?: string;
}

function isEmlFile(candidate: File): boolean {
  return candidate.name.toLowerCase().endsWith('.eml');
}

function jobStage(job: Job): string {
  return humanize(job.stage ?? job.status);
}

export function EmailAnalysisPage() {
  const { can } = useAuth();
  const canUpload = can('upload_email');
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement | null>(null);
  // Synchronous guard so rapid double-clicks/double-submits cannot send two
  // uploads before React Query flips `isPending`.
  const uploadInFlightRef = useRef(false);

  const [file, setFile] = useState<File | null>(null);
  const [duplicateAction, setDuplicateAction] = useState<'reject' | 'new'>('reject');
  const [dragging, setDragging] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [duplicate, setDuplicate] = useState<DuplicateDetails | null>(null);
  const [trackedId, setTrackedId] = useState<string | null>(null);
  const [uploadResult, setUploadResult] = useState<AnalysisUploadResponse | null>(null);

  const systemQuery = useQuery({
    queryKey: ['system-info'],
    queryFn: ({ signal }) => api.get<SystemInfo>('/system/info', signal),
    staleTime: 60_000,
  });
  const maxUploadMb = Number(systemQuery.data?.capabilities?.upload_limit_mb) || 10;

  const jobsQuery = useQuery({
    queryKey: ['analysis-jobs'],
    queryFn: ({ signal }) => api.get<JobsResponse>('/analysis/jobs?limit=25', signal),
    refetchInterval: 15_000,
  });

  const statusQuery = useQuery({
    queryKey: ['analysis-status', trackedId],
    queryFn: ({ signal }) => api.get<AnalysisStatusResponse>(`/analysis/${trackedId}/status`, signal),
    enabled: Boolean(trackedId),
    refetchInterval: (query) => {
      const data = query.state.data;
      if (!data) return 1500;
      return ACTIVE_STATUSES.has(data.analysis_status) ? 1500 : false;
    },
  });

  const statusData = statusQuery.data;
  useEffect(() => {
    if (statusData && !ACTIVE_STATUSES.has(statusData.analysis_status)) {
      void queryClient.invalidateQueries({ queryKey: ['analysis-jobs'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      if (statusData.investigation_id) {
        void queryClient.invalidateQueries({ queryKey: ['investigation', statusData.investigation_id] });
      }
    }
  }, [statusData, queryClient]);

  const uploadMutation = useMutation({
    mutationFn: ({ selectedFile, action }: { selectedFile: File; action: 'reject' | 'new' }) => {
      const form = new FormData();
      form.append('file', selectedFile, selectedFile.name);
      form.append('duplicate_action', action);
      return api.upload<AnalysisUploadResponse>('/analysis/upload', form);
    },
    onSuccess: (data) => {
      setDuplicate(null);
      setValidationError(null);
      setUploadError(null);
      setUploadResult(data);
      setTrackedId(data.investigation.id);
      setFile(null);
      void queryClient.invalidateQueries({ queryKey: ['analysis-jobs'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409 && error.code === 'duplicate_email') {
        setDuplicate((error.details ?? {}) as DuplicateDetails);
        setValidationError(null);
        setUploadError(null);
      } else {
        setDuplicate(null);
        setValidationError(null);
        setUploadError(errorMessage(error));
      }
    },
    onSettled: () => {
      uploadInFlightRef.current = false;
    },
  });

  function clearSelection() {
    setFile(null);
    setValidationError(null);
    setUploadError(null);
    setDuplicate(null);
    setUploadResult(null);
    setTrackedId(null);
  }

  function rejectCandidate(message: string) {
    setFile(null);
    setUploadResult(null);
    setTrackedId(null);
    setDuplicate(null);
    setUploadError(null);
    setValidationError(message);
  }

  function selectFile(candidate: File | null | undefined) {
    if (!candidate || uploadMutation.isPending) return;
    if (!isEmlFile(candidate)) {
      rejectCandidate('Only .eml email messages are accepted. Choose a file ending in .eml (message/rfc822).');
      return;
    }
    if (candidate.size === 0) {
      rejectCandidate('The selected file is empty. Choose a non-empty .eml email message.');
      return;
    }
    if (candidate.size > maxUploadMb * 1024 * 1024) {
      rejectCandidate(
        `The selected file is ${formatBytes(candidate.size)}, which exceeds the ${maxUploadMb} MB upload limit.`,
      );
      return;
    }
    setValidationError(null);
    setUploadError(null);
    setDuplicate(null);
    setUploadResult(null);
    setTrackedId(null);
    setFile(candidate);
  }

  function handleFileInput(event: ChangeEvent<HTMLInputElement>) {
    selectFile(event.target.files?.[0]);
    event.target.value = '';
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragging(false);
    if (!canUpload || uploadMutation.isPending) return;
    selectFile(event.dataTransfer.files?.[0]);
  }

  function removeFile() {
    if (uploadMutation.isPending) return;
    setFile(null);
    setValidationError(null);
    setUploadError(null);
  }

  function submitUpload(action: 'reject' | 'new' = duplicateAction) {
    if (uploadInFlightRef.current || uploadMutation.isPending) return;
    if (!canUpload) return;
    if (!file) {
      setValidationError('Choose an .eml file to analyze.');
      setUploadError(null);
      setDuplicate(null);
      return;
    }
    setValidationError(null);
    setUploadError(null);
    uploadInFlightRef.current = true;
    uploadMutation.mutate({ selectedFile: file, action });
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    submitUpload();
  }

  function resetForm() {
    clearSelection();
  }

  const isPolling = Boolean(trackedId) && (!statusData || ACTIVE_STATUSES.has(statusData.analysis_status));
  const succeeded =
    statusData?.analysis_status === 'completed' || statusData?.analysis_status === 'completed_with_warnings';
  const failed = statusData?.analysis_status === 'failed';
  const jobs: Job[] = jobsQuery.data?.items ?? [];
  const jobProgress = typeof statusData?.job?.progress === 'number' ? statusData.job.progress : null;

  return (
    <div>
      <PageHeader
        eyebrow="Email analysis"
        title="Analyze a suspicious email"
        description="Upload an .eml message for static parsing and explainable risk scoring. Analysis runs in a background job; this page tracks backend status and lists recent jobs."
        actions={
          <Button variant="outline" onClick={() => void jobsQuery.refetch()} loading={jobsQuery.isFetching}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh jobs
          </Button>
        }
      />

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-5">
        <div className="min-w-0 space-y-4 xl:col-span-3">
          {!canUpload ? (
            <Notice tone="slate">
              Your role is read-only. Uploading and re-analyzing emails requires an analyst or administrator account.
            </Notice>
          ) : null}

          <Card className="min-w-0">
            <CardHeader>
              <div className="flex items-start gap-3">
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-control border border-line bg-panel-raised text-fg-secondary">
                  <FileUp className="h-4 w-4" aria-hidden="true" />
                </span>
                <div className="min-w-0">
                  <CardTitle>Submit email for analysis</CardTitle>
                  <p className="mt-1 text-xs leading-relaxed text-fg-secondary">
                    {`Accepted: .eml email messages (message/rfc822). Maximum size ${maxUploadMb} MB.`}
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-fg-muted">
                    Original files are never downloadable and are stored outside the web root under a content hash.
                    Attachments inside the message are never opened.
                  </p>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleSubmit} className="space-y-4" noValidate>
                <div
                  data-testid="upload-dropzone"
                  onDragOver={(event) => {
                    event.preventDefault();
                    if (canUpload && !uploadMutation.isPending) setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={handleDrop}
                  className={cn(
                    'flex flex-col items-center justify-center rounded-panel border-2 border-dashed px-4 py-8 text-center transition-colors duration-fast',
                    dragging ? 'border-accent bg-panel-hover' : 'border-line-strong bg-inset',
                    (!canUpload || uploadMutation.isPending) && 'pointer-events-none opacity-60',
                  )}
                >
                  <span className="flex h-12 w-12 items-center justify-center rounded-full border border-line bg-panel text-fg-secondary shadow-panel">
                    <UploadCloud className="h-5 w-5" aria-hidden="true" />
                  </span>
                  <p className="mt-3 text-sm font-medium text-fg">Drag and drop an .eml file here</p>
                  <p className="mt-1 text-xs text-fg-muted">or choose a file from your computer</p>
                  <input
                    ref={inputRef}
                    id="email-file"
                    aria-label="Email file"
                    type="file"
                    className="sr-only"
                    onChange={handleFileInput}
                    disabled={!canUpload || uploadMutation.isPending}
                  />
                  <Button
                    variant="secondary"
                    size="sm"
                    className="mt-4"
                    disabled={!canUpload || uploadMutation.isPending}
                    onClick={() => inputRef.current?.click()}
                  >
                    <FileUp className="h-3.5 w-3.5" aria-hidden="true" /> Choose file
                  </Button>
                </div>

                {file ? (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-control border border-line bg-panel-raised px-3.5 py-3">
                    <div className="flex min-w-0 items-center gap-2.5">
                      <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-control border border-line bg-panel text-fg-secondary">
                        <UploadCloud className="h-4 w-4" aria-hidden="true" />
                      </span>
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium text-fg">{file.name}</p>
                        <p className="mt-0.5 text-2xs text-fg-muted">
                          {formatBytes(file.size)} · Ready to upload
                        </p>
                      </div>
                    </div>
                    <Button variant="ghost" size="sm" onClick={removeFile} disabled={uploadMutation.isPending}>
                      <X className="h-3.5 w-3.5" aria-hidden="true" /> Remove
                    </Button>
                  </div>
                ) : null}

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
                  <div>
                    <Label htmlFor="duplicate-action">If this exact email was already uploaded</Label>
                    <Select
                      id="duplicate-action"
                      value={duplicateAction}
                      onChange={(event) => setDuplicateAction(event.target.value === 'new' ? 'new' : 'reject')}
                      disabled={uploadMutation.isPending || !canUpload}
                    >
                      <option value="reject">Reject and show the existing investigation</option>
                      <option value="new">Create a new investigation anyway</option>
                    </Select>
                    <p className="mt-1 text-2xs text-fg-muted">
                      Exact matches are detected by content hash; reject is the default.
                    </p>
                  </div>
                  <Button
                    type="submit"
                    loading={uploadMutation.isPending}
                    disabled={!canUpload || !file || uploadMutation.isPending}
                  >
                    <UploadCloud className="h-4 w-4" aria-hidden="true" /> Upload &amp; analyze
                  </Button>
                </div>

                {validationError ? (
                  <ErrorAlert title="File not accepted" message={validationError} />
                ) : null}
                {uploadError ? <ErrorAlert title="Upload failed" message={uploadError} /> : null}
              </form>

              {duplicate ? (
                <div
                  role="region"
                  aria-label="Duplicate email detected"
                  className="mt-4 rounded-control border border-line bg-panel-raised p-4"
                >
                  <div className="flex items-start gap-2.5">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-medium" aria-hidden="true" />
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-semibold text-fg">This exact email has already been uploaded</p>
                      <p className="mt-1 text-xs leading-relaxed text-fg-secondary">
                        PhishLab detected an identical file (SHA-256 match). Open the existing investigation to avoid
                        duplicate analysis noise, or explicitly create a separate investigation if you need one.
                      </p>
                      {duplicate.existing_investigation_number || duplicate.existing_subject ? (
                        <dl className="mt-3 grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
                          {duplicate.existing_investigation_number ? (
                            <div>
                              <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                                Existing investigation
                              </dt>
                              <dd className="mt-0.5 font-mono text-fg">
                                {duplicate.existing_investigation_number}
                              </dd>
                            </div>
                          ) : null}
                          {duplicate.existing_analysis_status ? (
                            <div>
                              <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                                Analysis status
                              </dt>
                              <dd className="mt-0.5">
                                <StatusBadge value={duplicate.existing_analysis_status} />
                              </dd>
                            </div>
                          ) : null}
                          {duplicate.existing_subject ? (
                            <div className="sm:col-span-2">
                              <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Subject</dt>
                              <dd className="mt-0.5 break-words text-fg-secondary">{duplicate.existing_subject}</dd>
                            </div>
                          ) : null}
                          {duplicate.existing_created_at ? (
                            <div>
                              <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                                Received
                              </dt>
                              <dd className="mt-0.5 text-fg-secondary">
                                {formatDate(duplicate.existing_created_at, false)}
                              </dd>
                            </div>
                          ) : null}
                        </dl>
                      ) : null}
                      <div className="mt-3 flex flex-wrap gap-2">
                        {duplicate.existing_investigation_id ? (
                          <Button
                            size="sm"
                            onClick={() => navigate(`/investigations/${duplicate.existing_investigation_id}`)}
                            disabled={uploadMutation.isPending}
                          >
                            Open existing investigation
                          </Button>
                        ) : null}
                        <Button
                          size="sm"
                          variant="outline"
                          loading={uploadMutation.isPending}
                          onClick={() => submitUpload('new')}
                        >
                          Analyze as new investigation
                        </Button>
                      </div>
                    </div>
                  </div>
                </div>
              ) : null}

              {uploadResult ? (
                <div className="mt-4 rounded-control border border-line bg-panel-raised p-4">
                  <div className="flex items-start gap-2.5">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-success" aria-hidden="true" />
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-semibold text-fg">Upload accepted</p>
                      <p className="mt-0.5 text-xs leading-relaxed text-fg-secondary">{uploadResult.message}</p>
                      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-2xs text-fg-muted">
                        <span className="font-mono font-semibold text-fg">
                          {uploadResult.investigation.investigation_number}
                        </span>
                        <span className="min-w-0 max-w-full truncate text-fg-secondary">
                          {uploadResult.investigation.email_subject || '(no subject)'}
                        </span>
                      </div>
                      <div className="mt-2">
                        <Link
                          to={`/investigations/${uploadResult.investigation.id}`}
                          className="link inline-flex items-center gap-1 text-xs"
                        >
                          View investigation
                        </Link>
                      </div>
                    </div>
                  </div>
                </div>
              ) : null}

              {trackedId ? (
                <section
                  role="region"
                  aria-label="Analysis job status"
                  className="mt-4 rounded-control border border-line bg-inset p-4"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                        Analysis job status
                      </p>
                      <p className="mt-0.5 truncate text-sm font-semibold text-fg">
                        {uploadResult?.investigation.investigation_number ?? statusData?.investigation_id ?? 'Submitted email'}
                      </p>
                      {uploadResult?.investigation.email_subject ? (
                        <p className="mt-0.5 truncate text-xs text-fg-secondary" title={uploadResult.investigation.email_subject}>
                          {uploadResult.investigation.email_subject}
                        </p>
                      ) : null}
                    </div>
                    <div className="shrink-0">
                      {succeeded ? (
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-success">
                          <CheckCircle2 className="h-4 w-4" aria-hidden="true" /> Analysis complete
                        </span>
                      ) : failed ? (
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-critical">
                          <XCircle className="h-4 w-4" aria-hidden="true" /> Analysis failed
                        </span>
                      ) : statusData ? (
                        <StatusBadge value={statusData.analysis_status} />
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-fg-secondary">
                          <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" aria-hidden="true" />
                          Checking status
                        </span>
                      )}
                    </div>
                  </div>

                  {isPolling ? (
                    <p className="mt-2 inline-flex items-center gap-1.5 text-2xs text-fg-muted">
                      <Loader2 className="h-3 w-3 motion-safe:animate-spin" aria-hidden="true" />
                      Waiting for analysis status…
                    </p>
                  ) : null}

                  {statusQuery.isError ? (
                    <ErrorAlert
                      className="mt-3"
                      title="Status check failed"
                      message={errorMessage(statusQuery.error)}
                      onRetry={() => void statusQuery.refetch()}
                    />
                  ) : null}

                  {statusData?.job ? (
                    <div className="mt-3 rounded-control border border-line bg-panel px-3 py-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-2xs text-fg-muted">
                        <span className="font-medium text-fg-secondary">
                          stage: {jobStage(statusData.job)}
                        </span>
                        {jobProgress !== null ? (
                          <span className="font-semibold tabular-nums text-fg">{jobProgress}%</span>
                        ) : null}
                      </div>
                      {jobProgress !== null ? (
                        <div
                          role="progressbar"
                          aria-label="Analysis job progress"
                          aria-valuemin={0}
                          aria-valuemax={100}
                          aria-valuenow={jobProgress}
                          className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-line"
                        >
                          <div
                            className={cn(
                              'h-full rounded-full transition-[width] duration-base',
                              failed ? 'bg-critical' : succeeded ? 'bg-success' : 'bg-accent',
                            )}
                            style={{ width: `${Math.min(100, Math.max(0, jobProgress))}%` }}
                          />
                        </div>
                      ) : null}
                      {statusData.job.error ? (
                        <p className="mt-2 break-words text-xs text-critical">{statusData.job.error}</p>
                      ) : null}
                    </div>
                  ) : null}

                  {statusData?.analysis_error ? (
                    <p className="mt-3 break-words rounded-control border border-line bg-panel-raised px-3 py-2 text-xs text-critical">
                      {statusData.analysis_error}
                    </p>
                  ) : null}

                  {succeeded && statusData ? (
                    <div className="mt-4 flex flex-wrap items-center gap-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                          Risk score
                        </span>
                        <RiskScoreBadge score={statusData.risk_score} severity={statusData.severity} />
                      </div>
                      <Button size="sm" onClick={() => navigate(`/investigations/${statusData.investigation_id}`)}>
                        Open investigation
                      </Button>
                      <Button size="sm" variant="outline" onClick={resetForm}>
                        Analyze another email
                      </Button>
                    </div>
                  ) : null}

                  {failed && statusData ? (
                    <div className="mt-4 flex flex-wrap gap-2">
                      <Button size="sm" variant="outline" onClick={() => navigate(`/investigations/${statusData.investigation_id}`)}>
                        Open investigation
                      </Button>
                      <Button size="sm" variant="outline" onClick={resetForm}>
                        Start over
                      </Button>
                    </div>
                  ) : null}
                </section>
              ) : null}
            </CardContent>
          </Card>

          <Notice tone="sky" className="flex items-start gap-2">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-secondary" aria-hidden="true" />
            <span>
              <strong className="font-semibold text-fg">What the analysis does:</strong> parses headers, MIME structure,
              URLs, domains, attachment metadata, and content patterns statically. SPF/DKIM/DMARC values are read from
              the uploaded message&apos;s headers as unverified claims and are discounted in scoring. Nothing is fetched,
              opened, or executed.
            </span>
          </Notice>
        </div>

        <Card role="region" aria-label="Recent analysis jobs" className="min-w-0 xl:col-span-2">
          <CardHeader className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0">
              <CardTitle className="flex items-center gap-2">
                <History className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Recent analysis jobs
              </CardTitle>
              <p className="mt-1 text-xs leading-relaxed text-fg-muted">
                Newest first · refreshes automatically every 15 seconds.
              </p>
            </div>
            <StatusBadge
              value={jobsQuery.isFetching ? 'processing' : 'ready'}
              label={jobsQuery.isFetching ? 'Refreshing' : 'Auto-refresh'}
            />
          </CardHeader>
          <div className="max-h-[42rem] overflow-y-auto">
            {jobsQuery.isLoading ? (
              <LoadingState
                label="Loading jobs…"
                className="m-4 border-0 bg-transparent py-12"
              />
            ) : jobsQuery.isError ? (
              <div className="p-4">
                <ErrorAlert message={errorMessage(jobsQuery.error)} onRetry={() => void jobsQuery.refetch()} />
              </div>
            ) : jobs.length === 0 ? (
              <p className="px-4 py-12 text-center text-xs leading-relaxed text-fg-muted">
                No analysis jobs have been queued yet. Upload an .eml file to create the first job.
              </p>
            ) : (
              <ul className="divide-y divide-line">
                {jobs.map((job) => (
                  <li key={job.id} className="px-4 py-3 transition-colors duration-fast hover:bg-panel-hover sm:px-5">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <Link
                          to={`/investigations/${job.investigation_id}`}
                          className="link font-mono text-xs font-semibold"
                        >
                          {job.investigation_number ?? job.investigation_id}
                        </Link>
                        <p
                          className="mt-0.5 max-w-[18rem] truncate text-xs text-fg-secondary"
                          title={job.email_subject}
                        >
                          {job.email_subject || '(no subject)'}
                        </p>
                      </div>
                      <StatusBadge value={job.status} />
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-2xs text-fg-muted">
                      <span className="inline-flex items-center gap-1">
                        <Clock className="h-3 w-3" aria-hidden="true" /> {formatRelative(job.created_at)}
                      </span>
                      <span>stage: {jobStage(job)}</span>
                      {typeof job.progress === 'number' ? (
                        <span className="tabular-nums">{job.progress}%</span>
                      ) : null}
                      {job.completed_at ? <span>done {formatDate(job.completed_at)}</span> : null}
                    </div>
                    {job.error ? (
                      <p className="mt-1.5 break-words rounded-control border border-line bg-panel-raised px-2 py-1 text-2xs text-critical">
                        {job.error}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}
