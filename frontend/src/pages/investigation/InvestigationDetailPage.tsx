import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useLocation, useNavigate, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronRight,
  Clock,
  FileText,
  Fingerprint,
  FolderOpen,
  Globe2,
  History,
  Link2,
  Loader2,
  Mail,
  Network,
  Paperclip,
  Pencil,
  RefreshCw,
  ScanText,
  ShieldCheck,
  StickyNote,
  Trash2,
  UserCheck,
} from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatBytes, formatDate, formatPercent, humanize, titleCase } from '../../lib/format';
import { cn } from '../../lib/cn';
import { useAuth } from '../../lib/auth-context';
import type {
  AnalysisStatusResponse,
  Finding,
  InvestigationDetail,
  InvestigationOverview,
  InvestigationSummary,
  User,
  UsersListResponse,
} from '../../types';
import {
  Badge,
  Button,
  ConfirmDialog,
  ErrorAlert,
  Input,
  Label,
  LoadingState,
  Notice,
  PageHeader,
  Select,
  Textarea,
} from '../../components/ui';
import { RiskScoreBadge, SeverityBadge, StatusBadge } from '../../components/shared';
import {
  countOrDash,
  describeAuthClaim,
  describeAuthVerification,
  rankFindings,
  summarizeIndicators,
  type AuthTone,
} from './investigation-ui';

const TABS: Array<{ path: string; label: string; icon: ReactNode }> = [
  { path: '', label: 'Overview', icon: <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'email', label: 'Email', icon: <Mail className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'authentication', label: 'Authentication', icon: <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'urls', label: 'URLs', icon: <Link2 className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'domains', label: 'Domains', icon: <Globe2 className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'attachments', label: 'Attachments', icon: <Paperclip className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'content', label: 'Content', icon: <ScanText className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'iocs', label: 'IOCs', icon: <Fingerprint className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'timeline', label: 'Timeline', icon: <History className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'notes', label: 'Notes', icon: <StickyNote className="h-3.5 w-3.5" aria-hidden="true" /> },
  { path: 'reports', label: 'Reports', icon: <FileText className="h-3.5 w-3.5" aria-hidden="true" /> },
];

const CLOSED_STATUSES = new Set(['resolved', 'false_positive', 'closed']);
const AUTH_PROTOCOLS = ['spf', 'dkim', 'dmarc'] as const;

const AUTH_TEXT_CLASS: Record<AuthTone, string> = {
  success: 'text-success',
  critical: 'text-critical',
  medium: 'text-medium',
  slate: 'text-fg-secondary',
  accent: 'text-accent',
};

function WorkflowPanel({
  investigation,
  routeInvestigationId,
  onClose,
  canDelete,
  onDelete,
}: {
  investigation: InvestigationSummary;
  routeInvestigationId: string;
  onClose: () => void;
  canDelete: boolean;
  onDelete: () => void;
}) {
  const { me } = useAuth();
  const queryClient = useQueryClient();
  const [status, setStatus] = useState(investigation.status);
  const [priority, setPriority] = useState(investigation.priority);
  const [closureReason, setClosureReason] = useState(investigation.closure_reason ?? '');
  const [tagsText, setTagsText] = useState((investigation.tags ?? []).join(', '));
  const [assignee, setAssignee] = useState(investigation.assigned_user?.id ?? '');
  const isAdmin = me?.role === 'admin';

  useEffect(() => {
    setStatus(investigation.status);
    setPriority(investigation.priority);
    setClosureReason(investigation.closure_reason ?? '');
    setTagsText((investigation.tags ?? []).join(', '));
    setAssignee(investigation.assigned_user?.id ?? '');
  }, [investigation]);

  const usersQuery = useQuery({
    queryKey: ['users-for-assignment'],
    queryFn: ({ signal }) => api.get<UsersListResponse>('/users?is_active=true', signal),
    enabled: isAdmin,
    staleTime: 60_000,
  });

  const mutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) => api.patch<InvestigationSummary>(`/investigations/${investigation.id}`, payload),
    onSuccess: () => {
      // The API returns canonical hyphenated UUIDs while deep links may use the
      // unhyphenated form, so refresh the cached queries under both keys.
      for (const id of new Set([investigation.id, routeInvestigationId])) {
        void queryClient.invalidateQueries({ queryKey: ['investigation', id] });
        void queryClient.invalidateQueries({ queryKey: ['investigation-overview', id] });
        void queryClient.invalidateQueries({ queryKey: ['investigation-timeline', id] });
      }
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      onClose();
    },
  });

  function submit() {
    if (mutation.isPending) return;
    const payload: Record<string, unknown> = {};
    if (status !== investigation.status) payload.status = status;
    if (priority !== investigation.priority) payload.priority = priority;
    const nextTags = Array.from(
      new Set(
        tagsText
          .split(',')
          .map((tag) => tag.trim().replace(/\s+/g, ' '))
          .filter(Boolean),
      ),
    );
    if (JSON.stringify(nextTags) !== JSON.stringify(investigation.tags ?? [])) payload.tags = nextTags;
    const nextAssignee = assignee || null;
    if (nextAssignee !== (investigation.assigned_user?.id ?? null)) payload.assigned_user_id = nextAssignee;
    if (CLOSED_STATUSES.has(status) || investigation.status === status) {
      if (CLOSED_STATUSES.has(status) && closureReason.trim() && closureReason.trim() !== (investigation.closure_reason ?? '')) {
        payload.closure_reason = closureReason.trim();
      }
    }
    if (Object.keys(payload).length === 0) {
      onClose();
      return;
    }
    mutation.mutate(payload);
  }

  const needsClosureReason = CLOSED_STATUSES.has(status);
  const reasonTooShort = needsClosureReason && status !== investigation.status && closureReason.trim().length < 3;
  const hasChanges =
    status !== investigation.status ||
    priority !== investigation.priority ||
    tagsText !== (investigation.tags ?? []).join(', ') ||
    assignee !== (investigation.assigned_user?.id ?? '') ||
    (CLOSED_STATUSES.has(status) && closureReason.trim() !== (investigation.closure_reason ?? ''));

  const assigneeOptions = isAdmin
    ? (usersQuery.data?.users ?? []).filter((user: User) => user.is_active)
    : me
      ? [{ id: me.id, username: me.username, email: me.email, role: me.role, is_active: true } as User]
      : [];

  return (
    <section aria-label="Update investigation workflow" className="mb-4 rounded-card border border-line bg-inset p-4">
      <div className="mb-3 flex items-center justify-between gap-2">
        <p className="text-sm font-semibold text-fg">Update investigation workflow</p>
        <Button variant="ghost" size="sm" onClick={onClose}>
          Close
        </Button>
      </div>
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <div>
          <Label htmlFor="wf-status">Status</Label>
          <Select id="wf-status" value={status} onChange={(event) => setStatus(event.target.value)}>
            {['new', 'triage', 'investigating', 'resolved', 'false_positive', 'closed'].map((value) => (
              <option key={value} value={value}>
                {titleCase(value)}
              </option>
            ))}
          </Select>
        </div>
        <div>
          <Label htmlFor="wf-priority">Priority</Label>
          <Select id="wf-priority" value={priority} onChange={(event) => setPriority(event.target.value)}>
            {['low', 'medium', 'high', 'urgent'].map((value) => (
              <option key={value} value={value}>
                {titleCase(value)}
              </option>
            ))}
          </Select>
        </div>
        <div>
          <Label htmlFor="wf-assignee">Assigned analyst</Label>
          <Select id="wf-assignee" value={assignee} onChange={(event) => setAssignee(event.target.value)}>
            <option value="">Unassigned</option>
            {usersQuery.isError ? <option value={assignee} disabled>Could not load users</option> : null}
            {assigneeOptions.map((user) => (
              <option key={user.id} value={user.id}>
                {user.username}
                {user.id === me?.id ? ' (me)' : ''}
              </option>
            ))}
          </Select>
          {!isAdmin ? (
            <p className="mt-1 text-2xs leading-relaxed text-fg-muted">
              Analysts can assign investigations to themselves. Administrators can assign any active user.
            </p>
          ) : null}
        </div>
        <div>
          <Label htmlFor="wf-tags">Tags (comma separated)</Label>
          <Input
            id="wf-tags"
            value={tagsText}
            onChange={(event) => setTagsText(event.target.value)}
            placeholder="bec, credential-phish, payroll"
          />
          <p className="mt-1 text-2xs text-fg-muted">Up to 20 tags, 32 characters each.</p>
        </div>
      </div>

      {needsClosureReason ? (
        <div className="mt-3">
          <Label htmlFor="wf-reason">Closure reason (required when resolving, marking false positive, or closing)</Label>
          <Textarea
            id="wf-reason"
            value={closureReason}
            onChange={(event) => setClosureReason(event.target.value)}
            placeholder="Summarise why this investigation is being closed (minimum 3 characters)."
            className="min-h-[72px]"
          />
        </div>
      ) : null}

      {mutation.isError ? <ErrorAlert className="mt-3" title="Workflow update failed" message={errorMessage(mutation.error)} /> : null}

      <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          {canDelete ? (
            <Button variant="danger" size="sm" onClick={onDelete}>
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Delete investigation
            </Button>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {reasonTooShort ? <p className="text-2xs text-critical">Enter a closure reason before saving.</p> : null}
          <Button variant="outline" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" onClick={submit} loading={mutation.isPending} disabled={!hasChanges || reasonTooShort}>
            Save changes
          </Button>
        </div>
      </div>
    </section>
  );
}

/**
 * Compact context rail visible on every tab. Reuses the cached overview query
 * so it never issues a second request for the same data on the Overview tab.
 */
function InvestigationContextStrip({
  investigation,
  findings,
  riskConfidence,
  riskCap,
  capApplied,
  overview,
  overviewLoading,
  overviewError,
}: {
  investigation: InvestigationSummary;
  findings: Finding[];
  riskConfidence: number | undefined;
  riskCap: number;
  capApplied: boolean;
  overview: InvestigationOverview | undefined;
  overviewLoading: boolean;
  overviewError: boolean;
}) {
  const ranked = rankFindings(findings);
  const topFindings = ranked.slice(0, 2);
  const modules = overview?.module_summaries ?? {};
  const authSummary = (modules.authentication ?? {}) as Record<string, any>;
  const indicatorSummary = summarizeIndicators(overview?.module_summaries);

  const authViews = AUTH_PROTOCOLS.map((protocol) => {
    const view = authSummary[protocol] as Record<string, any> | undefined;
    return { protocol, view };
  });
  const recordedAuth = authViews.filter((item) => item.view);
  const allHeaderClaimsOnly =
    recordedAuth.length > 0 &&
    recordedAuth.every((item) => {
      const verification = describeAuthVerification(item.view?.verification_status);
      return !verification.independentlyVerified && !verification.failed;
    });

  return (
    <section
      aria-label="Investigation context"
      className="mb-4 overflow-hidden rounded-card border border-line bg-panel shadow-panel"
    >
      <div className="grid grid-cols-2 gap-px bg-line md:grid-cols-3 xl:grid-cols-5">
        <div className="min-w-0 bg-panel px-3 py-2.5">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Risk</p>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            <span className="text-xl font-semibold leading-none tabular-nums text-fg">{investigation.risk_score}</span>
            <SeverityBadge severity={investigation.severity} />
          </div>
          <p className="mt-1 text-2xs leading-relaxed text-fg-muted">
            Confidence {formatPercent(riskConfidence ?? investigation.risk_confidence)} · weighted rule score (cap {riskCap}
            {capApplied ? ', applied' : ', not reached'}), not a probability.
          </p>
        </div>

        <div className="min-w-0 bg-panel px-3 py-2.5">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Status &amp; activity</p>
          <div className="mt-1 flex flex-wrap items-center gap-1">
            <StatusBadge value={investigation.status} />
            <StatusBadge value={investigation.analysis_status} />
          </div>
          <p className="mt-1 text-2xs leading-relaxed text-fg-muted">
            {overview
              ? `${overview.note_count} note${overview.note_count === 1 ? '' : 's'} · ${overview.report_count} report${overview.report_count === 1 ? '' : 's'} · ${overview.findings.length} finding${overview.findings.length === 1 ? '' : 's'} stored`
              : overviewLoading
                ? 'Loading notes, reports and stored findings…'
                : 'Note, report and finding counts unavailable.'}
          </p>
        </div>

        <div className="col-span-2 min-w-0 bg-panel px-3 py-2.5 md:col-span-1">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Key findings</p>
          {topFindings.length ? (
            <>
              <ul className="mt-1 space-y-1">
                {topFindings.map((finding) => (
                  <li key={finding.id} className="flex min-w-0 items-start gap-1.5">
                    <SeverityBadge severity={finding.severity} className="shrink-0" />
                    <span className="min-w-0 text-2xs leading-5 text-fg-secondary" title={finding.title}>
                      <span className="line-clamp-1 break-words">{finding.title}</span>
                    </span>
                  </li>
                ))}
              </ul>
              <p className="mt-1 text-2xs text-fg-muted">
                Ranked by risk contribution
                {ranked.length > topFindings.length ? ` · +${ranked.length - topFindings.length} more` : ''}
              </p>
            </>
          ) : (
            <p className="mt-1 text-2xs leading-relaxed text-fg-muted">No findings have been stored for this investigation.</p>
          )}
        </div>

        <div className="min-w-0 bg-panel px-3 py-2.5">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Indicators</p>
          {overviewLoading ? (
            <p className="mt-1 text-2xs leading-relaxed text-fg-muted">Loading indicator counts…</p>
          ) : overviewError ? (
            <p className="mt-1 text-2xs leading-relaxed text-fg-muted">Indicator summary unavailable.</p>
          ) : indicatorSummary?.available ? (
            <>
              <dl className="mt-1 grid grid-cols-2 gap-x-2 gap-y-0.5 text-2xs text-fg-secondary">
                <div className="flex justify-between gap-1"><dt>URLs</dt><dd className="tabular-nums text-fg">{countOrDash(indicatorSummary.urls)}</dd></div>
                <div className="flex justify-between gap-1"><dt>Domains</dt><dd className="tabular-nums text-fg">{countOrDash(indicatorSummary.domains)}</dd></div>
                <div className="flex justify-between gap-1"><dt>IPs</dt><dd className="tabular-nums text-fg">{countOrDash(indicatorSummary.ips)}</dd></div>
                <div className="flex justify-between gap-1"><dt>Hashes</dt><dd className="tabular-nums text-fg">{countOrDash(indicatorSummary.hashes)}</dd></div>
                <div className="flex justify-between gap-1"><dt>Other</dt><dd className="tabular-nums text-fg">{countOrDash(indicatorSummary.other)}</dd></div>
                <div className="flex justify-between gap-1"><dt>Unique</dt><dd className="tabular-nums text-fg">{countOrDash(indicatorSummary.unique)}</dd></div>
              </dl>
              <p className="mt-1 text-2xs text-fg-muted">From stored module summaries</p>
            </>
          ) : (
            <p className="mt-1 text-2xs leading-relaxed text-fg-muted">No indicator summary recorded yet.</p>
          )}
        </div>

        <div className="min-w-0 bg-panel px-3 py-2.5">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Auth header claims</p>
          {overviewLoading ? (
            <p className="mt-1 text-2xs leading-relaxed text-fg-muted">Loading authentication summary…</p>
          ) : overviewError ? (
            <p className="mt-1 text-2xs leading-relaxed text-fg-muted">Authentication summary unavailable.</p>
          ) : recordedAuth.length ? (
            <>
              <ul className="mt-1 space-y-0.5">
                {authViews.map(({ protocol, view }) => {
                  const claim = describeAuthClaim(view?.result);
                  return (
                    <li key={protocol} className="flex items-center justify-between gap-2 text-2xs">
                      <span className="font-mono uppercase text-fg-muted">{protocol}</span>
                      <span className={cn('font-semibold', AUTH_TEXT_CLASS[claim.tone])}>
                        {view ? `claimed ${claim.resultLabel}` : 'not in summary'}
                      </span>
                    </li>
                  );
                })}
              </ul>
              <p className="mt-1 text-2xs leading-relaxed text-medium">
                {allHeaderClaimsOnly
                  ? 'Unverified header claims — not independently verified.'
                  : 'Includes results with a non-claim verification status; open Authentication for detail.'}
              </p>
            </>
          ) : (
            <p className="mt-1 text-2xs leading-relaxed text-fg-muted">No authentication header claims recorded.</p>
          )}
        </div>
      </div>
    </section>
  );
}

export function InvestigationDetailPage() {
  const { investigationId = '' } = useParams();
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const [editOpen, setEditOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [reanalyzeJobId, setReanalyzeJobId] = useState<string | null>(null);
  const tabNavRef = useRef<HTMLElement>(null);

  const detailQuery = useQuery({
    queryKey: ['investigation', investigationId],
    queryFn: ({ signal }) => api.get<InvestigationDetail>(`/investigations/${investigationId}`, signal),
    enabled: Boolean(investigationId),
  });

  const detail = detailQuery.data;

  // Shared with OverviewTab via the same query key; both read one cached request.
  const overviewQuery = useQuery({
    queryKey: ['investigation-overview', investigationId],
    queryFn: ({ signal }) => api.get<InvestigationOverview>(`/investigations/${investigationId}/overview`, signal),
    enabled: Boolean(investigationId) && Boolean(detail),
  });

  const statusQuery = useQuery({
    queryKey: ['investigation-analysis-status', investigationId],
    queryFn: ({ signal }) => api.get<AnalysisStatusResponse>(`/analysis/${investigationId}/status`, signal),
    enabled: Boolean(investigationId) && Boolean(reanalyzeJobId),
    refetchInterval: (query) => {
      const data = query.state.data;
      if (!data) return 1500;
      return data.analysis_status === 'queued' || data.analysis_status === 'processing' ? 1500 : false;
    },
  });

  const investigation = detail?.investigation;

  useEffect(() => {
    const data = statusQuery.data;
    if (!data || !reanalyzeJobId) return;
    if (data.investigation_id !== investigationId) return;
    if (data.analysis_status !== 'queued' && data.analysis_status !== 'processing') {
      setReanalyzeJobId(null);
      void queryClient.invalidateQueries({ queryKey: ['investigation', investigationId] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-overview', investigationId] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-tab', investigationId] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    }
  }, [statusQuery.data, reanalyzeJobId, investigationId, queryClient]);

  useLayoutEffect(() => {
    const nav = tabNavRef.current;
    const active = nav?.querySelector<HTMLElement>('[aria-current="page"]');
    if (!nav || !active) return;
    const maxScroll = nav.scrollWidth - nav.clientWidth;
    if (maxScroll <= 1) {
      nav.scrollLeft = 0;
      return;
    }
    const navRect = nav.getBoundingClientRect();
    const activeRect = active.getBoundingClientRect();
    const centered = nav.scrollLeft + (activeRect.left - navRect.left) - (navRect.width - activeRect.width) / 2;
    nav.scrollLeft = Math.max(0, Math.min(maxScroll, centered));
  }, [location.pathname, detail?.investigation.id]);

  const reanalyzeMutation = useMutation({
    mutationFn: () => api.post<{ investigation: InvestigationSummary; job: { id: string } | null }>(`/analysis/${investigationId}/analyze`),
    onSuccess: (data) => {
      if (data.job?.id) setReanalyzeJobId(data.job.id);
      else {
        void queryClient.invalidateQueries({ queryKey: ['investigation', investigationId] });
      }
      void queryClient.invalidateQueries({ queryKey: ['analysis-jobs'] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => api.delete<{ message: string }>(`/investigations/${investigationId}`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      navigate('/investigations', { replace: true });
    },
  });

  const refresh = useMemo(
    () => () => {
      void queryClient.invalidateQueries({ queryKey: ['investigation', investigationId] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-overview', investigationId] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-tab', investigationId] });
    },
    [queryClient, investigationId],
  );

  function handleTabKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    if (!['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(event.key)) return;
    const links = Array.from(tabNavRef.current?.querySelectorAll<HTMLAnchorElement>('a[data-investigation-tab]') ?? []);
    if (!links.length) return;
    const currentIndex = links.indexOf(document.activeElement as HTMLAnchorElement);
    if (currentIndex === -1) return;
    event.preventDefault();
    let nextIndex = currentIndex;
    if (event.key === 'ArrowRight') nextIndex = (currentIndex + 1) % links.length;
    else if (event.key === 'ArrowLeft') nextIndex = (currentIndex - 1 + links.length) % links.length;
    else if (event.key === 'Home') nextIndex = 0;
    else nextIndex = links.length - 1;
    links[nextIndex]?.focus();
  }

  if (detailQuery.isLoading) {
    return (
      <div>
        <LoadingState label="Loading investigation…" />
      </div>
    );
  }

  if (detailQuery.isError || !detail || !investigation) {
    return (
      <div>
        <PageHeader title="Investigation not found" description="This investigation may have been deleted, or the link is invalid." />
        <ErrorAlert
          title="Could not load investigation"
          message={detailQuery.isError ? errorMessage(detailQuery.error) : 'No investigation data was returned.'}
          onRetry={() => void detailQuery.refetch()}
        />
        <div className="mt-3">
          <Link to="/investigations" className="link inline-flex items-center gap-1 text-sm">
            <ArrowLeft className="h-4 w-4" aria-hidden="true" /> Back to investigations
          </Link>
        </div>
      </div>
    );
  }

  const analysisActive = investigation.analysis_status === 'queued' || investigation.analysis_status === 'processing';
  const canUpdate = can('update_investigations');
  const canReanalyze = canUpdate && Boolean(detail.artifact);
  const statusData = statusQuery.data;
  const pollIsActive = Boolean(reanalyzeJobId) && (!statusData || statusData.analysis_status === 'queued' || statusData.analysis_status === 'processing');
  const risk = detail.risk ?? {};
  const riskConfidence =
    typeof risk.confidence === 'number' ? risk.confidence : investigation.risk_confidence;
  const riskCap = typeof risk.score_cap === 'number' ? risk.score_cap : 100;

  return (
    <div>
      <nav aria-label="Breadcrumb" className="mb-3 flex flex-wrap items-center gap-1.5 text-xs text-fg-muted">
        <Link
          to="/investigations"
          className="inline-flex items-center gap-1 rounded-sm transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-canvas"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Investigations
        </Link>
        <ChevronRight className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
        <span className="font-mono text-fg-secondary">{investigation.investigation_number}</span>
      </nav>

      <header className="card mb-4 p-4 sm:p-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0 flex-1">
            <p className="text-2xs font-semibold uppercase tracking-label text-accent">Investigation workspace</p>
            <h1 className="mt-1 break-words text-lg font-semibold leading-snug tracking-tight text-fg sm:text-xl">
              {investigation.email_subject || '(no subject)'}
            </h1>
            <dl className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-fg-secondary">
              <div className="flex min-w-0 max-w-full items-baseline gap-1.5">
                <dt className="shrink-0 text-2xs font-semibold uppercase tracking-label text-fg-muted">From</dt>
                <dd className="break-all font-mono text-fg">{investigation.sender || '—'}</dd>
              </div>
              <div className="flex min-w-0 max-w-full items-baseline gap-1.5">
                <dt className="shrink-0 text-2xs font-semibold uppercase tracking-label text-fg-muted">To</dt>
                <dd className="break-all font-mono text-fg">{investigation.recipient || '—'}</dd>
              </div>
              <div className="flex items-baseline gap-1.5">
                <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Received</dt>
                <dd className="text-fg-secondary">{formatDate(investigation.created_at)}</dd>
              </div>
            </dl>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1.5">
              <span className="inline-flex items-center gap-1.5">
                <span className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Risk</span>
                <RiskScoreBadge score={investigation.risk_score} severity={investigation.severity} />
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Workflow</span>
                <StatusBadge value={investigation.status} />
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Analysis</span>
                <StatusBadge value={investigation.analysis_status} />
              </span>
              <Badge tone={investigation.priority === 'urgent' || investigation.priority === 'high' ? 'orange' : 'slate'}>
                Priority: {titleCase(investigation.priority)}
              </Badge>
              <span className="inline-flex items-center gap-1 text-2xs text-fg-muted">
                <AlertTriangle className="h-3 w-3" aria-hidden="true" /> score confidence {formatPercent(riskConfidence)}
              </span>
              <span className="inline-flex items-center gap-1 text-2xs text-fg-muted">
                <UserCheck className="h-3 w-3" aria-hidden="true" />
                {investigation.assigned_user ? `Assigned to ${investigation.assigned_user.username}` : 'Unassigned'}
              </span>
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <Button variant="outline" onClick={refresh} loading={detailQuery.isFetching && !analysisActive}>
              <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
            </Button>
            {canReanalyze ? (
              <Button
                variant="outline"
                onClick={() => reanalyzeMutation.mutate()}
                loading={reanalyzeMutation.isPending || pollIsActive || analysisActive}
                disabled={analysisActive || pollIsActive}
              >
                <RefreshCw className="h-4 w-4" aria-hidden="true" /> Re-analyze
              </Button>
            ) : null}
            {canUpdate ? (
              <Button onClick={() => setEditOpen((value) => !value)} variant={editOpen ? 'secondary' : 'primary'} aria-expanded={editOpen}>
                <Pencil className="h-4 w-4" aria-hidden="true" /> Update workflow
              </Button>
            ) : null}
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-line pt-3 text-2xs text-fg-muted">
          {investigation.campaign ? (
            <Link
              to={`/campaigns/${investigation.campaign.id}`}
              className="inline-flex items-center gap-1 rounded-full border border-campaign/30 bg-campaign/10 px-2 py-0.5 font-medium text-campaign transition-colors duration-fast hover:bg-campaign/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-campaign focus-visible:ring-offset-2 focus-visible:ring-offset-panel"
            >
              <Network className="h-3 w-3" aria-hidden="true" /> {investigation.campaign.campaign_number} · {investigation.campaign.campaign_name}
            </Link>
          ) : (
            <span>Not grouped into a campaign</span>
          )}
          {investigation.tags.length ? (
            <span className="inline-flex flex-wrap items-center gap-1.5">
              <span className="font-semibold uppercase tracking-label">Tags</span>
              {investigation.tags.map((tag) => (
                <Link
                  key={tag}
                  to={`/investigations?q=${encodeURIComponent(tag)}`}
                  className="rounded-full border border-line bg-panel-raised px-2 py-0.5 text-fg-secondary transition-colors duration-fast hover:border-accent/40 hover:text-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel"
                >
                  {tag}
                </Link>
              ))}
            </span>
          ) : null}
          <span className="ml-auto inline-flex items-center gap-1">
            <Clock className="h-3 w-3" aria-hidden="true" /> Created {formatDate(investigation.created_at)}
          </span>
        </div>

        <details className="group mt-3 border-t border-line pt-3 text-xs">
          <summary className="inline-flex cursor-pointer select-none items-center gap-1.5 rounded-sm font-medium text-fg-secondary transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel">
            Case details &amp; submission metadata
          </summary>
          <dl className="mt-3 grid gap-x-6 gap-y-3 sm:grid-cols-2 xl:grid-cols-4">
            <div className="min-w-0">
              <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Sender domain</dt>
              <dd className="mt-1 break-all font-mono text-2xs text-fg-secondary">{investigation.sender_domain || '—'}</dd>
            </div>
            <div className="min-w-0">
              <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Reply-To</dt>
              <dd className="mt-1 break-all font-mono text-2xs text-fg-secondary">{investigation.reply_to || '—'}</dd>
            </div>
            <div className="min-w-0">
              <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Artifact</dt>
              <dd className="mt-1 break-all text-2xs text-fg-secondary">
                {detail.artifact
                  ? `${detail.artifact.original_filename} · ${formatBytes(detail.artifact.file_size)}`
                  : 'No stored email artifact'}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Submitted by</dt>
              <dd className="mt-1 text-2xs text-fg-secondary">{investigation.submitted_by?.username ?? '—'}</dd>
            </div>
            {investigation.closure_reason ? (
              <div className="min-w-0 sm:col-span-2 xl:col-span-4">
                <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Closure reason</dt>
                <dd className="mt-1 text-xs leading-relaxed text-fg-secondary">{investigation.closure_reason}</dd>
              </div>
            ) : null}
          </dl>
        </details>

        {detail.artifact?.parser_warnings?.length ? (
          <Notice tone="amber" className="mt-3 flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>
              <strong>Parser warnings:</strong> {detail.artifact.parser_warnings.slice(0, 4).join(' · ')}
              {detail.artifact.parser_warnings.length > 4 ? ` (+${detail.artifact.parser_warnings.length - 4} more)` : ''}
            </span>
          </Notice>
        ) : null}
      </header>

      <InvestigationContextStrip
        investigation={investigation}
        findings={detail.findings ?? []}
        riskConfidence={riskConfidence}
        riskCap={riskCap}
        capApplied={Boolean(risk.cap_applied)}
        overview={overviewQuery.data}
        overviewLoading={overviewQuery.isLoading}
        overviewError={overviewQuery.isError}
      />

      {reanalyzeMutation.isError ? (
        <ErrorAlert className="mb-4" title="Re-analysis failed" message={errorMessage(reanalyzeMutation.error)} />
      ) : null}
      {pollIsActive || analysisActive ? (
        <Notice tone="sky" className="mb-4 flex items-start gap-2" >
          <Loader2 className="mt-0.5 h-4 w-4 shrink-0 text-accent motion-safe:animate-spin" aria-hidden="true" />
          <span role="status">
            Analysis is {humanize(statusData?.analysis_status ?? investigation.analysis_status)}. Findings and tabs will refresh automatically
            when the worker finishes.
          </span>
        </Notice>
      ) : null}
      {investigation.analysis_error ? (
        <Notice tone="rose" className="mb-4 flex items-start gap-2">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-critical" aria-hidden="true" />
          <span role="alert">
            <strong>Analysis error:</strong> {investigation.analysis_error}
          </span>
        </Notice>
      ) : null}

      {editOpen && canUpdate ? (
        <WorkflowPanel
          investigation={investigation}
          routeInvestigationId={investigationId}
          onClose={() => setEditOpen(false)}
          canDelete={can('delete_data')}
          onDelete={() => {
            setEditOpen(false);
            setDeleteOpen(true);
          }}
        />
      ) : null}

      {!canUpdate ? (
        <Notice tone="slate" className="mb-4">
          You have read-only access to investigations. Analysts and administrators can update status, priority, assignment, tags, notes and reports.
        </Notice>
      ) : null}

      <div className="mb-4 rounded-card border border-line bg-panel p-1 shadow-panel">
        <nav
          ref={tabNavRef}
          aria-label="Investigation tabs"
          onKeyDown={handleTabKeyDown}
          className="flex gap-1 overflow-x-auto overscroll-x-contain"
        >
          {TABS.map((tab) => (
            <NavLink
              key={tab.path || 'overview'}
              to={tab.path ? `/investigations/${investigationId}/${tab.path}` : `/investigations/${investigationId}`}
              end={tab.path === ''}
              data-investigation-tab={tab.path || 'overview'}
              className={({ isActive }) =>
                cn(
                  'inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-control px-2.5 py-2 text-xs font-medium transition-colors duration-fast focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel',
                  isActive
                    ? 'bg-accent/10 text-accent ring-1 ring-inset ring-accent/25'
                    : 'text-fg-secondary hover:bg-panel-hover hover:text-fg',
                )
              }
            >
              {tab.icon}
              {tab.label}
            </NavLink>
          ))}
        </nav>
      </div>

      <Outlet />

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title="Delete this investigation?"
        description={
          <>
            <p>
              This permanently removes <strong>{investigation.investigation_number}</strong>, its findings, stored email copy, attachments metadata,
              notes, reports and campaign membership. Audit history is kept, with the investigation link detached.
            </p>
            <p className="mt-2 font-medium text-critical">This action cannot be undone.</p>
          </>
        }
        confirmLabel="Delete investigation"
        destructive
        loading={deleteMutation.isPending}
        onConfirm={() => deleteMutation.mutate()}
      />
      {deleteMutation.isError ? <ErrorAlert className="mt-3" title="Delete failed" message={errorMessage(deleteMutation.error)} /> : null}
      {detail.latest_job?.status === 'failed' && detail.latest_job.error ? (
        <p className="mt-3 text-2xs text-fg-muted">Latest job error: {detail.latest_job.error}</p>
      ) : null}

      <div className="mt-6 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3 text-2xs text-fg-muted">
        <span className="inline-flex items-center gap-1">
          <Clock className="h-3 w-3" aria-hidden="true" /> Created {formatDate(investigation.created_at)}
        </span>
        <button
          type="button"
          className="inline-flex items-center gap-1 rounded-sm transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-canvas"
          onClick={refresh}
        >
          <CheckCircle2 className="h-3 w-3" aria-hidden="true" /> Data loaded from live API · Refresh workspace
        </button>
      </div>
    </div>
  );
}
