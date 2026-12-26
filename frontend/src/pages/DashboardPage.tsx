import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ListChecks,
  MailCheck,
  RefreshCw,
  ShieldAlert,
  Siren,
  Upload,
} from 'lucide-react';
import { api, withQuery } from '../lib/api';
import { useAuth } from '../lib/auth-context';
import { formatDate, formatPercent, humanize, normalizeSeverity, titleCase } from '../lib/format';
import { cn } from '../lib/cn';
import type { DashboardData, InvestigationSummary, Paginated } from '../types';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorAlert,
  InfoTooltip,
  LoadingState,
  Notice,
  PageHeader,
  Select,
} from '../components/ui';
import {
  MiniBar,
  RiskScoreBadge,
  SeverityBadge,
  StatCard,
  StatusBadge,
} from '../components/shared';
import { severityDotClass } from '../lib/severity';

const ATTENTION_LIMIT = 5;
const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1 };

interface PriorityEntry {
  investigation: InvestigationSummary;
  rank: number;
}

interface ChartTooltipEntry {
  name?: string;
  value?: number | string;
  color?: string;
}

function ChartTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: ChartTooltipEntry[];
  label?: string | number;
}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-control border border-line bg-overlay px-3 py-2 text-xs text-fg shadow-overlay">
      <p className="mb-1 font-semibold text-fg">{label}</p>
      {payload.map((entry, index) => (
        <p key={index} className="flex items-center gap-2 text-fg-secondary">
          <span
            className="h-2 w-2 shrink-0 rounded-full"
            style={{ backgroundColor: entry.color ?? 'rgb(var(--pl-accent))' }}
            aria-hidden="true"
          />
          {entry.name}: <span className="font-semibold tabular-nums text-fg">{entry.value}</span>
        </p>
      ))}
    </div>
  );
}

function MiniMetric({
  label,
  value,
  hint,
  tooltip,
}: {
  label: string;
  value: number;
  hint?: string;
  tooltip?: string;
}) {
  return (
    <div className="flex items-center justify-between gap-3 bg-panel px-3.5 py-3">
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <p className="truncate text-xs font-medium text-fg-secondary">{label}</p>
          {tooltip ? <InfoTooltip content={tooltip} /> : null}
        </div>
        {hint ? <p className="mt-0.5 text-2xs leading-relaxed text-fg-muted">{hint}</p> : null}
      </div>
      <span className="shrink-0 text-base font-semibold tabular-nums text-fg">{value}</span>
    </div>
  );
}

function bandBarClass(min: number): string {
  if (min >= 80) return 'bg-critical';
  if (min >= 60) return 'bg-high';
  if (min >= 40) return 'bg-medium';
  if (min >= 20) return 'bg-low';
  return 'bg-info';
}

function priorityLink(severity: 'critical' | 'high'): string {
  return `/investigations?severity=${severity}&sort=risk_score&order=desc`;
}

export function DashboardPage() {
  const { can } = useAuth();
  const [days, setDays] = useState(14);
  const query = useQuery({
    queryKey: ['dashboard', days],
    queryFn: ({ signal }) => api.get<DashboardData>(`/dashboard?days=${days}`, signal),
    refetchInterval: 60_000,
  });

  // `/dashboard.recent_investigations` is only the eight newest records, so the
  // attention queue is built from the existing investigation filters instead.
  const criticalQuery = useQuery({
    queryKey: ['investigations', 'attention', 'critical'],
    queryFn: ({ signal }) =>
      api.get<Paginated<InvestigationSummary>>(
        withQuery('/investigations', {
          severity: 'critical',
          sort: 'risk_score',
          order: 'desc',
          page_size: ATTENTION_LIMIT,
        }),
        signal,
      ),
    refetchInterval: 60_000,
  });
  const highQuery = useQuery({
    queryKey: ['investigations', 'attention', 'high'],
    queryFn: ({ signal }) =>
      api.get<Paginated<InvestigationSummary>>(
        withQuery('/investigations', {
          severity: 'high',
          sort: 'risk_score',
          order: 'desc',
          page_size: ATTENTION_LIMIT,
        }),
        signal,
      ),
    refetchInterval: 60_000,
  });

  const data = query.data;
  const severityData = useMemo(
    () =>
      (data?.severity_distribution ?? [])
        .map((row) => ({ ...row, severity: normalizeSeverity(row.severity) }))
        .filter((row) => row.count > 0),
    [data],
  );
  const workloadData = useMemo(
    () => (data?.status_distribution ?? []).filter((row) => row.count > 0),
    [data],
  );
  const severityTotal = severityData.reduce((total, row) => total + row.count, 0);

  const priorityEntries = useMemo<PriorityEntry[]>(() => {
    const entries: PriorityEntry[] = [
      ...(criticalQuery.data?.items ?? []).map((investigation) => ({
        investigation,
        rank: SEVERITY_RANK[investigation.severity] ?? 0,
      })),
      ...(highQuery.data?.items ?? []).map((investigation) => ({
        investigation,
        rank: SEVERITY_RANK[investigation.severity] ?? 1,
      })),
    ];
    return entries
      .sort((left, right) => {
        if (left.rank !== right.rank) return left.rank - right.rank;
        const scoreDelta = right.investigation.risk_score - left.investigation.risk_score;
        if (scoreDelta !== 0) return scoreDelta;
        return Date.parse(right.investigation.created_at ?? '') - Date.parse(left.investigation.created_at ?? '');
      })
      .slice(0, ATTENTION_LIMIT);
  }, [criticalQuery.data, highQuery.data]);

  const trends = data?.trends ?? [];
  const trendTotal = trends.reduce((total, row) => total + row.total, 0);
  const trendActiveDays = trends.filter((row) => row.total > 0).length;
  const maxCategory = Math.max(1, ...(data?.threat_categories ?? []).map((row) => row.count));
  const maxDomain = Math.max(1, ...(data?.top_sender_domains ?? []).map((row) => row.count));
  const maxBand = Math.max(1, ...(data?.risk_bands ?? []).map((row) => row.count));

  const isOnboarding = Boolean(data) && data!.stats.total_investigations === 0;
  const attentionLoading = criticalQuery.isLoading || highQuery.isLoading;
  const attentionError = criticalQuery.error ?? highQuery.error;
  const criticalTotal = criticalQuery.data?.total ?? 0;
  const highTotal = highQuery.data?.total ?? 0;
  const priorityCount = criticalTotal + highTotal;
  const canUpload = can('upload_email');
  const jobAttention = Boolean(data && (data.stats.pending_jobs > 0 || data.stats.failed_jobs > 0));

  function refreshAll() {
    void query.refetch();
    void criticalQuery.refetch();
    void highQuery.refetch();
  }

  return (
    <div>
      <PageHeader
        eyebrow="Security overview"
        title="Threat posture at a glance"
        description="Every number on this page is computed from stored PhishLab analysis records. Use the definitions on each metric to understand exactly what is counted."
        actions={
          <>
            <Select
              aria-label="Trend window"
              value={days}
              onChange={(event) => setDays(Number(event.target.value))}
              className="w-36"
            >
              <option value={7}>Last 7 days</option>
              <option value={14}>Last 14 days</option>
              <option value={30}>Last 30 days</option>
              <option value={60}>Last 60 days</option>
            </Select>
            <Button
              variant="outline"
              onClick={refreshAll}
              loading={query.isFetching && !query.isLoading}
            >
              <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
            </Button>
          </>
        }
      />

      {query.isLoading ? <LoadingState label="Loading dashboard metrics…" /> : null}
      {query.isError ? (
        <ErrorAlert message={(query.error as Error).message} onRetry={() => void query.refetch()} />
      ) : null}

      {data ? (
        <div className="space-y-5">
          {jobAttention ? (
            <div
              role="status"
              aria-label="Analysis job attention"
              className="flex flex-wrap items-center gap-x-4 gap-y-1.5 rounded-control border border-medium/30 bg-medium/10 px-3.5 py-2.5 text-xs text-fg"
            >
              <span className="inline-flex items-center gap-1.5 font-semibold text-medium">
                <Activity className="h-3.5 w-3.5" aria-hidden="true" /> Analysis jobs:
              </span>
              <span className="text-fg-secondary">{data.stats.pending_jobs} queued or processing</span>
              <span className="text-fg-secondary">{data.stats.failed_jobs} failed</span>
              {canUpload ? (
                <Link to="/analysis" className="link font-semibold">
                  Open Email Analysis
                </Link>
              ) : (
                <span className="text-fg-muted">Ask an analyst or administrator to review the queue.</span>
              )}
            </div>
          ) : null}

          {isOnboarding ? (
            <Card className="p-5 sm:p-6">
              <EmptyState
                title="No investigations yet"
                description={
                  canUpload
                    ? 'Upload an .eml message from Email Analysis to parse its headers, URLs, attachments and content patterns, then score the risk.'
                    : 'Ask an analyst or administrator to upload an email. Once analyzed, severity, trend and workload metrics appear here.'
                }
                action={
                  canUpload ? (
                    <Link
                      to="/analysis"
                      className="inline-flex h-9 items-center gap-2 rounded-control bg-accent px-3.5 text-sm font-medium text-accent-fg transition-colors duration-fast hover:bg-accent-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel"
                    >
                      <Upload className="h-4 w-4" aria-hidden="true" /> Analyze an email
                    </Link>
                  ) : undefined
                }
              />
            </Card>
          ) : (
            <>
              <section
                aria-label="Needs attention"
                className="rounded-panel border border-line bg-panel p-4 shadow-panel sm:p-5"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="flex items-center gap-2 text-sm font-semibold text-fg">
                      <ShieldAlert className="h-4 w-4 text-critical" aria-hidden="true" />
                      Needs attention
                    </h2>
                    <p className="mt-0.5 text-xs text-fg-muted">
                      Open critical and high-risk investigations, ordered by severity then risk score.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      to={priorityLink('critical')}
                      className="inline-flex items-center gap-1.5 rounded-full border border-critical/35 bg-critical/10 px-2.5 py-1 text-xs font-semibold text-critical transition-colors duration-fast hover:bg-critical/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                    >
                      {criticalTotal} critical
                    </Link>
                    <Link
                      to={priorityLink('high')}
                      className="inline-flex items-center gap-1.5 rounded-full border border-high/35 bg-high/10 px-2.5 py-1 text-xs font-semibold text-high transition-colors duration-fast hover:bg-high/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                    >
                      {highTotal} high
                    </Link>
                  </div>
                </div>

                <div className="mt-4">
                  {attentionError ? (
                    <ErrorAlert
                      title="Priority investigations unavailable"
                      message={(attentionError as Error).message}
                      onRetry={() => {
                        void criticalQuery.refetch();
                        void highQuery.refetch();
                      }}
                    />
                  ) : attentionLoading ? (
                    <LoadingState label="Loading priority investigations…" />
                  ) : priorityEntries.length === 0 ? (
                    <EmptyState
                      title="No critical or high-risk investigations"
                      description="Nothing in the queue currently sits in the critical or high risk bands. Lower-severity items remain available in the investigation queue."
                      action={
                        <Link
                          to="/investigations"
                          className="link inline-flex items-center gap-1 text-xs"
                        >
                          Browse investigation queue
                        </Link>
                      }
                    />
                  ) : (
                    <ul className="divide-y divide-line overflow-hidden rounded-control border border-line bg-inset">
                      {priorityEntries.map(({ investigation }) => {
                        const isCritical = investigation.severity === 'critical';
                        return (
                          <li
                            key={investigation.id}
                            className={cn(
                              'border-l-2 bg-panel px-3.5 py-3 transition-colors duration-fast hover:bg-panel-hover sm:px-4',
                              isCritical ? 'border-l-critical' : 'border-l-high',
                            )}
                          >
                            <div className="flex flex-col gap-2 lg:flex-row lg:items-start lg:justify-between">
                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                                  <Link
                                    to={`/investigations/${investigation.id}`}
                                    className="link font-mono text-xs font-semibold"
                                  >
                                    {investigation.investigation_number}
                                  </Link>
                                  <span className="text-2xs text-fg-muted">
                                    {formatDate(investigation.created_at, false)}
                                  </span>
                                </div>
                                <Link
                                  to={`/investigations/${investigation.id}`}
                                  className="mt-1 block truncate text-sm font-semibold text-fg hover:text-accent focus-visible:outline-none focus-visible:underline"
                                  title={investigation.email_subject}
                                >
                                  {investigation.email_subject || '(no subject)'}
                                </Link>
                                <p
                                  className="mt-0.5 truncate font-mono text-xs text-fg-secondary"
                                  title={investigation.sender}
                                >
                                  {investigation.sender || '—'}
                                </p>
                              </div>
                              <div className="flex shrink-0 flex-wrap items-center gap-2">
                                <RiskScoreBadge
                                  score={investigation.risk_score}
                                  severity={investigation.severity}
                                />
                                <StatusBadge value={investigation.status} />
                              </div>
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                  {!attentionError && !attentionLoading && priorityEntries.length > 0 ? (
                    <p className="mt-2.5 text-2xs text-fg-muted">
                      Showing {priorityEntries.length} of {priorityCount} critical or high-risk investigations.
                    </p>
                  ) : null}
                </div>
              </section>

              <section aria-label="Posture metrics">
                <div className="mb-3">
                  <h2 className="text-sm font-semibold text-fg">Posture metrics</h2>
                  <p className="mt-0.5 text-xs text-fg-muted">
                    Primary indicators first; secondary counts sit below in compact form.
                  </p>
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
                  <StatCard
                    label="Emails analyzed"
                    value={data.stats.total_emails_analyzed}
                    icon={<MailCheck className="h-4 w-4" aria-hidden="true" />}
                    tone="sky"
                    hint={`${data.stats.total_investigations} total investigations`}
                    tooltip={data.definitions.total_emails_analyzed}
                  />
                  <StatCard
                    label="Critical threats"
                    value={data.stats.critical_threats}
                    icon={<Siren className="h-4 w-4" aria-hidden="true" />}
                    tone="rose"
                    hint="Score 80–100 · immediate triage"
                    tooltip={data.definitions.critical_threats}
                  />
                  <StatCard
                    label="High-risk emails"
                    value={data.stats.high_risk_emails}
                    icon={<AlertTriangle className="h-4 w-4" aria-hidden="true" />}
                    tone="orange"
                    hint="Score 60 and above"
                    tooltip={data.definitions.high_risk_emails}
                  />
                  <StatCard
                    label="Open investigations"
                    value={data.stats.open_investigations}
                    icon={<ListChecks className="h-4 w-4" aria-hidden="true" />}
                    tone="indigo"
                    hint={`${data.stats.resolved_investigations} resolved or closed`}
                  />
                </div>

                <div className="mt-3 overflow-hidden rounded-card border border-line bg-panel shadow-panel">
                  <div className="flex items-center justify-between gap-2 border-b border-line px-4 py-2.5">
                    <h3 className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                      Secondary indicators
                    </h3>
                    <span className="text-2xs text-fg-muted">Analysis coverage &amp; queue</span>
                  </div>
                  <div className="grid grid-cols-1 gap-px bg-line sm:grid-cols-2 xl:grid-cols-4">
                    <MiniMetric
                      label="Suspicious URLs"
                      value={data.stats.suspicious_urls}
                      hint="Distinct indicators, medium+ risk"
                      tooltip={data.definitions.suspicious_urls}
                    />
                    <MiniMetric
                      label="Suspicious domains"
                      value={data.stats.suspicious_domains}
                      hint="Distinct indicators, medium+ risk"
                      tooltip={data.definitions.suspicious_domains}
                    />
                    <MiniMetric
                      label="Flagged attachments"
                      value={data.stats.flagged_attachments}
                      hint="Medium risk or higher, never executed"
                      tooltip={data.definitions.flagged_attachments}
                    />
                    <MiniMetric
                      label="Potential campaigns"
                      value={data.stats.potential_campaigns}
                      hint={`${data.stats.confirmed_campaigns} confirmed`}
                      tooltip={data.definitions.potential_campaigns}
                    />
                    <MiniMetric
                      label="Resolved investigations"
                      value={data.stats.resolved_investigations}
                      hint="Resolved, false positive or closed"
                    />
                    <MiniMetric
                      label="Total indicators"
                      value={data.stats.total_indicators}
                      hint="Deduplicated URLs, domains, IPs, hashes, senders"
                    />
                    <MiniMetric
                      label="Pending analysis jobs"
                      value={data.stats.pending_jobs}
                      hint="Queued or processing"
                    />
                    <MiniMetric
                      label="Failed analysis jobs"
                      value={data.stats.failed_jobs}
                      hint="Re-analyze from the investigation"
                    />
                  </div>
                </div>
              </section>

              <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
                <Card role="region" aria-label="Investigation volume & risk trend" className="min-w-0 xl:col-span-2">
                  <CardHeader>
                    <CardTitle>Investigation volume &amp; risk trend</CardTitle>
                    <p className="mt-0.5 text-xs text-fg-muted">
                      Daily uploads over the last {data.trend_days} days, with high-risk (score ≥ 60) and
                      critical (score ≥ 80) overlays.
                    </p>
                  </CardHeader>
                  <CardContent>
                    {trendTotal === 0 ? (
                      <EmptyState
                        title="No uploads in this window"
                        description="No emails were submitted during the selected trend window. Choose a longer window or upload an email to populate the trend."
                      />
                    ) : (
                      <>
                        {trendActiveDays === 1 ? (
                          <Notice tone="amber" className="mb-3">
                            Only 1 day has uploads in this window, so the chart cannot show a meaningful trend yet.
                          </Notice>
                        ) : null}
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-2xs text-fg-secondary">
                          <span className="inline-flex items-center gap-1.5">
                            <span className="h-2 w-2 rounded-full bg-accent" aria-hidden="true" />
                            Total uploads
                          </span>
                          <span className="inline-flex items-center gap-1.5">
                            <span className="h-2 w-2 rounded-full bg-high" aria-hidden="true" />
                            High risk (score ≥ 60)
                          </span>
                          <span className="inline-flex items-center gap-1.5">
                            <span className="h-2 w-2 rounded-full bg-critical" aria-hidden="true" />
                            Critical severity
                          </span>
                        </div>
                        <div
                          role="img"
                          aria-label={`Daily uploads and risk counts for the last ${data.trend_days} days`}
                          className="mt-3 h-64 w-full"
                        >
                          <ResponsiveContainer width="100%" height="100%">
                            <AreaChart data={trends} margin={{ top: 5, right: 10, left: -18, bottom: 0 }}>
                              <CartesianGrid
                                strokeDasharray="3 3"
                                stroke="rgb(var(--pl-border))"
                                vertical={false}
                              />
                              <XAxis
                                dataKey="date"
                                tick={{ fontSize: 11, fill: 'rgb(var(--pl-fg-muted))' }}
                                tickFormatter={(value: string) => value.slice(5)}
                                tickLine={false}
                                axisLine={false}
                                minTickGap={16}
                              />
                              <YAxis
                                allowDecimals={false}
                                tick={{ fontSize: 11, fill: 'rgb(var(--pl-fg-muted))' }}
                                tickLine={false}
                                axisLine={false}
                                width={40}
                              />
                              <Tooltip content={<ChartTooltip />} />
                              <Area
                                type="monotone"
                                dataKey="total"
                                name="Total uploads"
                                stroke="rgb(var(--pl-accent))"
                                strokeWidth={2}
                                fill="rgb(var(--pl-accent))"
                                fillOpacity={0.12}
                              />
                              <Area
                                type="monotone"
                                dataKey="high_risk"
                                name="High risk"
                                stroke="rgb(var(--pl-high))"
                                strokeWidth={2}
                                fill="rgb(var(--pl-high))"
                                fillOpacity={0.1}
                              />
                              <Area
                                type="monotone"
                                dataKey="critical"
                                name="Critical"
                                stroke="rgb(var(--pl-critical))"
                                strokeWidth={2}
                                fill="rgb(var(--pl-critical))"
                                fillOpacity={0.08}
                              />
                            </AreaChart>
                          </ResponsiveContainer>
                        </div>
                        <details className="mt-3 rounded-control border border-line bg-inset">
                          <summary className="cursor-pointer select-none px-3 py-2 text-xs font-medium text-fg-secondary transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent">
                            View daily data table
                          </summary>
                          <div className="table-wrap border-t border-line">
                            <table className="data-table">
                              <thead>
                                <tr>
                                  <th>Date</th>
                                  <th className="text-right">Uploads</th>
                                  <th className="text-right">High risk</th>
                                  <th className="text-right">Critical</th>
                                </tr>
                              </thead>
                              <tbody>
                                {trends.map((row) => (
                                  <tr key={row.date}>
                                    <td className="font-mono text-xs">{row.date}</td>
                                    <td className="text-right tabular-nums">{row.total}</td>
                                    <td className="text-right tabular-nums">{row.high_risk}</td>
                                    <td className="text-right tabular-nums">{row.critical}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </details>
                      </>
                    )}
                  </CardContent>
                </Card>

                <div className="min-w-0 space-y-4">
                <Card role="region" aria-label="Severity distribution">
                  <CardHeader>
                    <CardTitle>Severity distribution</CardTitle>
                    <p className="mt-0.5 text-xs text-fg-muted">Investigations by risk band.</p>
                  </CardHeader>
                  <CardContent>
                    {severityData.length ? (
                      <ul className="space-y-3">
                        {severityData.map((entry) => {
                          const share = severityTotal > 0 ? Math.round((entry.count / severityTotal) * 100) : 0;
                          return (
                            <li key={entry.severity}>
                              <div className="flex items-center justify-between gap-2 text-xs">
                                <span className="inline-flex items-center gap-1.5 text-fg-secondary">
                                  <span
                                    className={cn('h-2 w-2 rounded-full', severityDotClass(entry.severity))}
                                    aria-hidden="true"
                                  />
                                  {titleCase(entry.severity)}
                                </span>
                                <span className="tabular-nums text-fg-muted">
                                  <span className="font-semibold text-fg">{entry.count}</span> · {share}%
                                </span>
                              </div>
                              <div className="mt-1.5">
                                <MiniBar
                                  value={entry.count}
                                  max={Math.max(1, ...severityData.map((row) => row.count))}
                                  colorClass={severityDotClass(entry.severity)}
                                />
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    ) : (
                      <p className="py-10 text-center text-xs text-fg-muted">No investigations recorded yet.</p>
                    )}
                  </CardContent>
                </Card>

                <Card role="region" aria-label="Workload by status">
                  <CardHeader>
                    <CardTitle>Workload by status</CardTitle>
                    <p className="mt-0.5 text-xs text-fg-muted">Open and closed investigations by workflow state.</p>
                  </CardHeader>
                  <CardContent>
                    {workloadData.length ? (
                      <ul className="space-y-3">
                        {workloadData.map((entry) => (
                          <li
                            key={entry.status}
                            className="grid grid-cols-[minmax(0,7.5rem)_1fr_2.25rem] items-center gap-2"
                          >
                            <StatusBadge value={entry.status} className="justify-self-start" />
                            <MiniBar
                              value={entry.count}
                              max={Math.max(1, ...workloadData.map((row) => row.count))}
                              colorClass={entry.status === 'resolved' ? 'bg-success' : 'bg-accent'}
                            />
                            <span className="text-right text-xs font-semibold tabular-nums text-fg">
                              {entry.count}
                            </span>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="py-8 text-center text-xs text-fg-muted">No workflow states recorded yet.</p>
                    )}
                  </CardContent>
                </Card>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-3">
                <Card role="region" aria-label="Risk score bands">
                  <CardHeader>
                    <CardTitle>Risk score bands</CardTitle>
                    <p className="mt-0.5 text-xs text-fg-muted">Completed analyses grouped by final score.</p>
                  </CardHeader>
                  <CardContent>
                    <ul className="space-y-3">
                      {data.risk_bands.map((band) => (
                        <li key={band.band} className="grid grid-cols-[minmax(0,1fr)_3rem] items-center gap-x-3 gap-y-1">
                          <span className="truncate text-xs text-fg-secondary" title={band.band}>
                            {band.band}
                          </span>
                          <span className="text-right text-xs font-semibold tabular-nums text-fg">
                            {band.count}
                          </span>
                          <div className="col-span-2">
                            <MiniBar value={band.count} max={maxBand} colorClass={bandBarClass(band.min)} />
                          </div>
                        </li>
                      ))}
                    </ul>
                  </CardContent>
                </Card>

                <Card role="region" aria-label="Threat categories">
                  <CardHeader>
                    <CardTitle>Threat categories</CardTitle>
                    <p className="mt-0.5 text-xs text-fg-muted">
                      Distinct investigations with at least one finding in each category group.
                    </p>
                  </CardHeader>
                  <CardContent>
                    {data.threat_categories.length ? (
                      <div className="space-y-2.5">
                        {data.threat_categories.slice(0, 8).map((row) => (
                          <div
                            key={row.category}
                            className="grid grid-cols-[minmax(0,9rem)_1fr_2rem] items-center gap-2 text-xs"
                          >
                            <span className="truncate text-fg-secondary" title={humanize(row.category)}>
                              {humanize(row.category)}
                            </span>
                            <MiniBar value={row.count} max={maxCategory} colorClass="bg-campaign" />
                            <span className="text-right font-semibold tabular-nums text-fg">{row.count}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="py-10 text-center text-xs text-fg-muted">No categorized findings yet.</p>
                    )}
                  </CardContent>
                </Card>

                <Card
                  role="region"
                  aria-label="Top sender domains"
                  className="min-w-0 lg:col-span-2 xl:col-span-1"
                >
                  <CardHeader>
                    <CardTitle>Top sender domains</CardTitle>
                    <p className="mt-0.5 text-xs text-fg-muted">
                      Most frequent envelope From domains with mean risk score.
                    </p>
                  </CardHeader>
                  <CardContent>
                    {data.top_sender_domains.length ? (
                      <div className="space-y-2.5">
                        {data.top_sender_domains.map((row) => (
                          <div
                            key={row.domain}
                            className="grid grid-cols-[minmax(0,1fr)_4.5rem_2.75rem] items-center gap-2 text-xs"
                          >
                            <Link
                              to={`/investigations?q=${encodeURIComponent(row.domain)}`}
                              className="link truncate font-mono text-2xs"
                              title={row.domain}
                            >
                              {row.domain}
                            </Link>
                            <div className="flex items-center gap-1.5">
                              <MiniBar value={row.count} max={maxDomain} colorClass="bg-accent" />
                              <span className="w-4 text-right tabular-nums text-fg-secondary">{row.count}</span>
                            </div>
                            <span
                              className="text-right text-2xs tabular-nums text-fg-muted"
                              title="Average risk score"
                            >
                              avg {Math.round(row.avg_risk_score)}
                            </span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="py-10 text-center text-xs text-fg-muted">No sender domains yet.</p>
                    )}
                  </CardContent>
                </Card>
              </div>

              <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
                <Card role="region" aria-label="Recent investigations" className="min-w-0 xl:col-span-2">
                  <CardHeader className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <CardTitle>Recent investigations</CardTitle>
                      <p className="mt-0.5 text-xs text-fg-muted">
                        Latest uploaded emails. Attention items above are ranked separately by risk.
                      </p>
                    </div>
                    <Link to="/investigations" className="link text-xs">
                      View all
                    </Link>
                  </CardHeader>
                  <div className="table-wrap">
                    {data.recent_investigations.length ? (
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Investigation</th>
                            <th>Sender</th>
                            <th>Risk</th>
                            <th>Status</th>
                            <th>Analysis</th>
                            <th>Received</th>
                          </tr>
                        </thead>
                        <tbody>
                          {data.recent_investigations.map((inv) => (
                            <tr key={inv.id}>
                              <td>
                                <Link to={`/investigations/${inv.id}`} className="link text-xs font-semibold">
                                  {inv.investigation_number}
                                </Link>
                                <p
                                  className="mt-0.5 max-w-[18rem] truncate text-xs text-fg-secondary"
                                  title={inv.email_subject}
                                >
                                  {inv.email_subject || '(no subject)'}
                                </p>
                              </td>
                              <td
                                className="max-w-[14rem] truncate font-mono text-2xs"
                                title={inv.sender}
                              >
                                {inv.sender || '—'}
                              </td>
                              <td>
                                <RiskScoreBadge score={inv.risk_score} severity={inv.severity} />
                              </td>
                              <td>
                                <StatusBadge value={inv.status} />
                              </td>
                              <td>
                                <StatusBadge value={inv.analysis_status} />
                              </td>
                              <td className="whitespace-nowrap text-2xs text-fg-muted">
                                {formatDate(inv.created_at, false)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    ) : (
                      <p className="px-4 py-10 text-center text-xs text-fg-muted">
                        No emails analyzed yet. Upload a sample email to get started.
                      </p>
                    )}
                  </div>
                </Card>

                <div className="min-w-0 space-y-4">
                  <Card role="region" aria-label="Recent campaigns">
                    <CardHeader className="flex items-center justify-between gap-2">
                      <CardTitle>Recent campaigns</CardTitle>
                      <Link to="/campaigns" className="link text-xs">
                        View all
                      </Link>
                    </CardHeader>
                    <CardContent className="space-y-2.5">
                      {data.recent_campaigns.length ? (
                        data.recent_campaigns.map((campaign) => (
                          <Link
                            key={campaign.id}
                            to={`/campaigns/${campaign.id}`}
                            className="block rounded-control border border-line p-2.5 transition-colors duration-fast hover:border-control-hover hover:bg-panel-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <p className="truncate text-xs font-semibold text-fg">{campaign.campaign_name}</p>
                              <StatusBadge value={campaign.status} />
                            </div>
                            <p className="mt-1 text-2xs text-fg-muted">
                              {campaign.campaign_number} · {campaign.member_count} member
                              {campaign.member_count === 1 ? '' : 's'} · confidence{' '}
                              {formatPercent(campaign.confidence)}
                            </p>
                          </Link>
                        ))
                      ) : (
                        <p className="py-4 text-center text-xs text-fg-muted">
                          No campaign clusters have been correlated yet.
                        </p>
                      )}
                    </CardContent>
                  </Card>

                  <Card role="region" aria-label="Top risky indicators">
                    <CardHeader className="flex items-center justify-between gap-2">
                      <CardTitle>Top risky indicators</CardTitle>
                      <Link to="/iocs" className="link text-xs">
                        Explore IOCs
                      </Link>
                    </CardHeader>
                    <CardContent className="space-y-2">
                      {data.top_indicators.length ? (
                        data.top_indicators.map((indicator) => (
                          <div
                            key={indicator.id}
                            className="flex items-start justify-between gap-2 rounded-control border border-line bg-inset px-2.5 py-2"
                          >
                            <div className="min-w-0">
                              <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                                {humanize(indicator.indicator_type)}
                              </p>
                              <p
                                className="truncate font-mono text-2xs text-fg-secondary"
                                title={indicator.indicator_value}
                              >
                                {indicator.indicator_value}
                              </p>
                            </div>
                            <SeverityBadge severity={indicator.risk_level} />
                          </div>
                        ))
                      ) : (
                        <p className="py-4 text-center text-xs text-fg-muted">No indicators extracted yet.</p>
                      )}
                    </CardContent>
                  </Card>
                </div>
              </div>

              <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-2xs text-fg-muted">
                <span className="inline-flex items-center gap-1">
                  <AlertOctagon className="h-3 w-3" aria-hidden="true" /> Generated{' '}
                  {formatDate(data.generated_at)}
                </span>
                <span>Risk bands: 0–19 informational · 20–39 low · 40–59 medium · 60–79 high · 80–100 critical</span>
              </p>
            </>
          )}
        </div>
      ) : null}
    </div>
  );
}
