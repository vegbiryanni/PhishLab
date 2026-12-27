import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import {
  ArrowUpRight,
  FileText,
  FolderKanban,
  Layers,
  ShieldAlert,
  ShieldCheck,
  StickyNote,
} from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatDate, formatPercent, humanize, titleCase } from '../../lib/format';
import type { AuthProtocolView, Finding, InvestigationOverview } from '../../types';
import { Card, CardContent, CardHeader, CardTitle, EmptyState, ErrorAlert, LoadingState, Notice } from '../../components/ui';
import { FindingsPanel, RiskSummary, SeverityBadge, StatusBadge, UnverifiedHeaderNotice } from '../../components/shared';
import { SummaryGrid } from '../../components/SummaryGrid';
import {
  AuthClaimBadge,
  AuthVerificationBadge,
  FindingRefChips,
  Panel,
  PanelHeader,
  StatStrip,
  Stat,
  countOrDash,
  findingEvidenceRefs,
  rankFindings,
  relatedTabForFinding,
  summarizeIndicators,
} from './investigation-ui';

const MODULE_LABELS: Array<{ key: string; label: string; note: string; tab?: string }> = [
  { key: 'headers', label: 'Headers', note: 'Envelope fields, received chain and header anomalies.', tab: 'email' },
  { key: 'authentication', label: 'Authentication', note: 'SPF, DKIM and DMARC claims parsed from message headers (unverified).', tab: 'authentication' },
  { key: 'urls', label: 'URLs', note: 'Static parsing and heuristics. No URL was visited or resolved.', tab: 'urls' },
  { key: 'domains', label: 'Domains', note: 'Sender, reply-to, URL and message-id domains with IDN / brand checks.', tab: 'domains' },
  { key: 'attachments', label: 'Attachments', note: 'Metadata and signature inspection only. Nothing was executed.', tab: 'attachments' },
  { key: 'content', label: 'Content', note: 'Social-engineering language and credential-harvesting patterns.', tab: 'content' },
  { key: 'iocs', label: 'IOCs', note: 'Normalized, deduplicated indicators extracted from this email.', tab: 'iocs' },
];

const AUTH_PROTOCOLS = ['spf', 'dkim', 'dmarc'] as const;

function KeyFinding({ finding, investigationId, rank }: { finding: Finding; investigationId: string; rank: number }) {
  const target = relatedTabForFinding(finding.source_module);
  const refs = findingEvidenceRefs(finding);
  return (
    <article className="px-4 py-3.5 sm:px-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex h-5 min-w-5 items-center justify-center rounded-control border border-line bg-inset px-1 text-2xs font-semibold tabular-nums text-fg-muted">
              {rank}
            </span>
            <SeverityBadge severity={finding.severity} />
            <h3 className="min-w-0 break-words text-sm font-semibold text-fg">{finding.title}</h3>
          </div>
          <p className="mt-1 break-all font-mono text-2xs text-fg-muted">
            {finding.rule_id} · {humanize(finding.category)} · {finding.source_module || 'rule_engine'}
          </p>
        </div>
        <div className="flex shrink-0 flex-col items-end text-right">
          <span className="text-sm font-semibold tabular-nums text-fg">+{finding.risk_contribution}</span>
          <span className="text-2xs text-fg-muted">
            weight {finding.base_weight} · confidence {formatPercent(finding.confidence)}
          </span>
        </div>
      </div>

      <div className="mt-2.5 space-y-2">
        {finding.evidence ? (
          <blockquote className="break-words rounded-control border-l-2 border-accent bg-panel-hover px-3 py-2 text-xs leading-relaxed text-fg-secondary">
            <span className="mb-0.5 block text-2xs font-semibold uppercase tracking-label text-fg-muted">Evidence</span>
            {finding.evidence}
          </blockquote>
        ) : null}
        <p className="text-xs leading-relaxed text-fg-secondary">{finding.description}</p>
        {refs.length ? (
          <div>
            <p className="mb-1 text-2xs font-semibold uppercase tracking-label text-fg-muted">Indicator references</p>
            <FindingRefChips refs={refs} />
          </div>
        ) : null}
        {finding.recommended_action ? (
          <p className="text-xs leading-relaxed text-fg-secondary">
            <span className="font-semibold text-fg">Recommended action: </span>
            {finding.recommended_action}
          </p>
        ) : null}
      </div>

      {target ? (
        <Link
          to={`/investigations/${investigationId}/${target.segment}`}
          className="link mt-2 inline-flex items-center gap-1 rounded-sm text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel"
        >
          Open supporting evidence in {target.label}
          <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
        </Link>
      ) : null}
    </article>
  );
}

function AuthenticationSummary({ modules, investigationId }: { modules: Record<string, any>; investigationId: string }) {
  const auth = (modules.authentication ?? {}) as Record<string, AuthProtocolView | undefined>;
  const rows = AUTH_PROTOCOLS.map((protocol) => ({ protocol, view: auth[protocol] }));
  const recorded = rows.filter((row) => Boolean(row.view));

  return (
    <Panel aria-label="Authentication summary">
      <PanelHeader
        title="Authentication summary"
        description="Claims parsed from Authentication-Results headers. They are not independent verification and are discounted in the risk score."
        aside={
          <Link to={`/investigations/${investigationId}/authentication`} className="link rounded-sm text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel">
            Open Authentication
          </Link>
        }
      />
      <div className="px-4 py-3.5 sm:px-5">
        {recorded.length ? (
          <ul className="space-y-2.5">
            {rows.map(({ protocol, view }) => (
              <li key={protocol} className="rounded-control border border-line bg-inset px-3 py-2">
                <div className="flex flex-wrap items-center justify-between gap-1.5">
                  <span className="font-mono text-2xs font-semibold uppercase tracking-label text-fg-secondary">{protocol}</span>
                  {view ? (
                    <span className="flex flex-wrap items-center gap-1.5">
                      <AuthClaimBadge result={view.result} />
                      <AuthVerificationBadge status={view.verification_status} />
                    </span>
                  ) : (
                    <span className="text-2xs text-fg-muted">Not present in stored summary</span>
                  )}
                </div>
                {view ? (
                  <>
                    <p className="mt-1.5 text-xs leading-relaxed text-fg-secondary">{view.explanation}</p>
                    <p className="mt-1 text-2xs text-fg-muted">
                      Source: {view.source || 'message headers'} · alignment:{' '}
                      {view.aligned_with_from === null || view.aligned_with_from === undefined
                        ? 'not determined'
                        : view.aligned_with_from
                          ? 'aligned (claimed)'
                          : 'not aligned (claimed)'}
                    </p>
                    {view.evidence ? (
                      <p className="mt-1 break-all font-mono text-2xs leading-relaxed text-fg-muted">{view.evidence}</p>
                    ) : null}
                  </>
                ) : null}
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState
            title="No authentication header claims recorded"
            description="No SPF, DKIM or DMARC result was parsed from the message headers. Open the Authentication tab for raw claim strings and limitations."
          />
        )}
        <p className="mt-2.5 flex items-start gap-1.5 text-2xs leading-relaxed text-fg-muted">
          <ShieldAlert className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
          Header claims can be forged or incomplete. PhishLab has not queried DNS or gateway logs to verify them.
        </p>
      </div>
    </Panel>
  );
}

function IndicatorSummaryPanel({ modules, investigationId }: { modules: Record<string, any>; investigationId: string }) {
  const summary = summarizeIndicators(modules);

  return (
    <Panel aria-label="Indicator summary">
      <PanelHeader
        title="Indicator summary"
        description="Counts derived from the stored URL, domain and IOC module summaries. No enrichment values are invented."
        aside={
          <Link to={`/investigations/${investigationId}/iocs`} className="link rounded-sm text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel">
            Open IOCs
          </Link>
        }
      />
      <div className="px-4 py-3.5 sm:px-5">
        {summary?.available ? (
          <>
            <StatStrip className="grid-cols-2 md:grid-cols-3">
              <Stat label="URLs" value={<span className="text-lg font-semibold tabular-nums text-fg">{countOrDash(summary.urls)}</span>} hint="Extracted links" />
              <Stat label="Domains" value={<span className="text-lg font-semibold tabular-nums text-fg">{countOrDash(summary.domains)}</span>} hint="Observed domains" />
              <Stat label="IP addresses" value={<span className="text-lg font-semibold tabular-nums text-fg">{countOrDash(summary.ips)}</span>} hint="IPv4 and IPv6" />
              <Stat label="File hashes" value={<span className="text-lg font-semibold tabular-nums text-fg">{countOrDash(summary.hashes)}</span>} hint="MD5, SHA-1, SHA-256" />
              <Stat label="Other" value={<span className="text-lg font-semibold tabular-nums text-fg">{countOrDash(summary.other)}</span>} hint="Email addresses, filenames, other" />
              <Stat label="Unique indicators" value={<span className="text-lg font-semibold tabular-nums text-fg">{countOrDash(summary.unique)}</span>} hint="Deduplicated by type and value" />
            </StatStrip>
            {summary.byType ? (
              <div className="mt-3">
                <p className="mb-1 text-2xs font-semibold uppercase tracking-label text-fg-muted">Stored associations by type</p>
                <ul className="flex flex-wrap gap-1.5">
                  {Object.entries(summary.byType).map(([type, count]) => (
                    <li key={type} className="rounded-full border border-line bg-inset px-2 py-0.5 text-2xs text-fg-secondary">
                      <span className="font-mono">{type}</span> <span className="font-semibold tabular-nums text-fg">{count}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {summary.associationCount !== undefined ? (
              <p className="mt-2 text-2xs text-fg-muted">{summary.associationCount} investigation–indicator association{summary.associationCount === 1 ? '' : 's'} recorded.</p>
            ) : null}
          </>
        ) : (
          <p className="text-xs leading-relaxed text-fg-muted">No indicator summary has been stored for this investigation yet.</p>
        )}
      </div>
    </Panel>
  );
}

export function OverviewTab() {
  const { investigationId = '' } = useParams();
  const query = useQuery({
    queryKey: ['investigation-overview', investigationId],
    queryFn: ({ signal }) => api.get<InvestigationOverview>(`/investigations/${investigationId}/overview`, signal),
    enabled: Boolean(investigationId),
  });

  if (query.isLoading) return <LoadingState label="Loading overview…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  const risk = data.risk ?? {};
  const breakdown = risk.breakdown ?? [];
  const modules = data.module_summaries ?? {};
  const ranked = rankFindings(data.findings ?? []);
  const keyFindings = ranked.slice(0, 5);
  const keyIds = new Set(keyFindings.map((finding) => finding.id));
  const remainingFindings = ranked.filter((finding) => !keyIds.has(finding.id));

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Panel className="xl:col-span-2" aria-label="Explainable risk assessment">
          <PanelHeader
            title="Explainable risk assessment"
            description="Each contribution below comes from a stored finding. Header-claim authentication findings are discounted and never treated as verified."
          />
          <div className="px-4 py-4 sm:px-5">
            <RiskSummary risk={data.risk} />
            <p className="mt-3 border-t border-line pt-2.5 text-2xs leading-relaxed text-fg-muted">
              <strong className="font-semibold text-fg-secondary">What the score represents:</strong> a deterministic weighted total of rule
              contributions after configured weights, category caps, deduplication and the unverified-header discount. It is not a
              probability that the message is malicious. Confidence reflects rule confidence and stored coverage, and can remain low even
              for a high score.
            </p>
          </div>
        </Panel>

        <div className="min-w-0 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <FolderKanban className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Campaign grouping
              </CardTitle>
            </CardHeader>
            <CardContent>
              {data.campaign ? (
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <Link to={`/campaigns/${data.campaign.id}`} className="link break-words rounded-sm text-sm font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel">
                      {data.campaign.campaign_name}
                    </Link>
                    <StatusBadge value={data.campaign.status} />
                  </div>
                  <p className="mt-1 text-2xs text-fg-muted">
                    {data.campaign.campaign_number} · confidence {formatPercent(data.campaign.confidence)} · severity {titleCase(data.campaign.severity)}
                  </p>
                  {data.campaign.correlation_reason ? (
                    <p className="mt-2 break-words rounded-control border border-line bg-inset px-2.5 py-2 text-xs leading-relaxed text-fg-secondary">
                      {data.campaign.correlation_reason}
                    </p>
                  ) : null}
                  {typeof data.campaign.link_confidence === 'number' ? (
                    <p className="mt-1.5 text-2xs text-fg-muted">Link confidence {formatPercent(data.campaign.link_confidence)}</p>
                  ) : null}
                  <p className="mt-2 text-2xs leading-relaxed text-fg-muted">
                    Grouping is a correlation hypothesis based on shared technical artifacts, not attribution.
                  </p>
                </div>
              ) : (
                <div className="text-xs leading-relaxed text-fg-secondary">
                  <p>This investigation is not grouped into a campaign.</p>
                  <p className="mt-1 text-fg-muted">
                    Campaigns are rebuilt automatically after analysis using shared indicators and content signals, or investigators can add
                    members manually from the Campaign Intelligence page.
                  </p>
                  <Link to="/campaigns" className="link mt-2 inline-block rounded-sm text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel">
                    Open Campaign Intelligence
                  </Link>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Layers className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Activity snapshot
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <Link to={`/investigations/${investigationId}/notes`} className="inline-flex items-center gap-1.5 rounded-sm text-fg-secondary hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel">
                  <StickyNote className="h-3.5 w-3.5" aria-hidden="true" /> Analyst notes
                </Link>
                <span className="font-semibold tabular-nums text-fg">{data.note_count}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <Link to={`/investigations/${investigationId}/reports`} className="inline-flex items-center gap-1.5 rounded-sm text-fg-secondary hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel">
                  <FileText className="h-3.5 w-3.5" aria-hidden="true" /> Generated reports
                </Link>
                <span className="font-semibold tabular-nums text-fg">{data.report_count}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-fg-secondary">Stored findings</span>
                <span className="font-semibold tabular-nums text-fg">{data.findings.length}</span>
              </div>
              {data.latest_job ? (
                <div className="rounded-control border border-line bg-inset p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-fg-secondary">Latest analysis job</span>
                    <StatusBadge value={data.latest_job.status} />
                  </div>
                  <div className="mt-1.5 space-y-0.5 text-2xs text-fg-muted">
                    <p>
                      Stage: {humanize(data.latest_job.stage)} · progress {data.latest_job.progress ?? 0}%
                    </p>
                    <p>Created {formatDate(data.latest_job.created_at)}</p>
                    {data.latest_job.completed_at ? <p>Completed {formatDate(data.latest_job.completed_at)}</p> : null}
                    {data.latest_job.error ? (
                      <p className="mt-1 break-words rounded-control border border-line bg-panel-raised px-2 py-1 text-critical">{data.latest_job.error}</p>
                    ) : null}
                  </div>
                </div>
              ) : (
                <p className="text-2xs text-fg-muted">No analysis job has been recorded.</p>
              )}
            </CardContent>
          </Card>
        </div>
      </div>

      <Panel aria-label="Prioritized key findings">
        <PanelHeader
          title="Prioritized key findings"
          count={data.findings.length}
          description="Ordered by risk contribution, then severity and confidence. Top five shown with evidence, explanation and indicator references."
          aside={
            <Link to={`/investigations/${investigationId}/timeline`} className="link rounded-sm text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel">
              View timeline
            </Link>
          }
        />
        {keyFindings.length ? (
          <div className="divide-y divide-line">
            {keyFindings.map((finding, index) => (
              <KeyFinding key={finding.id} finding={finding} investigationId={investigationId} rank={index + 1} />
            ))}
          </div>
        ) : (
          <div className="p-4 sm:p-5">
            <EmptyState
              title="No findings recorded"
              description="Neither static rules nor stored enrichment produced findings for this investigation."
            />
          </div>
        )}
      </Panel>

      <section aria-labelledby="overview-stored-findings-heading">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h2 id="overview-stored-findings-heading" className="text-sm font-semibold text-fg">
            {keyFindings.length ? `Remaining stored findings (${remainingFindings.length})` : 'Stored findings (0)'}
          </h2>
          <p className="text-2xs text-fg-muted">
            {data.findings.length} stored · {breakdown.length} contributing to the weighted score
          </p>
        </div>
        {breakdown.length !== data.findings.length ? (
          <Notice tone="slate" className="mb-3">
            {data.findings.length} finding{data.findings.length === 1 ? '' : 's'} are stored; {breakdown.length} contribute to the
            weighted score after rule deduplication, category caps and exclusions. Findings not in the breakdown may be informational,
            deduplicated, or excluded by a category cap.
          </Notice>
        ) : null}
        {remainingFindings.length ? (
          <FindingsPanel findings={remainingFindings} />
        ) : (
          <p className="rounded-card border border-dashed border-line bg-inset px-4 py-4 text-center text-xs text-fg-muted">
            {keyFindings.length
              ? `All ${data.findings.length} stored finding${data.findings.length === 1 ? ' is' : 's are'} shown in the prioritized list above.`
              : 'No stored findings are available for this investigation yet.'}
          </p>
        )}
      </section>

      <div className="grid gap-4 xl:grid-cols-2">
        <AuthenticationSummary modules={modules} investigationId={investigationId} />
        <IndicatorSummaryPanel modules={modules} investigationId={investigationId} />
      </div>

      <Panel aria-label="Module summaries">
        <PanelHeader
          title="Module summaries"
          description="Quick metrics stored by each analysis module for this investigation. Open a module tab for the underlying records."
        />
        <div className="grid gap-3 p-4 sm:p-5 md:grid-cols-2 xl:grid-cols-3">
          {MODULE_LABELS.map((module) => {
            const summary = modules[module.key] ?? {};
            return (
              <div key={module.key} className="rounded-control border border-line bg-inset p-3">
                <div className="flex items-start justify-between gap-2">
                  <p className="text-xs font-semibold text-fg">{module.label}</p>
                  {module.tab ? (
                    <Link
                      to={`/investigations/${investigationId}/${module.tab}`}
                      className="link inline-flex shrink-0 items-center gap-0.5 rounded-sm text-2xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel"
                    >
                      Open <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
                    </Link>
                  ) : null}
                </div>
                <p className="mt-0.5 text-2xs leading-relaxed text-fg-muted">{module.note}</p>
                <div className="mt-2">
                  <SummaryGrid summary={summary} columns={2} />
                </div>
              </div>
            );
          })}
        </div>
      </Panel>

      {!data.risk || (data.risk.score === undefined && breakdown.length === 0) ? (
        <Notice tone="slate" className="flex items-start gap-2">
          <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
          <span>
            No stored risk result is available yet. The risk summary will populate after analysis completes and the score is calculated.
          </span>
        </Notice>
      ) : null}

      <UnverifiedHeaderNotice />
    </div>
  );
}
