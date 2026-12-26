import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  Database,
  Globe,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { ApiError, api, errorMessage } from '../lib/api';
import { formatDate, formatPercent, formatRelative, humanize, titleCase } from '../lib/format';
import { useAuth } from '../lib/auth-context';
import type { IndicatorDetailResponse, IndicatorLinkedInvestigation, TiResult } from '../types';
import {
  Badge,
  Button,
  ConfirmDialog,
  EmptyState,
  ErrorAlert,
  JsonBlock,
  LoadingState,
  Notice,
  PageHeader,
} from '../components/ui';
import { EnrichIndicatorDialog, RiskScoreBadge, SeverityBadge, StatusBadge } from '../components/shared';
import { CopyableValue, Panel, PanelHeader, Stat, StatStrip } from './investigation/investigation-ui';
import {
  distinctDetectionModules,
  distinctExtractionSources,
  enrichmentLabel,
  indicatorTypeDescription,
  indicatorTypeLabel,
  investigationLinkCount,
  plainText,
  providerFacts,
  providerLabel,
  providerStatusLabel,
  sortResultsNewestFirst,
  latestPerProvider,
  urlHasVisibleRedactions,
  verdictLabel,
  verdictNote,
} from '../lib/intel';

function displayToken(value: string | null | undefined): string {
  if (!value) return '—';
  return titleCase(humanize(value));
}

function ProviderResultCard({ row }: { row: TiResult }) {
  const facts = providerFacts(row.provider, row.data);
  const statusOk = row.status === 'success';
  const summary = plainText(row.summary, 1000);
  const errorText = plainText(row.error, 600);
  const lookupAt = row.lookup_timestamp;
  const expiresAt = row.expiration_timestamp;

  return (
    <article
      aria-label={`${providerLabel(row.provider)} provider result`}
      data-provider={row.provider}
      className="rounded-control border border-line bg-panel-raised"
    >
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-line px-3.5 py-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-fg">{providerLabel(row.provider)}</h3>
            <span className="break-all font-mono text-2xs text-fg-muted">{plainText(row.provider, 60)}</span>
          </div>
          <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-2xs text-fg-muted">
            {lookupAt ? (
              <>
                <span>
                  Looked up{' '}
                  <time dateTime={lookupAt} title={formatRelative(lookupAt)}>
                    {formatDate(lookupAt)}
                  </time>
                </span>
                <span aria-hidden="true">·</span>
                <span>{formatRelative(lookupAt)}</span>
              </>
            ) : (
              <span>Lookup time not recorded</span>
            )}
            {expiresAt ? (
              <>
                <span aria-hidden="true">·</span>
                <span>
                  Expires <time dateTime={expiresAt}>{formatDate(expiresAt)}</time>
                </span>
              </>
            ) : null}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusBadge value={row.status} label={providerStatusLabel(row.status)} />
          <StatusBadge value={row.verdict} label={verdictLabel(row.verdict)} />
        </div>
      </div>

      <div className="space-y-3 px-3.5 py-3">
        <div>
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Provider verdict</p>
          <p className="mt-1 break-words text-xs leading-relaxed text-fg-secondary">
            {summary || (statusOk ? 'No summary returned by the provider.' : 'No provider summary was stored for this result.')}
          </p>
          {errorText ? (
            <p className="mt-1.5 break-words rounded-control border border-critical/30 bg-critical/10 px-2.5 py-2 text-xs leading-relaxed text-critical">
              <span className="font-semibold">Provider error: </span>
              {errorText}
            </p>
          ) : null}
          <p className="mt-1.5 text-2xs leading-relaxed text-fg-muted">
            {statusOk
              ? verdictNote(row.verdict) || 'Provider verdict reflects third-party data at lookup time.'
              : 'This provider lookup did not succeed. Its status is unknown and must not be treated as clean.'}
          </p>
        </div>

        {facts.length ? (
          <div>
            <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Provider-reported details</p>
            <dl className="mt-1.5 grid gap-x-4 gap-y-2 sm:grid-cols-2 lg:grid-cols-3">
              {facts.map((fact) => (
                <div key={fact.label} className="min-w-0">
                  <dt className="text-2xs text-fg-muted">{fact.label}</dt>
                  <dd className="mt-0.5 break-words font-mono text-2xs text-fg-secondary">
                    {plainText(fact.value, 300) || '—'}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
        ) : null}

        <JsonBlock value={row.data} label="Raw provider response" maxHeight="max-h-60" />
      </div>
    </article>
  );
}

function LinkedInvestigationRow({ link }: { link: IndicatorLinkedInvestigation }) {
  const inv = link.investigation;
  const subject = plainText(inv.email_subject, 160);
  const sender = plainText(inv.sender, 80);
  return (
    <tr>
      <td className="max-w-[20rem]">
        <Link to={`/investigations/${inv.id}`} className="link font-mono text-xs font-semibold">
          {plainText(inv.investigation_number, 40) || 'Investigation'}
        </Link>
        <p className="mt-0.5 truncate text-xs text-fg-secondary" title={subject || undefined}>
          {subject || '(no subject)'}
        </p>
        <p className="mt-0.5 truncate font-mono text-2xs text-fg-muted" title={sender || undefined}>
          {sender || '—'}
        </p>
      </td>
      <td className="whitespace-nowrap text-xs text-fg-secondary">{displayToken(link.source)}</td>
      <td className="whitespace-nowrap text-xs text-fg-secondary">{displayToken(link.detection_module)}</td>
      <td className="whitespace-nowrap text-xs tabular-nums text-fg-secondary">{formatPercent(link.confidence)}</td>
      <td className="whitespace-nowrap text-xs tabular-nums text-fg-secondary">{link.occurrences}</td>
      <td className="whitespace-nowrap">
        <RiskScoreBadge score={inv.risk_score} severity={inv.severity} />
      </td>
      <td className="whitespace-nowrap">
        <StatusBadge value={inv.status} label={displayToken(inv.status)} />
      </td>
      <td className="whitespace-nowrap text-2xs text-fg-muted">
        {link.first_seen ? <time dateTime={link.first_seen}>{formatDate(link.first_seen, false)}</time> : '—'}
      </td>
      <td className="whitespace-nowrap text-2xs text-fg-muted">
        {link.last_seen ? (
          <>
            <time dateTime={link.last_seen} title={formatRelative(link.last_seen)}>
              {formatDate(link.last_seen, false)}
            </time>
            <span className="block">{formatRelative(link.last_seen)}</span>
          </>
        ) : (
          '—'
        )}
      </td>
    </tr>
  );
}

export function IndicatorDetailPage() {
  const { indicatorId = '' } = useParams();
  const feedback = plainText(useLocation().state?.lookup, 1200);
  const { me, can } = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [enrichOpen, setEnrichOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);

  const query = useQuery({
    queryKey: ['indicator', indicatorId],
    queryFn: ({ signal }) => api.get<IndicatorDetailResponse>(`/indicators/${indicatorId}`, signal),
    enabled: Boolean(indicatorId),
  });

  const deleteMutation = useMutation({
    mutationFn: () => api.delete<{ message: string }>(`/indicators/${indicatorId}`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['indicators'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      void queryClient.invalidateQueries({ queryKey: ['intelligence-results'] });
      void queryClient.invalidateQueries({ queryKey: ['intelligence-providers'] });
      setDeleteOpen(false);
      navigate('/iocs', { replace: true });
    },
    onError: (error) => {
      setDeleteOpen(false);
      if (error instanceof ApiError && error.status === 409) void query.refetch();
    },
  });

  if (query.isLoading) return <LoadingState label="Loading indicator details…" />;

  if (query.isError || !query.data) {
    const status = query.error instanceof ApiError ? query.error.status : null;
    const notFound = status === 404;
    return (
      <div>
        <nav aria-label="Breadcrumb" className="mb-3 flex items-center gap-1.5 text-xs text-fg-muted">
          <Link to="/iocs" className="inline-flex items-center gap-1 hover:text-fg">
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> IOC Explorer
          </Link>
          <span aria-hidden="true">/</span>
          <span className="font-mono text-fg-secondary">Indicator</span>
        </nav>
        <PageHeader
          eyebrow="Indicator detail"
          title={notFound ? 'Indicator not found' : 'Indicator could not be loaded'}
          description={
            notFound
              ? 'This indicator may have been deleted, or the link is invalid.'
              : 'The indicator details request did not complete. No indicator data is shown.'
          }
        />
        {query.isError ? (
          <ErrorAlert
            title={notFound ? 'Indicator unavailable' : 'Could not load indicator'}
            message={errorMessage(query.error)}
            onRetry={notFound ? undefined : () => void query.refetch()}
          />
        ) : null}
        <div className="mt-3">
          <Link to="/iocs" className="link inline-flex items-center gap-1 text-sm">
            <ArrowLeft className="h-4 w-4" aria-hidden="true" /> Back to IOC Explorer
          </Link>
        </div>
      </div>
    );
  }

  const data = query.data;
  const { indicator, investigations, providers, lookup_eligible } = data;
  const results = sortResultsNewestFirst(data.intelligence_results ?? []);
  const latest = latestPerProvider(results);
  const history = results.filter(row => !latest.includes(row));
  const canLookup = can('run_intelligence_lookup');
  const isAdmin = me?.role === 'admin';
  const linked = investigations.length > 0;
  const distinctInvestigations = investigationLinkCount(investigations);
  const extractionSources = distinctExtractionSources(investigations);
  const detectionModules = distinctDetectionModules(investigations);
  const confidenceValues = investigations
    .filter((link) => link.confidence != null)
    .map((link) => Number(link.confidence))
    .filter((value) => Number.isFinite(value));
  const maxConfidence = confidenceValues.length ? Math.max(...confidenceValues) : null;
  const displayValue = indicator.indicator_value ?? '';
  const normalizedValue = indicator.normalized_value || displayValue;
  const normalizedDiffers = Boolean(normalizedValue && normalizedValue !== displayValue);
  const redacted = urlHasVisibleRedactions(displayValue);
  const deleteConflict = deleteMutation.error instanceof ApiError && deleteMutation.error.status === 409;

  const nextSteps: string[] = [];
  if (linked) {
    nextSteps.push(
      `Review the ${distinctInvestigations} linked investigation${distinctInvestigations === 1 ? '' : 's'} and their local findings before deciding how to treat this indicator.`,
    );
  } else {
    nextSteps.push(
      'No investigation currently links this indicator. Correlate it with other evidence before relying on it for blocking or escalation.',
    );
  }
  if (!lookup_eligible) {
    nextSteps.push('This indicator type is not sent to external providers. Use local evidence and static findings for triage.');
  } else if (!providers.can_enrich) {
    nextSteps.push(
      'No configured threat-intelligence provider supports this indicator type yet. Ask an administrator to configure a supporting provider on the server to enable external lookups.',
    );
  } else if (canLookup) {
    nextSteps.push(
      `If external corroboration is needed, choose “Enrich with threat intel” and confirm explicit consent before the normalized value is sent to ${providers.configured.map((name) => providerLabel(name)).join(', ')}.`,
    );
  } else {
    nextSteps.push(
      'Ask an analyst or administrator to run a consented external lookup if corroboration is needed. Viewer accounts cannot trigger enrichment.',
    );
  }
  nextSteps.push(
    'Treat missing, failed, clean or unknown provider results as unconfirmed evidence — never as proof that this indicator is safe.',
  );

  return (
    <div>
      <nav aria-label="Breadcrumb" className="mb-3 flex items-center gap-1.5 text-xs text-fg-muted">
        <Link to="/iocs" className="inline-flex items-center gap-1 hover:text-fg">
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> IOC Explorer
        </Link>
        <span aria-hidden="true">/</span>
        <span className="font-mono text-fg-secondary">{plainText(indicator.indicator_type, 40)}</span>
      </nav>

      <PageHeader
        eyebrow="Indicator detail"
        title={`${indicatorTypeLabel(indicator.indicator_type)} indicator`}
        description={indicatorTypeDescription(indicator.indicator_type)}
        actions={
          <>
            <Button
              variant="outline"
              onClick={() => void query.refetch()}
              loading={query.isFetching && !query.isLoading}
            >
              <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
            </Button>
            {canLookup && lookup_eligible && providers.can_enrich ? (
              <Button onClick={() => setEnrichOpen(true)}>
                <Radar className="h-4 w-4" aria-hidden="true" /> Enrich with threat intel
              </Button>
            ) : null}
            {isAdmin ? (
              <Button
                variant="ghost"
                className={linked ? 'text-fg-muted' : 'text-critical hover:bg-critical/10 hover:text-critical'}
                disabled={linked}
                title={linked ? 'Unlink this indicator from its investigations before deleting it.' : undefined}
                aria-describedby={linked ? 'indicator-linked-note' : undefined}
                onClick={() => {
                  deleteMutation.reset();
                  setDeleteOpen(true);
                }}
              >
                <Trash2 className="h-4 w-4" aria-hidden="true" /> Delete
              </Button>
            ) : null}
          </>
        }
      />

      <div className="space-y-4">
        {feedback && <Notice className="break-words"><span role="status">Lookup on arrival: {feedback}</span></Notice>}
        {deleteMutation.isError ? (
          <ErrorAlert
            title={deleteConflict ? 'Indicator cannot be deleted while linked' : 'Delete failed'}
            message={errorMessage(deleteMutation.error)}
          />
        ) : null}
        {isAdmin && linked ? (
          <Notice tone="slate">
            <span id="indicator-linked-note">
              This indicator is linked to {distinctInvestigations} investigation{distinctInvestigations === 1 ? '' : 's'} and
              cannot be deleted independently. It is removed only if its investigations are deleted or re-analysis no
              longer produces it.
            </span>
          </Notice>
        ) : null}

        <section aria-label="Indicator identity">
          <Panel>
            <PanelHeader
              title="Indicator identity"
              description="Values are displayed as text. Copy only into approved analysis tools."
            />
            <div className="space-y-4 p-4">
              <div className="grid gap-4 lg:grid-cols-2">
                <div className="min-w-0">
                  <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Display value</p>
                  <div className="mt-1 text-sm text-fg">
                    <CopyableValue
                      value={displayValue}
                      max={112}
                      copyLabel="Copy indicator value"
                      className="font-mono"
                      valueClassName="text-sm text-fg"
                    />
                  </div>
                  <p className="mt-1 text-2xs leading-relaxed text-fg-muted">
                    {redacted
                      ? 'This stored value contains redactions applied by the API ([REDACTED] or ***@). The copy control copies the stored redacted display value only.'
                      : 'Copy uses the display value returned by PhishLab.'}
                  </p>
                </div>
                <div className="min-w-0">
                  <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Normalized value</p>
                  <div className="mt-1 text-xs text-fg-secondary">
                    <CopyableValue
                      value={normalizedValue}
                      max={112}
                      copyLabel="Copy normalized value"
                      className="font-mono"
                      valueClassName="text-xs text-fg-secondary"
                    />
                  </div>
                  <p className="mt-1 text-2xs leading-relaxed text-fg-muted">
                    {indicator.indicator_type === 'url' ? 'Lookups can include query values hidden here' : 'Used for deduplication'}
                    {normalizedDiffers ? '.' : ' (identical to the display value).'}
                  </p>
                </div>
              </div>

              <StatStrip>
                <Stat
                  label="Indicator risk"
                  value={
                    <span className="inline-flex flex-wrap items-center gap-1.5">
                      <SeverityBadge severity={indicator.risk_level} />
                      {indicator.risk_level === 'unknown' ? (
                        <span className="text-2xs text-fg-muted">Not classified yet</span>
                      ) : null}
                    </span>
                  }
                  hint={
                    indicator.risk_level === 'unknown'
                      ? 'Unclassified. Safety is unknown.'
                      : 'External findings can raise this risk. The original local rating is unavailable.'
                  }
                />
                <Stat
                  label="Enrichment (external)"
                  value={<StatusBadge value={indicator.enrichment_status} label={enrichmentLabel(indicator.enrichment_status)} />}
                  hint="External lookup state only. It does not change whether local static analysis applies."
                />
                <Stat
                  label="Occurrences (reported)"
                  value={<span className="tabular-nums">{indicator.occurrences}</span>}
                  hint="Distinct linked investigations reported by the API."
                />
                <Stat
                  label="Linked investigations"
                  value={<span className="tabular-nums">{distinctInvestigations}</span>}
                  hint="Distinct investigations present in the returned evidence links."
                />
                <Stat
                  label="Evidence links"
                  value={<span className="tabular-nums">{investigations.length}</span>}
                  hint="Extraction links returned by the detail API."
                />
                <Stat
                  label="First seen"
                  value={formatDate(indicator.first_seen)}
                  hint={indicator.first_seen ? formatRelative(indicator.first_seen) : 'Not recorded'}
                />
                <Stat
                  label="Last seen"
                  value={formatDate(indicator.last_seen)}
                  hint={indicator.last_seen ? formatRelative(indicator.last_seen) : 'Not recorded'}
                />
                <Stat
                  label="Record created"
                  value={formatDate(indicator.created_at)}
                  hint={indicator.updated_at ? `Last updated ${formatDate(indicator.updated_at)}` : 'Update time not recorded'}
                />
              </StatStrip>
            </div>
          </Panel>
        </section>

        <section aria-label="Local evidence">
          <Panel>
            <PanelHeader
              title="Local evidence"
              count={investigations.length}
              description="Where this indicator was found in analyzed emails, derived only from investigation links stored in PhishLab. This is local evidence, not external reputation."
            />
            <div className="space-y-4 p-4">
              {linked ? (
                <>
                  <div className="rounded-control border border-line bg-inset p-3.5">
                    <h3 className="flex items-center gap-2 text-xs font-semibold text-fg">
                      <Database className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" /> Why suspicious: local
                      extraction signals
                    </h3>
                    <dl className="mt-2.5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                      <div className="min-w-0">
                        <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                          Extraction sources
                        </dt>
                        <dd className="mt-1 flex flex-wrap gap-1">
                          {extractionSources.length ? (
                            extractionSources.map((source) => (
                              <Badge key={source} tone="slate">
                                {displayToken(source)}
                              </Badge>
                            ))
                          ) : (
                            <span className="text-xs text-fg-muted">—</span>
                          )}
                        </dd>
                      </div>
                      <div className="min-w-0">
                        <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                          Detection modules
                        </dt>
                        <dd className="mt-1 flex flex-wrap gap-1">
                          {detectionModules.length ? (
                            detectionModules.map((module) => (
                              <Badge key={module} tone="slate">
                                {displayToken(module)}
                              </Badge>
                            ))
                          ) : (
                            <span className="text-xs text-fg-muted">—</span>
                          )}
                        </dd>
                      </div>
                      <div className="min-w-0">
                        <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                          Linked investigations
                        </dt>
                        <dd className="mt-1 text-xs text-fg-secondary">
                          <span className="tabular-nums">{distinctInvestigations}</span> distinct across{' '}
                          <span className="tabular-nums">{investigations.length}</span> evidence link
                          {investigations.length === 1 ? '' : 's'}
                        </dd>
                      </div>
                      <div className="min-w-0">
                        <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                          Strongest link confidence
                        </dt>
                        <dd className="mt-1 text-xs tabular-nums text-fg-secondary">
                          {maxConfidence === null ? '—' : formatPercent(maxConfidence)}
                          <span className="ml-1 text-2xs text-fg-muted">top extraction-link confidence</span>
                        </dd>
                      </div>
                    </dl>
                    <p className="mt-2.5 text-2xs leading-relaxed text-fg-muted">
                      Link source, detection module and confidence describe how the indicator was extracted by static
                      analysis. They are not a verdict on the indicator. Review the findings inside each linked
                      investigation before concluding why it is suspicious.
                    </p>
                  </div>

                  <div className="table-wrap rounded-control border border-line">
                    <table className="data-table">
                      <caption className="sr-only">
                        Investigations linked to this indicator with extraction evidence
                      </caption>
                      <thead>
                        <tr>
                          <th scope="col">Investigation</th>
                          <th scope="col">Link source</th>
                          <th scope="col">Detected by</th>
                          <th scope="col">Confidence</th>
                          <th scope="col">Occurrences</th>
                          <th scope="col">Risk score</th>
                          <th scope="col">Status</th>
                          <th scope="col">First seen</th>
                          <th scope="col">Last seen</th>
                        </tr>
                      </thead>
                      <tbody>
                        {investigations.map((link) => (
                          <LinkedInvestigationRow key={link.id} link={link} />
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : (
                <EmptyState
                  title="No local investigation links"
                  description="No analyzed investigation currently references this indicator. It may have been added through a manual lookup; links appear automatically when analysis extracts the same value."
                />
              )}
            </div>
          </Panel>
        </section>

        <section aria-label="External intelligence">
          <Panel>
            <PanelHeader
              title="External intelligence"
              count={results.length}
              description="Latest stored result per provider, newest first. Expand earlier results to compare changes over time."
            />
            <div className="space-y-4 p-4">
              <div className="rounded-control border border-line bg-inset p-3.5">
                <h3 className="flex items-center gap-2 text-xs font-semibold text-fg">
                  <Globe className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" /> Lookup support for{' '}
                  {indicatorTypeLabel(indicator.indicator_type)}
                </h3>
                <dl className="mt-2.5 grid gap-3 sm:grid-cols-3">
                  <div className="min-w-0">
                    <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                      Supporting providers
                    </dt>
                    <dd className="mt-1 break-words text-xs leading-relaxed text-fg-secondary">
                      {providers.supporting.length
                        ? providers.supporting.map((name) => providerLabel(name)).join(', ')
                        : 'None reported'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                      Configured providers
                    </dt>
                    <dd className="mt-1 break-words text-xs leading-relaxed text-fg-secondary">
                      {providers.configured.length
                        ? providers.configured.map((name) => providerLabel(name)).join(', ')
                        : 'None'}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                      External lookup for this type
                    </dt>
                    <dd className="mt-1">
                      {!lookup_eligible ? (
                        <Badge tone="amber">Not sent externally</Badge>
                      ) : providers.can_enrich ? (
                        <Badge tone="sky">Available with explicit consent</Badge>
                      ) : (
                        <Badge tone="amber">No configured provider</Badge>
                      )}
                    </dd>
                  </div>
                </dl>

                <div className="mt-3 space-y-2">
                  {!lookup_eligible ? (
                    <Notice tone="amber">
                      {indicator.indicator_type === 'ipv4' || indicator.indicator_type === 'ipv6'
                        ? 'Only globally routable public IP addresses are sent to external providers. Private, loopback or reserved addresses stay local and remain available for static correlation.'
                        : `${indicatorTypeLabel(indicator.indicator_type)} indicators are not sent to external providers. They remain available for static analysis and correlation.`}
                    </Notice>
                  ) : !canLookup ? (
                    <Notice tone="slate">
                      Analyst or administrator access is required to run enrichment lookups. Stored provider results, if
                      any, are shown below for all roles.
                    </Notice>
                  ) : !providers.can_enrich ? (
                    <Notice tone="amber">
                      No configured provider currently supports this indicator type, so no external lookup can be sent.
                      Static heuristics still apply to this indicator.
                    </Notice>
                  ) : (
                    <p className="flex items-start gap-1.5 text-2xs leading-relaxed text-fg-muted">
                      <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>
                        Manual enrichment is available from “Enrich with threat intel”. Every lookup requires explicit
                        consent and sends the normalized value to the selected configured providers
                        {providers.configured.length ? ` (${providers.configured.map((name) => providerLabel(name)).join(', ')})` : ''}
                        . Nothing is sent when this page opens, and a clean or unknown result is not proof of safety.
                      </span>
                    </p>
                  )}
                </div>
              </div>

              {results.length ? (
                <div className="space-y-3">
                  {latest.map((row) => (
                    <ProviderResultCard key={row.id} row={row} />
                  ))}
                  {history.length > 0 && (
                    <details className="space-y-3">
                      <summary className="cursor-pointer rounded-control border border-line bg-inset p-3 text-sm font-semibold text-fg focus-visible:ring-2 focus-visible:ring-accent">
                        Earlier stored results ({history.length})
                      </summary>
                      {history.map(row => <ProviderResultCard key={row.id} row={row} />)}
                    </details>
                  )}
                </div>
              ) : (
                <EmptyState
                  title="No external provider results stored"
                  description={
                    !lookup_eligible
                      ? 'No stored external lookup exists, and this indicator type is not sent to external providers. Local evidence above is unaffected. This does not mean the indicator is safe.'
                      : !providers.can_enrich
                        ? 'No stored external lookup exists, and no configured provider supports this indicator type. Local evidence above is unaffected. This does not mean the indicator is safe.'
                        : canLookup
                          ? 'No stored external lookup exists for this indicator. This does not mean it is clean or safe. Use “Enrich with threat intel” if a consented lookup is needed.'
                          : 'No stored external lookup exists for this indicator. This does not mean it is clean or safe. Analyst or administrator access is required to run one.'
                  }
                />
              )}

              <p className="text-2xs leading-relaxed text-fg-muted">
                Lookup history includes up to 30 recent stored results. Failed or skipped provider attempts that
                stored no result may not appear here. Failed and skipped lookups are never treated as clean.
              </p>
            </div>
          </Panel>
        </section>

        <section aria-label="Next steps">
          <Panel>
            <PanelHeader
              title="Next steps"
              description="Suggested actions based only on the stored data shown above."
            />
            <div className="p-4">
              <ol className="list-decimal space-y-1.5 pl-5 text-xs leading-relaxed text-fg-secondary">
                {nextSteps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
              <p className="mt-3 flex items-start gap-1.5 text-2xs leading-relaxed text-fg-muted">
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>
                  Indicator values are static data. PhishLab never visits URLs, contacts hosts or loads external
                  resources from this page.
                </span>
              </p>
            </div>
          </Panel>
        </section>
      </div>

      <EnrichIndicatorDialog open={enrichOpen} onOpenChange={setEnrichOpen} indicator={indicator} />

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={(open) => {
          if (deleteMutation.isPending) return;
          setDeleteOpen(open);
        }}
        title="Delete this indicator?"
        description="The indicator and its stored provider lookup history are permanently removed. This is only possible when no investigations are linked to it."
        confirmLabel="Delete indicator"
        destructive
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteMutation.isPending || linked) return;
          deleteMutation.mutate();
        }}
      />
    </div>
  );
}
