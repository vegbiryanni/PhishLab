import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, Database, HeartPulse, KeyRound, ListChecks, Radar, RefreshCw, ShieldAlert } from 'lucide-react';
import { Link } from 'react-router-dom';
import { api, errorMessage } from '../lib/api';
import { formatDate, formatRelative } from '../lib/format';
import { useAuth } from '../lib/auth-context';
import type {
  HealthCheckResponse,
  IndicatorTypesResponse,
  IntelligenceResultsResponse,
  ProviderStatus,
  ProvidersResponse,
} from '../types';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorAlert,
  Label,
  LoadingState,
  Notice,
  PageHeader,
  Select,
} from '../components/ui';
import { SeverityBadge, StatusBadge } from '../components/shared';
import { CopyButton } from './investigation/investigation-ui';
import {
  LOOKUP_VERDICTS,
  coverageSummary,
  indicatorTypeLabel,
  indicatorTypeShortLabel,
  lookupTypeCoverage,
  plainText,
  previewIndicatorValue,
  providerAvailability,
  providerCacheTtlLabel,
  providerConfigurationSummary,
  providerHealthLabel,
  providerHealthTone,
  providerKeyNote,
  providerLabel,
  providerQueryRoute,
  providerStatusLabel,
  sortResultsNewestFirst,
  latestPerProvider,
  summarizeStoredResults,
  verdictLabel,
  verdictNote,
  type ProviderAvailability,
  type TypeCoverageRow,
} from '../lib/intel';

function availabilityBadgeTone(tone: ProviderAvailability['tone']): 'slate' | 'sky' | 'emerald' | 'rose' | 'amber' {
  switch (tone) {
    case 'success':
      return 'emerald';
    case 'critical':
      return 'rose';
    case 'medium':
      return 'amber';
    case 'sky':
      return 'sky';
    default:
      return 'slate';
  }
}

const COVERAGE_BADGES: Record<TypeCoverageRow['state'], { tone: 'emerald' | 'amber' | 'slate'; label: string }> = {
  available: { tone: 'emerald', label: 'Configured provider available' },
  no_configured_provider: { tone: 'amber', label: 'No configured provider' },
  not_supported: { tone: 'slate', label: 'Not sent externally' },
};

function providerListLabel(names: string[] | undefined): string {
  if (!names || !names.length) return 'None';
  return names.map((name) => providerLabel(name)).join(', ');
}

function ProviderCard({
  provider,
  latest,
  activityStatus,
  isAdmin,
  checkingProvider,
  anyPending,
  onCheck,
}: {
  provider: ProviderStatus;
  latest?: IntelligenceResultsResponse['items'][number];
  activityStatus: string;
  isAdmin: boolean;
  checkingProvider: string | null;
  anyPending: boolean;
  onCheck: (provider: string) => void;
}) {
  const availability = providerAvailability(provider);
  const lastCheck = provider.last_health_check;
  const isChecking = checkingProvider === provider.provider;
  const supportedTypes = provider.supported_types ?? [];

  return (
    <article
      aria-label={`${providerLabel(provider.provider)} provider`}
      data-provider={provider.provider}
      data-availability={availability.key}
      className="flex min-w-0 flex-col rounded-card border border-line bg-panel shadow-panel"
    >
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-line px-4 py-3">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-fg">{providerLabel(provider.provider)}</h3>
          <p className="mt-0.5 break-all font-mono text-2xs text-fg-muted">{provider.provider}</p>
          <p className="text-xs text-fg-secondary">{provider.provider === 'dns' ? 'DNS resolution' : provider.provider === 'rdap' ? 'Registration data' : 'Reputation lookup'}</p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={provider.configured ? 'emerald' : 'slate'}>
            {provider.configured ? 'Configured' : 'Not configured'}
          </Badge>
          {availability.key !== 'not_configured' ? (
            <Badge tone={availabilityBadgeTone(availability.tone)}>{availability.label}</Badge>
          ) : null}
        </div>
      </div>

      <div className="flex flex-1 flex-col gap-3 px-4 py-3">
        <p className="text-xs leading-relaxed text-fg-secondary">{availability.description}</p>

        <dl className="grid gap-x-4 gap-y-2.5 text-xs sm:grid-cols-2">
          <div className="min-w-0">
            <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Data route</dt>
            <dd className="mt-0.5 leading-relaxed text-fg-secondary">{providerQueryRoute(provider)}</dd>
          </div>
          <div className="min-w-0">
            <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">API key</dt>
            <dd className="mt-0.5 break-words leading-relaxed text-fg-secondary">{providerKeyNote(provider)}</dd>
          </div>
          <div className="min-w-0">
            <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Cache TTL</dt>
            <dd className="mt-0.5 leading-relaxed text-fg-secondary">
              {providerCacheTtlLabel(provider.cache_ttl_seconds)}
              {provider.cache_ttl_seconds > 0 ? ' for repeat lookups' : ''}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Last recorded check / lookup</dt>
            <dd className="mt-0.5 leading-relaxed text-fg-secondary">
              {lastCheck ? (
                <>
                  <time dateTime={lastCheck} title={formatRelative(lastCheck)}>
                    {formatDate(lastCheck)}
                  </time>
                </>
              ) : (
                'Never checked or looked up'
              )}
            </dd>
          </div>
        </dl>

        <div>
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Supported indicator types</p>
          <div className="mt-1 flex flex-wrap gap-1">
            {supportedTypes.length ? (
              supportedTypes.map((type) => (
                <Badge key={type} tone="slate">
                  {indicatorTypeShortLabel(type)}
                </Badge>
              ))
            ) : (
              <span className="text-xs text-fg-muted">None reported</span>
            )}
          </div>
        </div>

        <p className="text-xs text-fg-secondary">Latest stored lookup: {latest
          ? `${formatDate(latest.lookup_timestamp)} · ${providerStatusLabel(latest.status)} · ${verdictLabel(latest.verdict)}`
          : activityStatus}</p>
        <div className="mt-auto flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
          <span className="text-2xs text-fg-muted">
            {provider.configured
              ? 'Configured. Availability is based only on the last recorded outcome.'
              : 'Skipped during lookups until configured on the server.'}
          </span>
          {isAdmin ? (
            <Button
              size="sm"
              variant="outline"
              loading={isChecking}
              disabled={anyPending}
              onClick={() => onCheck(provider.provider)}
              aria-label={`Run health check for ${providerLabel(provider.provider)}`}
            >
              {isChecking ? null : <HeartPulse className="h-3.5 w-3.5" aria-hidden="true" />} Health check
            </Button>
          ) : (
            <span className="text-2xs text-fg-muted">Admin-only health check</span>
          )}
        </div>
      </div>
    </article>
  );
}

export function ThreatIntelligencePage() {
  const { me, can } = useAuth();
  const isAdmin = me?.role === 'admin';
  const canLookup = can('run_intelligence_lookup');
  const queryClient = useQueryClient();
  const [providerFilter, setProviderFilter] = useState('');
  const [verdictFilter, setVerdictFilter] = useState('');
  const [checkingProvider, setCheckingProvider] = useState<string | null>(null);
  const [healthResult, setHealthResult] = useState<HealthCheckResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);

  const providersQuery = useQuery({
    queryKey: ['intelligence-providers'],
    queryFn: ({ signal }) => api.get<ProvidersResponse>('/intelligence/providers', signal),
  });

  const resultsQuery = useQuery({
    queryKey: ['intelligence-results', providerFilter, verdictFilter],
    queryFn: ({ signal }) =>
      api.get<IntelligenceResultsResponse>(
        `/intelligence/results?limit=100${providerFilter ? `&provider=${encodeURIComponent(providerFilter)}` : ''}${verdictFilter ? `&verdict=${encodeURIComponent(verdictFilter)}` : ''}`,
        signal,
      ),
  });

  const recent = useQuery({
    queryKey: ['intelligence-results', '', ''],
    queryFn: ({signal}) => api.get<IntelligenceResultsResponse>('/intelligence/results?limit=100', signal),
    enabled: Boolean(providerFilter || verdictFilter),
  });
  const latest = latestPerProvider(recent.data?.items ?? []);
  const typesQuery = useQuery({
    queryKey: ['indicator-types'],
    queryFn: ({ signal }) => api.get<IndicatorTypesResponse>('/indicators/types', signal),
    staleTime: 5 * 60_000,
  });

  const healthMutation = useMutation({
    mutationFn: (provider: string) =>
      api.post<HealthCheckResponse>(`/intelligence/providers/${encodeURIComponent(provider)}/health`),
    onMutate: (provider) => {
      setCheckingProvider(provider);
      setHealthError(null);
      setHealthResult(null);
    },
    onSuccess: (data) => {
      setHealthResult(data);
      void queryClient.invalidateQueries({ queryKey: ['intelligence-providers'] });
    },
    onError: (error) => setHealthError(errorMessage(error)),
    onSettled: () => setCheckingProvider(null),
  });

  const providers = providersQuery.data?.providers ?? [];
  const policy = providersQuery.data?.enrichment_policy;
  const results = sortResultsNewestFirst(resultsQuery.data?.items ?? []);
  const configuration = providerConfigurationSummary(providers);
  const resultsSummary = summarizeStoredResults(results);
  const coverageRows = lookupTypeCoverage(typesQuery.data?.types);
  const coverage = coverageSummary(coverageRows);

  const outcomeCounts = { healthy: 0, error: 0, rateLimited: 0, other: 0, recorded: 0 };
  for (const provider of providers) {
    const availability = providerAvailability(provider);
    if (availability.key === 'healthy') {
      outcomeCounts.healthy += 1;
      outcomeCounts.recorded += 1;
    } else if (availability.key === 'error') {
      outcomeCounts.error += 1;
      outcomeCounts.recorded += 1;
    } else if (availability.key === 'rate_limited') {
      outcomeCounts.rateLimited += 1;
      outcomeCounts.recorded += 1;
    } else if (availability.key === 'unknown') {
      outcomeCounts.other += 1;
      outcomeCounts.recorded += 1;
    }
  }

  const providerOptions = Array.from(
    new Set([...providers.map((provider) => provider.provider), ...results.map((row) => row.provider)]),
  ).sort((a, b) => providerLabel(a).localeCompare(providerLabel(b)));
  const verdictOptions = Array.from(
    new Set([...LOOKUP_VERDICTS, ...results.map((row) => (row.verdict || '').toLowerCase()).filter(Boolean)]),
  );
  const filtersActive = Boolean(providerFilter || verdictFilter);

  function runHealthCheck(provider: string) {
    if (healthMutation.isPending) return;
    healthMutation.mutate(provider);
  }

  const refreshing = providersQuery.isFetching || resultsQuery.isFetching || typesQuery.isFetching;

  return (
    <div>
      <PageHeader
        eyebrow="Threat intelligence"
        title="Providers, coverage and lookup activity"
        description="Review provider configuration, lookup coverage and recent results. Configuration alone cannot confirm availability."
        actions={
          <Button
            variant="outline"
            onClick={() => {
              void providersQuery.refetch();
              void resultsQuery.refetch();
              if (filtersActive) void recent.refetch();
              void typesQuery.refetch();
            }}
            loading={refreshing && !providersQuery.isLoading}
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
          </Button>
        }
      />

      <div className="space-y-4">
        <Notice tone="amber" className="flex items-start gap-2">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            Provider verdicts reflect third-party data at lookup time. A <strong>clean</strong> or <strong>unknown</strong>{' '}
            verdict means no adverse listing was reported; it is not proof that an indicator is safe. A failed or skipped
            provider lookup is not clean either. API keys are read from server environment variables only and are never
            shown through the API.
          </span>
        </Notice>

        {providersQuery.isLoading ? <LoadingState label="Loading providers…" /> : null}
        {providersQuery.isError ? (
          <ErrorAlert message={errorMessage(providersQuery.error)} onRetry={() => void providersQuery.refetch()} />
        ) : null}

        {providersQuery.data ? (
          <>
            <section aria-label="Intelligence overview">
              <dl className="grid grid-cols-1 gap-px overflow-hidden rounded-card border border-line bg-line sm:grid-cols-2 xl:grid-cols-4">
                <div className="min-w-0 bg-panel px-3.5 py-3">
                  <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Configured providers</dt>
                  <dd className="mt-1 text-sm font-semibold text-fg">
                    {providers.length ? (
                      <>
                        {configuration.configured.length} of {configuration.total}
                      </>
                    ) : (
                      '—'
                    )}
                  </dd>
                  <p className="mt-0.5 text-2xs leading-relaxed text-fg-muted">
                    Server-side configuration only. It does not confirm provider reachability or uptime.
                  </p>
                </div>
                <div className="min-w-0 bg-panel px-3.5 py-3">
                  <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Last recorded outcomes</dt>
                  <dd className="mt-1 text-sm font-semibold text-fg">
                    {providers.length
                      ? outcomeCounts.recorded
                        ? `${outcomeCounts.healthy} succeeded · ${outcomeCounts.error} failed`
                        : 'None recorded'
                      : '—'}
                  </dd>
                  <p className="mt-0.5 text-2xs leading-relaxed text-fg-muted">
                    Latest stored health check or lookup outcome per configured provider
                    {outcomeCounts.rateLimited || outcomeCounts.other
                      ? ` (${outcomeCounts.rateLimited} rate limited, ${outcomeCounts.other} other)`
                      : ''}
                    . Not an uptime measurement.
                  </p>
                </div>
                <div className="min-w-0 bg-panel px-3.5 py-3">
                  <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Stored results returned</dt>
                  <dd className="mt-1 text-sm font-semibold tabular-nums text-fg">
                    {resultsQuery.isLoading ? '…' : resultsQuery.data ? resultsSummary.rows : '—'}
                  </dd>
                  <p className="mt-0.5 text-2xs leading-relaxed text-fg-muted">
                    Latest {filtersActive ? 'matching ' : ''}results (up to 100)
                    {resultsQuery.data
                      ? `: ${resultsSummary.succeeded} succeeded, ${resultsSummary.failed} failed${resultsSummary.other ? `, ${resultsSummary.other} other` : ''}`
                      : ''}
                    . The API does not expose a global lookup count.
                  </p>
                </div>
                <div className="min-w-0 bg-panel px-3.5 py-3">
                  <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Lookup type coverage</dt>
                  <dd className="mt-1 text-sm font-semibold text-fg">
                    {typesQuery.isLoading
                      ? '…'
                      : typesQuery.data
                        ? `${coverage.available.length} of ${coverage.total} indicator types`
                        : typesQuery.isError
                          ? 'Unavailable'
                          : '—'}
                  </dd>
                  <p className="mt-0.5 text-2xs leading-relaxed text-fg-muted">
                    Available means at least one configured provider supports the type. Other types stay local for static
                    analysis.
                  </p>
                </div>
              </dl>
            </section>

            <section aria-label="Providers">
              <div className="mb-2 flex flex-wrap items-end justify-between gap-2">
                <div>
                  <h2 className="flex items-center gap-2 text-sm font-semibold text-fg">
                    <Database className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Providers
                  </h2>
                  <p className="mt-0.5 text-xs leading-relaxed text-fg-muted">
                    Latest stored lookups come from the 100 most recent results across all providers.
                  </p>
                </div>
              </div>

              {providers.length > 0 && !configuration.configured.length && <Notice tone="amber">No providers configured. Local analysis remains available.</Notice>}
              {providers.length ? (
                <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                  {providers.map((provider) => (
                    <ProviderCard
                      key={provider.provider}
                      provider={provider}
                      latest={latest.find(row => row.provider === provider.provider)}
                      activityStatus={recent.isError ? 'Unavailable' : recent.isPending ? 'Loading…' : 'No row in recent activity'}
                      isAdmin={isAdmin}
                      checkingProvider={checkingProvider}
                      anyPending={healthMutation.isPending}
                      onCheck={runHealthCheck}
                    />
                  ))}
                </div>
              ) : (
                <EmptyState
                  title="No intelligence providers reported"
                  description="The API returned an empty provider list. Enrichment is unavailable until providers are configured on the server; static analysis is unaffected."
                />
              )}

              {healthError ? (
                <ErrorAlert className="mt-3" title="Health check failed" message={plainText(healthError, 400)} />
              ) : null}
              {healthResult ? (
                <Notice tone={providerHealthTone(healthResult.status)} className="mt-3 flex items-start gap-2">
                  <Activity className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>
                    <strong>{providerLabel(healthResult.provider)}:</strong> {providerHealthLabel(healthResult.status)} —{' '}
                    {plainText(healthResult.message, 400) || 'No message returned.'}{' '}
                    <span className="text-2xs opacity-80">({formatDate(healthResult.checked_at)})</span>
                  </span>
                </Notice>
              ) : null}
              {isAdmin ? (
                <p className="mt-2 text-2xs leading-relaxed text-fg-muted">
                  Health checks use fixed, non-customer probe values (for example example.com or 8.8.8.8) and send no
                  uploaded email content or customer indicator values.
                </p>
              ) : null}
            </section>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <KeyRound className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Consent and enrichment policy
                </CardTitle>
                {providersQuery.data.note ? (
                  <p className="mt-1 text-xs leading-relaxed text-fg-muted">{plainText(providersQuery.data.note, 600)}</p>
                ) : null}
              </CardHeader>
              <CardContent className="space-y-2 text-xs leading-relaxed text-fg-secondary">
                <p>
                  <span className="font-semibold text-fg">Consent: </span>
                  {policy?.requires_explicit_consent
                    ? 'Every manual lookup and enrichment requires the analyst to confirm explicit consent before any value is sent to a third party. Nothing is sent automatically when a page opens.'
                    : 'The API did not require an explicit consent flag for enrichment.'}
                </p>
                <p>
                  <span className="font-semibold text-fg">Automatic enrichment: </span>
                  {plainText(policy?.automatic_enrichment_setting, 400) || 'Not reported by the API.'}
                </p>
                <p>
                  <span className="font-semibold text-fg">URL handling: </span>
                  {plainText(policy?.url_query_secrets_note, 500) || 'Not reported by the API.'}
                </p>
              </CardContent>
            </Card>
          </>
        ) : null}

        <section aria-label="Lookup coverage by indicator type" className="card">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ListChecks className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Lookup coverage by indicator type
            </CardTitle>
            <p className="mt-0.5 text-xs leading-relaxed text-fg-muted">
              Derived from the types endpoint. Coverage lists configured providers only; it does not confirm that a
              lookup will succeed.
            </p>
          </CardHeader>
          {typesQuery.isLoading ? (
            <div className="p-4">
              <LoadingState label="Loading lookup coverage…" />
            </div>
          ) : typesQuery.isError ? (
            <div className="p-4">
              <ErrorAlert message={errorMessage(typesQuery.error)} onRetry={() => void typesQuery.refetch()} />
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <caption className="sr-only">Threat-intelligence lookup coverage for each supported indicator type</caption>
                <thead>
                  <tr>
                    <th scope="col">Indicator type</th>
                    <th scope="col">External lookup</th>
                    <th scope="col">Configured providers</th>
                    <th scope="col">Supporting providers</th>
                  </tr>
                </thead>
                <tbody>
                  {coverageRows.map((row) => {
                    const badge = COVERAGE_BADGES[row.state];
                    return (
                      <tr key={row.indicator_type}>
                        <th scope="row" className="px-3 py-2 text-left font-medium normal-case tracking-normal text-fg">
                          {indicatorTypeLabel(row.indicator_type)}
                        </th>
                        <td>
                          <Badge tone={badge.tone}>{badge.label}</Badge>
                        </td>
                        <td className="text-xs text-fg-secondary">{providerListLabel(row.configured_providers)}</td>
                        <td className="text-xs text-fg-secondary">{providerListLabel(row.supporting_providers)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section aria-label="Recent intelligence activity" className="card">
          <CardHeader className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
            <div className="min-w-0">
              <CardTitle className="flex items-center gap-2">
                <Radar className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Recent intelligence activity
              </CardTitle>
              <p className="mt-0.5 max-w-2xl text-xs leading-relaxed text-fg-muted">
                Stored provider results, newest first. Each row links to its indicator detail when the API includes the
                indicator. A provider lookup that failed before a result was stored may not appear here.
              </p>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <div>
                <Label htmlFor="ti-provider-filter">Provider</Label>
                <Select
                  id="ti-provider-filter"
                  value={providerFilter}
                  onChange={(event) => setProviderFilter(event.target.value)}
                  className="h-9 w-36 py-1"
                >
                  <option value="">All providers</option>
                  {providerOptions.map((name) => (
                    <option key={name} value={name}>
                      {providerLabel(name)}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <Label htmlFor="ti-verdict-filter">Verdict</Label>
                <Select
                  id="ti-verdict-filter"
                  value={verdictFilter}
                  onChange={(event) => setVerdictFilter(event.target.value)}
                  className="h-9 w-36 py-1"
                >
                  <option value="">All verdicts</option>
                  {verdictOptions.map((value) => (
                    <option key={value} value={value}>
                      {verdictLabel(value)}
                    </option>
                  ))}
                </Select>
              </div>
            </div>
          </CardHeader>
          {resultsQuery.isLoading ? (
            <div className="p-4">
              <LoadingState label="Loading lookup results…" />
            </div>
          ) : resultsQuery.isError ? (
            <div className="p-4">
              <ErrorAlert message={errorMessage(resultsQuery.error)} onRetry={() => void resultsQuery.refetch()} />
            </div>
          ) : results.length ? (
            <div className="table-wrap">
              <table className="data-table">
                <caption className="sr-only">Recent stored threat-intelligence provider results</caption>
                <thead>
                  <tr>
                    <th scope="col">Indicator</th>
                    <th scope="col">Type</th>
                    <th scope="col">Provider</th>
                    <th scope="col">Status</th>
                    <th scope="col">Reputation verdict</th>
                    <th scope="col">Summary</th>
                    <th scope="col">Looked up</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((row) => {
                    const indicator = row.indicator;
                    const preview = indicator
                      ? previewIndicatorValue(indicator.indicator_value, indicator.indicator_type, 40)
                      : '';
                    return (
                      <tr key={row.id}>
                        <td className="max-w-[20rem] align-top">
                          {indicator ? (
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <Link
                                  to={`/iocs/${indicator.id}`}
                                  className="link font-mono text-xs"
                                  title="Open indicator details"
                                >
                                  {preview}
                                </Link>
                                <CopyButton
                                  value={indicator.indicator_value}
                                  ariaLabel="Copy indicator value"
                                  iconOnly
                                />
                              </div>
                              <div className="mt-1">
                                <SeverityBadge severity={indicator.risk_level} />
                              </div>
                            </div>
                          ) : (
                            <span className="text-xs text-fg-muted">Indicator details unavailable</span>
                          )}
                        </td>
                        <td className="whitespace-nowrap align-top text-xs text-fg-secondary">
                          {indicator ? indicatorTypeLabel(indicator.indicator_type) : '—'}
                        </td>
                        <td className="align-top">
                          <p className="text-xs font-medium text-fg">{providerLabel(row.provider)}</p>
                          <p className="mt-0.5 font-mono text-2xs text-fg-muted">{plainText(row.provider, 60)}</p>
                        </td>
                        <td className="align-top">
                          <StatusBadge value={row.status} label={providerStatusLabel(row.status)} />
                        </td>
                        <td className="align-top">
                          <span title={verdictNote(row.verdict)}>
                            <StatusBadge value={row.verdict} label={verdictLabel(row.verdict)} />
                          </span>
                        </td>
                        <td className="max-w-[24rem] align-top">
                          <p className="break-words text-xs leading-relaxed text-fg-secondary">
                            {plainText(row.summary, 280) || 'No summary returned.'}
                          </p>
                          {row.error ? (
                            <p className="mt-1 break-words text-2xs leading-relaxed text-critical">
                              {plainText(row.error, 240)}
                            </p>
                          ) : null}
                        </td>
                        <td className="whitespace-nowrap align-top text-2xs text-fg-muted">
                          {row.lookup_timestamp ? (
                            <>
                              <time dateTime={row.lookup_timestamp} title={formatRelative(row.lookup_timestamp)}>
                                {formatDate(row.lookup_timestamp)}
                              </time>
                              <span className="block">{formatRelative(row.lookup_timestamp)}</span>
                            </>
                          ) : (
                            'Not recorded'
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="p-4">
              <EmptyState
                title={filtersActive ? 'No stored results match these filters' : 'No provider results stored yet'}
                description={
                  filtersActive ? (
                    'Clear the provider or verdict filter to see all stored provider results.'
                  ) : resultsQuery.data?.total === 0 ? (
                    <>
                      No external lookup results are stored. Open an indicator in the IOC Explorer and choose “Enrich with
                      threat intel”, or run a manual lookup from the IOC Explorer.{' '}
                      {canLookup
                        ? 'Your account can run lookups.'
                        : 'Analyst or administrator access is required to run lookups.'}
                    </>
                  ) : (
                    'No provider results are available for this view.'
                  )
                }
              />
            </div>
          )}
          <div className="space-y-1 border-t border-line px-4 py-2.5 text-2xs leading-relaxed text-fg-muted">
            {resultsQuery.data?.note ? <p>{plainText(resultsQuery.data.note, 500)}</p> : null}
            <p>
              The API returns stored provider results only. Failed or skipped attempts that stored no result are not
              listed, and no complete lookup-attempt history endpoint is exposed. Filtering is applied by the API.
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}
