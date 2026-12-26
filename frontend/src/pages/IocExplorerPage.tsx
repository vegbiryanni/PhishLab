import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Fingerprint,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api, errorMessage, withQuery } from '../lib/api';
import { formatDate, formatRelative, titleCase } from '../lib/format';
import { cn } from '../lib/cn';
import { useAuth } from '../lib/auth-context';
import type {
  EnrichmentResult,
  Indicator,
  IndicatorListResponse,
  IndicatorTypesResponse,
} from '../types';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ErrorAlert,
  Input,
  Label,
  LoadingState,
  Modal,
  Notice,
  PageHeader,
  Pagination,
  Select,
} from '../components/ui';
import { SeverityBadge, StatusBadge } from '../components/shared';
import { CopyButton } from './investigation/investigation-ui';
import {
  ENRICHMENT_STATUSES,
  IOC_PAGE_SIZES,
  IOC_SORT_OPTIONS,
  INDICATOR_TYPES,
  LOOKUP_ELIGIBLE_TYPES,
  RISK_LEVELS,
  activeIocFilterCount,
  describeIocResultRange,
  enrichmentLabel,
  hasActiveIocFilters,
  indicatorTypeLabel,
  interpretLookupOutcome,
  providerStatusLabel,
  verdictLabel,
  iocSortLabel,
  iocSortValue,
  lookupTypeCoverage,
  parseIocSearchParams,
  plainText,
  previewIndicatorValue,
  providerLabel,
  urlHasVisibleRedactions,
  type IocQueryState,
} from '../lib/intel';

const VALUE_MAX_LENGTH = 2048;
const PREVIEW_MAX = 44;

const VALUE_PLACEHOLDERS: Record<string, string> = {
  url: 'https://example.com/login',
  domain: 'example.com',
  ipv4: '203.0.113.10',
  ipv6: '2001:db8::1',
  sha256: '64 hexadecimal characters',
  sha1: '40 hexadecimal characters',
  md5: '32 hexadecimal characters',
  email: 'user@example.com',
  filename: 'invoice.pdf',
};

type SortKey = 'occurrences' | 'risk_level' | 'first_seen' | 'last_seen';

function IndicatorValueCell({ indicator }: { indicator: Indicator }) {
  const [expanded, setExpanded] = useState(false);
  const display = indicator.indicator_value ?? '';
  const preview = previewIndicatorValue(display, indicator.indicator_type, PREVIEW_MAX);
  const canExpand = display.length > PREVIEW_MAX;
  const redacted = urlHasVisibleRedactions(display);
  const normalizedDiffers = Boolean(indicator.normalized_value && indicator.normalized_value !== display);

  return (
    <div className="min-w-0 max-w-[24rem]">
      <div className="flex flex-wrap items-center gap-1.5">
        <Link
          to={`/iocs/${indicator.id}`}
          className={cn('link font-mono text-xs', expanded && 'break-all')}
          title="Open indicator details"
        >
          {expanded ? display : preview}
        </Link>
        <CopyButton value={display} ariaLabel="Copy indicator value" iconOnly />
        {redacted ? <Badge tone="slate">Redacted</Badge> : null}
      </div>
      {canExpand ? (
        <button
          type="button"
          onClick={() => setExpanded((current) => !current)}
          aria-expanded={expanded}
          className="mt-0.5 rounded-sm text-2xs font-medium text-accent underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-1 focus-visible:ring-offset-panel"
        >
          {expanded ? 'Show less' : 'Show full value'}
        </button>
      ) : null}
      {normalizedDiffers ? (
        <p className="mt-0.5 break-all font-mono text-2xs text-fg-muted">
          normalized: {previewIndicatorValue(indicator.normalized_value, indicator.indicator_type, 52)}
        </p>
      ) : null}
    </div>
  );
}

function SortHeader({
  label,
  sortKey,
  state,
  onSort,
}: {
  label: string;
  sortKey: SortKey;
  state: IocQueryState;
  onSort: (key: SortKey) => void;
}) {
  const active = state.sort === sortKey;
  return (
    <th
      scope="col"
      aria-sort={active ? (state.order === 'asc' ? 'ascending' : 'descending') : 'none'}
      data-sort-key={sortKey}
    >
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className="inline-flex items-center gap-1 rounded-sm text-left font-semibold uppercase tracking-label text-fg-secondary hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-1 focus-visible:ring-offset-panel"
      >
        {label}
        {active ? (
          state.order === 'asc' ? (
            <ArrowUp className="h-3 w-3" aria-hidden="true" />
          ) : (
            <ArrowDown className="h-3 w-3" aria-hidden="true" />
          )
        ) : (
          <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />
        )}
      </button>
    </th>
  );
}

export function IocExplorerPage() {
  const { can } = useAuth();
  const canLookup = can('run_intelligence_lookup');
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const parsed = useMemo(() => parseIocSearchParams(searchParams), [searchParams]);
  const { state, query: listParams, ignored } = parsed;

  const [searchInput, setSearchInput] = useState(state.q);
  const [lookupOpen, setLookupOpen] = useState(false);
  const [lookupType, setLookupType] = useState('domain');
  const [lookupValue, setLookupValue] = useState('');
  const [approved, setApproved] = useState('');
  const [feedback, setFeedback] = useState('');
  const [force, setForce] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const lookupInFlight = useRef(false);

  useEffect(() => {
    setSearchInput(state.q);
  }, [state.q]);

  const query = useQuery({
    queryKey: ['indicators', listParams],
    queryFn: ({ signal }) => api.get<IndicatorListResponse>(withQuery('/indicators', listParams), signal),
  });

  const typesQuery = useQuery({
    queryKey: ['indicator-types'],
    queryFn: ({ signal }) => api.get<IndicatorTypesResponse>('/indicators/types', signal),
    staleTime: 5 * 60_000,
  });

  const lookupMutation = useMutation({
    mutationFn: (input: { indicator_type: string; value: string; consent: boolean; force: boolean; providers: string[] }) =>
      api.post<EnrichmentResult>('/indicators/lookup', input),
    onSuccess: (data) => {
      void queryClient.invalidateQueries({ queryKey: ['indicators'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      void queryClient.invalidateQueries({ queryKey: ['intelligence-results'] });
      void queryClient.invalidateQueries({ queryKey: ['intelligence-providers'] });
      setLookupOpen(false);
      setLookupValue('');
      setApproved('');
      setForce(false);
      setLookupError(null);
      const outcome = interpretLookupOutcome(data.results);
      const message = [outcome.title, ...data.results.map(item =>
        `${providerLabel(item.provider)}: ${providerStatusLabel(item.status)}${item.cached ? ' (cached)' : ''}${item.status === 'success' ? ` · ${verdictLabel(item.verdict)}` : ''}`
      )].join(' · ');
      if (data.indicator?.id) {
        void queryClient.invalidateQueries({queryKey: ['indicator', data.indicator.id]});
        navigate(`/iocs/${data.indicator.id}`, {state: {lookup: message}});
      } else setFeedback(message);
    },
    onError: (error) => setLookupError(errorMessage(error)),
    onSettled: () => {
      lookupInFlight.current = false;
    },
  });

  function patchParams(changes: Record<string, string | null>, resetPage = true) {
    const next = new URLSearchParams(searchParams);
    for (const key of ignored) next.delete(key);
    for (const [key, value] of Object.entries(changes)) {
      if (value === null || value === '') next.delete(key);
      else next.set(key, value);
    }
    if (resetPage) next.delete('page');
    setSearchParams(next);
  }

  function removeIgnoredParams() {
    const next = new URLSearchParams(searchParams);
    for (const key of ignored) next.delete(key);
    setSearchParams(next);
  }

  function submitSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const investigation = new FormData(event.currentTarget).get('investigation');
    patchParams({ q: searchInput.trim() || null, investigation_id: String(investigation || '').trim() });
  }

  function clearFilters() {
    setSearchInput('');
    setSearchParams(new URLSearchParams());
  }

  function setSort(sort: string, order: 'asc' | 'desc') {
    if (sort === 'last_seen' && order === 'desc') patchParams({ sort: null, order: null });
    else patchParams({ sort, order });
  }

  function toggleSort(key: SortKey) {
    const nextOrder: 'asc' | 'desc' =
      state.sort === key ? (state.order === 'desc' ? 'asc' : 'desc') : 'desc';
    setSort(key, nextOrder);
  }

  function openLookup() {
    setLookupError(null);
    setApproved('');
    setFeedback('');
    setForce(false);
    setLookupValue('');
    setLookupType('domain');
    lookupInFlight.current = false;
    setLookupOpen(true);
  }

  function handleLookupOpenChange(open: boolean) {
    if (!open && lookupMutation.isPending) return;
    setLookupOpen(open);
    if (!open) {
      setLookupError(null);
      setApproved('');
    }
  }

  function executeLookup() {
    if (lookupInFlight.current || lookupMutation.isPending) return;
    const value = lookupValue.trim();
    if (!value) {
      setLookupError('Enter an indicator value to look up.');
      return;
    }
    if (!consent) {
      setLookupError('Explicit consent is required before sending this value to external providers.');
      return;
    }
    if (!LOOKUP_ELIGIBLE_TYPES.has(lookupType)) {
      setLookupError(`${indicatorTypeLabel(lookupType)} indicators are not sent to external providers.`);
      return;
    }
    lookupInFlight.current = true;
    setLookupError(null);
    setApproved('');
    lookupMutation.mutate({ indicator_type: lookupType, value, consent, force, providers: targets });
  }

  const items = query.data?.items ?? [];
  const facets = query.data?.facets;
  const hasFilters = hasActiveIocFilters(state);
  const filterCount = activeIocFilterCount(state);
  const typeFacet = new Map((facets?.types ?? []).map((facet) => [facet.value, facet.count]));
  const riskFacet = new Map((facets?.risk_levels ?? []).map((facet) => [facet.value, facet.count]));
  const enrichmentFacet = new Map((facets?.enrichment_statuses ?? []).map((facet) => [facet.value, facet.count]));
  const activeSort = iocSortValue(state);
  const knownSort = IOC_SORT_OPTIONS.some((option) => option.value === activeSort);
  const rangeText = query.data
    ? describeIocResultRange(query.data.total, query.data.page, query.data.page_size, items.length)
    : '';
  const lookupEligible = LOOKUP_ELIGIBLE_TYPES.has(lookupType);
  const lookupRow = lookupTypeCoverage(typesQuery.data?.types).find((row) => row.indicator_type === lookupType);
  const targets = lookupRow?.configured_providers.filter(name => lookupRow.supporting_providers.includes(name)) ?? [];
  const ready = lookupEligible && lookupRow?.can_enrich && targets.length > 0 && !typesQuery.isError;
  const scope = JSON.stringify([lookupType, lookupValue, targets]);
  const consent = Boolean(ready && approved === scope);

  return (
    <div>
      <PageHeader
        eyebrow="IOC Explorer"
        title="Indicator repository"
        description="Search indicators from analyzed emails and manual lookups. Open a value to review its sources and provider history."
        actions={
          <>
            <Button
              variant="outline"
              onClick={() => void query.refetch()}
              loading={query.isFetching && !query.isLoading}
            >
              <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
            </Button>
            {canLookup ? (
              <Button onClick={openLookup}>
                <Radar className="h-4 w-4" aria-hidden="true" /> Look up indicator
              </Button>
            ) : null}
          </>
        }
      />

      <div className="space-y-4">
        {feedback && <Notice className="break-words"><span role="status">{feedback}</span></Notice>}
        <Notice tone="slate">
          <strong>Indicator risk</strong> can increase after a provider lookup. Enrichment shows the external lookup state.
          Review the investigation links and provider evidence separately.
          {!canLookup ? ' Analyst or administrator access is required to run manual lookups.' : ''}
        </Notice>

        {ignored.length ? (
          <Notice tone="amber" className="flex flex-wrap items-start justify-between gap-3">
            <span className="flex min-w-0 items-start gap-2">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>
                <strong>Ignored unsupported URL parameters:</strong>{' '}
                <span className="break-all font-mono text-2xs">{ignored.map((key) => plainText(key, 60)).join(', ')}</span>.
                They are not valid filters for the indicator API, so nothing unsupported is sent to the server.
              </span>
            </span>
            <Button size="sm" variant="outline" onClick={removeIgnoredParams}>
              Remove unsupported parameters
            </Button>
          </Notice>
        ) : null}

        <Card>
          <div className="space-y-3 p-4">
            <form onSubmit={submitSearch} role="search" aria-label="Search indicators" className="flex flex-wrap items-end gap-2">
              <div className="min-w-0 basis-full sm:flex-1">
                <Label htmlFor="ioc-search">Search display value</Label>
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted"
                    aria-hidden="true"
                  />
                  <Input
                    id="ioc-search"
                    type="search"
                    value={searchInput}
                    onChange={(event) => setSearchInput(event.target.value)}
                    placeholder="Domain, redacted URL, file hash, IP address…"
                    className="pl-8"
                    maxLength={200}
                    autoComplete="off"
                    spellCheck={false}
                  />
                </div>
              </div>
              <div className="w-full sm:w-56">
                <Label htmlFor="investigation-filter">Investigation ID</Label>
                <Input id="investigation-filter" name="investigation" key={state.investigation_id}
                  defaultValue={state.investigation_id} placeholder="Investigation UUID"
                  pattern="[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}" />
              </div>
              <Button type="submit" variant="secondary">Search</Button>
              {hasFilters ? (
                <Button variant="ghost" onClick={clearFilters}>
                  <X className="h-4 w-4" aria-hidden="true" /> Clear filters
                </Button>
              ) : null}
            </form>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              <div>
                <Label htmlFor="ioc-type">Type</Label>
                <Select
                  id="ioc-type"
                  value={state.indicator_type}
                  onChange={(event) => patchParams({ indicator_type: event.target.value || null })}
                >
                  <option value="">All types</option>
                  {INDICATOR_TYPES.map((type) => {
                    const count = typeFacet.get(type);
                    return (
                      <option key={type} value={type}>
                        {indicatorTypeLabel(type)}
                        {count !== undefined ? ` (${count})` : ''}
                      </option>
                    );
                  })}
                </Select>
              </div>
              <div>
                <Label htmlFor="ioc-risk">Risk level</Label>
                <Select
                  id="ioc-risk"
                  value={state.risk_level}
                  onChange={(event) => patchParams({ risk_level: event.target.value || null })}
                >
                  <option value="">All risk levels</option>
                  {RISK_LEVELS.map((level) => {
                    const count = riskFacet.get(level);
                    return (
                      <option key={level} value={level}>
                        {titleCase(level)}
                        {count !== undefined ? ` (${count})` : ''}
                      </option>
                    );
                  })}
                </Select>
              </div>
              <div>
                <Label htmlFor="ioc-enrichment">Enrichment (external)</Label>
                <Select
                  id="ioc-enrichment"
                  value={state.enrichment_status}
                  onChange={(event) => patchParams({ enrichment_status: event.target.value || null })}
                >
                  <option value="">Any enrichment state</option>
                  {ENRICHMENT_STATUSES.map((status) => {
                    const count = enrichmentFacet.get(status);
                    return (
                      <option key={status} value={status}>
                        {enrichmentLabel(status)}
                        {count !== undefined ? ` (${count})` : ''}
                      </option>
                    );
                  })}
                </Select>
              </div>
              <div>
                <Label htmlFor="ioc-sort">Sort</Label>
                <Select
                  id="ioc-sort"
                  value={activeSort}
                  onChange={(event) => {
                    const [sort, order] = event.target.value.split(':');
                    setSort(sort, order === 'asc' ? 'asc' : 'desc');
                  }}
                >
                  {!knownSort ? <option value={activeSort}>{iocSortLabel(state)}</option> : null}
                  {IOC_SORT_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <Label htmlFor="ioc-page-size">Rows per page</Label>
                <Select
                  id="ioc-page-size"
                  value={String(state.page_size)}
                  onChange={(event) => patchParams({ page_size: event.target.value })}
                >
                  {IOC_PAGE_SIZES.map((size) => (
                    <option key={size} value={size}>
                      {size}
                    </option>
                  ))}
                </Select>
              </div>
            </div>

            <p className="text-2xs leading-relaxed text-fg-muted">
              Counts include the full inventory. Filters and searches appear in the page URL. Use redacted values only.
            </p>

            {state.investigation_id ? (
              <div className="flex flex-wrap items-center gap-2 rounded-control border border-line bg-panel-raised px-3 py-2 text-xs text-fg-secondary">
                <Fingerprint className="h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
                <span className="min-w-0">
                  Linked investigation filter:{' '}
                  <span className="break-all font-mono text-fg">{plainText(state.investigation_id, 80)}</span>
                </span>
                <Button size="sm" variant="outline" onClick={() => patchParams({ investigation_id: null })}>
                  Remove investigation filter
                </Button>
              </div>
            ) : null}
          </div>
        </Card>

        {query.isLoading ? <LoadingState label="Loading indicators…" /> : null}
        {query.isError ? (
          <ErrorAlert
            title="Could not load indicators"
            message={errorMessage(query.error)}
            onRetry={() => void query.refetch()}
          />
        ) : null}

        {query.data && items.length === 0 ? (
          <Card>
            <div className="p-4">
              <div
                className="flex flex-col items-center justify-center rounded-control border border-dashed border-line bg-inset px-4 py-10 text-center"
                role="status"
              >
                <Fingerprint className="h-6 w-6 text-fg-muted" aria-hidden="true" />
                <p className="mt-2 text-sm font-semibold text-fg">
                  {query.data.total ? 'This page is empty' : hasFilters ? 'No indicators match these filters' : 'No indicators stored yet'}
                </p>
                <p className="mt-1 max-w-lg text-xs leading-relaxed text-fg-muted">
                  {hasFilters
                    ? 'Adjust the search or filters above, or clear them to see the full indicator repository.'
                    : 'Indicators appear after an email has been analyzed or when an analyst runs a manual lookup.'}
                </p>
                {query.data.total > 0 && <Button onClick={() => patchParams({})}>First page</Button>}
                {hasFilters ? (
                  <Button className="mt-3" variant="outline" size="sm" onClick={clearFilters}>
                    Clear all filters
                  </Button>
                ) : null}
              </div>
            </div>
            <div className="space-y-1 border-t border-line px-4 py-2.5 text-2xs leading-relaxed text-fg-muted">
              {query.data.note ? <p>{plainText(query.data.note, 500)}</p> : null}
              <p>{rangeText}</p>
            </div>
          </Card>
        ) : null}

        {query.data && items.length > 0 ? (
          <Card>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-3">
              <div className="min-w-0">
                <h2 className="text-sm font-semibold text-fg">Indicator results</h2>
                <p className="mt-0.5 text-xs text-fg-muted" aria-live="polite">
                  {rangeText}
                  {filterCount
                    ? ` · ${filterCount} active filter${filterCount === 1 ? '' : 's'}`
                    : ' · No filters applied'}
                </p>
              </div>
              <p className="text-2xs text-fg-muted">Sorted by {iocSortLabel(state)}</p>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <caption className="sr-only">
                  Indicator repository results. Filters, sorting and pagination are applied by the API.
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Indicator</th>
                    <th scope="col">Type</th>
                    <SortHeader label="Risk" sortKey="risk_level" state={state} onSort={toggleSort} />
                    <th scope="col">Enrichment (external)</th>
                    <SortHeader label="Occurrences" sortKey="occurrences" state={state} onSort={toggleSort} />
                    <SortHeader label="First seen" sortKey="first_seen" state={state} onSort={toggleSort} />
                    <SortHeader label="Last seen" sortKey="last_seen" state={state} onSort={toggleSort} />
                    <th scope="col">Linked</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((indicator) => {
                    const linkedCount = indicator.investigation_ids?.length ?? 0;
                    return (
                      <tr key={indicator.id}>
                        <td className="min-w-[14rem] max-w-[24rem] break-all align-top">
                          <IndicatorValueCell indicator={indicator} />
                        </td>
                        <td className="whitespace-nowrap align-top text-xs text-fg-secondary">
                          {indicatorTypeLabel(indicator.indicator_type)}
                        </td>
                        <td className="align-top">
                          <SeverityBadge severity={indicator.risk_level} />
                        </td>
                        <td className="align-top">
                          <StatusBadge
                            value={indicator.enrichment_status}
                            label={enrichmentLabel(indicator.enrichment_status)}
                          />
                        </td>
                        <td className="align-top text-xs font-semibold tabular-nums text-fg">
                          {indicator.occurrences}
                        </td>
                        <td className="whitespace-nowrap align-top text-2xs text-fg-muted">
                          {indicator.first_seen ? (
                            <time dateTime={indicator.first_seen}>{formatDate(indicator.first_seen, false)}</time>
                          ) : (
                            'Not recorded'
                          )}
                        </td>
                        <td className="whitespace-nowrap align-top text-2xs text-fg-muted">
                          {indicator.last_seen ? (
                            <>
                              <time dateTime={indicator.last_seen} title={formatDate(indicator.last_seen)}>
                                {formatDate(indicator.last_seen, false)}
                              </time>
                              <span className="block">{formatRelative(indicator.last_seen)}</span>
                            </>
                          ) : (
                            'Not recorded'
                          )}
                        </td>
                        <td className="align-top text-xs tabular-nums text-fg-secondary">
                          {linkedCount} investigation{linkedCount === 1 ? '' : 's'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <Pagination
              page={query.data.page}
              pages={query.data.pages}
              total={query.data.total}
              pageSize={query.data.page_size}
              onPageChange={(page) => patchParams({ page: page <= 1 ? null : String(page) }, false)}
            />
            <div className="space-y-1 border-t border-line px-4 py-2.5 text-2xs leading-relaxed text-fg-muted">
              {query.data.note ? <p>{plainText(query.data.note, 500)}</p> : null}
              <p>
                URL display values redact query-string secrets as [REDACTED] before storage. Copy copies the redacted
                display value returned by the API. PhishLab never visits or opens indicator values. Occurrence counts
                reflect distinct linked investigations.
              </p>
            </div>
          </Card>
        ) : null}
      </div>

      <Modal
        open={lookupOpen}
        onOpenChange={handleLookupOpenChange}
        title="Look up an indicator"
        description="Manually submit an indicator value to the configured threat-intelligence providers. Nothing is sent until you explicitly consent. The indicator is saved in the IOC Explorer if it is not already present."
        size="lg"
        footer={
          <>
            <Button
              variant="outline"
              onClick={() => handleLookupOpenChange(false)}
              disabled={lookupMutation.isPending}
            >
              Cancel
            </Button>
            <Button
              loading={lookupMutation.isPending}
              disabled={!consent || !lookupValue.trim() || !lookupEligible}
              onClick={executeLookup}
            >
              {lookupMutation.isPending ? null : <Radar className="h-4 w-4" aria-hidden="true" />} Run lookup
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-[11rem_1fr]">
            <div>
              <Label htmlFor="lookup-type">Indicator type</Label>
              <Select
                id="lookup-type"
                value={lookupType}
                onChange={(event) => {
                  setLookupType(event.target.value);
                  setApproved('');
                  setLookupError(null);
                }}
                disabled={lookupMutation.isPending}
              >
                {INDICATOR_TYPES.map((type) => (
                  <option key={type} value={type}>
                    {indicatorTypeLabel(type)}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <Label htmlFor="lookup-value">Indicator value</Label>
              <Input
                id="lookup-value"
                value={lookupValue}
                onChange={(event) => {
                  setLookupValue(event.target.value);
                  setApproved('');
                  setLookupError(null);
                }}
                placeholder={VALUE_PLACEHOLDERS[lookupType] ?? `Enter a ${indicatorTypeLabel(lookupType)} value`}
                maxLength={VALUE_MAX_LENGTH}
                autoComplete="off"
                spellCheck={false}
                disabled={lookupMutation.isPending}
              />
            </div>
          </div>

          {typesQuery.isLoading ? (
            <p className="text-xs text-fg-muted">Checking which configured providers support this indicator type…</p>
          ) : typesQuery.isError ? (
            <Notice tone="slate">
              Lookup disabled until provider coverage is available.{' '}
              <Button size="sm" variant="outline" onClick={() => void typesQuery.refetch()}>Retry</Button>
            </Notice>
          ) : lookupRow ? (
            <Notice tone={lookupRow.configured_providers.length ? 'sky' : 'amber'} className="flex items-start gap-2">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>
                {lookupRow.configured_providers.length ? (
                  <>
                    <strong>Providers queried for {indicatorTypeLabel(lookupType)}:</strong>{' '}
                    {lookupRow.configured_providers.map((name) => providerLabel(name)).join(', ')}.
                  </>
                ) : lookupRow.supporting_providers.length ? (
                  <>
                    <strong>No configured provider currently supports {indicatorTypeLabel(lookupType)} lookups.</strong>{' '}
                    Supported by {lookupRow.supporting_providers.map((name) => providerLabel(name)).join(', ')}, but not
                    configured on the server.
                  </>
                ) : (
                  <>
                    <strong>No threat-intelligence provider supports {indicatorTypeLabel(lookupType)} lookups.</strong>{' '}
                    This type stays local for static analysis.
                  </>
                )}
                {lookupRow.configured_providers.length && lookupRow.supporting_providers.length ? (
                  <span className="mt-1 block text-2xs text-fg-muted">
                    Supporting providers: {lookupRow.supporting_providers.map((name) => providerLabel(name)).join(', ')}.
                    Unconfigured providers are skipped.
                  </span>
                ) : null}
              </span>
            </Notice>
          ) : null}

          {!lookupEligible ? (
            <Notice tone="amber">
              <strong>{indicatorTypeLabel(lookupType)} indicators are not sent to external providers.</strong> Choose a
              URL, domain, IP address or file hash to run a manual lookup. Email addresses and filenames remain available
              for local static analysis.
            </Notice>
          ) : (
            <Notice tone="amber" className="flex items-start gap-2">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>
                <strong>Third-party transmission:</strong> the indicator value is shared with the configured external
                providers listed above. For URL indicators the full entered URL, including query parameters, is
                transmitted; stored display values redact secrets as [REDACTED], but that redaction does not stop this
                request from sending what you enter. A clean or unknown verdict is not proof of safety.
              </span>
            </Notice>
          )}

          <label className="flex items-start gap-2.5 rounded-control border border-line bg-panel-raised p-3 text-sm text-fg-secondary">
            <Checkbox
              checked={consent}
              onChange={(event) => {
                setApproved(event.target.checked ? scope : '');
                setLookupError(null);
              }}
              className="mt-0.5"
              disabled={lookupMutation.isPending || !ready || !lookupValue.trim()}
            />
            <span>
              I consent to sending this indicator value to the configured external threat-intelligence providers for this
              lookup.
            </span>
          </label>
          <label className="flex items-center gap-2.5 text-xs text-fg-secondary">
            <Checkbox
              checked={force}
              onChange={(event) => setForce(event.target.checked)}
              disabled={lookupMutation.isPending}
            />
            Bypass cached provider results for this lookup
          </label>

          {lookupMutation.isPending ? (
            <p role="status" className="text-xs text-fg-muted">
              Lookup in progress. Duplicate submissions are blocked until the request completes.
            </p>
          ) : null}
          {lookupError ? <ErrorAlert title="Lookup failed" message={lookupError} /> : null}
        </div>
      </Modal>
    </div>
  );
}
