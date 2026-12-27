import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { FolderKanban, GitBranch, RefreshCw, Search, X } from 'lucide-react';
import { api, errorMessage, withQuery } from '../lib/api';
import { formatDate, formatPercent, titleCase } from '../lib/format';
import { useAuth } from '../lib/auth-context';
import type { Campaign, CampaignListResponse } from '../types';
import {
  Badge,
  Button,
  Card,
  Modal,
  ErrorAlert,
  Input,
  Label,
  LoadingState,
  Notice,
  PageHeader,
  Pagination,
  Select,
} from '../components/ui';
import { SeverityBadge, StatusBadge } from '../components/shared';

const STATUS_OPTIONS = ['potential', 'confirmed', 'monitoring', 'closed'];
const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'informational'];
const SORT_OPTIONS = [
  { value: 'last_seen:desc', label: 'Last seen (newest)' },
  { value: 'last_seen:asc', label: 'Last seen (oldest)' },
  { value: 'first_seen:asc', label: 'First seen (oldest)' },
  { value: 'confidence:asc', label: 'Lowest confidence' },
  { value: 'created_at:asc', label: 'Earliest created' },
  { value: 'campaign_name:desc', label: 'Name (Z → A)' },
  { value: 'first_seen:desc', label: 'First seen (newest)' },
  { value: 'confidence:desc', label: 'Highest confidence' },
  { value: 'created_at:desc', label: 'Recently created' },
  { value: 'campaign_name:asc', label: 'Name (A → Z)' },
];

export function CampaignsPage() {
  const { me } = useAuth();
  const isAdmin = me?.role === 'admin';
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const [searchInput, setSearchInput] = useState(searchParams.get('q') ?? '');
  const [rebuildOpen, setRebuildOpen] = useState(false);
  const [thresholdInput, setThresholdInput] = useState('');
  const [rebuildMessage, setRebuildMessage] = useState<string | null>(null);

  const params = useMemo(() => {
    const next: Record<string, string | number> = {
      page: Number(searchParams.get('page') ?? '1') || 1,
      page_size: Number(searchParams.get('page_size') ?? '20') || 20,
      sort: searchParams.get('sort') ?? 'last_seen',
      order: searchParams.get('order') ?? 'desc',
    };
    for (const key of ['q', 'status', 'severity']) {
      const value = searchParams.get(key);
      if (value) next[key] = value;
    }
    return next;
  }, [searchParams]);

  useEffect(() => {
    setSearchInput(searchParams.get('q') ?? '');
  }, [searchParams]);

  const query = useQuery({
    queryKey: ['campaigns', params],
    queryFn: ({ signal }) => api.get<CampaignListResponse>(withQuery('/campaigns', params), signal),
  });

  const rebuildMutation = useMutation({
    mutationFn: (threshold: number | undefined) =>
      api.post<{
        campaigns: number;
        single_member_campaigns?: number;
        investigations_considered?: number;
        message: string;
      }>('/campaigns/rebuild', threshold === undefined ? {} : { threshold }),
    onSuccess: (data) => {
      setRebuildOpen(false);
      setThresholdInput('');
      setRebuildMessage(data.message);
      clearFilters();
      for (const key of [
        'campaigns',
        'campaign',
        'campaign-graph',
        'dashboard',
        'investigations',
        'investigation',
        'investigation-overview',
        'investigation-timeline',
      ]) {
        void queryClient.invalidateQueries({ queryKey: [key] });
      }
    },
  });

  function patchParams(changes: Record<string, string | null>, resetPage = true) {
    const next = new URLSearchParams(searchParams);
    for (const [key, value] of Object.entries(changes)) {
      if (value === null || value === '') next.delete(key);
      else next.set(key, value);
    }
    if (resetPage) next.delete('page');
    setSearchParams(next);
  }

  function submitSearch(event: FormEvent) {
    event.preventDefault();
    patchParams({ q: searchInput.trim() || null });
  }

  function clearFilters() {
    setSearchInput('');
    setSearchParams(new URLSearchParams());
  }

  function confirmRebuild() {
    if (rebuildMutation.isPending || !isAdmin) return;
    if (thresholdInput.trim()) {
      const value = Number(thresholdInput);
      if (!Number.isFinite(value) || value < 0.3 || value > 1) return;
      rebuildMutation.mutate(value);
    } else {
      rebuildMutation.mutate(undefined);
    }
  }

  const data = query.data;
  const items = data?.items ?? [];
  const hasFilters = ['q', 'status', 'severity'].some((key) => searchParams.get(key));
  const activeSort = `${params.sort}:${params.order}`;
  const thresholdValue = thresholdInput.trim() ? Number(thresholdInput) : undefined;
  const thresholdInvalid =
    thresholdInput.trim() !== '' &&
    (!Number.isFinite(thresholdValue) || (thresholdValue ?? 0) < 0.3 || (thresholdValue ?? 0) > 1);

  return (
    <div>
      <PageHeader
        title="Campaign intelligence"
        description="Review grouped emails, inspect shared evidence and track decisions. Shared infrastructure alone cannot identify an attacker."
        actions={
          <>
            <Button
              variant="outline"
              onClick={() => void query.refetch()}
              loading={query.isFetching && !query.isLoading}
            >
              <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
            </Button>
            {isAdmin ? (
              <Button
                variant="outline"
                onClick={() => {
                  setRebuildOpen(true);
                  setRebuildMessage(null);
                }}
              >
                <GitBranch className="h-4 w-4" aria-hidden="true" /> Rebuild campaigns
              </Button>
            ) : null}
          </>
        }
      />

      <div className="space-y-4">
        {rebuildMessage ? <Notice tone="sky">{rebuildMessage}</Notice> : null}
        <Card>
          {data && (
            <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
              <span className="mr-2 text-xs font-medium text-fg-muted">All campaigns by status</span>
              {STATUS_OPTIONS.map((status) => (
                <button
                  key={status}
                  type="button"
                  onClick={() => patchParams({ status: searchParams.get('status') === status ? null : status })}
                  aria-pressed={params.status === status}
                  className="flex items-center gap-2 rounded-control border border-line px-3 py-2 text-xs text-fg-secondary hover:bg-panel-hover focus-visible:ring-2 focus-visible:ring-accent aria-pressed:border-accent aria-pressed:bg-panel-hover aria-pressed:text-accent"
                >
                  {titleCase(status)} <strong className="tabular-nums">{data.status_counts[status] ?? 0}</strong>
                </button>
              ))}
              <span className="ml-auto text-xs text-fg-muted">
                Correlation threshold <strong className="text-fg">{formatPercent(data.threshold)}</strong>
              </span>
            </div>
          )}
          <div className="space-y-3 p-4">
            <form onSubmit={submitSearch} className="flex flex-wrap items-end gap-2">
              <div className="min-w-0 basis-full sm:flex-1">
                <Label htmlFor="campaign-search">Search campaigns</Label>
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted"
                    aria-hidden="true"
                  />
                  <Input
                    id="campaign-search"
                    maxLength={200}
                    value={searchInput}
                    onChange={(event) => setSearchInput(event.target.value)}
                    placeholder="Campaign name, number or description…"
                    className="pl-8"
                  />
                </div>
              </div>
              <Button type="submit" variant="secondary">
                Search
              </Button>
              {hasFilters ? (
                <Button variant="ghost" onClick={clearFilters}>
                  <X className="h-4 w-4" aria-hidden="true" /> Clear filters
                </Button>
              ) : null}
            </form>

            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <div>
                <Label htmlFor="campaign-status">Status</Label>
                <Select
                  id="campaign-status"
                  value={searchParams.get('status') ?? ''}
                  onChange={(event) => patchParams({ status: event.target.value || null })}
                >
                  <option value="">All statuses</option>
                  {STATUS_OPTIONS.map((status) => (
                    <option key={status} value={status}>
                      {titleCase(status)}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <Label htmlFor="campaign-severity">Severity</Label>
                <Select
                  id="campaign-severity"
                  value={searchParams.get('severity') ?? ''}
                  onChange={(event) => patchParams({ severity: event.target.value || null })}
                >
                  <option value="">All severities</option>
                  {SEVERITY_OPTIONS.map((severity) => (
                    <option key={severity} value={severity}>
                      {titleCase(severity)}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <Label htmlFor="campaign-sort">Sort</Label>
                <Select
                  id="campaign-sort"
                  value={
                    SORT_OPTIONS.some((option) => option.value === activeSort) ? activeSort : 'last_seen:desc'
                  }
                  onChange={(event) => {
                    const [sort, order] = event.target.value.split(':');
                    patchParams({ sort, order });
                  }}
                >
                  {SORT_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <Label htmlFor="campaign-page-size">Rows per page</Label>
                <Select
                  id="campaign-page-size"
                  value={String(params.page_size)}
                  onChange={(event) => patchParams({ page_size: event.target.value })}
                >
                  {Array.from(new Set([10, 20, 50, 100, Number(params.page_size)])).map((size) => (
                    <option key={size} value={size}>
                      {size}
                    </option>
                  ))}
                </Select>
              </div>
            </div>
          </div>
        </Card>

        {query.isLoading ? <LoadingState label="Loading campaigns…" /> : null}
        {query.isError ? (
          <>
            <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
            <Button variant="outline" onClick={clearFilters}>
              Reset view
            </Button>
          </>
        ) : null}

        {data ? (
          <Card>
            <h2 aria-live="polite" className="px-4 py-3 text-sm font-semibold text-fg">
              {data.total} campaign{data.total === 1 ? '' : 's'}
              {hasFilters ? ' matching filters' : ''}
            </h2>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Campaign</th>
                    <th>Severity</th>
                    <th>Confidence</th>
                    <th>Status</th>
                    <th>Members</th>
                    <th>First seen</th>
                    <th>Last seen</th>
                    <th>Relationships</th>
                  </tr>
                </thead>
                <tbody>
                  {items.length ? (
                    items.map((campaign: Campaign) => (
                      <tr key={campaign.id}>
                        <td className="min-w-[14rem] max-w-[24rem] break-words">
                          <Link to={`/campaigns/${campaign.id}`} className="link text-xs font-semibold">
                            {campaign.campaign_number}
                          </Link>
                          <p className="mt-0.5 line-clamp-2 text-sm font-medium text-fg">
                            {campaign.campaign_name}
                          </p>
                          {campaign.description ? (
                            <p className="mt-0.5 line-clamp-1 text-2xs text-fg-muted">{campaign.description}</p>
                          ) : null}
                        </td>
                        <td>
                          <SeverityBadge severity={campaign.severity} />
                        </td>
                        <td className="text-xs font-semibold tabular-nums">
                          {formatPercent(campaign.confidence)}
                        </td>
                        <td>
                          <StatusBadge value={campaign.status} />
                        </td>
                        <td>
                          <Badge tone={campaign.member_count > 1 ? 'sky' : 'slate'}>
                            {campaign.member_count} member{campaign.member_count === 1 ? '' : 's'}
                          </Badge>
                        </td>
                        <td className="whitespace-nowrap text-xs">{formatDate(campaign.first_seen, false)}</td>
                        <td className="whitespace-nowrap text-xs">{formatDate(campaign.last_seen, false)}</td>
                        <td>
                          <Link
                            aria-label={`Graph for ${campaign.campaign_number}`}
                            className="link inline-flex items-center gap-1 text-xs"
                            to={`/campaigns/${campaign.id}?view=graph`}
                          >
                            <GitBranch className="h-4 w-4" />
                            Graph
                          </Link>
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={8} className="px-4 py-12 text-center">
                        <FolderKanban className="mx-auto h-6 w-6 text-fg-muted" aria-hidden="true" />
                        <p className="mt-2 text-sm font-medium text-fg">
                          {data.total
                            ? 'No campaigns on this page'
                            : hasFilters
                              ? 'No campaigns match these filters'
                              : 'No campaigns yet'}
                        </p>
                        {data.page > 1 && <Button onClick={() => patchParams({})}>First page</Button>}
                        <p className="mx-auto mt-1 max-w-lg text-xs leading-relaxed text-fg-muted">
                          {hasFilters
                            ? 'Adjust or clear the filters above.'
                            : 'Completed investigations can start a campaign or join an existing group.'}
                        </p>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <Pagination
              page={data.page}
              pages={data.pages}
              total={data.total}
              pageSize={data.page_size}
              onPageChange={(page) => patchParams({ page: String(page) }, false)}
            />
          </Card>
        ) : null}
      </div>

      <Modal
        open={rebuildOpen}
        onOpenChange={(open) => {
          if (rebuildMutation.isPending) return;
          setRebuildOpen(open);
          if (!open) {
            setThresholdInput('');
            rebuildMutation.reset();
          }
        }}
        title="Rebuild all campaign clusters?"
        description="This affects all campaigns, including those outside the current filters."
        footer={
          <>
            <Button
              variant="outline"
              disabled={rebuildMutation.isPending}
              onClick={() => {
                setRebuildOpen(false);
                setThresholdInput('');
                rebuildMutation.reset();
              }}
            >
              Cancel
            </Button>
            <Button
              variant="danger"
              disabled={thresholdInvalid}
              loading={rebuildMutation.isPending}
              onClick={confirmRebuild}
            >
              Confirm rebuild
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Notice tone="rose">
            Rebuilding replaces all groupings. Campaign titles, descriptions and statuses will reset. Manual
            memberships and existing campaign links may be lost. Investigations are kept.
          </Notice>
          <div>
            <Label htmlFor="rebuild-threshold">Optional custom correlation threshold (0.3 – 1.0)</Label>
            <Input
              id="rebuild-threshold"
              type="number"
              min={0.3}
              max={1}
              step={0.05}
              value={thresholdInput}
              onChange={(event) => setThresholdInput(event.target.value)}
              placeholder="Use the saved threshold"
            />
            {thresholdInvalid ? (
              <p role="alert" className="mt-1 text-xs text-critical">
                Enter a value between 0.3 and 1.0, or leave blank to use the saved threshold.
              </p>
            ) : (
              <p className="mt-1 text-xs text-fg-muted">
                This run-only override does not change the saved setting. Higher thresholds require stronger
                overlap.
              </p>
            )}
          </div>
          {rebuildMutation.isError ? <ErrorAlert message={errorMessage(rebuildMutation.error)} /> : null}
        </div>
      </Modal>
    </div>
  );
}
