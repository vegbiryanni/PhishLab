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
  ConfirmDialog,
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
  { value: 'first_seen:desc', label: 'First seen (newest)' },
  { value: 'confidence:desc', label: 'Highest confidence' },
  { value: 'created_at:desc', label: 'Recently created' },
  { value: 'campaign_name:asc', label: 'Name (A → Z)' },
];

const STATUS_TONES: Record<string, string> = {
  potential: 'border-amber-200 bg-amber-50 text-amber-800',
  confirmed: 'border-rose-200 bg-rose-50 text-rose-700',
  monitoring: 'border-sky-200 bg-sky-50 text-sky-700',
  closed: 'border-slate-200 bg-slate-100 text-slate-600',
};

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
      api.post<{ campaigns: number; single_member_campaigns?: number; investigations_considered?: number; message: string }>(
        '/campaigns/rebuild',
        threshold === undefined ? {} : { threshold },
      ),
    onSuccess: (data) => {
      setRebuildOpen(false);
      setThresholdInput('');
      setRebuildMessage(data.message);
      void queryClient.invalidateQueries({ queryKey: ['campaigns'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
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
  const thresholdInvalid = thresholdInput.trim() !== '' && (!Number.isFinite(thresholdValue) || (thresholdValue ?? 0) < 0.3 || (thresholdValue ?? 0) > 1);

  return (
    <div>
      <PageHeader
        eyebrow="Campaign intelligence"
        title="Correlated campaign clusters"
        description="Conservative clusters built from shared technical artifacts such as URLs, attachment hashes, IPs, domains, sender addresses, subject wording and content patterns. Grouping is a correlation hypothesis, not attribution."
        actions={
          <>
            <Button variant="outline" onClick={() => void query.refetch()} loading={query.isFetching && !query.isLoading}>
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
        {rebuildMutation.isError ? (
          <ErrorAlert title="Campaign rebuild failed" message={errorMessage(rebuildMutation.error)} />
        ) : null}

        {data ? (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {STATUS_OPTIONS.map((status) => (
              <button
                key={status}
                type="button"
                onClick={() => patchParams({ status: searchParams.get('status') === status ? null : status })}
                className={`card flex items-center justify-between p-4 text-left transition hover:border-slate-300 hover:shadow-md ${
                  searchParams.get('status') === status ? 'ring-2 ring-sky-400' : ''
                }`}
              >
                <div>
                  <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">{titleCase(status)}</p>
                  <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-950">{data.status_counts[status] ?? 0}</p>
                </div>
                <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${STATUS_TONES[status]}`}>
                  {titleCase(status)}
                </span>
              </button>
            ))}
          </div>
        ) : null}

        <Notice tone="slate">
          {data?.note ??
            'Campaign groupings are potential clusters assembled from shared technical indicators. A grouping is a correlation hypothesis and not attribution; confirm only after analyst review.'}{' '}
          {data ? (
            <span className="font-medium text-slate-700">
              Current correlation threshold: {formatPercent(data.threshold)}. Only investigations with risk score ≥ 20 are eligible.
            </span>
          ) : null}
        </Notice>

        <Card>
          <div className="space-y-3 p-4">
            <form onSubmit={submitSearch} className="flex flex-wrap items-end gap-2">
              <div className="min-w-[16rem] flex-1">
                <Label htmlFor="campaign-search">Search campaigns</Label>
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden="true" />
                  <Input
                    id="campaign-search"
                    value={searchInput}
                    onChange={(event) => setSearchInput(event.target.value)}
                    placeholder="Campaign name, number or description…"
                    className="pl-8"
                  />
                </div>
              </div>
              <Button type="submit" variant="secondary">Search</Button>
              {hasFilters ? (
                <Button variant="ghost" onClick={clearFilters}>
                  <X className="h-4 w-4" aria-hidden="true" /> Clear filters
                </Button>
              ) : null}
            </form>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <Label htmlFor="campaign-status">Status</Label>
                <Select
                  id="campaign-status"
                  value={searchParams.get('status') ?? ''}
                  onChange={(event) => patchParams({ status: event.target.value || null })}
                >
                  <option value="">All statuses</option>
                  {STATUS_OPTIONS.map((status) => <option key={status} value={status}>{titleCase(status)}</option>)}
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
                  {SEVERITY_OPTIONS.map((severity) => <option key={severity} value={severity}>{titleCase(severity)}</option>)}
                </Select>
              </div>
              <div>
                <Label htmlFor="campaign-sort">Sort</Label>
                <Select
                  id="campaign-sort"
                  value={SORT_OPTIONS.some((option) => option.value === activeSort) ? activeSort : 'last_seen:desc'}
                  onChange={(event) => {
                    const [sort, order] = event.target.value.split(':');
                    patchParams({ sort, order });
                  }}
                >
                  {SORT_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
                </Select>
              </div>
              <div>
                <Label htmlFor="campaign-page-size">Rows per page</Label>
                <Select
                  id="campaign-page-size"
                  value={String(params.page_size)}
                  onChange={(event) => patchParams({ page_size: event.target.value })}
                >
                  {[10, 20, 50].map((size) => <option key={size} value={size}>{size}</option>)}
                </Select>
              </div>
            </div>
          </div>
        </Card>

        {query.isLoading ? <LoadingState label="Loading campaigns…" /> : null}
        {query.isError ? <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} /> : null}

        {data ? (
          <Card>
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
                  </tr>
                </thead>
                <tbody>
                  {items.length ? (
                    items.map((campaign: Campaign) => (
                      <tr key={campaign.id}>
                        <td className="max-w-[26rem]">
                          <Link to={`/campaigns/${campaign.id}`} className="link text-xs font-semibold">
                            {campaign.campaign_number}
                          </Link>
                          <p className="mt-0.5 text-sm font-medium text-slate-900">{campaign.campaign_name}</p>
                          {campaign.description ? (
                            <p className="mt-0.5 line-clamp-2 text-[11px] leading-relaxed text-slate-500">{campaign.description}</p>
                          ) : null}
                        </td>
                        <td>
                          <SeverityBadge severity={campaign.severity} />
                        </td>
                        <td className="text-xs font-semibold tabular-nums text-slate-800">{formatPercent(campaign.confidence)}</td>
                        <td><StatusBadge value={campaign.status} /></td>
                        <td>
                          <Badge tone={campaign.member_count > 1 ? 'sky' : 'amber'}>
                            {campaign.member_count} member{campaign.member_count === 1 ? '' : 's'}
                          </Badge>
                        </td>
                        <td className="whitespace-nowrap text-[11px] text-slate-500">{formatDate(campaign.first_seen, false)}</td>
                        <td className="whitespace-nowrap text-[11px] text-slate-500">{formatDate(campaign.last_seen, false)}</td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={7} className="px-4 py-12 text-center">
                        <FolderKanban className="mx-auto h-6 w-6 text-slate-300" aria-hidden="true" />
                        <p className="mt-2 text-sm font-medium text-slate-700">No campaign clusters match these filters</p>
                        <p className="mx-auto mt-1 max-w-lg text-xs leading-relaxed text-slate-500">
                          {hasFilters
                            ? 'Adjust or clear the filters above.'
                            : 'Campaigns appear after completed analyses share enough technical overlap. Administrators can rebuild clusters from scratch or analysts can add investigations manually.'}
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

      <ConfirmDialog
        open={rebuildOpen}
        onOpenChange={(open) => {
          setRebuildOpen(open);
          if (!open) {
            setThresholdInput('');
            rebuildMutation.reset();
          }
        }}
        title="Rebuild all campaign clusters?"
        description={
          <div className="space-y-3">
            <p>
              All existing campaign clusters are recreated from current analysis output. Existing campaign titles, descriptions and
              statuses are reset because campaigns are rebuilt from scratch.
            </p>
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
                placeholder={`Use current setting (${data?.threshold ?? 0.55})`}
              />
              {thresholdInvalid ? (
                <p className="mt-1 text-[11px] text-rose-600">Enter a value between 0.3 and 1.0, or leave blank to use the saved threshold.</p>
              ) : (
                <p className="mt-1 text-[11px] text-slate-500">
                  This run-only override does not change the saved setting. Higher thresholds require stronger overlap.
                </p>
              )}
            </div>
            {rebuildMutation.isError ? <ErrorAlert message={errorMessage(rebuildMutation.error)} /> : null}
          </div>
        }
        confirmLabel="Rebuild campaigns"
        loading={rebuildMutation.isPending}
        onConfirm={confirmRebuild}
      />
    </div>
  );
}
