import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  GitCompareArrows,
  RefreshCw,
  Search,
  Upload,
  X,
} from 'lucide-react';
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  useReactTable,
  type RowSelectionState,
} from '@tanstack/react-table';
import { api, errorMessage, withQuery } from '../lib/api';
import { useAuth } from '../lib/auth-context';
import { formatDate, formatPercent, humanize, titleCase } from '../lib/format';
import { cn } from '../lib/cn';
import type { CompareResponse, InvestigationSummary, Paginated } from '../types';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  EmptyState,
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
import { RiskScoreBadge, StatusBadge } from '../components/shared';

const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'informational'];
const STATUS_OPTIONS = ['new', 'triage', 'investigating', 'resolved', 'false_positive', 'closed'];
const ANALYSIS_OPTIONS = ['queued', 'processing', 'completed', 'completed_with_warnings', 'failed'];
const PRIORITY_OPTIONS = ['urgent', 'high', 'medium', 'low'];

const FILTER_KEYS = ['q', 'severity', 'status', 'analysis_status', 'priority', 'assigned', 'campaign_id', 'sender_domain'] as const;

const FILTER_LABELS: Record<(typeof FILTER_KEYS)[number], string> = {
  q: 'Search',
  severity: 'Severity',
  status: 'Status',
  analysis_status: 'Analysis',
  priority: 'Priority',
  assigned: 'Assignment',
  campaign_id: 'Campaign',
  sender_domain: 'Sender domain',
};

const SORT_OPTIONS = [
  { value: 'created_at:desc', label: 'Newest first' },
  { value: 'created_at:asc', label: 'Oldest first' },
  { value: 'risk_score:desc', label: 'Highest risk first' },
  { value: 'risk_score:asc', label: 'Lowest risk first' },
  { value: 'severity:desc', label: 'Severity (high → low)' },
  { value: 'updated_at:desc', label: 'Recently updated' },
];

const columnHelper = createColumnHelper<InvestigationSummary>();

function buildParams(searchParams: URLSearchParams): Record<string, string | number> {
  const params: Record<string, string | number> = {
    page: Number(searchParams.get('page') ?? '1') || 1,
    page_size: Number(searchParams.get('page_size') ?? '20') || 20,
    sort: searchParams.get('sort') ?? 'created_at',
    order: searchParams.get('order') ?? 'desc',
  };
  for (const key of ['q', 'severity', 'status', 'analysis_status', 'priority', 'assigned', 'campaign_id', 'sender_domain']) {
    const value = searchParams.get(key);
    if (value) params[key] = value;
  }
  return params;
}

function CompareDialog({
  leftId,
  rightId,
  open,
  onOpenChange,
}: {
  leftId: string | null;
  rightId: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const compareQuery = useQuery({
    queryKey: ['investigation-compare', leftId, rightId],
    queryFn: ({ signal }) =>
      api.get<CompareResponse>(withQuery('/investigations/compare', { left_id: leftId, right_id: rightId }), signal),
    enabled: open && Boolean(leftId && rightId),
  });
  const data = compareQuery.data;

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="Compare investigations"
      description="Side-by-side technical overlap with a correlation hypothesis score. Shared infrastructure is not attribution."
      size="xl"
      footer={
        <Button variant="outline" onClick={() => onOpenChange(false)}>
          Close
        </Button>
      }
    >
      {compareQuery.isLoading ? <LoadingState label="Comparing investigations…" /> : null}
      {compareQuery.isError ? (
        <ErrorAlert message={errorMessage(compareQuery.error)} onRetry={() => void compareQuery.refetch()} />
      ) : null}
      {data ? (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {[data.left, data.right].map((inv, index) => (
              <div key={inv.id} className="rounded-control border border-line bg-inset p-3">
                <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                  {index === 0 ? 'Left' : 'Right'} investigation
                </p>
                <Link to={`/investigations/${inv.id}`} className="link mt-1 inline-block text-sm font-semibold">
                  {inv.investigation_number}
                </Link>
                <p className="mt-0.5 truncate text-xs text-fg-secondary" title={inv.email_subject}>
                  {inv.email_subject || '(no subject)'}
                </p>
                <div className="mt-2">
                  <RiskScoreBadge score={inv.risk_score} severity={inv.severity} />
                </div>
              </div>
            ))}
          </div>

          <div
            className={cn(
              'rounded-control border p-4',
              data.similarity.qualifies_for_campaign ? 'border-line bg-panel-raised' : 'border-line bg-inset',
            )}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-sm font-semibold text-fg">
                Correlation similarity: {formatPercent(data.similarity.score)}
              </p>
              <StatusBadge
                value={data.similarity.qualifies_for_campaign ? 'potential' : 'clean'}
                label={
                  data.similarity.qualifies_for_campaign
                    ? 'Qualifies for campaign correlation'
                    : 'Below campaign threshold'
                }
              />
            </div>
            <p className="mt-1 text-xs leading-relaxed text-fg-secondary">{data.similarity.reason}</p>
            <p className="mt-1 text-2xs text-fg-muted">
              Threshold {formatPercent(data.similarity.threshold)} · risk delta{' '}
              {data.risk_delta > 0 ? '+' : ''}
              {data.risk_delta} · {data.grouped_together ? 'already grouped together' : 'not grouped together'}
            </p>
            {data.similarity.signal_labels.length ? (
              <ul className="mt-2 flex flex-wrap gap-1.5">
                {data.similarity.signal_labels.map((label) => (
                  <li
                    key={label}
                    className="rounded-full border border-line bg-panel px-2 py-0.5 text-2xs text-fg-secondary"
                  >
                    {label}
                  </li>
                ))}
              </ul>
            ) : null}
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {Object.entries(data.shared).map(([key, values]) => (
              <div key={key} className="rounded-control border border-line p-3">
                <p className="text-xs font-semibold text-fg">
                  {humanize(key)}{' '}
                  <span className="ml-1 rounded-full bg-panel-raised px-1.5 text-2xs text-fg-secondary">
                    {values.length}
                  </span>
                </p>
                {values.length ? (
                  <ul className="mt-1.5 space-y-1">
                    {values.slice(0, 12).map((value) => (
                      <li key={value} className="break-all font-mono text-2xs text-fg-secondary">
                        {value}
                      </li>
                    ))}
                    {values.length > 12 ? (
                      <li className="text-2xs text-fg-muted">+{values.length - 12} more</li>
                    ) : null}
                  </ul>
                ) : (
                  <p className="mt-1 text-2xs text-fg-muted">None shared.</p>
                )}
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            {[
              { label: 'Shared rules', rules: data.findings.shared_rules },
              { label: 'Only left', rules: data.findings.only_left_rules },
              { label: 'Only right', rules: data.findings.only_right_rules },
            ].map((group) => (
              <div key={group.label} className="rounded-control border border-line p-3">
                <p className="text-xs font-semibold text-fg">
                  {group.label} ({group.rules.length})
                </p>
                {group.rules.length ? (
                  <p className="mt-1 break-words font-mono text-2xs leading-relaxed text-fg-secondary">
                    {group.rules.join(', ')}
                  </p>
                ) : (
                  <p className="mt-1 text-2xs text-fg-muted">None.</p>
                )}
              </div>
            ))}
          </div>

          <Notice tone="slate">{data.methodology}</Notice>
        </div>
      ) : null}
    </Modal>
  );
}

function CampaignChip({ campaign }: { campaign: NonNullable<InvestigationSummary['campaign']> }) {
  return (
    <Link
      to={`/campaigns/${campaign.id}`}
      className="mt-1 inline-flex min-w-0 max-w-full items-center rounded-full border border-line bg-panel-raised px-1.5 py-0.5 text-2xs font-medium text-campaign transition-colors duration-fast hover:bg-panel-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
    >
      <span className="min-w-0 truncate">
        {campaign.campaign_number} · {campaign.campaign_name}
      </span>
    </Link>
  );
}

function PriorityNote({ priority }: { priority: string }) {
  return (
    <span className="text-2xs text-fg-muted">
      priority <span className="font-medium text-fg-secondary">{humanize(priority)}</span>
    </span>
  );
}

export function InvestigationsPage() {
  const { can } = useAuth();
  const canUpload = can('upload_email');
  const [searchParams, setSearchParams] = useSearchParams();
  const [rowSelection, setRowSelection] = useState<RowSelectionState>({});
  const [compareOpen, setCompareOpen] = useState(false);
  const [searchInput, setSearchInput] = useState(searchParams.get('q') ?? '');

  const params = useMemo(() => buildParams(searchParams), [searchParams]);
  const paramsKey = JSON.stringify(params);

  useEffect(() => {
    setSearchInput(searchParams.get('q') ?? '');
  }, [searchParams]);

  useEffect(() => {
    setRowSelection({});
  }, [paramsKey]);

  const query = useQuery({
    queryKey: ['investigations', params],
    queryFn: ({ signal }) =>
      api.get<Paginated<InvestigationSummary>>(withQuery('/investigations', params), signal),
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
    const next = new URLSearchParams();
    setSearchParams(next);
  }

  const items = query.data?.items ?? [];
  const selectedIds = Object.keys(rowSelection).filter((id) => rowSelection[id]);
  const selectedCount = selectedIds.length;
  const activeSort = `${params.sort}:${params.order}`;
  const activeFilters = FILTER_KEYS.flatMap((key) => {
    const value = searchParams.get(key);
    return value ? [{ key, value }] : [];
  });
  const hasFilters = activeFilters.length > 0;

  const columns = useMemo(
    () => [
      columnHelper.display({
        id: 'select',
        header: () => <span className="sr-only">Select for comparison</span>,
        cell: ({ row }) => (
          <Checkbox
            aria-label={`Select ${row.original.investigation_number} for comparison`}
            checked={row.getIsSelected()}
            disabled={!row.getCanSelect()}
            onChange={row.getToggleSelectedHandler()}
          />
        ),
      }),
      columnHelper.accessor('investigation_number', {
        header: 'Investigation',
        cell: (info) => {
          const inv = info.row.original;
          return (
            <div className="min-w-[10.5rem] max-w-[20rem]">
              <Link to={`/investigations/${inv.id}`} className="link text-xs font-semibold">
                {inv.investigation_number}
              </Link>
              <p className="mt-0.5 truncate text-xs font-medium text-fg-secondary" title={inv.email_subject}>
                {inv.email_subject || '(no subject)'}
              </p>
              <div className="flex flex-wrap items-center gap-1">
                {inv.campaign ? <CampaignChip campaign={inv.campaign} /> : null}
                {inv.tags.slice(0, 2).map((tag) => (
                  <Badge key={tag} tone="slate" className="mt-1">
                    {tag}
                  </Badge>
                ))}
                {inv.tags.length > 2 ? (
                  <span className="mt-1 text-2xs text-fg-muted">+{inv.tags.length - 2} tags</span>
                ) : null}
              </div>
            </div>
          );
        },
      }),
      columnHelper.accessor('sender', {
        header: 'Sender',
        cell: (info) => (
          <div className="max-w-[11rem]">
            <p className="truncate font-mono text-2xs text-fg-secondary" title={info.getValue()}>
              {info.getValue() || '—'}
            </p>
            {info.row.original.sender_domain ? (
              <p className="truncate text-2xs text-fg-muted">{info.row.original.sender_domain}</p>
            ) : null}
          </div>
        ),
      }),
      columnHelper.accessor('risk_score', {
        header: 'Risk',
        cell: (info) => (
          <RiskScoreBadge score={info.row.original.risk_score} severity={info.row.original.severity} />
        ),
      }),
      columnHelper.accessor('status', {
        header: 'Status',
        cell: (info) => (
          <div className="space-y-1">
            <StatusBadge value={info.getValue()} />
            <div>
              <PriorityNote priority={info.row.original.priority} />
            </div>
          </div>
        ),
      }),
      columnHelper.accessor('analysis_status', {
        header: 'Analysis',
        cell: (info) => (
          <div>
            <StatusBadge value={info.getValue()} />
            {info.row.original.analysis_error ? (
              <p
                className="mt-1 max-w-[10rem] truncate text-2xs text-critical"
                title={info.row.original.analysis_error}
              >
                analysis error
              </p>
            ) : null}
          </div>
        ),
      }),
      columnHelper.display({
        id: 'assignee',
        header: 'Assigned',
        cell: (info) => (
          <span className="text-xs text-fg-secondary">
            {info.row.original.assigned_user ? (
              info.row.original.assigned_user.username
            ) : (
              <span className="text-fg-muted">Unassigned</span>
            )}
          </span>
        ),
      }),
      columnHelper.accessor('created_at', {
        header: 'Received',
        cell: (info) => (
          <span className="whitespace-nowrap text-2xs text-fg-muted">
            {formatDate(info.getValue(), false)}
          </span>
        ),
      }),
    ],
    [],
  );

  const table = useReactTable({
    data: items,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getRowId: (row) => row.id,
    enableRowSelection: (row) => Boolean(rowSelection[row.id]) || selectedCount < 2,
    state: { rowSelection },
    onRowSelectionChange: setRowSelection,
    manualPagination: true,
    pageCount: query.data?.pages ?? 1,
  });

  const from = query.data && items.length ? (query.data.page - 1) * query.data.page_size + 1 : 0;
  const to = query.data && items.length ? from + items.length - 1 : 0;
  const showEmpty = Boolean(query.data) && items.length === 0;

  return (
    <div>
      <PageHeader
        eyebrow="Investigations"
        title="Investigation workspace"
        description="Every uploaded email becomes an investigation with explainable findings, linked indicators and a response workflow. Select two investigations to compare their technical overlap."
        actions={
          <>
            <Button variant="outline" onClick={() => void query.refetch()} loading={query.isFetching}>
              <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
            </Button>
            <Button disabled={selectedCount !== 2} onClick={() => setCompareOpen(true)}>
              <GitCompareArrows className="h-4 w-4" aria-hidden="true" /> Compare selected ({selectedCount}/2)
            </Button>
          </>
        }
      />

      <Card className="mb-4">
        <div className="space-y-3 p-4">
          <form onSubmit={submitSearch} className="flex flex-wrap items-end gap-2" role="search" aria-label="Search investigations">
            <div className="min-w-[14rem] flex-1">
              <Label htmlFor="inv-search">Search</Label>
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted"
                  aria-hidden="true"
                />
                <Input
                  id="inv-search"
                  type="search"
                  value={searchInput}
                  onChange={(event) => setSearchInput(event.target.value)}
                  placeholder="Subject, sender, domain, recipient, number, tag…"
                  className="pl-9"
                />
              </div>
            </div>
            <Button type="submit" variant="secondary">
              Search
            </Button>
            {hasFilters ? (
              <Button variant="ghost" onClick={clearFilters}>
                <X className="h-4 w-4" aria-hidden="true" /> Clear all filters
              </Button>
            ) : null}
          </form>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
            <div>
              <Label htmlFor="filter-severity">Severity</Label>
              <Select
                id="filter-severity"
                value={searchParams.get('severity') ?? ''}
                onChange={(event) => patchParams({ severity: event.target.value || null })}
              >
                <option value="">All severities</option>
                {SEVERITY_OPTIONS.map((value) => (
                  <option key={value} value={value}>
                    {titleCase(value)}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <Label htmlFor="filter-status">Workflow status</Label>
              <Select
                id="filter-status"
                value={searchParams.get('status') ?? ''}
                onChange={(event) => patchParams({ status: event.target.value || null })}
              >
                <option value="">All statuses</option>
                <option value="open">Open (not resolved/closed)</option>
                <option value="closed">Closed group (resolved/false positive/closed)</option>
                {STATUS_OPTIONS.map((value) => (
                  <option key={value} value={value}>
                    {humanize(value)}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <Label htmlFor="filter-analysis">Analysis status</Label>
              <Select
                id="filter-analysis"
                value={searchParams.get('analysis_status') ?? ''}
                onChange={(event) => patchParams({ analysis_status: event.target.value || null })}
              >
                <option value="">Any analysis state</option>
                {ANALYSIS_OPTIONS.map((value) => (
                  <option key={value} value={value}>
                    {humanize(value)}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <Label htmlFor="filter-priority">Priority</Label>
              <Select
                id="filter-priority"
                value={searchParams.get('priority') ?? ''}
                onChange={(event) => patchParams({ priority: event.target.value || null })}
              >
                <option value="">Any priority</option>
                {PRIORITY_OPTIONS.map((value) => (
                  <option key={value} value={value}>
                    {humanize(value)}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <Label htmlFor="filter-assigned">Assignment</Label>
              <Select
                id="filter-assigned"
                value={searchParams.get('assigned') ?? ''}
                onChange={(event) => patchParams({ assigned: event.target.value || null })}
              >
                <option value="">Anyone</option>
                <option value="me">Assigned to me</option>
                <option value="unassigned">Unassigned</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="filter-sort">Sort</Label>
              <Select
                id="filter-sort"
                value={SORT_OPTIONS.some((option) => option.value === activeSort) ? activeSort : 'created_at:desc'}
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
          </div>

          {activeFilters.length ? (
            <div className="flex flex-wrap items-center gap-1.5" aria-label="Active filters">
              <span className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Active</span>
              {activeFilters.map(({ key, value }) => (
                <button
                  key={key}
                  type="button"
                  aria-label={`Remove ${FILTER_LABELS[key].toLowerCase()} filter ${value}`}
                  onClick={() => patchParams({ [key]: null })}
                  className="inline-flex items-center gap-1 rounded-full border border-line bg-panel-raised px-2 py-0.5 text-2xs font-medium text-accent transition-colors duration-fast hover:bg-panel-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                >
                  {FILTER_LABELS[key]}: {key === 'q' ? value : key === 'campaign_id' ? value : humanize(value)}
                  <X className="h-3 w-3" aria-hidden="true" />
                </button>
              ))}
            </div>
          ) : null}

          {searchParams.get('campaign_id') ? (
            <div className="flex flex-wrap items-center gap-2 text-xs text-fg-secondary">
              Filtered to one campaign.
              <Button size="sm" variant="outline" onClick={() => patchParams({ campaign_id: null })}>
                Remove campaign filter
              </Button>
            </div>
          ) : null}
        </div>
      </Card>

      {query.isLoading ? <LoadingState label="Loading investigations…" /> : null}
      {query.isError ? (
        <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
      ) : null}

      {showEmpty ? (
        <Card>
          {hasFilters ? (
            <EmptyState
              title="No investigations match these filters"
              description="Your search or active filters returned no investigations. Adjust them, remove one below, or clear everything to see the full queue."
              action={
                <Button variant="outline" onClick={clearFilters}>
                  Reset filters
                </Button>
              }
              className="m-4"
            />
          ) : (
            <EmptyState
              title="No investigations yet"
              description={
                canUpload
                  ? 'Upload an .eml message from Email Analysis to parse its headers, URLs, attachments and content patterns, then score the risk.'
                  : 'Ask an analyst or administrator to upload an email. Once analyzed, investigations appear here with risk, severity and status.'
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
              className="m-4"
            />
          )}
        </Card>
      ) : null}

      {query.data && items.length > 0 ? (
        <>
          <Card role="region" aria-label="Investigation results" className="min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-3">
              <p className="text-xs text-fg-secondary" role="status">
                Showing {from}–{to} of {query.data.total} investigations
              </p>
              {selectedCount > 0 ? (
                <div className="flex items-center gap-2">
                  <span className="text-xs font-medium text-accent">{selectedCount} selected for comparison</span>
                  <Button variant="ghost" size="sm" onClick={() => setRowSelection({})}>
                    Clear selection
                  </Button>
                </div>
              ) : (
                <span className="text-2xs text-fg-muted">Check up to two rows to compare</span>
              )}
            </div>

            <div className="table-wrap hidden lg:block">
              <table className="data-table" aria-label="Investigations">
                <thead>
                  {table.getHeaderGroups().map((headerGroup) => (
                    <tr key={headerGroup.id}>
                      {headerGroup.headers.map((header) => {
                        const isSortable = header.column.id === 'risk_score' || header.column.id === 'created_at';
                        return (
                          <th
                            key={header.id}
                            scope="col"
                            className={header.column.id === 'select' ? 'w-10' : undefined}
                          >
                            {isSortable ? (
                              <button
                                type="button"
                                aria-label={
                                  header.column.id === 'risk_score'
                                    ? 'Sort by risk score'
                                    : 'Sort by received date'
                                }
                                className="inline-flex items-center gap-1 rounded-sm uppercase tracking-label transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                                onClick={() => {
                                  const sortKey = header.column.id === 'risk_score' ? 'risk_score' : 'created_at';
                                  const nextOrder =
                                    params.sort === sortKey && params.order === 'desc' ? 'asc' : 'desc';
                                  patchParams({ sort: sortKey, order: nextOrder });
                                }}
                              >
                                {flexRender(header.column.columnDef.header, header.getContext())}
                                {params.sort === header.column.id ? (
                                  params.order === 'desc' ? (
                                    <ArrowDown className="h-3 w-3" aria-hidden="true" />
                                  ) : (
                                    <ArrowUp className="h-3 w-3" aria-hidden="true" />
                                  )
                                ) : (
                                  <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />
                                )}
                              </button>
                            ) : (
                              flexRender(header.column.columnDef.header, header.getContext())
                            )}
                          </th>
                        );
                      })}
                    </tr>
                  ))}
                </thead>
                <tbody>
                  {table.getRowModel().rows.map((row) => (
                    <tr
                      key={row.id}
                      className={cn(
                        'transition-colors duration-fast hover:bg-panel-hover focus-within:bg-panel-hover',
                        row.getIsSelected() && 'bg-panel-hover shadow-[inset_3px_0_rgb(var(--pl-accent))]',
                      )}
                    >
                      {row.getVisibleCells().map((cell) => (
                        <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <ul
              role="list"
              aria-label="Investigation results compact view"
              className="divide-y divide-line lg:hidden"
            >
              {items.map((inv) => {
                const row = table.getRowModel().rows.find((candidate) => candidate.original.id === inv.id);
                const selected = Boolean(row?.getIsSelected());
                const selectable = row ? row.getCanSelect() : false;
                return (
                  <li key={inv.id} className={cn('p-4', selected && 'bg-panel-hover shadow-[inset_3px_0_rgb(var(--pl-accent))]')}>
                    <div className="flex items-start gap-3">
                      <Checkbox
                        aria-label={`Select ${inv.investigation_number} for comparison`}
                        className="mt-1"
                        checked={selected}
                        disabled={!selectable}
                        onChange={row?.getToggleSelectedHandler()}
                      />
                      <div className="min-w-0 flex-1 space-y-2">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0">
                            <Link
                              to={`/investigations/${inv.id}`}
                              className="link font-mono text-xs font-semibold"
                            >
                              {inv.investigation_number}
                            </Link>
                            <Link
                              to={`/investigations/${inv.id}`}
                              className="mt-0.5 block text-sm font-semibold text-fg hover:text-accent focus-visible:outline-none focus-visible:underline"
                            >
                              {inv.email_subject || '(no subject)'}
                            </Link>
                          </div>
                          <RiskScoreBadge score={inv.risk_score} severity={inv.severity} />
                        </div>

                        <div className="min-w-0">
                          <p className="truncate font-mono text-2xs text-fg-secondary">{inv.sender || '—'}</p>
                          {inv.sender_domain ? (
                            <p className="truncate text-2xs text-fg-muted">{inv.sender_domain}</p>
                          ) : null}
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                          <StatusBadge value={inv.status} />
                          <StatusBadge value={inv.analysis_status} />
                          <PriorityNote priority={inv.priority} />
                        </div>

                        {inv.campaign ? <CampaignChip campaign={inv.campaign} /> : null}

                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-2xs text-fg-muted">
                          <span>Received {formatDate(inv.created_at, false)}</span>
                          <span>
                            Assigned:{' '}
                            <span className="text-fg-secondary">
                              {inv.assigned_user ? inv.assigned_user.username : 'Unassigned'}
                            </span>
                          </span>
                        </div>
                        {inv.analysis_error ? (
                          <p className="text-2xs text-critical">Analysis error: {inv.analysis_error}</p>
                        ) : null}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ul>

            <Pagination
              page={query.data.page}
              pages={query.data.pages}
              total={query.data.total}
              pageSize={query.data.page_size}
              onPageChange={(page) => patchParams({ page: String(page) }, false)}
            />
          </Card>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-2xs text-fg-muted">
            <span>
              Select up to two investigations to compare. Changing filters clears the current selection.
            </span>
            <label className="inline-flex items-center gap-1.5">
              Rows per page
              <Select
                aria-label="Rows per page"
                className="h-8 w-20 py-1 text-xs"
                value={String(params.page_size)}
                onChange={(event) => patchParams({ page_size: event.target.value })}
              >
                {[10, 20, 50].map((size) => (
                  <option key={size} value={size}>
                    {size}
                  </option>
                ))}
              </Select>
            </label>
          </div>
        </>
      ) : null}

      <CompareDialog
        open={compareOpen}
        onOpenChange={setCompareOpen}
        leftId={selectedIds[0] ?? null}
        rightId={selectedIds[1] ?? null}
      />
    </div>
  );
}
