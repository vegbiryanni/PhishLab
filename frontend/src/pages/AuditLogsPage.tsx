import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { Filter, RefreshCw, ScrollText, Search, ShieldCheck, X } from 'lucide-react';
import { api, errorMessage, withQuery } from '../lib/api';
import { formatDate } from '../lib/format';
import type { AuditEntry, AuditListResponse, UsersListResponse } from '../types';
import {
  Badge,
  Button,
  Card,
  ErrorAlert,
  Input,
  JsonBlock,
  Label,
  LoadingState,
  Modal,
  PageHeader,
  Pagination,
  Select,
} from '../components/ui';

const ACTION_TONES: Array<{ prefix: string; tone: 'slate' | 'sky' | 'emerald' | 'amber' | 'rose' | 'indigo' | 'violet' }> = [
  { prefix: 'login_failed', tone: 'rose' },
  { prefix: 'login', tone: 'emerald' },
  { prefix: 'logout', tone: 'slate' },
  { prefix: 'user_', tone: 'violet' },
  { prefix: 'settings_', tone: 'indigo' },
  { prefix: 'analysis_', tone: 'sky' },
  { prefix: 'investigation_', tone: 'sky' },
  { prefix: 'report_', tone: 'amber' },
  { prefix: 'campaign', tone: 'violet' },
  { prefix: 'delete', tone: 'rose' },
];

function actionTone(action: string): 'slate' | 'sky' | 'emerald' | 'amber' | 'rose' | 'indigo' | 'violet' {
  const normalized = action.toLowerCase();
  const match = ACTION_TONES.find((item) => normalized === item.prefix || normalized.startsWith(item.prefix));
  return match?.tone ?? 'slate';
}

function safeDetails(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(safeDetails);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => {
    if (key === 'password_reset' && typeof item === 'boolean') return [key, item];
    const sensitive = /password|secret|token|cookie|session|api.?key|authorization|raw|body|content/i.test(key);
    return [key, sensitive ? '[redacted]' : safeDetails(item)];
  }));
}

function utcDay(daysAgo = 0) {
  return new Date(Date.now() - daysAgo * 86400000).toISOString().slice(0, 10);
}
export function AuditLogsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [searchInput, setSearchInput] = useState(searchParams.get('q') ?? '');
  const [selected, select] = useState<AuditEntry | null>(null);
  const actor = searchParams.get('user_id') ?? '';
  const investigation = searchParams.get('investigation_id') ?? '';
  const directory = useQuery({
    queryKey: ['users', '/users'],
    queryFn: ({signal}) => api.get<UsersListResponse>('/users', signal),
  });
  const users = directory.data?.users ?? [];
  const target = selected?.details?.target_user_id;
  const targetName = selected?.details?.target_username ?? users.find(user => user.id === target)?.username;
  const action = searchParams.get('action') ?? '';
  const dateFrom = searchParams.get('date_from') ?? '';
  const dateTo = searchParams.get('date_to') ?? '';
  const page = Number(searchParams.get('page') ?? '1') || 1;
  const pageSize = Number(searchParams.get('page_size') ?? '25') || 25;

  useEffect(() => {
    setSearchInput(searchParams.get('q') ?? '');
  }, [searchParams]);

  const requestPath = useMemo(
    () =>
      withQuery('/audit-logs', {
        page,
        page_size: pageSize,
        action: action || undefined,
        user_id: actor || undefined,
        investigation_id: investigation || undefined,
        q: searchParams.get('q') || undefined,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
      }),
    [page, pageSize, action, dateFrom, dateTo, searchParams, actor, investigation],
  );

  const query = useQuery({
    queryKey: ['audit-logs', requestPath],
    queryFn: ({ signal }) => api.get<AuditListResponse>(requestPath, signal),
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
    patchParams({ q: searchInput.trim(), investigation_id: String(new FormData(event.currentTarget as HTMLFormElement).get('investigation') ?? '').trim() });
  }

  function clearFilters() {
    setSearchInput('');
    const next = new URLSearchParams();
    if (pageSize !== 25) next.set('page_size', String(pageSize));
    setSearchParams(next);
  }

  const data = query.data;
  const items = data?.items ?? [];
  const actions = data?.actions ?? [];
  const hasFilters = Boolean(actor || investigation || action || searchParams.get('q') || dateFrom || dateTo);
  const dateRangeInvalid = Boolean(dateFrom && dateTo && dateFrom > dateTo);

  return (
    <div>
      <PageHeader
        eyebrow="Administration"
        title="Audit logs"
        description="Review sign-ins, investigation activity and administrative changes. Date filters use UTC."
        actions={
          <Button variant="outline" onClick={() => void query.refetch()} loading={query.isFetching && !query.isLoading}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
          </Button>
        }
      />

      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-fg-muted" />
          {[1, 7, 30].map(days => (
            <Button key={days} size="sm" variant="outline"
              onClick={() => patchParams({date_from: utcDay(days - 1), date_to: utcDay()})}>
              {days === 1 ? 'Today' : `Last ${days} days`}
            </Button>
          ))}
          <Button size="sm" variant="ghost" onClick={() => patchParams({date_from: null, date_to: null})}>All dates</Button>
        </div>
        <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_16rem]">
          <Card>
            <div className="space-y-3 p-4">
              <form onSubmit={submitSearch} className="flex flex-wrap items-end gap-2">
                <div className="min-w-[16rem] flex-1">
                  <Label htmlFor="audit-q">Search description or action</Label>
                  <div className="relative">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted" aria-hidden="true" />
                    <Input
                      id="audit-q"
                      value={searchInput}
                      onChange={(event) => setSearchInput(event.target.value)}
                      placeholder="e.g. login_failed, report_generated, username…"
                      className="pl-8"
                    />
                  </div>
                </div>
                <div className="min-w-0 flex-auto">
                  <Label htmlFor="audit-investigation">Investigation ID</Label>
                  <Input key={investigation} name="investigation" id="audit-investigation" defaultValue={investigation} placeholder="UUID" />
                </div>
                <Button type="submit" variant="secondary">Search</Button>
                {hasFilters ? (
                  <Button variant="ghost" onClick={clearFilters}>
                    <X className="h-4 w-4" aria-hidden="true" /> Clear filters
                  </Button>
                ) : null}
              </form>

              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
                <div>
                  <Label htmlFor="audit-actor">Actor</Label>
                  <Select id="audit-actor" value={actor} onChange={e => patchParams({user_id: e.target.value})}>
                    <option value="">All actors</option>
                    {users.map(user => <option key={user.id} value={user.id}>{user.username}</option>)}
                    {actor && !users.some(user => user.id === actor) && <option value={actor}>{actor}</option>}
                  </Select>
                </div>
                <div>
                  <Label htmlFor="audit-action">Action</Label>
                  <Select
                    id="audit-action"
                    value={action}
                    onChange={(event) => patchParams({ action: event.target.value || null })}
                  >
                    <option value="">All actions</option>
                    {actions.map((item) => (
                      <option key={item.action} value={item.action}>
                        {item.action} ({item.count})
                      </option>
                    ))}
                    {action && !actions.some((item) => item.action === action) ? (
                      <option value={action}>{action}</option>
                    ) : null}
                  </Select>
                </div>
                <div>
                  <Label htmlFor="audit-from">From date (UTC)</Label>
                  <Input
                    id="audit-from"
                    type="date"
                    value={dateFrom}
                    onChange={(event) => patchParams({ date_from: event.target.value || null })}
                  />
                </div>
                <div>
                  <Label htmlFor="audit-to">To date (UTC)</Label>
                  <Input
                    id="audit-to"
                    type="date"
                    value={dateTo}
                    onChange={(event) => patchParams({ date_to: event.target.value || null })}
                  />
                </div>
                <div>
                  <Label htmlFor="audit-page-size">Rows per page</Label>
                  <Select
                    id="audit-page-size"
                    value={String(pageSize)}
                    onChange={(event) => patchParams({ page_size: event.target.value })}
                  >
                    {[25, 50, 100, 200].map((size) => (
                      <option key={size} value={size}>{size}</option>
                    ))}
                  </Select>
                </div>
              </div>
              {dateRangeInvalid ? (
                <p className="text-[11px] text-critical">The start date is after the end date. Adjust the range to return results.</p>
              ) : null}
            </div>
          </Card>

          <Card>
            <div className="p-4">
              <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-fg-muted">
                <Filter className="h-3.5 w-3.5" /> Frequent actions · all records
              </p>
              {actions.length ? (
                <ul className="mt-2 space-y-1.5">
                  {actions.slice(0, 6).map((item) => (
                    <li key={item.action}>
                      <button
                        type="button"
                        onClick={() => patchParams({ action: action === item.action ? null : item.action })}
                        className={`flex w-full items-center justify-between gap-2 rounded-md px-2 py-1 text-left text-xs transition ${
                          action === item.action ? 'bg-inset text-accent' : 'text-fg-secondary hover:bg-panel-hover'
                        }`}
                      >
                        <span className="truncate font-mono text-[11px]">{item.action}</span>
                        <span className="tabular-nums font-semibold">{item.count}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-2 text-xs text-fg-muted">No activity has been recorded yet.</p>
              )}
            </div>
          </Card>
        </div>

        {query.isLoading ? <LoadingState label="Loading audit entries…" /> : null}
        {query.isError ? <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} /> : null}

        {data ? (
          <Card>
            <h2 role="status" className="p-4 text-sm font-semibold">{data.total} events · newest first</h2>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Action</th>
                    <th>Description</th>
                    <th>Actor</th>
                    <th>Context</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {items.length ? (
                    items.map((entry: AuditEntry) => (
                      <tr key={entry.id}>
                        <td className="whitespace-nowrap text-[11px] text-fg-muted">
                          <span title={formatDate(entry.timestamp)}>{formatDate(entry.timestamp)}</span>
                        </td>
                        <td>
                          <Badge tone={actionTone(entry.action)} className="font-mono text-[10px]">
                            {entry.action}
                          </Badge>
                        </td>
                        <td className="max-w-[24rem] text-xs leading-relaxed text-fg-secondary">
                          {entry.description}
                        </td>
                        <td className="whitespace-nowrap text-xs text-fg-secondary">
                          {entry.user ? (
                            <>
                              <span className="font-medium text-fg">{entry.user.username}</span>
                              <span className="mt-0.5 block text-[10px] uppercase tracking-wide text-fg-muted">{entry.user.role}</span>
                            </>
                          ) : (
                            <span className="text-fg-muted">{entry.user_id || "Unattributed"}</span>
                          )}
                        </td>
                        <td className="text-xs">
                          {entry.investigation_id ? (
                            <Link to={`/investigations/${entry.investigation_id}`} className="link text-[11px]">
                              View investigation
                            </Link>
                          ) : (
                            <span className="text-fg-muted">—</span>
                          )}
                        </td>
                        <td className="max-w-[20rem]">
                          <Button size="sm" variant="outline" onClick={() => select(entry)}>Inspect</Button>
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={6} className="px-4 py-12 text-center">
                        <ScrollText className="mx-auto h-6 w-6 text-fg-muted" aria-hidden="true" />
                        <p className="mt-2 text-sm font-medium text-fg-secondary">No audit entries match these filters</p>
                        <p className="mt-1 text-xs text-fg-muted">
                          {dateRangeInvalid
                            ? 'Fix the date range above.'
                            : hasFilters
                              ? 'Adjust or clear the filters above.'
                              : 'Activity will appear here as users sign in and work with investigations.'}
                        </p>
                        {hasFilters ? (
                          <Button className="mt-3" size="sm" variant="outline" onClick={clearFilters}>
                            Clear filters
                          </Button>
                        ) : null}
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
              onPageChange={(nextPage) => patchParams({ page: String(nextPage) }, false)}
            />
            <div className="border-t border-line px-4 py-2.5 text-[11px] text-fg-muted">
              {data.note} Showing {items.length} of {data.total} {data.total === 1 ? 'entry' : 'entries'}
              {action ? ` · action: ${action}` : ''}.
            </div>
          </Card>
        ) : null}
      </div>
      {selected && <Modal open onOpenChange={() => select(null)} title={selected.action}
        description={formatDate(selected.timestamp)} size="lg">
        <div className="space-y-4 break-words text-sm">
          <p>{selected.description}</p>
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-3 break-all text-xs">
            <dt>Event ID</dt><dd>{selected.id}</dd>
            <dt>Actor</dt><dd>{selected.user?.username ?? selected.user_id ?? 'Unattributed'}</dd>
            {target && <><dt>Target account</dt><dd>{String(targetName ?? 'Unknown')} · {String(target)}</dd></>}
            {selected.investigation_id && <><dt>Investigation</dt><dd>
              <Link className="link" to={`/investigations/${selected.investigation_id}`}>{selected.investigation_id}</Link>
            </dd></>}
          </dl>
          {selected.details?.changes && <JsonBlock label="Recorded changes" value={safeDetails(selected.details.changes)} />}
          <JsonBlock label="Event metadata" value={safeDetails(selected.details ?? {})} />
          <div className="flex flex-wrap gap-2">
            {selected.user_id && <Button variant="outline" onClick={() => {
              patchParams({user_id: selected.user_id}); select(null);
            }}>Filter by actor</Button>}
            {selected.investigation_id && <Button variant="outline" onClick={() => {
              patchParams({investigation_id: selected.investigation_id}); select(null);
            }}>Filter by investigation</Button>}
          </div>
        </div>
      </Modal>}
    </div>
  );
}
