import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { Filter, RefreshCw, ScrollText, Search, ShieldCheck, X } from 'lucide-react';
import { api, errorMessage, withQuery } from '../lib/api';
import { formatDate } from '../lib/format';
import type { AuditEntry, AuditListResponse } from '../types';
import {
  Badge,
  Button,
  Card,
  ErrorAlert,
  Input,
  JsonBlock,
  Label,
  LoadingState,
  Notice,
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

export function AuditLogsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [searchInput, setSearchInput] = useState(searchParams.get('q') ?? '');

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
        q: searchParams.get('q') || undefined,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
      }),
    [page, pageSize, action, dateFrom, dateTo, searchParams],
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
    patchParams({ q: searchInput.trim() || null });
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
  const hasFilters = Boolean(action || searchParams.get('q') || dateFrom || dateTo);
  const dateRangeInvalid = Boolean(dateFrom && dateTo && dateFrom > dateTo);

  return (
    <div>
      <PageHeader
        eyebrow="Administration"
        title="Audit logs"
        description="Tamper-evident operational trail of sign-ins, uploads, investigations, notes, reports, campaign changes and administrative actions. Passwords, session tokens, API keys and raw email content are never logged."
        actions={
          <Button variant="outline" onClick={() => void query.refetch()} loading={query.isFetching && !query.isLoading}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
          </Button>
        }
      />

      <div className="space-y-4">
        <Notice tone="slate" className="flex items-start gap-2">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            Entries are append-only from the API and are retained according to the audit log retention setting. Dates are interpreted in UTC. Use
            the action list to narrow to a specific event type.
          </span>
        </Notice>

        <div className="grid gap-3 lg:grid-cols-[1fr_18rem]">
          <Card>
            <div className="space-y-3 p-4">
              <form onSubmit={submitSearch} className="flex flex-wrap items-end gap-2">
                <div className="min-w-[16rem] flex-1">
                  <Label htmlFor="audit-q">Search description or action</Label>
                  <div className="relative">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden="true" />
                    <Input
                      id="audit-q"
                      value={searchInput}
                      onChange={(event) => setSearchInput(event.target.value)}
                      placeholder="e.g. login_failed, report_generated, username…"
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
                <p className="text-[11px] text-rose-600">The start date is after the end date. Adjust the range to return results.</p>
              ) : null}
            </div>
          </Card>

          <Card>
            <div className="p-4">
              <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                <Filter className="h-3.5 w-3.5" aria-hidden="true" /> Most frequent actions
              </p>
              {actions.length ? (
                <ul className="mt-2 space-y-1.5">
                  {actions.slice(0, 6).map((item) => (
                    <li key={item.action}>
                      <button
                        type="button"
                        onClick={() => patchParams({ action: action === item.action ? null : item.action })}
                        className={`flex w-full items-center justify-between gap-2 rounded-md px-2 py-1 text-left text-xs transition ${
                          action === item.action ? 'bg-sky-50 text-sky-800' : 'text-slate-600 hover:bg-slate-50'
                        }`}
                      >
                        <span className="truncate font-mono text-[11px]">{item.action}</span>
                        <span className="tabular-nums font-semibold">{item.count}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-2 text-xs text-slate-500">No activity has been recorded yet.</p>
              )}
            </div>
          </Card>
        </div>

        {query.isLoading ? <LoadingState label="Loading audit entries…" /> : null}
        {query.isError ? <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} /> : null}

        {data ? (
          <Card>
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
                        <td className="whitespace-nowrap text-[11px] text-slate-500">
                          <span title={formatDate(entry.timestamp)}>{formatDate(entry.timestamp)}</span>
                        </td>
                        <td>
                          <Badge tone={actionTone(entry.action)} className="font-mono text-[10px]">
                            {entry.action}
                          </Badge>
                        </td>
                        <td className="max-w-[24rem] text-xs leading-relaxed text-slate-700">
                          {entry.description}
                        </td>
                        <td className="whitespace-nowrap text-xs text-slate-600">
                          {entry.user ? (
                            <>
                              <span className="font-medium text-slate-800">{entry.user.username}</span>
                              <span className="mt-0.5 block text-[10px] uppercase tracking-wide text-slate-400">{entry.user.role}</span>
                            </>
                          ) : (
                            <span className="text-slate-400">system</span>
                          )}
                        </td>
                        <td className="text-xs">
                          {entry.investigation_id ? (
                            <Link to={`/investigations/${entry.investigation_id}`} className="link text-[11px]">
                              View investigation
                            </Link>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                        <td className="max-w-[20rem]">
                          {entry.details && Object.keys(entry.details).length ? (
                            <JsonBlock value={entry.details} label="Event details" maxHeight="max-h-48" />
                          ) : (
                            <span className="text-xs text-slate-400">—</span>
                          )}
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={6} className="px-4 py-12 text-center">
                        <ScrollText className="mx-auto h-6 w-6 text-slate-300" aria-hidden="true" />
                        <p className="mt-2 text-sm font-medium text-slate-700">No audit entries match these filters</p>
                        <p className="mt-1 text-xs text-slate-500">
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
            <div className="border-t border-slate-100 px-4 py-2.5 text-[11px] text-slate-500">
              {data.note} Showing {items.length} of {data.total} {data.total === 1 ? 'entry' : 'entries'}
              {action ? ` · action: ${action}` : ''}.
            </div>
          </Card>
        ) : null}
      </div>
    </div>
  );
}
