import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Download,
  FileSearch,
  FileText,
  Fingerprint,
  Network,
  Paperclip,
  Search,
  StickyNote,
  Users,
} from 'lucide-react';
import { api, downloadFile, errorMessage, withQuery } from '../lib/api';
import { formatBytes, formatDate, humanize, titleCase } from '../lib/format';
import type { SearchResponse } from '../types';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ErrorAlert,
  Input,
  LoadingState,
  Notice,
  PageHeader,
} from '../components/ui';
import { RiskScoreBadge, SeverityBadge, StatusBadge } from '../components/shared';

const RESULT_LIMIT = 15;

function GroupCount({ shown, total }: { shown: number; total: number }) {
  return (
    <span className="text-[11px] font-normal text-fg-muted">
      {shown}
      {total > shown ? ` of ${total}` : ''} {total === 1 ? 'match' : 'matches'}
    </span>
  );
}

export function SearchPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const q = (searchParams.get('q') ?? '').trim().replace(/\s+/g, ' ');
  const [input, setInput] = useState(q);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [integrity,setIntegrity] = useState('');

  useEffect(() => {
    setInput(q);
  }, [q]);

  const requestPath = useMemo(() => withQuery('/search', { q, limit: RESULT_LIMIT }), [q]);

  const query = useQuery({
    queryKey: ['search', requestPath],
    queryFn: ({ signal }) => api.get<SearchResponse>(requestPath, signal),
    enabled: q.length >= 2 && q.length <= 120,
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    const term = input.trim().replace(/\s+/g, ' ');
    if (term.length < 2 || term.length > 120) return;
    setSearchParams({ q: term });
  }

  async function handleDownload(reportId: string, reportType: string, investigationNumber: string | null) {
    setDownloadingId(reportId);
    setDownloadError(null);
    setIntegrity('');
    try {
      const {metadata}=await api.get<{metadata:{sha256?:string}}>(`/reports/${reportId}`);
      const result=await downloadFile(
        `/reports/${reportId}/download`,
        `phishlab-${investigationNumber ?? 'report'}-${reportType}.${reportType === 'stix' ? 'json' : reportType}`,
        metadata?.sha256,
      );
      setIntegrity(`${investigationNumber ?? 'Report'} · ${reportType.toUpperCase()}: ${result}`);
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
    } catch (error) {
      setDownloadError(errorMessage(error));
    } finally {
      setDownloadingId(null);
    }
  }

  const data = query.data;
  const groups = data?.groups;
  const nonEmpty = groups
    ? (Object.entries(groups) as Array<[keyof NonNullable<typeof groups>, NonNullable<typeof groups>[keyof NonNullable<typeof groups>]]>).filter(
        ([, group]) => group.total > 0 && group.items.length > 0,
      )
    : [];
  const category = nonEmpty.find(([key]) => key === searchParams.get('category'))?.[0];
  const show = (key: string) => !category || category === key;
  return (
    <div>
      <PageHeader
        eyebrow="Workspace"
        title="Global search"
        description="Find investigations, indicators, campaigns and related evidence you can access."
      />

      <div className="space-y-4">
        <Card>
          <CardContent>
            <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
              <div className="min-w-[16rem] flex-1">
                <label htmlFor="search-page-input" className="field-label">
                  Search term
                </label>
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted" aria-hidden="true" />
                  <Input
                    id="search-page-input"
                    maxLength={120}
                    value={input}
                    onChange={(event) => setInput(event.target.value)}
                    placeholder="Subject, sender domain, indicator value, campaign name, note text…"
                    className="pl-8"
                    autoFocus
                  />
                </div>
              </div>
              <Button type="submit" disabled={input.trim().length < 2}>
                <Search className="h-4 w-4" aria-hidden="true" /> Search
              </Button>
            </form>
            <p className="mt-2 text-[11px] text-fg-muted">
              Enter at least two characters. Search matches stored metadata, indicator display values, note text and report metadata — it does
              not search raw email bodies or attachment contents.
            </p>
          </CardContent>
        </Card>

        {q.length > 120 ? <Notice tone="amber">Use 2 to 120 characters for your search.</Notice> : q.length < 2 ? (
          <Notice tone="slate">Enter a search term of at least two characters to see results.</Notice>
        ) : query.isLoading ? (
          <LoadingState label="Searching…" />
        ) : query.isError ? (
          <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
        ) : data ? (
          <>
            {!!nonEmpty.length && <nav aria-label="Search categories" className="flex flex-wrap gap-2">
              <Button size="sm" variant={!category ? 'secondary' : 'ghost'} aria-pressed={!category}
                onClick={() => setSearchParams({q})}>All results · {data.total}</Button>
              {nonEmpty.map(([key, group]) => <Button key={key} size="sm"
                variant={category === key ? 'secondary' : 'ghost'} aria-pressed={category === key}
                onClick={() => setSearchParams({q, category: key})}>
                {titleCase(key)} · {group.total}
              </Button>)}
            </nav>}
            <p role="status" className="break-all text-xs text-fg-muted">{data.total} matches for “{q}” · {data.note}</p>
            {downloadError ? <ErrorAlert title="Download failed" message={downloadError} /> : null}
            {integrity && <Notice tone="sky"><span role="status">{integrity}</span></Notice>}

            {nonEmpty.length === 0 ? (
              <Card>
                <CardContent className="py-12 text-center">
                  <Search className="mx-auto h-6 w-6 text-fg-muted" aria-hidden="true" />
                  <p className="mt-2 text-sm font-semibold text-fg-secondary">No matches for “{data.query}”</p>
                  <p className="mx-auto mt-1 max-w-lg text-xs leading-relaxed text-fg-muted">
                    Try a shorter term, a domain or sender address, or an indicator value. Some result categories are only visible to
                    analysts and administrators.
                  </p>
                </CardContent>
              </Card>
            ) : (
              <div className="space-y-4">
                {show('investigations') && groups?.investigations.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <FileSearch className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Investigations{' '}
                        <GroupCount shown={groups.investigations.items.length} total={groups.investigations.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-line">
                      {groups.investigations.items.map((inv) => (
                        <Link
                          key={inv.id}
                          to={`/investigations/${inv.id}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-panel-hover"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-accent">{inv.investigation_number}</p>
                            <p className="mt-0.5 truncate text-xs text-fg">{inv.email_subject || '(no subject)'}</p>
                            <p className="mt-0.5 truncate font-mono text-[11px] text-fg-muted">{inv.sender || '—'}</p>
                          </div>
                          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                            <RiskScoreBadge score={inv.risk_score} severity={inv.severity} />
                            <StatusBadge value={inv.status} />
                            <StatusBadge value={inv.analysis_status} />
                          </div>
                        </Link>
                      ))}
                    </div>
                  </Card>
                ) : null}

                {show('indicators') && groups?.indicators.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Fingerprint className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Indicators{' '}
                        <GroupCount shown={groups.indicators.items.length} total={groups.indicators.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-line">
                      {groups.indicators.items.map((indicator) => (
                        <Link
                          key={indicator.id}
                          to={`/iocs/${indicator.id}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-panel-hover"
                        >
                          <div className="min-w-0">
                            <p className="break-all font-mono text-[11px] text-fg">{indicator.indicator_value}</p>
                            <p className="mt-0.5 text-[11px] text-fg-muted">
                              {titleCase(indicator.indicator_type)} · {indicator.occurrences} linked investigation
                              {indicator.occurrences === 1 ? '' : 's'}
                            </p>
                          </div>
                          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                            <SeverityBadge severity={indicator.risk_level} />
                            <StatusBadge
                              value={indicator.enrichment_status}
                              label={titleCase(humanize(indicator.enrichment_status))}
                            />
                          </div>
                        </Link>
                      ))}
                    </div>
                  </Card>
                ) : null}

                {show('campaigns') && groups?.campaigns.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Network className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Campaigns{' '}
                        <GroupCount shown={groups.campaigns.items.length} total={groups.campaigns.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-line">
                      {groups.campaigns.items.map((campaign) => (
                        <Link
                          key={campaign.id}
                          to={`/campaigns/${campaign.id}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-panel-hover"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-fg">
                              <span className="mr-1.5 font-mono text-[11px] text-accent">{campaign.campaign_number}</span>
                              {campaign.campaign_name}
                            </p>
                            {campaign.description ? (
                              <p className="mt-0.5 line-clamp-1 text-[11px] text-fg-muted">{campaign.description}</p>
                            ) : null}
                          </div>
                          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                            <SeverityBadge severity={campaign.severity} />
                            <StatusBadge value={campaign.status} />
                            <Badge tone="slate">{campaign.member_count} member{campaign.member_count === 1 ? '' : 's'}</Badge>
                          </div>
                        </Link>
                      ))}
                    </div>
                  </Card>
                ) : null}

                {show('notes') && groups?.notes.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <StickyNote className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Analyst notes{' '}
                        <GroupCount shown={groups.notes.items.length} total={groups.notes.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-line">
                      {groups.notes.items.map((note) => (
                        <Link
                          key={note.id}
                          to={`/investigations/${note.investigation_id}/notes`}
                          className="block px-4 py-2.5 transition hover:bg-panel-hover"
                        >
                          <p className="text-[11px] font-semibold text-accent">
                            {note.investigation_number ?? 'Investigation'}
                            <span className="ml-1.5 font-normal text-fg-muted">
                              · {note.email_subject || '(no subject)'}
                            </span>
                          </p>
                          <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-fg-secondary">{note.excerpt}</p>
                          <p className="mt-1 text-[11px] text-fg-muted">
                            {note.author ?? 'unknown author'} · {formatDate(note.created_at)}
                          </p>
                        </Link>
                      ))}
                    </div>
                  </Card>
                ) : null}

                {show('attachments') && groups?.attachments.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Paperclip className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Attachments{' '}
                        <GroupCount shown={groups.attachments.items.length} total={groups.attachments.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-line">
                      {groups.attachments.items.map((attachment) => (
                        <Link
                          key={attachment.id}
                          to={`/investigations/${attachment.investigation_id}/attachments`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-panel-hover"
                        >
                          <div className="min-w-0">
                            <p className="truncate text-xs font-semibold text-fg">{attachment.filename}</p>
                            <p className="mt-0.5 text-[11px] text-fg-muted">
                              {attachment.investigation_number ?? 'Investigation'} · {titleCase(humanize(attachment.detected_file_type))} ·{' '}
                              {formatBytes(attachment.file_size)}
                            </p>
                            <p className="mt-0.5 break-all font-mono text-[10px] text-fg-muted">sha256 {attachment.sha256}</p>
                          </div>
                          <SeverityBadge severity={attachment.risk_level} />
                        </Link>
                      ))}
                    </div>
                  </Card>
                ) : null}

                {show('reports') && groups?.reports.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <FileText className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Reports{' '}
                        <GroupCount shown={groups.reports.items.length} total={groups.reports.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-line">
                      {groups.reports.items.map((report) => (
                        <div key={report.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-fg">
                              <Badge tone="sky" className="mr-1.5">{report.report_type.toUpperCase()}</Badge>
                              {report.investigation_number ?? 'Investigation'}
                            </p>
                            <p className="mt-0.5 text-[11px] text-fg-muted">{formatDate(report.created_at)}</p>
                          </div>
                          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                            <Link
                              to={`/investigations/${report.investigation_id}/reports`}
                              className="link text-[11px]"
                            >
                              View investigation
                            </Link>
                            <Button
                              size="sm"
                              variant="outline"
                              loading={downloadingId === report.id}
                              disabled={downloadingId !== null && downloadingId !== report.id}
                              onClick={() => void handleDownload(report.id, report.report_type, report.investigation_number)}
                            >
                              <Download className="h-3.5 w-3.5" aria-hidden="true" /> Download
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </Card>
                ) : null}

                {show('users') && groups?.users.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Users className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Users{' '}
                        <GroupCount shown={groups.users.items.length} total={groups.users.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-line">
                      {groups.users.items.map((user) => (
                        <Link
                          key={user.id}
                          to={`/users?q=${encodeURIComponent(user.username)}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-panel-hover"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-fg">{user.username}</p>
                            <p className="mt-0.5 truncate text-[11px] text-fg-muted">{user.email}</p>
                          </div>
                          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                            <Badge tone={user.role === 'admin' ? 'violet' : user.role === 'analyst' ? 'sky' : 'slate'}>
                              {titleCase(user.role)}
                            </Badge>
                            <Badge tone={user.is_active ? 'emerald' : 'slate'}>{user.is_active ? 'Active' : 'Inactive'}</Badge>
                          </div>
                        </Link>
                      ))}
                    </div>
                  </Card>
                ) : null}

                {data.total > Object.values(groups ?? {}).reduce((sum, group) => sum + group.items.length, 0) ? (
                  <p className="text-center text-[11px] text-fg-muted">
                    Showing up to {RESULT_LIMIT} results per category. Refine your search term to narrow results.
                  </p>
                ) : null}
              </div>
            )}
          </>
        ) : null}
      </div>
    </div>
  );
}
