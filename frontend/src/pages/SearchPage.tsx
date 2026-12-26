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
    <span className="text-[11px] font-normal text-slate-400">
      {shown}
      {total > shown ? ` of ${total}` : ''} {total === 1 ? 'match' : 'matches'}
    </span>
  );
}

export function SearchPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const q = (searchParams.get('q') ?? '').trim();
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
    enabled: q.length >= 2,
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    const term = input.trim();
    if (term.length < 2) return;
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

  return (
    <div>
      <PageHeader
        eyebrow="Search"
        title={q ? `Results for “${q}”` : 'Search PhishLab'}
        description="Search across investigations, indicators, campaigns, analyst notes, attachments, reports and user accounts. Results are limited per category and respect your role."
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
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden="true" />
                  <Input
                    id="search-page-input"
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
            <p className="mt-2 text-[11px] text-slate-500">
              Enter at least two characters. Search matches stored metadata, indicator display values, note text and report metadata — it does
              not search raw email bodies or attachment contents.
            </p>
          </CardContent>
        </Card>

        {q.length < 2 ? (
          <Notice tone="slate">Enter a search term of at least two characters to see results.</Notice>
        ) : query.isLoading ? (
          <LoadingState label="Searching…" />
        ) : query.isError ? (
          <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
        ) : data ? (
          <>
            <Notice tone="slate">{data.note}</Notice>
            {downloadError ? <ErrorAlert title="Download failed" message={downloadError} /> : null}
            {integrity && <Notice tone="sky"><span role="status">{integrity}</span></Notice>}

            {nonEmpty.length === 0 ? (
              <Card>
                <CardContent className="py-12 text-center">
                  <Search className="mx-auto h-6 w-6 text-slate-300" aria-hidden="true" />
                  <p className="mt-2 text-sm font-semibold text-slate-700">No matches for “{data.query}”</p>
                  <p className="mx-auto mt-1 max-w-lg text-xs leading-relaxed text-slate-500">
                    Try a shorter term, a domain or sender address, or an indicator value. Some result categories are only visible to
                    analysts and administrators.
                  </p>
                </CardContent>
              </Card>
            ) : (
              <div className="space-y-4">
                {groups?.investigations.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <FileSearch className="h-4 w-4 text-slate-500" aria-hidden="true" /> Investigations{' '}
                        <GroupCount shown={groups.investigations.items.length} total={groups.investigations.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-slate-100">
                      {groups.investigations.items.map((inv) => (
                        <Link
                          key={inv.id}
                          to={`/investigations/${inv.id}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-slate-50"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-sky-700">{inv.investigation_number}</p>
                            <p className="mt-0.5 truncate text-xs text-slate-800">{inv.email_subject || '(no subject)'}</p>
                            <p className="mt-0.5 truncate font-mono text-[11px] text-slate-400">{inv.sender || '—'}</p>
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

                {groups?.indicators.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Fingerprint className="h-4 w-4 text-slate-500" aria-hidden="true" /> Indicators{' '}
                        <GroupCount shown={groups.indicators.items.length} total={groups.indicators.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-slate-100">
                      {groups.indicators.items.map((indicator) => (
                        <Link
                          key={indicator.id}
                          to={`/iocs/${indicator.id}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-slate-50"
                        >
                          <div className="min-w-0">
                            <p className="break-all font-mono text-[11px] text-slate-800">{indicator.indicator_value}</p>
                            <p className="mt-0.5 text-[11px] text-slate-500">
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

                {groups?.campaigns.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Network className="h-4 w-4 text-slate-500" aria-hidden="true" /> Campaigns{' '}
                        <GroupCount shown={groups.campaigns.items.length} total={groups.campaigns.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-slate-100">
                      {groups.campaigns.items.map((campaign) => (
                        <Link
                          key={campaign.id}
                          to={`/campaigns/${campaign.id}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-slate-50"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-slate-900">
                              <span className="mr-1.5 font-mono text-[11px] text-sky-700">{campaign.campaign_number}</span>
                              {campaign.campaign_name}
                            </p>
                            {campaign.description ? (
                              <p className="mt-0.5 line-clamp-1 text-[11px] text-slate-500">{campaign.description}</p>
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

                {groups?.notes.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <StickyNote className="h-4 w-4 text-slate-500" aria-hidden="true" /> Analyst notes{' '}
                        <GroupCount shown={groups.notes.items.length} total={groups.notes.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-slate-100">
                      {groups.notes.items.map((note) => (
                        <Link
                          key={note.id}
                          to={`/investigations/${note.investigation_id}/notes`}
                          className="block px-4 py-2.5 transition hover:bg-slate-50"
                        >
                          <p className="text-[11px] font-semibold text-sky-700">
                            {note.investigation_number ?? 'Investigation'}
                            <span className="ml-1.5 font-normal text-slate-400">
                              · {note.email_subject || '(no subject)'}
                            </span>
                          </p>
                          <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-slate-700">{note.excerpt}</p>
                          <p className="mt-1 text-[11px] text-slate-400">
                            {note.author ?? 'unknown author'} · {formatDate(note.created_at)}
                          </p>
                        </Link>
                      ))}
                    </div>
                  </Card>
                ) : null}

                {groups?.attachments.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Paperclip className="h-4 w-4 text-slate-500" aria-hidden="true" /> Attachments{' '}
                        <GroupCount shown={groups.attachments.items.length} total={groups.attachments.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-slate-100">
                      {groups.attachments.items.map((attachment) => (
                        <Link
                          key={attachment.id}
                          to={`/investigations/${attachment.investigation_id}/attachments`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-slate-50"
                        >
                          <div className="min-w-0">
                            <p className="truncate text-xs font-semibold text-slate-800">{attachment.filename}</p>
                            <p className="mt-0.5 text-[11px] text-slate-500">
                              {attachment.investigation_number ?? 'Investigation'} · {titleCase(humanize(attachment.detected_file_type))} ·{' '}
                              {formatBytes(attachment.file_size)}
                            </p>
                            <p className="mt-0.5 break-all font-mono text-[10px] text-slate-400">sha256 {attachment.sha256}</p>
                          </div>
                          <SeverityBadge severity={attachment.risk_level} />
                        </Link>
                      ))}
                    </div>
                  </Card>
                ) : null}

                {groups?.reports.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <FileText className="h-4 w-4 text-slate-500" aria-hidden="true" /> Reports{' '}
                        <GroupCount shown={groups.reports.items.length} total={groups.reports.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-slate-100">
                      {groups.reports.items.map((report) => (
                        <div key={report.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-slate-800">
                              <Badge tone="sky" className="mr-1.5">{report.report_type.toUpperCase()}</Badge>
                              {report.investigation_number ?? 'Investigation'}
                            </p>
                            <p className="mt-0.5 text-[11px] text-slate-500">{formatDate(report.created_at)}</p>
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

                {groups?.users.total ? (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Users className="h-4 w-4 text-slate-500" aria-hidden="true" /> Users{' '}
                        <GroupCount shown={groups.users.items.length} total={groups.users.total} />
                      </CardTitle>
                    </CardHeader>
                    <div className="divide-y divide-slate-100">
                      {groups.users.items.map((user) => (
                        <Link
                          key={user.id}
                          to="/users"
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 transition hover:bg-slate-50"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-slate-800">{user.username}</p>
                            <p className="mt-0.5 truncate text-[11px] text-slate-500">{user.email}</p>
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
                  <p className="text-center text-[11px] text-slate-400">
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
