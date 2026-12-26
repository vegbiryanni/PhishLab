import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileJson, FileSpreadsheet, FileText, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { api, downloadFile, errorMessage, withQuery } from '../lib/api';
import { useAuth } from '../lib/auth-context';
import { formatBytes, formatDate, humanize } from '../lib/format';
import type { InvestigationSummary, Paginated, Report, ReportListResponse } from '../types';
import {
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
import { SeverityBadge } from '../components/shared';
import { CopyButton } from './investigation/investigation-ui';

const formats = [
  { key: 'pdf', label: 'PDF', icon: FileText, description: 'Summary and findings', color: 'text-high' },
  { key: 'json', label: 'JSON', icon: FileJson, description: 'Structured evidence', color: 'text-accent' },
  { key: 'csv', label: 'CSV', icon: FileSpreadsheet, description: 'Indicator table', color: 'text-success' },
  {
    key: 'stix',
    label: 'STIX 2.1',
    icon: ShieldCheck,
    description: 'Threat intelligence bundle',
    color: 'text-campaign',
  },
];
const label = (key: string) => formats.find((f) => f.key === key)?.label ?? key.toUpperCase();
const size = (report: Report) =>
  typeof report.metadata?.file_size === 'number' ? formatBytes(report.metadata.file_size) : 'Size unavailable';
function eligible(item: InvestigationSummary) {
  return ['completed', 'completed_with_warnings'].includes(item.analysis_status);
}

function InvestigationDialog({
  generate,
  onClose,
  onChoose,
  available,
}: {
  generate: boolean;
  onClose: () => void;
  onChoose: (id: string) => void;
  available: string[];
}) {
  const [input, setInput] = useState('');
  const [q, setQ] = useState('');
  const [page, setPage] = useState(1);
  const [id, setId] = useState('');
  const [selected, setSelected] = useState<string[]>(available.includes('pdf') ? ['pdf'] : []);
  const client = useQueryClient();
  const query = useQuery({
    queryKey: ['investigations', 'report-picker', q, page],
    queryFn: ({ signal }) =>
      api.get<Paginated<InvestigationSummary>>(
        withQuery('/investigations', { q: q || undefined, page, page_size: 20 }),
        signal,
      ),
  });
  const current = query.data?.items.find((i) => i.id === id);
  const mutation = useMutation({
    mutationFn: () =>
      api.post<{ reports: Report[] }>('/reports/generate', { investigation_id: id, formats: selected }),
    onSuccess: () => {
      for (const key of [
        'reports',
        'dashboard',
        'investigation-tab',
        'investigation-overview',
        'investigation-timeline',
        'audit-logs',
        'search',
      ]) {
        void client.invalidateQueries({ queryKey: [key] });
      }
    },
  });
  const pending = mutation.isPending;
  const done = mutation.data;
  function reset() {
    setId('');
    mutation.reset();
  }
  return (
    <Modal
      open
      onOpenChange={(open) => {
        if (!open && !pending) onClose();
      }}
      title={generate ? 'Generate investigation reports' : 'Filter by investigation'}
      description={
        generate
          ? 'Choose a completed investigation. Each format creates a separate file.'
          : 'Find an investigation by number, sender or subject.'
      }
      footer={
        <>
          <Button variant="outline" disabled={pending} onClick={onClose}>
            {done ? 'Close' : 'Cancel'}
          </Button>
          {done ? (
            <Button onClick={() => onChoose(id)}>View investigation reports</Button>
          ) : (
            <Button
              loading={pending}
              disabled={!current || (generate && (!eligible(current) || !selected.length))}
              onClick={() => {
                if (!current || pending) return;
                if (!generate) onChoose(id);
                else if (eligible(current) && selected.length) mutation.mutate();
              }}
            >
              {generate ? `Generate (${selected.length})` : 'Apply filter'}
            </Button>
          )}
        </>
      }
    >
      {done ? (
        <div role="status" className="space-y-3 text-sm text-fg">
          <p>
            Generated {done.reports.length} reports for {current?.investigation_number}.
          </p>
          {done.reports.map((r) => (
            <p className="border-t border-line pt-2" key={r.id}>
              {label(r.report_type)} · {size(r)}
            </p>
          ))}
        </div>
      ) : (
        <fieldset disabled={pending} className="min-w-0 space-y-4 text-xs text-fg-secondary">
          <form
            className="flex items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setQ(input.trim());
              setPage(1);
              reset();
            }}
          >
            <div className="min-w-0 flex-1">
              <Label htmlFor="case-search">Number, sender or subject</Label>
              <Input id="case-search" maxLength={200} value={input} onChange={(e) => setInput(e.target.value)} />
            </div>
            <Button type="submit" variant="outline">
              Search
            </Button>
          </form>
          {query.isLoading && <LoadingState label="Loading investigations…" />}
          {query.isError && (
            <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
          )}
          {query.data && (
            <>
              {query.data.items.length ? (
                <div>
                  <Label htmlFor="report-case">Investigation</Label>
                  <Select
                    id="report-case"
                    value={id}
                    onChange={(e) => {
                      setId(e.target.value);
                      mutation.reset();
                    }}
                  >
                    <option value="">Select an investigation</option>
                    {query.data.items.map((i) => (
                      <option key={i.id} value={i.id} disabled={generate && !eligible(i)}>
                        {i.investigation_number} · {humanize(i.analysis_status)} ·{' '}
                        {i.email_subject || 'No subject'}
                      </option>
                    ))}
                  </Select>
                  {current && (
                    <p className="mt-2 break-words">
                      {current.email_subject} · {humanize(current.analysis_status)}
                    </p>
                  )}
                </div>
              ) : (
                <p>
                  No investigations found. {q ? 'Try a different search.' : 'Analyze an email to get started.'}
                </p>
              )}
              {query.data.pages > 1 && (
                <Pagination
                  page={page}
                  pages={query.data.pages}
                  total={query.data.total}
                  onPageChange={(p) => {
                    reset();
                    setPage(p);
                  }}
                />
              )}
            </>
          )}
          {generate && (
            <>
              <div role="group" aria-label="Export formats" className="grid gap-2 sm:grid-cols-2">
                {formats
                  .filter((f) => available.includes(f.key))
                  .map((f) => (
                    <label
                      key={f.key}
                      className="flex cursor-pointer items-start gap-2 rounded-control border border-line p-3 has-[:checked]:border-accent has-[:checked]:bg-accent/10"
                    >
                      <Checkbox
                        checked={selected.includes(f.key)}
                        onChange={() => {
                          mutation.reset();
                          setSelected((prev) =>
                            prev.includes(f.key) ? prev.filter((k) => k !== f.key) : [...prev, f.key],
                          );
                        }}
                      />
                      <span>
                        <strong className="block text-fg">{f.label}</strong>
                        {f.description}
                      </span>
                    </label>
                  ))}
              </div>
              <Notice tone="slate">
                Exports use stored analysis results. Raw attachments and email bodies are excluded. Review
                sensitive findings before sharing.
              </Notice>
              {selected.includes('csv') && (
                <Notice tone="amber">
                  Import CSV values as text to prevent spreadsheet formulas from running.
                </Notice>
              )}
              {pending && <p role="status">Generating reports…</p>}
              {mutation.isError && <ErrorAlert title="Generation failed" message={errorMessage(mutation.error)} />}
            </>
          )}
        </fieldset>
      )}
    </Modal>
  );
}

function Metadata({ report: r }: { report: Report }) {
  const m = r.metadata ?? {};
  const checksum = typeof m.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(m.sha256) ? m.sha256 : null;
  return (
    <div className="space-y-4 break-words text-sm text-fg">
      <Link className="link" to={`/investigations/${r.investigation_id}/reports`}>
        {r.investigation_number ?? r.investigation_id}
      </Link>
      <p>{r.investigation_subject || 'No subject'}</p>
      <dl className="grid grid-cols-2 gap-3 border-y border-line py-4">
        {Object.entries({
          Generated: formatDate(r.created_at),
          'Generated by': r.generated_by?.username,
          'File size': size(r),
          'Risk at generation': m.risk_score,
          Severity: m.severity,
          Findings: m.finding_count,
          Indicators: m.indicator_count,
          'Media type': m.media_type,
        }).map(([k, v]) => (
          <div key={k} className="min-w-0">
            <dt className="text-xs text-fg-muted">{k}</dt>
            <dd className="mt-1">{typeof v === 'string' || typeof v === 'number' ? v : '—'}</dd>
          </div>
        ))}
      </dl>
      <div>
        <div className="flex items-center justify-between">
          <h3 className="font-semibold">Stored SHA-256</h3>
          {checksum && <CopyButton value={checksum} ariaLabel="Copy checksum" iconOnly />}
        </div>
        <p className="my-2 break-all rounded-control bg-inset p-3 font-mono text-xs">
          {checksum ?? 'No valid checksum recorded'}
        </p>
        <p className="text-xs leading-relaxed text-fg-muted">
          {checksum
            ? 'When supported, the browser checks the downloaded bytes before saving. A mismatch blocks the download. This checks file integrity only.'
            : 'This export cannot be verified. Downloads will be unverified.'}
        </p>
      </div>
    </div>
  );
}

export function ReportsPage() {
  const { can } = useAuth();
  const manage = can('generate_reports');
  const client = useQueryClient();
  const [params, setParams] = useSearchParams();
  const [picker, setPicker] = useState<'filter' | 'generate'>();
  const [detail, setDetail] = useState<Report>();
  const [target, setTarget] = useState<Report>();
  const [busy, setBusy] = useState('');
  const [notice, setNotice] = useState('');
  const [failure, setFailure] = useState('');
  const [lastDownload, setLastDownload] = useState('');
  const investigation = params.get('investigation_id') || '';
  const type = params.get('report_type') || '';
  const page = Number(params.get('page')) || 1;
  const pageSize = Number(params.get('page_size')) || 20;
  const path = withQuery('/reports', {
    investigation_id: investigation || undefined,
    report_type: type || undefined,
    page,
    page_size: pageSize,
  });
  const query = useQuery({
    queryKey: ['reports', path],
    queryFn: ({ signal }) => api.get<ReportListResponse>(path, signal),
  });
  const data = query.data;
  function change(key: string, value: string) {
    const next = new URLSearchParams(params);
    next.delete('page');
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next);
  }
  const deletion = useMutation({
    mutationFn: (id: string) => api.delete(`/reports/${id}`),
    onSuccess: () => {
      setTarget(undefined);
      setLastDownload('');
      setNotice('Report deleted. The investigation is unchanged.');
      setFailure('');
      if (data?.items.length === 1 && page > 1) change('page', String(page - 1));
      for (const key of [
        'reports',
        'dashboard',
        'investigation-overview',
        'investigation-tab',
        'investigation-timeline',
        'audit-logs',
        'search',
      ])
        void client.invalidateQueries({ queryKey: [key] });
    },
  });
  async function save(r: Report) {
    if (busy) return;
    setBusy(r.id);
    setLastDownload(r.id);
    setNotice('');
    setFailure('');
    try {
      const result = await downloadFile(
        `/reports/${r.id}/download`,
        `phishlab-${r.investigation_number ?? 'report'}-${r.report_type}.${r.report_type === 'stix' ? 'json' : r.report_type}`,
        r.metadata?.sha256,
      );
      setNotice(`${label(r.report_type)} · ${r.investigation_number ?? r.id} · Download started. ${result}`);
    } catch (error) {
      setFailure(errorMessage(error));
    } finally {
      setBusy('');
      void client.invalidateQueries({ queryKey: ['audit-logs'] });
      void client.invalidateQueries({ queryKey: ['investigation-timeline', r.investigation_id] });
    }
  }
  const feedback = failure ? (
    <ErrorAlert title="Download failed" message={failure} />
  ) : notice ? (
    <Notice tone="sky">
      <span role="status">{notice}</span>
    </Notice>
  ) : null;
  const download = (r: Report) => (
    <Button size="sm" variant="outline" disabled={!!busy} loading={busy === r.id} onClick={() => void save(r)}>
      <Download size={14} />
      Download
    </Button>
  );
  return (
    <div className="space-y-4">
      <PageHeader
        title="Reports Center"
        description="Inspect and download exports from stored investigation evidence."
        actions={
          <>
            <Button variant="outline" loading={query.isFetching} onClick={() => void query.refetch()}>
              <RefreshCw size={15} />
              Refresh
            </Button>
            {manage && (
              <Button disabled={!data?.formats.length} onClick={() => setPicker('generate')}>
                <Plus size={16} />
                Generate report
              </Button>
            )}
          </>
        }
      />
      {query.isLoading && <LoadingState label="Loading reports…" />}
      {query.isError && (
        <>
          <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />
          <Button variant="outline" onClick={() => setParams({})}>
            Reset filters
          </Button>
        </>
      )}
      {!detail && !lastDownload && feedback}
      {data && (
        <>
          <section aria-label="All reports by format" className="space-y-2">
            <h2 className="text-xs font-medium text-fg-muted">All reports by format</h2>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              {formats
                .filter((f) => data.formats.some((x) => x.format === f.key))
                .map(({ key, label, icon: Icon, color, description }) => (
                  <button
                    key={key}
                    aria-label={`Filter by ${label}`}
                    aria-pressed={type === key}
                    onClick={() => change('report_type', type === key ? '' : key)}
                    className="rounded-card border border-line bg-panel p-3 text-left hover:border-control-hover focus-visible:ring-2 focus-visible:ring-accent aria-pressed:border-accent aria-pressed:bg-accent/10 sm:p-4"
                  >
                    <span className="flex items-center gap-2 text-sm font-semibold text-fg">
                      <Icon size={18} className={color} />
                      {label}
                      <span className="ml-auto text-lg tabular-nums">{data.type_counts[key] ?? 0}</span>
                    </span>
                    <span className="mt-1 block text-xs text-fg-muted">{description}</span>
                  </button>
                ))}
            </div>
          </section>
          <Card>
            <div className="flex flex-wrap items-center gap-2 border-b border-line p-4">
              <h2 className="mr-auto text-sm font-semibold text-fg">
                {data.total} {investigation || type ? 'matching ' : ''}report{data.total === 1 ? '' : 's'}
              </h2>
              <Button size="sm" variant="outline" onClick={() => setPicker('filter')}>
                Filter by investigation
              </Button>
              <Select
                aria-label="Reports per page"
                className="w-auto"
                value={pageSize}
                onChange={(e) => change('page_size', e.target.value)}
              >
                {[...new Set([10, 20, 50, 100, pageSize])].map((n) => (
                  <option key={n} value={n}>
                    {n} per page
                  </option>
                ))}
              </Select>
              {(investigation || type) && (
                <Button size="sm" variant="ghost" onClick={() => setParams({})}>
                  Clear filters
                </Button>
              )}
              {investigation && (
                <p className="w-full break-all text-xs text-fg-secondary">
                  Investigation: {data.items[0]?.investigation_number ?? investigation}
                </p>
              )}
            </div>
            {data.items.length ? (
              <div className="divide-y divide-line">
                {data.items.map((r) => (
                  <article
                    key={r.id}
                    className="grid min-w-0 items-center gap-3 p-4 lg:grid-cols-[6rem_minmax(0,1fr)_11rem_auto]"
                  >
                    <strong className="text-sm text-fg">{label(r.report_type)}</strong>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Link
                          className="link break-all font-mono text-xs"
                          to={`/investigations/${r.investigation_id}/reports`}
                        >
                          {r.investigation_number ?? r.investigation_id}
                        </Link>
                        {typeof r.metadata?.severity === 'string' && (
                          <SeverityBadge severity={r.metadata.severity} />
                        )}
                        {typeof r.metadata?.risk_score === 'number' && (
                          <span className="text-xs text-fg-secondary">Risk {r.metadata.risk_score}</span>
                        )}
                      </div>
                      <p className="mt-1 truncate text-sm text-fg" title={r.investigation_subject ?? ''}>
                        {r.investigation_subject || 'No subject'}
                      </p>
                    </div>
                    <div className="break-words text-xs leading-relaxed text-fg-secondary">
                      {formatDate(r.created_at)}
                      <p className="text-fg-muted">
                        {r.generated_by?.username ?? 'Author unavailable'} · {size(r)}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          setDetail(r);
                          setNotice('');
                          setFailure('');
                        }}
                      >
                        Details
                      </Button>
                      {download(r)}
                      {manage && (
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={!!busy}
                          aria-label="Delete report"
                          onClick={() => {
                            deletion.reset();
                            setTarget(r);
                          }}
                        >
                          <Trash2 size={15} className="text-critical" />
                        </Button>
                      )}
                    </div>
                    {!detail && lastDownload === r.id && feedback && (
                      <div className="lg:col-span-4">{feedback}</div>
                    )}
                  </article>
                ))}
              </div>
            ) : (
              <EmptyState
                title={
                  page > 1
                    ? 'No reports on this page'
                    : type || investigation
                      ? 'No matching reports'
                      : 'No reports yet'
                }
                description={
                  manage
                    ? 'Generate a report from a completed investigation or adjust the filters.'
                    : 'Reports appear after an analyst exports an investigation.'
                }
                action={page > 1 ? <Button onClick={() => change('page', '')}>First page</Button> : undefined}
              />
            )}
            <Pagination
              page={data.page}
              pages={data.pages}
              total={data.total}
              pageSize={data.page_size}
              onPageChange={(p) => change('page', String(p))}
            />
          </Card>
        </>
      )}
      {picker && (
        <InvestigationDialog
          generate={picker === 'generate'}
          available={data?.formats.map((f) => f.format) ?? []}
          onClose={() => setPicker(undefined)}
          onChoose={(id) => {
            if (picker === 'generate') setParams({ investigation_id: id });
            else change('investigation_id', id);
            setPicker(undefined);
          }}
        />
      )}
      {detail && (
        <Modal
          open
          onOpenChange={(open) => {
            if (!open) setDetail(undefined);
          }}
          title={`${label(detail.report_type)} report details`}
          description="Evidence recorded when the file was generated."
          footer={download(detail)}
        >
          <Metadata report={detail} />
          {feedback}
        </Modal>
      )}
      {target && (
        <Modal
          open
          onOpenChange={(open) => {
            if (!open && !deletion.isPending) setTarget(undefined);
          }}
          title="Delete this report?"
          description={`${label(target.report_type)} · ${target.investigation_number} · ${formatDate(target.created_at)}`}
          footer={
            <>
              <Button variant="outline" disabled={deletion.isPending} onClick={() => setTarget(undefined)}>
                Cancel
              </Button>
              <Button variant="danger" loading={deletion.isPending} onClick={() => deletion.mutate(target.id)}>
                Delete permanently
              </Button>
            </>
          }
        >
          <Notice tone="rose">
            This permanently removes the generated file and its record. The investigation and other exports are
            kept.
          </Notice>
          {deletion.isError && <ErrorAlert message={errorMessage(deletion.error)} />}
        </Modal>
      )}
    </div>
  );
}
