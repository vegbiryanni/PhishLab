import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  RefreshCw,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { api, downloadFile, errorMessage, withQuery } from '../lib/api';
import { formatDate, formatPercent, humanize, titleCase } from '../lib/format';
import { useAuth } from '../lib/auth-context';
import type { Report, ReportListResponse } from '../types';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  ErrorAlert,
  Label,
  LoadingState,
  Notice,
  PageHeader,
  Pagination,
  Select,
} from '../components/ui';

const FORMAT_META: Record<string, { icon: React.ReactNode; description: string }> = {
  pdf: { icon: <FileText className="h-3.5 w-3.5" />, description: 'Executive dossier' },
  json: { icon: <FileJson className="h-3.5 w-3.5" />, description: 'Structured analysis export' },
  csv: { icon: <FileSpreadsheet className="h-3.5 w-3.5" />, description: 'Findings and indicators table' },
  stix: { icon: <ShieldCheck className="h-3.5 w-3.5" />, description: 'STIX 2.1 bundle' },
};

function formatIcon(reportType: string): React.ReactNode {
  return FORMAT_META[reportType]?.icon ?? <FileText className="h-3.5 w-3.5" />;
}

function fallbackFilename(report: Report): string {
  const extension = report.report_type === 'stix' ? 'json' : report.report_type;
  return `phishlab-${report.investigation_number ?? 'report'}-${report.report_type}.${extension}`;
}

export function ReportsPage() {
  const { can } = useAuth();
  const canManage = can('generate_reports');
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Report | null>(null);

  const investigationFilter = searchParams.get('investigation_id') ?? '';
  const typeFilter = searchParams.get('report_type') ?? '';
  const page = Number(searchParams.get('page') ?? '1') || 1;
  const pageSize = Number(searchParams.get('page_size') ?? '20') || 20;

  const params = useMemo(
    () =>
      withQuery('/reports', {
        page,
        page_size: pageSize,
        report_type: typeFilter || undefined,
        investigation_id: investigationFilter || undefined,
      }),
    [page, pageSize, typeFilter, investigationFilter],
  );

  const query = useQuery({
    queryKey: ['reports', params],
    queryFn: ({ signal }) => api.get<ReportListResponse>(params, signal),
  });

  const deleteMutation = useMutation({
    mutationFn: (reportId: string) => api.delete<{ message: string }>(`/reports/${reportId}`),
    onSuccess: () => {
      setDeleteTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['reports'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-overview'] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-tab'] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-timeline'] });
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

  async function handleDownload(report: Report) {
    setDownloadingId(report.id);
    setDownloadError(null);
    try {
      await downloadFile(`/reports/${report.id}/download`, fallbackFilename(report));
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
    } catch (error) {
      setDownloadError(errorMessage(error));
    } finally {
      setDownloadingId(null);
    }
  }

  const data = query.data;
  const items = data?.items ?? [];
  const typeCounts = data?.type_counts ?? {};
  const formats = data?.formats ?? [
    { format: 'pdf', label: 'PDF', media_type: 'application/pdf', extension: 'pdf' },
    { format: 'json', label: 'JSON', media_type: 'application/json', extension: 'json' },
    { format: 'csv', label: 'CSV', media_type: 'text/csv', extension: 'csv' },
    { format: 'stix', label: 'STIX 2.1', media_type: 'application/json', extension: 'json' },
  ];
  const formatTypes = Array.from(new Set([...formats.map((format) => format.format), ...Object.keys(typeCounts)]));
  const hasFilters = Boolean(investigationFilter || typeFilter);

  return (
    <div>
      <PageHeader
        eyebrow="Reports"
        title="Generated investigation reports"
        description="Reports are built from stored analysis output only — never from raw attachments or downloadable email copies. Generate new reports from an investigation's Reports tab."
        actions={
          <Button variant="outline" onClick={() => void query.refetch()} loading={query.isFetching && !query.isLoading}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
          </Button>
        }
      />

      <div className="space-y-4">
        <Notice tone="slate">
          Every report generation, download and deletion is recorded in the audit trail. STIX reports contain indicators and observed data as a
          JSON bundle; analyst notes are excluded from exports.
        </Notice>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {formatTypes.map((format) => {
            const active = typeFilter === format;
            const label = formats.find((item) => item.format === format)?.label ?? titleCase(format);
            return (
              <button
                key={format}
                type="button"
                onClick={() => patchParams({ report_type: active ? null : format })}
                className={`card flex items-center gap-3 p-4 text-left transition hover:border-slate-300 hover:shadow-md ${
                  active ? 'ring-2 ring-sky-400' : ''
                }`}
              >
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-sky-50 text-sky-700">
                  {formatIcon(format)}
                </span>
                <div className="min-w-0">
                  <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">{label}</p>
                  <p className="mt-0.5 text-lg font-semibold tabular-nums text-slate-950">{typeCounts[format] ?? 0}</p>
                  <p className="truncate text-[10px] text-slate-400">{FORMAT_META[format]?.description ?? 'Generated report'}</p>
                </div>
              </button>
            );
          })}
        </div>

        <Card>
          <div className="flex flex-wrap items-end gap-3 p-4">
            <div className="min-w-[12rem]">
              <Label htmlFor="reports-type">Report format</Label>
              <Select
                id="reports-type"
                value={typeFilter}
                onChange={(event) => patchParams({ report_type: event.target.value || null })}
                className="h-9 py-1.5"
              >
                <option value="">All formats</option>
                {formatTypes.map((format) => (
                  <option key={format} value={format}>
                    {formats.find((item) => item.format === format)?.label ?? titleCase(format)}
                    {typeCounts[format] !== undefined ? ` (${typeCounts[format] ?? 0})` : ''}
                  </option>
                ))}
              </Select>
            </div>
            <div className="min-w-[12rem]">
              <Label htmlFor="reports-page-size">Rows per page</Label>
              <Select
                id="reports-page-size"
                value={String(pageSize)}
                onChange={(event) => patchParams({ page_size: event.target.value })}
                className="h-9 py-1.5"
              >
                {[10, 20, 50, 100].map((size) => (
                  <option key={size} value={size}>{size}</option>
                ))}
              </Select>
            </div>
            {hasFilters ? (
              <Button variant="ghost" onClick={() => setSearchParams(new URLSearchParams())}>
                <X className="h-4 w-4" aria-hidden="true" /> Clear filters
              </Button>
            ) : null}
            {investigationFilter ? (
              <p className="ml-auto max-w-md text-[11px] text-slate-500">
                Filtered to investigation{' '}
                <span className="font-mono text-slate-700">{investigationFilter}</span>
              </p>
            ) : null}
          </div>
        </Card>

        {downloadError ? <ErrorAlert title="Download failed" message={downloadError} /> : null}
        {deleteMutation.isError ? <ErrorAlert title="Delete failed" message={errorMessage(deleteMutation.error)} /> : null}

        {query.isLoading ? <LoadingState label="Loading reports…" /> : null}
        {query.isError ? <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} /> : null}

        {data ? (
          <Card>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Report</th>
                    <th>Investigation</th>
                    <th>Generated by</th>
                    <th>Created</th>
                    <th>Metadata</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {items.length ? (
                    items.map((report) => {
                      const meta = report.metadata ?? {};
                      return (
                        <tr key={report.id}>
                          <td>
                            <div className="flex items-center gap-2">
                              <Badge tone="sky">
                                {formatIcon(report.report_type)}
                                {report.report_type === 'stix' ? 'STIX 2.1' : report.report_type.toUpperCase()}
                              </Badge>
                            </div>
                            <p className="mt-1 text-[11px] text-slate-500">
                              {FORMAT_META[report.report_type]?.description ?? 'Generated report'}
                            </p>
                          </td>
                          <td className="max-w-[22rem]">
                            <Link to={`/investigations/${report.investigation_id}/reports`} className="link text-xs font-semibold">
                              {report.investigation_number ?? 'Investigation'}
                            </Link>
                            <p className="mt-0.5 truncate text-xs text-slate-600" title={report.investigation_subject ?? ''}>
                              {report.investigation_subject || '(no subject)'}
                            </p>
                          </td>
                          <td className="whitespace-nowrap text-xs text-slate-600">
                            {report.generated_by?.username ?? 'system'}
                          </td>
                          <td className="whitespace-nowrap text-[11px] text-slate-500">
                            {formatDate(report.created_at)}
                          </td>
                          <td className="max-w-[16rem] text-[11px] leading-relaxed text-slate-500">
                            {typeof meta.risk_score === 'number' ? (
                              <span className="mr-2 inline-block">risk {meta.risk_score}</span>
                            ) : null}
                            {typeof meta.confidence === 'number' ? (
                              <span className="mr-2 inline-block">confidence {formatPercent(meta.confidence)}</span>
                            ) : null}
                            {typeof meta.file_size === 'number' ? (
                              <span className="inline-block">{humanize(String(meta.format ?? report.report_type))} file</span>
                            ) : null}
                            {typeof meta.risk_score !== 'number' && typeof meta.confidence !== 'number' && typeof meta.file_size !== 'number'
                              ? '—'
                              : null}
                          </td>
                          <td className="text-right">
                            <div className="inline-flex flex-wrap justify-end gap-1.5">
                              <Button
                                size="sm"
                                onClick={() => void handleDownload(report)}
                                loading={downloadingId === report.id}
                                disabled={downloadingId !== null && downloadingId !== report.id}
                              >
                                <Download className="h-3.5 w-3.5" aria-hidden="true" /> Download
                              </Button>
                              {canManage ? (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  className="text-rose-600 hover:bg-rose-50"
                                  onClick={() => setDeleteTarget(report)}
                                >
                                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Delete
                                </Button>
                              ) : null}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  ) : (
                    <tr>
                      <td colSpan={6} className="px-4 py-12 text-center">
                        <FileText className="mx-auto h-6 w-6 text-slate-300" aria-hidden="true" />
                        <p className="mt-2 text-sm font-medium text-slate-700">No reports match these filters</p>
                        <p className="mx-auto mt-1 max-w-lg text-xs leading-relaxed text-slate-500">
                          {hasFilters
                            ? 'Adjust or clear the filters above.'
                            : 'Open a completed investigation and use its Reports tab to generate PDF, JSON, CSV or STIX reports.'}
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
              onPageChange={(nextPage) => patchParams({ page: String(nextPage) }, false)}
            />
            <div className="border-t border-slate-100 px-4 py-2.5 text-[11px] text-slate-500">
              {canManage
                ? 'Your role can generate and delete reports from investigation pages.'
                : 'Your role can view and download reports; analysts and administrators generate or delete them.'}
            </div>
          </Card>
        ) : null}
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="Delete this report?"
        description={
          <>
            <p>
              The generated report file and its database record are permanently removed. The investigation and its analysis findings are kept.
            </p>
            {deleteTarget ? (
              <p className="mt-2 text-xs text-slate-500">
                {deleteTarget.report_type.toUpperCase()} report for {deleteTarget.investigation_number ?? 'the linked investigation'}.
              </p>
            ) : null}
          </>
        }
        confirmLabel="Delete report"
        destructive
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget.id);
        }}
      />
    </div>
  );
}
