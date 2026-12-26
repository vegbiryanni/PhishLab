import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import {
  CheckCircle2,
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { ApiError, api, downloadFile, errorMessage } from '../../lib/api';
import { formatDate, formatPercent, humanize, titleCase } from '../../lib/format';
import { cn } from '../../lib/cn';
import type { Report, ReportListResponse } from '../../types';
import { useAuth } from '../../lib/auth-context';
import {
  Badge,
  Button,
  Checkbox,
  ConfirmDialog,
  EmptyState,
  ErrorAlert,
  JsonBlock,
  LoadingState,
  Notice,
} from '../../components/ui';
import { Panel, PanelHeader } from './investigation-ui';

const FORMATS: Array<{ value: 'pdf' | 'json' | 'csv' | 'stix'; label: string; description: string; icon: React.ReactNode }> = [
  { value: 'pdf', label: 'PDF', description: 'Executive summary and findings dossier for sharing.', icon: <FileText className="h-4 w-4" aria-hidden="true" /> },
  { value: 'json', label: 'JSON', description: 'Structured machine-readable analysis export.', icon: <FileJson className="h-4 w-4" aria-hidden="true" /> },
  { value: 'csv', label: 'CSV', description: 'Indicator table for spreadsheets.', icon: <FileSpreadsheet className="h-4 w-4" aria-hidden="true" /> },
  { value: 'stix', label: 'STIX 2.1', description: 'Indicators and observed data for threat-intel tooling.', icon: <ShieldCheck className="h-4 w-4" aria-hidden="true" /> },
];

export function ReportsTab() {
  const { investigationId = '' } = useParams();
  const { can } = useAuth();
  const canGenerate = can('generate_reports');
  const queryClient = useQueryClient();
  const [selectedFormats, setSelectedFormats] = useState<string[]>(['pdf']);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [downloadNotice, setDownloadNotice] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Report | null>(null);

  const query = useQuery({
    queryKey: ['investigation-tab', investigationId, 'reports'],
    queryFn: ({ signal }) => api.get<ReportListResponse>(`/reports?investigation_id=${investigationId}&page_size=100`, signal),
    enabled: Boolean(investigationId),
  });

  const generateMutation = useMutation({
    mutationFn: (formats: string[]) =>
      api.post<{ reports: Report[]; message: string }>('/reports/generate', { investigation_id: investigationId, formats }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['investigation-tab', investigationId, 'reports'] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-overview', investigationId] });
      void queryClient.invalidateQueries({ queryKey: ['reports'] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-timeline', investigationId] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (reportId: string) => api.delete<{ message: string }>(`/reports/${reportId}`),
    onSuccess: () => {
      setDeleteTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['investigation-tab', investigationId, 'reports'] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-overview', investigationId] });
      void queryClient.invalidateQueries({ queryKey: ['reports'] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-timeline', investigationId] });
    },
  });

  function toggleFormat(value: string) {
    if (generateMutation.isPending) return;
    if (generateMutation.isSuccess || generateMutation.isError) generateMutation.reset();
    setSelectedFormats((current) => (current.includes(value) ? current.filter((item) => item !== value) : [...current, value]));
  }

  function requestGenerate() {
    if (!selectedFormats.length || generateMutation.isPending) return;
    generateMutation.mutate(selectedFormats);
  }

  async function handleDownload(report: Report) {
    if (downloadingId) return;
    setDownloadingId(report.id);
    setDownloadError(null);
    setDownloadNotice(null);
    try {
      const integrity = await downloadFile(
        `/reports/${report.id}/download`,
        `phishlab-${report.investigation_number ?? 'report'}-${report.report_type}.${report.report_type === 'stix' ? 'json' : report.report_type}`,
        report.metadata?.sha256,
      );
      setDownloadNotice(`Download started for the ${report.report_type.toUpperCase()} report${report.investigation_number ? ` (${report.investigation_number})` : ''}. ${integrity ?? ''}`.trim());
      void queryClient.invalidateQueries({ queryKey: ['investigation-timeline', investigationId] });
    } catch (error) {
      setDownloadError(errorMessage(error));
    } finally {
      setDownloadingId(null);
    }
  }

  if (query.isLoading) return <LoadingState label="Loading reports…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const reports = query.data?.items ?? [];
  const formats =
    query.data?.formats ?? FORMATS.map((item) => ({ format: item.value, label: item.label, media_type: '', extension: item.value === 'stix' ? 'json' : item.value }));
  const pendingFormats = generateMutation.isPending ? (generateMutation.variables ?? selectedFormats) : selectedFormats;

  return (
    <div className="space-y-4">
      <Notice tone="slate">
        Reports are generated from stored analysis output only. They never include raw attachments, downloadable email copies, provider API
        keys or session data. Every generation and download is written to the audit trail.
      </Notice>

      {canGenerate ? (
        <Panel aria-label="Generate reports">
          <PanelHeader
            title="Generate reports"
            description="Choose one or more formats. Each requested format creates a separate report record only after the API confirms generation."
          />
          <div className="space-y-4 px-4 py-4 sm:px-5">
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4" role="group" aria-label="Report formats">
              {FORMATS.map((format) => {
                const selected = selectedFormats.includes(format.value);
                return (
                  <label
                    key={format.value}
                    className={cn(
                      'flex cursor-pointer items-start gap-2.5 rounded-control border p-3 transition-colors duration-fast',
                      selected
                        ? 'border-accent/50 bg-accent/10'
                        : 'border-line bg-panel hover:border-control-hover hover:bg-panel-hover',
                      generateMutation.isPending && 'cursor-not-allowed opacity-70',
                    )}
                  >
                    <Checkbox
                      checked={selected}
                      onChange={() => toggleFormat(format.value)}
                      className="mt-0.5"
                      disabled={generateMutation.isPending}
                    />
                    <span className="min-w-0">
                      <span className={cn('flex items-center gap-1.5 text-xs font-semibold', selected ? 'text-fg' : 'text-fg-secondary')}>
                        {format.icon}
                        {format.label}
                      </span>
                      <span className="mt-1 block text-2xs leading-relaxed text-fg-muted">{format.description}</span>
                    </span>
                  </label>
                );
              })}
            </div>

            {generateMutation.isPending ? (
              <Notice tone="sky" className="flex items-start gap-2">
                <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent motion-safe:animate-spin" aria-hidden="true" />
                <span role="status">
                  Generating {pendingFormats.length ? pendingFormats.map((format) => format.toUpperCase()).join(', ') : 'selected formats'}… Report
                  records appear below only after the API confirms creation.
                </span>
              </Notice>
            ) : null}

            {generateMutation.isError ? (
              <ErrorAlert
                title={
                  generateMutation.error instanceof ApiError && generateMutation.error.code === 'analysis_not_complete'
                    ? 'Analysis not complete'
                    : 'Report generation failed'
                }
                message={errorMessage(generateMutation.error)}
              />
            ) : null}

            {generateMutation.isSuccess ? (
              <div
                role="status"
                className="flex items-start gap-2 rounded-control border border-success/30 bg-success/10 px-3.5 py-2.5 text-xs leading-relaxed text-fg"
              >
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-success" aria-hidden="true" />
                <span>
                  <strong className="font-semibold">Report generation confirmed.</strong>{' '}
                  {generateMutation.data?.message || 'The API confirmed the request and stored report records are listed below.'}
                </span>
              </div>
            ) : null}

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
              <span className="text-2xs tabular-nums text-fg-muted">
                {selectedFormats.length} format{selectedFormats.length === 1 ? '' : 's'} selected
                {selectedFormats.length ? `: ${selectedFormats.map((format) => format.toUpperCase()).join(', ')}` : ''}
              </span>
              <Button
                loading={generateMutation.isPending}
                disabled={selectedFormats.length === 0 || generateMutation.isPending}
                onClick={requestGenerate}
              >
                <RefreshCw className="h-4 w-4" aria-hidden="true" /> Generate {selectedFormats.length ? `(${selectedFormats.length})` : ''}
              </Button>
            </div>
          </div>
        </Panel>
      ) : (
        <Notice tone="slate">Your role can view and download reports but cannot generate new ones.</Notice>
      )}

      {downloadNotice ? (
        <Notice tone="sky" className="flex items-center gap-2">
          <Download className="h-3.5 w-3.5 shrink-0 text-accent" aria-hidden="true" />
          <span role="status">{downloadNotice}</span>
        </Notice>
      ) : null}
      {downloadError ? <ErrorAlert title="Download failed" message={downloadError} /> : null}
      {deleteMutation.isError ? <ErrorAlert title="Delete failed" message={errorMessage(deleteMutation.error)} /> : null}

      <section aria-label="Generated reports">
        <h2 className="mb-2 text-sm font-semibold text-fg">Generated reports ({reports.length}{query.data && query.data.total>reports.length ? ` of ${query.data.total}` : ''})</h2>
        {reports.length ? (
          <div className="space-y-3">
            {reports.map((report) => {
              const isDownloading = downloadingId === report.id;
              return (
                <article key={report.id} className="rounded-card border border-line bg-panel">
                  <div className="flex flex-wrap items-start justify-between gap-3 px-4 py-3.5 sm:px-5">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="sky">{report.report_type.toUpperCase()}</Badge>
                        <p className="text-xs font-semibold text-fg">
                          {report.report_type.toUpperCase()} report · {report.investigation_number ?? 'investigation'}
                        </p>
                      </div>
                      <p className="break-words text-xs text-fg-secondary" title={report.investigation_subject ?? undefined}>
                        {report.investigation_subject || '(no subject)'}
                      </p>
                      <p className="text-2xs leading-relaxed text-fg-muted">
                        Generated {formatDate(report.created_at)} by {report.generated_by?.username ?? 'system'}
                        {report.metadata && typeof report.metadata.risk_score === 'number' ? ` · risk score ${report.metadata.risk_score}` : ''}
                        {report.metadata && typeof report.metadata.confidence === 'number'
                          ? ` · confidence ${formatPercent(report.metadata.confidence)}`
                          : ''}
                        {report.metadata && report.metadata.format
                          ? ` · format ${titleCase(humanize(String(report.metadata.format)))}`
                          : ''}
                      </p>
                      <div className="pt-1">
                        <JsonBlock value={report.metadata} label="Report metadata" maxHeight="max-h-48" />
                      </div>
                    </div>
                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <Button
                        size="sm"
                        onClick={() => void handleDownload(report)}
                        loading={isDownloading}
                        disabled={Boolean(downloadingId) && !isDownloading}
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" /> Download
                      </Button>
                      {canGenerate ? (
                        <Button
                          size="sm"
                          variant="outline"
                          className="text-critical hover:border-critical/40 hover:bg-critical/10 hover:text-critical"
                          onClick={() => setDeleteTarget(report)}
                          disabled={Boolean(downloadingId) || deleteMutation.isPending}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Delete
                        </Button>
                      ) : null}
                    </div>
                  </div>
                  {isDownloading ? (
                    <p role="status" className="border-t border-line px-4 py-2 text-2xs text-fg-muted sm:px-5">
                      Requesting {report.report_type.toUpperCase()} report from the API and preparing the download…
                    </p>
                  ) : null}
                </article>
              );
            })}
          </div>
        ) : (
          <Panel aria-label="No reports generated">
            <div className="p-4 sm:p-5">
              <EmptyState
                title="No reports have been generated for this investigation yet"
                description={
                  canGenerate
                    ? 'Select one or more formats above and generate a report. Stored report records and download actions will appear here.'
                    : 'A user with report-generation permission must create reports for this investigation before they can be downloaded.'
                }
              />
            </div>
          </Panel>
        )}
      </section>

      <p className="text-2xs text-fg-muted">
        Available formats: {formats.map((format) => format.label).join(', ')}. STIX reports are JSON bundles.
      </p>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="Delete this report?"
        description="The generated report file and its record are permanently removed. You can generate it again later from stored analysis output."
        confirmLabel="Delete report"
        destructive
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget && !deleteMutation.isPending) deleteMutation.mutate(deleteTarget.id);
        }}
      />
    </div>
  );
}
