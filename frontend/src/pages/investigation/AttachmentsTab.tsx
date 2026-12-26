import { useQuery } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { Code2, FileWarning, ShieldOff } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatBytes, formatDate, formatPercent, humanize } from '../../lib/format';
import type { AttachmentAnalysisItem, AttachmentsTabResponse } from '../../types';
import { Badge, EmptyState, ErrorAlert, JsonBlock, LoadingState, Notice } from '../../components/ui';
import { SeverityBadge } from '../../components/shared';
import { SummaryGrid } from '../../components/SummaryGrid';
import { CopyableValue, MetaItem, Panel, PanelHeader } from './investigation-ui';

type FlagState = 'flagged' | 'not_flagged' | 'unknown';

function flagState(value: unknown): FlagState {
  if (value === true) return 'flagged';
  if (value === false) return 'not_flagged';
  return 'unknown';
}

function FlagBadge({ label, state }: { label: string; state: FlagState }) {
  if (state === 'flagged') return <Badge tone="rose">{label}</Badge>;
  if (state === 'not_flagged') return <Badge tone="slate">{label}: no</Badge>;
  return <Badge tone="slate">{label}: unknown</Badge>;
}

function textList(value: unknown): string[] {
  if (Array.isArray(value)) return value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
  if (typeof value === 'string' && value.trim()) return [value];
  return [];
}

function AttachmentCard({ attachment }: { attachment: AttachmentAnalysisItem }) {
  const detected = (attachment.detected_file_type ?? '').toLowerCase();
  const executableSignature = detected.includes('executable') || detected.includes('pe') || detected.includes('elf');
  const findings = attachment.findings ?? [];
  const entryNames = Array.isArray(attachment.entry_names_sample) ? (attachment.entry_names_sample as unknown[]).map(String) : [];
  const inspectionNotes = textList(attachment.inspection_notes);
  const hasArchiveInfo =
    attachment.archive_bomb_suspected !== undefined ||
    attachment.archive_encrypted !== undefined ||
    (typeof attachment.archive_entries === 'number' && attachment.archive_entries > 0) ||
    entryNames.length > 0 ||
    inspectionNotes.length > 0;

  return (
    <article className="rounded-card border border-line bg-panel">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-4 py-3.5">
        <div className="min-w-0 flex-1 space-y-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={attachment.risk_level} score={attachment.risk_score} />
            {attachment.double_extension ? <Badge tone="rose">double extension</Badge> : null}
            {attachment.macro_enabled ? <Badge tone="rose">macro-enabled</Badge> : null}
            {attachment.encrypted ? <Badge tone="rose">encrypted archive/document</Badge> : null}
            {executableSignature ? <Badge tone="rose">executable signature</Badge> : null}
            {attachment.archive_bomb_suspected ? <Badge tone="rose">archive bomb suspected</Badge> : null}
            {attachment.archive_encrypted ? <Badge tone="amber">archive encrypted</Badge> : null}
          </div>
          <div className="min-w-0">
            <CopyableValue
              value={attachment.filename}
              max={84}
              copyLabel="Copy attachment filename"
              valueClassName="text-sm font-semibold text-fg"
            />
          </div>
          <p className="text-2xs leading-relaxed text-fg-muted">
            {formatBytes(attachment.file_size)} · declared MIME <span className="font-mono text-fg-secondary">{attachment.mime_type || '—'}</span> ·
            detected <span className="font-mono text-fg-secondary">{attachment.detected_file_type || 'unknown'}</span>
            {attachment.extension ? (
              <>
                {' '}
                · extension <span className="font-mono text-fg-secondary">.{attachment.extension}</span>
              </>
            ) : null}
          </p>
        </div>
        <span className="inline-flex shrink-0 items-center gap-1 rounded-control border border-line bg-inset px-2 py-1 text-2xs font-semibold uppercase tracking-label text-fg-muted">
          <ShieldOff className="h-3 w-3" aria-hidden="true" /> Not downloadable
        </span>
      </div>

      <div className="space-y-3.5 px-4 py-3.5 text-xs">
        {attachment.detected_description ? (
          <p className="break-words leading-relaxed text-fg-secondary">{attachment.detected_description}</p>
        ) : null}

        <dl className="grid gap-x-5 gap-y-3 sm:grid-cols-2 lg:grid-cols-4">
          <MetaItem label="Declared MIME">
            <span className="break-all font-mono">{attachment.mime_type || '—'}</span>
          </MetaItem>
          <MetaItem label="Detected type">
            <span className="break-all font-mono">{attachment.detected_file_type || 'unknown'}</span>
          </MetaItem>
          <MetaItem label="Extension / type checks">
            <span className="flex flex-wrap gap-1.5">
              <FlagBadge label="double extension" state={flagState(attachment.double_extension)} />
              <FlagBadge label="macro-enabled" state={flagState(attachment.macro_enabled)} />
              <FlagBadge label="encrypted" state={flagState(attachment.encrypted)} />
              {executableSignature ? <Badge tone="rose">executable signature</Badge> : null}
            </span>
          </MetaItem>
          <MetaItem label="Analyzer rule ids">
            {Array.isArray(attachment.finding_rule_ids) && attachment.finding_rule_ids.length ? (
              <span className="flex flex-wrap gap-1.5">
                {(attachment.finding_rule_ids as unknown[]).map((ruleId, index) => (
                  <span key={`${String(ruleId)}-${index}`} className="rounded-full border border-line bg-inset px-2 py-0.5 font-mono text-2xs text-fg-secondary">
                    {String(ruleId)}
                  </span>
                ))}
              </span>
            ) : (
              '—'
            )}
          </MetaItem>
        </dl>

        <div>
          <p className="mb-1.5 text-2xs font-semibold uppercase tracking-label text-fg-muted">Hashes and file signature (copy only — never download)</p>
          <dl className="grid gap-x-5 gap-y-2.5 sm:grid-cols-2">
            <MetaItem label="SHA-256" className="sm:col-span-2">
              <CopyableValue value={attachment.sha256 || ''} max={96} copyLabel="Copy attachment SHA-256" />
            </MetaItem>
            <MetaItem label="SHA-1">
              <CopyableValue value={attachment.sha1 || ''} max={72} copyLabel="Copy attachment SHA-1" />
            </MetaItem>
            <MetaItem label="MD5">
              <CopyableValue value={attachment.md5 || ''} max={72} copyLabel="Copy attachment MD5" />
            </MetaItem>
            <MetaItem label="Signature hex (magic bytes)" className="sm:col-span-2">
              {attachment.signature_hex ? (
                <CopyableValue value={attachment.signature_hex} max={80} copyLabel="Copy file signature hex" />
              ) : (
                <span className="text-fg-muted">No known magic bytes recorded</span>
              )}
            </MetaItem>
          </dl>
        </div>

        {attachment.analysis_note ? (
          <p className="rounded-control border border-line bg-inset px-3 py-2 text-2xs leading-relaxed text-fg-secondary">
            <span className="font-semibold text-fg">Analyzer note: </span>
            {String(attachment.analysis_note)}
          </p>
        ) : null}

        {hasArchiveInfo ? (
          <details className="group rounded-control border border-line bg-inset/60">
            <summary className="cursor-pointer select-none px-3 py-2 text-2xs font-medium text-fg-secondary transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent">
              Archive inspection metadata
              {typeof attachment.archive_entries === 'number' ? ` (${attachment.archive_entries} entries)` : ''}
            </summary>
            <div className="space-y-2 border-t border-line px-3 py-2.5">
              <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-3">
                <MetaItem label="Archive entries">{attachment.archive_entries ?? '—'}</MetaItem>
                <MetaItem label="Archive bomb suspected">
                  <FlagBadge label="bomb" state={flagState(attachment.archive_bomb_suspected)} />
                </MetaItem>
                <MetaItem label="Archive encrypted">
                  <FlagBadge label="encrypted" state={flagState(attachment.archive_encrypted)} />
                </MetaItem>
              </dl>
              {entryNames.length ? (
                <div>
                  <p className="mb-1 text-2xs font-semibold uppercase tracking-label text-fg-muted">
                    Entry names sample ({entryNames.length})
                  </p>
                  <ul className="space-y-1">
                    {entryNames.slice(0, 20).map((name, index) => (
                      <li key={index} className="break-all font-mono text-2xs text-fg-secondary">
                        {name}
                      </li>
                    ))}
                  </ul>
                  {entryNames.length > 20 ? (
                    <p className="mt-1 text-2xs text-fg-muted">+{entryNames.length - 20} more entry names not shown.</p>
                  ) : null}
                </div>
              ) : null}
              {inspectionNotes.length ? (
                <ul className="list-disc space-y-1 pl-5 text-2xs leading-relaxed text-fg-secondary">
                  {inspectionNotes.map((note, index) => (
                    <li key={index} className="break-words">
                      {note}
                    </li>
                  ))}
                </ul>
              ) : null}
              <JsonBlock
                value={{
                  archive_entries: attachment.archive_entries,
                  archive_bomb_suspected: attachment.archive_bomb_suspected,
                  archive_encrypted: attachment.archive_encrypted,
                  entry_names_sample: attachment.entry_names_sample,
                  inspection_notes: attachment.inspection_notes,
                }}
                label="Raw archive inspection fields"
                maxHeight="max-h-48"
              />
            </div>
          </details>
        ) : null}

        {findings.length ? (
          <div>
            <p className="mb-1.5 text-2xs font-semibold uppercase tracking-label text-fg-muted">Attachment findings ({findings.length})</p>
            <ul className="space-y-1.5">
              {findings.map((finding, index) => (
                <li key={`${finding.rule_id}-${index}`} className="rounded-control border border-line bg-inset px-3 py-2">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    {finding.severity ? <SeverityBadge severity={finding.severity} /> : null}
                    <span className="break-words font-medium text-fg">{finding.title ?? humanize(finding.rule_id)}</span>
                    {finding.rule_id ? <span className="font-mono text-2xs text-fg-muted">{finding.rule_id}</span> : null}
                    {typeof finding.confidence === 'number' ? (
                      <span className="text-2xs text-fg-muted">confidence {formatPercent(finding.confidence)}</span>
                    ) : null}
                  </div>
                  {finding.description ? <p className="mt-1 break-words leading-relaxed text-fg-secondary">{finding.description}</p> : null}
                  {finding.evidence ? (
                    <p className="mt-1 break-all font-mono text-2xs leading-relaxed text-fg-muted">{finding.evidence}</p>
                  ) : null}
                  {finding.recommended_action ? (
                    <p className="mt-1 break-words leading-relaxed text-fg-secondary">
                      <span className="font-semibold text-fg">Recommended action: </span>
                      {finding.recommended_action}
                    </p>
                  ) : null}
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="text-2xs text-fg-muted">No attachment-specific findings were recorded.</p>
        )}

        <JsonBlock value={attachment} label="Full stored attachment analysis object" maxHeight="max-h-64" />
      </div>
    </article>
  );
}

export function AttachmentsTab() {
  const { investigationId } = useParams();
  const query = useQuery({
    queryKey: ['investigation-tab', investigationId, 'attachments'],
    queryFn: ({ signal }) => api.get<AttachmentsTabResponse>(`/investigations/${investigationId}/attachments`, signal),
    enabled: Boolean(investigationId),
  });

  if (query.isLoading) return <LoadingState label="Loading attachment analysis…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  if (!data.available) {
    return (
      <Panel aria-label="Attachment analysis unavailable">
        <div className="p-4 sm:p-5">
          <EmptyState
            title="Attachment analysis output is not available yet"
            description="Attachment metadata, hashes and analyzer findings will appear here once the attachment module has run."
          />
        </div>
      </Panel>
    );
  }

  const attachments = data.attachments ?? [];

  return (
    <div className="space-y-4">
      <Notice tone="amber" className="flex items-start gap-2">
        <ShieldOff className="mt-0.5 h-3.5 w-3.5 shrink-0 text-medium" aria-hidden="true" />
        <span>
          <strong>Attachments are never executed, detonated or offered for download.</strong>{' '}
          {data.note ||
            'PhishLab only inspects stored declarations and file signatures. Original attachment files remain outside the web root and cannot be retrieved from this workspace.'}
        </span>
      </Notice>

      <Panel aria-label="Attachment summary">
        <PanelHeader
          title="Attachment summary"
          description="Counts stored by the attachment module. No attachment was opened or executed to produce them."
        />
        <div className="px-4 py-4 sm:px-5">
          <SummaryGrid summary={data.summary} columns={4} />
        </div>
      </Panel>

      {attachments.length ? (
        <section aria-label="Analyzed attachments">
          <h2 className="mb-2 text-sm font-semibold text-fg">Analyzed attachments ({attachments.length})</h2>
          <div className="space-y-3">
            {attachments.map((attachment, index) => (
              <AttachmentCard key={`${attachment.sha256}-${index}`} attachment={attachment} />
            ))}
          </div>
        </section>
      ) : (
        <Panel aria-label="No attachments found">
          <div className="p-4 sm:p-5">
            <EmptyState
              title="No attachments were found in this email"
              description="Multipart parts without a filename or inline disposition are treated as message body content, not attachments."
            />
          </div>
        </Panel>
      )}

      {data.records?.length ? (
        <Panel aria-label="Stored attachment records">
          <PanelHeader
            title="Stored attachment records"
            count={data.records.length}
            description="Database records retained for audit and indicator linking. There is no download action by design."
            aside={<Code2 className="h-4 w-4 text-fg-muted" aria-hidden="true" />}
          />
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>Detected type</th>
                  <th>Size</th>
                  <th>Risk</th>
                  <th>SHA-256</th>
                  <th>Recorded</th>
                </tr>
              </thead>
              <tbody>
                {data.records.map((record) => (
                  <tr key={record.id}>
                    <td className="max-w-[14rem] break-all font-mono text-2xs text-fg">{record.filename}</td>
                    <td className="break-words text-2xs text-fg-secondary">{record.detected_file_type || record.mime_type}</td>
                    <td className="whitespace-nowrap text-2xs tabular-nums text-fg-secondary">{formatBytes(record.file_size)}</td>
                    <td>
                      <SeverityBadge severity={record.risk_level} />
                    </td>
                    <td className="max-w-[14rem]">
                      <CopyableValue value={record.sha256} max={28} copyLabel="Copy record SHA-256" valueClassName="text-2xs" />
                    </td>
                    <td className="whitespace-nowrap text-2xs text-fg-muted">{formatDate(record.created_at, false)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      ) : null}

      <p className="flex items-start gap-1.5 text-2xs leading-relaxed text-fg-muted">
        <FileWarning className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
        <span>
          File type detection relies on declarations and magic-byte signatures. Obfuscated or encrypted content may not be identified.
          Extension and MIME mismatch warnings are reported by the attachment analyzer and are not recalculated in this view.
        </span>
      </p>
    </div>
  );
}
