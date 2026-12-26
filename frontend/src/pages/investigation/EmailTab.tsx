import { useQuery } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { Info, Paperclip } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatBytes, formatDate } from '../../lib/format';
import type { EmailIdentity, EmailTabResponse } from '../../types';
import { EmptyState, ErrorAlert, LoadingState, Notice } from '../../components/ui';
import { SummaryGrid } from '../../components/SummaryGrid';
import { CopyableValue, LongValue, MetaItem, Panel, PanelHeader } from './investigation-ui';

function formatIdentities(items: EmailIdentity[] | undefined): string {
  if (!items || items.length === 0) return '—';
  return items.map((item) => (item.name ? `${item.name} <${item.address ?? ''}>` : item.address ?? '')).join(', ');
}

function MimeNode({ node, depth = 0 }: { node: Record<string, any>; depth?: number }) {
  const children: Record<string, any>[] = Array.isArray(node.children) ? node.children : [];
  return (
    <div className={depth > 0 ? 'ml-3 border-l border-line pl-3' : undefined}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 rounded-control border border-line bg-inset px-2.5 py-1.5 text-2xs">
        <span className="break-all font-mono font-semibold text-fg">{node.content_type ?? 'unknown'}</span>
        {node.disposition ? <span className="text-fg-muted">disposition: {node.disposition}</span> : null}
        {node.filename ? (
          <span className="inline-flex min-w-0 items-center gap-1 text-fg-secondary">
            <Paperclip className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span className="break-all">{node.filename}</span>
          </span>
        ) : null}
        {node.charset ? <span className="text-fg-muted">charset: {node.charset}</span> : null}
        {typeof node.decoded_size === 'number' ? <span className="tabular-nums text-fg-muted">{formatBytes(node.decoded_size)}</span> : null}
      </div>
      {children.length ? (
        <div className="mt-1.5 space-y-1.5">
          {children.map((child, index) => (
            <MimeNode key={index} node={child} depth={depth + 1} />
          ))}
        </div>
      ) : null}
    </div>
  );
}

export function EmailTab() {
  const { investigationId } = useParams();
  const query = useQuery({
    queryKey: ['investigation-tab', investigationId, 'email'],
    queryFn: ({ signal }) => api.get<EmailTabResponse>(`/investigations/${investigationId}/email`, signal),
    enabled: Boolean(investigationId),
  });

  if (query.isLoading) return <LoadingState label="Loading email details…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  if (!data.available) {
    return (
      <Panel aria-label="Email details unavailable">
        <div className="p-4 sm:p-5">
          <EmptyState
            title="Email parsing output is not available yet"
            description="Analysis may still be queued, or it failed before completing. Structural email details will appear here once parsing succeeds."
          />
        </div>
      </Panel>
    );
  }

  const metadata = data.metadata ?? {};
  const from = metadata.from as EmailIdentity | null | undefined;
  const headers = data.headers ?? [];
  const bodySummary = (data.body ?? {}) as Record<string, any>;
  const toText = metadata.to?.length ? formatIdentities(metadata.to) : '';
  const replyToText = metadata.reply_to?.length ? formatIdentities(metadata.reply_to) : '';
  const senderText = metadata.sender?.length ? formatIdentities(metadata.sender) : '';
  const ccText = metadata.cc?.length ? formatIdentities(metadata.cc) : '';
  const bccText = metadata.bcc?.length ? formatIdentities(metadata.bcc) : '';

  return (
    <div className="space-y-4">
      <Notice tone="slate" className="flex items-start gap-2">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
        <span>
          These values were parsed from the uploaded message headers. Display names, addresses and dates inside an .eml file can be
          crafted by the sender and are shown as claims, not verified identity. Message content is rendered as plain text only: no raw
          HTML body, remote images or active content are loaded. Raw email bodies are never rendered here; only structural metadata and
          bounded evidence excerpts are stored.
        </span>
      </Notice>

      <div className="grid gap-4 xl:grid-cols-3">
        <Panel className="xl:col-span-2" aria-label="Parsed message metadata">
          <PanelHeader
            title="Parsed message metadata"
            description="Routes, identities and transport headers exactly as extracted from the message. Values are selectable text and never links."
          />
          <dl className="grid gap-x-6 gap-y-3.5 px-4 py-4 sm:grid-cols-2 sm:px-5">
            <MetaItem label="Subject" className="sm:col-span-2">
              <span className="whitespace-pre-wrap break-words text-sm text-fg">{metadata.subject || '(no subject)'}</span>
            </MetaItem>

            <MetaItem label="From">
              <LongValue value={metadata.from_raw || (from ? (from.name ? `${from.name} <${from.address ?? ''}>` : from.address) : undefined)} max={88} />
              {from?.address || from?.name ? (
                <span className="mt-1 block font-mono text-2xs text-fg-muted">
                  display name: {from.name || '(none)'} · address: {from.address || '(none)'}
                </span>
              ) : null}
            </MetaItem>

            <MetaItem label="Date header">
              <span className="font-mono">{metadata.date_iso ?? metadata.date_raw ?? '—'}</span>
              {metadata.date_raw && metadata.date_iso ? (
                <span className="mt-0.5 block break-all font-mono text-2xs text-fg-muted">raw: {metadata.date_raw}</span>
              ) : null}
            </MetaItem>

            <MetaItem label="To">
              <CopyableValue value={toText} max={88} copyLabel="Copy recipient addresses" />
            </MetaItem>

            <MetaItem label="Reply-To">
              <CopyableValue value={replyToText} max={88} copyLabel="Copy Reply-To addresses" />
            </MetaItem>

            <MetaItem label="Return-Path">
              <CopyableValue value={metadata.return_path_raw || metadata.return_path || ''} max={88} copyLabel="Copy Return-Path" />
            </MetaItem>

            <MetaItem label="Envelope sender">
              <CopyableValue value={senderText} max={88} copyLabel="Copy envelope sender" />
            </MetaItem>

            <MetaItem label="Cc / Bcc">
              <div className="space-y-0.5">
                <CopyableValue value={ccText} max={72} copyLabel="Copy Cc addresses" valueClassName="text-fg-secondary" />
                <div>
                  <span className="mr-1 font-mono text-2xs text-fg-muted">Bcc:</span>
                  <CopyableValue value={bccText} max={72} copyLabel="Copy Bcc addresses" valueClassName="text-fg-secondary" />
                </div>
              </div>
            </MetaItem>

            <MetaItem label="Message-ID">
              <CopyableValue value={metadata.message_id || ''} max={72} copyLabel="Copy Message-ID" />
            </MetaItem>

            <MetaItem label="MIME version">
              <span className="font-mono">{metadata.mime_version || '—'}</span>
            </MetaItem>

            <MetaItem label="Content-Type">
              <LongValue value={metadata.content_type || ''} max={96} />
            </MetaItem>

            <MetaItem label="X-Mailer / User-Agent">
              <div className="space-y-0.5">
                <LongValue value={metadata.x_mailer || ''} max={72} />
                <LongValue value={metadata.user_agent || ''} max={72} className="block text-fg-muted" />
              </div>
            </MetaItem>

            {metadata.list_unsubscribe ? (
              <MetaItem label="List-Unsubscribe" className="sm:col-span-2">
                <CopyableValue value={metadata.list_unsubscribe} max={88} copyLabel="Copy List-Unsubscribe value" />
              </MetaItem>
            ) : null}
          </dl>
        </Panel>

        <div className="space-y-4">
          <Panel aria-label="Body structure summary">
            <PanelHeader title="Body structure summary" />
            <div className="px-4 py-4 sm:px-5">
              <SummaryGrid summary={bodySummary} columns={2} />
              <p className="mt-2.5 text-2xs leading-relaxed text-fg-muted">
                Character counts describe the decoded text parts. HTML parts are counted but never rendered or loaded. Extracted evidence
                excerpts are available in the Content tab.
              </p>
            </div>
          </Panel>

          <Panel aria-label="Stored artifact">
            <PanelHeader title="Stored artifact" />
            <div className="space-y-3 px-4 py-4 sm:px-5">
              {data.artifact ? (
                <>
                  <dl className="space-y-3">
                    <MetaItem label="Original filename">
                      <span className="break-all font-mono text-fg">{data.artifact.original_filename}</span>
                    </MetaItem>
                    <MetaItem label="Size">
                      {formatBytes(data.artifact.file_size)}
                      {typeof data.raw_size === 'number' ? ` (${formatBytes(data.raw_size)} parsed)` : ''}
                    </MetaItem>
                    <MetaItem label="SHA-256">
                      <CopyableValue value={data.artifact.artifact_hash} max={80} copyLabel="Copy artifact SHA-256" />
                    </MetaItem>
                    <MetaItem label="Stored">{formatDate(data.artifact.created_at)}</MetaItem>
                  </dl>
                  <p className="rounded-control border border-line bg-inset px-2.5 py-2 text-2xs leading-relaxed text-fg-muted">
                    The original email file is kept outside the web root and is never downloadable. Only this analysis output is exposed.
                  </p>
                </>
              ) : (
                <p className="text-xs text-fg-muted">No stored email artifact is linked to this investigation.</p>
              )}
            </div>
          </Panel>
        </div>
      </div>

      {data.parser_warnings?.length ? (
        <Notice tone="amber">
          <strong>Parser warnings ({data.parser_warnings.length}):</strong>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            {data.parser_warnings.map((warning, index) => (
              <li key={index} className="break-words">
                {warning}
              </li>
            ))}
          </ul>
        </Notice>
      ) : null}

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel aria-label="MIME structure">
          <PanelHeader
            title="MIME structure"
            description="Part hierarchy reported by the parser. Content is not fetched or rendered."
          />
          <div className="px-4 py-4 sm:px-5">
            {data.mime_structure ? (
              <MimeNode node={data.mime_structure} />
            ) : (
              <p className="text-xs text-fg-muted">No MIME structure was recorded.</p>
            )}
          </div>
        </Panel>

        <Panel aria-label="Parsed headers">
          <PanelHeader
            title="Parsed headers"
            count={headers.length}
            description="Header names and values as extracted from the uploaded message."
          />
          {headers.length ? (
            <div className="m-4 max-h-[26rem] overflow-auto rounded-control border border-line sm:m-5">
              <table className="data-table">
                <thead className="sticky top-0 z-10">
                  <tr>
                    <th className="w-44">Header</th>
                    <th>Value</th>
                  </tr>
                </thead>
                <tbody>
                  {headers.map((header, index) => (
                    <tr key={`${header.name}-${index}`}>
                      <td className="whitespace-nowrap align-top font-mono text-2xs font-semibold text-fg">{header.name}</td>
                      <td className="break-all font-mono text-2xs text-fg-secondary">{header.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="p-4 sm:p-5">
              <EmptyState title="No headers retained" description="The parser did not store individual header rows for this message." />
            </div>
          )}
        </Panel>
      </div>

      <p className="text-2xs leading-relaxed text-fg-muted">
        Header values are untrusted input. They are displayed escaped as plain text with no HTML interpretation, automatic link activation
        or remote resource loading.
      </p>
    </div>
  );
}
