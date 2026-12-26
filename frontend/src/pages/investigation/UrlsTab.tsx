import { useQuery } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { EyeOff, Globe2, ShieldAlert } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatPercent, humanize, titleCase } from '../../lib/format';
import { cn } from '../../lib/cn';
import type { Severity, UrlItem, UrlsTabResponse } from '../../types';
import { Badge, EmptyState, ErrorAlert, JsonBlock, LoadingState, Notice } from '../../components/ui';
import { SeverityBadge, StatusBadge } from '../../components/shared';
import { SummaryGrid } from '../../components/SummaryGrid';
import { CopyableValue, LongValue, MetaItem, Panel, PanelHeader } from './investigation-ui';

function UrlFindingList({ findings }: { findings: Array<Record<string, any>> }) {
  if (!findings.length) return null;
  return (
    <ul className="space-y-1.5">
      {findings.map((finding, index) => (
        <li key={`${finding.rule_id ?? 'finding'}-${index}`} className="rounded-control border border-line bg-inset px-3 py-2 text-xs">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            {finding.severity ? <SeverityBadge severity={finding.severity as Severity} /> : null}
            <span className="break-words font-medium text-fg">{finding.title ?? humanize(String(finding.rule_id ?? 'finding'))}</span>
            {finding.rule_id ? <span className="font-mono text-2xs text-fg-muted">{finding.rule_id}</span> : null}
            {typeof finding.confidence === 'number' ? (
              <span className="text-2xs text-fg-muted">confidence {formatPercent(finding.confidence)}</span>
            ) : null}
          </div>
          {finding.description || finding.explanation ? (
            <p className="mt-1 break-words leading-relaxed text-fg-secondary">{finding.description ?? finding.explanation}</p>
          ) : null}
          {finding.evidence ? (
            <p className="mt-1 break-all font-mono text-2xs leading-relaxed text-fg-muted">
              {typeof finding.evidence === 'string' ? finding.evidence : JSON.stringify(finding.evidence)}
            </p>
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
  );
}

function QueryParams({ params }: { params: UrlItem['query_params'] }) {
  const entries: Array<{ name: string; value: unknown; redacted: boolean }> = Array.isArray(params)
    ? params.map((param, index) => ({
        name: String(param?.name ?? `param_${index + 1}`),
        value: param?.value,
        redacted: Boolean(param?.redacted),
      }))
    : Object.entries(params ?? {}).map(([name, value]) => ({
        name,
        value,
        redacted: typeof value === 'string' && /redact/i.test(value),
      }));
  if (!entries.length) return null;

  return (
    <ul className="space-y-1">
      {entries.map((param, index) => {
        const raw = param.value;
        const text =
          raw === null || raw === undefined || raw === ''
            ? param.redacted
              ? '[redacted]'
              : '—'
            : typeof raw === 'string'
              ? raw
              : JSON.stringify(raw);
        return (
          <li
            key={`${param.name}-${index}`}
            className="flex min-w-0 flex-wrap items-center gap-x-1.5 rounded-control border border-line bg-inset px-2.5 py-1.5 font-mono text-2xs"
          >
            <span className="font-semibold text-fg">{param.name}</span>
            <span className="text-fg-muted">=</span>
            <span className={cn('min-w-0 break-all', param.redacted ? 'italic text-fg-muted' : 'text-fg-secondary')}>{text}</span>
            {param.redacted ? (
              <span className="rounded-full border border-line bg-panel-raised px-1.5 py-0.5 text-2xs font-sans font-semibold text-fg-muted">
                value redacted
              </span>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}

function anchorLabel(anchor: Record<string, any> | string, index: number): { text: string; meta: string } {
  if (typeof anchor === 'string') return { text: anchor, meta: `anchor ${index + 1}` };
  const text =
    anchor.text ??
    anchor.label ??
    anchor.title ??
    anchor.href ??
    anchor.url ??
    anchor.value ??
    `anchor ${index + 1}`;
  const metaParts = [
    anchor.tag ? `<${anchor.tag}>` : null,
    anchor.attribute ? `attribute: ${anchor.attribute}` : null,
    anchor.host ? `host: ${anchor.host}` : null,
  ].filter(Boolean);
  return { text: String(text), meta: metaParts.join(' · ') || `anchor ${index + 1}` };
}

function UrlCard({ url }: { url: UrlItem }) {
  const anchors = Array.isArray(url.anchors) ? url.anchors : [];
  const brandMatches = url.brand_matches ?? [];
  const queryParams = url.query_params;
  const hasQueryParams = Array.isArray(queryParams) ? queryParams.length > 0 : Boolean(queryParams && Object.keys(queryParams).length);
  const notEnriched = !url.enrichment_status || url.enrichment_status === 'not_enriched';

  return (
    <article className="rounded-card border border-line bg-panel">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-4 py-3.5">
        <div className="min-w-0 flex-1 space-y-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={url.risk_level} score={url.risk_score} />
            {url.is_ip_based ? (
              <Badge tone="rose">IP-literal host{url.ip_version ? ` (${url.ip_version})` : ''}</Badge>
            ) : null}
            {url.scheme_inferred ? <Badge tone="amber">Scheme inferred (hxxp)</Badge> : null}
            {!notEnriched ? (
              <StatusBadge
                value={url.enrichment_status}
                label={`Enrichment: ${humanize(url.enrichment_status)}`}
              />
            ) : (
              <Badge tone="slate">Not enriched — static heuristics only</Badge>
            )}
          </div>
          <div className="min-w-0">
            <p className="mb-0.5 text-2xs font-semibold uppercase tracking-label text-fg-muted">Displayed URL (plain text, never a link)</p>
            <CopyableValue
              value={url.display_url || url.normalized_url || url.original_url}
              max={92}
              copyLabel="Copy displayed URL"
              valueClassName="text-xs font-medium text-fg"
            />
          </div>
          <dl className="flex flex-wrap items-center gap-x-4 gap-y-1 text-2xs text-fg-muted">
            <div className="inline-flex min-w-0 items-center gap-1">
              <Globe2 className="h-3 w-3 shrink-0" aria-hidden="true" />
              <dt>Host</dt>
              <dd className="min-w-0 break-all font-mono text-fg-secondary">{url.display_hostname || url.hostname || '—'}</dd>
            </div>
            {url.root_domain ? (
              <div className="inline-flex min-w-0 items-center gap-1">
                <dt>Root</dt>
                <dd className="min-w-0 break-all font-mono text-fg-secondary">{url.root_domain}</dd>
              </div>
            ) : null}
            <div className="inline-flex items-center gap-1">
              <dt>Protocol</dt>
              <dd className="font-mono text-fg-secondary">{url.protocol || '—'}</dd>
            </div>
            <div className="inline-flex items-center gap-1">
              <dt>Port</dt>
              <dd className="font-mono tabular-nums text-fg-secondary">
                {url.port ?? '—'}
                {url.port_explicit ? ' (explicit)' : url.port ? ' (default)' : ''}
              </dd>
            </div>
          </dl>
        </div>
        <div className="shrink-0 rounded-control border border-line bg-inset px-3 py-2 text-right">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Risk assessment</p>
          <p className="mt-0.5 text-lg font-semibold leading-none tabular-nums text-fg">{url.risk_score}</p>
          <p className="mt-1 text-2xs text-fg-secondary">{titleCase(url.risk_level)} · heuristic</p>
        </div>
      </div>

      <div className="space-y-3.5 px-4 py-3.5 text-xs">
        <dl className="grid gap-x-5 gap-y-3 sm:grid-cols-2">
          <MetaItem label="Path">
            <CopyableValue value={url.path || '/'} max={72} copyLabel="Copy URL path" />
          </MetaItem>
          <MetaItem label="Sources / anchors">
            {url.sources?.length ? url.sources.join(', ') : '—'}
            {' · '}
            {anchors.length ? `${anchors.length} anchor${anchors.length === 1 ? '' : 's'}` : 'no anchor text'}
          </MetaItem>
        </dl>

        <p className="text-2xs leading-relaxed text-fg-muted">
          {notEnriched
            ? 'No external reputation lookup has been run for this URL. The assessment is based on static parsing and heuristic rules only.'
            : `External enrichment status: ${humanize(url.enrichment_status)}. Provider verdicts reflect third-party data at lookup time.`}
        </p>

        {brandMatches.length ? (
          <div>
            <p className="mb-1.5 text-2xs font-semibold uppercase tracking-label text-fg-muted">Brand impersonation matches</p>
            <ul className="flex flex-wrap gap-1.5">
              {brandMatches.map((match, index) => (
                <li key={index}>
                  <Badge tone="rose" className="whitespace-normal text-left">
                    {typeof match === 'string'
                      ? match
                      : String(match.matched_brand ?? match.brand ?? match.name ?? match.label ?? match.brand_name ?? 'brand')}
                    {typeof match === 'object' && match.matched_label ? ` · ${match.matched_label}` : ''}
                    {typeof match === 'object' && typeof match.confidence === 'number' ? ` (${formatPercent(match.confidence)})` : ''}
                  </Badge>
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        {hasQueryParams ? (
          <details className="group rounded-control border border-line bg-inset/60" open={false}>
            <summary className="cursor-pointer select-none px-3 py-2 text-2xs font-medium text-fg-secondary transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent">
              Query parameters ({(Array.isArray(queryParams) ? queryParams.length : Object.keys(queryParams).length)} recorded — sensitive values are redacted by the API)
            </summary>
            <div className="space-y-2 border-t border-line px-3 py-2.5">
              <QueryParams params={queryParams} />
              <JsonBlock value={queryParams} label="Stored query parameter metadata" maxHeight="max-h-52" />
            </div>
          </details>
        ) : null}

        {url.findings?.length ? (
          <div>
            <p className="mb-1.5 text-2xs font-semibold uppercase tracking-label text-fg-muted">URL findings ({url.findings.length})</p>
            <UrlFindingList findings={url.findings} />
          </div>
        ) : (
          <p className="text-2xs text-fg-muted">No rule-based URL findings were recorded for this link.</p>
        )}

        {anchors.length > 0 ? (
          <details className="group rounded-control border border-line bg-inset/60">
            <summary className="cursor-pointer select-none px-3 py-2 text-2xs font-medium text-fg-secondary transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent">
              Anchor / link context ({anchors.length})
            </summary>
            <div className="space-y-2 border-t border-line px-3 py-2.5">
              <ul className="space-y-1.5">
                {anchors.map((anchor, index) => {
                  const label = anchorLabel(anchor, index);
                  return (
                    <li key={index} className="rounded-control border border-line bg-panel px-2.5 py-1.5">
                      <p className="break-words text-xs text-fg-secondary">{label.text}</p>
                      <p className="mt-0.5 font-mono text-2xs text-fg-muted">{label.meta} · anchor text is untrusted and not clickable</p>
                    </li>
                  );
                })}
              </ul>
              <JsonBlock value={anchors} label="Raw anchor metadata" />
            </div>
          </details>
        ) : null}

        <details className="group rounded-control border border-line bg-inset/60">
          <summary className="cursor-pointer select-none px-3 py-2 text-2xs font-medium text-fg-secondary transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent">
            Original and normalized URL strings (plain text)
          </summary>
          <dl className="space-y-2 border-t border-line px-3 py-2.5">
            <MetaItem label="Original URL (as extracted)">
              {url.original_url ? <CopyableValue value={url.original_url} max={96} copyLabel="Copy original URL" /> : '—'}
            </MetaItem>
            <MetaItem label="Normalized URL">
              {url.normalized_url ? <CopyableValue value={url.normalized_url} max={96} copyLabel="Copy normalized URL" /> : <LongValue value={undefined} />}
            </MetaItem>
          </dl>
        </details>
      </div>
    </article>
  );
}

export function UrlsTab() {
  const { investigationId } = useParams();
  const query = useQuery({
    queryKey: ['investigation-tab', investigationId, 'urls'],
    queryFn: ({ signal }) => api.get<UrlsTabResponse>(`/investigations/${investigationId}/urls`, signal),
    enabled: Boolean(investigationId),
  });

  if (query.isLoading) return <LoadingState label="Loading URL analysis…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  if (!data.available) {
    return (
      <Panel aria-label="URL analysis unavailable">
        <div className="p-4 sm:p-5">
          <EmptyState
            title="URL analysis output is not available yet"
            description="Extracted URLs, heuristics and findings will appear here once the URL module has run."
          />
        </div>
      </Panel>
    );
  }

  return (
    <div className="space-y-4">
      <Notice tone="sky" className="flex items-start gap-2">
        <EyeOff className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" aria-hidden="true" />
        <span>
          <strong>Static inspection only.</strong>{' '}
          {data.note ||
            'URLs were parsed statically. PhishLab never visits, resolves or fetches any URL. Query values for sensitive parameter names are redacted.'}{' '}
          URLs are displayed as plain text and are never clickable in this workspace.
        </span>
      </Notice>

      <Panel aria-label="URL summary">
        <PanelHeader
          title="URL summary"
          description="Counts stored by the URL module for this investigation. No URL was visited or resolved to produce them."
        />
        <div className="px-4 py-4 sm:px-5">
          <SummaryGrid summary={data.summary} columns={4} />
        </div>
      </Panel>

      {data.urls.length ? (
        <section aria-label="Extracted URLs">
          <h2 className="mb-2 text-sm font-semibold text-fg">Extracted URLs ({data.urls.length})</h2>
          <div className="space-y-3">
            {data.urls.map((url) => (
              <UrlCard key={`${url.normalized_url}-${url.risk_score}`} url={url} />
            ))}
          </div>
        </section>
      ) : (
        <Panel aria-label="No URLs extracted">
          <div className="p-4 sm:p-5">
            <EmptyState
              title="No URLs were extracted"
              description="The message body did not contain any parseable http(s) links, or links were hidden in an unsupported part."
            />
          </div>
        </Panel>
      )}

      <p className="flex items-start gap-1.5 text-2xs leading-relaxed text-fg-muted">
        <ShieldAlert className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
        <span>
          URL risk scores are heuristic. External intelligence is only added when an analyst explicitly requests enrichment with consent.
          Never browse an extracted URL directly from an analyst workstation.
        </span>
      </p>
    </div>
  );
}
