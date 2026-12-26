import { useQuery } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { Globe2, ShieldAlert } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatPercent, humanize } from '../../lib/format';
import type { DomainItem, DomainsTabResponse, Severity } from '../../types';
import { Badge, EmptyState, ErrorAlert, LoadingState, Notice } from '../../components/ui';
import { SeverityBadge } from '../../components/shared';
import { SummaryGrid } from '../../components/SummaryGrid';
import { CopyableValue, MetaItem, Panel, PanelHeader } from './investigation-ui';

function DomainFindingList({ findings }: { findings: Array<Record<string, any>> }) {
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
          {finding.description ? <p className="mt-1 break-words leading-relaxed text-fg-secondary">{finding.description}</p> : null}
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

function DomainRow({ domain }: { domain: DomainItem }) {
  const subdomains = domain.subdomains ?? [];
  const relatedUrls = domain.related_urls ?? [];
  const relatedAddresses = domain.related_email_addresses ?? [];
  const brandMatches = domain.brand_matches ?? [];
  const findings = domain.findings ?? [];
  const sources = domain.sources ?? [];

  return (
    <article className="rounded-card border border-line bg-panel">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-4 py-3.5">
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={domain.risk_level} />
            {domain.is_idn ? <Badge tone="amber">IDN / punycode</Badge> : null}
            {domain.is_punycode && !domain.is_idn ? <Badge tone="amber">Punycode encoded</Badge> : null}
            {brandMatches.length ? (
              <Badge tone="rose">
                {brandMatches.length} brand look-alike{brandMatches.length === 1 ? '' : 's'}
              </Badge>
            ) : null}
            {domain.investigation_count > 1 ? (
              <Badge tone="sky">Seen in {domain.investigation_count} investigations</Badge>
            ) : null}
          </div>
          <div>
            <CopyableValue
              value={domain.fqdn}
              max={88}
              copyLabel="Copy domain"
              valueClassName="text-sm font-semibold text-fg"
            />
          </div>
          {domain.unicode && domain.unicode !== domain.fqdn ? (
            <p className="break-all text-2xs text-fg-muted">
              Unicode form: <span className="font-mono text-fg-secondary">{domain.unicode}</span>
            </p>
          ) : null}
        </div>

        <dl className="grid w-full min-w-0 grid-cols-3 gap-x-4 gap-y-1 text-2xs sm:w-auto">
          <div className="min-w-0">
            <dt className="font-semibold uppercase tracking-label text-fg-muted">Root</dt>
            <dd className="mt-0.5 break-all font-mono text-fg-secondary">{domain.root_domain || '—'}</dd>
          </div>
          <div className="min-w-0">
            <dt className="font-semibold uppercase tracking-label text-fg-muted">SLD</dt>
            <dd className="mt-0.5 break-all font-mono text-fg-secondary">{domain.sld || '—'}</dd>
          </div>
          <div className="min-w-0">
            <dt className="font-semibold uppercase tracking-label text-fg-muted">TLD</dt>
            <dd className="mt-0.5 break-all font-mono text-fg-secondary">{domain.tld || '—'}</dd>
          </div>
        </dl>
      </div>

      <div className="space-y-3 px-4 py-3.5 text-xs">
        <dl className="grid gap-x-5 gap-y-3 sm:grid-cols-2 lg:grid-cols-4">
          <MetaItem label="Subdomain">
            <span className="break-all font-mono">{domain.subdomain || '—'}</span>
          </MetaItem>
          <MetaItem label="Punycode">
            <span className="break-all font-mono">{domain.punycode || (domain.is_punycode ? domain.fqdn : '—')}</span>
          </MetaItem>
          <MetaItem label="Relationship to email (sources)">
            {sources.length ? sources.map((source) => humanize(source)).join(', ') : '—'}
          </MetaItem>
          <MetaItem label="Related records">
            {relatedUrls.length} URL{relatedUrls.length === 1 ? '' : 's'} · {relatedAddresses.length} address
            {relatedAddresses.length === 1 ? '' : 'es'}
          </MetaItem>
        </dl>

        {subdomains.length ? (
          <div>
            <p className="mb-1 text-2xs font-semibold uppercase tracking-label text-fg-muted">Subdomains observed ({subdomains.length})</p>
            <ul className="flex flex-wrap gap-1.5">
              {subdomains.map((subdomain) => (
                <li key={subdomain} className="max-w-full truncate rounded-full border border-line bg-inset px-2 py-0.5 font-mono text-2xs text-fg-secondary" title={subdomain}>
                  {subdomain}
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        {relatedAddresses.length ? (
          <div>
            <p className="mb-1 text-2xs font-semibold uppercase tracking-label text-fg-muted">
              Related email addresses ({relatedAddresses.length})
            </p>
            <ul className="space-y-1">
              {relatedAddresses.map((address, index) => (
                <li key={`${address}-${index}`} className="min-w-0">
                  <CopyableValue value={address} max={88} copyLabel="Copy related email address" />
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        {brandMatches.length ? (
          <div>
            <p className="mb-1.5 text-2xs font-semibold uppercase tracking-label text-fg-muted">Brand look-alike indicators</p>
            <ul className="space-y-1.5">
              {brandMatches.map((match, index) => {
                const brand =
                  typeof match === 'string'
                    ? match
                    : String(match.matched_brand ?? match.brand ?? match.name ?? match.label ?? 'brand');
                return (
                  <li key={index} className="rounded-control border border-critical/25 bg-critical/10 px-3 py-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="rose">{brand}</Badge>
                      {typeof match === 'object' && typeof match.confidence === 'number' ? (
                        <span className="text-2xs text-fg-muted">confidence {formatPercent(match.confidence)}</span>
                      ) : null}
                      {typeof match === 'object' && typeof match.similarity === 'number' ? (
                        <span className="text-2xs text-fg-muted">similarity {formatPercent(match.similarity)}</span>
                      ) : null}
                    </div>
                    {typeof match === 'object' && match.reason ? (
                      <p className="mt-1 break-words text-xs leading-relaxed text-fg-secondary">{String(match.reason)}</p>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </div>
        ) : null}

        {findings.length ? (
          <div>
            <p className="mb-1.5 text-2xs font-semibold uppercase tracking-label text-fg-muted">Domain findings ({findings.length})</p>
            <DomainFindingList findings={findings} />
          </div>
        ) : (
          <p className="text-2xs text-fg-muted">No rule-based findings were recorded for this domain.</p>
        )}

        {relatedUrls.length ? (
          <details className="group rounded-control border border-line bg-inset/60">
            <summary className="cursor-pointer select-none px-3 py-2 text-2xs font-medium text-fg-secondary transition-colors duration-fast hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent">
              Related URL strings ({relatedUrls.length}) — plain text, never links
            </summary>
            <ul className="space-y-1.5 border-t border-line px-3 py-2.5">
              {relatedUrls.map((url, index) => (
                <li key={`${url}-${index}`} className="min-w-0">
                  <CopyableValue value={url} max={88} copyLabel="Copy related URL" />
                </li>
              ))}
            </ul>
          </details>
        ) : null}
      </div>
    </article>
  );
}

export function DomainsTab() {
  const { investigationId } = useParams();
  const query = useQuery({
    queryKey: ['investigation-tab', investigationId, 'domains'],
    queryFn: ({ signal }) => api.get<DomainsTabResponse>(`/investigations/${investigationId}/domains`, signal),
    enabled: Boolean(investigationId),
  });

  if (query.isLoading) return <LoadingState label="Loading domain intelligence…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  if (!data.available) {
    return (
      <Panel aria-label="Domain analysis unavailable">
        <div className="p-4 sm:p-5">
          <EmptyState
            title="Domain analysis output is not available yet"
            description="Domains observed in headers, URLs and message content will appear here once the domain module has run."
          />
        </div>
      </Panel>
    );
  }

  const order: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, informational: 1, unknown: 0 };
  const ranked = [...data.domains].sort((a, b) => (order[b.risk_level] ?? 0) - (order[a.risk_level] ?? 0));
  const suspiciousRoots = data.suspicious_roots ?? [];

  return (
    <div className="space-y-4">
      <Notice tone="slate" className="flex items-start gap-2">
        <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
        <span>
          Domains come from the From/Reply-To/Return-Path headers, Message-ID, URL hosts and email addresses found in the message.
          IDN / homograph checks and brand look-alike comparisons are heuristic and do not query DNS, reputation services or certificate
          transparency logs.
        </span>
      </Notice>

      <Panel aria-label="Domain summary">
        <PanelHeader
          title="Domain summary"
          description="Counts stored by the domain module for this investigation."
        />
        <div className="px-4 py-4 sm:px-5">
          <SummaryGrid summary={data.summary} columns={4} />
        </div>
      </Panel>

      {suspiciousRoots.length ? (
        <section aria-label="Suspicious root domains">
          <h2 className="mb-2 flex items-center gap-1.5 text-sm font-semibold text-fg">
            <ShieldAlert className="h-4 w-4 text-critical" aria-hidden="true" /> Suspicious root domains ({suspiciousRoots.length})
          </h2>
          <ul className="flex flex-wrap gap-2">
            {suspiciousRoots.map((root, index) => (
              <li
                key={index}
                className="max-w-full break-all rounded-full border border-critical/30 bg-critical/10 px-2.5 py-1 font-mono text-2xs font-semibold text-critical"
              >
                {typeof root === 'string'
                  ? root
                  : String(root.root_domain ?? root.fqdn ?? root.domain ?? JSON.stringify(root))}
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      {ranked.length ? (
        <section aria-label="Observed domains">
          <h2 className="mb-2 text-sm font-semibold text-fg">Observed domains ({ranked.length})</h2>
          <div className="space-y-3">
            {ranked.map((domain) => (
              <DomainRow key={domain.fqdn} domain={domain} />
            ))}
          </div>
        </section>
      ) : (
        <Panel aria-label="No domains extracted">
          <div className="p-4 sm:p-5">
            <EmptyState
              title="No domains were extracted"
              description="No sender, reply-to, URL host or other domain was identified in this message."
            />
          </div>
        </Panel>
      )}

      <p className="flex items-start gap-1.5 text-2xs leading-relaxed text-fg-muted">
        <Globe2 className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
        <span>
          Domain risk levels reflect static heuristics and brand similarity scoring. Low, informational and unknown ratings are not proof
          of legitimacy or malice; verify out-of-band before acting.
        </span>
      </p>
    </div>
  );
}
