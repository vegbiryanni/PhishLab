import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { ArrowUpRight, Fingerprint, Radar, ShieldCheck } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatDate, formatPercent, humanize } from '../../lib/format';
import type { Indicator, IocsTabResponse, LinkedIndicatorItem } from '../../types';
import { useAuth } from '../../lib/auth-context';
import { Badge, Button, EmptyState, ErrorAlert, LoadingState, Notice } from '../../components/ui';
import { EnrichIndicatorDialog, SeverityBadge, StatusBadge } from '../../components/shared';
import { SummaryGrid } from '../../components/SummaryGrid';
import { CopyableValue, MetaItem, Panel, PanelHeader, indicatorTypeLabel } from './investigation-ui';

const ENRICHABLE_TYPES = new Set(['url', 'domain', 'ipv4', 'ipv6', 'sha256', 'sha1', 'md5']);

function IndicatorCard({
  item,
  canLookup,
  onEnrich,
}: {
  item: LinkedIndicatorItem;
  canLookup: boolean;
  onEnrich: (indicator: Indicator) => void;
}) {
  const indicator = item.indicator;
  const canEnrich = canLookup && ENRICHABLE_TYPES.has(indicator.indicator_type);
  const sources = item.sources ?? [];
  const detectionModules =
    item.detection_modules?.length
      ? item.detection_modules
      : Array.from(new Set((item.links ?? []).map((link) => link.detection_module)));
  const enrichmentStatus = indicator.enrichment_status || 'not_recorded';
  const confidenceLabels = Array.from(
    new Set(
      (item.links ?? [])
        .map((link) => link.confidence)
        .filter((value): value is number => typeof value === 'number')
        .map((value) => formatPercent(value)),
    ),
  );

  return (
    <article className="flex min-w-0 flex-col rounded-card border border-line bg-panel">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-line px-4 py-3">
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone="slate" className="font-mono uppercase tracking-label">
              {indicatorTypeLabel(indicator.indicator_type)}
            </Badge>
            <SeverityBadge severity={indicator.risk_level} />
            <StatusBadge
              value={enrichmentStatus}
              label={indicator.enrichment_status ? `Enrichment: ${humanize(indicator.enrichment_status)}` : 'Enrichment: not recorded'}
            />
            {indicator.occurrences > 1 ? <Badge tone="sky">{indicator.occurrences}× occurrences</Badge> : null}
          </div>
          <div className="min-w-0">
            <CopyableValue
              value={indicator.indicator_value}
              max={84}
              copyLabel="Copy indicator value"
              valueClassName="text-xs font-semibold text-fg"
            />
          </div>
          {indicator.normalized_value && indicator.normalized_value !== indicator.indicator_value ? (
            <p className="min-w-0 text-2xs text-fg-muted">
              normalized:{' '}
              <CopyableValue
                value={indicator.normalized_value}
                max={76}
                copyLabel="Copy normalized indicator value"
                valueClassName="font-normal text-fg-muted"
              />
            </p>
          ) : null}
        </div>
        <Link
          to={`/iocs/${indicator.id}`}
          className="link inline-flex shrink-0 items-center gap-1 rounded-sm text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel"
        >
          Open in IOC Explorer <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
        </Link>
      </div>

      <div className="flex flex-1 flex-col space-y-3 px-4 py-3">
        <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 sm:grid-cols-4">
          <MetaItem label="Occurrences">
            <span className="tabular-nums">{indicator.occurrences}</span>
          </MetaItem>
          <MetaItem label="First seen">{formatDate(indicator.first_seen, false)}</MetaItem>
          <MetaItem label="Last seen">{formatDate(indicator.last_seen, false)}</MetaItem>
          <MetaItem label="Detection confidence">
            {confidenceLabels.length ? confidenceLabels.join(' / ') : '—'}
          </MetaItem>
          <MetaItem label="Sources" className="col-span-2">
            {sources.length ? sources.map((source) => humanize(source)).join(', ') : '—'}
          </MetaItem>
          <MetaItem label="Detection modules" className="col-span-2">
            {detectionModules.length ? detectionModules.map((module) => humanize(module)).join(', ') : '—'}
          </MetaItem>
        </dl>

        <div>
          <p className="mb-1 text-2xs font-semibold uppercase tracking-label text-fg-muted">
            Detection links / related findings ({item.links?.length ?? 0})
          </p>
          {item.links?.length ? (
            <ul className="space-y-1">
              {item.links.map((link) => (
                <li key={link.id} className="rounded-control border border-line bg-inset px-2.5 py-1.5 text-2xs">
                  <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                    <span className="text-fg-secondary">
                      <span className="font-medium text-fg">{humanize(link.detection_module)}</span> · source {humanize(link.source)}
                    </span>
                    <span className="tabular-nums text-fg-muted">
                      confidence {formatPercent(link.confidence)} · {link.occurrences}× · first {formatDate(link.first_seen, false)} · last{' '}
                      {formatDate(link.last_seen, false)}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-2xs text-fg-muted">No detection links were recorded for this indicator.</p>
          )}
        </div>

        <div className="mt-auto flex flex-wrap items-center justify-between gap-2 border-t border-line pt-2.5">
          <p className="flex items-start gap-1 text-2xs leading-relaxed text-fg-muted">
            <ShieldCheck className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
            <span>Enrichment is optional, requires explicit consent, and is the only path that leaves PhishLab.</span>
          </p>
          {canEnrich ? (
            <Button size="sm" variant="outline" onClick={() => onEnrich(indicator)}>
              <Radar className="h-3.5 w-3.5" aria-hidden="true" /> Enrich with threat intel
            </Button>
          ) : null}
        </div>
      </div>
    </article>
  );
}

export function IocsTab() {
  const { investigationId } = useParams();
  const { can } = useAuth();
  const [enrichTarget, setEnrichTarget] = useState<Indicator | null>(null);
  const canLookup = can('run_intelligence_lookup');

  const query = useQuery({
    queryKey: ['investigation-tab', investigationId, 'iocs'],
    queryFn: ({ signal }) => api.get<IocsTabResponse>(`/investigations/${investigationId}/iocs`, signal),
    enabled: Boolean(investigationId),
  });

  if (query.isLoading) return <LoadingState label="Loading indicators…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  if (!data.available) {
    return (
      <Panel aria-label="Indicator extraction unavailable">
        <div className="p-4 sm:p-5">
          <EmptyState
            title="Indicator extraction output is not available yet"
            description="Normalized indicators, sources and detection links will appear here once the extraction module has run."
          />
        </div>
      </Panel>
    );
  }

  return (
    <div className="space-y-4">
      <Notice tone="slate">
        Indicators are deduplicated across investigations by type and normalized value. Display values for URLs redact sensitive query
        parameters. Occurrence counts reflect the number of linked investigations, not raw mentions in the message. No enrichment data is
        shown unless an analyst has explicitly requested a lookup.
      </Notice>

      <Panel aria-label="Indicator summary">
        <PanelHeader
          title="Indicator summary"
          count={data.total}
          description="Counts stored by the indicator extraction module for this investigation."
        />
        <div className="px-4 py-4 sm:px-5">
          <SummaryGrid summary={data.summary} columns={4} />
        </div>
      </Panel>

      {data.items.length ? (
        <section aria-label="Extracted indicators">
          <h2 className="mb-2 text-sm font-semibold text-fg">Extracted indicators ({data.items.length})</h2>
          <div className="grid gap-3 xl:grid-cols-2">
            {data.items.map((item) => (
              <IndicatorCard key={item.indicator.id} item={item} canLookup={canLookup} onEnrich={setEnrichTarget} />
            ))}
          </div>
        </section>
      ) : (
        <Panel aria-label="No indicators extracted">
          <div className="p-4 sm:p-5">
            <EmptyState
              title="No indicators were extracted"
              description="The extraction module did not record any normalized URL, domain, address, hash or other indicator for this message."
            />
          </div>
        </Panel>
      )}

      <p className="flex items-start gap-1.5 text-2xs leading-relaxed text-fg-muted">
        <Fingerprint className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
        <span>
          Indicator values are untrusted extracted text and are never clickable here. Copy values only into approved analysis tooling.
        </span>
      </p>

      <EnrichIndicatorDialog
        open={Boolean(enrichTarget)}
        onOpenChange={(open) => {
          if (!open) setEnrichTarget(null);
        }}
        indicator={enrichTarget}
        investigationId={investigationId}
      />
    </div>
  );
}
