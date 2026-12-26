import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { ArrowUpRight, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import {
  formatPercent,
  humanize,
  normalizeSeverity,
  scoreBand,
  titleCase,
} from '../lib/format';
import { cn } from '../lib/cn';
import type {
  EnrichmentResult,
  Finding,
  Indicator,
  IndicatorTypesResponse,
  RiskResult,
  Severity,
  TiResult,
} from '../types';
import { Badge, Button, Checkbox, ErrorAlert, InfoTooltip, JsonBlock, Label, Modal, Notice } from './ui';
import { SEVERITY_DOT_TOKENS } from '../lib/severity';
import {
  enrichmentLabel,
  indicatorTypeLabel,
  interpretLookupOutcome,
  lookupTypeCoverage,
  plainText,
  providerLabel,
  providerStatusLabel,
  verdictLabel,
  verdictNote,
} from '../lib/intel';

/* Badges and charts use semantic tokens so they stay legible in both themes and
   inside the legacy light scope used by not-yet-migrated pages. */
const SEVERITY_BADGE_TOKENS: Record<Severity, string> = {
  critical: 'border-critical/35 bg-critical/10 text-critical',
  high: 'border-high/35 bg-high/10 text-high',
  medium: 'border-medium/35 bg-medium/10 text-medium',
  low: 'border-low/35 bg-low/10 text-low',
  informational: 'border-line bg-panel-raised text-fg-secondary',
  unknown: 'border-line bg-inset text-fg-muted',
};

const STATUS_BADGE_TOKENS: Record<string, string> = {
  new: 'border-accent/35 bg-accent/10 text-accent',
  triage: 'border-campaign/35 bg-campaign/10 text-campaign',
  investigating: 'border-campaign/35 bg-campaign/10 text-campaign',
  resolved: 'border-success/35 bg-success/10 text-success',
  false_positive: 'border-line bg-panel-raised text-fg-secondary',
  closed: 'border-line bg-panel-raised text-fg-secondary',
  completed: 'border-success/35 bg-success/10 text-success',
  completed_with_warnings: 'border-medium/35 bg-medium/10 text-medium',
  queued: 'border-line bg-panel-raised text-fg-secondary',
  processing: 'border-accent/35 bg-accent/10 text-accent',
  failed: 'border-critical/35 bg-critical/10 text-critical',
  potential: 'border-medium/35 bg-medium/10 text-medium',
  confirmed: 'border-critical/35 bg-critical/10 text-critical',
  monitoring: 'border-accent/35 bg-accent/10 text-accent',
  enriched: 'border-success/35 bg-success/10 text-success',
  not_enriched: 'border-line bg-panel-raised text-fg-secondary',
  error: 'border-critical/35 bg-critical/10 text-critical',
  success: 'border-success/35 bg-success/10 text-success',
  malicious: 'border-critical/35 bg-critical/10 text-critical',
  suspicious: 'border-medium/35 bg-medium/10 text-medium',
  clean: 'border-line bg-panel-raised text-fg-secondary',
  unknown: 'border-line bg-panel-raised text-fg-secondary',
  healthy: 'border-success/35 bg-success/10 text-success',
  not_configured: 'border-line bg-panel-raised text-fg-secondary',
  rate_limited: 'border-medium/35 bg-medium/10 text-medium',
  low: 'border-low/35 bg-low/10 text-low',
  medium: 'border-medium/35 bg-medium/10 text-medium',
  high: 'border-high/35 bg-high/10 text-high',
  critical: 'border-critical/35 bg-critical/10 text-critical',
};

export function SeverityBadge({
  severity,
  score,
  className,
}: {
  severity?: string | null;
  score?: number;
  className?: string;
}) {
  const normalized = normalizeSeverity(severity);
  const label = titleCase(normalized);
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 text-2xs font-semibold leading-5',
        SEVERITY_BADGE_TOKENS[normalized],
        className,
      )}
    >
      <span className={cn('h-1.5 w-1.5 rounded-full', SEVERITY_DOT_TOKENS[normalized])} aria-hidden="true" />
      {label}
      {score !== undefined ? <span className="tabular-nums">· {score}</span> : null}
    </span>
  );
}

export function StatusBadge({ value, label, className }: { value?: string | null; label?: string; className?: string }) {
  const normalized = (value ?? 'unknown').toLowerCase();
  return (
    <span
      className={cn(
        'inline-flex items-center whitespace-nowrap rounded-full border px-2 py-0.5 text-2xs font-semibold leading-5',
        STATUS_BADGE_TOKENS[normalized] ?? STATUS_BADGE_TOKENS.unknown,
        className,
      )}
    >
      {label ?? titleCase(normalized)}
    </span>
  );
}

export function RiskScoreBadge({ score, severity }: { score?: number | null; severity?: string | null }) {
  const value = typeof score === 'number' ? score : 0;
  const band = scoreBand(value);
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className="inline-flex min-w-[2.4rem] items-center justify-center rounded-md border border-line bg-panel-raised px-1.5 py-0.5 text-xs font-bold tabular-nums text-fg">
        {value}
      </span>
      <SeverityBadge severity={severity ?? band.severity} />
    </span>
  );
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  to,
  tone = 'slate',
  tooltip,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  icon?: ReactNode;
  to?: string;
  tone?: 'slate' | 'sky' | 'rose' | 'orange' | 'amber' | 'emerald' | 'indigo' | 'violet';
  tooltip?: string;
}) {
  const tones: Record<string, string> = {
    slate: 'text-fg-muted',
    sky: 'text-accent',
    rose: 'text-critical',
    orange: 'text-high',
    amber: 'text-medium',
    emerald: 'text-success',
    indigo: 'text-campaign',
    violet: 'text-campaign',
  };
  const body = (
    <div className="card h-full p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">{label}</p>
          {tooltip ? <InfoTooltip content={tooltip} /> : null}
        </div>
        {icon ? (
          <span
            className={cn(
              'flex h-8 w-8 shrink-0 items-center justify-center rounded-control border border-line bg-panel-raised',
              tones[tone],
            )}
          >
            {icon}
          </span>
        ) : null}
      </div>
      <p className="mt-2 text-2xl font-semibold tracking-tight text-fg tabular-nums sm:text-3xl">{value}</p>
      {hint ? <p className="mt-1 text-xs leading-relaxed text-fg-muted">{hint}</p> : null}
    </div>
  );
  if (to) {
    return (
      <Link
        to={to}
        className="block rounded-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-canvas"
      >
        {body}
      </Link>
    );
  }
  return body;
}

export function FindingsPanel({
  findings,
  emptyTitle = 'No findings recorded',
  emptyDescription = 'Neither static rules nor stored enrichment produced findings for this view.',
}: {
  findings: Finding[];
  emptyTitle?: string;
  emptyDescription?: string;
}) {
  if (!findings.length) {
    return (
      <div className="rounded-lg border border-dashed border-line bg-inset px-4 py-8 text-center">
        <p className="text-sm font-medium text-fg-secondary">{emptyTitle}</p>
        <p className="mt-1 text-xs text-fg-muted">{emptyDescription}</p>
      </div>
    );
  }
  return (
    <div className="space-y-3">
      {findings.map((finding) => (
        <article key={finding.id} className="rounded-lg border border-line bg-panel">
          <div className="flex flex-wrap items-start justify-between gap-2 border-b border-line px-4 py-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={finding.severity} />
                <h3 className="text-sm font-semibold text-fg">{finding.title}</h3>
              </div>
              <p className="mt-1 font-mono text-[11px] text-fg-muted">
                {finding.rule_id} · {humanize(finding.category)} · {finding.source_module || 'rule_engine'}
              </p>
            </div>
            <div className="flex shrink-0 flex-col items-end gap-0.5 text-right">
              <span className="text-sm font-semibold tabular-nums text-fg">+{finding.risk_contribution}</span>
              <span className="text-[11px] text-fg-muted">
                weight {finding.base_weight} · confidence {formatPercent(finding.confidence)}
              </span>
            </div>
          </div>
          <div className="space-y-3 px-4 py-3">
            {finding.evidence ? (
              <blockquote className="rounded-md border-l-2 border-accent bg-accent/10 px-3 py-2 text-xs leading-relaxed text-fg-secondary break-words">
                {finding.evidence}
              </blockquote>
            ) : null}
            <p className="text-xs leading-relaxed text-fg-secondary">{finding.description}</p>
            {finding.recommended_action ? (
              <p className="text-xs leading-relaxed text-fg-secondary">
                <span className="font-semibold text-fg">Recommended action: </span>
                {finding.recommended_action}
              </p>
            ) : null}
            {finding.risk_note ? <p className="text-[11px] italic leading-relaxed text-fg-muted">{finding.risk_note}</p> : null}
            <JsonBlock value={finding.evidence_json} label="Evidence details" />
          </div>
        </article>
      ))}
    </div>
  );
}

export function RiskSummary({ risk }: { risk: RiskResult | null | undefined }) {
  if (!risk || (risk.score === undefined && !(risk.breakdown ?? []).length)) {
    return (
      <div className="rounded-lg border border-dashed border-line bg-inset px-4 py-6 text-center text-sm text-fg-muted">
        No risk assessment has been stored for this investigation yet.
      </div>
    );
  }
  const score = risk.score ?? 0;
  const band = scoreBand(score);
  const breakdown = risk.breakdown ?? [];
  const categories = [...(risk.category_breakdown ?? [])].sort((a, b) => b.contribution - a.contribution);
  const maxCategory = Math.max(1, ...categories.map((c) => c.contribution));
  const notes = risk.notes ?? [];

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-line bg-inset p-3">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-fg-muted">Risk score</p>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-3xl font-bold tabular-nums text-fg">{score}</span>
            <span className="text-xs text-fg-muted">/ {risk.score_cap ?? 100}</span>
          </div>
          <div className="mt-2">
            <SeverityBadge severity={risk.severity ?? band.severity} />
          </div>
        </div>
        <div className="rounded-lg border border-line bg-inset p-3">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-fg-muted">Raw weighted total</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums text-fg">{risk.raw_total ?? score}</p>
          <p className="mt-1 text-[11px] text-fg-muted">
            Cap {risk.score_cap ?? 100} {risk.cap_applied ? '(applied)' : '(not reached)'}
          </p>
        </div>
        <div className="rounded-lg border border-line bg-inset p-3">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-fg-muted">Risk confidence</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums text-fg">{formatPercent(risk.confidence ?? 0)}</p>
          <p className="mt-1 text-[11px] text-fg-muted">Derived from rule confidence and coverage</p>
        </div>
        <div className="rounded-lg border border-line bg-inset p-3">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-fg-muted">Unverified auth factor</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums text-fg">
            ×{risk.unverified_auth_factor ?? 0.5}
          </p>
          <p className="mt-1 text-[11px] leading-relaxed text-fg-muted">
            Applied to header-claim SPF/DKIM/DMARC findings only
          </p>
        </div>
      </div>

      {categories.length ? (
        <div>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-fg-muted">Contribution by category</h3>
          <div className="space-y-2">
            {categories.map((category) => (
              <div key={category.category} className="grid grid-cols-[minmax(0,10rem)_1fr_3rem] items-center gap-2 text-xs">
                <span className="truncate text-fg-secondary" title={humanize(category.category)}>
                  {humanize(category.category)}
                </span>
                <div className="h-2 overflow-hidden rounded-full bg-panel-hover">
                  <div
                    className="h-full rounded-full bg-accent"
                    style={{ width: `${Math.max(4, (category.contribution / maxCategory) * 100)}%` }}
                  />
                </div>
                <span className="text-right font-semibold tabular-nums text-fg">+{category.contribution}</span>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      {breakdown.length ? (
        <div>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-fg-muted">
            Explainable score breakdown ({breakdown.length})
          </h3>
          <div className="table-wrap rounded-lg border border-line">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Category</th>
                  <th>Severity</th>
                  <th className="text-right">Base → configured</th>
                  <th className="text-right">Factor</th>
                  <th className="text-right">Contribution</th>
                </tr>
              </thead>
              <tbody>
                {breakdown.map((item) => (
                  <tr key={`${item.ref}-${item.rule_id}`}>
                    <td>
                      <p className="font-medium text-fg">{item.title}</p>
                      <p className="font-mono text-[11px] text-fg-muted">{item.rule_id}</p>
                      {item.note ? <p className="mt-1 text-[11px] italic text-fg-muted">{item.note}</p> : null}
                    </td>
                    <td className="text-xs">{humanize(item.category)}</td>
                    <td>
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td className="whitespace-nowrap text-right tabular-nums">
                      {item.base_weight} → {item.configured_weight}
                    </td>
                    <td className="text-right tabular-nums">{item.factor}</td>
                    <td className="text-right font-semibold tabular-nums text-fg">+{item.contribution}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {(risk.excluded ?? []).length ? (
        <div>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-fg-muted">
            Excluded or deduplicated contributions ({(risk.excluded ?? []).length})
          </h3>
          <div className="space-y-1.5">
            {(risk.excluded ?? []).map((item, index) => (
              <div key={index} className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-line bg-inset px-3 py-2 text-xs text-fg-secondary">
                <span className="font-mono text-[11px] text-fg-secondary">{String(item.rule_id ?? item.title ?? 'item')}</span>
                <span className="text-[11px] text-fg-muted">
                  {String(item.reason ?? item.note ?? 'Excluded by dedupe/category-cap policy')}
                </span>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      {notes.length ? (
        <ul className="list-disc space-y-1 pl-5 text-[11px] leading-relaxed text-fg-muted">
          {notes.map((note, index) => (
            <li key={index}>{note}</li>
          ))}
        </ul>
      ) : (
        <p className="text-[11px] leading-relaxed text-fg-muted">
          The score combines weighted rule contributions, applies category caps and counts each rule or shared feature at most once.
          Header-claim authentication findings are discounted to {formatPercent(risk.unverified_auth_factor ?? 0.5)} and never treated as verified.
        </p>
      )}
    </div>
  );
}

export function MiniBar({ value, max, colorClass = 'bg-accent' }: { value: number; max: number; colorClass?: string }) {
  const width = max > 0 ? Math.max(2, Math.round((value / max) * 100)) : 0;
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-inset">
      <div className={cn('h-full rounded-full', colorClass)} style={{ width: `${width}%` }} />
    </div>
  );
}

function lookupKey(name: string): string {
  return name.trim().toLowerCase();
}

/**
 * Manual, consent-gated enrichment for one stored indicator. Nothing is sent
 * when the dialog opens; the request is only sent after the analyst ticks the
 * consent checkbox and presses "Run lookup", and duplicate submissions are
 * blocked while a request is in flight.
 */
export function EnrichIndicatorDialog({
  open,
  onOpenChange,
  indicator,
  investigationId,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  indicator: Pick<Indicator, 'id' | 'indicator_type' | 'indicator_value' | 'normalized_value'> | null;
  investigationId?: string;
}) {
  const [approved, setApproved] = useState('');
  const [force, setForce] = useState(false);
  const [excluded, setExcluded] = useState<string[]>([]);
  const [result, setResult] = useState<EnrichmentResult | null>(null);
  const inFlight = useRef(false);
  const responsePanel = useRef<HTMLDivElement>(null);
  const queryClient = useQueryClient();
  const indicatorId = indicator?.id;

  const typesQuery = useQuery({
    queryKey: ['indicator-types'],
    queryFn: ({ signal }) => api.get<IndicatorTypesResponse>('/indicators/types', signal),
    enabled: open && Boolean(indicatorId),
    staleTime: 5 * 60_000,
  });

  useEffect(() => {
    if (open) {
      setApproved('');
      setForce(false);
      setExcluded([]);
      setResult(null);
      inFlight.current = false;
    }
  }, [open, indicatorId]);

  const mutation = useMutation({
    mutationFn: (payload: { consent: boolean; force: boolean; providers?: string[] }) =>
      api.post<EnrichmentResult>(`/indicators/${indicatorId}/enrich`, {
        consent: payload.consent,
        force: payload.force,
        ...(payload.providers ? { providers: payload.providers } : {}),
        investigation_id: investigationId,
      }),
    onSuccess: async (data) => {
      setResult(data);
      const invalidations: Array<Promise<unknown>> = [
        queryClient.invalidateQueries({ queryKey: ['indicator', indicatorId] }),
        queryClient.invalidateQueries({ queryKey: ['indicators'] }),
        queryClient.invalidateQueries({ queryKey: ['intelligence-results'] }),
        queryClient.invalidateQueries({ queryKey: ['intelligence-providers'] }),
        queryClient.invalidateQueries({ queryKey: ['dashboard'] }),
      ];
      if (investigationId) {
        invalidations.push(
          queryClient.invalidateQueries({ queryKey: ['investigation', investigationId] }),
          queryClient.invalidateQueries({ queryKey: ['investigation-overview', investigationId] }),
          queryClient.invalidateQueries({ queryKey: ['investigation-tab', investigationId] }),
          queryClient.invalidateQueries({ queryKey: ['investigation-analysis-status', investigationId] }),
          queryClient.invalidateQueries({ queryKey: ['investigations'] }),
          queryClient.invalidateQueries({ queryKey: ['investigation-timeline', investigationId] }),
        );
      }
      await Promise.all(invalidations);
    },
    onSettled: () => {
      inFlight.current = false;
    },
  });

  useEffect(() => {
    if (open && (result || mutation.isError)) responsePanel.current?.scrollIntoView({block: 'start'});
  }, [open, result, mutation.isError]);
  if (!indicator) return null;

  const types = Array.isArray(typesQuery.data?.types) ? typesQuery.data.types : undefined;
  const coverageRow = lookupTypeCoverage(types).find((row) => row.indicator_type === indicator.indicator_type);
  const typesKnown = Boolean(typesQuery.data) && Boolean(coverageRow);
  const supporting = coverageRow?.supporting_providers ?? [];
  const configured = coverageRow?.configured_providers ?? [];
  // Only providers that both support this indicator type and are configured on the
  // server are contacted. The server re-validates this selection.
  const eligible = configured.filter((name) =>
    supporting.some((supportingName) => lookupKey(supportingName) === lookupKey(name)),
  );
  const targeted = eligible.filter((name) => !excluded.includes(lookupKey(name)));
  const noProvider = !typesKnown || typesQuery.isError || !coverageRow?.can_enrich || !eligible.length;
  const scope = JSON.stringify([indicatorId, indicator.normalized_value, targeted]);
  const consent = approved === scope && !noProvider && targeted.length > 0;
  const displayValue = plainText(indicator.indicator_value, 2048);
  const sentValue = plainText(indicator.normalized_value || indicator.indicator_value, 2048);
  const normalizedDiffers = Boolean(sentValue && sentValue !== displayValue);
  const pending = mutation.isPending;

  const outcome = result ? interpretLookupOutcome(Array.isArray(result.results) ? result.results : []) : null;

  function toggleProvider(name: string) {
    if (pending) return;
    setApproved('');
    const key = lookupKey(name);
    setExcluded((current) =>
      current.includes(key) ? current.filter((item) => item !== key) : [...current, key],
    );
  }

  function handleOpenChange(next: boolean) {
    if (!next && pending) return;
    if (!next) {
      mutation.reset();
      setResult(null);
    }
    onOpenChange(next);
  }

  function runLookup() {
    if (inFlight.current || pending) return;
    if (!consent || noProvider) return;
    inFlight.current = true;
    setApproved('');
    setResult(null);
    mutation.mutate({
      consent: true,
      force,
      providers: targeted,
    });
  }

  return (
    <Modal
      open={open}
      onOpenChange={handleOpenChange}
      title="Enrich indicator with threat intelligence"
      description="External lookups share the normalized indicator value with third-party providers. Nothing is sent until you confirm consent and run the lookup."
      size="lg"
      footer={
        <>
          <Button variant="outline" onClick={() => handleOpenChange(false)} disabled={pending}>
            Close
          </Button>
          <Button onClick={runLookup} loading={pending} disabled={!consent || pending || noProvider}>
            {pending ? null : <ShieldCheck className="h-4 w-4" aria-hidden="true" />}
            Run lookup
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="rounded-control border border-line bg-inset p-3">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
            {indicatorTypeLabel(indicator.indicator_type)} indicator
          </p>
          <p className="mt-1 break-all font-mono text-xs text-fg">{displayValue || '—'}</p>
          {normalizedDiffers ? (
            <>
              <p className="mt-2 text-2xs font-semibold uppercase tracking-label text-fg-muted">
                Normalized display value
              </p>
              <p className="mt-1 break-all font-mono text-xs text-fg-secondary">{sentValue}</p>
            </>
          ) : null}
        </div>

        <Notice tone="amber" className="flex items-start gap-2">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            <strong>Third-party transmission:</strong> the server shares the full normalized indicator
            with the selected configured providers. URL values are transmitted in full, including the original query
            values; redaction of stored display values does not remove data from the request. Provider verdicts reflect
            third-party data at lookup time: a “clean” or “unknown” verdict means no adverse listing was reported and is{' '}
            <strong>not proof that the indicator is safe</strong>. Failed or skipped lookups are never treated as clean.
          </span>
        </Notice>

        {typesQuery.isLoading ? (
          <p className="text-xs text-fg-muted" role="status">
            Checking which configured providers support this indicator type…
          </p>
        ) : !typesKnown || typesQuery.isError ? (
          <Notice tone="slate">
            Lookup disabled until the provider list is available.{' '}
            <Button size="sm" variant="outline" onClick={() => void typesQuery.refetch()}>Retry</Button>
          </Notice>
        ) : noProvider ? (
          <Notice tone="amber">
            <strong>No external lookup can be sent.</strong>{' '}
            {supporting.length
              ? `${indicatorTypeLabel(indicator.indicator_type)} lookups are supported by ${supporting
                  .map((name) => providerLabel(name))
                  .join(', ')}, but none of those providers is configured on the server.`
              : `No configured threat-intelligence provider supports ${indicatorTypeLabel(
                  indicator.indicator_type,
                )} lookups.`}{' '}
            Static analysis is unaffected.
          </Notice>
        ) : (
          <fieldset className="rounded-control border border-line bg-panel-raised p-3" disabled={pending}>
            <legend className="px-1 text-2xs font-semibold uppercase tracking-label text-fg-muted">
              Providers for this lookup
            </legend>
            {eligible.length ? (
              <>
                <p className="text-2xs leading-relaxed text-fg-muted">
                  Only providers that support {indicatorTypeLabel(indicator.indicator_type)} lookups and are configured
                  on the server are listed. Uncheck a provider to exclude it from this request.
                </p>
                <div className="mt-2 space-y-2">
                  {eligible.map((name) => {
                    const checked = !excluded.includes(lookupKey(name));
                    return (
                      <label key={name} className="flex items-center gap-2.5 text-sm text-fg-secondary">
                        <Checkbox
                          checked={checked}
                          onChange={() => toggleProvider(name)}
                          disabled={pending}
                        />
                        <span>{providerLabel(name)}</span>
                      </label>
                    );
                  })}
                </div>
                {targeted.length === 0 ? (
                  <p className="mt-2 text-2xs leading-relaxed text-critical" role="alert">
                    Select at least one provider to run this lookup.
                  </p>
                ) : null}
              </>
            ) : (
              <p className="text-xs leading-relaxed text-fg-secondary">
                The API reported no eligible configured provider for this indicator type. The server will decide which
                providers, if any, can be contacted.
              </p>
            )}
          </fieldset>
        )}

        <label className="flex items-start gap-2.5 rounded-control border border-line bg-panel-raised p-3 text-sm text-fg-secondary">
          <Checkbox
            checked={consent}
            onChange={(event) => setApproved(event.target.checked ? scope : '')}
            className="mt-0.5"
            disabled={pending || noProvider || !targeted.length}
          />
          <span>
            I consent to sending this indicator’s normalized value to the external threat-intelligence providers
            selected above for this lookup.
          </span>
        </label>
        <label className="flex items-start gap-2.5 rounded-control border border-line p-3 text-sm text-fg-secondary">
          <Checkbox
            checked={force}
            onChange={(event) => setForce(event.target.checked)}
            className="mt-0.5"
            disabled={pending}
          />
          <span>
            Bypass the stored provider cache for this lookup
            <span className="mt-0.5 block text-2xs leading-relaxed text-fg-muted">
              Sends a fresh request to each targeted provider instead of reusing a stored result within its cache
              window.
            </span>
          </span>
        </label>

        {pending ? (
          <p role="status" className="text-xs text-fg-muted">
            Lookup in progress. Duplicate submissions are blocked until the request completes.
          </p>
        ) : null}

        <div ref={responsePanel} />
        {mutation.isError ? (
          <ErrorAlert title="Lookup failed" message={plainText(errorMessage(mutation.error), 500)} />
        ) : null}

        {result && outcome ? (
          <div className="space-y-3" aria-live="polite">
            <div className="rounded-control border border-line bg-inset p-3">
              <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">
                Lookup response
              </p>
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <StatusBadge value={result.verdict} label={verdictLabel(result.verdict)} />
                <span className="text-xs text-fg-muted">Enrichment status:</span>
                <StatusBadge
                  value={result.enrichment_status}
                  label={enrichmentLabel(result.enrichment_status)}
                />
              </div>
              <p className="mt-1.5 text-2xs leading-relaxed text-fg-muted">
                The aggregate verdict is the API’s summary classification of this response, not a safety guarantee.{' '}
                {verdictNote(result.verdict)}
              </p>
            </div>

            <Notice tone={outcome.tone}>
              <p className="font-semibold">{outcome.title}</p>
              <p className="mt-0.5">{outcome.detail}</p>
            </Notice>

            {Array.isArray(result.results) && result.results.length ? (
              <div className="space-y-2">
                {result.results.map((item, index) => {
                  const summary = plainText(item.summary, 600);
                  const error = plainText(item.error, 600);
                  return (
                    <article
                      key={`${item.provider}-${index}`}
                      data-provider={item.provider}
                      className="rounded-control border border-line bg-panel p-3"
                    >
                      <div className="flex flex-wrap items-center gap-1.5">
                        <h3 className="text-sm font-semibold text-fg">{providerLabel(item.provider)}</h3>
                        <StatusBadge value={item.status} label={providerStatusLabel(item.status)} />
                        <StatusBadge value={item.verdict} label={verdictLabel(item.verdict)} />
                        {item.cached ? <Badge tone="slate">Cached result</Badge> : null}
                      </div>
                      <p className="mt-1 break-words text-xs leading-relaxed text-fg-secondary">
                        {summary ||
                          error ||
                          (item.status === 'success'
                            ? 'The provider returned no summary.'
                            : 'The provider returned no result. This is not a clean verdict.')}
                      </p>
                      {summary && error ? (
                        <p className="mt-1 break-words text-2xs leading-relaxed text-critical">
                          <span className="font-semibold">Provider error: </span>
                          {error}
                        </p>
                      ) : null}
                      <p className="mt-1 text-2xs leading-relaxed text-fg-muted">
                        {item.status === 'success'
                          ? verdictNote(item.verdict) || 'Provider verdict reflects third-party data at lookup time.'
                          : 'This provider lookup did not succeed. Its status is unknown and must not be treated as clean.'}
                      </p>
                    </article>
                  );
                })}
              </div>
            ) : (
              <p className="text-xs leading-relaxed text-fg-muted">
                No provider entries were returned for this lookup. An empty response is not evidence that the indicator
                is clean.
              </p>
            )}
          </div>
        ) : null}

        {mutation.isSuccess && result?.enrichment_status === 'enriched' && investigationId ? (
          <p className="flex items-center gap-1 text-2xs text-fg-muted">
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Review the linked investigation for any changes to findings or risk.
          </p>
        ) : null}
      </div>
    </Modal>
  );
}

export function TiResultList({ results }: { results: TiResult[] }) {
  if (!results.length) return null;
  return (
    <div className="space-y-2">
      {results.map((row) => (
        <div key={row.id} className="rounded-control border border-line bg-panel p-3 text-xs" data-provider={row.provider}>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-semibold text-fg">{providerLabel(row.provider)}</span>
            <StatusBadge value={row.status} label={providerStatusLabel(row.status)} />
            <StatusBadge value={row.verdict} label={verdictLabel(row.verdict)} />
          </div>
          <p className="mt-1 break-words leading-relaxed text-fg-secondary">
            {plainText(row.summary, 600) || plainText(row.error, 600) || 'No summary returned.'}
          </p>
        </div>
      ))}
    </div>
  );
}

export function UnverifiedHeaderNotice() {
  return (
    <Notice tone="amber" className="flex items-start gap-2">
      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <span>
        <strong>Unverified header claims:</strong> SPF, DKIM and DMARC results shown here were parsed from headers inside the uploaded
        message. Headers in an .eml can be forged or incomplete; PhishLab has not independently verified them with DNS or gateway logs.
        These results are discounted in the risk score and are never treated as proof of legitimacy or spoofing.
      </span>
    </Notice>
  );
}

export function ExternalLink({ to, children }: { to: string; children: ReactNode }) {
  return (
    <Link to={to} className="link inline-flex items-center gap-1 text-xs">
      {children} <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
    </Link>
  );
}

export function LabeledValue({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-[11px] font-semibold uppercase tracking-wide text-fg-muted">{label}</dt>
      <dd className="mt-0.5 break-words text-sm text-fg">{children}</dd>
    </div>
  );
}

export function RiskLegend() {
  return (
    <div className="flex flex-wrap items-center gap-2 text-2xs text-fg-muted">
      {(['critical', 'high', 'medium', 'low', 'informational'] as const).map((band) => (
        <span key={band} className="inline-flex items-center gap-1">
          <span className={cn('h-1.5 w-1.5 rounded-full', SEVERITY_DOT_TOKENS[band])} />
          {titleCase(band)}
        </span>
      ))}
    </div>
  );
}

export type { Label as FormLabel };
export { Label as FieldLabel };
