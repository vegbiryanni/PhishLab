/* eslint-disable react-refresh/only-export-components -- shared workspace helpers live beside their UI primitives */
import { useEffect, useRef, useState, type HTMLAttributes, type ReactNode } from 'react';
import { AlertTriangle, Check, Copy } from 'lucide-react';
import { cn } from '../../lib/cn';
import {
  humanize,
  middleTruncate,
  normalizeSeverity,
  titleCase,
} from '../../lib/format';
import type { Finding, Severity } from '../../types';

/* -------------------------------------------------------------------------- */
/* Clipboard                                                                  */
/* -------------------------------------------------------------------------- */

/**
 * Copy text without ever requiring a secure context. Returns true when the
 * clipboard accepted the text. Used for long URLs, hashes and indicator values
 * so analysts never have to visit or select untrusted content to reuse it.
 */
export async function copyText(value: string): Promise<boolean> {
  if (!value) return false;
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // Permission or insecure-context failure: fall through to the legacy path.
  }
  if (typeof document === 'undefined') return false;
  try {
    const area = document.createElement('textarea');
    area.value = value;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.left = '-9999px';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const copied = typeof document.execCommand === 'function' ? document.execCommand('copy') : false;
    area.remove();
    return copied;
  } catch {
    return false;
  }
}

/**
 * Text-only copy control with visible + screen-reader feedback. Its accessible
 * name stays stable across states so assistive tech and tests can target it.
 */
export function CopyButton({
  value,
  label = 'Copy',
  ariaLabel,
  iconOnly = false,
  className,
}: {
  value: string;
  label?: string;
  ariaLabel?: string;
  iconOnly?: boolean;
  className?: string;
}) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const timer = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (timer.current !== null) window.clearTimeout(timer.current);
    },
    [],
  );

  async function handleCopy() {
    if (timer.current !== null) window.clearTimeout(timer.current);
    const copied = await copyText(value);
    setState(copied ? 'copied' : 'failed');
    timer.current = window.setTimeout(() => setState('idle'), 1800);
  }

  const statusText = state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : '';
  const visibleText = state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : label;

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      disabled={!value}
      aria-label={ariaLabel ?? label}
      title={ariaLabel ?? label}
      className={cn(
        'relative inline-flex shrink-0 items-center justify-center rounded-control border border-transparent align-middle font-medium transition-colors duration-fast',
        'text-fg-muted hover:border-line hover:bg-panel-hover hover:text-fg',
        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-panel',
        'disabled:cursor-not-allowed disabled:opacity-40',
        iconOnly ? 'h-6 w-6' : 'h-7 gap-1.5 px-2 text-2xs',
        state === 'copied' && 'text-success',
        state === 'failed' && 'text-critical',
        className,
      )}
    >
      {state === 'copied' ? (
        <Check className="h-3.5 w-3.5" aria-hidden="true" />
      ) : state === 'failed' ? (
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
      ) : (
        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
      )}
      {iconOnly ? null : <span>{visibleText}</span>}
      <span role="status" aria-live="polite" className="sr-only">
        {statusText}
      </span>
    </button>
  );
}

/**
 * Displays untrusted/long text as plain text only (never a link, never HTML).
 * Very long values are middle-truncated until the analyst expands them.
 */
export function LongValue({
  value,
  max = 96,
  mono = true,
  className,
}: {
  value: string | null | undefined;
  max?: number;
  mono?: boolean;
  className?: string;
}) {
  const text = value ?? '';
  const [expanded, setExpanded] = useState(false);
  const needsTruncation = text.length > max;
  const shown = needsTruncation && !expanded ? middleTruncate(text, max) : text || '—';

  return (
    <span className={cn('min-w-0 break-words', className)}>
      <span className={cn('break-all', mono && 'font-mono')} title={needsTruncation ? text : undefined}>
        {shown}
      </span>
      {needsTruncation ? (
        <button
          type="button"
          onClick={() => setExpanded((current) => !current)}
          aria-expanded={expanded}
          className="ml-1.5 inline-flex items-center rounded-sm align-baseline text-2xs font-medium text-accent underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-1 focus-visible:ring-offset-panel"
        >
          {expanded ? 'Show less' : 'Show full'}
        </button>
      ) : null}
    </span>
  );
}

/**
 * Plain-text value with safe truncation and a copy control. Copy always copies
 * the full stored/display value (which the API has already redacted where
 * required), never more than what the workspace was given.
 */
export function CopyableValue({
  value,
  max = 96,
  mono = true,
  copyLabel = 'Copy value',
  className,
  valueClassName,
}: {
  value: string | null | undefined;
  max?: number;
  mono?: boolean;
  copyLabel?: string;
  className?: string;
  valueClassName?: string;
}) {
  const text = value ?? '';
  return (
    <span className={cn('inline-flex max-w-full min-w-0 flex-wrap items-center gap-x-1 gap-y-0.5', className)}>
      <LongValue value={text} max={max} mono={mono} className={valueClassName} />
      {text ? <CopyButton value={text} ariaLabel={copyLabel} iconOnly /> : null}
    </span>
  );
}

/* -------------------------------------------------------------------------- */
/* Authentication claim vs. verification helpers                              */
/* -------------------------------------------------------------------------- */

export type AuthTone = 'success' | 'critical' | 'medium' | 'slate' | 'accent';

export const AUTH_TONE_CLASSES: Record<AuthTone, string> = {
  success: 'border-success/35 bg-success/10 text-success',
  critical: 'border-critical/35 bg-critical/10 text-critical',
  medium: 'border-medium/35 bg-medium/10 text-medium',
  slate: 'border-line bg-panel-raised text-fg-secondary',
  accent: 'border-accent/35 bg-accent/10 text-accent',
};

export interface AuthClaimView {
  rawResult: string;
  /** Short label for the reported header result, e.g. "pass", "none reported". */
  resultLabel: string;
  tone: AuthTone;
  isPass: boolean;
  isFail: boolean;
  isNone: boolean;
  isUnknown: boolean;
}

/** Interprets only the result text parsed from message headers (a claim). */
export function describeAuthClaim(result: string | null | undefined): AuthClaimView {
  const raw = (result ?? '').trim().toLowerCase();
  if (!raw || raw === 'unknown' || raw === 'unavailable') {
    return { rawResult: raw || 'unknown', resultLabel: 'unknown / not available', tone: 'slate', isPass: false, isFail: false, isNone: false, isUnknown: true };
  }
  if (raw === 'pass') {
    return { rawResult: raw, resultLabel: 'pass', tone: 'success', isPass: true, isFail: false, isNone: false, isUnknown: false };
  }
  if (raw === 'fail' || raw === 'softfail' || raw === 'permerror') {
    return { rawResult: raw, resultLabel: raw, tone: 'critical', isPass: false, isFail: true, isNone: false, isUnknown: false };
  }
  if (raw === 'none' || raw === 'no_result' || raw === 'not_present') {
    return { rawResult: raw, resultLabel: 'none reported', tone: 'slate', isPass: false, isFail: false, isNone: true, isUnknown: false };
  }
  if (['neutral', 'temperror', 'policy', 'bestguesspass'].includes(raw)) {
    return { rawResult: raw, resultLabel: raw, tone: 'medium', isPass: false, isFail: false, isNone: false, isUnknown: false };
  }
  return { rawResult: raw, resultLabel: raw, tone: 'slate', isPass: false, isFail: false, isNone: false, isUnknown: false };
}

export interface AuthVerificationView {
  rawStatus: string;
  label: string;
  tone: AuthTone;
  description: string;
  independentlyVerified: boolean;
  failed: boolean;
}

/**
 * Maps a module's verification_status. Only an explicit verified status from
 * the API is presented as independent verification; header claims are always
 * labelled as unverified claims.
 */
export function describeAuthVerification(status: string | null | undefined): AuthVerificationView {
  const raw = (status ?? '').trim().toLowerCase();
  if (!raw || raw === 'unknown' || raw === 'unavailable') {
    return {
      rawStatus: raw || 'unknown',
      label: 'Unknown',
      tone: 'slate',
      description: 'No independent verification status was recorded for this result.',
      independentlyVerified: false,
      failed: false,
    };
  }
  if (raw === 'unverified_header_claim' || raw === 'unverified' || raw === 'header_claim') {
    return {
      rawStatus: raw,
      label: 'Unverified header claim',
      tone: 'medium',
      description: 'Parsed from headers inside the uploaded message. PhishLab did not independently verify it with DNS or gateway logs.',
      independentlyVerified: false,
      failed: false,
    };
  }
  if (raw === 'verified' || raw === 'independently_verified') {
    return {
      rawStatus: raw,
      label: 'Independently verified',
      tone: 'success',
      description: 'The API reports that an independent verification source confirmed this result.',
      independentlyVerified: true,
      failed: false,
    };
  }
  if (raw === 'verification_failed' || raw === 'failed' || raw === 'invalid') {
    return {
      rawStatus: raw,
      label: 'Failed',
      tone: 'critical',
      description: 'An independent verification check was attempted and did not confirm this claim.',
      independentlyVerified: false,
      failed: true,
    };
  }
  return {
    rawStatus: raw,
    label: `Unrecognised (${raw})`,
    tone: 'slate',
    description: 'The verification status returned by the API is not recognised by this view.',
    independentlyVerified: false,
    failed: false,
  };
}

export function describeAuthAlignment(aligned: boolean | null | undefined): string {
  if (aligned === true) return 'Aligned with From header (claimed)';
  if (aligned === false) return 'Not aligned with From header (claimed)';
  return 'Alignment not determined';
}

/** Badge for a header-parsed result. Always prefixed so it reads as a claim. */
export function AuthClaimBadge({
  result,
  prefix = 'Header claim',
  className,
}: {
  result: string | null | undefined;
  prefix?: string;
  className?: string;
}) {
  const view = describeAuthClaim(result);
  return (
    <span
      className={cn(
        'inline-flex items-center whitespace-nowrap rounded-full border px-2 py-0.5 text-2xs font-semibold leading-5',
        AUTH_TONE_CLASSES[view.tone],
        className,
      )}
    >
      {prefix}: {view.resultLabel}
    </span>
  );
}

/** Badge for verification_status, kept visually distinct from the claim badge. */
export function AuthVerificationBadge({
  status,
  className,
}: {
  status: string | null | undefined;
  className?: string;
}) {
  const view = describeAuthVerification(status);
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-2xs font-semibold leading-5',
        AUTH_TONE_CLASSES[view.tone],
        className,
      )}
      title={view.description}
    >
      {view.independentlyVerified ? 'Independently verified' : `Verification: ${view.label}`}
    </span>
  );
}

/* -------------------------------------------------------------------------- */
/* Findings helpers                                                           */
/* -------------------------------------------------------------------------- */

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
  unknown: 0,
};

export function severityRank(value: string | null | undefined): number {
  return SEVERITY_ORDER[normalizeSeverity(value)] ?? 0;
}

/** Deterministic priority: risk contribution, then severity, then confidence. */
export function rankFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      (b.risk_contribution ?? 0) - (a.risk_contribution ?? 0) ||
      severityRank(b.severity) - severityRank(a.severity) ||
      (b.confidence ?? 0) - (a.confidence ?? 0) ||
      a.rule_id.localeCompare(b.rule_id),
  );
}

export interface EvidenceRef {
  key: string;
  value: string;
}

const EVIDENCE_REF_KEYS = [
  'candidate',
  'candidate_url',
  'url',
  'hostname',
  'host',
  'candidate_domain',
  'root_domain',
  'matched_brand',
  'indicator_value',
  'attachment_filename',
  'filename',
  'matched_phrase',
  'apparent_extension',
  'final_extension',
];

/**
 * Surfaces concrete references that already exist in the stored evidence_json
 * so key findings link back to the indicator or artifact they came from.
 */
export function findingEvidenceRefs(finding: Pick<Finding, 'evidence_json'>): EvidenceRef[] {
  const json = (finding.evidence_json ?? {}) as Record<string, unknown>;
  const refs: EvidenceRef[] = [];
  const seen = new Set<string>();
  for (const key of EVIDENCE_REF_KEYS) {
    const raw = json[key];
    if (typeof raw !== 'string') continue;
    const value = raw.trim();
    if (!value || seen.has(value)) continue;
    seen.add(value);
    refs.push({ key, value });
    if (refs.length >= 3) break;
  }
  return refs;
}

const MODULE_TAB: Record<string, { segment: string; label: string }> = {
  url_analyzer: { segment: 'urls', label: 'URL Intelligence' },
  domain_analyzer: { segment: 'domains', label: 'Domain Intelligence' },
  attachment_analyzer: { segment: 'attachments', label: 'Attachments' },
  content_analyzer: { segment: 'content', label: 'Content Analysis' },
  authentication_analyzer: { segment: 'authentication', label: 'Authentication' },
  header_analyzer: { segment: 'email', label: 'Email Details' },
  ioc_extractor: { segment: 'iocs', label: 'IOCs' },
};

/** Maps a finding's source module to the workspace tab with its supporting evidence. */
export function relatedTabForFinding(sourceModule: string | null | undefined): { segment: string; label: string } | null {
  if (!sourceModule) return null;
  return MODULE_TAB[sourceModule.toLowerCase()] ?? null;
}

export function FindingRefChips({ refs }: { refs: EvidenceRef[] }) {
  if (!refs.length) return null;
  return (
    <ul className="flex flex-wrap gap-1.5" aria-label="Indicator references from stored evidence">
      {refs.map((ref) => (
        <li
          key={`${ref.key}-${ref.value}`}
          className="max-w-full truncate rounded-control border border-line bg-panel-raised px-2 py-0.5 font-mono text-2xs text-fg-secondary"
          title={ref.value}
        >
          <span className="text-fg-muted">{humanize(ref.key)}:</span> {ref.value}
        </li>
      ))}
    </ul>
  );
}

/* -------------------------------------------------------------------------- */
/* Small layout helpers                                                       */
/* -------------------------------------------------------------------------- */

/** A definition-list value pair used across workspace metadata grids. */
export function MetaItem({
  label,
  children,
  className,
  valueClassName,
}: {
  label: string;
  children: ReactNode;
  className?: string;
  valueClassName?: string;
}) {
  return (
    <div className={cn('min-w-0', className)}>
      <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">{label}</dt>
      <dd className={cn('mt-1 break-words text-xs leading-relaxed text-fg-secondary', valueClassName)}>{children}</dd>
    </div>
  );
}

/** Section heading used inside workspace tabs (h2 with optional aside). */
export function TabHeading({
  title,
  count,
  description,
  aside,
}: {
  title: string;
  count?: number | string;
  description?: ReactNode;
  aside?: ReactNode;
}) {
  return (
    <div className="mb-2.5 flex flex-wrap items-end justify-between gap-2">
      <div className="min-w-0">
        <h2 className="flex flex-wrap items-center gap-2 text-sm font-semibold text-fg">
          {title}
          {count !== undefined ? (
            <span className="rounded-full border border-line bg-panel-raised px-1.5 py-0.5 text-2xs font-semibold tabular-nums text-fg-muted">
              {count}
            </span>
          ) : null}
        </h2>
        {description ? <p className="mt-0.5 max-w-3xl text-xs leading-relaxed text-fg-muted">{description}</p> : null}
      </div>
      {aside ? <div className="flex shrink-0 items-center gap-1.5">{aside}</div> : null}
    </div>
  );
}

/** Human-friendly label for an indicator type while keeping unknown types visible. */
export function indicatorTypeLabel(type: string | null | undefined): string {
  const raw = (type ?? '').trim().toLowerCase();
  const labels: Record<string, string> = {
    url: 'URL',
    domain: 'Domain',
    ipv4: 'IPv4 address',
    ipv6: 'IPv6 address',
    email: 'Email address',
    md5: 'MD5 hash',
    sha1: 'SHA-1 hash',
    sha256: 'SHA-256 hash',
    filename: 'Filename',
    file: 'Filename',
    hash: 'Hash',
  };
  return labels[raw] ?? titleCase(raw || 'unknown');
}

export function exposureLabel(value: string | null | undefined, fallback = 'Not available'): string {
  if (!value) return fallback;
  return humanize(value);
}

/* -------------------------------------------------------------------------- */
/* Indicator counts derived only from stored module summaries                 */
/* -------------------------------------------------------------------------- */

export interface IndicatorSummary {
  available: boolean;
  urls?: number;
  domains?: number;
  ips?: number;
  hashes?: number;
  other?: number;
  unique?: number;
  associationCount?: number;
  byType?: Record<string, number>;
}

function numericOrUndefined(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

/**
 * Summarises indicator counts from the module summaries the overview API
 * already returns. No counts are invented: a missing summary field stays
 * undefined and is rendered as unavailable rather than zero.
 */
export function summarizeIndicators(moduleSummaries: Record<string, any> | undefined): IndicatorSummary | null {
  if (!moduleSummaries) return null;
  const iocs = (moduleSummaries.iocs ?? {}) as Record<string, any>;
  const urls = (moduleSummaries.urls ?? {}) as Record<string, any>;
  const domains = (moduleSummaries.domains ?? {}) as Record<string, any>;

  const byType: Record<string, number> = {};
  for (const [key, value] of Object.entries((iocs.by_type ?? {}) as Record<string, unknown>)) {
    const count = numericOrUndefined(value);
    if (count !== undefined) byType[key.toLowerCase()] = count;
  }
  const hasByType = Object.keys(byType).length > 0;
  const typeCount = (key: string): number | undefined => (hasByType ? (byType[key] ?? 0) : undefined);
  const sumTypes = (keys: string[]): number | undefined =>
    hasByType ? keys.reduce((sum, key) => sum + (byType[key] ?? 0), 0) : undefined;

  const urlModuleCount = numericOrUndefined(urls.total_urls);
  const domainModuleCount = numericOrUndefined(domains.total_domains);
  const knownTypes = ['url', 'domain', 'ipv4', 'ipv6', 'md5', 'sha1', 'sha256'];
  const otherCount = hasByType
    ? Object.entries(byType)
        .filter(([key]) => !knownTypes.includes(key))
        .reduce((sum, [, value]) => sum + value, 0)
    : undefined;

  const unique = numericOrUndefined(iocs.unique_indicators);
  const associationCount = numericOrUndefined(iocs.association_count);
  const available =
    hasByType ||
    unique !== undefined ||
    associationCount !== undefined ||
    urlModuleCount !== undefined ||
    domainModuleCount !== undefined;

  return {
    available,
    urls: urlModuleCount ?? typeCount('url'),
    domains: domainModuleCount ?? typeCount('domain'),
    ips: sumTypes(['ipv4', 'ipv6']),
    hashes: sumTypes(['md5', 'sha1', 'sha256']),
    other: otherCount,
    unique,
    associationCount,
    byType: hasByType ? byType : undefined,
  };
}

export function countOrDash(value: number | undefined): string {
  return typeof value === 'number' ? String(value) : '—';
}

/* -------------------------------------------------------------------------- */
/* Workspace panel primitives                                                 */
/* -------------------------------------------------------------------------- */

/** Flat, bordered panel used for tab sections (avoids stacked shadowed cards). */
export function Panel({
  className,
  children,
  ...props
}: HTMLAttributes<HTMLElement>) {
  return (
    <section className={cn('min-w-0 rounded-card border border-line bg-panel', className)} {...props}>
      {children}
    </section>
  );
}

/** Heading row for a Panel with an optional count pill, description and actions. */
export function PanelHeader({
  title,
  count,
  description,
  aside,
  className,
}: {
  title: string;
  count?: number | string;
  description?: ReactNode;
  aside?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn('flex flex-wrap items-start justify-between gap-2 border-b border-line px-4 py-3', className)}>
      <div className="min-w-0">
        <h2 className="flex flex-wrap items-center gap-2 text-sm font-semibold text-fg">
          {title}
          {count !== undefined ? (
            <span className="rounded-full border border-line bg-panel-raised px-1.5 py-0.5 text-2xs font-semibold tabular-nums text-fg-muted">
              {count}
            </span>
          ) : null}
        </h2>
        {description ? <p className="mt-0.5 max-w-3xl text-xs leading-relaxed text-fg-muted">{description}</p> : null}
      </div>
      {aside ? <div className="flex shrink-0 flex-wrap items-center gap-1.5">{aside}</div> : null}
    </div>
  );
}

/** Small definition cell for compact metadata strips. */
export function Stat({
  label,
  value,
  hint,
  className,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn('min-w-0 bg-panel px-3.5 py-2.5', className)}>
      <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">{label}</dt>
      <dd className="mt-1 break-words text-xs leading-relaxed text-fg-secondary">{value}</dd>
      {hint ? <p className="mt-0.5 text-2xs leading-relaxed text-fg-muted">{hint}</p> : null}
    </div>
  );
}

/** Grid wrapper for Stat cells with hairline dividers. */
export function StatStrip({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <dl className={cn('grid grid-cols-2 gap-px overflow-hidden rounded-card border border-line bg-line md:grid-cols-4', className)}>
      {children}
    </dl>
  );
}
