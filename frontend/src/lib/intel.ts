import type {
  EnrichmentProviderResult,
  IndicatorLinkedInvestigation,
  IndicatorTypesResponse,
  ProviderStatus,
  TiResult,
} from '../types';
import { formatBytes, formatDate, humanize, middleTruncate, titleCase, truncate } from './format';

/* -------------------------------------------------------------------------- */
/* Indicator vocabulary                                                       */
/* -------------------------------------------------------------------------- */

export const INDICATOR_TYPES = ['url', 'domain', 'ipv4', 'ipv6', 'sha256', 'sha1', 'md5', 'email', 'filename'] as const;
export const RISK_LEVELS = ['critical', 'high', 'medium', 'low', 'unknown'] as const;
export const ENRICHMENT_STATUSES = ['not_enriched', 'enriched', 'error'] as const;
export const LOOKUP_VERDICTS = ['malicious', 'suspicious', 'clean', 'unknown'] as const;
export const HASH_TYPES = new Set(['sha256', 'sha1', 'md5']);
/** Types the backend's provider adapters may send to a third party. */
export const LOOKUP_ELIGIBLE_TYPES = new Set(['url', 'domain', 'ipv4', 'ipv6', 'sha256', 'sha1', 'md5']);

const TYPE_LABELS: Record<string, string> = {
  url: 'URL',
  domain: 'Domain',
  ipv4: 'IPv4 address',
  ipv6: 'IPv6 address',
  sha256: 'SHA-256 hash',
  sha1: 'SHA-1 hash',
  md5: 'MD5 hash',
  email: 'Email address',
  filename: 'Filename',
};

const TYPE_SHORT_LABELS: Record<string, string> = {
  url: 'URL',
  domain: 'Domain',
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  sha256: 'SHA-256',
  sha1: 'SHA-1',
  md5: 'MD5',
  email: 'Email',
  filename: 'Filename',
};

const TYPE_DESCRIPTIONS: Record<string, string> = {
  url: 'A web address extracted statically from message bodies, headers or attachment metadata. PhishLab never visits it.',
  domain: 'A hostname or registrable domain observed in the sender, links, headers or message content.',
  ipv4: 'An IPv4 address observed in headers, links or embedded content.',
  ipv6: 'An IPv6 address observed in headers, links or embedded content.',
  sha256: 'A SHA-256 digest of an attachment or embedded object seen during static analysis.',
  sha1: 'A SHA-1 digest of an attachment or embedded object seen during static analysis.',
  md5: 'An MD5 digest of an attachment or embedded object seen during static analysis.',
  email: 'An email address observed as sender, recipient, reply-to or inside the message content.',
  filename: 'A filename referenced by an attachment or by the message content.',
};

const ENRICHMENT_LABELS: Record<string, string> = {
  not_enriched: 'Not enriched',
  enriched: 'Enriched',
  error: 'Enrichment failed',
};

const PROVIDER_LABELS: Record<string, string> = {
  virustotal: 'VirusTotal',
  abuseipdb: 'AbuseIPDB',
  urlhaus: 'URLhaus',
  dns: 'DNS',
  rdap: 'RDAP',
};

const LOOKUP_STATUS_LABELS: Record<string, string> = {
  success: 'Lookup succeeded',
  error: 'Lookup failed',
  not_configured: 'Not configured (skipped)',
  rate_limited: 'Rate limited (not sent)',
  unsupported: 'Unsupported type',
};

const VERDICT_LABELS: Record<string, string> = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  clean: 'Clean',
  unknown: 'Unknown',
};

export function indicatorTypeLabel(type: string | null | undefined): string {
  if (!type) return 'Indicator';
  return TYPE_LABELS[type] ?? titleCase(type);
}

export function indicatorTypeShortLabel(type: string | null | undefined): string {
  if (!type) return 'Unknown';
  return TYPE_SHORT_LABELS[type] ?? titleCase(type);
}

export function indicatorTypeDescription(type: string | null | undefined): string {
  if (!type) return 'Indicator type not reported.';
  return TYPE_DESCRIPTIONS[type] ?? 'Indicator type reported by the API.';
}

export function enrichmentLabel(status: string | null | undefined): string {
  if (!status) return 'Unknown';
  return ENRICHMENT_LABELS[status] ?? titleCase(humanize(status));
}

export function isHashIndicator(type: string | null | undefined): boolean {
  return Boolean(type && HASH_TYPES.has(type));
}

/* -------------------------------------------------------------------------- */
/* Safe text helpers                                                          */
/* -------------------------------------------------------------------------- */

/**
 * Plain-text normalisation for untrusted provider/third-party strings. React
 * escapes text nodes; this additionally removes control and bidirectional
 * formatting characters and bounds the length. Values are never interpreted
 * as HTML, URLs or markdown.
 */
export function plainText(value: unknown, max = 400): string {
  if (value === null || value === undefined) return '';
  const raw =
    typeof value === 'string' ? value : typeof value === 'number' || typeof value === 'boolean' ? String(value) : '';
  if (!raw) return '';
  let cleaned = '';
  for (const character of raw) {
    const code = character.codePointAt(0) ?? 0;
    const isC0 = code < 0x20 && character !== '\n' && character !== '\r' && character !== '\t';
    const isC1 = code >= 0x7f && code <= 0x9f;
    const isBidi = code === 0x200e || code === 0x200f || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069);
    if (isC0 || isC1 || isBidi) {
      cleaned += ' ';
    } else if (character === '\n' || character === '\r' || character === '\t') {
      cleaned += ' ';
    } else {
      cleaned += character;
    }
  }
  cleaned = cleaned.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= max) return cleaned;
  return `${cleaned.slice(0, Math.max(0, max - 1))}…`;
}

/** Compact value preview used in tables and tiles. Hashes are middle-truncated. */
export function previewIndicatorValue(value: string | null | undefined, type: string | null | undefined, max = 56): string {
  const text = value ?? '';
  if (!text) return '—';
  return isHashIndicator(type) ? middleTruncate(text, Math.max(12, max)) : truncate(text, Math.max(12, max));
}

/** True when the API-redacted URL display value visibly contains redactions. */
export function urlHasVisibleRedactions(value: string | null | undefined): boolean {
  if (!value) return false;
  return value.includes('[REDACTED]') || /^[a-z][a-z0-9+.-]*:\/\/\*\*\*@/i.test(value);
}

/* -------------------------------------------------------------------------- */
/* Providers                                                                  */
/* -------------------------------------------------------------------------- */

export function providerLabel(name: string | null | undefined): string {
  if (!name) return 'Unknown provider';
  return PROVIDER_LABELS[name.toLowerCase()] ?? titleCase(name);
}

export function providerStatusLabel(status: string | null | undefined): string {
  if (!status) return 'Unknown';
  return LOOKUP_STATUS_LABELS[status.toLowerCase()] ?? titleCase(humanize(status));
}

export function verdictLabel(verdict: string | null | undefined): string {
  if (!verdict) return 'Unknown';
  return VERDICT_LABELS[verdict.toLowerCase()] ?? titleCase(verdict);
}

const HEALTH_STATUS_LABELS: Record<string, string> = {
  healthy: 'Health probe succeeded',
  error: 'Health probe failed',
  rate_limited: 'Health probe skipped — rate limited',
  not_configured: 'Not configured — probe skipped',
  unsupported: 'No health probe defined for this provider',
};

/** Human label for the outcome of an administrator-triggered provider health probe. */
export function providerHealthLabel(status: string | null | undefined): string {
  if (!status) return 'Health probe outcome not reported';
  return HEALTH_STATUS_LABELS[status.toLowerCase()] ?? `Health probe outcome: ${humanize(status)}`;
}

/** Badge tone for a health probe notice; only an explicit success is positive. */
export function providerHealthTone(status: string | null | undefined): 'sky' | 'amber' | 'rose' {
  const normalized = (status ?? '').toLowerCase();
  if (normalized === 'healthy') return 'sky';
  if (normalized === 'error') return 'rose';
  return 'amber';
}

/** Meaning of a verdict. Clean/unknown never imply the indicator is safe. */
export function verdictNote(verdict: string | null | undefined): string {
  switch ((verdict ?? '').toLowerCase()) {
    case 'malicious':
      return 'At least one provider reported adverse evidence at lookup time. Corroborate before blocking or escalating.';
    case 'suspicious':
      return 'A provider reported suspicious signals at lookup time. This is not a confirmed malicious verdict.';
    case 'clean':
      return 'No adverse listing was reported at lookup time. This is not proof that the indicator is safe.';
    case 'unknown':
      return 'No determination or listing was returned. This does not mean the indicator is safe.';
    default:
      return '';
  }
}

export function providerCacheTtlLabel(seconds: number | null | undefined): string {
  if (!seconds || seconds <= 0) return '—';
  if (seconds === 3600) return '1 hour';
  if (seconds === 86400) return '24 hours';
  if (seconds % 3600 === 0) {
    const hours = seconds / 3600;
    return `${hours} hour${hours === 1 ? '' : 's'}`;
  }
  const minutes = Math.max(1, Math.round(seconds / 60));
  return `${minutes} minute${minutes === 1 ? '' : 's'}`;
}

export function providerKeyNote(provider: Pick<ProviderStatus, 'requires_api_key' | 'env_var'>): string {
  return provider.requires_api_key
    ? `API key from server variable ${provider.env_var ?? '(not reported)'}`
    : 'No API key required';
}

export function providerQueryRoute(provider: Pick<ProviderStatus, 'data_leaves_environment'>): string {
  return provider.data_leaves_environment
    ? 'Indicator value leaves PhishLab when queried'
    : 'Queried against public registry data';
}

export interface ProviderAvailability {
  key: 'not_configured' | 'not_checked' | 'healthy' | 'error' | 'rate_limited' | 'unknown';
  label: string;
  description: string;
  tone: 'muted' | 'sky' | 'success' | 'critical' | 'medium';
}

/**
 * Describes the last recorded outcome for a provider. The API stores a single
 * `last_health_check` / `last_health_status` pair that is also updated by real
 * lookups, so this is a last recorded outcome, never a continuous uptime claim.
 */
export function providerAvailability(
  provider: Pick<ProviderStatus, 'configured' | 'last_health_check' | 'last_health_status' | 'last_health_message'>,
): ProviderAvailability {
  if (!provider.configured) {
    return {
      key: 'not_configured',
      label: 'Not configured',
      description: 'Required configuration is missing on the server. This provider is skipped during lookups.',
      tone: 'muted',
    };
  }
  const status = (provider.last_health_status ?? '').toLowerCase();
  const message = plainText(provider.last_health_message, 240);
  if (!provider.last_health_check && !status) {
    return {
      key: 'not_checked',
      label: 'Not yet checked',
      description: 'Configured, but no health check or lookup outcome has been recorded. Configuration alone does not confirm reachability.',
      tone: 'muted',
    };
  }
  if (status === 'healthy') {
    return {
      key: 'healthy',
      label: 'Last check or lookup succeeded',
      description: message || 'The most recent recorded outcome succeeded. This is not a continuous uptime guarantee.',
      tone: 'success',
    };
  }
  if (status === 'error') {
    return {
      key: 'error',
      label: 'Last check or lookup failed',
      description: message || 'The most recent recorded outcome failed.',
      tone: 'critical',
    };
  }
  if (status === 'rate_limited') {
    return {
      key: 'rate_limited',
      label: 'Rate limited at last check',
      description: message || 'The last check was skipped because the provider request interval had not elapsed.',
      tone: 'medium',
    };
  }
  if (status === 'not_configured') {
    return {
      key: 'not_configured',
      label: 'Not configured',
      description: message || 'Required configuration is missing on the server.',
      tone: 'muted',
    };
  }
  return {
    key: 'unknown',
    label: status ? `Last recorded outcome: ${humanize(status)}` : 'No recorded outcome',
    description: message || 'The API did not report an outcome for the last check.',
    tone: 'medium',
  };
}

export function providerConfigurationSummary(providers: ProviderStatus[]): {
  total: number;
  configured: string[];
  notConfigured: string[];
} {
  return {
    total: providers.length,
    configured: providers.filter((provider) => provider.configured).map((provider) => provider.provider),
    notConfigured: providers.filter((provider) => !provider.configured).map((provider) => provider.provider),
  };
}

export type TypeCoverageRow = {
  indicator_type: string;
  label: string;
  supporting_providers: string[];
  configured_providers: string[];
  can_enrich: boolean;
  state: 'available' | 'no_configured_provider' | 'not_supported';
};

export function lookupTypeCoverage(types: IndicatorTypesResponse['types'] | undefined): TypeCoverageRow[] {
  if (!types) return [];
  return INDICATOR_TYPES.map((indicatorType) => {
    const row = types.find((item) => item.indicator_type === indicatorType);
    const supporting = row?.supporting_providers ?? [];
    const configured = row?.configured_providers ?? [];
    return {
      indicator_type: indicatorType,
      label: indicatorTypeShortLabel(indicatorType),
      supporting_providers: supporting,
      configured_providers: configured,
      can_enrich: Boolean(row?.can_enrich),
      state: configured.length > 0 ? 'available' : supporting.length > 0 ? 'no_configured_provider' : 'not_supported',
    };
  });
}

export function coverageSummary(rows: TypeCoverageRow[]): {
  total: number;
  available: string[];
  noConfiguredProvider: string[];
  notSent: string[];
} {
  return {
    total: rows.length,
    available: rows.filter((row) => row.state === 'available').map((row) => row.indicator_type),
    noConfiguredProvider: rows.filter((row) => row.state === 'no_configured_provider').map((row) => row.indicator_type),
    notSent: rows.filter((row) => row.state === 'not_supported').map((row) => row.indicator_type),
  };
}

/* -------------------------------------------------------------------------- */
/* Lookup interpretation                                                      */
/* -------------------------------------------------------------------------- */

export interface LookupInterpretation {
  tone: 'rose' | 'amber' | 'slate';
  title: string;
  detail: string;
}

type OutcomeLike = Pick<EnrichmentProviderResult, 'provider' | 'status' | 'verdict'> & { error?: string | null };

/**
 * Summarises a lookup response without ever treating failures or skipped
 * providers as "clean", and without calling a clean/unknown response "safe".
 */
export function interpretLookupOutcome(results: OutcomeLike[]): LookupInterpretation {
  const successes = results.filter((result) => result.status === 'success');
  const failed = results.filter((result) => result.status === 'error');
  const skipped = results.filter((result) => result.status !== 'success' && result.status !== 'error');
  const malicious = successes.filter((result) => result.verdict === 'malicious');
  const suspicious = successes.filter((result) => result.verdict === 'suspicious');
  const noAdverse = successes.length - malicious.length - suspicious.length;

  const coverage: string[] = [];
  if (failed.length) coverage.push(`${failed.length} provider lookup${failed.length === 1 ? '' : 's'} failed (status unknown, not clean)`);
  if (skipped.length) coverage.push(`${skipped.length} provider${skipped.length === 1 ? ' was' : 's were'} skipped or not sent`);
  const coverageText = coverage.length ? ` ${coverage.join('; ')}.` : '';

  if (malicious.length) {
    return {
      tone: 'rose',
      title: `Malicious indicator reported by ${malicious.length} provider${malicious.length === 1 ? '' : 's'}`,
      detail: `Provider verdicts reflect third-party data at lookup time. Corroborate before blocking or escalating.${coverageText}`,
    };
  }
  if (suspicious.length) {
    return {
      tone: 'amber',
      title: `Suspicious signals reported by ${suspicious.length} provider${suspicious.length === 1 ? '' : 's'}`,
      detail: `Suspicious is not a confirmed malicious verdict. Review each provider summary.${coverageText}`,
    };
  }
  if (successes.length) {
    return {
      tone: 'slate',
      title: failed.length ? 'Lookup completed with partial provider coverage' : 'Lookup completed — no adverse listing reported',
      detail: `${noAdverse} provider${noAdverse === 1 ? '' : 's'} returned no adverse listing. Clean or unknown means no adverse listing was reported at lookup time and is not proof that the indicator is safe.${coverageText}`,
    };
  }
  if (failed.length) {
    return {
      tone: 'rose',
      title: 'Lookup failed at every contacted provider',
      detail: `Failed lookups provide no reputation information and must not be treated as clean.${coverageText}`,
    };
  }
  return {
    tone: 'amber',
    title: 'Lookup was skipped by every targeted provider',
    detail: `No provider was contacted or returned a result. No reputation information is available from this attempt.${coverageText}`,
  };
}

export function isAdverseVerdict(verdict: string | null | undefined): boolean {
  const value = (verdict ?? '').toLowerCase();
  return value === 'malicious' || value === 'suspicious';
}

/* -------------------------------------------------------------------------- */
/* Stored intelligence results                                                */
/* -------------------------------------------------------------------------- */

function timestampValue(value: string | null | undefined): number {
  if (!value) return 0;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
}

export function sortResultsNewestFirst<T extends Pick<TiResult, 'lookup_timestamp'>>(results: T[]): T[] {
  return [...results].sort((a, b) => timestampValue(b.lookup_timestamp) - timestampValue(a.lookup_timestamp));
}

/** Latest stored result per provider, newest provider first. */
export function latestPerProvider<T extends Pick<TiResult, 'provider' | 'lookup_timestamp'>>(results: T[]): T[] {
  const ordered = sortResultsNewestFirst(results);
  const seen = new Set<string>();
  const latest: T[] = [];
  for (const row of ordered) {
    const key = row.provider.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    latest.push(row);
  }
  return latest;
}

export interface StoredResultsSummary {
  rows: number;
  succeeded: number;
  failed: number;
  other: number;
  adverse: number;
  noAdverse: number;
  lastLookupAt: string | null;
  mostRecentFailureAt: string | null;
}

/** Summary of the stored outcomes returned by the API (never extrapolated). */
export function summarizeStoredResults(items: TiResult[]): StoredResultsSummary {
  const ordered = sortResultsNewestFirst(items);
  const succeeded = ordered.filter((row) => row.status === 'success');
  const failed = ordered.filter((row) => row.status === 'error');
  const adverse = succeeded.filter((row) => isAdverseVerdict(row.verdict));
  const mostRecentFailure = failed.find((row) => Boolean(row.lookup_timestamp)) ?? null;
  return {
    rows: ordered.length,
    succeeded: succeeded.length,
    failed: failed.length,
    other: ordered.length - succeeded.length - failed.length,
    adverse: adverse.length,
    noAdverse: succeeded.length - adverse.length,
    lastLookupAt: ordered.find((row) => Boolean(row.lookup_timestamp))?.lookup_timestamp ?? null,
    mostRecentFailureAt: mostRecentFailure?.lookup_timestamp ?? null,
  };
}

/* -------------------------------------------------------------------------- */
/* Local evidence                                                             */
/* -------------------------------------------------------------------------- */

export function investigationLinkCount(investigations: IndicatorLinkedInvestigation[]): number {
  const ids = new Set<string>();
  for (const link of investigations) {
    const id = link.investigation?.id;
    if (id) ids.add(id);
  }
  return ids.size;
}

export function distinctExtractionSources(investigations: IndicatorLinkedInvestigation[]): string[] {
  const sources = new Set<string>();
  for (const link of investigations) {
    const value = plainText(link.source, 60);
    if (value) sources.add(value);
  }
  return [...sources];
}

export function distinctDetectionModules(investigations: IndicatorLinkedInvestigation[]): string[] {
  const modules = new Set<string>();
  for (const link of investigations) {
    const value = plainText(link.detection_module, 80);
    if (value) modules.add(value);
  }
  return [...modules];
}

/* -------------------------------------------------------------------------- */
/* Provider response facts                                                    */
/* -------------------------------------------------------------------------- */

export interface ProviderFact {
  label: string;
  value: string;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function asNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  return null;
}

function asStringList(value: unknown): string[] {
  return Array.isArray(value) ? value.map((item) => plainText(item, 200)).filter(Boolean) : [];
}

function epochValue(value: unknown): string | null {
  const seconds = asNumber(value);
  if (seconds === null || seconds <= 0) return null;
  const date = new Date(seconds > 1e12 ? seconds : seconds * 1000);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

function formatWhen(value: unknown): string {
  if (typeof value !== 'string' || !value.trim()) return '';
  return formatDate(value);
}

function pushFact(facts: ProviderFact[], label: string, value: unknown, max = 240): void {
  if (value === null || value === undefined) return;
  const text = typeof value === 'number' ? String(value) : plainText(value, max);
  if (!text) return;
  facts.push({ label, value: text });
}

function virusTotalFacts(data: Record<string, unknown>): ProviderFact[] {
  const facts: ProviderFact[] = [];
  if (data.found === false) {
    pushFact(facts, 'Record found', 'No record returned');
    return facts;
  }
  const stats = asRecord(data.stats);
  const engines = asNumber(data.total_engines);
  const malicious = asNumber(stats.malicious);
  if (malicious !== null) {
    pushFact(facts, 'Malicious engines', engines !== null ? `${malicious} of ${engines}` : String(malicious));
  }
  const suspicious = asNumber(stats.suspicious);
  if (suspicious !== null) pushFact(facts, 'Suspicious engines', String(suspicious));
  const harmless = asNumber(stats.harmless);
  if (harmless !== null) pushFact(facts, 'Harmless engines', String(harmless));
  const undetected = asNumber(stats.undetected);
  if (undetected !== null) pushFact(facts, 'Undetected engines', String(undetected));
  const reputation = asNumber(data.reputation);
  if (reputation !== null) pushFact(facts, 'Reputation', String(reputation));
  const categories = asRecord(data.categories);
  const categoryText = Object.entries(categories)
    .map(([key, value]) => `${plainText(key, 60)}: ${plainText(value, 80)}`)
    .filter((entry) => entry.trim() !== ':')
    .slice(0, 8)
    .join('; ');
  if (categoryText) pushFact(facts, 'Categories', categoryText);
  pushFact(facts, 'File type', data.type_description);
  pushFact(facts, 'Name', data.meaningful_name);
  const lastAnalysis = epochValue(data.last_analysis_date);
  if (lastAnalysis) pushFact(facts, 'Last analysis', formatDate(lastAnalysis));
  return facts;
}

function abuseIpdbFacts(data: Record<string, unknown>): ProviderFact[] {
  const facts: ProviderFact[] = [];
  const score = asNumber(data.abuse_confidence_score);
  if (score !== null) pushFact(facts, 'Abuse confidence score', `${score}%`);
  const reports = asNumber(data.total_reports);
  if (reports !== null) {
    const days = asNumber(data.max_age_days);
    pushFact(facts, days !== null ? `Reports (last ${days} days)` : 'Reports', String(reports));
  }
  const reporters = asNumber(data.distinct_user_count);
  if (reporters !== null) pushFact(facts, 'Distinct reporters', String(reporters));
  pushFact(facts, 'Country', data.country_code);
  pushFact(facts, 'ISP', data.isp);
  pushFact(facts, 'Usage type', data.usage_type);
  pushFact(facts, 'Domain', data.domain);
  if (typeof data.is_tor === 'boolean') pushFact(facts, 'Tor exit node', data.is_tor ? 'Yes' : 'No');
  if (typeof data.is_whitelisted === 'boolean') pushFact(facts, 'Whitelisted', data.is_whitelisted ? 'Yes' : 'No');
  const lastReported = formatWhen(data.last_reported_at);
  if (lastReported) pushFact(facts, 'Last reported', lastReported);
  return facts;
}

function urlhausFacts(data: Record<string, unknown>): ProviderFact[] {
  const facts: ProviderFact[] = [];
  if ('url_count' in data) {
    if (typeof data.found === 'boolean') pushFact(facts, 'Listed', data.found ? 'Yes' : 'No');
    const count = asNumber(data.url_count);
    if (count !== null) pushFact(facts, 'Malware URLs listed', String(count));
    const blacklists = asRecord(data.blacklists);
    const active = Object.entries(blacklists)
      .filter(([, value]) => value === true)
      .map(([key]) => plainText(key, 40));
    if (active.length) pushFact(facts, 'Active blacklists', active.join(', '));
    return facts;
  }
  if ('url_status' in data || 'threat' in data) {
    pushFact(facts, 'URL status', data.url_status);
    pushFact(facts, 'Threat', data.threat);
    const tags = asStringList(data.tags);
    if (tags.length) pushFact(facts, 'Tags', tags.join(', '));
    pushFact(facts, 'Date added', data.date_added);
    return facts;
  }
  pushFact(facts, 'Signature', data.signature);
  pushFact(facts, 'File type', data.file_type);
  const size = asNumber(data.file_size);
  if (size !== null) pushFact(facts, 'File size', formatBytes(size));
  pushFact(facts, 'First seen', data.first_seen);
  pushFact(facts, 'Last seen', data.last_seen);
  return facts;
}

function dnsFacts(data: Record<string, unknown>): ProviderFact[] {
  const facts: ProviderFact[] = [];
  if (typeof data.resolved === 'boolean') pushFact(facts, 'Resolved', data.resolved ? 'Yes' : 'No');
  if (typeof data.nxdomain === 'boolean') pushFact(facts, 'NXDOMAIN', data.nxdomain ? 'Yes' : 'No');
  const records = asRecord(data.records);
  const aRecords = asStringList(data.a_records);
  if (aRecords.length) pushFact(facts, 'A records', aRecords.slice(0, 5).join(', '));
  for (const type of ['A', 'AAAA', 'MX', 'NS', 'TXT']) {
    const list = asStringList(records[type]);
    if (list.length) pushFact(facts, `${type} record count`, String(list.length));
  }
  const errors = asRecord(data.record_errors);
  const errorText = Object.entries(errors)
    .map(([type, message]) => `${plainText(type, 10)}: ${plainText(message, 80)}`)
    .join('; ');
  if (errorText) pushFact(facts, 'Record lookup errors', errorText);
  return facts;
}

function rdapFacts(data: Record<string, unknown>): ProviderFact[] {
  const facts: ProviderFact[] = [];
  if (data.found === false) {
    pushFact(facts, 'Record found', 'No RDAP record found');
    return facts;
  }
  const domainName = data.ldh_name ?? data.name;
  pushFact(facts, 'Name', domainName);
  pushFact(facts, 'Handle', data.handle);
  pushFact(facts, 'Registrar', data.registrar);
  const events = asRecord(data.events);
  const registered = formatWhen(events.registration);
  if (registered) pushFact(facts, 'Registered', registered);
  const expiration = formatWhen(events.expiration);
  if (expiration) pushFact(facts, 'Expires', expiration);
  const changed = formatWhen(events['last changed']) || formatWhen(events['last update of RDAP database']);
  if (changed) pushFact(facts, 'Last changed', changed);
  const statuses = asStringList(data.statuses);
  if (statuses.length) pushFact(facts, 'Statuses', statuses.join(', '));
  const nameservers = asStringList(data.nameservers);
  if (nameservers.length) pushFact(facts, 'Nameservers', nameservers.slice(0, 6).join(', '));
  pushFact(facts, 'Network type', data.type);
  pushFact(facts, 'Country', data.country);
  const start = plainText(data.start_address, 64);
  const end = plainText(data.end_address, 64);
  if (start || end) pushFact(facts, 'Address range', `${start || '…'} – ${end || '…'}`);
  const entities = asStringList(data.entities);
  if (entities.length) pushFact(facts, 'Entities', entities.slice(0, 6).join(', '));
  return facts;
}

/**
 * Turns a provider's stored `data` object into labelled facts. Unknown
 * providers fall back to top-level primitive fields. All output is plain text.
 */
export function providerFacts(provider: string | null | undefined, rawData: unknown): ProviderFact[] {
  const data = asRecord(rawData);
  if (!Object.keys(data).length) return [];
  const name = (provider ?? '').toLowerCase();
  if (name === 'virustotal') return virusTotalFacts(data);
  if (name === 'abuseipdb') return abuseIpdbFacts(data);
  if (name === 'urlhaus') return urlhausFacts(data);
  if (name === 'dns') return dnsFacts(data);
  if (name === 'rdap') return rdapFacts(data);
  const facts: ProviderFact[] = [];
  for (const [key, value] of Object.entries(data).slice(0, 12)) {
    const label = titleCase(humanize(key));
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      pushFact(facts, label, value);
    } else {
      const list = asStringList(value);
      if (list.length) pushFact(facts, label, list.slice(0, 6).join(', '));
    }
  }
  return facts;
}

/* -------------------------------------------------------------------------- */
/* IOC Explorer URL state                                                     */
/* -------------------------------------------------------------------------- */

export const IOC_PAGE_SIZES = [10, 25, 50, 100] as const;
export const IOC_SORT_KEYS = ['last_seen', 'first_seen', 'occurrences', 'risk_level', 'created_at'] as const;

export const IOC_SORT_OPTIONS = [
  { value: 'last_seen:desc', label: 'Last seen — newest first' },
  { value: 'last_seen:asc', label: 'Last seen — oldest first' },
  { value: 'first_seen:desc', label: 'First seen — newest first' },
  { value: 'first_seen:asc', label: 'First seen — oldest first' },
  { value: 'occurrences:desc', label: 'Occurrences — most first' },
  { value: 'occurrences:asc', label: 'Occurrences — fewest first' },
  { value: 'risk_level:desc', label: 'Risk level — highest first' },
  { value: 'risk_level:asc', label: 'Risk level — lowest first' },
  { value: 'created_at:desc', label: 'Recently added' },
] as const;

export interface IocQueryState {
  q: string;
  indicator_type: string;
  risk_level: string;
  enrichment_status: string;
  investigation_id: string;
  sort: string;
  order: 'asc' | 'desc';
  page: number;
  page_size: number;
}

export const DEFAULT_IOC_STATE: IocQueryState = {
  q: '',
  indicator_type: '',
  risk_level: '',
  enrichment_status: '',
  investigation_id: '',
  sort: 'last_seen',
  order: 'desc',
  page: 1,
  page_size: 25,
};

export interface ParsedIocSearch {
  state: IocQueryState;
  /** Query object sent to GET /indicators (server-side filtering, sorting, paging). */
  query: Record<string, string | number>;
  /** URL parameters that were ignored because the API does not accept them. */
  ignored: string[];
}

const KNOWN_IOC_SEARCH_PARAMS = new Set([
  'q',
  'indicator_type',
  'risk_level',
  'enrichment_status',
  'investigation_id',
  'sort',
  'order',
  'page',
  'page_size',
]);

/**
 * Parses IOC Explorer URL parameters into a validated state and API query.
 * Unsupported values and unknown parameters are ignored (and reported) instead
 * of being forwarded to the API, where they would produce a 422 error page.
 */
export function parseIocSearchParams(
  searchParams: URLSearchParams,
  allowedTypes: readonly string[] = INDICATOR_TYPES,
): ParsedIocSearch {
  const ignored = new Set<string>();
  const state: IocQueryState = { ...DEFAULT_IOC_STATE };

  const q = searchParams.get('q');
  if (q && q.trim()) state.q = q.trim().slice(0, 200);

  const type = searchParams.get('indicator_type');
  if (type) {
    if (allowedTypes.includes(type)) state.indicator_type = type;
    else ignored.add('indicator_type');
  }
  const risk = searchParams.get('risk_level');
  if (risk) {
    if ((RISK_LEVELS as readonly string[]).includes(risk)) state.risk_level = risk;
    else ignored.add('risk_level');
  }
  const enrichment = searchParams.get('enrichment_status');
  if (enrichment) {
    if ((ENRICHMENT_STATUSES as readonly string[]).includes(enrichment)) state.enrichment_status = enrichment;
    else ignored.add('enrichment_status');
  }
  const investigation = searchParams.get('investigation_id');
  if (investigation && investigation.trim()) state.investigation_id = investigation.trim();

  const sort = searchParams.get('sort');
  if (sort) {
    if ((IOC_SORT_KEYS as readonly string[]).includes(sort)) state.sort = sort;
    else ignored.add('sort');
  }
  const order = searchParams.get('order');
  if (order) {
    if (order === 'asc' || order === 'desc') state.order = order;
    else ignored.add('order');
  }

  const pageRaw = searchParams.get('page');
  if (pageRaw !== null) {
    const page = Number(pageRaw);
    if (Number.isInteger(page) && page >= 1) state.page = page;
    else ignored.add('page');
  }
  const sizeRaw = searchParams.get('page_size');
  if (sizeRaw !== null) {
    const size = Number(sizeRaw);
    if ((IOC_PAGE_SIZES as readonly number[]).includes(size)) state.page_size = size;
    else ignored.add('page_size');
  }

  for (const key of searchParams.keys()) {
    if (!KNOWN_IOC_SEARCH_PARAMS.has(key)) ignored.add(key);
  }

  const query: Record<string, string | number> = {
    page: state.page,
    page_size: state.page_size,
    sort: state.sort,
    order: state.order,
  };
  if (state.q) query.q = state.q;
  if (state.indicator_type) query.indicator_type = state.indicator_type;
  if (state.risk_level) query.risk_level = state.risk_level;
  if (state.enrichment_status) query.enrichment_status = state.enrichment_status;
  if (state.investigation_id) query.investigation_id = state.investigation_id;

  return { state, query, ignored: [...ignored] };
}

export function hasActiveIocFilters(state: IocQueryState): boolean {
  return Boolean(state.q || state.indicator_type || state.risk_level || state.enrichment_status || state.investigation_id);
}

export function activeIocFilterCount(state: IocQueryState): number {
  return [state.q, state.indicator_type, state.risk_level, state.enrichment_status, state.investigation_id].filter(Boolean).length;
}

export function describeIocResultRange(total: number, page: number, pageSize: number, shownCount: number): string {
  if (total <= 0) return 'No indicators match the current view';
  if (shownCount <= 0) return `No indicators on page ${page} — ${total} total`;
  const from = (page - 1) * pageSize + 1;
  const to = Math.min(total, from + shownCount - 1);
  return `Showing ${from}–${to} of ${total} indicator${total === 1 ? '' : 's'}`;
}

export function iocSortValue(state: Pick<IocQueryState, 'sort' | 'order'>): string {
  return `${state.sort}:${state.order}`;
}

export function iocSortLabel(state: Pick<IocQueryState, 'sort' | 'order'>): string {
  const value = iocSortValue(state);
  return IOC_SORT_OPTIONS.find((option) => option.value === value)?.label ?? `${state.sort} (${state.order})`;
}
