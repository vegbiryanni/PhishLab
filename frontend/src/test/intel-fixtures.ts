import type {
  EnrichmentProviderResult,
  EnrichmentResult,
  HealthCheckResponse,
  Indicator,
  IndicatorDetailResponse,
  IndicatorLinkedInvestigation,
  IndicatorListResponse,
  IndicatorTypesResponse,
  IntelligenceResultsResponse,
  InvestigationSummary,
  ProviderStatus,
  ProvidersResponse,
  TiResult,
} from '../types';

/** Deferred promise used to hold requests in a pending state in tests. */
export function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

export function makeProvider(overrides: Partial<ProviderStatus> = {}): ProviderStatus {
  return {
    provider: 'urlhaus',
    configured: true,
    enabled: true,
    supported_types: ['url', 'domain', 'sha256'],
    cache_ttl_seconds: 3600,
    requires_api_key: false,
    env_var: null,
    configuration_reference: '',
    last_health_check: null,
    last_health_status: null,
    last_health_message: null,
    data_leaves_environment: true,
    ...overrides,
  };
}

/** Mirrors the provider payload returned by GET /intelligence/providers in the seeded verify DB. */
export const PROVIDERS_FIXTURE: ProviderStatus[] = [
  makeProvider({
    provider: 'virustotal',
    configured: false,
    enabled: false,
    supported_types: ['domain', 'ipv4', 'ipv6', 'md5', 'sha1', 'sha256', 'url'],
    cache_ttl_seconds: 86400,
    requires_api_key: true,
    env_var: 'VIRUSTOTAL_API_KEY',
    configuration_reference: 'VIRUSTOTAL_API_KEY',
  }),
  makeProvider({
    provider: 'abuseipdb',
    configured: false,
    enabled: false,
    supported_types: ['ipv4', 'ipv6'],
    cache_ttl_seconds: 43200,
    requires_api_key: true,
    env_var: 'ABUSEIPDB_API_KEY',
    configuration_reference: 'ABUSEIPDB_API_KEY',
  }),
  makeProvider({
    provider: 'urlhaus',
    supported_types: ['domain', 'sha256', 'url'],
  }),
  makeProvider({
    provider: 'dns',
    supported_types: ['domain'],
  }),
  makeProvider({
    provider: 'rdap',
    supported_types: ['domain', 'ipv4', 'ipv6'],
    cache_ttl_seconds: 86400,
    data_leaves_environment: false,
  }),
];

export function makeProvidersResponse(overrides: Partial<ProvidersResponse> = {}): ProvidersResponse {
  return {
    providers: PROVIDERS_FIXTURE,
    note: 'API keys are supplied through server environment variables only and are never shown or stored in the database.',
    enrichment_policy: {
      requires_explicit_consent: true,
      automatic_enrichment_setting: 'auto_enrich (disabled by default; administrator-controlled)',
      url_query_secrets_note: 'URL indicators are sent in full (including query values) to URL-focused providers after consent.',
    },
    ...overrides,
  };
}

export function makeTypesResponse(): IndicatorTypesResponse {
  return {
    types: [
      { indicator_type: 'url', supporting_providers: ['virustotal', 'urlhaus'], configured_providers: ['urlhaus'], can_enrich: true },
      {
        indicator_type: 'domain',
        supporting_providers: ['virustotal', 'urlhaus', 'dns', 'rdap'],
        configured_providers: ['urlhaus', 'dns', 'rdap'],
        can_enrich: true,
      },
      { indicator_type: 'ipv4', supporting_providers: ['virustotal', 'abuseipdb', 'rdap'], configured_providers: ['rdap'], can_enrich: true },
      { indicator_type: 'ipv6', supporting_providers: ['virustotal', 'abuseipdb', 'rdap'], configured_providers: ['rdap'], can_enrich: true },
      { indicator_type: 'email', supporting_providers: [], configured_providers: [], can_enrich: false },
      { indicator_type: 'sha256', supporting_providers: ['virustotal', 'urlhaus'], configured_providers: ['urlhaus'], can_enrich: true },
      { indicator_type: 'sha1', supporting_providers: ['virustotal'], configured_providers: [], can_enrich: false },
      { indicator_type: 'md5', supporting_providers: ['virustotal'], configured_providers: [], can_enrich: false },
      { indicator_type: 'filename', supporting_providers: [], configured_providers: [], can_enrich: false },
    ],
  };
}

export function makeIndicator(overrides: Partial<Indicator> = {}): Indicator {
  return {
    id: 'ind-1',
    indicator_type: 'domain',
    indicator_value: 'phishlab.example',
    normalized_value: 'phishlab.example',
    first_seen: '2026-12-20T10:00:00Z',
    last_seen: '2026-12-24T15:20:37Z',
    occurrences: 24,
    risk_level: 'unknown',
    enrichment_status: 'not_enriched',
    created_at: '2026-12-20T10:00:00Z',
    updated_at: '2026-12-24T15:20:37Z',
    investigation_ids: ['inv-1'],
    ...overrides,
  };
}

export const URL_INDICATOR = makeIndicator({
  id: 'ind-url',
  indicator_type: 'url',
  indicator_value: 'https://amazon-promo.example/claim?token=[REDACTED]',
  normalized_value: 'https://amazon-promo.example/claim?token=[REDACTED]',
  occurrences: 1,
  risk_level: 'high',
  investigation_ids: ['inv-1'],
});

export const HASH_INDICATOR = makeIndicator({
  id: 'ind-hash',
  indicator_type: 'sha256',
  indicator_value: '06a4a4513b04e42702a3e46beeb526ed38cfae020ddd0eb9e47888b30a0cdc48',
  normalized_value: '06a4a4513b04e42702a3e46beeb526ed38cfae020ddd0eb9e47888b30a0cdc48',
  occurrences: 2,
  risk_level: 'critical',
  investigation_ids: ['inv-1', 'inv-2'],
});

export const DOMAIN_INDICATOR = makeIndicator({
  id: 'ind-domain',
  indicator_type: 'domain',
  indicator_value: 'MX.PhishLab.Example',
  normalized_value: 'mx.phishlab.example',
  occurrences: 24,
  risk_level: 'unknown',
  investigation_ids: ['inv-1'],
});

export function makeListResponse(overrides: Partial<IndicatorListResponse> = {}): IndicatorListResponse {
  const items = overrides.items ?? [URL_INDICATOR, HASH_INDICATOR, DOMAIN_INDICATOR];
  const total = overrides.total ?? items.length;
  return {
    items,
    total,
    page: 1,
    page_size: 25,
    pages: Math.max(1, Math.ceil(total / 25)),
    facets: {
      types: [
        { value: 'url', count: 7 },
        { value: 'domain', count: 46 },
        { value: 'ipv4', count: 22 },
        { value: 'ipv6', count: 0 },
        { value: 'email', count: 24 },
        { value: 'sha256', count: 8 },
        { value: 'sha1', count: 8 },
        { value: 'md5', count: 8 },
        { value: 'filename', count: 9 },
      ],
      risk_levels: [
        { value: 'critical', count: 5 },
        { value: 'high', count: 22 },
        { value: 'medium', count: 19 },
        { value: 'low', count: 4 },
        { value: 'unknown', count: 82 },
      ],
      enrichment_statuses: [
        { value: 'not_enriched', count: 132 },
        { value: 'enriched', count: 0 },
        { value: 'error', count: 0 },
      ],
    },
    note: 'Indicators are extracted statically from analyzed emails. URL query secrets are redacted in display values.',
    ...overrides,
  };
}

export function makeInvestigation(overrides: Partial<InvestigationSummary> = {}): InvestigationSummary {
  return {
    id: 'inv-1',
    investigation_number: 'PHL-2026-000010',
    email_subject: 'Overdue invoice copy attached',
    sender: 'accounts@invoice-portal.example',
    recipient: 'accounts@phishlab.example',
    sender_domain: 'invoice-portal.example',
    reply_to: 'accounts@invoice-portal.example',
    risk_score: 74,
    risk_confidence: 0.8,
    severity: 'high',
    status: 'new',
    priority: 'high',
    assigned_user: null,
    submitted_by: { id: 'user-admin', username: 'admin', role: 'admin' },
    analysis_status: 'completed',
    analysis_error: null,
    tags: ['demo'],
    campaign: null,
    closure_reason: null,
    created_at: '2026-12-24T15:20:37Z',
    updated_at: '2026-12-24T15:20:37Z',
    resolved_at: null,
    ...overrides,
  };
}

export function makeLinkedInvestigation(overrides: Partial<IndicatorLinkedInvestigation> = {}): IndicatorLinkedInvestigation {
  return {
    id: 'link-1',
    source: 'attachment',
    detection_module: 'attachment_analyzer',
    confidence: 1,
    occurrences: 1,
    first_seen: '2026-12-24T15:20:37Z',
    last_seen: '2026-12-24T15:20:37Z',
    investigation: makeInvestigation(),
    ...overrides,
  };
}

export function makeTiResult(overrides: Partial<TiResult> = {}): TiResult {
  return {
    id: 'ti-1',
    provider: 'urlhaus',
    status: 'success',
    verdict: 'malicious',
    summary: 'URLhaus lists this URL as online and tagged malware_download.',
    data: {},
    error: null,
    lookup_timestamp: '2026-12-24T12:00:00Z',
    expiration_timestamp: '2026-12-24T13:00:00Z',
    ...overrides,
  };
}

export function makeEnrichmentProviderResult(overrides: Partial<EnrichmentProviderResult> = {}): EnrichmentProviderResult {
  return {
    provider: 'urlhaus',
    status: 'success',
    verdict: 'malicious',
    summary: 'URLhaus lists this URL as online.',
    cached: false,
    error: null,
    ...overrides,
  };
}

export function makeEnrichmentResult(overrides: Partial<EnrichmentResult> = {}): EnrichmentResult {
  return {
    indicator_id: 'ind-hash',
    indicator_type: 'sha256',
    indicator_value: HASH_INDICATOR.indicator_value,
    verdict: 'malicious',
    enrichment_status: 'enriched',
    risk_level: 'critical',
    results: [makeEnrichmentProviderResult({ provider: 'urlhaus' })],
    looked_up_at: '2026-12-24T16:00:00Z',
    note: 'Provider verdicts reflect third-party data at lookup time.',
    indicator: HASH_INDICATOR,
    finding_added: null,
    investigation_risk: null,
    ...overrides,
  };
}

export const URLHAUS_MALICIOUS_RESULT = makeTiResult({
  id: 'ti-urlhaus',
  provider: 'urlhaus',
  status: 'success',
  verdict: 'malicious',
  summary: 'URLhaus lists this URL as online and tagged malware_download.',
  data: {
    url_status: 'online',
    threat: 'malware_download',
    tags: ['elf', 'mozi'],
    date_added: '2026-12-20 10:00:00 UTC',
  },
  error: null,
  lookup_timestamp: '2026-12-24T12:00:00Z',
  expiration_timestamp: '2026-12-24T13:00:00Z',
});

export const DNS_ERROR_RESULT = makeTiResult({
  id: 'ti-dns',
  provider: 'dns',
  status: 'error',
  verdict: 'unknown',
  summary: '<img src=x onerror="window.__phase4Xss=1"> DNS resolver returned SERVFAIL.',
  data: {},
  error: 'upstream <script>window.__phase4Xss=2</script> timeout',
  lookup_timestamp: '2026-12-24T13:00:00Z',
  expiration_timestamp: null,
});

export function makeDetailResponse(overrides: Partial<IndicatorDetailResponse> = {}): IndicatorDetailResponse {
  return {
    indicator: HASH_INDICATOR,
    investigations: [
      makeLinkedInvestigation({
        id: 'link-1',
        investigation: makeInvestigation({
          id: 'inv-1',
          investigation_number: 'PHL-2026-000010',
          email_subject: 'Overdue invoice copy attached',
          sender: 'accounts@invoice-portal.example',
          risk_score: 74,
          severity: 'high',
          status: 'new',
        }),
      }),
      makeLinkedInvestigation({
        id: 'link-2',
        source: 'attachment',
        detection_module: 'attachment_analyzer',
        confidence: 1,
        occurrences: 1,
        first_seen: '2026-12-23T09:00:00Z',
        last_seen: '2026-12-23T09:00:00Z',
        investigation: makeInvestigation({
          id: 'inv-2',
          investigation_number: 'PHL-2026-000009',
          email_subject: 'Shipping label required - download now',
          sender: 'shipping@parcel-tracking.example',
          risk_score: 49,
          severity: 'medium',
          status: 'investigating',
        }),
      }),
    ],
    intelligence_results: [URLHAUS_MALICIOUS_RESULT, DNS_ERROR_RESULT],
    providers: {
      supporting: ['virustotal', 'urlhaus'],
      configured: ['urlhaus'],
      can_enrich: true,
    },
    lookup_eligible: true,
    ...overrides,
  };
}

export function makeHealthCheck(overrides: Partial<HealthCheckResponse> = {}): HealthCheckResponse {
  return {
    provider: 'urlhaus',
    status: 'healthy',
    message: 'URLhaus domain lookup succeeded.',
    checked_at: '2026-12-25T09:00:00Z',
    ...overrides,
  };
}

export function makeResultsResponse(items: TiResult[], note = 'Cached provider results are shown newest first.'): IntelligenceResultsResponse {
  return { items, total: items.length, note };
}
