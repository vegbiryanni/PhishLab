import { describe, expect, it } from 'vitest';
import { formatDate, formatBytes, middleTruncate, truncate } from './format';
import {
  activeIocFilterCount,
  coverageSummary,
  describeIocResultRange,
  distinctDetectionModules,
  distinctExtractionSources,
  enrichmentLabel,
  hasActiveIocFilters,
  indicatorTypeDescription,
  indicatorTypeLabel,
  indicatorTypeShortLabel,
  interpretLookupOutcome,
  investigationLinkCount,
  iocSortLabel,
  iocSortValue,
  isHashIndicator,
  latestPerProvider,
  lookupTypeCoverage,
  parseIocSearchParams,
  plainText,
  previewIndicatorValue,
  providerAvailability,
  providerCacheTtlLabel,
  providerFacts,
  providerHealthLabel,
  providerHealthTone,
  providerKeyNote,
  providerLabel,
  providerQueryRoute,
  providerStatusLabel,
  sortResultsNewestFirst,
  summarizeStoredResults,
  urlHasVisibleRedactions,
  verdictLabel,
  verdictNote,
} from './intel';
import {
  DOMAIN_INDICATOR,
  HASH_INDICATOR,
  makeTypesResponse,
  makeProvider,
  URL_INDICATOR,
} from '../test/intel-fixtures';
import type { EnrichmentProviderResult, TiResult } from '../types';

function outcome(provider: string, status: string, verdict = 'unknown'): EnrichmentProviderResult {
  return { provider, status, verdict, summary: '' };
}

function stored(overrides: Partial<TiResult>): TiResult {
  return {
    id: 'row',
    provider: 'urlhaus',
    status: 'success',
    verdict: 'clean',
    summary: '',
    data: {},
    error: null,
    lookup_timestamp: null,
    expiration_timestamp: null,
    ...overrides,
  };
}

describe('indicator vocabulary', () => {
  it('labels all API indicator types and falls back for unknown ones', () => {
    expect(indicatorTypeLabel('url')).toBe('URL');
    expect(indicatorTypeLabel('sha256')).toBe('SHA-256 hash');
    expect(indicatorTypeLabel('ipv4')).toBe('IPv4 address');
    expect(indicatorTypeLabel('filename')).toBe('Filename');
    expect(indicatorTypeLabel('custom_type')).toBe('Custom Type');
    expect(indicatorTypeLabel(null)).toBe('Indicator');
    expect(indicatorTypeShortLabel('md5')).toBe('MD5');
    expect(indicatorTypeShortLabel(undefined)).toBe('Unknown');
    expect(indicatorTypeDescription('email')).toMatch(/senders|sender/i);
    expect(indicatorTypeDescription('made_up')).toMatch(/reported by the API/i);
    expect(enrichmentLabel('not_enriched')).toBe('Not enriched');
    expect(enrichmentLabel('error')).toBe('Enrichment failed');
    expect(enrichmentLabel('weird_state')).toBe('Weird State');
    expect(isHashIndicator('sha1')).toBe(true);
    expect(isHashIndicator('url')).toBe(false);
  });

  it('keeps provider, status and verdict labels readable and never calls clean "safe"', () => {
    expect(providerLabel('virustotal')).toBe('VirusTotal');
    expect(providerLabel('abuseipdb')).toBe('AbuseIPDB');
    expect(providerLabel('urlhaus')).toBe('URLhaus');
    expect(providerLabel('dns')).toBe('DNS');
    expect(providerLabel('rdap')).toBe('RDAP');
    expect(providerLabel('custom-provider')).toBe('Custom Provider');
    expect(providerLabel(null)).toBe('Unknown provider');

    expect(providerStatusLabel('success')).toBe('Lookup succeeded');
    expect(providerStatusLabel('error')).toBe('Lookup failed');
    expect(providerStatusLabel('not_configured')).toBe('Not configured (skipped)');
    expect(providerStatusLabel('rate_limited')).toBe('Rate limited (not sent)');
    expect(providerStatusLabel('unsupported')).toBe('Unsupported type');

    expect(verdictLabel('malicious')).toBe('Malicious');
    expect(verdictLabel('suspicious')).toBe('Suspicious');
    expect(verdictLabel('clean')).toBe('Clean');
    expect(verdictLabel('unknown')).toBe('Unknown');

    expect(verdictNote('clean')).toMatch(/not proof that the indicator is safe/i);
    expect(verdictNote('unknown')).toMatch(/does not mean the indicator is safe/i);
    expect(verdictNote('malicious')).toMatch(/corroborate/i);
    expect(verdictNote('suspicious')).toMatch(/not a confirmed malicious verdict/i);
  });
});

describe('safe text helpers', () => {
  it('strips control and bidirectional characters, collapses whitespace and bounds length', () => {
    expect(plainText('  hello\u0000  world\u200e\n ')).toBe('hello world');
    expect(plainText('safe\u202eabc')).toBe('safe abc');
    expect(plainText('abc', 2)).toBe('a…');
    expect(plainText('a\u0007b')).not.toContain('\u0007');
    expect(plainText({ nested: true })).toBe('');
    expect(plainText(null)).toBe('');
    expect(plainText(12)).toBe('12');
    expect(plainText('café — 日本語')).toBe('café — 日本語');
  });

  it('previews hashes middle-truncated and other values from the front', () => {
    const hashPreview = previewIndicatorValue(HASH_INDICATOR.indicator_value, 'sha256', 28);
    expect(hashPreview).toBe(middleTruncate(HASH_INDICATOR.indicator_value, 28));
    expect(hashPreview).toContain('…');
    expect(hashPreview.startsWith('06a4')).toBe(true);
    expect(hashPreview.endsWith('cdc48')).toBe(true);

    const url = `https://example.com/${'a'.repeat(80)}`;
    expect(previewIndicatorValue(url, 'url', 30)).toBe(truncate(url, 30));
    expect(previewIndicatorValue('', 'url')).toBe('—');
    expect(previewIndicatorValue(null, null)).toBe('—');
  });

  it('detects API-redacted URL display values', () => {
    expect(urlHasVisibleRedactions(URL_INDICATOR.indicator_value)).toBe(true);
    expect(urlHasVisibleRedactions('https://***@example.com/login')).toBe(true);
    expect(urlHasVisibleRedactions('https://example.com/login?id=7781')).toBe(false);
    expect(urlHasVisibleRedactions(null)).toBe(false);
  });
});

describe('provider configuration helpers', () => {
  it('describes configuration without claiming a provider is operational', () => {
    const notConfigured = makeProvider({ configured: false, enabled: false });
    expect(providerAvailability(notConfigured)).toMatchObject({ key: 'not_configured', label: 'Not configured', tone: 'muted' });
    expect(providerAvailability(notConfigured).description).toMatch(/skipped during lookups/i);

    const notChecked = makeProvider({ last_health_check: null, last_health_status: null });
    expect(providerAvailability(notChecked)).toMatchObject({ key: 'not_checked', label: 'Not yet checked' });
    expect(providerAvailability(notChecked).description).toMatch(/does not confirm reachability/i);

    const healthy = makeProvider({
      last_health_check: '2026-12-25T09:00:00Z',
      last_health_status: 'healthy',
      last_health_message: 'DNS lookup succeeded.',
    });
    expect(providerAvailability(healthy)).toMatchObject({ key: 'healthy', tone: 'success' });
    expect(providerAvailability(healthy).label).toMatch(/succeeded/i);
    expect(providerAvailability(healthy).description).toBe('DNS lookup succeeded.');
    expect(providerAvailability(makeProvider({ last_health_status: 'healthy', last_health_check: null })).description).toMatch(
      /not a continuous uptime guarantee/i,
    );

    const failed = makeProvider({
      last_health_check: '2026-12-25T09:00:00Z',
      last_health_status: 'error',
      last_health_message: '401 Unauthorized\u0000<script>',
    });
    expect(providerAvailability(failed)).toMatchObject({ key: 'error', label: 'Last check or lookup failed', tone: 'critical' });
    expect(providerAvailability(failed).description).not.toContain('\u0000');
    expect(providerAvailability(failed).description).toContain('<script>');

    expect(
      providerAvailability(
        makeProvider({ last_health_check: '2026-12-25T09:00:00Z', last_health_status: 'rate_limited', last_health_message: '' }),
      ),
    ).toMatchObject({ key: 'rate_limited', label: 'Rate limited at last check', tone: 'medium' });
    expect(
      providerAvailability(makeProvider({ last_health_check: '2026-12-25T09:00:00Z', last_health_status: 'not_configured' })),
    ).toMatchObject({ key: 'not_configured', label: 'Not configured' });
    expect(
      providerAvailability(makeProvider({ last_health_check: '2026-12-25T09:00:00Z', last_health_status: 'odd' })),
    ).toMatchObject({ key: 'unknown', label: 'Last recorded outcome: odd' });
  });

  it('formats health probe outcomes distinctly from availability', () => {
    expect(providerHealthLabel('healthy')).toBe('Health probe succeeded');
    expect(providerHealthLabel('error')).toBe('Health probe failed');
    expect(providerHealthLabel('rate_limited')).toMatch(/rate limited/i);
    expect(providerHealthLabel('not_configured')).toMatch(/skipped/i);
    expect(providerHealthLabel('unsupported')).toMatch(/no health probe/i);
    expect(providerHealthLabel(null)).toMatch(/not reported/i);
    expect(providerHealthTone('healthy')).toBe('sky');
    expect(providerHealthTone('error')).toBe('rose');
    expect(providerHealthTone('rate_limited')).toBe('amber');
  });

  it('explains key source, data route and cache TTL from API fields only', () => {
    expect(providerKeyNote(makeProvider({ requires_api_key: true, env_var: 'VIRUSTOTAL_API_KEY' }))).toBe(
      'API key from server variable VIRUSTOTAL_API_KEY',
    );
    expect(providerKeyNote(makeProvider({ requires_api_key: false, env_var: null }))).toBe('No API key required');
    expect(providerQueryRoute(makeProvider({ data_leaves_environment: true }))).toMatch(/leaves PhishLab/i);
    expect(providerQueryRoute(makeProvider({ data_leaves_environment: false }))).toMatch(/public registry data/i);
    expect(providerCacheTtlLabel(3600)).toBe('1 hour');
    expect(providerCacheTtlLabel(43200)).toBe('12 hours');
    expect(providerCacheTtlLabel(86400)).toBe('24 hours');
    expect(providerCacheTtlLabel(90)).toBe('2 minutes');
    expect(providerCacheTtlLabel(60)).toBe('1 minute');
    expect(providerCacheTtlLabel(0)).toBe('—');
    expect(providerCacheTtlLabel(null)).toBe('—');
  });
});

describe('lookup type coverage', () => {
  it('derives per-type coverage from /indicators/types without inventing support', () => {
    const rows = lookupTypeCoverage(makeTypesResponse().types);
    expect(rows).toHaveLength(9);
    expect(rows.map((row) => row.indicator_type)).toEqual([
      'url',
      'domain',
      'ipv4',
      'ipv6',
      'sha256',
      'sha1',
      'md5',
      'email',
      'filename',
    ]);

    const url = rows.find((row) => row.indicator_type === 'url');
    expect(url).toMatchObject({ state: 'available', supporting_providers: ['virustotal', 'urlhaus'], configured_providers: ['urlhaus'] });

    const sha1 = rows.find((row) => row.indicator_type === 'sha1');
    expect(sha1).toMatchObject({ state: 'no_configured_provider', supporting_providers: ['virustotal'], configured_providers: [] });

    const email = rows.find((row) => row.indicator_type === 'email');
    expect(email).toMatchObject({ state: 'not_supported', label: 'Email', can_enrich: false });

    const summary = coverageSummary(rows);
    expect(summary.total).toBe(9);
    expect(summary.available).toEqual(['url', 'domain', 'ipv4', 'ipv6', 'sha256']);
    expect(summary.noConfiguredProvider).toEqual(['sha1', 'md5']);
    expect(summary.notSent).toEqual(['email', 'filename']);
    expect(lookupTypeCoverage(undefined)).toEqual([]);
  });
});

describe('lookup outcome interpretation', () => {
  it('never turns provider failures or skips into clean results', () => {
    const allFailed = interpretLookupOutcome([outcome('urlhaus', 'error'), outcome('dns', 'error')]);
    expect(allFailed.tone).toBe('rose');
    expect(allFailed.title).toBe('Lookup failed at every contacted provider');
    expect(allFailed.detail).toMatch(/must not be treated as clean/i);
    expect(allFailed.detail).not.toMatch(/no adverse listing/i);

    const allSkipped = interpretLookupOutcome([outcome('virustotal', 'not_configured'), outcome('dns', 'rate_limited')]);
    expect(allSkipped.tone).toBe('amber');
    expect(allSkipped.title).toBe('Lookup was skipped by every targeted provider');
    expect(allSkipped.detail).toContain('2 providers were skipped or not sent');
    expect(allSkipped.detail).toMatch(/No reputation information is available/i);
  });

  it('reports malicious and suspicious verdicts with corroboration caveats', () => {
    const malicious = interpretLookupOutcome([
      outcome('urlhaus', 'success', 'malicious'),
      outcome('dns', 'success', 'clean'),
    ]);
    expect(malicious.tone).toBe('rose');
    expect(malicious.title).toBe('Malicious indicator reported by 1 provider');
    expect(malicious.detail).toMatch(/Corroborate before blocking or escalating/i);

    const suspicious = interpretLookupOutcome([outcome('urlhaus', 'success', 'suspicious')]);
    expect(suspicious.tone).toBe('amber');
    expect(suspicious.title).toBe('Suspicious signals reported by 1 provider');
    expect(suspicious.detail).toMatch(/not a confirmed malicious verdict/i);
  });

  it('labels clean or unknown results as "no adverse listing", never as proof of safety', () => {
    const clean = interpretLookupOutcome([outcome('dns', 'success', 'clean'), outcome('rdap', 'success', 'unknown')]);
    expect(clean.tone).toBe('slate');
    expect(clean.title).toBe('Lookup completed — no adverse listing reported');
    expect(clean.detail).toContain('2 providers returned no adverse listing');
    expect(clean.detail).toMatch(/not proof that the indicator is safe/i);
  });

  it('adds partial coverage caveats when some providers failed or were skipped', () => {
    const partial = interpretLookupOutcome([
      outcome('urlhaus', 'success', 'clean'),
      outcome('dns', 'error'),
    ]);
    expect(partial.title).toBe('Lookup completed with partial provider coverage');
    expect(partial.detail).toContain('1 provider returned no adverse listing');
    expect(partial.detail).toContain('1 provider lookup failed (status unknown, not clean)');

    const mixed = interpretLookupOutcome([
      outcome('urlhaus', 'success', 'malicious'),
      outcome('dns', 'error'),
      outcome('rdap', 'rate_limited'),
    ]);
    expect(mixed.title).toBe('Malicious indicator reported by 1 provider');
    expect(mixed.detail).toContain('1 provider lookup failed (status unknown, not clean)');
    expect(mixed.detail).toContain('1 provider was skipped or not sent');
  });
});

describe('stored intelligence results', () => {
  const rows = [
    stored({ id: 'a', provider: 'urlhaus', lookup_timestamp: '2026-12-24T12:00:00Z', verdict: 'malicious' }),
    stored({ id: 'b', provider: 'dns', status: 'error', verdict: 'unknown', lookup_timestamp: '2026-12-24T13:00:00Z' }),
    stored({ id: 'c', provider: 'urlhaus', lookup_timestamp: '2026-12-24T14:00:00Z', verdict: 'clean' }),
    stored({ id: 'd', provider: 'rdap', status: 'rate_limited', verdict: 'unknown', lookup_timestamp: '2026-12-24T11:00:00Z' }),
    stored({ id: 'e', provider: 'abuseipdb', lookup_timestamp: null }),
  ];

  it('sorts newest first and treats missing timestamps as oldest', () => {
    expect(sortResultsNewestFirst(rows).map((row) => row.id)).toEqual(['c', 'b', 'a', 'd', 'e']);
    expect(rows.map((row) => row.id)).toEqual(['a', 'b', 'c', 'd', 'e']);
  });

  it('picks the latest stored result per provider', () => {
    const latest = latestPerProvider(rows);
    expect(latest.map((row) => `${row.provider}:${row.id}`)).toEqual(['urlhaus:c', 'dns:b', 'rdap:d', 'abuseipdb:e']);
  });

  it('summarizes only the rows returned by the API', () => {
    const summary = summarizeStoredResults(rows);
    expect(summary).toEqual({
      rows: 5,
      succeeded: 3,
      failed: 1,
      other: 1,
      adverse: 1,
      noAdverse: 2,
      lastLookupAt: '2026-12-24T14:00:00Z',
      mostRecentFailureAt: '2026-12-24T13:00:00Z',
    });
    expect(summarizeStoredResults([])).toEqual({
      rows: 0,
      succeeded: 0,
      failed: 0,
      other: 0,
      adverse: 0,
      noAdverse: 0,
      lastLookupAt: null,
      mostRecentFailureAt: null,
    });
  });
});

describe('local evidence helpers', () => {
  const links = [
    { id: 'l1', source: 'email_body', detection_module: 'url_analyzer', investigation: { id: 'inv-1' } },
    { id: 'l2', source: 'attachment', detection_module: 'attachment_analyzer', investigation: { id: 'inv-1' } },
    { id: 'l3', source: 'email_body', detection_module: 'url_analyzer', investigation: { id: 'inv-2' } },
    { id: 'l4', source: ' header\nclaim ', detection_module: '', investigation: undefined },
  ] as any;

  it('counts distinct linked investigations and extraction attributes from links only', () => {
    expect(investigationLinkCount(links)).toBe(2);
    expect(distinctExtractionSources(links)).toEqual(['email_body', 'attachment', 'header claim']);
    expect(distinctDetectionModules(links)).toEqual(['url_analyzer', 'attachment_analyzer']);
    expect(investigationLinkCount([])).toBe(0);
  });
});

describe('provider response facts', () => {
  it('parses VirusTotal stats, reputation and categories', () => {
    const date = '2026-12-23T10:00:00Z';
    const facts = providerFacts('virustotal', {
      total_engines: 70,
      stats: { malicious: 12, suspicious: 1, harmless: 40, undetected: 17 },
      reputation: -35,
      categories: { malware: 'malicious site' },
      last_analysis_date: Math.floor(Date.parse(date) / 1000),
      type_description: 'URL',
      meaningful_name: 'http://phish.example/login',
    });
    const byLabel = Object.fromEntries(facts.map((fact) => [fact.label, fact.value]));
    expect(byLabel['Malicious engines']).toBe('12 of 70');
    expect(byLabel['Suspicious engines']).toBe('1');
    expect(byLabel['Harmless engines']).toBe('40');
    expect(byLabel['Undetected engines']).toBe('17');
    expect(byLabel['Reputation']).toBe('-35');
    expect(byLabel['Categories']).toBe('malware: malicious site');
    expect(byLabel['File type']).toBe('URL');
    expect(byLabel['Last analysis']).toBe(formatDate(date));
    expect(providerFacts('virustotal', { found: false })).toEqual([{ label: 'Record found', value: 'No record returned' }]);
  });

  it('parses AbuseIPDB confidence, reports and network fields', () => {
    const facts = providerFacts('abuseipdb', {
      abuse_confidence_score: 87,
      total_reports: 12,
      max_age_days: 30,
      distinct_user_count: 5,
      country_code: 'NL',
      isp: 'Example Hosting',
      usage_type: 'Data Center',
      is_tor: false,
      last_reported_at: '2026-12-20T08:00:00Z',
    });
    const byLabel = Object.fromEntries(facts.map((fact) => [fact.label, fact.value]));
    expect(byLabel['Abuse confidence score']).toBe('87%');
    expect(byLabel['Reports (last 30 days)']).toBe('12');
    expect(byLabel['Distinct reporters']).toBe('5');
    expect(byLabel['Country']).toBe('NL');
    expect(byLabel['ISP']).toBe('Example Hosting');
    expect(byLabel['Usage type']).toBe('Data Center');
    expect(byLabel['Tor exit node']).toBe('No');
    expect(byLabel['Whitelisted']).toBeUndefined();
    expect(byLabel['Last reported']).toBe(formatDate('2026-12-20T08:00:00Z'));
  });

  it('parses URLhaus list, URL and payload forms', () => {
    expect(providerFacts('urlhaus', {url_count: 2})).not.toContainEqual({label: 'Listed',value:'No'});
    const listFacts = Object.fromEntries(
      providerFacts('urlhaus', { url_count: 3, found: true, blacklists: { spamhaus_dbl: true, surbl: false } }).map((fact) => [
        fact.label,
        fact.value,
      ]),
    );
    expect(listFacts).toEqual({ Listed: 'Yes', 'Malware URLs listed': '3', 'Active blacklists': 'spamhaus_dbl' });

    const urlFacts = Object.fromEntries(
      providerFacts('urlhaus', {
        url_status: 'online',
        threat: 'malware_download',
        tags: ['elf', 'mozi'],
        date_added: '2026-12-20 10:00:00 UTC',
      }).map((fact) => [fact.label, fact.value]),
    );
    expect(urlFacts).toEqual({
      'URL status': 'online',
      Threat: 'malware_download',
      Tags: 'elf, mozi',
      'Date added': '2026-12-20 10:00:00 UTC',
    });

    const fileFacts = Object.fromEntries(
      providerFacts('urlhaus', {
        signature: 'Mozi',
        file_type: 'elf',
        file_size: 2048,
        first_seen: '2026-12-01',
        last_seen: '2026-12-20',
      }).map((fact) => [fact.label, fact.value]),
    );
    expect(fileFacts.Signature).toBe('Mozi');
    expect(fileFacts['File size']).toBe(formatBytes(2048));
    expect(fileFacts['First seen']).toBe('2026-12-01');
  });

  it('parses DNS resolution and per-record errors', () => {
    const facts = Object.fromEntries(
      providerFacts('dns', {
        resolved: true,
        nxdomain: false,
        a_records: ['1.2.3.4'],
        records: { A: ['1.2.3.4'], MX: ['mail.example.com'] },
        record_errors: { AAAA: 'timeout' },
      }).map((fact) => [fact.label, fact.value]),
    );
    expect(facts['Resolved']).toBe('Yes');
    expect(facts['NXDOMAIN']).toBe('No');
    expect(facts['A records']).toBe('1.2.3.4');
    expect(facts['A record count']).toBe('1');
    expect(facts['MX record count']).toBe('1');
    expect(facts['Record lookup errors']).toBe('AAAA: timeout');
  });

  it('parses RDAP registration events and network fields', () => {
    const facts = Object.fromEntries(
      providerFacts('rdap', {
        found: true,
        ldh_name: 'example.com',
        handle: '123',
        registrar: 'Example Registrar',
        events: { registration: '2020-01-01T00:00:00Z', expiration: '2027-01-01T00:00:00Z' },
        statuses: ['client transfer prohibited'],
        nameservers: ['ns1.example.com'],
      }).map((fact) => [fact.label, fact.value]),
    );
    expect(facts.Name).toBe('example.com');
    expect(facts.Handle).toBe('123');
    expect(facts.Registrar).toBe('Example Registrar');
    expect(facts.Registered).toBe(formatDate('2020-01-01T00:00:00Z'));
    expect(facts.Expires).toBe(formatDate('2027-01-01T00:00:00Z'));
    expect(facts.Statuses).toBe('client transfer prohibited');
    expect(facts.Nameservers).toBe('ns1.example.com');

    const range = providerFacts('rdap', { start_address: '203.0.113.0', end_address: '203.0.113.255', country: 'NL' });
    expect(range.find((fact) => fact.label === 'Address range')?.value).toBe('203.0.113.0 – 203.0.113.255');
    expect(providerFacts('rdap', { found: false })).toEqual([{ label: 'Record found', value: 'No RDAP record found' }]);
  });

  it('falls back to primitive top-level fields for unknown providers and handles empty data', () => {
    const facts = providerFacts('custom', { alpha: 'x', count: 4, nested: { a: 1 }, list: ['a', 'b'], markup: '<script>x</script>' });
    const byLabel = Object.fromEntries(facts.map((fact) => [fact.label, fact.value]));
    expect(byLabel).toEqual({ Alpha: 'x', Count: '4', List: 'a, b', Markup: '<script>x</script>' });
    expect(providerFacts('urlhaus', {})).toEqual([]);
    expect(providerFacts('urlhaus', null)).toEqual([]);
    expect(providerFacts(null, { a: 'b' })).toEqual([{ label: 'A', value: 'b' }]);
  });
});

describe('IOC Explorer URL state', () => {
  it('builds defaults and a server-side query from an empty URL', () => {
    const parsed = parseIocSearchParams(new URLSearchParams());
    expect(parsed.state).toEqual({
      q: '',
      indicator_type: '',
      risk_level: '',
      enrichment_status: '',
      investigation_id: '',
      sort: 'last_seen',
      order: 'desc',
      page: 1,
      page_size: 25,
    });
    expect(parsed.query).toEqual({ page: 1, page_size: 25, sort: 'last_seen', order: 'desc' });
    expect(parsed.ignored).toEqual([]);
    expect(hasActiveIocFilters(parsed.state)).toBe(false);
    expect(activeIocFilterCount(parsed.state)).toBe(0);
  });

  it('preserves valid filters, sorting and pagination for the API', () => {
    const params = new URLSearchParams(
      'q=paypal&indicator_type=domain&risk_level=high&enrichment_status=enriched&investigation_id=inv-1&sort=occurrences&order=asc&page=2&page_size=10',
    );
    const parsed = parseIocSearchParams(params);
    expect(parsed.ignored).toEqual([]);
    expect(parsed.state).toMatchObject({
      q: 'paypal',
      indicator_type: 'domain',
      risk_level: 'high',
      enrichment_status: 'enriched',
      investigation_id: 'inv-1',
      sort: 'occurrences',
      order: 'asc',
      page: 2,
      page_size: 10,
    });
    expect(parsed.query).toEqual({
      page: 2,
      page_size: 10,
      sort: 'occurrences',
      order: 'asc',
      q: 'paypal',
      indicator_type: 'domain',
      risk_level: 'high',
      enrichment_status: 'enriched',
      investigation_id: 'inv-1',
    });
    expect(hasActiveIocFilters(parsed.state)).toBe(true);
    expect(activeIocFilterCount(parsed.state)).toBe(5);
  });

  it('ignores invalid values and unknown parameters instead of forwarding them to the API', () => {
    const params = new URLSearchParams(
      'indicator_type=bogus&risk_level=severe&enrichment_status=nope&sort=evil&order=up&page=0&page_size=30&utm_source=newsletter&foo=bar',
    );
    const parsed = parseIocSearchParams(params);
    expect(parsed.query).toEqual({ page: 1, page_size: 25, sort: 'last_seen', order: 'desc' });
    expect(parsed.state).toMatchObject({ indicator_type: '', risk_level: '', enrichment_status: '', page: 1, page_size: 25 });
    expect(new Set(parsed.ignored)).toEqual(
      new Set([
        'indicator_type',
        'risk_level',
        'enrichment_status',
        'sort',
        'order',
        'page',
        'page_size',
        'utm_source',
        'foo',
      ]),
    );
    expect(parsed.ignored).toHaveLength(9);
  });

  it('trims and bounds the search term', () => {
    expect(parseIocSearchParams(new URLSearchParams('q=%20%20invoice%20%20')).state.q).toBe('invoice');
    expect(parseIocSearchParams(new URLSearchParams(`q=${'x'.repeat(260)}`)).state.q).toHaveLength(200);
    expect(parseIocSearchParams(new URLSearchParams('q=%20%20')).state.q).toBe('');
  });

  it('restricts indicator_type to types the API reports as supported', () => {
    const parsed = parseIocSearchParams(new URLSearchParams('indicator_type=url'), ['domain', 'url']);
    expect(parsed.state.indicator_type).toBe('url');
    const restricted = parseIocSearchParams(new URLSearchParams('indicator_type=filename'), ['domain', 'url']);
    expect(restricted.state.indicator_type).toBe('');
    expect(restricted.ignored).toEqual(['indicator_type']);
  });

  it('treats low-risk and non-facet flags as filters, not as an extra query field', () => {
    const parsed = parseIocSearchParams(new URLSearchParams('risk_level=low&investigation_id=inv-9'));
    expect(parsed.query).toEqual({
      page: 1,
      page_size: 25,
      sort: 'last_seen',
      order: 'desc',
      risk_level: 'low',
      investigation_id: 'inv-9',
    });
    expect(activeIocFilterCount(parsed.state)).toBe(2);
  });
});

describe('IOC Explorer result descriptions', () => {
  it('describes the visible range without extrapolating totals', () => {
    expect(describeIocResultRange(0, 1, 25, 0)).toBe('No indicators match the current view');
    expect(describeIocResultRange(1, 1, 25, 1)).toBe('Showing 1–1 of 1 indicator');
    expect(describeIocResultRange(60, 2, 25, 25)).toBe('Showing 26–50 of 60 indicators');
    expect(describeIocResultRange(60, 3, 25, 10)).toBe('Showing 51–60 of 60 indicators');
    expect(describeIocResultRange(60, 4, 25, 0)).toBe('No indicators on page 4 — 60 total');
  });

  it('maps sort state to options and labels', () => {
    expect(iocSortValue({ sort: 'occurrences', order: 'desc' })).toBe('occurrences:desc');
    expect(iocSortLabel({ sort: 'occurrences', order: 'desc' })).toBe('Occurrences — most first');
    expect(iocSortLabel({ sort: 'last_seen', order: 'asc' })).toBe('Last seen — oldest first');
    expect(iocSortLabel({ sort: 'custom', order: 'asc' })).toBe('custom (asc)');
  });
});

describe('indicator fixtures sanity', () => {
  it('keeps the redacted URL fixture visibly redacted and the domain fixture normalizable', () => {
    expect(urlHasVisibleRedactions(URL_INDICATOR.indicator_value)).toBe(true);
    expect(DOMAIN_INDICATOR.normalized_value).not.toBe(DOMAIN_INDICATOR.indicator_value);
  });
});
