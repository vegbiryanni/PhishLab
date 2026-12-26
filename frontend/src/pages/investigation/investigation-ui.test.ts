import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Finding } from '../../types';
import {
  copyText,
  countOrDash,
  describeAuthAlignment,
  describeAuthClaim,
  describeAuthVerification,
  findingEvidenceRefs,
  indicatorTypeLabel,
  rankFindings,
  relatedTabForFinding,
  severityRank,
  summarizeIndicators,
} from './investigation-ui';

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'finding-1',
    investigation_id: 'inv-1',
    rule_id: 'URL_001',
    category: 'url',
    title: 'Example finding',
    description: 'Description',
    evidence: 'Evidence',
    evidence_json: {},
    severity: 'medium',
    confidence: 0.7,
    base_weight: 10,
    risk_contribution: 5,
    dedupe_key: null,
    feature_key: null,
    source_module: 'url_analyzer',
    recommended_action: 'Review',
    risk_note: null,
    created_at: null,
    ...overrides,
  };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('authentication claim vs verification helpers', () => {
  it('treats parsed header results strictly as claims', () => {
    expect(describeAuthClaim('pass')).toMatchObject({ resultLabel: 'pass', isPass: true, tone: 'success' });
    expect(describeAuthClaim('fail')).toMatchObject({ resultLabel: 'fail', isFail: true, tone: 'critical' });
    expect(describeAuthClaim('softfail')).toMatchObject({ resultLabel: 'softfail', isFail: true });
    expect(describeAuthClaim('none')).toMatchObject({ resultLabel: 'none reported', isNone: true, tone: 'slate' });
    expect(describeAuthClaim('')).toMatchObject({ resultLabel: 'unknown / not available', isUnknown: true });
    expect(describeAuthClaim('neutral')).toMatchObject({ resultLabel: 'neutral', tone: 'medium' });
  });

  it('never labels an unverified header claim as independently verified', () => {
    const view = describeAuthVerification('unverified_header_claim');
    expect(view.independentlyVerified).toBe(false);
    expect(view.failed).toBe(false);
    expect(view.label).toBe('Unverified header claim');
    expect(view.description).toMatch(/did not independently verify/i);
  });

  it('distinguishes independently verified, failed, unknown and unrecognised statuses', () => {
    expect(describeAuthVerification('verified')).toMatchObject({ label: 'Independently verified', independentlyVerified: true });
    expect(describeAuthVerification('verification_failed')).toMatchObject({ label: 'Failed', failed: true, tone: 'critical' });
    expect(describeAuthVerification('')).toMatchObject({ label: 'Unknown', independentlyVerified: false, failed: false });
    expect(describeAuthVerification('mystery')).toMatchObject({ label: 'Unrecognised (mystery)', independentlyVerified: false });
  });

  it('describes alignment as claimed rather than verified', () => {
    expect(describeAuthAlignment(true)).toMatch(/claimed/i);
    expect(describeAuthAlignment(false)).toMatch(/not aligned/i);
    expect(describeAuthAlignment(null)).toBe('Alignment not determined');
    expect(describeAuthAlignment(undefined)).toBe('Alignment not determined');
  });
});

describe('finding prioritisation and evidence references', () => {
  it('ranks by risk contribution, then severity, then confidence, then rule id', () => {
    const a = makeFinding({ id: 'a', rule_id: 'B', risk_contribution: 10, severity: 'low' });
    const b = makeFinding({ id: 'b', rule_id: 'A', risk_contribution: 10, severity: 'low' });
    const c = makeFinding({ id: 'c', rule_id: 'C', risk_contribution: 10, severity: 'high' });
    const d = makeFinding({ id: 'd', rule_id: 'D', risk_contribution: 20 });
    expect(rankFindings([a, b, c, d]).map((finding) => finding.id)).toEqual(['d', 'c', 'b', 'a']);
    expect(severityRank('critical')).toBeGreaterThan(severityRank('unknown'));
    expect(severityRank('not-a-severity')).toBe(severityRank('unknown'));
  });

  it('extracts at most three unique string evidence references', () => {
    const refs = findingEvidenceRefs({
      evidence_json: {
        candidate: 'http://evil.test/login',
        candidate_url: 'http://evil.test/login',
        hostname: 'evil.test',
        root_domain: 'evil.test',
        matched_brand: 42,
        indicator_value: 'unique-indicator-ref',
        extra: 'ignored',
      },
    });
    expect(refs).toEqual([
      { key: 'candidate', value: 'http://evil.test/login' },
      { key: 'hostname', value: 'evil.test' },
      { key: 'indicator_value', value: 'unique-indicator-ref' },
    ]);
  });

  it('maps source modules to the supporting tab only when known', () => {
    expect(relatedTabForFinding('url_analyzer')).toEqual({ segment: 'urls', label: 'URL Intelligence' });
    expect(relatedTabForFinding('CONTENT_ANALYZER')).toEqual({ segment: 'content', label: 'Content Analysis' });
    expect(relatedTabForFinding('rule_engine')).toBeNull();
    expect(relatedTabForFinding(null)).toBeNull();
  });
});

describe('indicator summaries', () => {
  it('derives counts only from fields present in the module summaries', () => {
    const summary = summarizeIndicators({
      urls: { total_urls: 4 },
      domains: { total_domains: 3 },
      iocs: { unique_indicators: 8, association_count: 11, by_type: { url: 4, domain: 3, ipv4: 2, sha256: 1, email: 2 } },
    });
    expect(summary).toMatchObject({
      available: true,
      urls: 4,
      domains: 3,
      ips: 2,
      hashes: 1,
      other: 2,
      unique: 8,
      associationCount: 11,
    });
    expect(countOrDash(summary?.urls)).toBe('4');
    expect(countOrDash(undefined)).toBe('—');
  });

  it('treats types missing from a present by_type map as zero', () => {
    const summary = summarizeIndicators({ iocs: { by_type: { domain: 2 } } });
    expect(summary).toMatchObject({ available: true, domains: 2, urls: 0, ips: 0, hashes: 0, other: 0 });
    expect(summary?.unique).toBeUndefined();
  });

  it('reports unavailable instead of inventing zeroes when no summary exists', () => {
    expect(summarizeIndicators(undefined)).toBeNull();
    expect(summarizeIndicators({ headers: { hop_count: 2 } })).toMatchObject({ available: false });
  });
});

describe('labels and clipboard', () => {
  it('uses friendly indicator type labels while keeping unknown types visible', () => {
    expect(indicatorTypeLabel('sha256')).toBe('SHA-256 hash');
    expect(indicatorTypeLabel('ipv4')).toBe('IPv4 address');
    expect(indicatorTypeLabel('custom_type')).toBe('Custom Type');
    expect(indicatorTypeLabel(undefined)).toBe('Unknown');
  });

  it('uses the async clipboard when available and reports success', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    await expect(copyText('https://evil.test/a?token=%5BREDACTED%5D')).resolves.toBe(true);
    expect(writeText).toHaveBeenCalledWith('https://evil.test/a?token=%5BREDACTED%5D');
  });

  it('falls back to execCommand and returns false when copying fails', async () => {
    vi.stubGlobal('navigator', {});
    const execCommand = vi.fn().mockReturnValue(true);
    Object.defineProperty(document, 'execCommand', { value: execCommand, configurable: true });
    await expect(copyText('abc')).resolves.toBe(true);
    expect(execCommand).toHaveBeenCalledWith('copy');

    execCommand.mockReturnValue(false);
    await expect(copyText('abc')).resolves.toBe(false);
    await expect(copyText('')).resolves.toBe(false);
  });
});
