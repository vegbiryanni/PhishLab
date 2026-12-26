import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  formatBytes,
  formatDate,
  formatPercent,
  formatRelative,
  humanize,
  middleTruncate,
  normalizeSeverity,
  scoreBand,
  titleCase,
  truncate,
} from './format';

describe('format helpers', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('humanizes identifiers', () => {
    expect(humanize('completed_with_warnings')).toBe('completed with warnings');
    expect(humanize(null)).toBe('—');
    expect(titleCase('potential')).toBe('Potential');
    expect(titleCase('false_positive')).toBe('False Positive');
    expect(titleCase('')).toBe('—');
  });

  it('normalizes severities and maps unknown values safely', () => {
    expect(normalizeSeverity('CRITICAL')).toBe('critical');
    expect(normalizeSeverity('info')).toBe('informational');
    expect(normalizeSeverity('informational')).toBe('informational');
    expect(normalizeSeverity('weird')).toBe('unknown');
    expect(normalizeSeverity(null)).toBe('unknown');
  });

  it('applies the risk score bands at the documented boundaries', () => {
    expect(scoreBand(0)).toEqual({ label: 'Informational', severity: 'informational' });
    expect(scoreBand(19)).toEqual({ label: 'Informational', severity: 'informational' });
    expect(scoreBand(20)).toEqual({ label: 'Low', severity: 'low' });
    expect(scoreBand(39)).toEqual({ label: 'Low', severity: 'low' });
    expect(scoreBand(40)).toEqual({ label: 'Medium', severity: 'medium' });
    expect(scoreBand(59)).toEqual({ label: 'Medium', severity: 'medium' });
    expect(scoreBand(60)).toEqual({ label: 'High', severity: 'high' });
    expect(scoreBand(79)).toEqual({ label: 'High', severity: 'high' });
    expect(scoreBand(80)).toEqual({ label: 'Critical', severity: 'critical' });
    expect(scoreBand(100)).toEqual({ label: 'Critical', severity: 'critical' });
  });

  it('formats byte sizes', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2.00 KB');
    expect(formatBytes(15 * 1024 * 1024)).toBe('15.0 MB');
    expect(formatBytes(null)).toBe('—');
  });

  it('formats probabilities and percentages', () => {
    expect(formatPercent(0.55)).toBe('55%');
    expect(formatPercent(0.555, 1)).toBe('55.5%');
    expect(formatPercent(72)).toBe('72%');
    expect(formatPercent(null)).toBe('—');
  });

  it('truncates long values from the end and the middle', () => {
    expect(truncate('short', 10)).toBe('short');
    expect(truncate('abcdefghijklmnopqrstuvwxyz', 10)).toBe('abcdefghi…');
    expect(truncate(undefined)).toBe('—');
    expect(middleTruncate('abcdefghijklmnopqrstuvwxyz', 11)).toBe('abcde…vwxyz');
    expect(middleTruncate('short', 11)).toBe('short');
    expect(middleTruncate(null)).toBe('—');
  });

  it('formats absolute and relative dates', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-06-15T12:00:00Z'));

    expect(formatDate(null)).toBe('—');
    expect(formatDate('not-a-date')).toBe('not-a-date');
    expect(formatDate('2026-06-15T12:00:00Z')).toContain('2026');

    expect(formatRelative(new Date('2026-06-15T11:59:30Z').toISOString())).toBe('just now');
    expect(formatRelative(new Date('2026-06-15T11:45:00Z').toISOString())).toBe('15m ago');
    expect(formatRelative(new Date('2026-06-15T10:00:00Z').toISOString())).toBe('2h ago');
    expect(formatRelative(new Date('2026-06-13T12:00:00Z').toISOString())).toBe('2d ago');
    expect(formatRelative(new Date('2026-06-15T12:00:30Z').toISOString())).toBe('in a moment');
  });
});
