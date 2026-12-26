import type { Severity } from '../types';

export function titleCase(value: string | null | undefined): string {
  if (!value) return '—';
  return value
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function humanize(value: string | null | undefined): string {
  if (!value) return '—';
  return value.replace(/_/g, ' ');
}

export function formatDate(value: string | null | undefined, withTime = true): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    ...(withTime ? { hour: '2-digit', minute: '2-digit' } : {}),
  }).format(date);
}

export function formatRelative(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (Math.abs(seconds) < 60) return seconds >= 0 ? 'just now' : 'in a moment';
  const minutes = Math.round(seconds / 60);
  if (Math.abs(minutes) < 60) return `${Math.abs(minutes)}m ${minutes >= 0 ? 'ago' : 'from now'}`;
  const hours = Math.round(minutes / 60);
  if (Math.abs(hours) < 24) return `${Math.abs(hours)}h ${hours >= 0 ? 'ago' : 'from now'}`;
  const days = Math.round(hours / 24);
  if (Math.abs(days) < 30) return `${Math.abs(days)}d ${days >= 0 ? 'ago' : 'from now'}`;
  return formatDate(value, false);
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[unit]}`;
}

export function formatPercent(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '—';
  const normalized = value <= 1 ? value * 100 : value;
  return `${normalized.toFixed(digits)}%`;
}

export function truncate(value: string | null | undefined, max = 64): string {
  if (!value) return '—';
  if (value.length <= max) return value;
  return `${value.slice(0, Math.max(0, max - 1))}…`;
}

export function middleTruncate(value: string | null | undefined, max = 40): string {
  if (!value) return '—';
  if (value.length <= max) return value;
  const head = Math.floor((max - 1) / 2);
  return `${value.slice(0, head)}…${value.slice(-(max - 1 - head))}`;
}

export function scoreBand(score: number): { label: string; severity: Severity } {
  if (score >= 80) return { label: 'Critical', severity: 'critical' };
  if (score >= 60) return { label: 'High', severity: 'high' };
  if (score >= 40) return { label: 'Medium', severity: 'medium' };
  if (score >= 20) return { label: 'Low', severity: 'low' };
  return { label: 'Informational', severity: 'informational' };
}

export function normalizeSeverity(value: string | null | undefined): Severity {
  const normalized = (value ?? '').toLowerCase();
  if (normalized === 'critical' || normalized === 'high' || normalized === 'medium' || normalized === 'low') {
    return normalized;
  }
  if (normalized === 'informational' || normalized === 'info') return 'informational';
  return 'unknown';
}

export const SEVERITY_BADGE: Record<Severity, string> = {
  critical: 'border-rose-200 bg-rose-50 text-rose-700',
  high: 'border-orange-200 bg-orange-50 text-orange-700',
  medium: 'border-amber-200 bg-amber-50 text-amber-800',
  low: 'border-sky-200 bg-sky-50 text-sky-700',
  informational: 'border-slate-200 bg-slate-100 text-slate-600',
  unknown: 'border-slate-200 bg-slate-50 text-slate-500',
};

export const SEVERITY_DOT: Record<Severity, string> = {
  critical: 'bg-rose-500',
  high: 'bg-orange-500',
  medium: 'bg-amber-500',
  low: 'bg-sky-500',
  informational: 'bg-slate-400',
  unknown: 'bg-slate-300',
};

export const SEVERITY_CHART: Record<string, string> = {
  critical: '#e11d48',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#0ea5e9',
  informational: '#94a3b8',
  unknown: '#cbd5e1',
};

export function severityBadgeClass(value: string | null | undefined): string {
  return SEVERITY_BADGE[normalizeSeverity(value)];
}

export const STATUS_BADGE: Record<string, string> = {
  new: 'border-sky-200 bg-sky-50 text-sky-700',
  triage: 'border-indigo-200 bg-indigo-50 text-indigo-700',
  investigating: 'border-violet-200 bg-violet-50 text-violet-700',
  resolved: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  false_positive: 'border-slate-200 bg-slate-100 text-slate-600',
  closed: 'border-slate-200 bg-slate-100 text-slate-600',
  completed: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  completed_with_warnings: 'border-amber-200 bg-amber-50 text-amber-800',
  queued: 'border-slate-200 bg-slate-100 text-slate-600',
  processing: 'border-sky-200 bg-sky-50 text-sky-700',
  failed: 'border-rose-200 bg-rose-50 text-rose-700',
  potential: 'border-amber-200 bg-amber-50 text-amber-800',
  confirmed: 'border-rose-200 bg-rose-50 text-rose-700',
  monitoring: 'border-sky-200 bg-sky-50 text-sky-700',
  enriched: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  not_enriched: 'border-slate-200 bg-slate-100 text-slate-600',
  error: 'border-rose-200 bg-rose-50 text-rose-700',
  success: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  malicious: 'border-rose-200 bg-rose-50 text-rose-700',
  suspicious: 'border-amber-200 bg-amber-50 text-amber-800',
  clean: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  unknown: 'border-slate-200 bg-slate-100 text-slate-600',
  healthy: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  not_configured: 'border-slate-200 bg-slate-100 text-slate-600',
  rate_limited: 'border-amber-200 bg-amber-50 text-amber-800',
  low: 'border-sky-200 bg-sky-50 text-sky-700',
  medium: 'border-amber-200 bg-amber-50 text-amber-800',
  high: 'border-orange-200 bg-orange-50 text-orange-700',
  critical: 'border-rose-200 bg-rose-50 text-rose-700',
};

export function statusBadgeClass(value: string | null | undefined): string {
  return STATUS_BADGE[(value ?? '').toLowerCase()] ?? 'border-slate-200 bg-slate-100 text-slate-600';
}

export function prettifyKey(key: string): string {
  return key
    .replace(/^[a-z]+_/, (match) => match.toUpperCase())
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function evidenceList(evidence: Record<string, any> | undefined, keys: string[]): string[] {
  if (!evidence) return [];
  return keys
    .map((key) => evidence[key])
    .filter((value): value is string => typeof value === 'string' && value.trim().length > 0);
}
