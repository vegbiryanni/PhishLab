import { normalizeSeverity } from './format';
import type { Severity } from '../types';

export const SEVERITY_DOT_TOKENS: Record<Severity, string> = {
  critical: 'bg-critical',
  high: 'bg-high',
  medium: 'bg-medium',
  low: 'bg-low',
  informational: 'bg-info',
  unknown: 'bg-fg-muted',
};

export function severityDotClass(value: string | null | undefined): string {
  return SEVERITY_DOT_TOKENS[normalizeSeverity(value)];
}
