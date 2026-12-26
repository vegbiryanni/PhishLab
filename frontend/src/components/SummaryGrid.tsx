import { humanize, titleCase } from '../lib/format';
import { cn } from '../lib/cn';

function renderValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'number') return Number.isInteger(value) ? String(value) : String(Number(value.toFixed(3)));
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    if (value.length === 0) return 'None';
    if (value.every((item) => typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean')) {
      return value.map((item) => String(item)).join(', ');
    }
    return `${value.length} item${value.length === 1 ? '' : 's'}`;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) return 'None';
    if (entries.every(([, item]) => typeof item === 'number')) {
      return entries.map(([key, item]) => `${humanize(key)}: ${item}`).join(' · ');
    }
    return `${entries.length} field${entries.length === 1 ? '' : 's'}`;
  }
  return String(value);
}

export function SummaryGrid({
  summary,
  className,
  columns = 3,
}: {
  summary: Record<string, any> | null | undefined;
  className?: string;
  columns?: 2 | 3 | 4;
}) {
  const entries = Object.entries(summary ?? {}).filter(([, value]) => value !== undefined);
  if (!entries.length) {
    return <p className="rounded-lg border border-dashed border-line px-3 py-4 text-center text-xs text-fg-muted">No summary metrics were stored for this module.</p>;
  }
  const gridClass = columns === 4 ? 'sm:grid-cols-2 xl:grid-cols-4' : columns === 3 ? 'sm:grid-cols-2 lg:grid-cols-3' : 'sm:grid-cols-2';
  return (
    <dl className={cn('grid gap-2', gridClass, className)}>
      {entries.map(([key, value]) => (
        <div key={key} className="rounded-lg border border-line bg-inset px-3 py-2">
          <dt className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">{titleCase(key)}</dt>
          <dd className="mt-0.5 break-words text-xs font-medium text-fg">{renderValue(value)}</dd>
        </div>
      ))}
    </dl>
  );
}
