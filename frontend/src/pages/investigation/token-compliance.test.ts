import { describe, expect, it } from 'vitest';
const layoutModules = import.meta.glob('/src/components/Layout.tsx', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const workspaceModules = import.meta.glob('./*.tsx', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const workspaceSources = Object.entries(workspaceModules)
  .filter(([file]) => file.endsWith('.tsx') && !file.endsWith('.test.tsx'))
  .sort(([a], [b]) => a.localeCompare(b));

function lineOf(source: string, index: number) {
  return source.slice(0, index).split(/\r?\n/).length;
}

describe('Investigation workspace token and safety compliance', () => {
  it('uses Phase 1 semantic tokens instead of legacy Tailwind palette classes', () => {
    const legacyPalette =
      /\b(?:bg|text|border|from|via|to|ring|outline|fill|stroke|divide|decoration|accent|caret|placeholder|shadow)-(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-\d{2,3}\b/g;
    const rawBlackWhite = /\b(?:bg|text|border|ring|from|via|to|divide)-(?:white|black)\b/g;
    expect(workspaceSources.length).toBeGreaterThanOrEqual(13);

    const violations: string[] = [];
    for (const [file, source] of workspaceSources) {
      for (const pattern of [legacyPalette, rawBlackWhite]) {
        for (const match of source.matchAll(pattern)) {
          violations.push(`${file}:${lineOf(source, match.index ?? 0)} uses legacy class "${match[0]}"`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it('never opts the investigation workspace into the legacy theme and marks workspace routes for Layout migration', () => {
    expect(workspaceSources.map(([file]) => file)).toContain('./InvestigationDetailPage.tsx');
    for (const [file, source] of workspaceSources) {
      expect(source, `${file} references theme-legacy-light`).not.toContain('theme-legacy-light');
    }

    const layoutSource = Object.values(layoutModules)[0] ?? '';
    expect(layoutSource).toContain('MIGRATED_INVESTIGATION_WORKSPACE');
  });

  it('does not inject raw HTML or execute untrusted workspace content', () => {
    const unsafePatterns = [
      /dangerouslySetInnerHTML/,
      /\.innerHTML\s*=/,
      /\.outerHTML\s*=/,
      /document\.write\s*\(/,
      /eval\s*\(/,
      /new\s+Function\s*\(/,
    ];
    const violations: string[] = [];

    for (const [file, source] of workspaceSources) {
      for (const pattern of unsafePatterns) {
        if (pattern.test(source)) violations.push(`${file} matches ${pattern}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it('keeps URLs, email headers and attachment names out of navigable anchors and download attributes', () => {
    const byName = Object.fromEntries(workspaceSources);
    const urlsSource = byName['./UrlsTab.tsx'] ?? '';
    const emailSource = byName['./EmailTab.tsx'] ?? '';
    const attachmentsSource = byName['./AttachmentsTab.tsx'] ?? '';

    expect(urlsSource).not.toMatch(/href=\{/);
    expect(emailSource).not.toMatch(/href=\{/);
    expect(attachmentsSource).not.toMatch(/href=\{/);
    expect(attachmentsSource).not.toMatch(/<a\b/);
    expect(attachmentsSource).not.toMatch(/\bdownload\s*=/);
  });
});
