import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Finding, RiskResult, TiResult } from '../types';
import {
  FindingsPanel,
  RiskScoreBadge,
  RiskSummary,
  SeverityBadge,
  StatusBadge,
  TiResultList,
  UnverifiedHeaderNotice,
} from './shared';

const finding: Finding = {
  id: 'finding-1',
  investigation_id: 'inv-1',
  rule_id: 'URL_SHORTENER',
  category: 'url',
  title: 'URL uses a link shortener',
  description: 'Shortened links hide the final destination from recipients.',
  evidence: 'https://bit.ly/example',
  evidence_json: { url: 'https://bit.ly/example', host: 'bit.ly' },
  severity: 'medium',
  confidence: 0.9,
  base_weight: 8,
  risk_contribution: 7,
  dedupe_key: 'url:shortener:bit.ly',
  feature_key: 'url:shortener',
  source_module: 'url_analysis',
  recommended_action: 'Do not click; resolve the destination through an approved sandbox.',
  risk_note: null,
  created_at: null,
};

describe('FindingsPanel', () => {
  it('shows an explanatory empty state when no findings exist', () => {
    render(<FindingsPanel findings={[]} emptyTitle="No findings for this module" />);
    expect(screen.getByText('No findings for this module')).toBeInTheDocument();
  });

  it('renders explainable finding details', () => {
    render(<FindingsPanel findings={[finding]} />);

    expect(screen.getByRole('heading', { name: 'URL uses a link shortener' })).toBeInTheDocument();
    expect(screen.getByText(/URL_SHORTENER/)).toBeInTheDocument();
    expect(screen.getByText('+7')).toBeInTheDocument();
    expect(screen.getByText(/weight 8 · confidence 90%/)).toBeInTheDocument();
    expect(screen.getByText('https://bit.ly/example')).toBeInTheDocument();
    expect(screen.getByText(/Recommended action:/)).toBeInTheDocument();
    expect(screen.getByText('Evidence details')).toBeInTheDocument();
    expect(screen.getByText('Medium')).toBeInTheDocument();
  });
});

describe('RiskSummary', () => {
  const risk: RiskResult = {
    score: 72,
    severity: 'high',
    confidence: 0.8,
    raw_total: 96,
    score_cap: 100,
    cap_applied: false,
    unverified_auth_factor: 0.5,
    breakdown: [
      {
        ref: 'finding-1',
        rule_id: 'URL_SHORTENER',
        title: 'URL uses a link shortener',
        category: 'url',
        severity: 'medium',
        confidence: 0.9,
        base_weight: 8,
        configured_weight: 8,
        factor: 0.5,
        contribution: 7,
        note: 'Discounted by configuration',
      },
    ],
    category_breakdown: [{ category: 'url', contribution: 32 }],
    excluded: [{ rule_id: 'AUTH_DMARC_MISSING', reason: 'Category cap reached' }],
    notes: ['Header-claim authentication findings are discounted.'],
  };

  it('renders the score, breakdown, exclusions and notes', () => {
    render(<RiskSummary risk={risk} />);

    expect(screen.getByText('72')).toBeInTheDocument();
    expect(screen.getByText('/ 100')).toBeInTheDocument();
    expect(screen.getByText('96')).toBeInTheDocument();
    expect(screen.getByText('80%')).toBeInTheDocument();
    expect(screen.getByText('×0.5')).toBeInTheDocument();
    expect(screen.getByText('Explainable score breakdown (1)')).toBeInTheDocument();
    expect(screen.getByText('URL uses a link shortener')).toBeInTheDocument();
    expect(screen.getByText('Excluded or deduplicated contributions (1)')).toBeInTheDocument();
    expect(screen.getByText('Category cap reached')).toBeInTheDocument();
    expect(screen.getByText('Header-claim authentication findings are discounted.')).toBeInTheDocument();
  });

  it('uses the documented explanation when no risk notes are stored', () => {
    render(<RiskSummary risk={{ ...risk, notes: [] }} />);
    expect(screen.getByText(/Header-claim authentication findings are discounted to 50%/)).toBeInTheDocument();
  });

  it('shows a placeholder when no risk assessment exists', () => {
    render(<RiskSummary risk={null} />);
    expect(screen.getByText('No risk assessment has been stored for this investigation yet.')).toBeInTheDocument();
  });
});

describe('RiskScoreBadge', () => {
  it('derives the severity band from the numeric score', () => {
    const { rerender } = render(<RiskScoreBadge score={85} />);
    expect(screen.getByText('85')).toBeInTheDocument();
    expect(screen.getByText('Critical')).toBeInTheDocument();

    rerender(<RiskScoreBadge score={20} severity="low" />);
    expect(screen.getByText('20')).toBeInTheDocument();
    expect(screen.getByText('Low')).toBeInTheDocument();

    rerender(<RiskScoreBadge score={null} />);
    expect(screen.getByText('0')).toBeInTheDocument();
    expect(screen.getByText('Informational')).toBeInTheDocument();
  });
});

describe('theme-aware badges', () => {
  it('maps severities to semantic tokens instead of fixed palette colours', () => {
    const { container, rerender } = render(<SeverityBadge severity="critical" />);
    expect(screen.getByText('Critical')).toHaveClass('text-critical');
    expect(container.innerHTML).not.toMatch(/(?:bg|text|border)-rose-\d/);

    rerender(<SeverityBadge severity="high" />);
    expect(screen.getByText('High')).toHaveClass('text-high');

    rerender(<SeverityBadge severity="informational" />);
    expect(screen.getByText('Informational')).toBeInTheDocument();
  });

  it('maps workflow and analysis statuses to semantic tokens', () => {
    const { rerender } = render(<StatusBadge value="failed" />);
    expect(screen.getByText('Failed')).toHaveClass('text-critical');

    rerender(<StatusBadge value="resolved" />);
    expect(screen.getByText('Resolved')).toHaveClass('text-success');

    rerender(<StatusBadge value="new" />);
    expect(screen.getByText('New')).toHaveClass('text-accent');

    rerender(<StatusBadge value="something_unknown" />);
    expect(screen.getByText('Something Unknown')).toHaveClass('text-fg-secondary');
  });

  it('renders risk scores with theme tokens', () => {
    const { container } = render(<RiskScoreBadge score={91} severity="critical" />);
    expect(screen.getByText('91')).toBeInTheDocument();
    expect(container.innerHTML).not.toMatch(/(?:bg|text|border)-slate-\d/);
  });
});

describe('UnverifiedHeaderNotice', () => {
  it('states that header authentication claims are never treated as verified', () => {
    render(<UnverifiedHeaderNotice />);
    expect(screen.getByText('Unverified header claims:')).toBeInTheDocument();
    expect(screen.getByText(/never treated as proof of legitimacy or spoofing/)).toBeInTheDocument();
  });
});

describe('TiResultList', () => {
  it('lists provider verdicts with summaries', () => {
    const results: TiResult[] = [
      {
        id: 'ti-1',
        provider: 'dns',
        status: 'success',
        verdict: 'unknown',
        summary: 'A, MX and TXT records resolved for example.com.',
        data: {},
        error: null,
      },
    ];
    render(<TiResultList results={results} />);
    expect(screen.getByText('DNS')).toBeInTheDocument();
    expect(screen.getByText('Lookup succeeded')).toBeInTheDocument();
    expect(screen.getByText('Unknown')).toBeInTheDocument();
    expect(screen.getByText('A, MX and TXT records resolved for example.com.')).toBeInTheDocument();
  });

  it('renders nothing when no results exist', () => {
    const { container } = render(<TiResultList results={[]} />);
    expect(container).toBeEmptyDOMElement();
  });
});
