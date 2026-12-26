import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../../lib/api';
import { OverviewTab } from './OverviewTab';
import { EmailTab } from './EmailTab';
import { AuthenticationTab } from './AuthenticationTab';
import { UrlsTab } from './UrlsTab';
import { DomainsTab } from './DomainsTab';
import { AttachmentsTab } from './AttachmentsTab';
import { IocsTab } from './IocsTab';
import { ContentTab } from './ContentTab';
import { TimelineTab } from './TimelineTab';
import {
  ATTACHMENTS_TAB,
  ATTACHMENT_ANALYSIS,
  AUTH_TAB,
  CONTENT_TAB,
  DOMAINS_TAB,
  EMAIL_TAB,
  IOCS_TAB,
  IOC_ATTACHMENT_HASH,
  LONG_URL,
  OVERVIEW,
  TIMELINE_TAB,
  URLS_TAB,
  INVESTIGATION_ID,
} from './workspace-fixtures';
import { installDomStubs, renderTab, stubClipboard } from './workspace-test-utils';

beforeAll(installDomStubs);

afterEach(() => {
  vi.restoreAllMocks();
});

function tabPath(tab: string) {
  return `/investigations/${INVESTIGATION_ID}/${tab}`;
}

describe('Overview tab', () => {
  it('presents the explainable risk score, prioritized findings, auth claims and indicator counts from stored data', async () => {
    const get = vi.spyOn(api, 'get').mockResolvedValue(OVERVIEW as any);
    renderTab(<OverviewTab />, { path: tabPath('overview') });

    expect(await screen.findByText('Explainable risk assessment')).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/overview`, expect.anything());

    const risk = screen.getByRole('region', { name: 'Explainable risk assessment' });
    expect(within(risk).getByText('What the score represents:')).toBeInTheDocument();
    expect(within(risk).getByText(/not a probability that the message is malicious/i)).toBeInTheDocument();
    expect(within(risk).getByText('73')).toBeInTheDocument();
    expect(within(risk).getByText('Raw weighted total')).toBeInTheDocument();
    expect(within(risk).getByText('86')).toBeInTheDocument();
    expect(within(risk).getByText('Cap 100 (not reached)')).toBeInTheDocument();
    expect(within(risk).getByText('72%')).toBeInTheDocument();
    expect(within(risk).getByText('Unverified auth factor')).toBeInTheDocument();
    expect(within(risk).getByText('×0.5')).toBeInTheDocument();
    expect(within(risk).getByText('Explainable score breakdown (2)')).toBeInTheDocument();
    expect(within(risk).getByText('URL host impersonates the PayPal brand')).toBeInTheDocument();
    expect(within(risk).getByText('Header-claim finding discounted by the unverified factor.')).toBeInTheDocument();

    const keyFindings = screen.getByRole('region', { name: 'Prioritized key findings' });
    const titles = within(keyFindings)
      .getAllByRole('heading', { level: 3 })
      .map((heading) => heading.textContent);
    expect(titles).toEqual([
      'URL host impersonates the PayPal brand',
      'Double file extension hides an executable',
      'DMARC header claims a failing result',
      'Message requests credentials directly',
      'Reply-To differs from the sender domain',
    ]);
    expect(within(keyFindings).getByText('+25')).toBeInTheDocument();
    expect(within(keyFindings).getByText(/Host xn--pypal-4ve\.com is a look-alike/)).toBeInTheDocument();
    expect(within(keyFindings).getAllByText('Indicator references')).toHaveLength(5);
    expect(within(keyFindings).getByText('candidate:')).toBeInTheDocument();
    expect(within(keyFindings).getAllByRole('link', { name: /Open supporting evidence in/ })[0]).toHaveAttribute(
      'href',
      `/investigations/${INVESTIGATION_ID}/urls`,
    );

    expect(screen.getByRole('heading', { name: 'Remaining stored findings (1)' })).toBeInTheDocument();
    expect(screen.getByText('Message uses urgency wording')).toBeInTheDocument();
    expect(screen.getByText(/6 findings are stored; 2 contribute to the weighted score/)).toBeInTheDocument();

    const authSummary = screen.getByRole('region', { name: 'Authentication summary' });
    expect(within(authSummary).getByText('Header claim: pass')).toBeInTheDocument();
    expect(within(authSummary).getAllByText('Header claim: fail')).toHaveLength(2);
    expect(within(authSummary).getAllByText('Verification: Unverified header claim')).toHaveLength(3);
    expect(authSummary).toHaveTextContent('alignment: aligned (claimed)');
    expect(authSummary).toHaveTextContent('alignment: not aligned (claimed)');
    expect(within(authSummary).getAllByText(/alignment:/)).toHaveLength(3);

    const indicators = screen.getByRole('region', { name: 'Indicator summary' });
    expect(within(indicators).getByText('URLs')).toBeInTheDocument();
    expect(within(indicators).getByText('Domains')).toBeInTheDocument();
    expect(within(indicators).getByText('IP addresses')).toBeInTheDocument();
    expect(within(indicators).getByText('File hashes')).toBeInTheDocument();
    expect(within(indicators).getByText('Other')).toBeInTheDocument();
    expect(within(indicators).getByText('Unique indicators')).toBeInTheDocument();
    expect(within(indicators).queryAllByText('—')).toHaveLength(0);
    expect(within(indicators).getByText(/9 investigation–indicator associations recorded/)).toBeInTheDocument();
    expect(within(indicators).getByText(/Stored associations by type/)).toBeInTheDocument();

    expect(screen.getByText('Activity snapshot')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Analyst notes/ })).toHaveAttribute(
      'href',
      `/investigations/${INVESTIGATION_ID}/notes`,
    );
    expect(screen.getByRole('link', { name: /Generated reports/ })).toHaveAttribute(
      'href',
      `/investigations/${INVESTIGATION_ID}/reports`,
    );
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});

describe('Email tab', () => {
  it('renders untrusted headers and bodies as escaped plain text without links, HTML or remote resources', async () => {
    vi.spyOn(api, 'get').mockResolvedValue(EMAIL_TAB as any);
    const { container } = renderTab(<EmailTab />, { path: tabPath('email') });

    expect(await screen.findByText('Parsed message metadata')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/email`, expect.anything());
    expect(screen.getByText('Urgent: confirm your account <img src=x onerror="window.__xss=1">')).toBeInTheDocument();
    expect(screen.getAllByText('"PayPal Security" <service@xn--pypal-4ve.com>').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('display name: PayPal Security · address: service@xn--pypal-4ve.com')).toBeInTheDocument();
    expect(screen.getByText('2026-12-21T09:15:00Z')).toBeInTheDocument();
    expect(screen.getByText(/raw: Mon, 21 Dec 2026 09:15:00 \+0000/)).toBeInTheDocument();
    expect(screen.getByText('<abc123@evil.test>')).toBeInTheDocument();
    expect(screen.getByText('<bounce@evil.test>')).toBeInTheDocument();
    expect(screen.getByText('helpdesk@evil.test')).toBeInTheDocument();
    expect(screen.getByText('text/html')).toBeInTheDocument();
    expect(screen.getByText('application/pdf')).toBeInTheDocument();
    expect(screen.getByText('statement.pdf')).toBeInTheDocument();
    expect(screen.getByText('HTML part contained a malformed tag')).toBeInTheDocument();
    expect(screen.getByText('Urgent: confirm your account <script>window.__xss=1</script>')).toBeInTheDocument();
    expect(screen.getByText(/no raw HTML body, remote images or active content are loaded/i)).toBeInTheDocument();

    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('iframe')).toBeNull();
    expect(container.querySelector('object')).toBeNull();
    expect(container.querySelectorAll('a')).toHaveLength(0);
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /download/i })).not.toBeInTheDocument();
  });

  it('truncates long values with a working show full/less toggle and copies full recipient values', async () => {
    const longFrom = `"PayPal Security and Account Review Team ${'Very Long Display Name '.repeat(3)}" <service@xn--pypal-4ve.com>`;
    vi.spyOn(api, 'get').mockResolvedValue({
      ...EMAIL_TAB,
      metadata: { ...EMAIL_TAB.metadata, from_raw: longFrom },
    } as any);
    const user = userEvent.setup();
    const writeText = stubClipboard();
    renderTab(<EmailTab />, { path: tabPath('email') });

    expect(await screen.findByText('Parsed message metadata')).toBeInTheDocument();
    expect(screen.queryByText(longFrom)).not.toBeInTheDocument();
    const toggle = screen.getByRole('button', { name: 'Show full' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await user.click(toggle);
    expect(screen.getByText(longFrom)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show less' })).toHaveAttribute('aria-expanded', 'true');

    await user.click(screen.getByRole('button', { name: 'Copy recipient addresses' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('Finance Team <finance@example.org>'));
  });

  it('shows an honest unavailable state when email output is not stored yet', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ ...EMAIL_TAB, available: false } as any);
    renderTab(<EmailTab />, { path: tabPath('email') });
    expect(await screen.findByText('Email parsing output is not available yet')).toBeInTheDocument();
  });
});

describe('Authentication tab', () => {
  it('keeps parsed header claims visibly separate from unverified verification status', async () => {
    vi.spyOn(api, 'get').mockResolvedValue(AUTH_TAB as any);
    renderTab(<AuthenticationTab />, { path: tabPath('authentication') });

    expect(await screen.findByText('Raw claim strings')).toBeInTheDocument();
    expect(screen.getByText('Header claims are not verification.')).toBeInTheDocument();
    expect(screen.getByText(/PhishLab did not query DNS or gateway logs/i)).toBeInTheDocument();
    expect(screen.getByText(/A parsed “pass” is never presented or scored as independent verification/i)).toBeInTheDocument();

    const spf = screen.getByRole('region', { name: 'SPF header claim' });
    expect(within(spf).getByText('Header claim: pass')).toBeInTheDocument();
    expect(within(spf).getByText('Verification: Unverified header claim')).toBeInTheDocument();
    expect(within(spf).getByText('Aligned with From header (claimed)')).toBeInTheDocument();
    expect(within(spf).getByText('Source: Received-SPF header')).toBeInTheDocument();
    expect(within(spf).getByText(/SPF passed for mail\.evil\.test/i)).toBeInTheDocument();
    expect(within(spf).getByText(/Parsed from headers inside the uploaded message/i)).toBeInTheDocument();

    const dkim = screen.getByRole('region', { name: 'DKIM header claim' });
    expect(within(dkim).getByText('Header claim: fail')).toBeInTheDocument();
    expect(within(dkim).getByText('Verification: Unverified header claim')).toBeInTheDocument();
    expect(within(dkim).getByText('Not aligned with From header (claimed)')).toBeInTheDocument();
    expect(within(dkim).getByText('s1')).toBeInTheDocument();

    const dmarc = screen.getByRole('region', { name: 'DMARC header claim' });
    expect(within(dmarc).getByText('Header claim: fail')).toBeInTheDocument();
    expect(within(dmarc).getByText('Verification: Unverified header claim')).toBeInTheDocument();

    expect(screen.queryByText('Independently verified')).not.toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Raw authentication claims' })).toHaveTextContent(
      'Authentication-Results: dmarc=fail header.from=xn--pypal-4ve.com',
    );
    const signatures = screen.getByRole('region', { name: 'DKIM signatures' });
    expect(within(signatures).getByText('rsa-sha256')).toBeInTheDocument();
    expect(within(signatures).getByText('from:to:subject')).toBeInTheDocument();
    expect(screen.getByText('Authentication findings (1)')).toBeInTheDocument();
    expect(screen.getByText(/Header-claim authentication findings are multiplied by the configured unverified factor/i)).toBeInTheDocument();
  });

  it('renders an unavailable state when no authentication output is stored', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ ...AUTH_TAB, available: false } as any);
    renderTab(<AuthenticationTab />, { path: tabPath('authentication') });
    expect(await screen.findByText('Authentication header analysis is not available yet')).toBeInTheDocument();
  });
});

describe('URLs tab', () => {
  it('shows static URLs as plain text with redacted query values, evidence and copy-only long values', async () => {
    vi.spyOn(api, 'get').mockResolvedValue(URLS_TAB as any);
    const user = userEvent.setup();
    const writeText = stubClipboard();
    const { container } = renderTab(<UrlsTab />, { path: tabPath('urls') });

    expect(await screen.findByText('URL summary')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/urls`, expect.anything());
    expect(screen.getByText(/Static inspection only/)).toBeInTheDocument();
    expect(screen.getByText(/URLs are displayed as plain text and are never clickable in this workspace/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Extracted URLs (1)' })).toBeInTheDocument();
    expect(screen.getByText('Not enriched — static heuristics only')).toBeInTheDocument();
    expect(screen.getByText('Scheme inferred (hxxp)')).toBeInTheDocument();
    expect(screen.getByText('PayPal (90%)')).toBeInTheDocument();
    expect(screen.getByText('Risk assessment')).toBeInTheDocument();
    expect(screen.getAllByText('19')).toHaveLength(2); // summary max_risk_score + URL card
    expect(screen.getByText('High · heuristic')).toBeInTheDocument();
    expect(screen.getByText('URL host impersonates the PayPal brand')).toBeInTheDocument();
    expect(screen.getByText(/Block the domain at the email gateway and web proxy/)).toBeInTheDocument();
    expect(screen.getByText('Query parameters (2 recorded — sensitive values are redacted by the API)')).toBeInTheDocument();

    const article = container.querySelector('article') as HTMLElement;
    expect(within(article).getByText('token')).toBeInTheDocument();
    expect(within(article).getByText('[REDACTED]')).toBeInTheDocument();
    expect(within(article).getByText('value redacted')).toBeInTheDocument();
    expect(within(article).getByText('lang')).toBeInTheDocument();
    expect(within(article).getByText('en-GB')).toBeInTheDocument();
    expect(within(article).getByText('Confirm your password to restore access')).toBeInTheDocument();
    expect(within(article).getByText(/anchor text is untrusted and not clickable/)).toBeInTheDocument();

    // No link or form control can navigate to the extracted URL.
    expect(container.querySelectorAll('a')).toHaveLength(0);
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
    expect(container.querySelector('iframe')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    const displayedBlock = within(article).getByText('Displayed URL (plain text, never a link)').parentElement as HTMLElement;
    const displaySpan = within(displayedBlock).getByTitle(LONG_URL);
    expect(displaySpan.textContent).not.toBe(LONG_URL);

    await user.click(within(displayedBlock).getByRole('button', { name: 'Show full' }));
    expect(within(displayedBlock).getByRole('button', { name: 'Show less' })).toHaveAttribute('aria-expanded', 'true');
    expect(displaySpan.textContent).toBe(LONG_URL);

    await user.click(within(article).getByRole('button', { name: 'Copy displayed URL' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(LONG_URL));
    expect(await screen.findByText('Copied')).toBeInTheDocument();
  });

  it('shows empty and unavailable states without inventing URLs', async () => {
    vi.spyOn(api, 'get').mockResolvedValueOnce({ ...URLS_TAB, urls: [], summary: { total_urls: 0 } } as any);
    const first = renderTab(<UrlsTab />, { path: tabPath('urls') });
    expect(await screen.findByText('No URLs were extracted')).toBeInTheDocument();
    first.unmount();

    vi.spyOn(api, 'get').mockResolvedValueOnce({ ...URLS_TAB, available: false } as any);
    renderTab(<UrlsTab />, { path: tabPath('urls') });
    expect(await screen.findByText('URL analysis output is not available yet')).toBeInTheDocument();
  });
});

describe('Domains tab', () => {
  it('orders domains by risk and presents relationship, IDN and brand evidence without links', async () => {
    vi.spyOn(api, 'get').mockResolvedValue(DOMAINS_TAB as any);
    const user = userEvent.setup();
    const writeText = stubClipboard();
    const { container } = renderTab(<DomainsTab />, { path: tabPath('domains') });

    expect(await screen.findByText('Domain summary')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/domains`, expect.anything());
    expect(screen.getByText(/IDN \/ homograph checks and brand look-alike comparisons are heuristic/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Suspicious root domains (1)' })).toBeInTheDocument();
    expect(screen.getByText('xn--pypal-4ve.com', { selector: 'li' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Observed domains (2)' })).toBeInTheDocument();

    const cards = container.querySelectorAll('section[aria-label="Observed domains"] article');
    expect(cards).toHaveLength(2);
    expect(cards[0]).toHaveTextContent('login.xn--pypal-4ve.com');
    expect(cards[1]).toHaveTextContent('evil.test');

    const first = cards[0] as HTMLElement;
    expect(within(first).getByText('IDN / punycode')).toBeInTheDocument();
    expect(within(first).getByText('1 brand look-alike')).toBeInTheDocument();
    expect(within(first).getByText('Seen in 2 investigations')).toBeInTheDocument();
    expect(within(first).getByText('from, url, reply to')).toBeInTheDocument();
    expect(within(first).getByText('1 URL · 2 addresses')).toBeInTheDocument();
    expect(within(first).getByText('Related URL strings (1) — plain text, never links')).toBeInTheDocument();
    expect(within(first).getByText(/possible typosquatting/)).toBeInTheDocument();
    expect(within(first).getByText(/is 1 edit from paypal\.com/)).toBeInTheDocument();

    expect(container.querySelectorAll('a')).toHaveLength(0);
    expect(screen.queryByRole('link')).not.toBeInTheDocument();

    const relatedCopy = within(first).getByRole('button', { name: 'Copy related URL' });
    await user.click(relatedCopy);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(LONG_URL));

    const addressCopy = within(first).getAllByRole('button', { name: 'Copy related email address' })[0];
    await user.click(addressCopy);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('service@xn--pypal-4ve.com'));
  });

  it('shows an empty state when no domains could be extracted', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ ...DOMAINS_TAB, domains: [], suspicious_roots: [] } as any);
    renderTab(<DomainsTab />, { path: tabPath('domains') });
    expect(await screen.findByText('No domains were extracted')).toBeInTheDocument();
  });
});

describe('Attachments tab', () => {
  it('shows static attachment metadata and hashes as copy-only with no download or execute actions', async () => {
    vi.spyOn(api, 'get').mockResolvedValue(ATTACHMENTS_TAB as any);
    const user = userEvent.setup();
    const writeText = stubClipboard();
    const { container } = renderTab(<AttachmentsTab />, { path: tabPath('attachments') });

    expect(await screen.findByText('Attachment summary')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/attachments`, expect.anything());
    expect(screen.getAllByText(/Attachments are never executed, detonated or offered for download/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Analyzed attachments (1)')).toBeInTheDocument();
    expect(screen.getAllByText('Not downloadable').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('double extension', { selector: 'span' }).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('executable signature').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/PE32 executable \(GUI\)/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Declared MIME')).toBeInTheDocument();
    expect(screen.getAllByText('Detected type').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('application/pdf').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('PE32 executable').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/Declared MIME is PDF but the magic bytes are MZ/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/Inspected statically; the attachment was never executed or detonated/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole('heading', { name: /Stored attachment records/ })).toBeInTheDocument();
    expect(screen.getAllByText('ATT_DOUBLE_EXTENSION', { selector: 'span' }).length).toBeGreaterThanOrEqual(1);

    expect(container.querySelectorAll('a')).toHaveLength(0);
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /download|open|execute|detonate/i })).not.toBeInTheDocument();
    expect(container.querySelector('a[download]')).toBeNull();

    await user.click(screen.getAllByRole('button', { name: 'Copy attachment SHA-256' })[0]);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(ATTACHMENT_ANALYSIS.sha256));
    await user.click(screen.getAllByRole('button', { name: 'Copy attachment MD5' })[0]);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(ATTACHMENT_ANALYSIS.md5));
    await user.click(screen.getAllByRole('button', { name: 'Copy attachment filename' })[0]);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('invoice.pdf.exe'));
    await user.click(screen.getAllByRole('button', { name: 'Copy record SHA-256' })[0]);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(ATTACHMENT_ANALYSIS.sha256));
  });

  it('shows empty and unavailable states', async () => {
    vi.spyOn(api, 'get').mockResolvedValueOnce({ ...ATTACHMENTS_TAB, attachments: [], records: [] } as any);
    const first = renderTab(<AttachmentsTab />, { path: tabPath('attachments') });
    expect(await screen.findByText('No attachments were found in this email')).toBeInTheDocument();
    first.unmount();

    vi.spyOn(api, 'get').mockResolvedValueOnce({ ...ATTACHMENTS_TAB, available: false } as any);
    renderTab(<AttachmentsTab />, { path: tabPath('attachments') });
    expect(await screen.findByText('Attachment analysis output is not available yet')).toBeInTheDocument();
  });
});

describe('Content tab', () => {
  it('renders matched social-engineering rules and the bounded excerpt as escaped text', async () => {
    vi.spyOn(api, 'get').mockResolvedValue(CONTENT_TAB as any);
    const { container } = renderTab(<ContentTab />, { path: tabPath('content') });

    expect(await screen.findByText('Content summary')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/content`, expect.anything());
    expect(screen.getByText(/Matches are evidence to review, not proof of malicious intent/)).toBeInTheDocument();
    const excerpt = screen.getByRole('region', { name: 'Normalized text excerpt' });
    expect(excerpt).toHaveTextContent('Please confirm your password immediately to avoid suspension of your account.');
    expect(excerpt).toHaveTextContent('<script>window.__xss=1</script>');
    expect(within(excerpt).getByText(/Plain text only — rendered as escaped text, never as HTML/)).toBeInTheDocument();
    expect(screen.getByText(/Content signals are linguistic indicators only/)).toBeInTheDocument();

    const rules = screen.getByRole('region', { name: 'Matched content rules' });
    expect(within(rules).getByText('Matched content rules (1)')).toBeInTheDocument();
    expect(within(rules).getByRole('heading', { name: 'Credential request language' })).toBeInTheDocument();
    expect(within(rules).getByText('High')).toBeInTheDocument();
    expect(within(rules).getByText('CONTENT_CREDENTIAL_REQUEST · credential harvesting')).toBeInTheDocument();
    expect(within(rules).getByText('confidence 88%')).toBeInTheDocument();
    expect(within(rules).getByText('matched phrase: “confirm your password”')).toBeInTheDocument();
    expect(within(rules).getByText(/Direct request for a password or credential/)).toBeInTheDocument();
    expect(within(rules).getByText(/Verify with the purported sender out-of-band/)).toBeInTheDocument();

    expect(screen.getByText('Content findings (2)')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Message requests credentials directly' })).toBeInTheDocument();
    expect(screen.getByText('Message uses urgency wording')).toBeInTheDocument();

    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelectorAll('a')).toHaveLength(0);
  });

  it('shows honest empty states when no rules or excerpt were stored', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({
      ...CONTENT_TAB,
      normalized_text_excerpt: '',
      matched_rules: [],
      findings: [],
    } as any);
    renderTab(<ContentTab />, { path: tabPath('content') });
    expect(await screen.findByText('No extractable text excerpt was stored for this message.')).toBeInTheDocument();
    expect(screen.getByText('No content rules were triggered')).toBeInTheDocument();
    expect(screen.getByText('No content findings')).toBeInTheDocument();
  });
});

describe('IOCs tab', () => {
  it('lists typed indicators with evidence, copy controls, IOC Explorer links and consent-gated enrichment', async () => {
    vi.spyOn(api, 'get').mockResolvedValue(IOCS_TAB as any);
    const post = vi.spyOn(api, 'post');
    const user = userEvent.setup();
    const writeText = stubClipboard();
    const { container } = renderTab(<IocsTab />, { path: tabPath('iocs') });

    expect(await screen.findByText('Indicator summary')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/iocs`, expect.anything());
    expect(screen.getByText(/No enrichment data is shown unless an analyst has explicitly requested a lookup/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Extracted indicators (2)' })).toBeInTheDocument();
    expect(screen.getByText('URL')).toBeInTheDocument();
    expect(screen.getByText('SHA-256 hash')).toBeInTheDocument();
    expect(screen.getAllByText('Enrichment: not enriched')).toHaveLength(2);
    expect(screen.getAllByText('2× occurrences')).toHaveLength(1);
    expect(screen.getByText('email body')).toBeInTheDocument();
    expect(screen.getByText('attachment')).toBeInTheDocument();
    expect(screen.getAllByText('url analyzer').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('attachment analyzer').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/Detection confidence/)).toHaveLength(2);
    expect(screen.getByText('91%')).toBeInTheDocument();

    const links = screen.getAllByRole('link', { name: /Open in IOC Explorer/ });
    expect(links).toHaveLength(2);
    expect(links[0]).toHaveAttribute('href', '/iocs/ioc-1');
    expect(links[1]).toHaveAttribute('href', '/iocs/ioc-2');
    const indicatorLinks = Array.from(container.querySelectorAll('a')).filter((anchor) => {
      const href = anchor.getAttribute('href') ?? '';
      return href.startsWith('http') || href.includes('xn--pypal') || href.includes(IOC_ATTACHMENT_HASH.indicator_value);
    });
    expect(indicatorLinks).toHaveLength(0);

    const copyButtons = screen.getAllByRole('button', { name: 'Copy indicator value' });
    expect(copyButtons).toHaveLength(2);
    await user.click(copyButtons[1]);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(IOC_ATTACHMENT_HASH.indicator_value));

    const enrichButtons = screen.getAllByRole('button', { name: 'Enrich with threat intel' });
    expect(enrichButtons).toHaveLength(2);
    await user.click(enrichButtons[0]);
    expect(await screen.findByRole('dialog')).toHaveTextContent(/Enrich/);
    expect(post).not.toHaveBeenCalled();
  });

  it('hides enrichment actions from viewers while keeping read-only indicator data visible', async () => {
    vi.spyOn(api, 'get').mockResolvedValue(IOCS_TAB as any);
    renderTab(<IocsTab />, { role: 'viewer', path: tabPath('iocs') });

    expect(await screen.findByText('Extracted indicators (2)')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Enrich with threat intel' })).not.toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'Copy indicator value' })).toHaveLength(2);
  });
});

describe('Timeline tab', () => {
  it('orders events newest first and distinguishes analyst actions from system events', async () => {
    vi.spyOn(api, 'get').mockResolvedValue(TIMELINE_TAB as any);
    renderTab(<TimelineTab />, { path: tabPath('timeline') });

    expect(await screen.findByText('Recorded events')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/timeline?limit=200`, expect.anything());
    expect(screen.getByText('Newest first · 2 audit events recorded for this investigation.')).toBeInTheDocument();
    const list = screen.getByRole('region', { name: 'Investigation timeline' }).querySelector('ol') as HTMLElement;
    const items = Array.from(list.children) as HTMLElement[];
    expect(items).toHaveLength(2);

    expect(items[0]).toHaveTextContent('Analyst note added');
    expect(items[0]).toHaveTextContent('Analyst: analyst');
    expect(items[0]).toHaveTextContent('analyst');
    expect(items[0]).not.toHaveTextContent('System event');
    expect(items[0]).toHaveTextContent('note_added');
    expect(items[0]).toHaveTextContent('Note');

    expect(items[1]).toHaveTextContent('Analysis completed');
    expect(items[1]).toHaveTextContent('System event');
    expect(items[1]).not.toHaveTextContent('Analyst:');
    expect(items[1]).toHaveTextContent('analysis_completed');
    expect(items[1]).toHaveTextContent('Analysis');
    expect(items[0]).toHaveTextContent('"note_id": "note-1"');
    expect(items[0]).toHaveTextContent(/Event details/);
  });

  it('shows an empty state when no audit events were recorded', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ ...TIMELINE_TAB, events: [], total: 0 } as any);
    renderTab(<TimelineTab />, { path: tabPath('timeline') });
    expect(await screen.findByText('No timeline events have been recorded')).toBeInTheDocument();
  });

  it('surfaces API errors with a retry control', async () => {
    vi.spyOn(api, 'get').mockRejectedValue(new ApiError(503, 'unavailable', 'Timeline service unavailable'));
    renderTab(<TimelineTab />, { path: tabPath('timeline') });
    expect(await screen.findByText('Timeline service unavailable')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });
});
