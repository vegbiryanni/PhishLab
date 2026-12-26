/**
 * Shared test fixtures for the Investigation Detail Workspace tests. These
 * values only exist for unit/integration tests; production views read live API
 * responses and never fall back to fixture data.
 */
import type {
  Artifact,
  AttachmentAnalysisItem,
  AttachmentRecord,
  AuthenticationTabResponse,
  AttachmentsTabResponse,
  AuditEntry,
  AuthProtocolView,
  ContentTabResponse,
  DomainsTabResponse,
  EmailTabResponse,
  Finding,
  Indicator,
  InvestigationDetail,
  InvestigationOverview,
  InvestigationSummary,
  Note,
  Report,
  ReportListResponse,
  UrlsTabResponse,
} from '../../types';

export const INVESTIGATION_ID = 'inv-1';
export const LONG_URL =
  'http://xn--pypal-4ve.com/login/verify-account?token=%5BREDACTED%5D&redirect=https%3A%2F%2Fxn--pypal-4ve.com%2Faccount%2Fsecurity%2Fconfirm-identity%3Fsession%3D%5BREDACTED%5D&lang=en-GB&campaign=payroll-invoice-december';

export const ARTIFACT: Artifact = {
  id: 'art-1',
  artifact_hash: 'b'.repeat(64),
  original_filename: 'suspicious-paypal-lure.eml',
  file_size: 4096,
  parser_warnings: [],
  created_at: '2026-12-21T09:16:00Z',
};

export const INVESTIGATION: InvestigationSummary = {
  id: INVESTIGATION_ID,
  investigation_number: 'PHL-2026-000004',
  email_subject: 'Urgent: Your PayPal account has been limited — confirm your password today',
  sender: 'service@xn--pypal-4ve.com',
  recipient: 'finance@example.org',
  sender_domain: 'xn--pypal-4ve.com',
  reply_to: 'helpdesk@evil.test',
  risk_score: 73,
  risk_confidence: 0.72,
  severity: 'high',
  status: 'investigating',
  priority: 'urgent',
  assigned_user: { id: 'user-2', username: 'analyst', role: 'analyst' },
  submitted_by: { id: 'user-3', username: 'viewer1', role: 'viewer' },
  analysis_status: 'completed',
  analysis_error: null,
  tags: ['bec', 'paypal'],
  campaign: {
    id: 'camp-1',
    campaign_number: 'CMP-2026-000001',
    campaign_name: 'PayPal payroll credentials lure',
    status: 'potential',
    severity: 'high',
    confidence: 0.8,
    member_count: 3,
  },
  closure_reason: null,
  created_at: '2026-12-21T09:16:00Z',
  updated_at: '2026-12-21T09:20:00Z',
  resolved_at: null,
};

export const FINDING_URL: Finding = {
  id: 'finding-1',
  investigation_id: INVESTIGATION_ID,
  rule_id: 'URL_BRAND_IMPERSONATION',
  category: 'url',
  title: 'URL host impersonates the PayPal brand',
  description: 'The URL host uses a punycode look-alike of a protected brand domain.',
  evidence: 'Host xn--pypal-4ve.com is a look-alike of paypal.com (similarity 91%).',
  evidence_json: {
    candidate: 'http://xn--pypal-4ve.com/login?token=%5BREDACTED%5D',
    hostname: 'xn--pypal-4ve.com',
    matched_brand: 'PayPal',
  },
  severity: 'critical',
  confidence: 0.95,
  base_weight: 25,
  risk_contribution: 25,
  dedupe_key: null,
  feature_key: 'brand:paypal',
  source_module: 'url_analyzer',
  recommended_action: 'Block the domain at the email gateway and web proxy.',
  risk_note: null,
  created_at: '2026-12-21T09:17:00Z',
};

export const FINDING_ATTACHMENT: Finding = {
  id: 'finding-2',
  investigation_id: INVESTIGATION_ID,
  rule_id: 'ATT_DOUBLE_EXTENSION',
  category: 'attachment',
  title: 'Double file extension hides an executable',
  description: 'The attachment name claims to be a PDF but ends in an executable extension.',
  evidence: 'Filename "invoice.pdf.exe" has apparent extension pdf and final extension exe.',
  evidence_json: {
    filename: 'invoice.pdf.exe',
    apparent_extension: 'pdf',
    final_extension: 'exe',
  },
  severity: 'high',
  confidence: 0.92,
  base_weight: 18,
  risk_contribution: 18,
  dedupe_key: null,
  feature_key: null,
  source_module: 'attachment_analyzer',
  recommended_action: 'Quarantine the message and never open the attachment.',
  risk_note: null,
  created_at: '2026-12-21T09:17:00Z',
};

export const FINDING_AUTH: Finding = {
  id: 'finding-3',
  investigation_id: INVESTIGATION_ID,
  rule_id: 'AUTH_DMARC_HEADER_FAIL',
  category: 'authentication',
  title: 'DMARC header claims a failing result',
  description: 'The Authentication-Results header inside the uploaded message claims DMARC failed.',
  evidence: 'Authentication-Results: dmarc=fail header.from=xn--pypal-4ve.com',
  evidence_json: { matched_phrase: 'dmarc=fail' },
  severity: 'high',
  confidence: 0.9,
  base_weight: 14,
  risk_contribution: 7,
  dedupe_key: null,
  feature_key: null,
  source_module: 'authentication_analyzer',
  recommended_action: 'Treat the sender as unverified; header claims are not independent verification.',
  risk_note: 'Discounted by the unverified header-claim factor.',
  created_at: '2026-12-21T09:17:00Z',
};

export const FINDING_CONTENT: Finding = {
  id: 'finding-4',
  investigation_id: INVESTIGATION_ID,
  rule_id: 'CONTENT_CREDENTIAL_REQUEST',
  category: 'content',
  title: 'Message requests credentials directly',
  description: 'The message text asks the recipient to confirm their password.',
  evidence: 'Please confirm your password immediately to avoid suspension.',
  evidence_json: { matched_phrase: 'confirm your password' },
  severity: 'medium',
  confidence: 0.88,
  base_weight: 8,
  risk_contribution: 6,
  dedupe_key: null,
  feature_key: null,
  source_module: 'content_analyzer',
  recommended_action: 'Verify with the purported sender out-of-band.',
  risk_note: null,
  created_at: '2026-12-21T09:17:00Z',
};

export const FINDING_HEADER: Finding = {
  id: 'finding-5',
  investigation_id: INVESTIGATION_ID,
  rule_id: 'HEADER_REPLY_TO_MISMATCH',
  category: 'header',
  title: 'Reply-To differs from the sender domain',
  description: 'Replies would be routed to a different domain than the visible sender.',
  evidence: 'From xn--pypal-4ve.com but Reply-To helpdesk@evil.test.',
  evidence_json: { hostname: 'evil.test' },
  severity: 'medium',
  confidence: 0.8,
  base_weight: 5,
  risk_contribution: 5,
  dedupe_key: null,
  feature_key: null,
  source_module: 'header_analyzer',
  recommended_action: 'Inspect the Email tab transport headers.',
  risk_note: null,
  created_at: '2026-12-21T09:17:00Z',
};

export const FINDING_LOW: Finding = {
  id: 'finding-6',
  investigation_id: INVESTIGATION_ID,
  rule_id: 'CONTENT_URGENCY_WORDING',
  category: 'content',
  title: 'Message uses urgency wording',
  description: 'Urgency terms were detected in the message text.',
  evidence: 'Urgent: ... today',
  evidence_json: {},
  severity: 'low',
  confidence: 0.6,
  base_weight: 3,
  risk_contribution: 1,
  dedupe_key: null,
  feature_key: null,
  source_module: 'rule_engine',
  recommended_action: 'Review the message in context.',
  risk_note: null,
  created_at: '2026-12-21T09:17:00Z',
};

export const FINDINGS: Finding[] = [
  FINDING_AUTH,
  FINDING_URL,
  FINDING_ATTACHMENT,
  FINDING_CONTENT,
  FINDING_HEADER,
  FINDING_LOW,
];

function authView(overrides: Partial<AuthProtocolView> & Pick<AuthProtocolView, 'protocol' | 'result'>): AuthProtocolView {
  return {
    source: 'Message headers',
    identity: {},
    aligned_with_from: null,
    verification_status: 'unverified_header_claim',
    explanation: 'Parsed from headers inside the uploaded message.',
    evidence: '',
    ...overrides,
  };
}

export const AUTH_SPF = authView({
  protocol: 'spf',
  result: 'pass',
  source: 'Received-SPF header',
  identity: { mail_from: 'bounce@evil.test', helo: 'mail.evil.test' },
  aligned_with_from: true,
  explanation: 'The header claims SPF passed for mail.evil.test, which does not align with the visible From domain.',
  evidence: 'Received-SPF: pass (evil.test designates 203.0.113.10 as permitted sender)',
});

export const AUTH_DKIM = authView({
  protocol: 'dkim',
  result: 'fail',
  source: 'Authentication-Results header',
  identity: { header_d: 'evil.test', header_i: '@evil.test', selector: 's1' },
  aligned_with_from: false,
  explanation: 'The header claims the DKIM signature did not verify.',
  evidence: 'Authentication-Results: dkim=fail header.d=evil.test',
});

export const AUTH_DMARC = authView({
  protocol: 'dmarc',
  result: 'fail',
  source: 'Authentication-Results header',
  identity: { header_from: 'xn--pypal-4ve.com' },
  aligned_with_from: false,
  explanation: 'The header claims DMARC failed for the visible From domain.',
  evidence: 'Authentication-Results: dmarc=fail header.from=xn--pypal-4ve.com',
});

export const OVERVIEW: InvestigationOverview = {
  investigation: INVESTIGATION,
  artifact: ARTIFACT,
  risk: {
    score: 73,
    severity: 'high',
    confidence: 0.72,
    raw_total: 86,
    score_cap: 100,
    cap_applied: false,
    unverified_auth_factor: 0.5,
    confidence_floor: 0.3,
    model_version: '1.0',
    breakdown: [
      {
        ref: 'finding-1',
        rule_id: 'URL_BRAND_IMPERSONATION',
        title: 'URL host impersonates the PayPal brand',
        category: 'url',
        severity: 'critical',
        confidence: 0.95,
        base_weight: 25,
        configured_weight: 25,
        factor: 1,
        contribution: 25,
        note: null,
      },
      {
        ref: 'finding-3',
        rule_id: 'AUTH_DMARC_HEADER_FAIL',
        title: 'DMARC header claims a failing result',
        category: 'authentication',
        severity: 'high',
        confidence: 0.9,
        base_weight: 14,
        configured_weight: 14,
        factor: 0.5,
        contribution: 7,
        note: 'Header-claim finding discounted by the unverified factor.',
      },
    ],
    category_breakdown: [
      { category: 'url', contribution: 25 },
      { category: 'authentication', contribution: 7 },
    ],
    excluded: [],
    notes: [],
  },
  findings: FINDINGS,
  module_summaries: {
    headers: {
      from: 'service@xn--pypal-4ve.com',
      from_display_name: 'PayPal Security',
      from_domain: 'xn--pypal-4ve.com',
      reply_to: 'helpdesk@evil.test',
      return_path: 'bounce@evil.test',
      message_id_domain: 'evil.test',
      hop_count: 3,
      public_ips_observed: ['203.0.113.10'],
      non_public_ips_observed: [],
    },
    authentication: { spf: AUTH_SPF, dkim: AUTH_DKIM, dmarc: AUTH_DMARC },
    urls: { total_urls: 4, suspicious_urls: 2, ip_based_urls: 1, shortener_urls: 0, by_rule: { URL_BRAND_IMPERSONATION: 1 } },
    domains: { total_domains: 3, suspicious_domains: 1, brand_matches: 1, idn_domains: 1 },
    attachments: { total_attachments: 1, flagged_attachments: 1, executables: 0, macros: 0 },
    content: {
      rules_triggered: 1,
      categories: ['credential_harvesting'],
      analyseable_characters: 320,
      evidence_units: 1,
      plain_text_present: true,
      html_text_present: true,
    },
    iocs: {
      association_count: 9,
      unique_indicators: 6,
      by_type: { url: 4, domain: 3, ipv4: 1, sha256: 1, email: 1 },
    },
  },
  campaign: INVESTIGATION.campaign,
  latest_job: {
    id: 'job-1',
    investigation_id: INVESTIGATION_ID,
    status: 'completed',
    stage: 'reporting',
    progress: 100,
    error: null,
    started_at: '2026-12-21T09:16:01Z',
    completed_at: '2026-12-21T09:16:05Z',
    created_at: '2026-12-21T09:16:00Z',
  },
  note_count: 2,
  report_count: 1,
};

export const DETAIL: InvestigationDetail = {
  investigation: INVESTIGATION,
  artifact: ARTIFACT,
  risk: OVERVIEW.risk,
  findings: FINDINGS,
  attachments: [],
  campaign: INVESTIGATION.campaign,
  latest_job: OVERVIEW.latest_job,
};

export const EMAIL_TAB: EmailTabResponse = {
  investigation_id: INVESTIGATION_ID,
  artifact: ARTIFACT,
  available: true,
  metadata: {
    subject: 'Urgent: confirm your account <img src=x onerror="window.__xss=1">',
    from: { name: 'PayPal Security', address: 'service@xn--pypal-4ve.com' },
    from_raw: '"PayPal Security" <service@xn--pypal-4ve.com>',
    to: [{ name: 'Finance Team', address: 'finance@example.org' }],
    cc: [{ name: 'Controller', address: 'controller@example.org' }],
    bcc: [],
    reply_to: [{ address: 'helpdesk@evil.test' }],
    return_path_raw: '<bounce@evil.test>',
    sender: [{ address: 'bounce@evil.test' }],
    date_raw: 'Mon, 21 Dec 2026 09:15:00 +0000',
    date_iso: '2026-12-21T09:15:00Z',
    message_id: '<abc123@evil.test>',
    mime_version: '1.0',
    content_type: 'multipart/mixed; boundary="b"',
    x_mailer: 'EvilMailer 1.0',
    user_agent: 'EvilAgent/2.0',
    list_unsubscribe: '<mailto:unsub@evil.test>',
  },
  headers: [
    { name: 'From', value: '"PayPal Security" <service@xn--pypal-4ve.com>' },
    { name: 'Subject', value: 'Urgent: confirm your account <script>window.__xss=1</script>' },
    { name: 'Received', value: 'from mail.evil.test by mx.example.org; Mon, 21 Dec 2026 09:15:00 +0000' },
  ],
  mime_structure: {
    content_type: 'multipart/mixed',
    children: [
      { content_type: 'text/html', charset: 'utf-8', decoded_size: 2048, disposition: 'inline' },
      {
        content_type: 'application/pdf',
        filename: 'statement.pdf',
        charset: 'binary',
        decoded_size: 87,
        disposition: 'attachment',
      },
    ],
  },
  parser_warnings: ['HTML part contained a malformed tag'],
  raw_size: 4096,
  body: { plain_text_chars: 320, html_text_chars: 2048, html_present: true, link_count: 4 },
  attachments_present: true,
};

export const AUTH_TAB: AuthenticationTabResponse = {
  investigation_id: INVESTIGATION_ID,
  available: true,
  summary: { spf: AUTH_SPF, dkim: AUTH_DKIM, dmarc: AUTH_DMARC },
  dkim_signatures: [
    {
      domain: 'evil.test',
      selector: 's1',
      algorithm: 'rsa-sha256',
      canonicalization: 'relaxed/relaxed',
      signed_headers: 'from:to:subject',
      body_hash: 'c'.repeat(44),
    },
  ],
  raw_claims: {
    spf: ['Received-SPF: pass (evil.test designates 203.0.113.10 as permitted sender)'],
    dkim: ['Authentication-Results: dkim=fail header.d=evil.test'],
    dmarc: ['Authentication-Results: dmarc=fail header.from=xn--pypal-4ve.com'],
  },
  trust_notice:
    'SPF, DKIM and DMARC results shown here were parsed from headers included in the uploaded message. PhishLab did not query DNS or gateway logs; these values can be forged and are discounted in the risk score.',
  verification_limitations: [
    'No DNS TXT lookup was performed to verify SPF, DKIM or DMARC records.',
    'Authentication-Results headers can be forged by the sender.',
  ],
  raw_headers: ['Authentication-Results: dmarc=fail header.from=xn--pypal-4ve.com'],
  findings: [FINDING_AUTH],
};

export const URLS_TAB: UrlsTabResponse = {
  investigation_id: INVESTIGATION_ID,
  available: true,
  note: 'URLs were parsed statically. PhishLab never visits, resolves or fetches any URL. Original URL query values for sensitive parameter names are redacted.',
  summary: { total_urls: 1, suspicious_urls: 1, ip_based_urls: 0, shortener_urls: 0, max_risk_score: 19 },
  urls: [
    {
      original_url: LONG_URL,
      normalized_url: LONG_URL,
      display_url: LONG_URL,
      hostname: 'xn--pypal-4ve.com',
      display_hostname: 'xn--pypal-4ve.com',
      root_domain: 'xn--pypal-4ve.com',
      path: '/login/verify-account',
      query_params: [
        { name: 'token', value: '[REDACTED]', redacted: true },
        { name: 'lang', value: 'en-GB', redacted: false },
      ],
      protocol: 'http:',
      scheme_inferred: true,
      port: null,
      port_explicit: false,
      is_ip_based: false,
      ip_version: null,
      risk_score: 19,
      risk_level: 'high',
      enrichment_status: 'not_enriched',
      brand_matches: [
        {
          matched_brand: 'PayPal',
          candidate_domain: 'xn--pypal-4ve.com',
          similarity: 0.91,
          confidence: 0.9,
          reason: "'pypal' is 1 edit from brand token 'paypal'; possible typosquatting.",
        },
      ],
      anchors: [{ text: 'Confirm your password to restore access', tag: 'a', attribute: 'href' }],
      sources: ['email_body'],
      findings: [
        {
          rule_id: 'URL_BRAND_IMPERSONATION',
          title: 'URL host impersonates the PayPal brand',
          description: 'The URL host uses a punycode look-alike of a protected brand domain.',
          severity: 'critical',
          confidence: 0.95,
          evidence: 'Host xn--pypal-4ve.com is a look-alike of paypal.com.',
          recommended_action: 'Block the domain at the email gateway and web proxy.',
        },
      ],
    },
  ],
};

const BRAND_MATCH = {
  matched_brand: 'PayPal',
  candidate_domain: 'xn--pypal-4ve.com',
  root_domain: 'xn--pypal-4ve.com',
  similarity: 0.91,
  confidence: 0.9,
  reason: "'pypal' is 1 edit from brand token 'paypal'; possible typosquatting.",
};

export const DOMAINS_TAB: DomainsTabResponse = {
  investigation_id: INVESTIGATION_ID,
  available: true,
  summary: {
    total_domains: 3,
    suspicious_domains: 1,
    brand_matches: 1,
    idn_domains: 1,
    punycode_domains: 1,
    multi_investigation_domains: 1,
  },
  suspicious_roots: [{ root_domain: 'xn--pypal-4ve.com' }],
  domains: [
    {
      fqdn: 'login.xn--pypal-4ve.com',
      root_domain: 'xn--pypal-4ve.com',
      sld: 'xn--pypal-4ve',
      tld: 'com',
      subdomain: 'login',
      subdomains: ['login', 'secure'],
      punycode: 'xn--pypal-4ve.com',
      unicode: 'pаypal.com',
      is_idn: true,
      is_punycode: true,
      sources: ['from', 'url', 'reply_to'],
      related_urls: [LONG_URL],
      related_email_addresses: ['service@xn--pypal-4ve.com', 'helpdesk@evil.test'],
      brand_matches: [BRAND_MATCH],
      investigation_count: 2,
      risk_level: 'critical',
      findings: [
        {
          rule_id: 'DOMAIN_BRAND_IMPERSONATION',
          title: 'Domain impersonates the PayPal brand',
          description: 'The registrable domain is a look-alike of paypal.com.',
          severity: 'critical',
          confidence: 0.9,
          evidence: 'xn--pypal-4ve.com is 1 edit from paypal.com.',
        },
      ],
    },
    {
      fqdn: 'evil.test',
      root_domain: 'evil.test',
      sld: 'evil',
      tld: 'test',
      subdomain: '',
      subdomains: [],
      punycode: null,
      unicode: null,
      is_idn: false,
      is_punycode: false,
      sources: ['reply_to', 'return_path'],
      related_urls: [],
      related_email_addresses: ['helpdesk@evil.test', 'bounce@evil.test'],
      brand_matches: [],
      investigation_count: 1,
      risk_level: 'medium',
      findings: [],
    },
  ],
};

const ATTACHMENT_SHA256 = 'd'.repeat(64);
const ATTACHMENT_SHA1 = 'e'.repeat(40);
const ATTACHMENT_MD5 = 'f'.repeat(32);

export const ATTACHMENT_ANALYSIS: AttachmentAnalysisItem = {
  filename: 'invoice.pdf.exe',
  extension: 'exe',
  mime_type: 'application/pdf',
  detected_file_type: 'PE32 executable',
  detected_description: 'PE32 executable (GUI) Intel 80386, for MS Windows',
  signature_hex: '4d5a9000',
  file_size: 24576,
  sha256: ATTACHMENT_SHA256,
  sha1: ATTACHMENT_SHA1,
  md5: ATTACHMENT_MD5,
  risk_level: 'critical',
  risk_score: 89,
  macro_enabled: false,
  encrypted: false,
  double_extension: true,
  analysis_note: 'Inspected statically; the attachment was never executed or detonated.',
  archive_bomb_suspected: false,
  archive_encrypted: false,
  archive_entries: 0,
  entry_names_sample: [],
  inspection_notes: ['Declared MIME is PDF but the magic bytes are MZ (PE executable).'],
  finding_rule_ids: ['ATT_DOUBLE_EXTENSION'],
  findings: [
    {
      rule_id: 'ATT_DOUBLE_EXTENSION',
      title: 'Double file extension hides an executable',
      description: 'The attachment name claims to be a PDF but ends in an executable extension.',
      evidence: 'Filename "invoice.pdf.exe" has apparent extension pdf and final extension exe.',
      severity: 'high',
      confidence: 0.92,
      recommended_action: 'Quarantine the message and never open the attachment.',
    },
  ],
};

export const ATTACHMENT_RECORD: AttachmentRecord = {
  id: 'att-1',
  investigation_id: INVESTIGATION_ID,
  filename: 'invoice.pdf.exe',
  extension: 'exe',
  mime_type: 'application/pdf',
  detected_file_type: 'PE32 executable',
  file_size: 24576,
  sha256: ATTACHMENT_SHA256,
  sha1: ATTACHMENT_SHA1,
  md5: ATTACHMENT_MD5,
  risk_level: 'critical',
  analysis: {},
  created_at: '2026-12-21T09:17:00Z',
};

export const ATTACHMENTS_TAB: AttachmentsTabResponse = {
  investigation_id: INVESTIGATION_ID,
  available: true,
  note: 'Attachments are never executed, detonated or offered for download. PhishLab only inspects stored declarations and file signatures; original files remain outside the web root.',
  summary: { total_attachments: 1, flagged_attachments: 1, executables: 1, macros: 0, max_risk_score: 89 },
  attachments: [ATTACHMENT_ANALYSIS],
  records: [ATTACHMENT_RECORD],
};

export const CONTENT_TAB: ContentTabResponse = {
  investigation_id: INVESTIGATION_ID,
  available: true,
  summary: {
    rules_triggered: 1,
    categories: ['credential_harvesting'],
    plain_text_present: true,
    html_text_present: true,
    analyseable_characters: 320,
    evidence_units: 1,
  },
  analysis_note: 'Content signals are linguistic indicators only; they do not prove malicious intent.',
  normalized_text_excerpt:
    'Dear customer,\n\nPlease confirm your password immediately to avoid suspension of your account. <script>window.__xss=1</script>',
  matched_rules: [
    {
      rule_id: 'CONTENT_CREDENTIAL_REQUEST',
      title: 'Credential request language',
      category: 'credential_harvesting',
      severity: 'high',
      confidence: 0.88,
      evidence: 'Please confirm your password immediately to avoid suspension.',
      matched_phrase: 'confirm your password',
      explanation: 'Direct request for a password or credential, combined with an account-threat phrase.',
      recommended_action: 'Verify with the purported sender out-of-band; never enter credentials from this email.',
    },
  ],
  findings: [FINDING_CONTENT, FINDING_LOW],
};

function makeIndicator(overrides: Partial<Indicator>): Indicator {
  return {
    id: 'ioc-1',
    indicator_type: 'url',
    indicator_value: 'http://xn--pypal-4ve.com/login?token=%5BREDACTED%5D',
    normalized_value: 'http://xn--pypal-4ve.com/login?token=%5BREDACTED%5D',
    first_seen: '2026-12-21T09:15:00Z',
    last_seen: '2026-12-22T10:00:00Z',
    occurrences: 2,
    risk_level: 'high',
    enrichment_status: 'not_enriched',
    created_at: '2026-12-21T09:17:00Z',
    updated_at: '2026-12-22T10:00:00Z',
    ...overrides,
  };
}

export const IOC_URL = makeIndicator({});
export const IOC_ATTACHMENT_HASH = makeIndicator({
  id: 'ioc-2',
  indicator_type: 'sha256',
  indicator_value: ATTACHMENT_SHA256,
  normalized_value: ATTACHMENT_SHA256,
  occurrences: 1,
  risk_level: 'critical',
  enrichment_status: 'not_enriched',
});

export const IOCS_TAB = {
  investigation_id: INVESTIGATION_ID,
  available: true,
  summary: { total_indicators: 2, by_type: { url: 1, sha256: 1 }, total_occurrences: 3 },
  total: 2,
  items: [
    {
      indicator: IOC_URL,
      links: [
        {
          id: 'link-1',
          source: 'email_body',
          detection_module: 'url_analyzer',
          confidence: 0.91,
          occurrences: 1,
          first_seen: '2026-12-21T09:15:00Z',
          last_seen: '2026-12-22T10:00:00Z',
        },
      ],
      sources: ['email_body'],
      detection_modules: ['url_analyzer'],
    },
    {
      indicator: IOC_ATTACHMENT_HASH,
      links: [
        {
          id: 'link-2',
          source: 'attachment',
          detection_module: 'attachment_analyzer',
          confidence: 0.95,
          occurrences: 1,
          first_seen: '2026-12-21T09:15:00Z',
          last_seen: '2026-12-21T09:15:00Z',
        },
      ],
      sources: ['attachment'],
      detection_modules: ['attachment_analyzer'],
    },
  ],
};

export const TIMELINE_EVENTS: AuditEntry[] = [
  {
    id: 'evt-2',
    investigation_id: INVESTIGATION_ID,
    user_id: 'user-2',
    user: { id: 'user-2', username: 'analyst', role: 'analyst' },
    action: 'note_added',
    description: 'Analyst note added',
    details: { note_id: 'note-1' },
    timestamp: '2026-12-21T10:00:00Z',
  },
  {
    id: 'evt-1',
    investigation_id: INVESTIGATION_ID,
    user_id: null,
    user: null,
    action: 'analysis_completed',
    description: 'Analysis completed',
    details: { risk_score: 73 },
    timestamp: '2026-12-21T09:16:05Z',
  },
];

export const TIMELINE_TAB = { investigation_id: INVESTIGATION_ID, events: TIMELINE_EVENTS, total: 2 };

export const NOTE_OTHER: Note = {
  id: 'note-other',
  investigation_id: INVESTIGATION_ID,
  user_id: 'user-2',
  author: { id: 'user-2', username: 'otheranalyst', role: 'analyst' },
  content: 'Checked the sending domain against gateway logs; no legitimate business relationship found.',
  created_at: '2026-12-21T10:00:00Z',
  updated_at: '2026-12-21T10:00:00Z',
};

export const NOTE_MINE: Note = {
  id: 'note-mine',
  investigation_id: INVESTIGATION_ID,
  user_id: 'user-1',
  author: { id: 'user-1', username: 'analyst', role: 'analyst' },
  content: 'Reported the URL to the proxy team for blocking.',
  created_at: '2026-12-21T11:00:00Z',
  updated_at: '2026-12-21T11:05:00Z',
};

export const NOTES_TAB = { investigation_id: INVESTIGATION_ID, items: [NOTE_OTHER, NOTE_MINE], total: 2 };

export const REPORT_PDF: Report = {
  id: 'report-1',
  investigation_id: INVESTIGATION_ID,
  investigation_number: 'PHL-2026-000004',
  investigation_subject: INVESTIGATION.email_subject,
  report_type: 'pdf',
  generated_by: { id: 'user-2', username: 'analyst', role: 'analyst' },
  metadata: { risk_score: 73, confidence: 0.72, findings: 6, format: 'pdf' },
  created_at: '2026-12-21T12:00:00Z',
  download_url: '/api/v1/reports/report-1/download',
};

export const REPORTS_TAB: ReportListResponse = {
  items: [REPORT_PDF],
  total: 1,
  page: 1,
  page_size: 100,
  pages: 1,
  formats: [
    { format: 'pdf', label: 'PDF', media_type: 'application/pdf', extension: 'pdf' },
    { format: 'json', label: 'JSON', media_type: 'application/json', extension: 'json' },
    { format: 'csv', label: 'CSV', media_type: 'text/csv', extension: 'csv' },
    { format: 'stix', label: 'STIX 2.1', media_type: 'application/json', extension: 'json' },
  ],
  type_counts: { pdf: 1 },
  note: 'Reports are generated from stored analysis output only.',
};
