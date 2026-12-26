export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational' | 'unknown';
export type Role = 'admin' | 'analyst' | 'viewer';

export interface User {
  id: string;
  username: string;
  email: string;
  role: Role;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface BriefUser {
  id: string;
  username: string;
  role: Role;
}

export interface Permissions {
  manage_users: boolean;
  manage_settings: boolean;
  view_audit_logs: boolean;
  upload_email: boolean;
  update_investigations: boolean;
  write_notes: boolean;
  run_intelligence_lookup: boolean;
  generate_reports: boolean;
  manage_campaigns: boolean;
  delete_data: boolean;
  [key: string]: boolean;
}

export interface Me extends User {
  csrf_token: string | null;
  permissions: Permissions;
}

export interface CampaignBrief {
  id: string;
  campaign_number: string;
  campaign_name: string;
  status: string;
  severity: Severity;
  confidence: number;
  member_count: number | null;
  correlation_reason?: string;
  link_confidence?: number;
  signals?: Record<string, unknown>;
}

export interface InvestigationSummary {
  id: string;
  investigation_number: string;
  email_subject: string;
  sender: string;
  recipient: string;
  sender_domain: string;
  reply_to: string;
  risk_score: number;
  risk_confidence: number;
  severity: Severity;
  status: string;
  priority: string;
  assigned_user: BriefUser | null;
  submitted_by: BriefUser | null;
  analysis_status: string;
  analysis_error: string | null;
  tags: string[];
  campaign: CampaignBrief | null;
  closure_reason: string | null;
  created_at: string | null;
  updated_at: string | null;
  resolved_at: string | null;
}

export interface Artifact {
  id: string;
  artifact_hash: string;
  original_filename: string;
  file_size: number;
  parser_warnings: string[];
  created_at: string | null;
}

export interface Finding {
  id: string;
  investigation_id: string;
  rule_id: string;
  category: string;
  title: string;
  description: string;
  evidence: string;
  evidence_json: Record<string, any>;
  severity: Severity;
  confidence: number;
  base_weight: number;
  risk_contribution: number;
  dedupe_key: string | null;
  feature_key: string | null;
  source_module: string;
  recommended_action: string;
  risk_note: string | null;
  created_at: string | null;
}

export interface AttachmentAnalysisFinding {
  rule_id: string;
  category?: string;
  title: string;
  description?: string;
  evidence?: string;
  severity?: Severity;
  confidence?: number;
  recommended_action?: string;
  [key: string]: any;
}

export interface AttachmentRecord {
  id: string;
  investigation_id: string;
  filename: string;
  extension: string;
  mime_type: string;
  detected_file_type: string;
  file_size: number;
  sha256: string;
  sha1: string;
  md5: string;
  risk_level: Severity;
  analysis: Record<string, any>;
  created_at: string | null;
}

export interface Job {
  id: string;
  investigation_id: string;
  status: string;
  stage?: string;
  progress?: number;
  error: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string | null;
  investigation_number?: string;
  email_subject?: string;
  investigation_analysis_status?: string;
}

export interface RiskBreakdownItem {
  ref: string;
  rule_id: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: number;
  base_weight: number;
  configured_weight: number;
  factor: number;
  contribution: number;
  note: string | null;
}

export interface RiskCategory {
  category: string;
  contribution: number;
}

export interface RiskResult {
  score?: number;
  severity?: Severity;
  confidence?: number;
  raw_total?: number;
  score_cap?: number;
  cap_applied?: boolean;
  unverified_auth_factor?: number;
  confidence_floor?: number;
  model_version?: string;
  breakdown?: RiskBreakdownItem[];
  category_breakdown?: RiskCategory[];
  excluded?: Array<Record<string, any>>;
  notes?: string[];
}

export interface InvestigationDetail {
  investigation: InvestigationSummary;
  artifact: Artifact | null;
  risk: RiskResult;
  findings: Finding[];
  attachments: AttachmentRecord[];
  campaign: CampaignBrief | null;
  latest_job: Job | null;
}

export interface DashboardStats {
  total_emails_analyzed: number;
  total_investigations: number;
  critical_threats: number;
  high_risk_emails: number;
  suspicious_urls: number;
  suspicious_domains: number;
  flagged_attachments: number;
  open_investigations: number;
  resolved_investigations: number;
  potential_campaigns: number;
  confirmed_campaigns: number;
  total_indicators: number;
  pending_jobs: number;
  failed_jobs: number;
}

export interface DashboardData {
  generated_at: string;
  stats: DashboardStats;
  severity_distribution: Array<{ severity: string; count: number }>;
  status_distribution: Array<{ status: string; count: number }>;
  threat_categories: Array<{ category: string; count: number }>;
  risk_bands: Array<{ band: string; min: number; max: number; count: number }>;
  trends: Array<{ date: string; total: number; high_risk: number; critical: number }>;
  trend_days: number;
  recent_investigations: InvestigationSummary[];
  recent_campaigns: Campaign[];
  top_indicators: Indicator[];
  top_sender_domains: Array<{ domain: string; count: number; avg_risk_score: number }>;
  definitions: Record<string, string>;
}

export interface Indicator {
  id: string;
  indicator_type: string;
  indicator_value: string;
  normalized_value: string;
  first_seen: string | null;
  last_seen: string | null;
  occurrences: number;
  risk_level: Severity;
  enrichment_status: string;
  created_at: string | null;
  updated_at: string | null;
  investigation_ids?: string[];
  member_count?: number;
}

export interface IndicatorLink {
  id: string;
  source: string;
  detection_module: string;
  confidence: number;
  occurrences: number;
  first_seen: string | null;
  last_seen: string | null;
  investigation?: InvestigationSummary;
}

export interface TiResult {
  id: string;
  provider: string;
  status: string;
  verdict: string;
  summary: string;
  data: Record<string, any>;
  error: string | null;
  lookup_timestamp?: string | null;
  expiration_timestamp?: string | null;
  indicator?: Indicator;
}

export interface ProviderStatus {
  provider: string;
  configured: boolean;
  enabled: boolean;
  supported_types: string[];
  cache_ttl_seconds: number;
  requires_api_key: boolean;
  env_var: string | null;
  configuration_reference: string;
  last_health_check: string | null;
  last_health_status: string | null;
  last_health_message: string | null;
  data_leaves_environment: boolean;
}

export interface Campaign {
  id: string;
  campaign_number: string;
  campaign_name: string;
  description: string;
  severity: Severity;
  confidence: number;
  status: string;
  first_seen: string | null;
  last_seen: string | null;
  correlation_summary: Record<string, any>;
  member_count: number;
  created_at: string | null;
  updated_at: string | null;
}

export interface CampaignMember {
  investigation_id: string;
  correlation_reason: string;
  confidence: number;
  signals: Record<string, any>;
  investigation: InvestigationSummary | null;
}

export interface CampaignDetail {
  campaign: Campaign;
  members: CampaignMember[];
  shared_indicators: Indicator[];
  risk_summary: { max_risk_score: number; avg_risk_score: number };
  grouping_notice: string;
}

export interface GraphNode {
  id: string;
  type: 'campaign' | 'investigation' | 'ioc' | string;
  label: string;
  data: Record<string, any>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  data: Record<string, any>;
}

export interface CampaignGraph {
  campaign_id: string;
  campaign_number: string;
  campaign_name: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  legend: Record<string, string>;
  note: string;
}

export interface Report {
  id: string;
  investigation_id: string;
  investigation_number: string | null;
  investigation_subject: string | null;
  report_type: string;
  generated_by: BriefUser | null;
  metadata: Record<string, any>;
  created_at: string | null;
  download_url: string;
}

export interface AuditEntry {
  id: string;
  investigation_id: string | null;
  user_id: string | null;
  user: BriefUser | null;
  action: string;
  description: string;
  details: Record<string, any>;
  timestamp: string | null;
}

export interface SettingsPayload {
  settings: {
    max_upload_mb: number;
    score_cap: number;
    unverified_auth_factor: number;
    correlation_threshold: number;
    auto_enrich: boolean;
    retention_days: number;
    audit_log_retention_days: number;
    risk_weights: Record<string, number>;
    [key: string]: any;
  };
  defaults: Record<string, any>;
  limits: Record<string, { min: number; max: number }>;
  catalog: {
    rules: Array<{
      rule_id: string;
      label: string;
      category: string;
      category_label: string;
      severity: string;
      module: string;
      default_weight: number;
      current_weight: number;
    }>;
    categories: Array<{ category: string; label: string; cap: number; rules: string[] }>;
    severity_bands: Array<{ label: string; min: number; max: number; severity: string }>;
    fixed_parameters: Record<string, any>;
  };
  upload_limit_bytes: number;
  secrets_note: string;
  propagation_note: string;
  message?: string;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface SearchResponse {
  query: string;
  total: number;
  note: string;
  groups: {
    investigations: { items: InvestigationSummary[]; total: number };
    indicators: { items: Indicator[]; total: number };
    campaigns: { items: Campaign[]; total: number };
    notes: {
      items: Array<{
        id: string;
        investigation_id: string;
        investigation_number: string | null;
        email_subject: string | null;
        excerpt: string;
        author: string | null;
        created_at: string | null;
      }>;
      total: number;
    };
    attachments: {
      items: Array<{
        id: string;
        investigation_id: string;
        investigation_number: string | null;
        filename: string;
        sha256: string;
        risk_level: Severity;
        file_size: number;
        detected_file_type: string;
      }>;
      total: number;
    };
    reports: {
      items: Array<{
        id: string;
        investigation_id: string;
        investigation_number: string | null;
        report_type: string;
        created_at: string | null;
        download_url: string;
      }>;
      total: number;
    };
    users: { items: User[]; total: number };
  };
}

/* -------------------------------------------------------------------------- */
/* Resource payloads                                                          */
/* -------------------------------------------------------------------------- */

export interface Note {
  id: string;
  investigation_id: string;
  user_id: string;
  author: BriefUser | null;
  content: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface InvestigationOverview {
  investigation: InvestigationSummary;
  artifact: Artifact | null;
  risk: RiskResult;
  findings: Finding[];
  module_summaries: Record<string, any>;
  campaign: CampaignBrief | null;
  latest_job: Job | null;
  note_count: number;
  report_count: number;
}

export interface EmailIdentity {
  name?: string;
  address?: string;
  [key: string]: any;
}

export interface EmailMetadata {
  subject?: string;
  from?: EmailIdentity | null;
  from_raw?: string;
  to?: EmailIdentity[];
  cc?: EmailIdentity[];
  bcc?: EmailIdentity[];
  reply_to?: EmailIdentity[];
  return_path?: string;
  return_path_raw?: string;
  sender?: EmailIdentity[];
  date_raw?: string;
  date_iso?: string | null;
  message_id?: string;
  mime_version?: string;
  content_type?: string;
  list_unsubscribe?: string | null;
  [key: string]: any;
}

export interface EmailBodySummary {
  plain_text_chars?: number;
  html_text_chars?: number;
  html_present?: boolean;
  link_count?: number;
  [key: string]: any;
}

export interface EmailTabResponse {
  investigation_id: string;
  artifact: Artifact | null;
  available: boolean;
  metadata?: EmailMetadata;
  headers?: Array<Record<string, any>>;
  mime_structure?: Record<string, any> | null;
  parser_warnings?: string[];
  raw_size?: number;
  body?: EmailBodySummary;
  attachments_present?: any;
}

export interface AuthProtocolView {
  protocol: string;
  result: string;
  source: string;
  identity: Record<string, any>;
  aligned_with_from: boolean | null;
  verification_status: string;
  explanation: string;
  evidence: string;
}

export interface AuthenticationTabResponse {
  investigation_id: string;
  available: boolean;
  summary?: {
    spf?: AuthProtocolView;
    dkim?: AuthProtocolView;
    dmarc?: AuthProtocolView;
    [key: string]: any;
  };
  dkim_signatures?: Array<Record<string, any>>;
  raw_claims?: Record<string, string[]>;
  trust_notice?: string;
  verification_limitations?: string[];
  raw_headers?: string[];
  findings: Finding[];
}

export interface UrlItem {
  original_url: string;
  normalized_url: string;
  display_url: string;
  hostname: string;
  display_hostname: string;
  root_domain: string;
  path: string;
  query_params: Array<Record<string, any>> | Record<string, any>;
  protocol: string;
  scheme_inferred: boolean;
  port: number | null;
  port_explicit: boolean;
  is_ip_based: boolean;
  ip_version: number | null;
  risk_score: number;
  risk_level: Severity;
  enrichment_status: string;
  brand_matches: Array<Record<string, any>>;
  anchors: Array<Record<string, any>> | string[];
  sources: string[];
  findings: Array<Record<string, any>>;
  [key: string]: any;
}

export interface UrlsTabResponse {
  investigation_id: string;
  available: boolean;
  summary: Record<string, any>;
  urls: UrlItem[];
  note: string;
}

export interface DomainItem {
  fqdn: string;
  root_domain: string;
  sld: string;
  tld: string;
  subdomain: string;
  subdomains: string[];
  punycode: string | null;
  unicode: string | null;
  is_idn: boolean;
  is_punycode: boolean;
  sources: string[];
  related_urls: string[];
  related_email_addresses: string[];
  brand_matches: Array<Record<string, any>>;
  investigation_count: number;
  findings: Array<Record<string, any>>;
  risk_level: Severity;
  [key: string]: any;
}

export interface DomainsTabResponse {
  investigation_id: string;
  available: boolean;
  summary: Record<string, any>;
  domains: DomainItem[];
  suspicious_roots: Array<Record<string, any> | string>;
}

export interface AttachmentAnalysisItem {
  filename: string;
  extension: string;
  mime_type: string;
  detected_file_type: string;
  detected_description?: string;
  signature_hex?: string;
  file_size: number;
  sha256: string;
  sha1: string;
  md5: string;
  risk_level: Severity;
  risk_score?: number;
  macro_enabled?: boolean;
  encrypted?: boolean;
  double_extension?: boolean;
  findings?: AttachmentAnalysisFinding[];
  [key: string]: any;
}

export interface AttachmentsTabResponse {
  investigation_id: string;
  available: boolean;
  summary: Record<string, any>;
  attachments: AttachmentAnalysisItem[];
  records: AttachmentRecord[];
  note: string;
}

export interface MatchedContentRule {
  rule_id: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: number;
  evidence: string;
  matched_phrase?: string;
  explanation?: string;
  [key: string]: any;
}

export interface ContentTabResponse {
  investigation_id: string;
  available: boolean;
  summary?: Record<string, any>;
  matched_rules?: MatchedContentRule[];
  normalized_text_excerpt?: string;
  analysis_note?: string;
  findings: Finding[];
}

export interface IndicatorLinkDetail {
  id: string;
  source: string;
  detection_module: string;
  confidence: number;
  occurrences: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface LinkedIndicatorItem {
  indicator: Indicator;
  links: IndicatorLinkDetail[];
  sources: string[];
  detection_modules: string[];
}

export interface IocsTabResponse {
  investigation_id: string;
  available: boolean;
  summary: Record<string, any>;
  items: LinkedIndicatorItem[];
  total: number;
}

export interface IndicatorLinkedInvestigation extends IndicatorLinkDetail {
  investigation: InvestigationSummary;
}

export interface IndicatorDetailResponse {
  indicator: Indicator;
  investigations: IndicatorLinkedInvestigation[];
  intelligence_results: TiResult[];
  providers: { supporting: string[]; configured: string[]; can_enrich: boolean };
  lookup_eligible: boolean;
}

export interface EnrichmentProviderResult {
  provider: string;
  status: string;
  verdict: string;
  summary: string;
  cached?: boolean;
  error?: string | null;
  [key: string]: any;
}

export interface EnrichmentResult {
  verdict: string;
  enrichment_status: string;
  results: EnrichmentProviderResult[];
  indicator?: Indicator;
  message?: string;
  [key: string]: any;
}

export interface IndicatorTypesResponse {
  types: Array<{
    indicator_type: string;
    supporting_providers: string[];
    configured_providers: string[];
    can_enrich: boolean;
  }>;
}

export interface IndicatorListResponse extends Paginated<Indicator> {
  facets: {
    types: Array<{ value: string; count: number }>;
    risk_levels: Array<{ value: string; count: number }>;
    enrichment_statuses: Array<{ value: string; count: number }>;
  };
  note: string;
}

export interface ProvidersResponse {
  providers: ProviderStatus[];
  note: string;
  enrichment_policy: {
    requires_explicit_consent: boolean;
    automatic_enrichment_setting: string;
    url_query_secrets_note: string;
  };
}

export interface HealthCheckResponse {
  provider: string;
  status: string;
  message: string;
  checked_at: string;
}

export interface IntelligenceResultsResponse {
  items: TiResult[];
  total: number;
  note: string;
}

export interface CampaignDetailResponse {
  campaign: Campaign;
  members: Array<
    CampaignMember & { campaign_id?: string; investigation?: InvestigationSummary | null }
  >;
  shared_indicators: Array<Indicator & Record<string, any>>;
  risk_summary: { max_risk_score: number; avg_risk_score: number };
  grouping_notice: string;
}

export interface CampaignListResponse extends Paginated<Campaign> {
  status_counts: Record<string, number>;
  note: string;
  threshold: number;
}

export interface CampaignGraphResponse {
  campaign_id: string;
  campaign_number: string;
  campaign_name: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  legend: Record<string, string>;
  note: string;
}

export interface ReportListResponse extends Paginated<Report> {
  formats: Array<{ format: string; label: string; media_type: string; extension: string }>;
  type_counts: Record<string, number>;
  note?: string;
  [key: string]: any;
}

export interface AuditListResponse extends Paginated<AuditEntry> {
  actions: Array<{ action: string; count: number }>;
  note: string;
}

export interface UsersListResponse {
  users: User[];
  total: number;
}

export interface RetentionPreview {
  generated_at: string;
  retention_days: number;
  audit_log_retention_days: number;
  investigation_cutoff: string;
  audit_cutoff: string;
  investigations_to_delete: number;
  investigations_skipped_active_analysis: number;
  reports_to_delete: number;
  artifacts_to_delete: number;
  audit_entries_to_delete: number;
  orphan_indicators_to_prune: number;
  stale_jobs_to_delete: number;
  note: string;
  [key: string]: any;
}

export interface SystemInfo {
  app: { name: string; version: string; environment: string; api_prefix: string };
  capabilities: Record<string, any>;
  providers: { configured: string[]; not_configured: string[]; note: string };
  counts: Record<string, number>;
  analysis_guarantees: Record<string, boolean>;
}

export interface CompareResponse {
  left: InvestigationSummary;
  right: InvestigationSummary;
  similarity: {
    score: number;
    threshold: number;
    qualifies_for_campaign: boolean;
    shared_categories: string[];
    signals: Array<{ type: string; [key: string]: any }>;
    reason: string;
    signal_labels: string[];
  };
  shared: Record<string, string[]>;
  only_left: Record<string, string[]>;
  only_right: Record<string, string[]>;
  findings: {
    shared_rules: string[];
    only_left_rules: string[];
    only_right_rules: string[];
  };
  risk_delta: number;
  grouped_together: boolean;
  methodology: string;
}

export interface AnalysisUploadResponse {
  investigation: InvestigationSummary;
  job: Job | null;
  artifact_sha256: string;
  analysis_ran_synchronously: boolean;
  message: string;
}

export interface AnalysisStatusResponse {
  investigation_id: string;
  analysis_status: string;
  analysis_error: string | null;
  risk_score: number;
  severity: Severity;
  job: Job | null;
  synchronous_mode: boolean;
}

export interface JobsResponse {
  items: Job[];
  total: number;
}

export interface SearchGroups {
  investigations: { items: InvestigationSummary[]; total: number };
  indicators: { items: Indicator[]; total: number };
  campaigns: { items: Campaign[]; total: number };
  notes: {
    items: Array<{
      id: string;
      investigation_id: string;
      investigation_number: string | null;
      email_subject: string | null;
      excerpt: string;
      author: string | null;
      created_at: string | null;
    }>;
    total: number;
  };
  attachments: {
    items: Array<{
      id: string;
      investigation_id: string;
      investigation_number: string | null;
      filename: string;
      sha256: string;
      risk_level: Severity;
      file_size: number;
      detected_file_type: string;
    }>;
    total: number;
  };
  reports: {
    items: Array<{
      id: string;
      investigation_id: string;
      investigation_number: string | null;
      report_type: string;
      created_at: string | null;
      download_url: string;
    }>;
    total: number;
  };
  users: { items: User[]; total: number };
}


