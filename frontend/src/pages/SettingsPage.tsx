import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Calculator,
  Database,
  Lock,
  RefreshCw,
  RotateCcw,
  Save,
  Server,
  Settings,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import { formatDate, formatPercent, humanize, titleCase } from '../lib/format';
import type { RetentionPreview, SettingsPayload, SystemInfo } from '../types';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Modal,
  ConfirmDialog,
  ErrorAlert,
  Input,
  Label,
  LoadingState,
  Notice,
  PageHeader,
  Select,
  Switch,
} from '../components/ui';

interface RetainCleanupResult {
  ran_at: string;
  investigations_deleted: number;
  reports_deleted: number;
  campaigns_removed: number;
  audit_entries_deleted: number;
  stale_jobs_deleted: number;
  indicators_pruned: number;
  retention_days: number;
  audit_log_retention_days: number;
  message: string;
}

interface FormState {
  max_upload_mb: string;
  score_cap: string;
  unverified_auth_factor: string;
  correlation_threshold: string;
  auto_enrich: boolean;
  retention_days: string;
  audit_log_retention_days: string;
  weights: Record<string, string>;
}

const NUMERIC_FIELDS = [
  'max_upload_mb',
  'score_cap',
  'unverified_auth_factor',
  'correlation_threshold',
  'retention_days',
  'audit_log_retention_days',
] as const;

type NumericField = (typeof NUMERIC_FIELDS)[number];

const FIELD_META: Record<
  NumericField,
  { label: string; hint: string; step?: string; unit?: string }
> = {
  max_upload_mb: {
    label: 'Maximum upload size (MB)',
    hint: 'Largest .eml file accepted by the upload endpoint and shown on the Email Analysis page.',
    unit: 'MB',
  },
  score_cap: {
    label: 'Risk score cap',
    hint: 'Upper bound applied to the final explainable risk score (proportional scaling when raw totals exceed it).',
  },
  unverified_auth_factor: {
    label: 'Unverified authentication factor',
    hint: 'Multiplier applied to SPF/DKIM/DMARC findings that come from untrusted header claims only. 0.5 means header claims carry half weight.',
    step: '0.05',
  },
  correlation_threshold: {
    label: 'Campaign correlation threshold',
    hint: 'Minimum weighted similarity (0.3–1.0) before two investigations are considered correlated. Higher values require stronger overlap.',
    step: '0.05',
  },
  retention_days: {
    label: 'Investigation retention (days)',
    hint: 'Investigations older than this are eligible for retention cleanup unless analysis is still active.',
    unit: 'days',
  },
  audit_log_retention_days: {
    label: 'Audit log retention (days)',
    hint: 'Audit entries older than this are pruned by retention cleanup.',
    unit: 'days',
  },
};

function formFromPayload(payload: SettingsPayload): FormState {
  const s = payload.settings;
  const weights: Record<string, string> = {};
  for (const rule of payload.catalog.rules) {
    weights[rule.rule_id] = String(rule.current_weight);
  }
  return {
    max_upload_mb: String(s.max_upload_mb),
    score_cap: String(s.score_cap),
    unverified_auth_factor: String(s.unverified_auth_factor),
    correlation_threshold: String(s.correlation_threshold),
    auto_enrich: Boolean(s.auto_enrich),
    retention_days: String(s.retention_days),
    audit_log_retention_days: String(s.audit_log_retention_days),
    weights,
  };
}

export function SettingsPage() {
  const queryClient = useQueryClient();
  const [form, setForm] = useState<FormState | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [recalcResult, setRecalcResult] = useState<{ updated: number; changed: number; message: string } | null>(null);
  const [reprocessResult, setReprocessResult] = useState<{ pending: number; message: string } | null>(null);
  const [cleanupResult, setCleanupResult] = useState<RetainCleanupResult | null>(null);
  const [resetOpen, setResetOpen] = useState(false);
  const [recalcOpen, setRecalcOpen] = useState(false);
  const [cleanupOpen, setCleanupOpen] = useState(false);
  const [section, setSection] = useState('Configuration');
  const [review, setReview] = useState(false);
  const [ruleSearch, setRuleSearch] = useState('');
  const [baseline, setBaseline] = useState<SettingsPayload>();
  const [weightCategory, setWeightCategory] = useState('');

  const settingsQuery = useQuery({
    queryKey: ['settings'],
    queryFn: ({ signal }) => api.get<SettingsPayload>('/settings', signal),
  });
  const systemQuery = useQuery({
    queryKey: ['system-info'],
    queryFn: ({ signal }) => api.get<SystemInfo>('/system/info', signal),
  });
  const retentionQuery = useQuery({
    queryKey: ['system-retention'],
    queryFn: ({ signal }) => api.get<RetentionPreview>('/system/retention', signal),
  });

  const payload = settingsQuery.data;

  useEffect(() => {
    if (settingsQuery.data && !baseline) setForm(formFromPayload(settingsQuery.data));
  }, [settingsQuery.data, baseline]);

  useEffect(() => {
    if (message) {
      const timer = window.setTimeout(() => setMessage(null), 9000);
      return () => window.clearTimeout(timer);
    }
    return undefined;
  }, [message]);

  const saveMutation = useMutation({
    mutationFn: (updates: Record<string, unknown>) => api.put<SettingsPayload>('/settings', updates),
    onSuccess: (data) => {
      setBaseline(undefined);
      setReview(false);
      void queryClient.invalidateQueries({queryKey: ['system-retention']});
      void queryClient.invalidateQueries({queryKey: ['audit-logs']});
      queryClient.setQueryData(['settings'], data);
      setMessage(data.message ?? 'Settings updated.');
      void queryClient.invalidateQueries({ queryKey: ['system-info'] });
    },
  });

  const resetMutation = useMutation({
    mutationFn: () => api.post<SettingsPayload>('/settings/reset'),
    onSuccess: (data) => {
      setBaseline(undefined);
      setReview(false);
      void queryClient.invalidateQueries({queryKey: ['system-retention']});
      void queryClient.invalidateQueries({queryKey: ['audit-logs']});
      queryClient.setQueryData(['settings'], data);
      setResetOpen(false);
      setMessage(data.message ?? 'Runtime settings reset to defaults.');
      void queryClient.invalidateQueries({ queryKey: ['system-info'] });
    },
  });

  const recalcMutation = useMutation({
    mutationFn: () =>
      api.post<{ investigations_updated: number; scores_changed: number; message: string }>('/settings/recalculate-risk'),
    onSuccess: (data) => {
      setRecalcOpen(false);
      setRecalcResult({
        updated: data.investigations_updated,
        changed: data.scores_changed,
        message: data.message,
      });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: ['investigation-overview'] });
      void queryClient.invalidateQueries({ queryKey: ['campaigns'] });
    },
  });

  const cleanupMutation = useMutation({
    mutationFn: () => api.post<RetainCleanupResult>('/system/retention/cleanup'),
    onSuccess: (data) => {
      setCleanupOpen(false);
      setCleanupResult(data);
      void queryClient.invalidateQueries({ queryKey: ['system-retention'] });
      void queryClient.invalidateQueries({ queryKey: ['system-info'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: ['campaigns'] });
      void queryClient.invalidateQueries({ queryKey: ['reports'] });
      void queryClient.invalidateQueries({ queryKey: ['indicators'] });
      void queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });

  const reprocessMutation = useMutation({
    mutationFn: () => api.post<{ pending: number; message: string }>('/system/reprocess-pending'),
    onSuccess: (data) => {
      setReprocessResult({ pending: data.pending ?? 0, message: data.message });
      void queryClient.invalidateQueries({ queryKey: ['system-info'] });
      void queryClient.invalidateQueries({ queryKey: ['analysis-jobs'] });
    },
  });

  const errors = useMemo(() => {
    const next: Partial<Record<NumericField, string>> = {};
    if (!form || !payload) return next;
    for (const field of NUMERIC_FIELDS) {
      const raw = form[field].trim();
      const value = Number(raw);
      const limit = payload.limits[field];
      if (raw === '' || Number.isNaN(value)) {
        next[field] = 'Enter a number.';
        continue;
      }
      if (limit && (value < limit.min || value > limit.max)) {
        next[field] = `Must be between ${limit.min} and ${limit.max}.`;
        continue;
      }
      if (field !== 'unverified_auth_factor' && field !== 'correlation_threshold' && !Number.isInteger(value)) {
        next[field] = 'Must be a whole number.';
      }
    }
    for (const rule of payload.catalog.rules) {
      const raw = form.weights[rule.rule_id] ?? '';
      const value = Number(raw);
      if (raw.trim() === '' || !Number.isInteger(value) || value < 0 || value > 100) {
        next[`weight:${rule.rule_id}` as NumericField] = 'Weight must be a whole number between 0 and 100.';
      }
    }
    return next;
  }, [form, payload]);

  if (settingsQuery.isLoading || !form || !payload) {
    if (settingsQuery.isError) {
      return (
        <div>
          <PageHeader title="Settings" description="Runtime analysis, scoring and retention configuration." />
          <ErrorAlert message={errorMessage(settingsQuery.error)} onRetry={() => void settingsQuery.refetch()} />
        </div>
      );
    }
    return <LoadingState label="Loading settings…" />;
  }

  const original = payload.settings;
  const originalWeights = new Map(payload.catalog.rules.map((rule) => [rule.rule_id, rule.current_weight]));
  const hasErrors = Object.keys(errors).length > 0;

  const changedFields: Record<string, unknown> = {};
  for (const field of NUMERIC_FIELDS) {
    const originalValue = Number(original[field]);
    if (Number(form[field]) !== originalValue) changedFields[field] = Number(form[field]);
  }
  if (form.auto_enrich !== Boolean(original.auto_enrich)) changedFields.auto_enrich = form.auto_enrich;
  const weightChanges: Record<string, number> = {};
  let weightsDirty = false;
  for (const rule of payload.catalog.rules) {
    const value = Number(form.weights[rule.rule_id]);
    if (value !== originalWeights.get(rule.rule_id)) {
      weightChanges[rule.rule_id] = value;
      weightsDirty = true;
    }
  }
  const dirty = Object.keys(changedFields).length > 0 || weightsDirty;

  function updateNumeric(field: NumericField, value: string) {
    setBaseline(baseline ?? payload);
    setForm((current) => (current ? { ...current, [field]: value } : current));
  }

  function updateWeight(ruleId: string, value: string) {
    setBaseline(baseline ?? payload);
    setForm((current) => (current ? { ...current, weights: { ...current.weights, [ruleId]: value } } : current));
  }

  function restoreDefaultWeights() {
    if (!form || !payload) return;
    setBaseline(baseline ?? payload);
    const next: Record<string, string> = {};
    for (const rule of payload.catalog.rules) {
      next[rule.rule_id] = String(rule.default_weight);
    }
    setForm({ ...form, weights: next });
  }

  function discardChanges() {
    if (!payload) return;
    setBaseline(undefined);
    setForm(formFromPayload(payload));
  }

  function save() {
    if (hasErrors || !dirty || stale) return;
    const updates: Record<string, unknown> = { ...changedFields };
    if (weightsDirty) {
      updates.risk_weights = Object.fromEntries(
        payload!.catalog.rules.map((rule) => [rule.rule_id, Number(form!.weights[rule.rule_id])]),
      );
    }
    saveMutation.mutate(updates);
  }

  const categories = payload.catalog.categories;
  const stale = Boolean(baseline && baseline !== payload);
  const visibleRules = payload.catalog.rules.filter(rule =>
    (!weightCategory || rule.category === weightCategory) &&
    `${rule.label} ${rule.rule_id}`.toLowerCase().includes(ruleSearch.trim().toLowerCase()));
  const differences = [
    ...Object.entries(changedFields).map(([field, value]) => ({
      label: field === 'auto_enrich' ? 'Automatic enrichment' : FIELD_META[field as NumericField].label,
      before: original[field], after: value,
    })),
    ...Object.entries(weightChanges).map(([id, value]) => ({
      label: id, before: originalWeights.get(id), after: value,
    })),
  ];
  const changedWeightCount = Object.keys(weightChanges).length;

  return (
    <div>
      <PageHeader
        eyebrow="Administration"
        title="Settings & system"
        description="Configure analysis and retention, review system health and run maintenance."
        actions={
          <Button
            variant="outline"
            onClick={() => {
              void settingsQuery.refetch();
              void systemQuery.refetch();
              void retentionQuery.refetch();
            }}
            loading={settingsQuery.isFetching && !settingsQuery.isLoading}
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
          </Button>
        }
      />

      <div className="space-y-4">
        <nav aria-label="Settings sections" className="flex flex-wrap gap-2 border-b border-line pb-3">
          {['Configuration', 'Risk weights', 'Maintenance', 'System status'].map(name => (
            <Button key={name} variant={section === name ? 'secondary' : 'ghost'}
              aria-pressed={section === name} onClick={() => setSection(name)}>{name}</Button>
          ))}
        </nav>
        {stale && <Notice tone="amber">The saved configuration changed. Discard your draft and review the latest values.</Notice>}
        {(dirty || stale) && section !== 'Configuration' && section !== 'Risk weights' &&
          <Button variant="outline" onClick={() => setSection('Configuration')}>Return to unsaved settings</Button>}
        {message ? <Notice tone="sky">{message}</Notice> : null}
        {saveMutation.isError ? <ErrorAlert title="Could not save settings" message={errorMessage(saveMutation.error)} /> : null}
        {resetMutation.isError ? <ErrorAlert title="Could not reset settings" message={errorMessage(resetMutation.error)} /> : null}

        {(section === 'Configuration' || section === 'Risk weights') && <Card>
          <CardHeader className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Settings className="h-4 w-4 text-fg-muted" /> {section === 'Configuration' ? 'Runtime settings' : 'Scoring rules'}
              </CardTitle>
              <p className="mt-0.5 max-w-2xl text-xs leading-relaxed text-fg-muted">{payload.propagation_note}</p>
            </div>
            <Badge tone={dirty ? 'amber' : 'slate'}>{dirty ? 'Unsaved changes' : 'Saved'}</Badge>
          </CardHeader>
          <CardContent className="space-y-5">
            {section === 'Configuration' ? <>
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {NUMERIC_FIELDS.map((field) => {
                const meta = FIELD_META[field];
                const limit = payload.limits[field];
                const error = errors[field];
                return (
                  <div key={field}>
                    <Label htmlFor={`setting-${field}`}>
                      {meta.label}
                      {meta.unit ? <span className="ml-1 font-normal normal-case text-fg-muted">({meta.unit})</span> : null}
                    </Label>
                    <Input
                      id={`setting-${field}`}
                      type="number"
                      inputMode="decimal"
                      step={meta.step ?? '1'}
                      min={limit?.min}
                      max={limit?.max}
                      value={form[field]}
                      onChange={(event) => updateNumeric(field, event.target.value)}
                      disabled={saveMutation.isPending}
                      aria-invalid={Boolean(error)}
                    />
                    {error ? (
                      <p className="mt-1 text-[11px] text-critical">{error}</p>
                    ) : (
                      <p className="mt-1 text-[11px] leading-relaxed text-fg-muted">
                        {meta.hint}
                        {limit ? ` Allowed range: ${limit.min}–${limit.max}. Default: ${String(payload.defaults[field])}.` : ''}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-line bg-inset p-3.5">
              <div className="max-w-2xl">
                <p className="text-xs font-semibold text-fg">Automatic threat-intelligence enrichment</p>
                <p className="mt-0.5 text-[11px] leading-relaxed text-fg-muted">
                  When enabled, newly extracted eligible indicators are sent to configured external providers after analysis without a
                  per-lookup prompt. Manual lookups always require explicit analyst consent regardless of this setting. Leave off when
                  indicator values must not leave your environment.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <Switch
                  id="setting-auto-enrich"
                  checked={form.auto_enrich}
                  onCheckedChange={checked => { setBaseline(baseline ?? payload); setForm({ ...form, auto_enrich: checked }); }}
                  disabled={saveMutation.isPending}
                  aria-label="Automatic enrichment"
                />
                <span className="text-xs font-medium text-fg-secondary">{form.auto_enrich ? 'Enabled' : 'Disabled'}</span>
              </div>
            </div>
            </> : (
            <div className="rounded-lg border border-line">
              <div className="flex flex-wrap items-end justify-between gap-3 border-b border-line px-4 py-3">
                <div>
                  <p className="text-xs font-semibold text-fg">Risk rule weights</p>
                  <p className="mt-0.5 max-w-2xl text-[11px] leading-relaxed text-fg-muted">
                    Each rule contributes its configured weight multiplied by finding confidence, subject to category caps and deduplication.
                    {changedWeightCount ? ` ${changedWeightCount} weight${changedWeightCount === 1 ? '' : 's'} changed.` : ''}
                  </p>
                </div>
                <div className="flex flex-wrap items-end gap-2">
                  <div>
                    <Label htmlFor="rule-search">Find a rule</Label>
                    <Input id="rule-search" type="search" value={ruleSearch} onChange={e => setRuleSearch(e.target.value)} />
                  </div>
                  <div>
                    <Label htmlFor="weight-category">Category</Label>
                    <Select
                      id="weight-category"
                      value={weightCategory}
                      onChange={(event) => setWeightCategory(event.target.value)}
                      className="h-9 w-52 py-1.5"
                    >
                      <option value="">All categories</option>
                      {categories.map((category) => (
                        <option key={category.category} value={category.category}>
                          {category.label} (cap {category.cap})
                        </option>
                      ))}
                    </Select>
                  </div>
                  <Button variant="outline" size="sm" onClick={restoreDefaultWeights} disabled={saveMutation.isPending}>
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Restore defaults
                  </Button>
                </div>
              </div>
              <div className="table-wrap max-h-[30rem] overflow-y-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Rule</th>
                      <th>Category</th>
                      <th>Severity</th>
                      <th>Default</th>
                      <th>Weight (0–100)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {!visibleRules.length && <tr><td colSpan={5}>No matching rules</td></tr>}
                    {visibleRules.map((rule) => {
                      const error = errors[`weight:${rule.rule_id}` as NumericField];
                      const changed = Number(form.weights[rule.rule_id]) !== originalWeights.get(rule.rule_id);
                      return (
                        <tr key={rule.rule_id}>
                          <td className="max-w-[22rem]">
                            <p className="text-xs font-semibold text-fg">{rule.label}</p>
                            <p className="mt-0.5 font-mono text-[10px] text-fg-muted">{rule.rule_id}</p>
                          </td>
                          <td>
                            <Badge tone="slate">{rule.category_label}</Badge>
                          </td>
                          <td className="whitespace-nowrap text-[11px] text-fg-secondary">{titleCase(rule.severity)}</td>
                          <td className="text-xs tabular-nums text-fg-muted">{rule.default_weight}</td>
                          <td>
                            <Input
                              type="number"
                              min={0}
                              max={100}
                              step={1}
                              value={form.weights[rule.rule_id] ?? ''}
                              onChange={(event) => updateWeight(rule.rule_id, event.target.value)}
                              disabled={saveMutation.isPending}
                              aria-label={`${rule.label} weight`}
                              className={`h-8 w-24 py-1 text-xs ${changed ? 'border-medium bg-inset' : ''}`}
                            />
                            {error ? <p className="mt-1 text-[10px] text-critical">{error}</p> : null}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="border-t border-line px-4 py-2.5 text-[11px] text-fg-muted">
                Category caps and the dedupe policy are fixed: {payload.catalog.fixed_parameters.category_caps_note}{' '}
                {payload.catalog.fixed_parameters.dedupe_note}
              </div>
            </div>)}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-[11px] text-fg-muted">{payload.secrets_note}</p>
              <div className="flex flex-wrap gap-2">
                <Button variant="outline" onClick={discardChanges} disabled={(!dirty && !stale && !hasErrors) || saveMutation.isPending}>
                  Discard changes
                </Button>
                <Button onClick={() => { saveMutation.reset(); setReview(true); }} disabled={!dirty || hasErrors || stale}>
                  <Save className="h-4 w-4" aria-hidden="true" /> Review changes
                </Button>
              </div>
            </div>
            {hasErrors ? (
              <Notice tone="rose">
                Check {Object.keys(errors).some(key => key.startsWith('weight:')) ? 'risk weights' : 'configuration'} before saving.
              </Notice>
            ) : null}
          </CardContent>
        </Card>}
        {section === 'Maintenance' && <fieldset disabled={dirty || stale || hasErrors || resetMutation.isPending}
          className="grid min-w-0 gap-4 xl:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Calculator className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Maintenance actions
              </CardTitle>
              <p className="mt-0.5 text-xs leading-relaxed text-fg-muted">
                Apply scoring changes to stored findings or restore the default runtime configuration. Both actions are written to the audit trail.
              </p>
            </CardHeader>
            <CardContent className="space-y-3">
              {recalcResult ? (
                <Notice tone="sky">
                  <strong>Risk recalculation:</strong> {recalcResult.message}{' '}
                  <span className="font-medium">
                    {recalcResult.updated} investigation{recalcResult.updated === 1 ? '' : 's'} updated, {recalcResult.changed} score
                    {recalcResult.changed === 1 ? '' : 's'} changed.
                  </span>
                </Notice>
              ) : null}
              {reprocessResult ? (
                <Notice tone={reprocessResult.pending ? 'sky' : 'slate'}>
                  {reprocessResult.message}
                  {reprocessResult.pending ? ` (${reprocessResult.pending} pending)` : ''}
                </Notice>
              ) : null}
              {reprocessMutation.isError ? (
                <ErrorAlert title="Could not reprocess pending analyses" message={errorMessage(reprocessMutation.error)} />
              ) : null}
              {recalcMutation.isError ? (
                <ErrorAlert title="Risk recalculation failed" message={errorMessage(recalcMutation.error)} />
              ) : null}
              <div className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-line p-3">
                <div className="max-w-md">
                  <p className="text-xs font-semibold text-fg">Recalculate existing risk scores</p>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-fg-muted">
                    Re-runs the risk engine over stored findings for every completed investigation using the current weights, cap and
                    unverified-auth factor. Campaign groupings are not rebuilt automatically.
                  </p>
                </div>
                <Button variant="outline" onClick={() => setRecalcOpen(true)}>
                  <Calculator className="h-4 w-4" aria-hidden="true" /> Recalculate
                </Button>
              </div>
              <div className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-line p-3">
                <div className="max-w-md">
                  <p className="text-xs font-semibold text-fg">Reprocess pending analyses</p>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-fg-muted">
                    Dispatch analysis tasks for investigations left in queued or processing states (requires Redis and a Celery worker in
                    production deployments).
                  </p>
                </div>
                <Button
                  variant="outline"
                  loading={reprocessMutation.isPending}
                  onClick={() => reprocessMutation.mutate()}
                >
                  <RefreshCw className="h-4 w-4" aria-hidden="true" /> Reprocess pending
                </Button>
              </div>
              <div className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-line bg-inset p-3">
                <div className="max-w-md">
                  <p className="text-xs font-semibold text-critical">Reset runtime settings</p>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-critical">
                    Restores upload limits, scoring weights, correlation threshold, auto-enrichment and retention values to their defaults.
                    Stored investigations are not modified until risk is recalculated.
                  </p>
                </div>
                <Button variant="outline" className="text-critical hover:bg-panel-hover" onClick={() => setResetOpen(true)}>
                  <RotateCcw className="h-4 w-4" aria-hidden="true" /> Reset defaults
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Retention & cleanup
              </CardTitle>
              <p className="mt-0.5 text-xs leading-relaxed text-fg-muted">
                Preview what the retention policy would remove using the saved settings. Cleanup is irreversible.
              </p>
            </CardHeader>
            <CardContent className="space-y-3">
              {retentionQuery.isLoading ? <LoadingState label="Calculating retention preview…" /> : null}
              {retentionQuery.isError ? (
                <ErrorAlert message={errorMessage(retentionQuery.error)} onRetry={() => void retentionQuery.refetch()} />
              ) : null}
              {retentionQuery.data ? (
                <>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                    {[
                      { label: 'Investigations to delete', value: retentionQuery.data.investigations_to_delete },
                      { label: 'Skipped (active analysis)', value: retentionQuery.data.investigations_skipped_active_analysis },
                      { label: 'Reports to delete', value: retentionQuery.data.reports_to_delete },
                      { label: 'Stored artifacts', value: retentionQuery.data.artifacts_to_delete },
                      { label: 'Audit entries', value: retentionQuery.data.audit_entries_to_delete },
                      { label: 'Orphan indicators', value: retentionQuery.data.orphan_indicators_to_prune },
                      { label: 'Stale jobs', value: retentionQuery.data.stale_jobs_to_delete },
                    ].map((item) => (
                      <div key={item.label} className="rounded-lg border border-line bg-inset px-3 py-2">
                        <p className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">{item.label}</p>
                        <p className="mt-0.5 text-lg font-semibold tabular-nums text-fg">{item.value}</p>
                      </div>
                    ))}
                  </div>
                  <div className="space-y-1 text-[11px] leading-relaxed text-fg-muted">
                    <p>{retentionQuery.data.note}</p>
                    <p>
                      Investigation cutoff: <span className="font-medium text-fg-secondary">{formatDate(retentionQuery.data.investigation_cutoff)}</span>{' '}
                      ({retentionQuery.data.retention_days} days) · Audit cutoff:{' '}
                      <span className="font-medium text-fg-secondary">{formatDate(retentionQuery.data.audit_cutoff)}</span> (
                      {retentionQuery.data.audit_log_retention_days} days)
                    </p>
                  </div>
                </>
              ) : null}

              {cleanupResult ? (
                <Notice tone="sky">
                  <strong>{cleanupResult.message}</strong> Deleted {cleanupResult.investigations_deleted} investigation
                  {cleanupResult.investigations_deleted === 1 ? '' : 's'}, {cleanupResult.reports_deleted} report
                  {cleanupResult.reports_deleted === 1 ? '' : 's'}, {cleanupResult.campaigns_removed} empty campaign
                  {cleanupResult.campaigns_removed === 1 ? '' : 's'}, {cleanupResult.audit_entries_deleted} audit entr
                  {cleanupResult.audit_entries_deleted === 1 ? 'y' : 'ies'}, {cleanupResult.stale_jobs_deleted} stale job
                  {cleanupResult.stale_jobs_deleted === 1 ? '' : 's'} and {cleanupResult.indicators_pruned} orphan indicator
                  {cleanupResult.indicators_pruned === 1 ? '' : 's'}.
                </Notice>
              ) : null}
              {cleanupMutation.isError ? (
                <ErrorAlert title="Retention cleanup failed" message={errorMessage(cleanupMutation.error)} />
              ) : null}

              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-[11px] text-fg-muted">
                  {retentionQuery.data
                    ? `${retentionQuery.data.investigations_to_delete + retentionQuery.data.audit_entries_to_delete} record(s) eligible under the current policy.`
                    : 'Preview unavailable.'}
                </p>
                <Button
                  variant="outline"
                  className="text-critical hover:bg-panel-hover"
                  disabled={!retentionQuery.data}
                  onClick={() => setCleanupOpen(true)}
                >
                  <Trash2 className="h-4 w-4" aria-hidden="true" /> Run cleanup
                </Button>
              </div>
            </CardContent>
          </Card>
        </fieldset>}
        {section === 'System status' && <Card>
          <CardHeader className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Server className="h-4 w-4 text-fg-muted" aria-hidden="true" /> System status
              </CardTitle>
              <p className="mt-0.5 text-xs text-fg-muted">
                Read-only deployment summary. Integration provider keys are read from the server environment and never returned by the API.
              </p>
            </div>
            {systemQuery.data ? (
              <Badge tone="slate">
                {systemQuery.data.app.name} v{systemQuery.data.app.version} · {humanize(systemQuery.data.app.environment)}
              </Badge>
            ) : null}
          </CardHeader>
          <CardContent className="space-y-4">
            {systemQuery.isLoading ? <LoadingState label="Loading system status…" /> : null}
            {systemQuery.isError ? (
              <ErrorAlert message={errorMessage(systemQuery.error)} onRetry={() => void systemQuery.refetch()} />
            ) : null}
            {systemQuery.data ? (
              <>
                <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
                  {Object.entries(systemQuery.data.counts).map(([key, value]) => (
                    <div key={key} className="rounded-lg border border-line bg-inset px-3 py-2">
                      <p className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">{titleCase(key)}</p>
                      <p className="mt-0.5 text-lg font-semibold tabular-nums text-fg">{value}</p>
                    </div>
                  ))}
                </div>

                <div className="grid gap-4 lg:grid-cols-2">
                  <div className="rounded-lg border border-line p-3.5">
                    <p className="flex items-center gap-1.5 text-xs font-semibold text-fg">
                      <Lock className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" /> Threat-intelligence providers
                    </p>
                    <p className="mt-1 text-[11px] leading-relaxed text-fg-muted">{systemQuery.data.providers.note}</p>
                    <div className="mt-2 space-y-2 text-[11px]">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="w-28 shrink-0 text-fg-muted">Configured</span>
                        {systemQuery.data.providers.configured.length ? (
                          systemQuery.data.providers.configured.map((name) => (
                            <Badge key={name} tone="emerald">{name}</Badge>
                          ))
                        ) : (
                          <span className="text-fg-muted">None</span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="w-28 shrink-0 text-fg-muted">Not configured</span>
                        {systemQuery.data.providers.not_configured.length ? (
                          systemQuery.data.providers.not_configured.map((name) => (
                            <Badge key={name} tone="slate">{name}</Badge>
                          ))
                        ) : (
                          <span className="text-fg-muted">None</span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="rounded-lg border border-line p-3.5">
                    <p className="flex items-center gap-1.5 text-xs font-semibold text-fg">
                      <ShieldCheck className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" /> Static-analysis guarantees
                    </p>
                    <ul className="mt-2 grid gap-1.5 text-[11px] text-fg-secondary sm:grid-cols-2">
                      {Object.entries(systemQuery.data.analysis_guarantees).map(([key, enabled]) => (
                        <li key={key} className="flex items-center justify-between gap-2 rounded-md bg-inset px-2 py-1.5">
                          <span>{titleCase(humanize(key))}</span>
                          <Badge tone={enabled ? 'amber' : 'emerald'}>{enabled ? 'Yes' : 'Never'}</Badge>
                        </li>
                      ))}
                    </ul>
                    <div className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-fg-muted">
                      {typeof systemQuery.data.capabilities.score_cap === 'number' ? (
                        <span>Score cap: {systemQuery.data.capabilities.score_cap}</span>
                      ) : null}
                      {typeof systemQuery.data.capabilities.correlation_threshold === 'number' ? (
                        <span>
                          Correlation threshold: {formatPercent(systemQuery.data.capabilities.correlation_threshold, 0)}
                        </span>
                      ) : null}
                      {typeof systemQuery.data.capabilities.upload_limit_mb === 'number' ? (
                        <span>Upload limit: {systemQuery.data.capabilities.upload_limit_mb} MB</span>
                      ) : null}
                      {typeof systemQuery.data.capabilities.synchronous_analysis_mode === 'boolean' ? (
                        <span className="inline-flex items-center gap-1">
                          <Activity className="h-3 w-3" aria-hidden="true" />
                          {systemQuery.data.capabilities.synchronous_analysis_mode
                            ? 'Synchronous analysis mode'
                            : 'Background task queue mode'}
                        </span>
                      ) : null}
                    </div>
                  </div>
                </div>
              </>
            ) : null}
          </CardContent>
        </Card>}
      </div>

      <Modal open={review} onOpenChange={open => { if (!saveMutation.isPending) setReview(open); }}
        title="Review changes" description="These settings apply across the workspace."
        footer={<>
          <Button variant="outline" disabled={saveMutation.isPending} onClick={() => setReview(false)}>Back</Button>
          <Button loading={saveMutation.isPending} disabled={stale || hasErrors || !dirty} onClick={save}>Save settings</Button>
        </>}>
        {stale && <Notice tone="amber">Settings changed on the server. Discard this draft before continuing.</Notice>}
        {changedFields.auto_enrich === true && <Notice tone="amber">
          Eligible indicators will be sent to configured external providers without individual prompts.
        </Notice>}
        <dl className="divide-y divide-line text-sm">
          {differences.map(({label, before, after}) => (
            <div className="flex flex-wrap justify-between gap-2 py-3" key={label}>
              <dt className="break-all">{label}</dt><dd>{String(before)} → {String(after)}</dd>
            </div>
          ))}
        </dl>
        {saveMutation.isError && <ErrorAlert message={errorMessage(saveMutation.error)} />}
      </Modal>
      <ConfirmDialog
        open={recalcOpen}
        onOpenChange={setRecalcOpen}
        title="Recalculate risk scores?"
        description={
          <div className="space-y-2">
            <p>
              The current weights, score cap and unverified-authentication factor will be applied to stored findings for all completed
              investigations. Findings and evidence are not changed.
            </p>
            {dirty ? <p className="font-medium text-medium">You have unsaved settings changes; only the saved configuration is applied.</p> : null}
          </div>
        }
        confirmLabel="Recalculate scores"
        loading={recalcMutation.isPending}
        onConfirm={() => recalcMutation.mutate()}
      />

      <ConfirmDialog
        open={resetOpen}
        onOpenChange={setResetOpen}
        title="Reset runtime settings to defaults?"
        description="All runtime settings, including custom risk weights and retention values, return to the built-in defaults. This is recorded in the audit trail."
        confirmLabel="Reset to defaults"
        destructive
        loading={resetMutation.isPending}
        onConfirm={() => resetMutation.mutate()}
      />

      <ConfirmDialog
        open={cleanupOpen}
        onOpenChange={setCleanupOpen}
        title="Run retention cleanup now?"
        description={
          <>
            <p>
              This permanently deletes investigations, reports, stored artifacts, audit entries, stale jobs and orphan indicators that fall
              outside the saved retention windows. Investigations with active analysis are skipped.
            </p>
            {retentionQuery.data ? (
              <p className="mt-2 font-medium text-critical">
                Eligible now: {retentionQuery.data.investigations_to_delete} investigation
                {retentionQuery.data.investigations_to_delete === 1 ? '' : 's'}, {retentionQuery.data.reports_to_delete} report
                {retentionQuery.data.reports_to_delete === 1 ? '' : 's'} and {retentionQuery.data.audit_entries_to_delete} audit entr
                {retentionQuery.data.audit_entries_to_delete === 1 ? 'y' : 'ies'}.
              </p>
            ) : null}
          </>
        }
        confirmLabel="Run cleanup"
        destructive
        loading={cleanupMutation.isPending}
        onConfirm={() => cleanupMutation.mutate()}
      />
    </div>
  );
}
