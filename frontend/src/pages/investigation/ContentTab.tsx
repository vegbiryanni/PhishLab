import { useQuery } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { Quote, ScanText, ShieldAlert } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatPercent, humanize } from '../../lib/format';
import type { ContentTabResponse } from '../../types';
import { Badge, EmptyState, ErrorAlert, LoadingState, Notice } from '../../components/ui';
import { FindingsPanel, SeverityBadge } from '../../components/shared';
import { SummaryGrid } from '../../components/SummaryGrid';
import { Panel, PanelHeader } from './investigation-ui';

export function ContentTab() {
  const { investigationId } = useParams();
  const query = useQuery({
    queryKey: ['investigation-tab', investigationId, 'content'],
    queryFn: ({ signal }) => api.get<ContentTabResponse>(`/investigations/${investigationId}/content`, signal),
    enabled: Boolean(investigationId),
  });

  if (query.isLoading) return <LoadingState label="Loading content analysis…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  if (!data.available) {
    return (
      <Panel aria-label="Content analysis unavailable">
        <div className="p-4 sm:p-5">
          <EmptyState
            title="Content analysis output is not available yet"
            description="Social-engineering findings, matched rules and the bounded text excerpt will appear here once the content module has run."
          />
        </div>
      </Panel>
    );
  }

  const matchedRules = data.matched_rules ?? [];
  const excerpt = data.normalized_text_excerpt ?? '';
  const summary = data.summary ?? {};

  return (
    <div className="space-y-4">
      <Notice tone="slate" className="flex items-start gap-2">
        <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
        <span>
          Content checks look for social-engineering language and credential-harvesting patterns. Matches are evidence to review, not
          proof of malicious intent: legitimate marketing or security notices can use similar wording. Only a bounded normalized excerpt
          is shown; raw bodies and HTML are not retained for display here.
        </span>
      </Notice>

      <Panel aria-label="Content summary">
        <PanelHeader
          title="Content summary"
          description="Summary stored by the content analyzer for this message."
        />
        <div className="px-4 py-4 sm:px-5">
          <SummaryGrid summary={summary} columns={4} />
          {data.analysis_note ? (
            <p className="mt-3 rounded-control border border-line bg-inset px-3 py-2 text-2xs leading-relaxed text-fg-secondary">
              {data.analysis_note}
            </p>
          ) : null}
        </div>
      </Panel>

      <Panel aria-label="Normalized text excerpt">
        <PanelHeader
          title="Normalized text excerpt"
          description="Bounded excerpt of visible message text used for content matching. HTML markup and hidden content are excluded from this view."
          aside={<Quote className="h-4 w-4 text-fg-muted" aria-hidden="true" />}
        />
        <div className="px-4 py-4 sm:px-5">
          {excerpt ? (
            <>
              <blockquote className="max-h-72 overflow-y-auto whitespace-pre-wrap break-words rounded-control border-l-2 border-accent bg-inset px-4 py-3 font-mono text-2xs leading-relaxed text-fg-secondary">
                {excerpt}
              </blockquote>
              <p className="mt-1.5 text-2xs text-fg-muted">
                Plain text only — rendered as escaped text, never as HTML. {excerpt.length} characters shown.
              </p>
            </>
          ) : (
            <p className="text-xs text-fg-muted">No extractable text excerpt was stored for this message.</p>
          )}
        </div>
      </Panel>

      <section aria-label="Matched content rules">
        <h2 className="mb-2 flex items-center gap-1.5 text-sm font-semibold text-fg">
          <ScanText className="h-4 w-4 text-fg-muted" aria-hidden="true" /> Matched content rules ({matchedRules.length})
        </h2>
        {matchedRules.length ? (
          <div className="space-y-2.5">
            {matchedRules.map((rule, index) => (
              <article key={`${rule.rule_id}-${index}`} className="rounded-card border border-line bg-panel px-4 py-3.5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={rule.severity} />
                      <h3 className="break-words text-sm font-semibold text-fg">{rule.title}</h3>
                    </div>
                    <p className="mt-1 break-all font-mono text-2xs text-fg-muted">
                      {rule.rule_id} · {humanize(rule.category)}
                    </p>
                  </div>
                  <div className="flex shrink-0 flex-col items-end gap-1 text-right">
                    <p className="text-2xs text-fg-muted">
                      confidence {typeof rule.confidence === 'number' ? formatPercent(rule.confidence) : '—'}
                    </p>
                    {rule.matched_phrase ? (
                      <Badge tone="amber" className="max-w-full whitespace-normal text-left normal-case">
                        matched phrase: “{rule.matched_phrase}”
                      </Badge>
                    ) : null}
                  </div>
                </div>
                {rule.explanation ? <p className="mt-2 break-words text-xs leading-relaxed text-fg-secondary">{rule.explanation}</p> : null}
                {rule.evidence ? (
                  <blockquote className="mt-2 rounded-control border-l-2 border-medium bg-panel-hover px-3 py-2 text-xs leading-relaxed text-fg-secondary">
                    <span className="mb-0.5 block text-2xs font-semibold uppercase tracking-label text-fg-muted">Evidence excerpt</span>
                    <span className="break-words whitespace-pre-wrap">{rule.evidence}</span>
                  </blockquote>
                ) : null}
                {rule.recommended_action ? (
                  <p className="mt-2 break-words text-xs leading-relaxed text-fg-secondary">
                    <span className="font-semibold text-fg">Recommended action: </span>
                    {String(rule.recommended_action)}
                  </p>
                ) : null}
              </article>
            ))}
          </div>
        ) : (
          <Panel aria-label="No content rules triggered">
            <div className="p-4 sm:p-5">
              <EmptyState
                title="No content rules were triggered"
                description="The message text did not match any social-engineering or credential-harvesting patterns."
              />
            </div>
          </Panel>
        )}
      </section>

      <section aria-label="Content findings">
        <h2 className="mb-2 text-sm font-semibold text-fg">Content findings ({data.findings.length})</h2>
        <FindingsPanel
          findings={data.findings}
          emptyTitle="No content findings"
          emptyDescription="No content rule produced a stored finding for this message."
        />
      </section>
    </div>
  );
}
