import { useQuery } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { Cog, History, User } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatDate, formatRelative, humanize } from '../../lib/format';
import { cn } from '../../lib/cn';
import type { AuditEntry } from '../../types';
import { EmptyState, ErrorAlert, JsonBlock, LoadingState, Notice } from '../../components/ui';
import { Panel, PanelHeader } from './investigation-ui';

type TimelineTone = 'accent' | 'success' | 'critical' | 'medium' | 'campaign' | 'muted';

const TIMELINE_ACTIONS: Record<string, { tone: TimelineTone; label: string }> = {
  email_uploaded: { tone: 'accent', label: 'Upload' },
  analysis_requested: { tone: 'accent', label: 'Analysis' },
  analysis_completed: { tone: 'success', label: 'Analysis' },
  analysis_completed_with_warnings: { tone: 'medium', label: 'Analysis' },
  analysis_failed: { tone: 'critical', label: 'Analysis' },
  note_added: { tone: 'campaign', label: 'Note' },
  note_updated: { tone: 'campaign', label: 'Note' },
  note_deleted: { tone: 'muted', label: 'Note' },
  report_generated: { tone: 'campaign', label: 'Report' },
  report_downloaded: { tone: 'campaign', label: 'Report' },
  report_deleted: { tone: 'muted', label: 'Report' },
  investigation_updated: { tone: 'muted', label: 'Workflow' },
  investigation_assigned: { tone: 'muted', label: 'Workflow' },
  investigation_unassigned: { tone: 'muted', label: 'Workflow' },
  investigation_resolved: { tone: 'success', label: 'Closure' },
  investigation_reopened: { tone: 'medium', label: 'Reopened' },
  indicator_enriched: { tone: 'accent', label: 'Enrichment' },
};

const TIMELINE_TONES: Record<TimelineTone, { dot: string; badge: string }> = {
  accent: { dot: 'bg-accent', badge: 'border-accent/30 bg-accent/10 text-accent' },
  success: { dot: 'bg-success', badge: 'border-success/30 bg-success/10 text-success' },
  critical: { dot: 'bg-critical', badge: 'border-critical/30 bg-critical/10 text-critical' },
  medium: { dot: 'bg-medium', badge: 'border-medium/30 bg-medium/10 text-medium' },
  campaign: { dot: 'bg-campaign', badge: 'border-campaign/30 bg-campaign/10 text-campaign' },
  muted: { dot: 'bg-fg-muted', badge: 'border-line bg-panel-raised text-fg-secondary' },
};

function actionMeta(event: AuditEntry): { tone: TimelineTone; label: string } {
  return (
    TIMELINE_ACTIONS[event.action] ?? {
      tone: 'muted',
      label: humanize(event.action.split('_')[0] || 'event'),
    }
  );
}

export function TimelineTab() {
  const { investigationId } = useParams();
  const query = useQuery({
    queryKey: ['investigation-timeline', investigationId],
    queryFn: ({ signal }) =>
      api.get<{ investigation_id: string; events: AuditEntry[]; total: number }>(
        `/investigations/${investigationId}/timeline?limit=200`,
        signal,
      ),
    enabled: Boolean(investigationId),
  });

  if (query.isLoading) return <LoadingState label="Loading timeline…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  return (
    <div className="space-y-4">
      <Notice tone="slate" className="flex items-start gap-2">
        <History className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
        <span>
          The timeline shows audit events recorded for this investigation, newest first. Events include uploads, analysis runs, workflow
          changes, notes, reports and enrichment. Each entry is labelled as an analyst action (with the recorded user) or a system event.
          Audit entries never contain passwords, session tokens, API keys or raw email bodies.
        </span>
      </Notice>

      {data.events.length ? (
        <Panel aria-label="Investigation timeline">
          <PanelHeader
            title="Recorded events"
            count={data.events.length}
            description={`Newest first · ${data.total} audit event${data.total === 1 ? '' : 's'} recorded for this investigation.`}
            aside={
              data.total > data.events.length ? (
                <span className="text-2xs text-fg-muted">Showing latest {data.events.length}</span>
              ) : undefined
            }
          />
          <ol className="ml-1 space-y-4 border-l border-line px-4 py-4 pl-6 sm:px-5 sm:pl-7">
            {data.events.map((event) => {
              const meta = actionMeta(event);
              const tones = TIMELINE_TONES[meta.tone];
              return (
                <li key={event.id} className="relative min-w-0">
                  <span
                    className={cn('absolute -left-[1.6rem] top-1.5 h-2.5 w-2.5 rounded-full ring-4 ring-panel', tones.dot)}
                    aria-hidden="true"
                  />
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <p className="min-w-0 break-words text-xs font-semibold text-fg">{event.description}</p>
                    <span className={cn('rounded-full border px-1.5 py-0.5 text-2xs font-semibold', tones.badge)}>{meta.label}</span>
                    <span className="rounded-full border border-line bg-inset px-1.5 py-0.5 font-mono text-2xs text-fg-muted">
                      {event.action}
                    </span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-2xs text-fg-muted">
                    {event.user ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-accent/30 bg-accent/10 px-1.5 py-0.5 font-medium text-accent">
                        <User className="h-3 w-3" aria-hidden="true" /> Analyst: {event.user.username}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full border border-line bg-panel-raised px-1.5 py-0.5 font-medium text-fg-secondary">
                        <Cog className="h-3 w-3" aria-hidden="true" /> System event
                      </span>
                    )}
                    {event.user ? (
                      <span className="rounded-full border border-line bg-panel-raised px-1.5 py-0.5 uppercase tracking-label">
                        {event.user.role}
                      </span>
                    ) : null}
                    <time dateTime={event.timestamp ?? undefined} title={formatDate(event.timestamp)}>
                      {formatRelative(event.timestamp)}
                    </time>
                    <span aria-hidden="true">·</span>
                    <span>{formatDate(event.timestamp)}</span>
                  </div>
                  {event.details && Object.keys(event.details).length ? (
                    <div className="mt-1.5">
                      <JsonBlock value={event.details} label="Event details" maxHeight="max-h-48" />
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ol>
        </Panel>
      ) : (
        <Panel aria-label="No timeline events">
          <div className="p-4 sm:p-5">
            <EmptyState
              title="No timeline events have been recorded"
              description="Uploads, analysis runs, workflow changes, notes, report actions and enrichment requests will appear here as they are recorded."
            />
          </div>
        </Panel>
      )}
    </div>
  );
}
