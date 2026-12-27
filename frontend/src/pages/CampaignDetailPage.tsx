import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { ArrowLeft, Clock3, Fingerprint, GitBranch, LayoutList, Mail, RefreshCw } from 'lucide-react';
import { api, errorMessage } from '../lib/api';
import { useAuth } from '../lib/auth-context';
import { formatDate, formatPercent } from '../lib/format';
import { indicatorTypeLabel, plainText } from '../lib/intel';
import type { CampaignDetailResponse, CampaignMember } from '../types';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorAlert,
  JsonBlock,
  LoadingState,
  Notice,
} from '../components/ui';
import { RiskScoreBadge, SeverityBadge, StatusBadge } from '../components/shared';
import { CopyButton } from './investigation/investigation-ui';
import { CampaignActions } from './campaign/CampaignActions';
import { RelationshipGraph } from './campaign/RelationshipGraph';

const views = [
  ['overview', 'Overview', LayoutList],
  ['graph', 'Relationship graph', GitBranch],
  ['members', 'Investigations', Mail],
  ['indicators', 'Shared indicators', Fingerprint],
  ['timeline', 'Activity timeline', Clock3],
] as const;

function memberOrigin({ signals }: CampaignMember) {
  if (signals?.manual) return 'Manual';
  if (signals?.stale) return 'Needs review';
  if (signals?.seed) return 'Seed';
  return Array.isArray(signals?.signals) ? 'Correlated' : 'Unspecified';
}

function CaseLink({ member }: { member: CampaignMember }) {
  return (
    <Link className="link break-all font-mono text-xs" to={`/investigations/${member.investigation_id}`}>
      {member.investigation?.investigation_number || member.investigation_id}
    </Link>
  );
}

function Overview({ detail }: { detail: CampaignDetailResponse }) {
  const { campaign, members, shared_indicators: shared, risk_summary: risk } = detail;
  const ranked = members
    .filter((m) => m.investigation)
    .sort((a, b) => (b.investigation?.risk_score ?? -1) - (a.investigation?.risk_score ?? -1));
  const summary = campaign.correlation_summary;
  const signals = members.length > 1 && Array.isArray(summary?.signals) ? summary.signals : [];
  return (
    <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <Card className="min-w-0">
        <CardHeader>
          <CardTitle>Why these emails are grouped</CardTitle>
          <p className="mt-1 break-words text-xs leading-relaxed text-fg-secondary">
            {members.length < 2
              ? 'Awaiting corroboration. A second investigation is needed to establish shared evidence.'
              : signals.length
                ? `${signals.length} recorded signals. Compare these with the current shared indicators.`
                : plainText(summary?.reason) || 'Review the recorded reasons for each membership.'}
          </p>
        </CardHeader>
        <div className="space-y-4 p-4">
          {members.length > 1 && (
            <div>
              <p className="text-xs text-fg-muted">
                Stored comparison signals describe a match at grouping time. Current membership may have changed.
              </p>
              {signals.length ? (
                <dl className="mt-2 divide-y divide-line">
                  {signals.map((signal, index) => (
                    <div key={index} className="py-2.5">
                      <dt className="flex flex-wrap justify-between gap-2 text-xs font-semibold text-fg">
                        {plainText(signal.label) || plainText(signal.type)}
                        {typeof signal.similarity === 'number' && (
                          <span className="font-normal text-fg-muted">
                            {formatPercent(signal.similarity)} similarity
                          </span>
                        )}
                      </dt>
                      {Array.isArray(signal.examples) && (
                        <dd className="mt-1 break-all font-mono text-xs text-fg-secondary">
                          {signal.examples.map((x: unknown) => plainText(x, 240)).join(' · ')}
                        </dd>
                      )}
                    </div>
                  ))}
                </dl>
              ) : (
                <p className="mt-2 text-sm text-fg-secondary">No comparison signals recorded.</p>
              )}
            </div>
          )}
          <div className="flex flex-wrap gap-3 text-xs">
            <Link className="link" to="?view=indicators">
              {shared.length} shared indicators
            </Link>
            <Link className="link inline-flex items-center gap-1" to="?view=graph">
              <GitBranch size={14} />
              Explore relationships
            </Link>
          </div>
          <Notice tone="slate">{detail.grouping_notice}</Notice>
        </div>
      </Card>
      <Card className="min-w-0">
        <CardHeader>
          <CardTitle>Highest-risk investigations</CardTitle>
          <p className="mt-1 text-xs text-fg-muted">
            {ranked.length
              ? `Maximum risk ${risk.max_risk_score} · Average ${risk.avg_risk_score} across available cases`
              : 'No investigation scores available.'}
          </p>
        </CardHeader>
        <div className="divide-y divide-line px-4">
          {ranked.slice(0, 5).map((member) => (
            <div key={member.investigation_id} className="py-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <CaseLink member={member} />
                <RiskScoreBadge
                  score={member.investigation?.risk_score}
                  severity={member.investigation?.severity}
                />
              </div>
              <p className="mt-1 break-words text-sm text-fg">
                {member.investigation?.email_subject || 'Subject unavailable'}
              </p>
              <p className="mt-1 text-xs text-fg-muted">
                {memberOrigin(member)} · {formatPercent(member.confidence)} membership confidence
              </p>
            </div>
          ))}
          <Link className="link block py-3 text-xs" to="?view=members">
            Review all investigations ({members.length})
          </Link>
        </div>
      </Card>
    </div>
  );
}

function Timeline({ detail }: { detail: CampaignDetailResponse }) {
  const events: { time: string; label: string; member?: CampaignMember }[] = [];
  function add(time: unknown, label: string, member?: CampaignMember) {
    if (typeof time === 'string' && Number.isFinite(Date.parse(time))) events.push({ time, label, member });
  }
  add(detail.campaign.created_at, 'Campaign created');
  for (const member of detail.members) {
    add(member.investigation?.created_at, 'Investigation created', member);
    if (member.signals?.manual) add(member.signals.added_at, 'Manually added', member);
  }
  events.sort((a, b) => Date.parse(a.time) - Date.parse(b.time));
  return (
    <Card>
      <CardHeader>
        <CardTitle>Activity timeline</CardTitle>
        <p className="mt-1 text-xs text-fg-muted">
          Oldest first. Creation times and recorded manual additions for current members only. Email delivery times
          and a complete edit history are unavailable here.
        </p>
      </CardHeader>
      {events.length ? (
        <ol className="mx-6 my-4 border-l border-line-strong">
          {events.map(({ time, label, member }, index) => (
            <li key={index} className="relative grid gap-2 py-3 pl-5 sm:grid-cols-[12rem_1fr]">
              <span
                className={`absolute -left-1 top-4 h-2 w-2 rounded-full ${member ? 'bg-accent' : 'bg-campaign'}`}
              />
              <time className="text-xs tabular-nums text-fg-muted" dateTime={time} title={time}>
                {formatDate(time)}
              </time>
              <div className="space-y-1 break-words text-sm text-fg">
                <strong>{label}</strong> {member && <CaseLink member={member} />}
                <p className="text-xs text-fg-secondary">
                  {member
                    ? label === 'Manually added'
                      ? member.correlation_reason
                      : member.investigation?.email_subject
                    : detail.campaign.campaign_number}
                </p>
              </div>
            </li>
          ))}
        </ol>
      ) : (
        <EmptyState title="No recorded timestamps" />
      )}
    </Card>
  );
}

function SharedIndicators({ detail }: { detail: CampaignDetailResponse }) {
  const byId = new Map(detail.members.map((m) => [m.investigation_id, m]));
  if (!detail.shared_indicators.length)
    return (
      <EmptyState
        title="No shared indicators"
        description="No indicator appears in two or more current investigations. Check the membership reasons for other signals."
      />
    );
  return (
    <Card>
      <CardHeader>
        <CardTitle>Shared indicators ({detail.shared_indicators.length})</CardTitle>
        <p className="mt-1 text-xs text-fg-muted">
          Appearing in at least two current investigations. Select a value for its IOC record.
        </p>
      </CardHeader>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Type</th>
              <th>Indicator</th>
              <th>Risk</th>
              <th>Investigations</th>
            </tr>
          </thead>
          <tbody>
            {detail.shared_indicators.map((item) => (
              <tr key={item.id}>
                <td className="text-xs">{indicatorTypeLabel(item.indicator_type)}</td>
                <td>
                  <div className="flex min-w-[13rem] max-w-lg items-start gap-2">
                    <Link className="link break-all font-mono text-xs" to={`/iocs/${item.id}`}>
                      {item.indicator_value}
                    </Link>
                    <CopyButton value={item.indicator_value} ariaLabel="Copy indicator value" iconOnly />
                  </div>
                </td>
                <td>
                  <SeverityBadge severity={item.risk_level} />
                </td>
                <td>
                  <div className="flex min-w-[10rem] flex-wrap items-center gap-2">
                    <Badge>{item.member_count}</Badge>
                    {item.investigation_ids?.map((id) => {
                      const member = byId.get(id);
                      return member && <CaseLink key={id} member={member} />;
                    })}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export function CampaignDetailPage() {
  const { campaignId = '' } = useParams();
  const [params] = useSearchParams();
  const current = views.find(([id]) => id === params.get('view'))?.[0] ?? 'overview';
  const client = useQueryClient();
  const [remove, setRemove] = useState<CampaignMember | null>(null);
  const query = useQuery({
    queryKey: ['campaign', campaignId],
    queryFn: ({ signal }) => api.get<CampaignDetailResponse>(`/campaigns/${campaignId}`, signal),
  });
  const detail = query.data;
  const back = (
    <Link to="/campaigns" className="link inline-flex items-center gap-1 text-xs">
      <ArrowLeft size={14} />
      Campaign intelligence
    </Link>
  );
  if (query.isLoading) return <LoadingState label="Loading campaign…" />;
  if (!detail || query.isError)
    return (
      <div className="space-y-4">
        {back}
        <ErrorAlert
          title="Campaign unavailable"
          message={errorMessage(query.error)}
          onRetry={() => void query.refetch()}
        />
      </div>
    );
  const { campaign, members } = detail;
  const manage = <CampaignActions detail={detail} remove={remove} onCancelRemove={() => setRemove(null)} />;
  return (
    <div className="min-w-0 space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-xs text-fg-muted">
        {back} / <span className="font-mono">{campaign.campaign_number}</span>
      </div>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 basis-full xl:flex-1">
          <h1 className="break-words text-xl font-semibold tracking-tight text-fg sm:text-2xl">
            {campaign.campaign_name}
          </h1>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-fg-secondary">
            <SeverityBadge severity={campaign.severity} />
            <StatusBadge value={campaign.status} />
            <span>
              {members.length} investigation{members.length === 1 ? '' : 's'}
            </span>
            <span>· {formatPercent(campaign.confidence)} confidence</span>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            size="sm"
            loading={query.isFetching}
            onClick={() => {
              void query.refetch();
              void client.invalidateQueries({ queryKey: ['campaign-graph', campaignId] });
            }}
          >
            <RefreshCw size={14} />
            Refresh
          </Button>
          {manage}
        </div>
      </div>
      <p className="text-xs text-fg-muted">
        First seen {formatDate(campaign.first_seen)} · Last seen {formatDate(campaign.last_seen)}
      </p>
      <nav aria-label="Campaign views" className="flex flex-wrap gap-1 border-b border-line pb-2">
        {views.map(([key, label, Icon]) => (
          <Link
            key={key}
            to={`?view=${key}`}
            aria-current={current === key ? 'page' : undefined}
            className="inline-flex items-center gap-2 rounded-control px-3 py-2 text-xs font-medium text-fg-secondary hover:bg-panel-hover focus-visible:ring-2 focus-visible:ring-accent aria-[current=page]:bg-panel-hover aria-[current=page]:text-accent"
          >
            <Icon size={15} />
            {label}
          </Link>
        ))}
      </nav>
      {current === 'overview' && (
        <>
          {campaign.description && (
            <p className="max-w-4xl whitespace-pre-wrap break-words text-sm leading-relaxed text-fg-secondary">
              {campaign.description}
            </p>
          )}
          <Overview detail={detail} />
        </>
      )}
      {current === 'graph' && <RelationshipGraph detail={detail} />}
      {current === 'indicators' && <SharedIndicators detail={detail} />}
      {current === 'timeline' && <Timeline detail={detail} />}
      {current === 'members' && <Members detail={detail} onRemove={setRemove} />}
    </div>
  );
}

function Members({
  detail,
  onRemove,
}: {
  detail: CampaignDetailResponse;
  onRemove: (member: CampaignMember) => void;
}) {
  const { can } = useAuth();
  const manage = can('manage_campaigns');
  if (!detail.members.length) return <EmptyState title="No investigations linked" />;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Member investigations ({detail.members.length})</CardTitle>
        <p className="mt-1 text-xs text-fg-muted">
          The seed is the starting investigation. Manual links reflect analyst decisions. Confidence applies to the
          membership.
        </p>
      </CardHeader>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Investigation</th>
              <th>Risk</th>
              <th>Workflow</th>
              <th>Membership evidence</th>
              <th>Confidence</th>
              {manage && <th>Actions</th>}
            </tr>
          </thead>
          <tbody>
            {detail.members.map((member) => {
              const inv = member.investigation;
              return (
                <tr key={member.investigation_id}>
                  <td className="min-w-[14rem] max-w-xs break-words">
                    <CaseLink member={member} />
                    <p className="mt-1 text-xs text-fg">{inv?.email_subject || 'Subject unavailable'}</p>
                    <p className="break-all text-2xs text-fg-muted">{inv?.sender}</p>
                  </td>
                  <td>
                    {inv && inv.risk_score != null ? (
                      <RiskScoreBadge score={inv.risk_score} severity={inv.severity} />
                    ) : (
                      '—'
                    )}
                  </td>
                  <td>
                    {inv && (
                      <div className="flex flex-col items-start gap-1">
                        <StatusBadge value={inv.status} />
                        <StatusBadge value={inv.analysis_status} />
                      </div>
                    )}
                  </td>
                  <td className="min-w-[16rem] max-w-sm">
                    <Badge tone="violet">{memberOrigin(member)}</Badge>
                    <p className="my-1 break-words text-xs leading-relaxed">{member.correlation_reason}</p>
                    <JsonBlock value={member.signals} label="Correlation signals" maxHeight="max-h-48" />
                  </td>
                  <td className="text-xs tabular-nums">{formatPercent(member.confidence)}</td>
                  {manage && (
                    <td>
                      <Button size="sm" variant="outline" onClick={() => onRemove(member)}>
                        Remove
                      </Button>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
