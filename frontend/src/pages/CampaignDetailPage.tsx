import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  ExternalLink,
  Fingerprint,
  FolderKanban,
  GitBranch,
  Mail,
  Pencil,
  Radar,
  Save,
  Trash2,
  UserPlus,
  X,
} from 'lucide-react';
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { api, errorMessage } from '../lib/api';
import { formatDate, formatPercent, humanize, titleCase } from '../lib/format';
import { cn } from '../lib/cn';
import { useAuth } from '../lib/auth-context';
import type {
  CampaignDetailResponse,
  CampaignGraph,
  CampaignGraphResponse,
  CampaignMember,
} from '../types';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ConfirmDialog,
  ErrorAlert,
  Input,
  JsonBlock,
  Label,
  LoadingState,
  Notice,
  PageHeader,
  Select,
  Textarea,
} from '../components/ui';
import { RiskScoreBadge, SeverityBadge, StatusBadge } from '../components/shared';

const STATUS_OPTIONS = ['potential', 'confirmed', 'monitoring', 'closed'];

type FlowData = Record<string, unknown> & {
  kind: string;
  label: string;
  sublabel?: string;
  detail?: string;
  investigationId?: string;
  indicatorId?: string;
};

const nodeTypes = { phishlab: EntityGraphNode };

function EntityGraphNode({ data }: NodeProps) {
  const info = data as FlowData;
  const navigate = useNavigate();
  const kind = info.kind || 'investigation';
  const isCampaign = kind === 'campaign';
  const isIoc = kind === 'ioc';
  const targetId = isIoc ? info.indicatorId : isCampaign ? undefined : info.investigationId;

  const styles: Record<string, string> = {
    campaign: 'border-violet-300 bg-violet-50 text-violet-950',
    investigation: 'border-sky-300 bg-white text-slate-900',
    ioc: 'border-amber-300 bg-amber-50 text-amber-950',
  };

  return (
    <div
      className={cn(
        'w-[220px] rounded-xl border-2 px-3 py-2.5 text-left shadow-sm transition hover:shadow-md',
        styles[kind] ?? 'border-slate-300 bg-white',
      )}
    >
      {!isCampaign ? <Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-sky-500 !bg-white" /> : null}
      <div className="flex items-start gap-2">
        <span className="mt-0.5 shrink-0">
          {isCampaign ? (
            <FolderKanban className="h-4 w-4 text-violet-600" aria-hidden="true" />
          ) : isIoc ? (
            <Fingerprint className="h-4 w-4 text-amber-600" aria-hidden="true" />
          ) : (
            <Mail className="h-4 w-4 text-sky-600" aria-hidden="true" />
          )}
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-[10px] font-semibold uppercase tracking-wider opacity-60">
            {isCampaign ? 'Campaign cluster' : isIoc ? 'Shared indicator' : 'Investigation'}
          </p>
          <p className="mt-0.5 line-clamp-2 break-words text-xs font-semibold leading-snug" title={info.label}>
            {info.label}
          </p>
          {info.sublabel ? <p className="mt-0.5 truncate text-[10px] opacity-70" title={info.sublabel}>{info.sublabel}</p> : null}
          {info.detail ? <p className="mt-0.5 truncate font-mono text-[10px] opacity-70" title={info.detail}>{info.detail}</p> : null}
        </div>
      </div>
      {targetId ? (
        <button
          type="button"
          onClick={() => navigate(isIoc ? `/iocs/${targetId}` : `/investigations/${targetId}`)}
          className="nodrag nopan mt-2 inline-flex w-full items-center justify-center gap-1 rounded-md border border-current/20 bg-white/70 px-2 py-1 text-[10px] font-semibold transition hover:bg-white focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500"
        >
          Open {isIoc ? 'indicator' : 'investigation'} <ExternalLink className="h-2.5 w-2.5" aria-hidden="true" />
        </button>
      ) : null}
      {!isIoc ? <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-sky-500 !bg-white" /> : null}
    </div>
  );
}

function CampaignGraphView({ campaignId, campaignName }: { campaignId: string; campaignName: string }) {
  const graphQuery = useQuery({
    queryKey: ['campaign-graph', campaignId],
    queryFn: ({ signal }) => api.get<CampaignGraphResponse>(`/campaigns/${campaignId}/graph`, signal),
    enabled: Boolean(campaignId),
  });

  const { nodes, edges } = useMemo(() => {
    const graph: CampaignGraph | undefined = graphQuery.data;
    if (!graph) return { nodes: [] as Node<FlowData>[], edges: [] as Edge[] };
    const campaigns = graph.nodes.filter((node) => node.type === 'campaign');
    const investigations = graph.nodes.filter((node) => node.type === 'investigation');
    const iocs = graph.nodes.filter((node) => node.type === 'ioc');
    const invTop = 0;
    const invHeight = Math.max(1, investigations.length - 1) * 118;
    const iocTop = Math.max(0, (Math.max(1, iocs.length) - 1) * 100 - invHeight / 2) + invHeight / 2 - ((Math.max(1, iocs.length) - 1) * 100) / 2;

    const flowNodes: Array<Node<FlowData>> = [];
    for (const node of campaigns) {
      const data = node.data as Record<string, any>;
      flowNodes.push({
        id: node.id,
        type: 'phishlab',
        position: { x: 0, y: invTop + invHeight / 2 },
        data: {
          kind: 'campaign',
          label: graph.campaign_name || node.label,
          sublabel: `${graph.campaign_number} · ${titleCase(String(data.status ?? 'potential'))}`,
          detail: `${data.member_count ?? investigations.length} member${(data.member_count ?? investigations.length) === 1 ? '' : 's'} · confidence ${formatPercent(data.confidence ?? 0)}`,
        },
      });
    }
    investigations.forEach((node, index) => {
      const data = node.data as Record<string, any>;
      flowNodes.push({
        id: node.id,
        type: 'phishlab',
        position: { x: 320, y: index * 118 },
        data: {
          kind: 'investigation',
          label: node.label || data.investigation_number || 'Investigation',
          sublabel: String(data.subject ?? ''),
          detail: `Risk ${data.risk_score ?? 0} · ${humanize(String(data.status ?? 'new'))}`,
          investigationId: String(data.investigation_id ?? ''),
        },
      });
    });
    iocs.forEach((node, index) => {
      const data = node.data as Record<string, any>;
      flowNodes.push({
        id: node.id,
        type: 'phishlab',
        position: { x: 660, y: iocTop + index * 100 },
        data: {
          kind: 'ioc',
          label: node.label || String(data.value ?? 'Indicator'),
          sublabel: `${titleCase(String(data.indicator_type ?? 'ioc'))} · in ${data.investigation_count ?? 0} investigations`,
          detail: String(data.value ?? ''),
          indicatorId: String(data.indicator_id ?? ''),
        },
      });
    });

    const flowEdges: Edge[] = graph.edges.map((edge) => {
      const kind = String((edge.data as Record<string, any> | undefined)?.kind ?? '');
      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        label: kind === 'membership' ? edge.label : undefined,
        type: 'smoothstep',
        style: { stroke: kind === 'shared_ioc' ? '#f59e0b' : '#94a3b8', strokeWidth: kind === 'shared_ioc' ? 1.5 : 2 },
        labelStyle: { fontSize: 9, fill: '#64748b' },
        labelBgStyle: { fill: '#ffffff', fillOpacity: 0.85 },
      };
    });
    return { nodes: flowNodes, edges: flowEdges };
  }, [graphQuery.data]);

  return (
    <Card>
      <CardHeader className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <CardTitle className="flex items-center gap-2">
            <GitBranch className="h-4 w-4 text-slate-500" aria-hidden="true" /> Correlation graph — {campaignName}
          </CardTitle>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-500">
            {graphQuery.data?.note ??
              'Edges to indicator nodes show which investigations contain the shared indicator; this is shared infrastructure, not attribution.'}
          </p>
        </div>
        {graphQuery.data ? (
          <div className="flex flex-wrap gap-1.5 text-[10px] font-medium">
            {Object.entries(graphQuery.data.legend).map(([kind, label]) => (
              <span
                key={kind}
                className={cn(
                  'rounded-full border px-2 py-0.5',
                  kind === 'campaign'
                    ? 'border-violet-200 bg-violet-50 text-violet-700'
                    : kind === 'ioc'
                      ? 'border-amber-200 bg-amber-50 text-amber-800'
                      : 'border-sky-200 bg-sky-50 text-sky-700',
                )}
              >
                {label}
              </span>
            ))}
          </div>
        ) : null}
      </CardHeader>
      <div className="relative">
        {graphQuery.isLoading ? (
          <div className="p-4"><LoadingState label="Loading correlation graph…" /></div>
        ) : graphQuery.isError ? (
          <div className="p-4"><ErrorAlert message={errorMessage(graphQuery.error)} onRetry={() => void graphQuery.refetch()} /></div>
        ) : nodes.length ? (
          <div className="h-[30rem] w-full overflow-hidden rounded-b-xl bg-slate-50">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              nodeTypes={nodeTypes}
              fitView
              fitViewOptions={{ padding: 0.2, maxZoom: 1 }}
              minZoom={0.25}
              maxZoom={1.6}
              nodesConnectable={false}
              elementsSelectable={false}
              proOptions={{ hideAttribution: true }}
              className="[&_.react-flow__controls]:rounded-lg [&_.react-flow__controls]:border-slate-200 [&_.react-flow__controls]:shadow-sm"
            >
              <Background gap={20} size={1} color="#cbd5e1" />
              <Controls showInteractive={false} />
              <MiniMap
                pannable
                zoomable
                nodeColor={(node) => {
                  const kind = String((node.data as FlowData | undefined)?.kind ?? '');
                  return kind === 'campaign' ? '#8b5cf6' : kind === 'ioc' ? '#f59e0b' : '#0ea5e9';
                }}
                className="!rounded-lg !border !border-slate-200"
              />
            </ReactFlow>
          </div>
        ) : (
          <div className="px-4 py-10 text-center text-xs text-slate-500">No graph nodes are available for this campaign.</div>
        )}
      </div>
    </Card>
  );
}

export function CampaignDetailPage() {
  const { campaignId = '' } = useParams();
  const { can } = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const canManage = can('manage_campaigns');

  const [editOpen, setEditOpen] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [status, setStatus] = useState('potential');
  const [addOpen, setAddOpen] = useState(false);
  const [memberId, setMemberId] = useState('');
  const [memberReason, setMemberReason] = useState('');
  const [addError, setAddError] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<CampaignMember | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);

  const detailQuery = useQuery({
    queryKey: ['campaign', campaignId],
    queryFn: ({ signal }) => api.get<CampaignDetailResponse>(`/campaigns/${campaignId}`, signal),
    enabled: Boolean(campaignId),
  });

  const detail = detailQuery.data;
  const campaign = detail?.campaign;

  useEffect(() => {
    if (!campaign) return;
    setName(campaign.campaign_name);
    setDescription(campaign.description ?? '');
    setStatus(campaign.status);
  }, [campaign]);

  const updateMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) => api.patch<unknown>(`/campaigns/${campaignId}`, payload),
    onSuccess: () => {
      setEditOpen(false);
      void queryClient.invalidateQueries({ queryKey: ['campaign', campaignId] });
      void queryClient.invalidateQueries({ queryKey: ['campaign-graph', campaignId] });
      void queryClient.invalidateQueries({ queryKey: ['campaigns'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
    },
  });

  const addMutation = useMutation({
    mutationFn: (payload: { investigation_id: string; reason?: string }) =>
      api.post<{ message: string }>(`/campaigns/${campaignId}/members`, payload),
    onSuccess: () => {
      setAddOpen(false);
      setMemberId('');
      setMemberReason('');
      setAddError(null);
      void queryClient.invalidateQueries({ queryKey: ['campaign', campaignId] });
      void queryClient.invalidateQueries({ queryKey: ['campaign-graph', campaignId] });
      void queryClient.invalidateQueries({ queryKey: ['campaigns'] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    },
    onError: (error) => setAddError(errorMessage(error)),
  });

  const removeMutation = useMutation({
    mutationFn: (investigationId: string) =>
      api.delete<{ message: string }>(`/campaigns/${campaignId}/members/${investigationId}`),
    onSuccess: () => {
      const wasLast = (detail?.members.length ?? 0) <= 1;
      setRemoveTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['campaigns'] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      if (wasLast) {
        navigate('/campaigns', { replace: true });
      } else {
        void queryClient.invalidateQueries({ queryKey: ['campaign', campaignId] });
        void queryClient.invalidateQueries({ queryKey: ['campaign-graph', campaignId] });
      }
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => api.delete<{ message: string }>(`/campaigns/${campaignId}`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['campaigns'] });
      void queryClient.invalidateQueries({ queryKey: ['investigations'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      navigate('/campaigns', { replace: true });
    },
  });

  if (detailQuery.isLoading) return <LoadingState label="Loading campaign…" />;
  if (detailQuery.isError || !detail || !campaign) {
    return (
      <div>
        <PageHeader title="Campaign not found" description="This campaign may have been removed by a rebuild or delete, or the link is invalid." />
        {detailQuery.isError ? <ErrorAlert message={errorMessage(detailQuery.error)} onRetry={() => void detailQuery.refetch()} /> : null}
        <div className="mt-3">
          <Link to="/campaigns" className="link inline-flex items-center gap-1 text-sm">
            <ArrowLeft className="h-4 w-4" /> Back to campaigns
          </Link>
        </div>
      </div>
    );
  }

  const dirty =
    name.trim() !== campaign.campaign_name ||
    description.trim() !== (campaign.description ?? '') ||
    status !== campaign.status;

  function saveCampaign() {
    const trimmedName = name.trim();
    if (trimmedName.length < 2) return;
    const payload: Record<string, unknown> = {};
    if (trimmedName !== campaign?.campaign_name) payload.campaign_name = trimmedName;
    if (description.trim() !== (campaign?.description ?? '')) payload.description = description.trim();
    if (status !== campaign?.status) payload.status = status;
    if (Object.keys(payload).length) updateMutation.mutate(payload);
  }

  function submitMember() {
    const value = memberId.trim();
    if (!value) {
      setAddError('Enter the UUID of an investigation with completed analysis.');
      return;
    }
    setAddError(null);
    addMutation.mutate({ investigation_id: value, reason: memberReason.trim() || undefined });
  }

  const memberCount = detail.members.length;
  const maxRisk = detail.risk_summary.max_risk_score ?? 0;
  const avgRisk = detail.risk_summary.avg_risk_score ?? 0;

  return (
    <div>
      <div className="mb-3 flex items-center gap-1.5 text-xs text-slate-500">
        <Link to="/campaigns" className="inline-flex items-center gap-1 hover:text-slate-800">
          <ArrowLeft className="h-3.5 w-3.5" /> Campaign Intelligence
        </Link>
        <span>/</span>
        <span className="font-mono text-slate-700">{campaign.campaign_number}</span>
      </div>

      <PageHeader
        eyebrow="Campaign cluster"
        title={campaign.campaign_name}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <span className="font-mono">{campaign.campaign_number}</span>
            <span>·</span>
            <span>{memberCount} member investigation{memberCount === 1 ? '' : 's'}</span>
            <span>·</span>
            <span>confidence {formatPercent(campaign.confidence)}</span>
            {campaign.description ? <span className="block w-full text-slate-600">{campaign.description}</span> : null}
          </span>
        }
        actions={
          <>
            <Button variant="outline" onClick={() => void detailQuery.refetch()} loading={detailQuery.isFetching && !detailQuery.isLoading}>
              Refresh
            </Button>
            {canManage ? (
              <>
                <Button variant="outline" onClick={() => setEditOpen((value) => !value)}>
                  <Pencil className="h-4 w-4" aria-hidden="true" /> {editOpen ? 'Close editor' : 'Edit campaign'}
                </Button>
                <Button variant="outline" onClick={() => { setAddError(null); setAddOpen(true); }}>
                  <UserPlus className="h-4 w-4" aria-hidden="true" /> Add member
                </Button>
              </>
            ) : null}
            {canManage ? (
              <Button variant="outline" className="text-rose-600 hover:bg-rose-50" onClick={() => setDeleteOpen(true)}>
                <Trash2 className="h-4 w-4" aria-hidden="true" /> Delete
              </Button>
            ) : null}
          </>
        }
      />

      <div className="space-y-4">
        {!canManage ? (
          <Notice tone="slate">Your role has read-only access to campaigns. Analysts and administrators can edit clusters and manage membership.</Notice>
        ) : null}
        {removeMutation.isError ? <ErrorAlert title="Could not remove member" message={errorMessage(removeMutation.error)} /> : null}
        {deleteMutation.isError ? <ErrorAlert title="Could not delete campaign" message={errorMessage(deleteMutation.error)} /> : null}

        {editOpen && canManage ? (
          <Card>
            <CardHeader>
              <CardTitle>Edit campaign details</CardTitle>
              <p className="mt-0.5 text-xs text-slate-500">Manual edits are recorded in the audit trail. A rebuild resets titles, descriptions and statuses.</p>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="grid gap-3 md:grid-cols-3">
                <div className="md:col-span-2">
                  <Label htmlFor="campaign-name">Campaign name</Label>
                  <Input id="campaign-name" value={name} onChange={(event) => setName(event.target.value)} maxLength={255} disabled={updateMutation.isPending} />
                </div>
                <div>
                  <Label htmlFor="campaign-edit-status">Status</Label>
                  <Select id="campaign-edit-status" value={status} onChange={(event) => setStatus(event.target.value)} disabled={updateMutation.isPending}>
                    {STATUS_OPTIONS.map((option) => <option key={option} value={option}>{titleCase(option)}</option>)}
                  </Select>
                </div>
              </div>
              <div>
                <Label htmlFor="campaign-description">Analyst description / assessment notes</Label>
                <Textarea
                  id="campaign-description"
                  value={description}
                  onChange={(event) => setDescription(event.target.value)}
                  maxLength={4000}
                  placeholder="Describe why this cluster is being tracked, what was verified, and the recommended response."
                  disabled={updateMutation.isPending}
                />
              </div>
              {updateMutation.isError ? <ErrorAlert message={errorMessage(updateMutation.error)} /> : null}
              <div className="flex flex-wrap items-center justify-end gap-2">
                <span className="mr-auto text-[11px] text-slate-500">Up to 4,000 characters.</span>
                <Button
                  variant="outline"
                  disabled={updateMutation.isPending}
                  onClick={() => {
                    setName(campaign.campaign_name);
                    setDescription(campaign.description ?? '');
                    setStatus(campaign.status);
                    setEditOpen(false);
                  }}
                >
                  <X className="h-4 w-4" aria-hidden="true" /> Cancel
                </Button>
                <Button loading={updateMutation.isPending} disabled={!dirty || name.trim().length < 2} onClick={saveCampaign}>
                  <Save className="h-4 w-4" aria-hidden="true" /> Save changes
                </Button>
              </div>
            </CardContent>
          </Card>
        ) : null}

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardContent>
              <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Status</p>
              <div className="mt-1.5"><StatusBadge value={campaign.status} /></div>
            </CardContent>
          </Card>
          <Card>
            <CardContent>
              <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Severity</p>
              <div className="mt-1.5"><SeverityBadge severity={campaign.severity} /></div>
            </CardContent>
          </Card>
          <Card>
            <CardContent>
              <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Risk score range</p>
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <RiskScoreBadge score={maxRisk} />
                <span className="text-[11px] text-slate-500">avg {Math.round(avgRisk)}</span>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent>
              <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Observed window</p>
              <p className="mt-1 text-xs text-slate-800">{formatDate(campaign.first_seen, false)}</p>
              <p className="text-[11px] text-slate-500">to {formatDate(campaign.last_seen, false)}</p>
            </CardContent>
          </Card>
        </div>

        <Notice tone="amber" className="flex items-start gap-2">
          <Radar className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{detail.grouping_notice}</span>
        </Notice>

        <div className="grid gap-4 xl:grid-cols-3">
          <Card className="xl:col-span-2">
            <CardHeader className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle>Member investigations ({memberCount})</CardTitle>
                <p className="mt-0.5 text-xs text-slate-500">
                  One campaign per investigation. Members require completed analysis and are linked by a stored correlation reason.
                </p>
              </div>
              {canManage ? (
                <Button size="sm" variant="outline" onClick={() => { setAddError(null); setAddOpen(true); }}>
                  <UserPlus className="h-3.5 w-3.5" aria-hidden="true" /> Add member
                </Button>
              ) : null}
            </CardHeader>
            <div className="table-wrap">
              {memberCount ? (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Investigation</th>
                      <th>Risk</th>
                      <th>Workflow</th>
                      <th>Correlation reason</th>
                      <th>Confidence</th>
                      {canManage ? <th className="text-right">Actions</th> : null}
                    </tr>
                  </thead>
                  <tbody>
                    {detail.members.map((member) => {
                      const inv = member.investigation;
                      return (
                        <tr key={member.investigation_id}>
                          <td className="max-w-[20rem]">
                            <Link to={`/investigations/${member.investigation_id}`} className="link text-xs font-semibold">
                              {inv?.investigation_number ?? member.investigation_id.slice(0, 8)}
                            </Link>
                            <p className="mt-0.5 truncate text-xs text-slate-700" title={inv?.email_subject}>
                              {inv?.email_subject || '(subject unavailable)'}
                            </p>
                            {inv ? (
                              <p className="mt-0.5 truncate font-mono text-[11px] text-slate-400" title={inv.sender}>{inv.sender || '—'}</p>
                            ) : null}
                            {member.signals?.manual ? <span className="mt-1 inline-block rounded-full border border-violet-200 bg-violet-50 px-1.5 py-0.5 text-[10px] font-medium text-violet-700">Manually added</span> : null}
                          </td>
                          <td>
                            {inv ? <RiskScoreBadge score={inv.risk_score} severity={inv.severity} /> : <span className="text-xs text-slate-400">—</span>}
                          </td>
                          <td>
                            {inv ? (
                              <div className="flex flex-col items-start gap-1">
                                <StatusBadge value={inv.status} />
                                <StatusBadge value={inv.analysis_status} />
                              </div>
                            ) : (
                              <span className="text-xs text-slate-400">—</span>
                            )}
                          </td>
                          <td className="max-w-[20rem] text-xs leading-relaxed text-slate-600">
                            {member.correlation_reason || '—'}
                            {member.signals && Object.keys(member.signals).length ? (
                              <div className="mt-1.5">
                                <JsonBlock value={member.signals} label="Correlation signals" maxHeight="max-h-40" />
                              </div>
                            ) : null}
                          </td>
                          <td className="whitespace-nowrap text-xs font-semibold tabular-nums text-slate-800">
                            {formatPercent(member.confidence)}
                          </td>
                          {canManage ? (
                            <td className="text-right">
                              <Button
                                size="sm"
                                variant="outline"
                                className="text-rose-600 hover:bg-rose-50"
                                onClick={() => setRemoveTarget(member)}
                              >
                                Remove
                              </Button>
                            </td>
                          ) : null}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                <p className="px-4 py-10 text-center text-sm text-slate-500">This campaign has no members.</p>
              )}
            </div>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Fingerprint className="h-4 w-4 text-slate-500" aria-hidden="true" /> Shared indicators ({detail.shared_indicators.length})
              </CardTitle>
              <p className="mt-0.5 text-xs text-slate-500">Indicators present in two or more member investigations.</p>
            </CardHeader>
            <CardContent>
              {detail.shared_indicators.length ? (
                <ul className="space-y-2">
                  {detail.shared_indicators.map((indicator) => (
                    <li key={indicator.id} className="rounded-lg border border-slate-200 p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <span className="rounded-full border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                          {titleCase(indicator.indicator_type)}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <span className="rounded-full bg-violet-50 px-1.5 py-0.5 text-[10px] font-semibold text-violet-700">
                            {indicator.member_count ?? indicator.occurrences} members
                          </span>
                          <SeverityBadge severity={indicator.risk_level} />
                        </div>
                      </div>
                      <Link to={`/iocs/${indicator.id}`} className="link mt-1.5 block break-all font-mono text-[11px]">
                        {indicator.indicator_value}
                      </Link>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="py-6 text-center text-xs leading-relaxed text-slate-500">
                  No indicator is shared by two or more members. Membership may be based on sender, subject wording, content patterns or manual
                  grouping.
                </p>
              )}
            </CardContent>
          </Card>
        </div>

        <CampaignGraphView campaignId={campaignId} campaignName={campaign.campaign_name} />
      </div>

      <ConfirmDialog
        open={Boolean(removeTarget)}
        onOpenChange={(open) => {
          if (!open) setRemoveTarget(null);
        }}
        title="Remove investigation from campaign?"
        description={
          <>
            <p>The investigation itself is kept and all analysis findings remain intact. Only the campaign membership link is removed.</p>
            {memberCount <= 1 ? (
              <p className="mt-2 font-medium text-rose-700">This is the last member; the campaign cluster will be deleted automatically.</p>
            ) : null}
          </>
        }
        confirmLabel="Remove member"
        destructive
        loading={removeMutation.isPending}
        onConfirm={() => {
          if (removeTarget) removeMutation.mutate(removeTarget.investigation_id);
        }}
      />

      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title="Delete this campaign?"
        description="The campaign cluster and its membership links are permanently deleted. Member investigations and their findings are kept."
        confirmLabel="Delete campaign"
        destructive
        loading={deleteMutation.isPending}
        onConfirm={() => deleteMutation.mutate()}
      />

      {addOpen && canManage ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <button type="button" aria-label="Close add member dialog" className="absolute inset-0 bg-slate-950/50" onClick={() => setAddOpen(false)} />
          <div role="dialog" aria-modal="true" aria-labelledby="add-member-title" className="relative w-full max-w-lg rounded-xl border border-slate-200 bg-white shadow-2xl">
            <div className="flex items-start justify-between gap-2 border-b border-slate-100 px-5 py-4">
              <div>
                <h2 id="add-member-title" className="text-base font-semibold text-slate-950">Add investigation to campaign</h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-500">
                  Enter the UUID of an investigation with completed analysis. Each investigation can belong to only one campaign.
                </p>
              </div>
              <button type="button" aria-label="Close" className="rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700" onClick={() => setAddOpen(false)}>
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 px-5 py-4">
              <div>
                <Label htmlFor="add-member-id">Investigation UUID</Label>
                <Input
                  id="add-member-id"
                  value={memberId}
                  onChange={(event) => setMemberId(event.target.value)}
                  placeholder="e.g. 6f1c2d0e-3b4a-4c5d-8e9f-0a1b2c3d4e5f"
                  className="font-mono text-xs"
                  disabled={addMutation.isPending}
                />
                <p className="mt-1 text-[11px] text-slate-500">
                  Find the UUID in the browser address bar when viewing an investigation. Investigation numbers cannot be used here.
                </p>
              </div>
              <div>
                <Label htmlFor="add-member-reason">Reason for grouping (optional)</Label>
                <Textarea
                  id="add-member-reason"
                  value={memberReason}
                  onChange={(event) => setMemberReason(event.target.value)}
                  placeholder="Explain the shared infrastructure, targeting or content pattern that justifies grouping."
                  className="min-h-[84px]"
                  maxLength={1000}
                  disabled={addMutation.isPending}
                />
              </div>
              {addError ? (
                <ErrorAlert
                  title={addError.toLowerCase().includes('already grouped') ? 'Investigation is already in another campaign' : 'Could not add member'}
                  message={addError}
                />
              ) : null}
            </div>
            <div className="flex justify-end gap-2 border-t border-slate-100 bg-slate-50/70 px-5 py-3">
              <Button variant="outline" onClick={() => setAddOpen(false)} disabled={addMutation.isPending}>Cancel</Button>
              <Button loading={addMutation.isPending} disabled={!memberId.trim()} onClick={submitMember}>
                <UserPlus className="h-4 w-4" aria-hidden="true" /> Add investigation
              </Button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
