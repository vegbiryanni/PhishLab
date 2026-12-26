import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  Background,
  Handle,
  Position,
  ReactFlow,
  type Node,
  type NodeProps,
  type ReactFlowInstance,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Fingerprint, FolderKanban, Mail, Maximize, Minus, Plus, Scan, X } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatPercent, middleTruncate, normalizeSeverity } from '../../lib/format';
import { indicatorTypeShortLabel } from '../../lib/intel';
import { SEVERITY_DOT_TOKENS } from '../../lib/severity';
import { Button, Card, EmptyState, ErrorAlert, Input, Label, LoadingState, Select } from '../../components/ui';
import { SeverityBadge } from '../../components/shared';
import type { CampaignDetailResponse, CampaignGraphResponse, GraphNode } from '../../types';

type EvidenceNode = Node<{ item: GraphNode; active: boolean; related: boolean; muted: boolean }, 'evidence'>;

function kind(item: GraphNode) {
  return item.type === 'campaign'
    ? 'Campaign'
    : item.type === 'investigation'
      ? 'Investigation'
      : indicatorTypeShortLabel(item.data.indicator_type);
}
function caption(item: GraphNode) {
  return item.type === 'ioc' ? item.data.value || item.label : item.label;
}
function Evidence({ data: { item, active, related, muted } }: NodeProps<EvidenceNode>) {
  const root = item.type === 'campaign',
    ioc = item.type === 'ioc';
  const Icon = root ? FolderKanban : ioc ? Fingerprint : Mail;
  const tone = root ? 'text-campaign' : ioc ? 'text-accent' : 'text-fg-secondary';
  return (
    <div
      title={caption(item)}
      className={`w-[208px] rounded-card border bg-panel shadow-panel ${ioc ? 'flex h-9 items-center gap-2 px-2' : 'h-[76px] px-3 py-2'} ${
        active ? 'border-accent ring-2 ring-accent/40' : related ? 'border-accent' : 'border-line-strong'
      } ${muted ? 'opacity-50' : ''}`}
    >
      {!root && (
        <Handle
          type="target"
          position={Position.Left}
          style={{ background: 'rgb(var(--pl-accent))', border: 0 }}
        />
      )}
      <div className={`flex items-center gap-1.5 text-xs font-medium ${tone}`}>
        {!ioc && <Icon size={14} />}
        {kind(item)}
        {!ioc && (
          <span className="ml-auto flex items-center gap-1 text-2xs text-fg-muted">
            <span
              className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT_TOKENS[normalizeSeverity(item.data.severity)]}`}
            />
            {item.data.severity}
          </span>
        )}
      </div>
      <div className={`truncate font-mono text-xs font-semibold text-fg ${ioc ? '' : 'mt-1'}`}>
        {middleTruncate(caption(item), ioc ? 18 : 24)}
      </div>
      {!ioc && (
        <div className="truncate text-2xs text-fg-muted">
          {root ? item.data.campaign_number : item.data.subject}
        </div>
      )}
      {!ioc && (
        <Handle
          type="source"
          position={Position.Right}
          style={{ background: 'rgb(var(--pl-accent))', border: 0 }}
        />
      )}
    </div>
  );
}
const nodeTypes = { evidence: Evidence };
const fitOptions = { padding: 0.12, maxZoom: 1.1 };

function EvidenceMap({ graph, detail }: { graph: CampaignGraphResponse; detail: CampaignDetailResponse }) {
  const host = useRef<HTMLDivElement>(null);
  const [flow, setFlow] = useState<ReactFlowInstance<EvidenceNode>>();
  const [search, setSearch] = useState('');
  const [type, setType] = useState('');
  const [selected, select] = useState('');
  const [table, setTable] = useState(false);
  const [full, setFull] = useState(false);
  const [screenError, setScreenError] = useState(false);
  const types = Array.from(
    new Set<string>(graph.nodes.filter((n) => n.type === 'ioc').map((n) => n.data.indicator_type)),
  );
  const { visible, links, lookup } = useMemo(() => {
    const query = search.trim().toLowerCase();
    const eligible = graph.nodes.filter((n) => n.type !== 'ioc' || !type || n.data.indicator_type === type);
    const lookup = new Map(eligible.map((n) => [n.id, n]));
    const hits = new Set(
      eligible
        .filter((n) =>
          [n.label, n.data.subject, n.data.sender, n.data.value, n.data.campaign_number].some(
            (value) => typeof value === 'string' && value.toLowerCase().includes(query),
          ),
        )
        .map((n) => n.id),
    );
    const links = graph.edges.filter(
      (e) => lookup.has(e.source) && lookup.has(e.target) && (!query || hits.has(e.source) || hits.has(e.target)),
    );
    const included = new Set([...hits, ...links.flatMap((e) => [e.source, e.target])]);
    return { visible: eligible.filter((n) => included.has(n.id)), links, lookup };
  }, [graph, search, type]);
  const active = visible.find((n) => n.id === selected);
  const neighbors = new Set(
    links
      .filter((e) => e.source === active?.id || e.target === active?.id)
      .map((e) => (e.source === selected ? e.target : e.source)),
  );
  const columns = ['campaign', 'investigation', 'ioc'].map((key) => visible.filter((n) => n.type === key));
  // Compact IOC rows keep a dozen shared values readable at the initial zoom.
  const pitch = [98, 98, 44];
  const nodes: EvidenceNode[] = columns.flatMap((column, x) =>
    column.map((item, y) => ({
      id: item.id,
      type: 'evidence',
      selected: item.id === selected,
      ariaLabel: `${kind(item)}: ${caption(item)}`,
      position: { x: x * 294, y: (y - (column.length - 1) / 2) * pitch[x] - (x === 2 ? 18 : 38) },
      data: {
        item,
        active: item.id === selected,
        related: neighbors.has(item.id),
        muted: !!active && item.id !== selected && !neighbors.has(item.id),
      },
    })),
  );
  const edges = links.map(({ id, source, target }) => {
    const highlighted = !!active && (source === selected || target === selected);
    return {
      id,
      source,
      target,
      style: {
        stroke: highlighted ? 'rgb(var(--pl-accent))' : 'rgb(var(--pl-fg-muted))',
        strokeWidth: highlighted ? 2.5 : 1.4,
        opacity: active && !highlighted ? 0.22 : 0.9,
      },
    };
  });
  useEffect(() => {
    const change = () => setFull(document.fullscreenElement === host.current);
    document.addEventListener('fullscreenchange', change);
    return () => document.removeEventListener('fullscreenchange', change);
  }, []);
  useEffect(() => {
    if (!flow || table) return;
    const frame = requestAnimationFrame(() => void flow.fitView(fitOptions));
    return () => cancelAnimationFrame(frame);
  }, [flow, visible, full, table]);
  async function toggleFull() {
    try {
      if (full) await document.exitFullscreen();
      else await host.current?.requestFullscreen();
    } catch {
      setScreenError(true);
    }
  }
  function focusNode(id: string) {
    select(id);
    if (!table) void flow?.fitView({ nodes: [{ id }], maxZoom: 1 });
  }
  const member = detail.members.find((m) => m.investigation_id === active?.data.investigation_id);
  const indicator = detail.shared_indicators.find((i) => i.id === active?.data.indicator_id);
  const inspector = (
    <aside
      aria-label="Evidence inspector"
      className="min-w-0 space-y-3 overflow-y-auto border-t border-line bg-panel p-4 text-xs text-fg-secondary lg:border-l lg:border-t-0"
    >
      <div className="flex items-center justify-between gap-2">
        <h3 className="font-semibold text-fg">{active ? kind(active) : 'Evidence inspector'}</h3>
        {active && (
          <Button size="sm" variant="ghost" aria-label="Clear selection" onClick={() => select('')}>
            <X size={15} />
          </Button>
        )}
      </div>
      {active ? (
        <>
          <p className="break-all font-mono text-xs font-medium text-fg">
            {indicator?.indicator_value || caption(active)}
          </p>
          {active.type === 'campaign' && (
            <p>
              {formatPercent(detail.campaign.confidence)} confidence · {detail.campaign.status}
            </p>
          )}
          {active.data.severity && <SeverityBadge severity={active.data.severity} />}
          {member && (
            <div className="space-y-2 break-words leading-relaxed">
              <p>{member.investigation?.email_subject}</p>
              <p>{member.investigation?.sender}</p>
              <p>
                {member.signals?.manual
                  ? 'Manual link'
                  : member.signals?.seed
                    ? 'Seed investigation'
                    : 'Membership'}{' '}
                · {formatPercent(member.confidence)}
              </p>
              <p>{member.correlation_reason}</p>
              <Link className="link" to={`/investigations/${member.investigation_id}`}>
                Open investigation
              </Link>
            </div>
          )}
          {active.type === 'ioc' && active.data.indicator_id && (
            <>
              <p>Shared by {active.data.investigation_count} investigations</p>
              {indicator && <SeverityBadge severity={indicator.risk_level} />}
              <Link className="link block" to={`/iocs/${active.data.indicator_id}`}>
                Open indicator
              </Link>
            </>
          )}
          <h4 className="font-semibold text-fg">Visible connections ({neighbors.size})</h4>
          {visible
            .filter((n) => neighbors.has(n.id))
            .map((n) => (
              <button
                key={n.id}
                type="button"
                onClick={() => focusNode(n.id)}
                className="block w-full break-all rounded-control border border-line px-2 py-2 text-left hover:bg-panel-hover focus-visible:ring-2 focus-visible:ring-accent"
              >
                <span className="block text-2xs text-fg-muted">{kind(n)}</span>
                {caption(n)}
              </button>
            ))}
        </>
      ) : (
        <>
          <p className="leading-relaxed">
            Select a node to highlight its direct connections and inspect the stored evidence.
          </p>
          <div className="space-y-3 border-y border-line py-4">
            <p className="flex gap-2">
              <FolderKanban size={16} className="text-campaign" />
              Campaign
            </p>
            <p className="flex gap-2">
              <Mail size={16} />
              Investigations ({columns[1].length})
            </p>
            <p className="flex gap-2">
              <Fingerprint size={16} className="text-accent" />
              Shared indicators ({columns[2].length})
            </p>
          </div>
          <p>
            Search shows matching nodes and their direct neighbors. Use the table to inspect links by keyboard.
          </p>
          {!types.length && <p>No shared indicators in this graph.</p>}
        </>
      )}
    </aside>
  );
  return (
    <div ref={host} className={`min-w-0 overflow-auto bg-canvas ${full ? 'p-3' : ''}`}>
      <Card>
        <div className="flex flex-wrap items-end gap-2 border-b border-line p-3">
          <div className="min-w-0 flex-1 basis-48">
            <Label htmlFor="node-search">Search nodes</Label>
            <Input
              id="node-search"
              type="search"
              placeholder="Case, sender or indicator"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                select('');
              }}
            />
          </div>
          <div className="flex-1 basis-36">
            <Label htmlFor="node-type">Indicator type</Label>
            <Select
              id="node-type"
              value={type}
              onChange={(e) => {
                setType(e.target.value);
                select('');
              }}
            >
              <option value="">All types</option>
              {types.map((t) => (
                <option key={t} value={t}>
                  {indicatorTypeShortLabel(t)}
                </option>
              ))}
            </Select>
          </div>
          <div className="flex flex-wrap gap-1">
            <Button
              variant={table ? 'outline' : 'secondary'}
              aria-pressed={!table}
              onClick={() => setTable(false)}
            >
              Graph
            </Button>
            <Button variant={table ? 'secondary' : 'outline'} aria-pressed={table} onClick={() => setTable(true)}>
              Table
            </Button>
            {document.fullscreenEnabled && (
              <Button
                variant="outline"
                size="icon"
                aria-label={full ? 'Exit fullscreen' : 'Fullscreen'}
                onClick={() => void toggleFull()}
              >
                <Maximize size={16} />
              </Button>
            )}
          </div>
        </div>
        {screenError && (
          <p role="alert" className="p-2 text-xs text-critical">
            Fullscreen unavailable in this browser.
          </p>
        )}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-3 py-2">
          <p role="status" className="text-xs text-fg-secondary">
            {visible.length} nodes · {links.length} links
          </p>
          {!table && (
            <div className="flex gap-1">
              <Button size="sm" variant="outline" aria-label="Zoom out" onClick={() => void flow?.zoomOut()}>
                <Minus size={14} />
              </Button>
              <Button size="sm" variant="outline" aria-label="Zoom in" onClick={() => void flow?.zoomIn()}>
                <Plus size={14} />
              </Button>
              <Button size="sm" variant="outline" onClick={() => void flow?.fitView(fitOptions)}>
                <Scan size={14} />
                Fit view
              </Button>
            </div>
          )}
        </div>
        {!visible.length ? (
          <EmptyState
            title="No matching nodes"
            action={
              <Button
                onClick={() => {
                  setSearch('');
                  setType('');
                }}
              >
                Clear search and filters
              </Button>
            }
          />
        ) : (
          <div className="grid min-w-0 lg:grid-cols-[minmax(0,1fr)_17rem]">
            <div
              className={`relative min-w-0 overflow-auto bg-inset ${full ? 'h-[72vh]' : 'h-[26rem] lg:h-[32rem]'}`}
            >
              {table ? (
                <table className="data-table">
                  <caption className="sr-only">Campaign relationships</caption>
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Relationship</th>
                      <th>Target</th>
                    </tr>
                  </thead>
                  <tbody>
                    {links.map((edge) => {
                      const source = lookup.get(edge.source)!,
                        target = lookup.get(edge.target)!;
                      const cell = (n: GraphNode) => (
                        <td className="min-w-[9rem] max-w-xs">
                          <button className="link break-all text-left text-xs" onClick={() => select(n.id)}>
                            {caption(n)}
                          </button>
                        </td>
                      );
                      return (
                        <tr key={edge.id}>
                          {cell(source)}
                          <td className="text-xs">
                            {target.type === 'ioc' ? `Contains ${kind(target)}` : 'Has member'}
                          </td>
                          {cell(target)}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                <ReactFlow<EvidenceNode>
                  nodes={nodes}
                  edges={edges}
                  nodeTypes={nodeTypes}
                  onInit={setFlow}
                  style={{ backgroundColor: 'transparent' }}
                  fitView
                  fitViewOptions={fitOptions}
                  minZoom={0.025}
                  maxZoom={2}
                  nodesDraggable={false}
                  nodesConnectable={false}
                  edgesFocusable={false}
                  deleteKeyCode={null}
                  onPaneClick={() => select('')}
                  onNodeClick={(_, node) => select(node.id)}
                  onNodesChange={(changes) => {
                    for (const change of changes)
                      if (change.type === 'select' && change.selected) select(change.id);
                  }}
                >
                  <Background color="rgb(var(--pl-border-strong))" gap={18} size={1} />
                </ReactFlow>
              )}
              {table && !links.length && <EmptyState title="No relationships in this view" />}
            </div>
            <div className={`grid min-w-0 overflow-auto ${full ? 'max-h-[72vh]' : 'max-h-[32rem]'}`}>
              {inspector}
            </div>
          </div>
        )}
        <div className="space-y-1 border-t border-line px-4 py-3 text-xs leading-relaxed text-fg-muted">
          <p>{graph.note}</p>
          <p>
            The graph includes up to 24 shared indicators.{' '}
            <Link to="?view=indicators" className="link">
              View all {detail.shared_indicators.length}
            </Link>
          </p>
        </div>
      </Card>
    </div>
  );
}

export function RelationshipGraph({ detail }: { detail: CampaignDetailResponse }) {
  const id = detail.campaign.id;
  const query = useQuery({
    queryKey: ['campaign-graph', id],
    queryFn: ({ signal }) => api.get<CampaignGraphResponse>(`/campaigns/${id}/graph`, signal),
  });
  if (query.isLoading) return <LoadingState label="Loading relationships…" />;
  if (query.isError)
    return (
      <ErrorAlert
        title="Relationships unavailable"
        message={errorMessage(query.error)}
        onRetry={() => void query.refetch()}
      />
    );
  if (!query.data?.nodes.length) return <EmptyState title="No graph nodes available" />;
  return <EvidenceMap graph={query.data} detail={detail} />;
}
