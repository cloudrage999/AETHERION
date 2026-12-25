import { useQuery } from "@tanstack/react-query";
import { Background, BackgroundVariant, Controls, Handle, MarkerType, MiniMap, Position, ReactFlow, type Edge as FlowEdge, type Node, type NodeProps } from "@xyflow/react";
import { Graph as DGraph, layout } from "@dagrejs/dagre";
import { ExternalLink, History, Network, X } from "lucide-react";
import { lazy, memo, Suspense, useMemo, useState } from "react";
import { Link } from "react-router";
import { api, qs } from "@/lib/api";
import { entityStyle } from "@/lib/entityStyle";
import { dateTime, humanize } from "@/lib/format";
import { useOrg } from "@/lib/org";
import type { Graph, GraphNode, Impact } from "@/lib/types";
import { ImpactView } from "@/components/ImpactView";
import { Badge, Button, cx, Empty, ErrorBox, PageHeader, SimulatedBadge, Spinner } from "@/components/ui";

type NodeData = GraphNode & { highlight: "target" | "impacted" | "dim" | "none"; [k: string]: unknown };
const W = 210;
const H = 54;

const EntityNode = memo(function EntityNode({ data, selected }: NodeProps<Node<NodeData>>) {
  const st = entityStyle(data.type);
  return (
    <div
      className={cx(
        "flex w-[210px] items-center gap-2.5 rounded-xl border bg-ink-900/95 px-3 py-2 shadow-lg backdrop-blur transition",
        selected || data.highlight === "target" ? "border-aether-400/70 shadow-[0_0_24px_-4px_rgb(34_211_238/0.5)]" : data.highlight === "impacted" ? "border-amber-400/60 shadow-[0_0_20px_-6px_rgb(251_191_36/0.5)]" : "border-white/10",
        data.highlight === "dim" && "opacity-30",
        data.lifecycle_state === "missing" && "border-dashed",
      )}
    >
      <Handle type="target" position={Position.Left} className="!size-1.5 !border-0 !bg-ink-500" />
      <span className="grid size-8 shrink-0 place-items-center rounded-lg" style={{ background: `${st.color}1f`, boxShadow: `inset 0 0 0 1px ${st.color}40` }}>
        <st.icon className="size-4" style={{ color: st.color }} />
      </span>
      <div className="min-w-0 leading-tight">
        <div className="truncate text-[12.5px] font-medium text-white">{data.name}</div>
        <div className="truncate font-mono text-[10px] text-ink-400">{data.type}{data.simulated ? " · sim" : ""}</div>
      </div>
      <Handle type="source" position={Position.Right} className="!size-1.5 !border-0 !bg-ink-500" />
    </div>
  );
});
const nodeTypes = { entity: EntityNode };
// The 3D view is optional and loaded only when asked for (CAP-UXW-006).
const Graph3D = lazy(() => import("@/components/Graph3D"));

function layoutGraph(g: Graph): { nodes: Node<NodeData>[]; edges: FlowEdge[] } {
  const d = new DGraph();
  d.setGraph({ rankdir: "LR", nodesep: 22, ranksep: 90, marginx: 20, marginy: 20 });
  d.setDefaultEdgeLabel(() => ({}));
  g.nodes.forEach((n) => d.setNode(n.id, { width: W, height: H }));
  // Lay out with dependency direction: dependents on the left of what they depend on.
  g.edges.forEach((e) => d.setEdge(e.src, e.dst));
  layout(d);
  const nodes = g.nodes.map((n) => {
    const p = d.node(n.id);
    return { id: n.id, type: "entity", position: { x: (p?.x ?? 0) - W / 2, y: (p?.y ?? 0) - H / 2 }, data: { ...n, highlight: "none" as const } };
  });
  const edges: FlowEdge[] = g.edges.map((e) => {
    const inferred = e.method === "inferred";
    const color = e.type === "depends_on" ? "#22d3ee" : e.type === "contains" ? "#6b7794" : "#a78bfa";
    return {
      id: e.id, source: e.src, target: e.dst, type: "smoothstep",
      animated: e.type === "depends_on",
      label: e.type === "contains" ? undefined : `${e.type}${e.confidence < 1 ? ` · ${Math.round(e.confidence * 100)}%` : ""}`,
      labelStyle: { fill: "#98a2bb", fontSize: 10, fontFamily: "JetBrains Mono Variable" },
      labelBgStyle: { fill: "#0a0f1a" },
      style: { stroke: color, strokeWidth: 1.5, strokeOpacity: e.type === "contains" ? 0.45 : 0.85, strokeDasharray: inferred ? "4 4" : undefined },
      markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
    };
  });
  return { nodes, edges };
}

export default function GraphPage() {
  const { slug, base } = useOrg();
  const [asOf, setAsOf] = useState<string | null>(null);
  const [hours, setHours] = useState(0);
  const [typeFilter, setTypeFilter] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [view, setView] = useState<"2d" | "3d">("2d");

  const g = useQuery({
    queryKey: [slug, "graph", asOf, typeFilter],
    queryFn: () => api.get<Graph>(`/orgs/${slug}/graph${qs({ as_of: asOf, type: typeFilter, limit: 1500 })}`),
    placeholderData: (prev) => prev,
  });
  const impact = useQuery({
    queryKey: [slug, "impact", selected],
    queryFn: () => api.get<Impact>(`/orgs/${slug}/entities/${selected}/impact`),
    enabled: !!selected && !asOf,
  });

  const laid = useMemo(() => (g.data ? layoutGraph(g.data) : { nodes: [], edges: [] }), [g.data]);
  const nodes = useMemo(() => {
    if (!impact.data || !selected) return laid.nodes;
    const hit = new Set(impact.data.impacted.map((n) => n.id));
    return laid.nodes.map((n) => ({ ...n, selected: n.id === selected, data: { ...n.data, highlight: n.id === selected ? "target" as const : hit.has(n.id) ? "impacted" as const : "dim" as const } }));
  }, [laid.nodes, impact.data, selected]);
  const types = useMemo(() => [...new Set(g.data?.nodes.map((n) => n.type) ?? [])].sort(), [g.data]);
  const selNode = g.data?.nodes.find((n) => n.id === selected);
  const impactedSet = useMemo(() => (impact.data && selected ? new Set(impact.data.impacted.map((n) => n.id)) : null), [impact.data, selected]);

  const applyHours = (h: number) => {
    setHours(h);
    setAsOf(h === 0 ? null : new Date(Date.now() - h * 3600_000).toISOString());
  };

  return (
    <div className="flex h-[calc(100dvh-7.5rem)] flex-col">
      <PageHeader
        icon={<Network className="size-5" />}
        title="Resource Graph"
        subtitle="Entities and evidence-backed relationships. Select a node to see its blast radius."
        actions={
          <div className="flex items-center gap-2">
          <div role="group" aria-label="Graph view" className="flex rounded-lg border border-white/10 p-0.5 text-xs">
            {(["2d", "3d"] as const).map((v) => (
              <button key={v} type="button" aria-pressed={view === v} onClick={() => setView(v)}
                className={cx("rounded-md px-2.5 py-1 font-medium", view === v ? "bg-white/10 text-white" : "text-ink-400 hover:text-white")}>{v.toUpperCase()}</button>
            ))}
          </div>
          <select aria-label="Entity type" className="input h-8 w-48 text-xs" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
            <option value="">All types</option>
            {types.map((t) => <option key={t}>{t}</option>)}
          </select>
          </div>
        }
      />
      <div className="panel relative flex-1 overflow-hidden">
        {g.isPending ? <Spinner label="Loading graph…" /> : g.error ? <div className="p-4"><ErrorBox error={g.error} /></div> : g.data.nodes.length === 0 ? (
          <Empty icon={<Network className="size-5" />} title={asOf ? "Nothing existed at that time" : "The graph is empty"}>Connect a system and run discovery to populate the graph.</Empty>
        ) : view === "3d" ? (
          <Suspense fallback={<Spinner label="Loading 3D view…" />}>
            <Graph3D graph={g.data} selected={selected} impacted={impactedSet} onSelect={setSelected} />
          </Suspense>
        ) : (
          <ReactFlow dir="ltr"
            nodes={nodes}
            edges={laid.edges}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.15 }}
            minZoom={0.15}
            nodesConnectable={false}
            onNodeClick={(_, n) => setSelected(n.id)}
            onPaneClick={() => setSelected(null)}
            proOptions={{ hideAttribution: true }}
            forceColorMode="dark"
          >
            <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="rgba(255,255,255,0.07)" />
            <Controls showInteractive={false} position="bottom-left" />
            <MiniMap pannable zoomable nodeColor={(n) => entityStyle((n.data as unknown as NodeData).type).color} maskColor="rgba(5,7,13,0.7)" position="bottom-right" />
          </ReactFlow>
        )}

        <div className="absolute start-3 top-3 flex flex-wrap items-center gap-2">
          <Legend />
          {g.data?.truncated && <Badge tone="warning">truncated</Badge>}
          {g.isFetching && <Badge tone="info">updating…</Badge>}
        </div>

        <div className="panel absolute bottom-3 left-1/2 w-[min(560px,calc(100%-2rem))] -translate-x-1/2 bg-ink-900/90 px-4 py-3">
          <div className="mb-1.5 flex items-center justify-between text-[11px]">
            <span className="flex items-center gap-1.5 font-semibold uppercase tracking-wider text-ink-400"><History className="size-3.5" /> Time machine</span>
            <span className={cx("font-mono", asOf ? "text-nebula-300" : "text-emerald-300")}>{asOf ? `as of ${dateTime(asOf)}` : "live"}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-[10px] text-ink-500">-72h</span>
            <input type="range" min={0} max={72} step={1} value={72 - hours} onChange={(e) => applyHours(72 - Number(e.target.value))} className="flex-1 accent-aether-400" aria-label="Graph time" />
            <span className="text-[10px] text-ink-500">now</span>
            {asOf && <Button size="sm" variant="ghost" onClick={() => applyHours(0)}>Back to live</Button>}
          </div>
        </div>

        {selNode && (
          <aside className="panel absolute bottom-3 end-3 top-3 w-[min(440px,calc(100%-1.5rem))] animate-fade-in overflow-y-auto bg-ink-900/95">
            <header className="sticky top-0 z-10 flex items-start justify-between gap-3 border-b border-white/[0.06] bg-ink-900/95 px-4 py-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2"><span className="truncate font-semibold text-white">{selNode.name}</span>{selNode.simulated && <SimulatedBadge />}</div>
                <div className="font-mono text-[11px] text-ink-400">{selNode.type} · {humanize(selNode.lifecycle_state)}</div>
              </div>
              <div className="flex items-center gap-1">
                <Link to={`${base}/inventory/${selNode.id}`} className="rounded-md p-1.5 text-ink-400 hover:bg-white/10 hover:text-white" title="Open entity"><ExternalLink className="size-4" /></Link>
                <button onClick={() => setSelected(null)} className="rounded-md p-1.5 text-ink-400 hover:bg-white/10 hover:text-white"><X className="size-4" /></button>
              </div>
            </header>
            <div className="p-4">
              {asOf ? <p className="text-[13px] text-ink-400">Blast radius is computed on the live graph. Return to live to see impact.</p> : impact.isPending ? <Spinner /> : impact.error ? <ErrorBox error={impact.error} /> : <ImpactView impact={impact.data} base={base} />}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}

function Legend() {
  const items = [
    ["depends_on", "#22d3ee", false],
    ["contains", "#6b7794", false],
    ["inferred", "#a78bfa", true],
  ] as const;
  return (
    <div className="panel flex items-center gap-3 bg-ink-900/85 px-3 py-1.5 text-[11px] text-ink-300">
      {items.map(([l, c, dashed]) => (
        <span key={l} className="flex items-center gap-1.5">
          <svg width="18" height="6"><line x1="0" y1="3" x2="18" y2="3" stroke={c} strokeWidth="2" strokeDasharray={dashed ? "3 3" : undefined} /></svg>
          {l}
        </span>
      ))}
    </div>
  );
}
