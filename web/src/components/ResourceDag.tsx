import { Background, BackgroundVariant, Handle, MarkerType, Position, ReactFlow, type Edge, type Node, type NodeProps } from "@xyflow/react";
import { Graph as DGraph, layout } from "@dagrejs/dagre";
import { ArrowDownUp, Check, CircleDashed, Loader2, Trash2, TriangleAlert, X } from "lucide-react";
import { memo, useMemo } from "react";
import { humanize } from "@/lib/format";
import { cx } from "./ui";

export interface DagNode {
  id: string;
  title?: string;
  operation: string;
  provider?: string;
  dependsOn: string[];
  status?: string;
  teardown?: string | null;
  simulated?: boolean;
}

type Data = DagNode & { order: number; [k: string]: unknown };
const W = 236;
const H = 66;

const tone: Record<string, { ring: string; glow: string; icon: typeof Check; text: string; spin?: boolean }> = {
  pending: { ring: "border-white/10", glow: "", icon: CircleDashed, text: "text-ink-400" },
  applying: { ring: "border-aether-400/70", glow: "shadow-[0_0_26px_-6px_rgb(34_211_238/0.6)]", icon: Loader2, text: "text-aether-300", spin: true },
  applied: { ring: "border-emerald-400/60", glow: "shadow-[0_0_22px_-8px_rgb(52_211_153/0.6)]", icon: Check, text: "text-emerald-300" },
  failed: { ring: "border-rose-400/70", glow: "shadow-[0_0_22px_-6px_rgb(251_113_133/0.6)]", icon: X, text: "text-rose-300" },
  skipped: { ring: "border-dashed border-white/15", glow: "", icon: CircleDashed, text: "text-ink-500" },
  tearing_down: { ring: "border-amber-400/70", glow: "shadow-[0_0_26px_-6px_rgb(251_191_36/0.55)]", icon: Loader2, text: "text-amber-300", spin: true },
  torn_down: { ring: "border-white/10 opacity-60", glow: "", icon: Trash2, text: "text-ink-400" },
  teardown_failed: { ring: "border-rose-400/70", glow: "shadow-[0_0_22px_-6px_rgb(251_113_133/0.6)]", icon: TriangleAlert, text: "text-rose-300" },
  retained: { ring: "border-amber-400/40", glow: "", icon: TriangleAlert, text: "text-amber-300" },
};

const ResourceNode = memo(function ResourceNode({ data }: NodeProps<Node<Data>>) {
  const t = tone[data.status ?? "pending"] ?? tone.pending;
  const Icon = t.icon;
  return (
    <div className={cx("w-[236px] rounded-xl border bg-ink-900/95 px-3 py-2 backdrop-blur transition-all duration-500", t.ring, t.glow)}>
      <Handle type="target" position={Position.Left} className="!size-1.5 !border-0 !bg-ink-500" />
      <div className="flex items-center gap-2">
        <span className="grid size-5 shrink-0 place-items-center rounded-md bg-white/[0.04] font-mono text-[10px] text-ink-400">{data.order + 1}</span>
        <span className="truncate text-[12.5px] font-medium text-white">{data.title || data.id}</span>
        {data.status && <Icon className={cx("ms-auto size-3.5 shrink-0", t.text, t.spin && "animate-spin")} />}
      </div>
      <div className="mt-1 truncate font-mono text-[10px] text-ink-400">{data.operation}</div>
      <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-ink-500">
        {data.status ? <span className={t.text}>{humanize(data.status)}</span> : <span>{data.provider}</span>}
        {data.teardown ? <span className="ms-auto inline-flex items-center gap-0.5" title={`Teardown: ${data.teardown}`}><ArrowDownUp className="size-3" />reversible</span>
          : <span className="ms-auto text-amber-300/80" title="No teardown step: kept on teardown">no teardown</span>}
      </div>
      <Handle type="source" position={Position.Right} className="!size-1.5 !border-0 !bg-ink-500" />
    </div>
  );
});
const nodeTypes = { res: ResourceNode };

/** Dependency graph of blueprint resources, laid out left-to-right in apply order. */
export function ResourceDag({ nodes, height = 260 }: { nodes: DagNode[]; height?: number }) {
  const { n, e } = useMemo(() => {
    const g = new DGraph();
    g.setGraph({ rankdir: "LR", nodesep: 18, ranksep: 70, marginx: 16, marginy: 16 });
    g.setDefaultEdgeLabel(() => ({}));
    nodes.forEach((x) => g.setNode(x.id, { width: W, height: H }));
    nodes.forEach((x) => x.dependsOn.forEach((d) => g.setEdge(d, x.id)));
    layout(g);
    const n: Node<Data>[] = nodes.map((x, i) => {
      const p = g.node(x.id);
      return { id: x.id, type: "res", position: { x: (p?.x ?? 0) - W / 2, y: (p?.y ?? 0) - H / 2 }, data: { ...x, order: i }, draggable: false };
    });
    const e: Edge[] = nodes.flatMap((x) =>
      x.dependsOn.map((d) => {
        const active = x.status === "applying" || x.status === "tearing_down";
        return {
          id: `${d}->${x.id}`, source: d, target: x.id, type: "smoothstep", animated: active,
          style: { stroke: "#22d3ee", strokeOpacity: 0.7, strokeWidth: 1.5 },
          markerEnd: { type: MarkerType.ArrowClosed, color: "#22d3ee", width: 14, height: 14 },
        };
      }),
    );
    return { n, e };
  }, [nodes]);
  return (
    <div style={{ height }} className="overflow-hidden rounded-lg border border-white/[0.06] bg-ink-950/50">
      <ReactFlow dir="ltr" nodes={n} edges={e} nodeTypes={nodeTypes} fitView fitViewOptions={{ padding: 0.2, maxZoom: 1.1 }} forceColorMode="dark"
        proOptions={{ hideAttribution: true }} nodesConnectable={false} elementsSelectable={false} panOnScroll zoomOnScroll={false}>
        <Background variant={BackgroundVariant.Dots} gap={18} size={1} color="#1e2638" />
      </ReactFlow>
    </div>
  );
}
