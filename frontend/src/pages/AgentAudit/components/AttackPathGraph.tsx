import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  FileCode2,
  Link2,
  Minus,
  Plus,
  RotateCcw,
  ShieldCheck,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import type { ComposedAttackChain } from "@/shared/api/agentTasks";
import { cn, copyToClipboard } from "@/shared/utils/utils";
import { locationLabel } from "../workbench";
import type { TaintStepLocation } from "./SourceCodeDrawer";
import { Severity, Tag } from "./WorkbenchUI";

export type { TaintStepLocation };

export type AttackPathHopSourceHandler = (
  step: TaintStepLocation,
  allSteps: TaintStepLocation[],
  stepIndex: number,
) => void;

const AttackPathHopSourceContext = createContext<AttackPathHopSourceHandler | undefined>(undefined);

export const AttackPathHopSourceProvider = AttackPathHopSourceContext.Provider;

export interface CallChainHopItem {
  symbol_id?: string;
  symbol?: string;
  name?: string;
  label?: string;
  file_path?: string;
  line?: number;
  line_start?: number;
  line_end?: number;
  edge_kind?: string;
  [k: string]: unknown;
}

export interface CallChainGuardItem {
  file_path?: string;
  line?: number;
  symbol?: string;
  kind?: string;
  detail?: string;
  [k: string]: unknown;
}

export interface CallChainItem {
  chain_id?: string;
  entrypoint_id?: string;
  entrypoint_label?: string;
  entrypoint_file?: string;
  sink_id?: string;
  sink_label?: string;
  sink_file?: string;
  sink_line?: number;
  hops?: CallChainHopItem[];
  files?: string[];
  edge_kinds?: string[];
  guards_along_chain?: Array<string | CallChainGuardItem>;
  hop_count?: number;
  cwe_id?: string | null;
  pattern_id?: string | null;
  severity?: string;
}

export interface CompositionalSummaryItem {
  symbol_key?: string;
  file_path?: string;
  line_start?: number;
  line_end?: number;
  signature?: string;
  tainted_params_to_sink?: string[];
  tainted_params_to_return?: string[];
  sanitizers?: string[];
  auth_checks?: string[];
  sinks_reached?: string[];
  tier?: string;
  [k: string]: unknown;
}

export type AttackGraphNodeRole = "entrypoint" | "guard" | "hop" | "sink";

export interface AttackGraphNode {
  id: string;
  symbol_id: string | null;
  symbol: string;
  label: string;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  role: AttackGraphNodeRole;
  incoming_edge_kind: string | null;
  chain_id: string;
  col: number;
  row: number;
  x: number;
  y: number;
  guards: Array<string | CallChainGuardItem>;
  summary: CompositionalSummaryItem | null;
}

export interface AttackGraphEdge {
  id: string;
  from: string;
  to: string;
  edge_kind: string;
}

interface EdgeVisualStyle {
  key: string;
  stroke: string;
  dashArray?: string;
  strokeWidth: number;
  markerId: string;
  doubleTick?: boolean;
  labelKey: string;
}

const MIN_ZOOM = 0.5;
const MAX_ZOOM = 2.2;
const ZOOM_STEP = 0.2;

const NODE_WIDTH = 200;
const NODE_HEIGHT = 64;
const COL_GAP = 72;
const ROW_GAP = 28;
const CANVAS_PAD_X = 36;
const CANVAS_PAD_Y = 36;

const EDGE_STYLES: Record<string, EdgeVisualStyle> = {
  direct: {
    key: "direct",
    stroke: "#71717a",
    strokeWidth: 1.25,
    markerId: "sl-arrow-direct",
    labelKey: "agent:attackGraphEdgeDirect",
  },
  polymorphic_impl: {
    key: "polymorphic_impl",
    stroke: "#f59e0b",
    dashArray: "6 3",
    strokeWidth: 1.4,
    markerId: "sl-arrow-polymorphic",
    labelKey: "agent:attackGraphEdgePolymorphic",
  },
  di_binding: {
    key: "di_binding",
    stroke: "#06b6d4",
    dashArray: "2 3",
    strokeWidth: 1.6,
    markerId: "sl-arrow-di",
    labelKey: "agent:attackGraphEdgeDi",
  },
  middleware: {
    key: "middleware",
    stroke: "#10b981",
    strokeWidth: 1.4,
    markerId: "sl-arrow-middleware",
    doubleTick: true,
    labelKey: "agent:attackGraphEdgeMiddleware",
  },
  async_task: {
    key: "async_task",
    stroke: "#a78bfa",
    dashArray: "4 3",
    strokeWidth: 1.4,
    markerId: "sl-arrow-async",
    labelKey: "agent:attackGraphEdgeAsync",
  },
  ambiguous_candidate: {
    key: "ambiguous_candidate",
    stroke: "#94a3b8",
    dashArray: "2 2",
    strokeWidth: 1,
    markerId: "sl-arrow-ambiguous",
    labelKey: "agent:attackGraphEdgeAmbiguous",
  },
};

const LEGEND_EDGE_ORDER = [
  "direct",
  "polymorphic_impl",
  "di_binding",
  "middleware",
  "async_task",
  "ambiguous_candidate",
];

function resolveEdgeStyle(edgeKind: string): EdgeVisualStyle {
  if (edgeKind === "callback" || edgeKind === "event_topic") {
    return EDGE_STYLES.async_task;
  }
  return EDGE_STYLES[edgeKind] ?? EDGE_STYLES.direct;
}

function roleAccent(role: AttackGraphNodeRole): { stroke: string; dot: string; labelKey: string } {
  switch (role) {
    case "entrypoint":
      return { stroke: "#38bdf8", dot: "bg-sky-400", labelKey: "agent:attackGraphRoleEntrypoint" };
    case "guard":
      return { stroke: "#10b981", dot: "bg-emerald-500", labelKey: "agent:attackGraphRoleGuard" };
    case "sink":
      return { stroke: "#f43f5e", dot: "bg-rose-500", labelKey: "agent:attackGraphRoleSink" };
    default:
      return { stroke: "#94a3b8", dot: "bg-slate-400", labelKey: "agent:attackGraphRoleHop" };
  }
}

function severityDotClass(severity?: string): string {
  switch ((severity || "").toLowerCase()) {
    case "critical":
      return "bg-severity-critical";
    case "high":
      return "bg-severity-high";
    case "medium":
      return "bg-severity-medium";
    case "low":
      return "bg-severity-low";
    default:
      return "bg-muted-foreground";
  }
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string" && item.length > 0);
}

function asSummary(value: unknown): CompositionalSummaryItem | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as CompositionalSummaryItem;
}

function findSummary(
  summaries: Record<string, unknown> | undefined,
  symbolId: string | null,
  symbol: string,
  filePath: string | null,
  lineStart: number | null,
): CompositionalSummaryItem | null {
  if (!summaries) return null;
  const directKeys = [symbolId, symbol].filter((k): k is string => !!k && k.length > 0);
  for (const key of directKeys) {
    const direct = asSummary(summaries[key]);
    if (direct) return direct;
  }
  const entries = Object.entries(summaries);
  for (const [key, raw] of entries) {
    const rec = asSummary(raw);
    if (!rec) continue;
    const summaryKey = typeof rec.symbol_key === "string" ? rec.symbol_key : key;
    if (
      (symbolId && summaryKey === symbolId) ||
      summaryKey === symbol ||
      (symbol.length > 0 && (summaryKey.endsWith(`::${symbol}`) || summaryKey.endsWith(`:${symbol}`))) ||
      (filePath && rec.file_path === filePath && typeof lineStart === "number" && rec.line_start === lineStart)
    ) {
      return rec;
    }
  }
  return null;
}

function matchGuardsForNode(
  guards: Array<string | CallChainGuardItem>,
  symbol: string,
  filePath: string | null,
  isEntrypoint: boolean,
): Array<string | CallChainGuardItem> {
  const matched: Array<string | CallChainGuardItem> = [];
  for (const guard of guards) {
    if (typeof guard === "string") {
      if (isEntrypoint) matched.push(guard);
      continue;
    }
    const symbolMatch = typeof guard.symbol === "string" && guard.symbol.length > 0 && guard.symbol === symbol;
    const fileMatch = !!filePath && typeof guard.file_path === "string" && guard.file_path === filePath;
    if (symbolMatch || fileMatch) {
      matched.push(guard);
    }
  }
  return matched;
}

function truncateLabel(value: string, maxLen: number): string {
  if (value.length <= maxLen) return value;
  return `${value.slice(0, maxLen - 1)}…`;
}

function baseFileName(filePath: string | null, line: number | null): string {
  if (!filePath) return "";
  const segments = filePath.split("/");
  const file = segments.length > 0 ? segments[segments.length - 1] : filePath;
  return typeof line === "number" ? `${file}:${line}` : file;
}

interface GraphLayout {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  width: number;
  height: number;
  unmatchedGuards: Array<string | CallChainGuardItem>;
  columnHeaders: Array<{ col: number; x: number; labelKey: string }>;
}

function buildChainLayout(
  chain: CallChainItem,
  chainIndex: number,
  summaries: Record<string, unknown> | undefined,
): GraphLayout {
  const chainId = chain.chain_id || `chain-${chainIndex}`;
  const hops = Array.isArray(chain.hops) ? chain.hops : [];
  const allGuards = Array.isArray(chain.guards_along_chain) ? chain.guards_along_chain : [];
  const fallbackEdgeKinds = Array.isArray(chain.edge_kinds)
    ? chain.edge_kinds.filter((kind): kind is string => typeof kind === "string" && kind.length > 0)
    : [];

  interface RawNode {
    id: string;
    symbol_id: string | null;
    symbol: string;
    label: string;
    file_path: string | null;
    line_start: number | null;
    line_end: number | null;
    role: AttackGraphNodeRole;
    incoming_edge_kind: string | null;
  }

  const rawNodes: RawNode[] = [];
  if (hops.length > 0) {
    hops.forEach((hop, idx) => {
      const symbol = hop.symbol || hop.label || hop.name || "—";
      const filePath = typeof hop.file_path === "string" && hop.file_path.length > 0 ? hop.file_path : null;
      const lineStart = typeof hop.line_start === "number"
        ? hop.line_start
        : typeof hop.line === "number"
          ? hop.line
          : null;
      const lineEnd = typeof hop.line_end === "number" ? hop.line_end : null;
      const hopEdge = typeof hop.edge_kind === "string" && hop.edge_kind.length > 0 ? hop.edge_kind : null;

      const isFirst = idx === 0;
      const isLast = idx === hops.length - 1 && hops.length > 1;
      const role: AttackGraphNodeRole = isFirst
        ? "entrypoint"
        : isLast
          ? "sink"
          : hopEdge === "middleware"
            ? "guard"
            : "hop";
      const incoming = isFirst
        ? null
        : hopEdge && hopEdge !== "entrypoint"
          ? hopEdge
          : fallbackEdgeKinds[idx - 1] ?? "direct";
      const label = isFirst && chain.entrypoint_label && chain.entrypoint_label !== symbol
        ? chain.entrypoint_label
        : isLast && chain.sink_label && chain.sink_label !== symbol
          ? chain.sink_label
          : symbol;

      rawNodes.push({
        id: `${chainId}::${hop.symbol_id || `hop-${idx}`}`,
        symbol_id: typeof hop.symbol_id === "string" && hop.symbol_id.length > 0 ? hop.symbol_id : null,
        symbol,
        label,
        file_path: filePath,
        line_start: lineStart,
        line_end: lineEnd,
        role,
        incoming_edge_kind: incoming,
      });
    });
  } else {
    rawNodes.push({
      id: `${chainId}::entry`,
      symbol_id: chain.entrypoint_id ?? null,
      symbol: chain.entrypoint_label || chain.entrypoint_file || "entrypoint",
      label: chain.entrypoint_label || chain.entrypoint_file || "entrypoint",
      file_path: chain.entrypoint_file ?? null,
      line_start: null,
      line_end: null,
      role: "entrypoint",
      incoming_edge_kind: null,
    });
    if (chain.sink_label || chain.sink_file) {
      rawNodes.push({
        id: `${chainId}::sink`,
        symbol_id: chain.sink_id ?? null,
        symbol: chain.sink_label || chain.sink_file || "sink",
        label: chain.sink_label || chain.sink_file || "sink",
        file_path: chain.sink_file ?? null,
        line_start: typeof chain.sink_line === "number" ? chain.sink_line : null,
        line_end: null,
        role: "sink",
        incoming_edge_kind: fallbackEdgeKinds[0] ?? "direct",
      });
    }
  }

  // Deterministic layered columns:
  // entrypoint (0) -> guard/middleware (1) -> intermediate hops (2+) -> sink (last)
  const hasMiddlewareHop = rawNodes.some((node) => node.role === "guard");
  const entryNodes = rawNodes.filter((n) => n.role === "entrypoint");
  const guardNodes = rawNodes.filter((n) => n.role === "guard");
  const hopNodes = rawNodes.filter((n) => n.role === "hop");
  const sinkNodes = rawNodes.filter((n) => n.role === "sink");

  const nodeCols = new Map<string, number>();
  const colRows = new Map<number, number>();
  const place = (node: RawNode, col: number) => {
    nodeCols.set(node.id, col);
    colRows.set(col, (colRows.get(col) ?? 0) + 1);
  };

  for (const n of entryNodes) place(n, 0);
  let nextCol = 1;
  if (hasMiddlewareHop) {
    for (const n of guardNodes) place(n, nextCol);
    nextCol += 1;
  }
  hopNodes.forEach((n) => {
    place(n, nextCol);
    nextCol += 1;
  });
  const sinkCol = Math.max(nextCol, rawNodes.length > 1 ? 1 : 0);
  for (const n of sinkNodes) place(n, sinkCol);

  const matchedGuardSet = new Set<string | CallChainGuardItem>();
  const rowCursor = new Map<number, number>();
  const maxRows = Math.max(1, ...Array.from(colRows.values()));
  const totalCols = Math.max(1, sinkCol + 1);

  const nodes: AttackGraphNode[] = rawNodes.map((raw) => {
    const col = nodeCols.get(raw.id) ?? 0;
    const row = rowCursor.get(col) ?? 0;
    rowCursor.set(col, row + 1);
    const colCount = colRows.get(col) ?? 1;
    const verticalOffset = ((maxRows - colCount) * (NODE_HEIGHT + ROW_GAP)) / 2;
    const x = CANVAS_PAD_X + col * (NODE_WIDTH + COL_GAP);
    const y = CANVAS_PAD_Y + 20 + verticalOffset + row * (NODE_HEIGHT + ROW_GAP);

    const guards = matchGuardsForNode(allGuards, raw.symbol, raw.file_path, raw.role === "entrypoint");
    for (const g of guards) matchedGuardSet.add(g);

    const summary = findSummary(summaries, raw.symbol_id, raw.symbol, raw.file_path, raw.line_start);

    return {
      ...raw,
      chain_id: chainId,
      col,
      row,
      x,
      y,
      guards,
      summary,
    };
  });

  const unmatchedGuards = allGuards.filter((g) => !matchedGuardSet.has(g));

  const edges: AttackGraphEdge[] = [];
  for (let i = 1; i < nodes.length; i += 1) {
    const prev = nodes[i - 1];
    const curr = nodes[i];
    edges.push({
      id: `${chainId}::edge-${i - 1}`,
      from: prev.id,
      to: curr.id,
      edge_kind: curr.incoming_edge_kind || "direct",
    });
  }

  const columnHeaders: Array<{ col: number; x: number; labelKey: string }> = [];
  const seenCols = new Set<number>();
  for (const node of nodes) {
    if (seenCols.has(node.col)) continue;
    seenCols.add(node.col);
    const headerKey =
      node.role === "entrypoint"
        ? "agent:attackGraphRoleEntrypoint"
        : node.role === "guard"
          ? "agent:attackGraphRoleGuard"
          : node.role === "sink"
            ? "agent:attackGraphRoleSink"
            : "agent:attackGraphRoleHop";
    columnHeaders.push({
      col: node.col,
      x: node.x + NODE_WIDTH / 2,
      labelKey: headerKey,
    });
  }

  const width = CANVAS_PAD_X * 2 + totalCols * NODE_WIDTH + Math.max(0, totalCols - 1) * COL_GAP;
  const height = CANVAS_PAD_Y * 2 + 20 + maxRows * NODE_HEIGHT + Math.max(0, maxRows - 1) * ROW_GAP;

  return { nodes, edges, width, height, unmatchedGuards, columnHeaders };
}

function clampZoom(value: number): number {
  return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Math.round(value * 100) / 100));
}

function GuardLine({ guard }: { guard: string | CallChainGuardItem }) {
  if (typeof guard === "string") {
    return <li className="break-all font-mono text-[11px] text-foreground">{guard}</li>;
  }
  const loc = locationLabel(
    typeof guard.file_path === "string" ? guard.file_path : null,
    typeof guard.line === "number" ? guard.line : null,
  );
  const text = guard.detail || guard.symbol || guard.kind || "—";
  return (
    <li className="flex flex-wrap items-baseline justify-between gap-2 font-mono text-[11px]">
      <span className="flex flex-wrap items-baseline gap-2">
        {typeof guard.kind === "string" && guard.kind.length > 0 && (
          <span className="text-emerald-600 dark:text-emerald-400">{guard.kind}</span>
        )}
        <span className="break-all text-foreground">{text}</span>
      </span>
      {loc && <span className="break-all text-muted-foreground">{loc}</span>}
    </li>
  );
}

function nodeRoleToTaintRole(role: AttackGraphNodeRole): TaintStepLocation["role"] {
  switch (role) {
    case "entrypoint":
      return "source";
    case "guard":
      return "guard";
    case "sink":
      return "sink";
    default:
      return "propagator";
  }
}

export interface AttackPathGraphProps {
  chains: CallChainItem[];
  compositionalSummaries?: Record<string, unknown>;
  onSelectNode?: (node: AttackGraphNode) => void;
  onOpenHopSource?: AttackPathHopSourceHandler;
  className?: string;
}

export function AttackPathGraph({
  chains,
  compositionalSummaries,
  onSelectNode,
  onOpenHopSource,
  className,
}: AttackPathGraphProps) {
  const { t: translate } = useTranslation();
  const contextOnOpenHopSource = useContext(AttackPathHopSourceContext);
  const resolvedOnOpenHopSource = onOpenHopSource ?? contextOnOpenHopSource;
  const [selectedChainIdx, setSelectedChainIdx] = useState(0);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [copiedLoc, setCopiedLoc] = useState(false);

  const dragStateRef = useRef<{
    active: boolean;
    moved: boolean;
    startX: number;
    startY: number;
    originX: number;
    originY: number;
  }>({ active: false, moved: false, startX: 0, startY: 0, originX: 0, originY: 0 });

  const safeIndex = selectedChainIdx >= 0 && selectedChainIdx < chains.length ? selectedChainIdx : 0;
  const activeChain = chains.length > 0 ? chains[safeIndex] : null;

  const layout = useMemo(
    () => (activeChain ? buildChainLayout(activeChain, safeIndex, compositionalSummaries) : null),
    [activeChain, safeIndex, compositionalSummaries],
  );

  const selectedNode = useMemo(() => {
    if (!layout || !selectedNodeId) return null;
    return layout.nodes.find((node) => node.id === selectedNodeId) ?? null;
  }, [layout, selectedNodeId]);

  const { taintSteps, nodeStepIndex, stepNodeIds } = useMemo(() => {
    if (!layout) {
      return {
        taintSteps: [] as TaintStepLocation[],
        nodeStepIndex: new Map<string, number>(),
        stepNodeIds: [] as string[],
      };
    }
    const steps: TaintStepLocation[] = [];
    const indexMap = new Map<string, number>();
    const nodeIds: string[] = [];
    for (const node of layout.nodes) {
      if (!node.file_path) continue;
      indexMap.set(node.id, steps.length);
      nodeIds.push(node.id);
      steps.push({
        file: node.file_path,
        line: typeof node.line_start === "number" && node.line_start > 0 ? Math.floor(node.line_start) : 1,
        symbol: node.symbol || node.label,
        role: nodeRoleToTaintRole(node.role),
        dispatch_kind:
          node.incoming_edge_kind &&
          node.incoming_edge_kind !== "entrypoint" &&
          node.incoming_edge_kind !== "direct"
            ? node.incoming_edge_kind
            : null,
      });
    }
    return { taintSteps: steps, nodeStepIndex: indexMap, stepNodeIds: nodeIds };
  }, [layout]);

  const openHopForNode = useCallback(
    (nodeId: string) => {
      if (!resolvedOnOpenHopSource) return;
      const idx = nodeStepIndex.get(nodeId);
      if (idx === undefined) return;
      const step = taintSteps[idx];
      if (!step) return;
      resolvedOnOpenHopSource(step, taintSteps, idx);
    },
    [resolvedOnOpenHopSource, nodeStepIndex, taintSteps],
  );

  const chainOptions = useMemo(
    () =>
      chains.map((chain, idx) => {
        const hopCount = typeof chain.hop_count === "number"
          ? chain.hop_count
          : Array.isArray(chain.hops)
            ? chain.hops.length
            : 0;
        const entry = chain.entrypoint_label || chain.entrypoint_file || "entrypoint";
        const sink = chain.sink_label || chain.sink_file || "sink";
        return {
          value: String(idx),
          label: translate("agent:attackGraphChainOption", {
            index: idx + 1,
            entry,
            sink,
            count: hopCount,
          }),
        };
      }),
    [chains, translate],
  );

  const handleChainChange = useCallback((value: string) => {
    const nextIdx = Number(value);
    if (!Number.isNaN(nextIdx)) {
      setSelectedChainIdx(nextIdx);
      setSelectedNodeId(null);
      setPan({ x: 0, y: 0 });
      setZoom(1);
    }
  }, []);

  const handleMouseDown = useCallback((event: ReactMouseEvent<HTMLDivElement>) => {
    if (event.button !== 0) return;
    dragStateRef.current = {
      active: true,
      moved: false,
      startX: event.clientX,
      startY: event.clientY,
      originX: pan.x,
      originY: pan.y,
    };
  }, [pan.x, pan.y]);

  const handleMouseMove = useCallback((event: ReactMouseEvent<HTMLDivElement>) => {
    if (!dragStateRef.current.active) return;
    const dx = event.clientX - dragStateRef.current.startX;
    const dy = event.clientY - dragStateRef.current.startY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
      dragStateRef.current.moved = true;
    }
    setPan({
      x: dragStateRef.current.originX + dx,
      y: dragStateRef.current.originY + dy,
    });
  }, []);

  const handleMouseEnd = useCallback(() => {
    dragStateRef.current.active = false;
  }, []);

  const handleNodeClick = useCallback((node: AttackGraphNode) => {
    if (dragStateRef.current.moved) {
      dragStateRef.current.moved = false;
      return;
    }
    setSelectedNodeId(node.id);
    setCopiedLoc(false);
    openHopForNode(node.id);
  }, [openHopForNode]);

  const handleNodeKeyDown = useCallback((event: ReactKeyboardEvent<SVGGElement>, node: AttackGraphNode) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      setSelectedNodeId(node.id);
      setCopiedLoc(false);
      openHopForNode(node.id);
    }
  }, [openHopForNode]);

  const handleCopyLocation = useCallback(async (loc: string) => {
    if (!loc) return;
    await copyToClipboard(loc);
    setCopiedLoc(true);
    setTimeout(() => setCopiedLoc(false), 1800);
  }, []);

  if (!activeChain || !layout) {
    return (
      <p className={cn("border border-dashed border-border/60 px-4 py-6 text-center text-xs text-muted-foreground", className)}>
        {translate("agent:attackGraphEmpty")}
      </p>
    );
  }

  const nodeById = new Map(layout.nodes.map((node) => [node.id, node]));
  const selectedLoc = selectedNode
    ? locationLabel(selectedNode.file_path, selectedNode.line_start, selectedNode.line_end)
    : "";
  const summaryParamsToSink = asStringArray(selectedNode?.summary?.tainted_params_to_sink);
  const summaryParamsToReturn = asStringArray(selectedNode?.summary?.tainted_params_to_return);
  const summarySanitizers = asStringArray(selectedNode?.summary?.sanitizers);
  const summaryAuthChecks = asStringArray(selectedNode?.summary?.auth_checks);
  const hasSummaryDetails =
    summaryParamsToSink.length > 0 ||
    summaryParamsToReturn.length > 0 ||
    summarySanitizers.length > 0 ||
    summaryAuthChecks.length > 0;
  const inspectorGuards = selectedNode
    ? selectedNode.guards.length > 0
      ? selectedNode.guards
      : layout.unmatchedGuards
    : [];
  const inspectorGuardsAreFallback =
    !!selectedNode && selectedNode.guards.length === 0 && layout.unmatchedGuards.length > 0;

  return (
    <div className={cn("space-y-3", className)}>
      {/* Toolbar: chain selector + metadata + zoom controls */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-y border-border/60 py-2">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-3">
          {chains.length > 1 ? (
            <div className="min-w-[16rem] max-w-md flex-1">
              <ThemedSelect
                ariaLabel={translate("agent:attackGraphSelectChain")}
                value={String(safeIndex)}
                onValueChange={handleChainChange}
                options={chainOptions}
                triggerClassName="h-8 text-xs"
              />
            </div>
          ) : (
            <div className="flex min-w-0 flex-wrap items-center gap-2 font-mono text-xs text-foreground">
              <span
                aria-hidden="true"
                className={cn("h-1.5 w-1.5 shrink-0 rounded-full", severityDotClass(activeChain.severity))}
              />
              <span className="truncate">{activeChain.entrypoint_label || activeChain.entrypoint_file || "—"}</span>
              <span className="text-muted-foreground">→</span>
              <span className="truncate text-primary">{activeChain.sink_label || "—"}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
            {activeChain.cwe_id && <span>{activeChain.cwe_id}</span>}
            {activeChain.pattern_id && <span>{activeChain.pattern_id}</span>}
          </div>
        </div>

        <div className="flex items-center gap-1 border-l border-border/50 pl-2">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 w-7 p-0 text-muted-foreground hover:text-foreground"
            aria-label={translate("agent:attackGraphZoomOut")}
            onClick={() => setZoom((prev) => clampZoom(prev - ZOOM_STEP))}
            disabled={zoom <= MIN_ZOOM}
          >
            <Minus className="h-3.5 w-3.5" />
          </Button>
          <span
            data-testid="attack-graph-zoom-value"
            className="min-w-[3rem] text-center font-mono text-[11px] tabular-nums text-muted-foreground"
          >
            {Math.round(zoom * 100)}%
          </span>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 w-7 p-0 text-muted-foreground hover:text-foreground"
            aria-label={translate("agent:attackGraphZoomIn")}
            onClick={() => setZoom((prev) => clampZoom(prev + ZOOM_STEP))}
            disabled={zoom >= MAX_ZOOM}
          >
            <Plus className="h-3.5 w-3.5" />
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 px-2 text-[11px] text-muted-foreground hover:text-foreground"
            aria-label={translate("agent:attackGraphZoomReset")}
            onClick={() => {
              setZoom(1);
              setPan({ x: 0, y: 0 });
            }}
          >
            <RotateCcw className="mr-1 h-3 w-3" />
            {translate("agent:attackGraphZoomReset")}
          </Button>
        </div>
      </div>

      {/* Interactive SVG DAG viewport */}
      <div
        className="relative overflow-hidden border border-border/60 bg-background/40 cursor-grab select-none active:cursor-grabbing"
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseEnd}
        onMouseLeave={handleMouseEnd}
      >
        <svg
          role="img"
          aria-label={translate("agent:attackGraphAriaLabel")}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="block h-auto min-h-[180px] w-full"
        >
          <defs>
            {Object.values(EDGE_STYLES).map((style) => (
              <marker
                key={style.markerId}
                id={style.markerId}
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 7 4 L 0 7 z" fill={style.stroke} />
              </marker>
            ))}
          </defs>

          <g
            data-testid="attack-graph-viewport"
            transform={`translate(${pan.x} ${pan.y}) scale(${zoom})`}
          >
            {/* Subtle column labels */}
            {layout.columnHeaders.map((header) => (
              <text
                key={`col-${header.col}`}
                x={header.x}
                y={22}
                textAnchor="middle"
                className="fill-muted-foreground font-mono text-[10px] uppercase"
                style={{ letterSpacing: "0.06em" }}
              >
                {translate(header.labelKey)}
              </text>
            ))}

            {/* Directed hairline edges */}
            {layout.edges.map((edge) => {
              const fromNode = nodeById.get(edge.from);
              const toNode = nodeById.get(edge.to);
              if (!fromNode || !toNode) return null;
              const style = resolveEdgeStyle(edge.edge_kind);
              const x1 = fromNode.x + NODE_WIDTH;
              const y1 = fromNode.y + NODE_HEIGHT / 2;
              const x2 = toNode.x;
              const y2 = toNode.y + NODE_HEIGHT / 2;
              const midX = (x1 + x2) / 2;
              const midY = (y1 + y2) / 2;
              const pathD = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;

              return (
                <g key={edge.id} data-edge-kind={edge.edge_kind}>
                  <path
                    d={pathD}
                    fill="none"
                    stroke={style.stroke}
                    strokeWidth={style.strokeWidth}
                    strokeDasharray={style.dashArray}
                    markerEnd={`url(#${style.markerId})`}
                  />
                  {style.doubleTick && (
                    <g stroke={style.stroke} strokeWidth={1.35}>
                      <line x1={midX - 3} y1={midY - 5} x2={midX - 1} y2={midY + 5} />
                      <line x1={midX + 1} y1={midY - 5} x2={midX + 3} y2={midY + 5} />
                    </g>
                  )}
                  <text
                    x={midX}
                    y={midY - 8}
                    textAnchor="middle"
                    fill={style.stroke}
                    className="font-mono text-[9px]"
                  >
                    {edge.edge_kind}
                  </text>
                </g>
              );
            })}

            {/* DAG nodes */}
            {layout.nodes.map((node) => {
              const accent = roleAccent(node.role);
              const isSelected = selectedNode?.id === node.id;
              const locShort = baseFileName(node.file_path, node.line_start);

              return (
                <g
                  key={node.id}
                  role="button"
                  tabIndex={0}
                  data-node-id={node.id}
                  data-node-role={node.role}
                  aria-label={`${node.label}${locShort ? ` (${locShort})` : ""}`}
                  aria-pressed={isSelected}
                  transform={`translate(${node.x} ${node.y})`}
                  className="cursor-pointer focus:outline-none"
                  onClick={(event) => {
                    event.stopPropagation();
                    handleNodeClick(node);
                  }}
                  onKeyDown={(event) => handleNodeKeyDown(event, node)}
                >
                  <rect
                    width={NODE_WIDTH}
                    height={NODE_HEIGHT}
                    rx={4}
                    fill="hsl(var(--card))"
                    stroke={isSelected ? accent.stroke : "hsl(var(--border))"}
                    strokeWidth={isSelected ? 1.8 : 1}
                  />
                  {/* Hairline left accent stripe by node role */}
                  <line
                    x1={1}
                    y1={4}
                    x2={1}
                    y2={NODE_HEIGHT - 4}
                    stroke={accent.stroke}
                    strokeWidth={2.5}
                  />
                  <text
                    x={12}
                    y={18}
                    className="fill-muted-foreground font-mono text-[9px] uppercase"
                    style={{ letterSpacing: "0.05em" }}
                  >
                    {translate(accent.labelKey)}
                  </text>
                  {node.guards.length > 0 && (
                    <g transform={`translate(${NODE_WIDTH - 24} 10)`}>
                      <circle cx={6} cy={5} r={5} fill="none" stroke="#10b981" strokeWidth={1.1} />
                      <text
                        x={6}
                        y={8}
                        textAnchor="middle"
                        fill="#10b981"
                        className="font-mono text-[8px] font-semibold"
                      >
                        {node.guards.length}
                      </text>
                    </g>
                  )}
                  <text
                    x={12}
                    y={36}
                    className="fill-foreground font-mono text-[11px] font-medium"
                  >
                    {truncateLabel(node.label, 24)}
                  </text>
                  <text
                    x={12}
                    y={52}
                    className="fill-muted-foreground font-mono text-[10px]"
                  >
                    {truncateLabel(locShort || node.symbol, 28)}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      {/* Subtle hairline edge-kind legend */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5" aria-label={translate("agent:attackGraphLegend")}>
          {LEGEND_EDGE_ORDER.map((edgeKey) => {
            const style = EDGE_STYLES[edgeKey];
            return (
              <span key={edgeKey} className="inline-flex items-center gap-1.5 font-mono">
                <svg width="24" height="10" aria-hidden="true" className="shrink-0">
                  <line
                    x1="0"
                    y1="5"
                    x2="24"
                    y2="5"
                    stroke={style.stroke}
                    strokeWidth={style.strokeWidth}
                    strokeDasharray={style.dashArray}
                  />
                  {style.doubleTick && (
                    <>
                      <line x1="10" y1="2" x2="11.5" y2="8" stroke={style.stroke} strokeWidth={1.2} />
                      <line x1="13" y1="2" x2="14.5" y2="8" stroke={style.stroke} strokeWidth={1.2} />
                    </>
                  )}
                </svg>
                <span>{translate(style.labelKey)}</span>
              </span>
            );
          })}
        </div>
        {!selectedNode && (
          <span className="text-[11px] text-muted-foreground">{translate("agent:attackGraphClickHint")}</span>
        )}
      </div>

      {/* Ordered clickable call-chain step trail when source linking is enabled */}
      {resolvedOnOpenHopSource && taintSteps.length > 0 && (
        <ol
          aria-label={translate("agent:attackGraphStepTrail", { defaultValue: "Call-chain steps" })}
          data-testid="attack-graph-step-trail"
          className="flex flex-wrap items-center gap-1.5 border-t border-border/50 pt-2 text-[11px]"
        >
          {taintSteps.map((step, idx) => {
            const nodeId = stepNodeIds[idx];
            const isActive = selectedNodeId === nodeId;
            return (
              <li key={`${nodeId}-${idx}`} className="inline-flex items-center gap-1.5">
                {idx > 0 && <span aria-hidden="true" className="text-muted-foreground">→</span>}
                <button
                  type="button"
                  data-step-index={idx}
                  data-step-role={step.role}
                  aria-pressed={isActive}
                  onClick={() => {
                    setSelectedNodeId(nodeId);
                    setCopiedLoc(false);
                    resolvedOnOpenHopSource(step, taintSteps, idx);
                  }}
                  className={cn(
                    "inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono transition-colors",
                    isActive
                      ? "border-primary bg-primary/10 text-foreground"
                      : "border-border/70 text-muted-foreground hover:border-primary/50 hover:text-foreground",
                  )}
                >
                  <span className="tabular-nums">{idx + 1}.</span>
                  <span className="break-all">{step.symbol || step.file}</span>
                  <span className="tabular-nums text-muted-foreground">:{step.line}</span>
                </button>
              </li>
            );
          })}
        </ol>
      )}

      {/* Inline Node Inspector panel */}
      {selectedNode && (
        <section
          aria-label={translate("agent:attackGraphInspectorTitle")}
          className="space-y-3 border-t border-border/70 pt-3 text-xs"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  aria-hidden="true"
                  className={cn("h-1.5 w-1.5 rounded-full", roleAccent(selectedNode.role).dot)}
                />
                <span className="font-mono text-[11px] uppercase tracking-wide text-muted-foreground">
                  {translate(roleAccent(selectedNode.role).labelKey)}
                </span>
                {selectedNode.incoming_edge_kind && (
                  <span className="font-mono text-[11px] text-muted-foreground">
                    · {translate("agent:attackGraphIncomingEdge")}: {selectedNode.incoming_edge_kind}
                  </span>
                )}
              </div>
              <h4 className="break-all font-mono text-sm font-semibold text-foreground">
                {selectedNode.symbol}
              </h4>
              {selectedLoc && (
                <p className="break-all font-mono text-[11px] text-muted-foreground">{selectedLoc}</p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {resolvedOnOpenHopSource && selectedNode.file_path && nodeStepIndex.has(selectedNode.id) && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 gap-1.5 border-border/70 bg-transparent px-2.5 text-[11px]"
                  onClick={() => openHopForNode(selectedNode.id)}
                >
                  <FileCode2 className="h-3 w-3 text-primary" />
                  {translate("agent:attackGraphOpenSource", { defaultValue: "Open source" })}
                </Button>
              )}
              {selectedLoc && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 gap-1.5 border-border/70 bg-transparent px-2.5 text-[11px]"
                  onClick={() => void handleCopyLocation(selectedLoc)}
                >
                  {copiedLoc ? (
                    <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  {copiedLoc ? translate("agent:copied") : translate("agent:attackGraphCopyLocation")}
                </Button>
              )}
              {onSelectNode && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 gap-1.5 border-border/70 bg-transparent px-2.5 text-[11px]"
                  onClick={() => onSelectNode(selectedNode)}
                >
                  <ArrowUpRight className="h-3 w-3" />
                  {translate("agent:attackGraphJumpToNode")}
                </Button>
              )}
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-7 w-7 p-0 text-muted-foreground hover:text-foreground"
                aria-label={translate("agent:attackGraphInspectorClose")}
                onClick={() => setSelectedNodeId(null)}
              >
                <X className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>

          {inspectorGuards.length > 0 && (
            <div className="space-y-1 border-l border-emerald-500/50 pl-3">
              <h5 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
                {inspectorGuardsAreFallback
                  ? translate("agent:attackGraphChainGuardsFallback")
                  : translate("agent:attackGraphNodeGuards")}
              </h5>
              <ul className="space-y-1">
                {inspectorGuards.map((guard, idx) => (
                  <GuardLine key={idx} guard={guard} />
                ))}
              </ul>
            </div>
          )}

          {hasSummaryDetails && (
            <div className="space-y-1.5 border-l border-border pl-3">
              <h5 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                {translate("agent:attackGraphSummaryTitle")}
              </h5>
              <dl className="grid gap-1.5 sm:grid-cols-2">
                {summaryParamsToSink.length > 0 && (
                  <div>
                    <dt className="text-[11px] text-muted-foreground">
                      {translate("agent:attackGraphSummaryParamsToSink")}
                    </dt>
                    <dd className="break-all font-mono text-[11px] text-foreground">
                      {summaryParamsToSink.join(", ")}
                    </dd>
                  </div>
                )}
                {summaryParamsToReturn.length > 0 && (
                  <div>
                    <dt className="text-[11px] text-muted-foreground">
                      {translate("agent:attackGraphSummaryParamsToReturn")}
                    </dt>
                    <dd className="break-all font-mono text-[11px] text-foreground">
                      {summaryParamsToReturn.join(", ")}
                    </dd>
                  </div>
                )}
                {summarySanitizers.length > 0 && (
                  <div>
                    <dt className="text-[11px] text-muted-foreground">
                      {translate("agent:attackGraphSummarySanitizers")}
                    </dt>
                    <dd className="break-all font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                      {summarySanitizers.join(", ")}
                    </dd>
                  </div>
                )}
                {summaryAuthChecks.length > 0 && (
                  <div>
                    <dt className="text-[11px] text-muted-foreground">
                      {translate("agent:attackGraphSummaryAuthChecks")}
                    </dt>
                    <dd className="break-all font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                      {summaryAuthChecks.join(", ")}
                    </dd>
                  </div>
                )}
              </dl>
            </div>
          )}
        </section>
      )}
    </div>
  );
}

const CONFIDENCE_STYLE: Record<
  ComposedAttackChain["chain_confidence"],
  { border: string; dot: string; text: string; labelKey: string }
> = {
  confirmed: {
    border: "border-l-emerald-500",
    dot: "bg-emerald-500",
    text: "text-emerald-700 dark:text-emerald-300",
    labelKey: "agent:composedChainConfidenceConfirmed",
  },
  supported: {
    border: "border-l-sky-500",
    dot: "bg-sky-500",
    text: "text-sky-700 dark:text-sky-300",
    labelKey: "agent:composedChainConfidenceSupported",
  },
  candidate: {
    border: "border-l-amber-500",
    dot: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-300",
    labelKey: "agent:composedChainConfidenceCandidate",
  },
};

export interface ComposedAttackChainsSectionProps {
  chains: ComposedAttackChain[];
  onSelectFinding?: (findingId: string) => void;
  className?: string;
}

export function ComposedAttackChainsSection({
  chains,
  onSelectFinding,
  className,
}: ComposedAttackChainsSectionProps) {
  const { t: translate } = useTranslation();
  const [copiedId, setCopiedId] = useState<string | null>(null);

  if (chains.length === 0) return null;

  async function handleCopyFindingId(findingId: string) {
    try {
      await copyToClipboard(findingId);
      setCopiedId(findingId);
      toast.success(translate("agent:copied"));
      setTimeout(() => setCopiedId((curr) => (curr === findingId ? null : curr)), 1500);
    } catch {
      toast.error(translate("agent:copyFailed"));
    }
  }

  return (
    <section
      aria-label={translate("agent:composedChainsTitle")}
      className={cn("space-y-3 border-b border-border/70 pb-5", className)}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
          <Link2 className="size-4 text-primary" />
          {translate("agent:composedChainsTitle")}
          <Tag>{chains.length}</Tag>
        </h3>
      </div>

      <div className="space-y-3">
        {chains.map((chain, chainIdx) => {
          const conf = CONFIDENCE_STYLE[chain.chain_confidence] ?? CONFIDENCE_STYLE.candidate;
          const steps = Array.isArray(chain.steps)
            ? [...chain.steps].sort((a, b) => a.step - b.step)
            : [];
          const sharedAssets = Array.isArray(chain.shared_assets)
            ? chain.shared_assets.filter((item) => typeof item === "string" && item.trim().length > 0)
            : [];
          const assumptions = Array.isArray(chain.unproven_assumptions)
            ? chain.unproven_assumptions.filter((item) => typeof item === "string" && item.trim().length > 0)
            : [];
          const primitives = Array.isArray(chain.primitives)
            ? chain.primitives.filter((item) => typeof item === "string" && item.trim().length > 0)
            : [];

          return (
            <article
              key={chain.chain_id || `composed-${chainIdx}`}
              data-chain-confidence={chain.chain_confidence}
              className={cn(
                "space-y-3 border border-border/70 border-l-2 bg-card/60 p-3.5 text-xs",
                conf.border,
              )}
            >
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2.5 gap-y-1">
                  <Severity value={(chain.composite_severity || "high").toLowerCase()} />
                  <span className={cn("inline-flex items-center gap-1.5 font-medium", conf.text)}>
                    <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", conf.dot)} />
                    {translate(conf.labelKey)}
                  </span>
                  <h4 className="break-words text-sm font-semibold text-foreground">
                    {chain.title}
                  </h4>
                </div>
                {chain.chain_id && (
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {chain.chain_id}
                  </span>
                )}
              </div>

              {primitives.length > 0 && (
                <p className="font-mono text-[11px] text-muted-foreground">
                  {primitives.join(" → ")}
                </p>
              )}

              {chain.narrative && (
                <p className="whitespace-pre-wrap leading-relaxed text-foreground/90">
                  {chain.narrative}
                </p>
              )}

              {steps.length > 0 && (
                <div className="space-y-1.5">
                  <h5 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                    {translate("agent:composedChainSteps")}
                  </h5>
                  <ol className="divide-y divide-border/50 border-y border-border/60">
                    {steps.map((step, stepIdx) => {
                      const loc = locationLabel(step.file_path ?? null, step.line_start ?? null);
                      const isCopied = copiedId === step.finding_id;
                      return (
                        <li
                          key={`${step.finding_id || "step"}-${step.step}-${stepIdx}`}
                          className="flex flex-wrap items-center justify-between gap-2 py-2"
                        >
                          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
                            <span className="font-mono tabular-nums text-muted-foreground">
                              {step.step}.
                            </span>
                            <Severity value={(step.severity || "medium").toLowerCase()} />
                            {step.primitive && (
                              <span className="font-mono text-[11px] text-primary">
                                {step.primitive}
                              </span>
                            )}
                            <span className="break-words font-medium text-foreground">
                              {step.title}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                            {loc && <span className="break-all">{loc}</span>}
                            {step.finding_id &&
                              (onSelectFinding ? (
                                <button
                                  type="button"
                                  onClick={() => onSelectFinding(step.finding_id)}
                                  className="inline-flex items-center gap-1 border border-border/70 px-1.5 py-0.5 text-[11px] text-primary transition-colors hover:bg-surface-hover"
                                  aria-label={`${translate("agent:composedChainFocusFinding")} ${step.finding_id}`}
                                >
                                  <span>{step.finding_id}</span>
                                  <ArrowUpRight className="size-3" />
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => void handleCopyFindingId(step.finding_id)}
                                  className="inline-flex items-center gap-1 border border-border/70 px-1.5 py-0.5 text-[11px] text-muted-foreground transition-colors hover:text-foreground"
                                  aria-label={`${translate("agent:composedChainCopyFindingId")} ${step.finding_id}`}
                                >
                                  <span>{step.finding_id}</span>
                                  {isCopied ? (
                                    <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                                  ) : (
                                    <Copy className="size-3" />
                                  )}
                                </button>
                              ))}
                          </div>
                        </li>
                      );
                    })}
                  </ol>
                </div>
              )}

              {sharedAssets.length > 0 && (
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-xs">
                  <span className="font-semibold text-muted-foreground">
                    {translate("agent:composedChainSharedAssets")}:
                  </span>
                  <span className="break-all font-mono text-[11px] text-foreground">
                    {sharedAssets.join(" · ")}
                  </span>
                </div>
              )}

              {assumptions.length > 0 && (
                <div
                  className={cn(
                    "space-y-1 border-l-2 px-3 py-2",
                    chain.chain_confidence === "candidate"
                      ? "border-amber-500/75 bg-amber-500/5 text-amber-800 dark:text-amber-200"
                      : "border-border bg-surface-sunken text-muted-foreground",
                  )}
                >
                  <h5 className="flex items-center gap-1.5 text-[11px] font-semibold">
                    <AlertTriangle className="size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                    {translate("agent:composedChainUnprovenAssumptions")}
                  </h5>
                  <ul className="list-disc space-y-0.5 pl-4">
                    {assumptions.map((item, idx) => (
                      <li key={idx} className="whitespace-pre-wrap">
                        {item}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </article>
          );
        })}
      </div>
    </section>
  );
}
