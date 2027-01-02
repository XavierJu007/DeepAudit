import type {
  AttackGraphEdge,
  AttackGraphNode,
  AttackGraphNodeRole,
  CallChainGuardItem,
  CallChainItem,
  CompositionalSummaryItem,
  EdgeVisualStyle,
  GraphLayout,
  TaintStepLocation,
} from "./types";

export const MIN_ZOOM = 0.5;
export const MAX_ZOOM = 2.2;
export const ZOOM_STEP = 0.2;

export const NODE_WIDTH = 200;
export const NODE_HEIGHT = 64;
export const COL_GAP = 72;
export const ROW_GAP = 28;
export const CANVAS_PAD_X = 36;
export const CANVAS_PAD_Y = 36;

export const EDGE_STYLES: Record<string, EdgeVisualStyle> = {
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

export const LEGEND_EDGE_ORDER = [
  "direct",
  "polymorphic_impl",
  "di_binding",
  "middleware",
  "async_task",
  "ambiguous_candidate",
];

export function resolveEdgeStyle(edgeKind: string): EdgeVisualStyle {
  if (edgeKind === "callback" || edgeKind === "event_topic") {
    return EDGE_STYLES.async_task;
  }
  return EDGE_STYLES[edgeKind] ?? EDGE_STYLES.direct;
}

export function roleAccent(role: AttackGraphNodeRole): { stroke: string; dot: string; labelKey: string } {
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

export function severityDotClass(severity?: string): string {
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

export function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string" && item.length > 0);
}

export function asSummary(value: unknown): CompositionalSummaryItem | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as CompositionalSummaryItem;
}

export function findSummary(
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

export function matchGuardsForNode(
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

export function truncateLabel(value: string, maxLen: number): string {
  if (value.length <= maxLen) return value;
  return `${value.slice(0, maxLen - 1)}…`;
}

export function baseFileName(filePath: string | null, line: number | null): string {
  if (!filePath) return "";
  const segments = filePath.split("/");
  const file = segments.length > 0 ? segments[segments.length - 1] : filePath;
  return typeof line === "number" ? `${file}:${line}` : file;
}

export function buildChainLayout(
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

export function clampZoom(value: number): number {
  return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Math.round(value * 100) / 100));
}

export function nodeRoleToTaintRole(role: AttackGraphNodeRole): TaintStepLocation["role"] {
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
