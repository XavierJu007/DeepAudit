import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  baseFileName,
  EDGE_STYLES,
  LEGEND_EDGE_ORDER,
  NODE_HEIGHT,
  NODE_WIDTH,
  resolveEdgeStyle,
  roleAccent,
  truncateLabel,
} from "./layout";
import type { AttackGraphNode, GraphLayout } from "./types";

export interface AttackGraphCanvasProps {
  layout: GraphLayout;
  selectedNodeId: string | null;
  zoom: number;
  pan: { x: number; y: number };
  onMouseDown: (event: ReactMouseEvent<HTMLDivElement>) => void;
  onMouseMove: (event: ReactMouseEvent<HTMLDivElement>) => void;
  onMouseEnd: () => void;
  onNodeClick: (node: AttackGraphNode) => void;
  onNodeKeyDown: (event: ReactKeyboardEvent<SVGGElement>, node: AttackGraphNode) => void;
}

export function AttackGraphCanvas({
  layout,
  selectedNodeId,
  zoom,
  pan,
  onMouseDown,
  onMouseMove,
  onMouseEnd,
  onNodeClick,
  onNodeKeyDown,
}: AttackGraphCanvasProps) {
  const { t: translate } = useTranslation();
  const nodeById = new Map(layout.nodes.map((node) => [node.id, node]));

  return (
    <>
      {/* Interactive SVG DAG viewport */}
      <div
        className="relative overflow-hidden border border-border/60 bg-background/40 cursor-grab select-none active:cursor-grabbing"
        onMouseDown={onMouseDown}
        onMouseMove={onMouseMove}
        onMouseUp={onMouseEnd}
        onMouseLeave={onMouseEnd}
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
              const isSelected = selectedNodeId === node.id;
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
                    onNodeClick(node);
                  }}
                  onKeyDown={(event) => onNodeKeyDown(event, node)}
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
        {!selectedNodeId && (
          <span className="text-[11px] text-muted-foreground">{translate("agent:attackGraphClickHint")}</span>
        )}
      </div>
    </>
  );
}
