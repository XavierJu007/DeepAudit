import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { cn, copyToClipboard } from "@/shared/utils/utils";
import { AttackGraphCanvas } from "./attack-path-graph/AttackGraphCanvas";
import { AttackGraphNodeInspector } from "./attack-path-graph/AttackGraphNodeInspector";
import { AttackGraphStepTrail } from "./attack-path-graph/AttackGraphStepTrail";
import { AttackGraphToolbar } from "./attack-path-graph/AttackGraphToolbar";
import { ComposedAttackChainsSection } from "./attack-path-graph/ComposedAttackChainsSection";
import { buildChainLayout, clampZoom, nodeRoleToTaintRole, ZOOM_STEP } from "./attack-path-graph/layout";
import type {
  AttackGraphEdge,
  AttackGraphNode,
  AttackGraphNodeRole,
  AttackPathGraphProps,
  AttackPathHopSourceHandler,
  CallChainGuardItem,
  CallChainHopItem,
  CallChainItem,
  ComposedAttackChainsSectionProps,
  CompositionalSummaryItem,
  TaintStepLocation,
} from "./attack-path-graph/types";

export type {
  AttackGraphEdge,
  AttackGraphNode,
  AttackGraphNodeRole,
  AttackPathGraphProps,
  AttackPathHopSourceHandler,
  CallChainGuardItem,
  CallChainHopItem,
  CallChainItem,
  ComposedAttackChainsSectionProps,
  CompositionalSummaryItem,
  TaintStepLocation,
};

export { ComposedAttackChainsSection };

const AttackPathHopSourceContext = createContext<AttackPathHopSourceHandler | undefined>(undefined);

export const AttackPathHopSourceProvider = AttackPathHopSourceContext.Provider;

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

  const handleSelectStep = useCallback(
    (step: TaintStepLocation, stepIndex: number, nodeId: string) => {
      if (!resolvedOnOpenHopSource) return;
      setSelectedNodeId(nodeId);
      setCopiedLoc(false);
      resolvedOnOpenHopSource(step, taintSteps, stepIndex);
    },
    [resolvedOnOpenHopSource, taintSteps],
  );

  if (!activeChain || !layout) {
    return (
      <p className={cn("border border-dashed border-border/60 px-4 py-6 text-center text-xs text-muted-foreground", className)}>
        {translate("agent:attackGraphEmpty")}
      </p>
    );
  }

  return (
    <div className={cn("space-y-3", className)}>
      <AttackGraphToolbar
        chainsCount={chains.length}
        safeIndex={safeIndex}
        activeChain={activeChain}
        chainOptions={chainOptions}
        onChainChange={handleChainChange}
        zoom={zoom}
        onZoomIn={() => setZoom((prev) => clampZoom(prev + ZOOM_STEP))}
        onZoomOut={() => setZoom((prev) => clampZoom(prev - ZOOM_STEP))}
        onResetZoomAndPan={() => {
          setZoom(1);
          setPan({ x: 0, y: 0 });
        }}
      />

      <AttackGraphCanvas
        layout={layout}
        selectedNodeId={selectedNode?.id ?? null}
        zoom={zoom}
        pan={pan}
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseEnd={handleMouseEnd}
        onNodeClick={handleNodeClick}
        onNodeKeyDown={handleNodeKeyDown}
      />

      {resolvedOnOpenHopSource && taintSteps.length > 0 && (
        <AttackGraphStepTrail
          taintSteps={taintSteps}
          stepNodeIds={stepNodeIds}
          selectedNodeId={selectedNodeId}
          onSelectStep={handleSelectStep}
        />
      )}

      {selectedNode && (
        <AttackGraphNodeInspector
          node={selectedNode}
          unmatchedGuards={layout.unmatchedGuards}
          canOpenSource={Boolean(resolvedOnOpenHopSource && selectedNode.file_path && nodeStepIndex.has(selectedNode.id))}
          onOpenSource={() => openHopForNode(selectedNode.id)}
          copiedLoc={copiedLoc}
          onCopyLocation={(loc) => void handleCopyLocation(loc)}
          onSelectNode={onSelectNode}
          onClose={() => setSelectedNodeId(null)}
        />
      )}
    </div>
  );
}
