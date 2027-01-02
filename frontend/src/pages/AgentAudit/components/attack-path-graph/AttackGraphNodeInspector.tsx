import { useTranslation } from "react-i18next";
import { ArrowUpRight, Check, Copy, FileCode2, ShieldCheck, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/shared/utils/utils";
import { locationLabel } from "../../workbench";
import { asStringArray, roleAccent } from "./layout";
import type { AttackGraphNode, CallChainGuardItem } from "./types";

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

export interface AttackGraphNodeInspectorProps {
  node: AttackGraphNode;
  unmatchedGuards: Array<string | CallChainGuardItem>;
  canOpenSource: boolean;
  onOpenSource: () => void;
  copiedLoc: boolean;
  onCopyLocation: (loc: string) => void;
  onSelectNode?: (node: AttackGraphNode) => void;
  onClose: () => void;
}

export function AttackGraphNodeInspector({
  node,
  unmatchedGuards,
  canOpenSource,
  onOpenSource,
  copiedLoc,
  onCopyLocation,
  onSelectNode,
  onClose,
}: AttackGraphNodeInspectorProps) {
  const { t: translate } = useTranslation();

  const selectedLoc = locationLabel(node.file_path, node.line_start, node.line_end);
  const summaryParamsToSink = asStringArray(node.summary?.tainted_params_to_sink);
  const summaryParamsToReturn = asStringArray(node.summary?.tainted_params_to_return);
  const summarySanitizers = asStringArray(node.summary?.sanitizers);
  const summaryAuthChecks = asStringArray(node.summary?.auth_checks);
  const hasSummaryDetails =
    summaryParamsToSink.length > 0 ||
    summaryParamsToReturn.length > 0 ||
    summarySanitizers.length > 0 ||
    summaryAuthChecks.length > 0;
  const inspectorGuards = node.guards.length > 0 ? node.guards : unmatchedGuards;
  const inspectorGuardsAreFallback = node.guards.length === 0 && unmatchedGuards.length > 0;

  return (
    <section
      aria-label={translate("agent:attackGraphInspectorTitle")}
      className="space-y-3 border-t border-border/70 pt-3 text-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span
              aria-hidden="true"
              className={cn("h-1.5 w-1.5 rounded-full", roleAccent(node.role).dot)}
            />
            <span className="font-mono text-[11px] uppercase tracking-wide text-muted-foreground">
              {translate(roleAccent(node.role).labelKey)}
            </span>
            {node.incoming_edge_kind && (
              <span className="font-mono text-[11px] text-muted-foreground">
                · {translate("agent:attackGraphIncomingEdge")}: {node.incoming_edge_kind}
              </span>
            )}
          </div>
          <h4 className="break-all font-mono text-sm font-semibold text-foreground">
            {node.symbol}
          </h4>
          {selectedLoc && (
            <p className="break-all font-mono text-[11px] text-muted-foreground">{selectedLoc}</p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {canOpenSource && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2.5 text-[11px]"
              onClick={onOpenSource}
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
              onClick={() => onCopyLocation(selectedLoc)}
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
              onClick={() => onSelectNode(node)}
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
            onClick={onClose}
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
  );
}
