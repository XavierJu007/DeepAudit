import { useTranslation } from "react-i18next";
import { Bug, Globe, Network, Radio, Terminal } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import type { WorkshopTab } from "./helpers";

export interface WorkshopTabBarProps {
  effectiveTab: WorkshopTab;
  hasOastProof: boolean;
  hasFuzzProof: boolean;
  hasTopologyProof: boolean;
  onSelectTab: (tab: WorkshopTab) => void;
}

export function WorkshopTabBar({
  effectiveTab,
  hasOastProof,
  hasFuzzProof,
  hasTopologyProof,
  onSelectTab,
}: WorkshopTabBarProps) {
  const { t: translate } = useTranslation();

  return (
    <div
      role="tablist"
      aria-label={translate("agent:replayWorkshopTitle", {
        defaultValue: "PoC 重放验证工坊",
      })}
      className="flex flex-wrap items-center gap-5 border-b border-border/60 text-xs"
    >
      <button
        type="button"
        role="tab"
        aria-selected={effectiveTab === "sandbox"}
        onClick={() => onSelectTab("sandbox")}
        className={cn(
          "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
          effectiveTab === "sandbox"
            ? "border-primary text-foreground"
            : "border-transparent text-muted-foreground hover:text-foreground",
        )}
      >
        <Terminal className="size-3.5" />
        {translate("agent:replayTabSandbox", {
          defaultValue: "沙箱隔离重放 (--network none)",
        })}
      </button>
      <button
        type="button"
        role="tab"
        aria-selected={effectiveTab === "http_target"}
        onClick={() => onSelectTab("http_target")}
        className={cn(
          "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
          effectiveTab === "http_target"
            ? "border-primary text-foreground"
            : "border-transparent text-muted-foreground hover:text-foreground",
        )}
      >
        <Globe className="size-3.5" />
        {translate("agent:replayTabHttpTarget", { defaultValue: "HTTP 目标重放" })}
      </button>
      {hasOastProof && (
        <button
          type="button"
          role="tab"
          aria-selected={effectiveTab === "oast_proof"}
          onClick={() => onSelectTab("oast_proof")}
          className={cn(
            "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
            effectiveTab === "oast_proof"
              ? "border-primary text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground",
          )}
        >
          <Radio className="size-3.5" />
          {translate("agent:replayTabOastProof", { defaultValue: "OAST Multi-Protocol" })}
        </button>
      )}
      {hasFuzzProof && (
        <button
          type="button"
          role="tab"
          aria-selected={effectiveTab === "fuzz_proof"}
          onClick={() => onSelectTab("fuzz_proof")}
          className={cn(
            "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
            effectiveTab === "fuzz_proof"
              ? "border-primary text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground",
          )}
        >
          <Bug className="size-3.5" />
          {translate("agent:replayTabFuzzProof", { defaultValue: "libFuzzer / ASan" })}
        </button>
      )}
      {hasTopologyProof && (
        <button
          type="button"
          role="tab"
          aria-selected={effectiveTab === "topology_proof"}
          onClick={() => onSelectTab("topology_proof")}
          className={cn(
            "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
            effectiveTab === "topology_proof"
              ? "border-primary text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground",
          )}
        >
          <Network className="size-3.5" />
          {translate("agent:replayTabTopologyProof", {
            defaultValue: "Microservice Race / Chain",
          })}
        </button>
      )}
    </div>
  );
}
