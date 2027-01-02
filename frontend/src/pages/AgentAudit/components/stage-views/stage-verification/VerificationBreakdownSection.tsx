import { Info } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import type { VerificationBreakdown } from "./verificationSelectors";

export interface VerificationBreakdownSectionProps {
  breakdown: VerificationBreakdown;
}

interface TierCellDescriptor {
  tierKey: string;
  label: string;
  value: number;
  cellClass: string;
  valueClass: string;
}

interface BarSegmentDescriptor {
  key: string;
  count: number;
  barClass: string;
}

/**
 * Renders the 7-column verification tier breakdown, proportional progress bar,
 * and static dual-proof caveat notice.
 */
export function VerificationBreakdownSection({
  breakdown,
}: VerificationBreakdownSectionProps) {
  const { t: translate } = useTranslation();

  const sandboxDynamicCount = breakdown.tierA + breakdown.tierB;
  const totalCount = Math.max(
    1,
    breakdown.tierALive +
      sandboxDynamicCount +
      breakdown.tierC +
      breakdown.unreproducible +
      breakdown.unverified,
  );

  const cells: TierCellDescriptor[] = [
    {
      tierKey: "tier_a_live_verified",
      label: translate("agent:stageVerifyTierALive", { defaultValue: "Tier A · 实弹盲测" }),
      value: breakdown.tierALive,
      cellClass: "min-w-0 py-1 xl:py-0 xl:pr-3",
      valueClass: "text-success",
    },
    {
      tierKey: "tier_a_poc",
      label: translate("agent:stageVerifyTierA", { defaultValue: "Tier A · 动态 PoC" }),
      value: breakdown.tierA,
      cellClass: "min-w-0 py-1 xl:px-3 xl:py-0",
      valueClass: "text-success",
    },
    {
      tierKey: "tier_b_script",
      label: translate("agent:stageVerifyTierB", { defaultValue: "Tier B · 脚本实测" }),
      value: breakdown.tierB,
      cellClass: "min-w-0 py-1 xl:px-3 xl:py-0",
      valueClass: "text-foreground",
    },
    {
      tierKey: "tier_c_static",
      label: translate("agent:stageVerifyTierC", { defaultValue: "Tier C · 静态模板" }),
      value: breakdown.tierC,
      cellClass: "min-w-0 py-1 xl:px-3 xl:py-0",
      valueClass: "text-warning",
    },
    {
      tierKey: "unreproducible",
      label: translate("agent:stageVerifyUnreproducible", { defaultValue: "无法复现" }),
      value: breakdown.unreproducible,
      cellClass: "min-w-0 py-1 xl:px-3 xl:py-0",
      valueClass:
        breakdown.unreproducible > 0 ? "text-severity-critical" : "text-muted-foreground",
    },
    {
      tierKey: "unverified",
      label: translate("agent:stageVerifyUnverified", { defaultValue: "待验证" }),
      value: breakdown.unverified,
      cellClass: "min-w-0 py-1 xl:px-3 xl:py-0",
      valueClass: "text-muted-foreground",
    },
    {
      tierKey: "dual_proof_verified",
      label: translate("agent:stageVerifyDualProof", { defaultValue: "双证验证" }),
      value: breakdown.dualProof,
      cellClass: "min-w-0 py-1 xl:py-0 xl:pl-3",
      valueClass: "text-primary",
    },
  ];

  const barSegments: BarSegmentDescriptor[] = [
    { key: "tierALive", count: breakdown.tierALive, barClass: "bg-success" },
    { key: "sandboxDynamic", count: sandboxDynamicCount, barClass: "bg-success/65" },
    { key: "tierC", count: breakdown.tierC, barClass: "bg-warning" },
    { key: "unreproducible", count: breakdown.unreproducible, barClass: "bg-severity-critical/70" },
    { key: "unverified", count: breakdown.unverified, barClass: "bg-muted-foreground/35" },
  ];

  const hasAnyBarSegment = barSegments.some((segment) => segment.count > 0);

  return (
    <section className="space-y-3">
      <h3 className="text-sm font-semibold text-foreground">
        {translate("agent:stageVerifyBreakdownTitle", { defaultValue: "验证分层统计" })}
      </h3>

      <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-y border-border/60 py-3 sm:grid-cols-4 xl:grid-cols-7 xl:gap-x-0 xl:gap-y-0 xl:divide-x xl:divide-border/50">
        {cells.map((cell) => (
          <div key={cell.tierKey} data-breakdown-tier={cell.tierKey} className={cell.cellClass}>
            <dt className="text-[11px] text-muted-foreground">{cell.label}</dt>
            <dd
              className={cn(
                "mt-1 font-mono text-xl font-semibold tabular-nums",
                cell.valueClass,
              )}
            >
              {cell.value}
            </dd>
          </div>
        ))}
      </dl>

      {hasAnyBarSegment && (
        <div aria-hidden="true" className="flex h-1 w-full overflow-hidden bg-border/40">
          {barSegments.map((segment) =>
            segment.count > 0 ? (
              <div
                key={segment.key}
                className={segment.barClass}
                style={{ width: `${(segment.count / totalCount) * 100}%` }}
              />
            ) : null,
          )}
        </div>
      )}

      {breakdown.tierC > 0 && (
        <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
          <Info className="mt-0.5 size-3.5 shrink-0 text-warning" />
          <span>
            {translate("agent:verificationStaticDualProofNote", {
              defaultValue:
                "静态推导模板仅用于人工复核，未在沙箱执行，不会触发自动 Dual-Proof。",
            })}
          </span>
        </p>
      )}
    </section>
  );
}
