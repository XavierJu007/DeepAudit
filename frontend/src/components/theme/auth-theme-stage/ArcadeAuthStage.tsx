import { useTranslation } from "react-i18next";
import { ArcadePixelBattle } from "@/components/theme/ArcadePixelBattle";
import { DotMatrixBar } from "@/components/theme/DotMatrixDisplay";
import {
  PixelCoin,
  PixelShield,
  PixelSpark,
} from "@/components/theme/PixelIcons";
import { cn } from "@/shared/utils/utils";

export function ArcadeAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();

  return (
    <section
      data-auth-stage="arcade"
      data-sl-track
      className={cn(
        "sl-panel relative w-full border-2 border-[#5B4F43] bg-[#1D1B26] p-4 sm:p-5 shadow-[inset_0_0_0_2px_#121118,inset_0_0_0_3px_hsl(40_45%_72%_/_0.45),4px_4px_0_#07060B]",
        className,
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      {/* Gold pixel dialog rivets */}
      <span aria-hidden="true" className="pointer-events-none absolute left-2 top-2 h-1.5 w-1.5 bg-[#F2B84B]" />
      <span aria-hidden="true" className="pointer-events-none absolute right-2 top-2 h-1.5 w-1.5 bg-[#F2B84B]" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-2 left-2 h-1.5 w-1.5 bg-[#F2B84B]" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-2 right-2 h-1.5 w-1.5 bg-[#F2B84B]" />

      {/* Cozy Eastward RPG marquee header */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b-2 border-[#5B4F43] pb-2.5">
        <div className="inline-flex items-center gap-2 border-2 border-[#D8C297]/55 bg-[#121118] px-2.5 py-1 shadow-[2px_2px_0_#07060B]">
          <PixelCoin className="h-3.5 w-3.5 shrink-0 text-[#F2B84B]" />
          <span className="font-display text-[10px] sm:text-[11px] font-semibold uppercase tracking-wider text-[#F6ECD9]">
            {t("common:authArcadeCabinetHeader", {
              defaultValue: "INSERT COIN · CODE AUDIT CABINET",
            })}
          </span>
          <PixelSpark className="h-3 w-3 shrink-0 text-[#52C78B]" />
          <span
            aria-hidden="true"
            className="sl-arcade-blink inline-block h-2.5 w-1.5 bg-[#F2B84B]"
          />
        </div>
        <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-[#D8C297]">
          LV.06
        </span>
      </div>

      {/* Interactive Eastward 16-bit night-alley battle */}
      <ArcadePixelBattle />

      {/* RPG HP / EXP readout strip */}
      <div className="mt-3 grid grid-cols-2 gap-3 border-2 border-[#5B4F43] bg-[#121118]/90 px-3 py-2">
        <div className="space-y-1">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
            <span className="font-semibold text-[#52C78B]">HP</span>
            <span className="tabular-nums text-[#F6ECD9]">96/100</span>
          </div>
          <DotMatrixBar value={96} max={100} segments={10} tone="secondary" label="HP" />
        </div>
        <div className="space-y-1">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
            <span className="font-semibold text-[#F2B84B]">EXP</span>
            <span className="tabular-nums text-[#F6ECD9]">84%</span>
          </div>
          <DotMatrixBar value={84} max={100} segments={10} tone="primary" label="EXP" />
        </div>
      </div>

      {/* 3-item warm parchment-beveled RPG feature strip */}
      <div className="mt-3 grid grid-cols-3 gap-2">
        <div className="flex items-center justify-center gap-1.5 border-2 border-[#5B4F43] bg-[#121118]/85 px-2 py-2 shadow-[2px_2px_0_#07060B]">
          <PixelShield className="h-3.5 w-3.5 shrink-0 text-[#52C78B]" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-[#F6ECD9]">
            {t("common:authArcadeChipAst", { defaultValue: "AST SCAN" })}
          </span>
        </div>
        <div className="flex items-center justify-center gap-1.5 border-2 border-[#5B4F43] bg-[#121118]/85 px-2 py-2 shadow-[2px_2px_0_#07060B]">
          <PixelSpark className="h-3.5 w-3.5 shrink-0 text-[#F2B84B]" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-[#F6ECD9]">
            {t("common:authArcadeChipMultiAgent", { defaultValue: "6-PHASE AI" })}
          </span>
        </div>
        <div className="flex items-center justify-center gap-1.5 border-2 border-[#5B4F43] bg-[#121118]/85 px-2 py-2 shadow-[2px_2px_0_#07060B]">
          <PixelCoin className="h-3.5 w-3.5 shrink-0 text-[#F2B84B]" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-[#F6ECD9]">
            {t("common:authArcadeChipSandbox", { defaultValue: "SANDBOX POC" })}
          </span>
        </div>
      </div>
    </section>
  );
}
