import type { Dispatch, SetStateAction } from "react";
import { useTranslation } from "react-i18next";
import type { EnsembleSlot } from "./formHelpers";

interface EnsembleConfigSectionProps {
  saving: boolean;
  ensemblePassCount: number;
  onPassCountChange: (count: number) => void;
  ensembleExecutionMode: "sequential" | "parallel";
  onExecutionModeChange: (mode: "sequential" | "parallel") => void;
  ensembleSlots: EnsembleSlot[];
  onSlotsChange: Dispatch<SetStateAction<EnsembleSlot[]>>;
}

export function EnsembleConfigSection({
  saving,
  ensemblePassCount,
  onPassCountChange,
  ensembleExecutionMode,
  onExecutionModeChange,
  ensembleSlots,
  onSlotsChange,
}: EnsembleConfigSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="space-y-3 border-y border-border/70 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono text-xs font-bold uppercase text-foreground">
          {translate("agent:ensembleConfigTitle")}
        </span>
        <div className="flex items-center gap-3 text-xs">
          <div className="flex items-center gap-1" role="group" aria-label={translate("agent:ensemblePassCount")}>
            {[3, 4, 5].map(count => (
              <button
                key={count}
                type="button"
                disabled={saving}
                onClick={() => onPassCountChange(count)}
                className={`px-2 py-0.5 font-mono transition-colors border-b-2 ${
                  ensemblePassCount === count
                    ? "border-primary text-primary font-semibold"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {translate("agent:ensemblePassUnit", { count })}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2 border-l border-border/60 pl-3" role="group" aria-label={translate("agent:ensembleExecutionMode")}>
            {(["sequential", "parallel"] as const).map(mode => (
              <button
                key={mode}
                type="button"
                disabled={saving}
                onClick={() => onExecutionModeChange(mode)}
                className={`text-xs transition-colors border-b-2 ${
                  ensembleExecutionMode === mode
                    ? "border-primary text-primary font-medium"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {translate(mode === "sequential" ? "agent:ensembleModeSequential" : "agent:ensembleModeParallel")}
              </button>
            ))}
          </div>
        </div>
      </div>
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        {translate("agent:ensembleModelSlotsHint")}
      </p>
      <div className="divide-y divide-border/50">
        {ensembleSlots.slice(0, ensemblePassCount).map((slot, idx) => (
          <div key={idx} className="grid grid-cols-1 gap-2 py-2 sm:grid-cols-12 sm:items-center">
            <span className="font-mono text-[11px] font-semibold text-muted-foreground sm:col-span-2">
              {translate("agent:ensemblePassSlot", { index: idx + 1 })}
            </span>
            <input
              type="text"
              disabled={saving}
              value={slot.provider}
              placeholder={translate("agent:ensembleProviderPlaceholder")}
              onChange={e => onSlotsChange(prev => prev.map((s, i) => (i === idx ? { ...s, provider: e.target.value } : s)))}
              className="cyber-input h-8 rounded px-2 font-mono text-xs sm:col-span-3"
            />
            <input
              type="text"
              disabled={saving}
              value={slot.model}
              placeholder={translate("agent:ensembleModelPlaceholder")}
              onChange={e => onSlotsChange(prev => prev.map((s, i) => (i === idx ? { ...s, model: e.target.value } : s)))}
              className="cyber-input h-8 rounded px-2 font-mono text-xs sm:col-span-3"
            />
            <input
              type="text"
              disabled={saving}
              value={slot.baseUrl}
              placeholder={translate("agent:ensembleBaseUrlPlaceholder")}
              onChange={e => onSlotsChange(prev => prev.map((s, i) => (i === idx ? { ...s, baseUrl: e.target.value } : s)))}
              className="cyber-input h-8 rounded px-2 font-mono text-xs sm:col-span-2"
            />
            <input
              type="password"
              autoComplete="off"
              disabled={saving}
              value={slot.apiKey}
              placeholder={translate("agent:ensembleApiKeyPlaceholder")}
              onChange={e => onSlotsChange(prev => prev.map((s, i) => (i === idx ? { ...s, apiKey: e.target.value } : s)))}
              className="cyber-input h-8 rounded px-2 font-mono text-xs sm:col-span-2"
            />
          </div>
        ))}
      </div>
    </div>
  );
}
