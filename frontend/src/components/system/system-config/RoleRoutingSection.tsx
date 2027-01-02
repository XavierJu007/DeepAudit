import { useTranslation } from "react-i18next";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  DEFAULT_ROLE_ROUTING,
  ROLE_KEYS,
  type LLMSettings,
  type RoleKey,
  type RoleModelOverride,
} from "@/shared/api/llmConfig";
import { REASONING_EFFORT_OPTIONS, type UpdateConfigFn } from "./helpers";

interface RoleRoutingSectionProps {
  llm: LLMSettings;
  invalidMaxCostUsd: boolean;
  invalidMaxRetries: boolean;
  onUpdateConfig: UpdateConfigFn;
  onUpdateRoleRouting: (role: RoleKey, patch: Partial<RoleModelOverride>) => void;
}

export function RoleRoutingSection({
  llm,
  invalidMaxCostUsd,
  invalidMaxRetries,
  onUpdateConfig,
  onUpdateRoleRouting,
}: RoleRoutingSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="pt-8 border-t border-border/60 space-y-5">
      <div className="space-y-1">
        <h3 className="text-sm font-bold uppercase tracking-wider text-foreground">
          {translate("system:roleRoutingTitle")}
        </h3>
        <p className="text-xs text-muted-foreground">{translate("system:roleRoutingDescription")}</p>
      </div>

      <div className="space-y-1">
        {ROLE_KEYS.map(role => {
          const entry = llm.roleRouting?.[role] ?? DEFAULT_ROLE_ROUTING[role];
          return (
            <div
              key={role}
              className="grid grid-cols-1 md:grid-cols-[9rem_1fr_13rem] items-center gap-3 py-1.5"
            >
              <Label
                htmlFor={`role-model-${role}`}
                className="text-xs font-mono font-bold uppercase text-foreground"
              >
                {translate(`system:role_${role}`)}
              </Label>
              <Input
                id={`role-model-${role}`}
                list="llm-model-suggestions"
                value={entry.model}
                onChange={event => onUpdateRoleRouting(role, { model: event.target.value })}
                placeholder={translate("system:inheritGlobalModel")}
                aria-label={`${translate(`system:role_${role}`)} ${translate("system:roleModelOverride")}`}
                className="h-9 cyber-input font-mono text-sm"
              />
              <Select
                value={entry.reasoningEffort || "default"}
                onValueChange={value =>
                  onUpdateRoleRouting(role, {
                    reasoningEffort:
                      value === "default" ? "" : (value as RoleModelOverride["reasoningEffort"]),
                  })
                }
              >
                <SelectTrigger
                  id={`role-effort-${role}`}
                  aria-label={`${translate(`system:role_${role}`)} ${translate("system:roleEffortOverride")}`}
                  className="h-9 cyber-input font-mono text-sm"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="cyber-dialog border-border">
                  {REASONING_EFFORT_OPTIONS.map(value => (
                    <SelectItem key={value} value={value} className="font-mono text-sm py-1.5">
                      {translate(`system:effort_${value}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          );
        })}
      </div>

      <div className="pt-5 border-t border-border/60 space-y-3">
        <span className="text-xs text-muted-foreground uppercase font-semibold">
          {translate("system:budgetGuardrailsTitle")}
        </span>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <Label htmlFor="maxCostUsd" className="text-xs text-muted-foreground uppercase">
              {translate("system:maxCostPerTaskUsd")}
            </Label>
            <Input
              id="maxCostUsd"
              type="number"
              min="0"
              step="0.01"
              value={llm.maxCostUsd ?? ""}
              onChange={event =>
                onUpdateConfig("maxCostUsd", event.target.value === "" ? null : event.target.valueAsNumber)
              }
              aria-invalid={invalidMaxCostUsd}
              aria-describedby="maxCostUsd-help"
              placeholder="0.00"
              className="h-10 cyber-input font-mono"
            />
            <p
              id="maxCostUsd-help"
              className={invalidMaxCostUsd ? "text-xs text-destructive" : "text-xs text-muted-foreground"}
            >
              {translate(invalidMaxCostUsd ? "system:maxCostRangeError" : "system:maxCostPerTaskHelp")}
            </p>
          </div>
          <div className="space-y-2">
            <Label htmlFor="maxRetries" className="text-xs text-muted-foreground uppercase">
              {translate("system:maxAutoRetries")}
            </Label>
            <Input
              id="maxRetries"
              type="number"
              min="0"
              max="5"
              step="1"
              value={llm.maxRetries ?? 1}
              onChange={event =>
                onUpdateConfig("maxRetries", event.target.value === "" ? 0 : event.target.valueAsNumber)
              }
              aria-invalid={invalidMaxRetries}
              aria-describedby="maxRetries-help"
              className="h-10 cyber-input font-mono"
            />
            <p
              id="maxRetries-help"
              className={invalidMaxRetries ? "text-xs text-destructive" : "text-xs text-muted-foreground"}
            >
              {translate(invalidMaxRetries ? "system:maxRetriesRangeError" : "system:maxAutoRetriesHelp")}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
