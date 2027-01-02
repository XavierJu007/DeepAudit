import { RotateCcw, Save } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { MODEL_ROUTING_ROLES } from "@/shared/api/llmConfig";
import { RoleOverrideRow } from "./role-model-routing/RoleOverrideRow";
import { RolePolicyToggles } from "./role-model-routing/RolePolicyToggles";
import type { RoleModelRoutingCardProps } from "./role-model-routing/types";
import { useRoleModelRouting } from "./role-model-routing/useRoleModelRouting";

export { compactRoleModels } from "./role-model-routing/helpers";
export type {
  RoleModelRoutingCardProps,
  RoleModelRoutingPayload,
} from "./role-model-routing/types";

export function RoleModelRoutingCard(props: RoleModelRoutingCardProps) {
  const { t: translate } = useTranslation();
  const {
    draft,
    dualCriticHighSeverity,
    enableProjectSecurityMemory,
    providers,
    saving,
    expandedRoles,
    revealedKeys,
    isDirty,
    overriddenCount,
    primaryHint,
    controlsDisabled,
    updateRoleField,
    resetRole,
    resetAllRoles,
    handleDualCriticChange,
    handleMemoryChange,
    toggleRoleExpanded,
    toggleRoleKeyRevealed,
    handleSave,
  } = useRoleModelRouting(props);

  return (
    <section
      aria-labelledby="role-model-routing-heading"
      className="border-t border-border/60 pt-6 space-y-5"
    >
      {/* Hairline section header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1 min-w-0 flex-1">
          <h2
            id="role-model-routing-heading"
            className="text-sm font-semibold tracking-tight text-foreground"
          >
            {translate("agent:roleRoutingCardTitle")}
          </h2>
          <p className="text-xs leading-relaxed text-muted-foreground">
            {translate("agent:roleRoutingCardDescription")}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {overriddenCount > 0 && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={controlsDisabled}
              onClick={resetAllRoles}
              className="h-8 px-2.5 text-xs text-muted-foreground hover:text-foreground"
            >
              <RotateCcw className="size-3.5 mr-1.5" />
              {translate("agent:roleRoutingResetAll")}
            </Button>
          )}
          <Button
            type="button"
            size="sm"
            disabled={controlsDisabled || (!isDirty && !props.onSave)}
            onClick={handleSave}
            className="cyber-btn-primary h-8 text-xs"
          >
            <Save className="size-3.5 mr-1.5" />
            {saving
              ? translate("agent:roleRoutingSaving")
              : translate("agent:roleRoutingSave")}
          </Button>
        </div>
      </div>

      <RolePolicyToggles
        dualCriticHighSeverity={dualCriticHighSeverity}
        enableProjectSecurityMemory={enableProjectSecurityMemory}
        disabled={controlsDisabled}
        onDualCriticChange={handleDualCriticChange}
        onMemoryChange={handleMemoryChange}
      />

      {/* 6-Role hairline override rows */}
      <div className="space-y-2">
        <div className="flex items-baseline justify-between gap-2">
          <h3 className="text-xs font-mono font-semibold uppercase tracking-wide text-muted-foreground">
            {translate("agent:roleRoutingRolesHeading")}
          </h3>
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {overriddenCount} / {MODEL_ROUTING_ROLES.length}
          </span>
        </div>

        <ul className="divide-y divide-border/40 border-y border-border/60">
          {MODEL_ROUTING_ROLES.map(role => (
            <RoleOverrideRow
              key={role}
              role={role}
              entry={draft[role]}
              providers={providers}
              primaryHint={primaryHint}
              expanded={Boolean(expandedRoles[role])}
              showKey={Boolean(revealedKeys[role])}
              disabled={controlsDisabled}
              onFieldChange={updateRoleField}
              onResetRole={resetRole}
              onToggleExpand={toggleRoleExpanded}
              onToggleKeyRevealed={toggleRoleKeyRevealed}
            />
          ))}
        </ul>
      </div>
    </section>
  );
}
