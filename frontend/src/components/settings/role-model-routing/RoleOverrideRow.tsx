import { ChevronDown } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { LLMProvider, ModelRoutingRole } from "@/shared/api/llmConfig";
import { cn } from "@/shared/utils/utils";
import { formatProviderModelSummary, hasRoleOverride, ROLE_META } from "./helpers";
import { RoleOverrideFields } from "./RoleOverrideFields";
import type { RoleDraft } from "./types";

interface RoleOverrideRowProps {
  role: ModelRoutingRole;
  entry: RoleDraft;
  providers: LLMProvider[];
  primaryHint: string;
  expanded: boolean;
  showKey: boolean;
  disabled: boolean;
  onFieldChange: (role: ModelRoutingRole, field: keyof RoleDraft, value: string) => void;
  onResetRole: (role: ModelRoutingRole) => void;
  onToggleExpand: (role: ModelRoutingRole) => void;
  onToggleKeyRevealed: (role: ModelRoutingRole) => void;
}

/**
 * Single hairline row displaying one routing role's inheritance status and optional override editor.
 */
export function RoleOverrideRow({
  role,
  entry,
  providers,
  primaryHint,
  expanded,
  showKey,
  disabled,
  onFieldChange,
  onResetRole,
  onToggleExpand,
  onToggleKeyRevealed,
}: RoleOverrideRowProps) {
  const { t: translate } = useTranslation();
  const meta = ROLE_META[role];
  const roleLabel = translate(meta.labelKey);
  const overridden = hasRoleOverride(entry);
  const overrideSummary = formatProviderModelSummary(entry.provider, entry.model);

  return (
    <li
      data-role={role}
      data-overridden={overridden ? "true" : "false"}
      className="py-3 transition-colors"
    >
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-baseline gap-2">
            <span className="text-xs font-semibold text-foreground">{roleLabel}</span>
            <span className="font-mono text-[11px] text-muted-foreground">{role}</span>
          </div>
          <p className="text-xs text-muted-foreground">{translate(meta.descKey)}</p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-3">
          {overridden ? (
            <span className="font-mono text-[11px] font-medium text-primary">
              {translate("agent:roleRoutingOverrideActive")}
              {overrideSummary ? ` · ${overrideSummary}` : ""}
            </span>
          ) : (
            <span className="font-mono text-[11px] text-muted-foreground">
              {translate("agent:roleRoutingInheritPrimary")}
              {primaryHint ? ` (${primaryHint})` : ""}
            </span>
          )}

          {overridden && (
            <button
              type="button"
              disabled={disabled}
              onClick={() => onResetRole(role)}
              className="text-xs text-muted-foreground underline-offset-2 transition-colors hover:text-foreground hover:underline disabled:opacity-50"
            >
              {translate("agent:roleRoutingResetRole")}
            </button>
          )}

          <button
            type="button"
            aria-expanded={expanded}
            aria-controls={`role-routing-panel-${role}`}
            disabled={disabled}
            onClick={() => onToggleExpand(role)}
            className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground disabled:opacity-50"
          >
            <span>
              {expanded
                ? translate("agent:roleRoutingCollapse")
                : translate("agent:roleRoutingConfigure")}
            </span>
            <ChevronDown
              className={cn("size-3.5 transition-transform", expanded && "rotate-180")}
            />
          </button>
        </div>
      </div>

      {expanded && (
        <RoleOverrideFields
          role={role}
          roleLabel={roleLabel}
          entry={entry}
          providers={providers}
          showKey={showKey}
          disabled={disabled}
          onFieldChange={onFieldChange}
          onToggleKeyRevealed={onToggleKeyRevealed}
        />
      )}
    </li>
  );
}
