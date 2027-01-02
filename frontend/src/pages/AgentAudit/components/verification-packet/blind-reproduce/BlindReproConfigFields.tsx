import { Plus, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { RoleCredentialSlot } from "@/shared/api/agentTasks";
import { ConfiguredRolesLabel } from "./BlindReproSummaryBlock";
import {
  type BlindReproMode,
  type CredEntry,
  ROLE_SLOTS,
  type RoleCredentialInputs,
} from "./blindReproHelpers";

export interface BlindReproModeSectionProps {
  mode: BlindReproMode;
  onModeChange: (next: BlindReproMode) => void;
  allowDepCache: boolean;
  onAllowDepCacheChange: (checked: boolean) => void;
  stagingUrl: string;
  onStagingUrlChange: (value: string) => void;
  allowPrivate: boolean;
  onAllowPrivateChange: (checked: boolean) => void;
  credRows: CredEntry[];
  onAddCredRow: () => void;
  onUpdateCredRow: (id: string, field: "key" | "value", value: string) => void;
  onRemoveCredRow: (id: string) => void;
  disabled: boolean;
}

export function BlindReproModeSection({
  mode,
  onModeChange,
  allowDepCache,
  onAllowDepCacheChange,
  stagingUrl,
  onStagingUrlChange,
  allowPrivate,
  onAllowPrivateChange,
  credRows,
  onAddCredRow,
  onUpdateCredRow,
  onRemoveCredRow,
  disabled,
}: BlindReproModeSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      <div className="space-y-1.5">
        <span className="block font-mono text-xs font-medium text-muted-foreground">
          {translate("agent:liveVerifyModeLabel")}
        </span>
        <div
          role="radiogroup"
          aria-label={translate("agent:liveVerifyModeLabel")}
          className="flex flex-wrap gap-4"
        >
          <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
            <ChoiceIndicator
              type="radio"
              name="blind-repro-mode"
              checked={mode === "managed_stack"}
              disabled={disabled}
              onChange={() => onModeChange("managed_stack")}
            />
            <span>{translate("agent:liveVerifyModeManagedStack")}</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
            <ChoiceIndicator
              type="radio"
              name="blind-repro-mode"
              checked={mode === "external_staging"}
              disabled={disabled}
              onChange={() => onModeChange("external_staging")}
            />
            <span>{translate("agent:liveVerifyModeExternalStaging")}</span>
          </label>
        </div>
      </div>

      {mode === "managed_stack" ? (
        <div className="space-y-2.5 border-l-2 border-primary/50 pl-3">
          <p className="leading-relaxed text-muted-foreground">
            {translate("agent:liveVerifyManagedStackNote")}
          </p>
          <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
            <ChoiceIndicator
              type="checkbox"
              checked={allowDepCache}
              disabled={disabled}
              onChange={(e) => onAllowDepCacheChange(e.target.checked)}
              className="mt-0.5"
            />
            <span className="font-medium text-foreground">
              {translate("agent:liveVerifyAllowDepCacheLabel")}
            </span>
          </label>
        </div>
      ) : (
        <div className="space-y-3 border-l-2 border-primary/50 pl-3">
          <div className="space-y-1">
            <Label
              htmlFor="blind-repro-staging-url"
              className="block font-mono text-xs text-muted-foreground"
            >
              {translate("agent:liveVerifyStagingUrlLabel")}
            </Label>
            <Input
              id="blind-repro-staging-url"
              type="url"
              value={stagingUrl}
              disabled={disabled}
              placeholder={translate("agent:liveVerifyStagingUrlPlaceholder")}
              onChange={(e) => onStagingUrlChange(e.target.value)}
              className="h-9 cyber-input font-mono text-xs"
            />
          </div>

          <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
            <ChoiceIndicator
              type="checkbox"
              checked={allowPrivate}
              disabled={disabled}
              onChange={(e) => onAllowPrivateChange(e.target.checked)}
              className="mt-0.5"
            />
            <span className="space-y-0.5">
              <span className="block font-medium text-foreground">
                {translate("agent:liveVerifyAllowPrivateLabel")}
              </span>
              <span className="block leading-relaxed">
                {translate("agent:liveVerifyAllowPrivateHint")}
              </span>
            </span>
          </label>

          <div className="space-y-2 border-t border-border/50 pt-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-xs text-muted-foreground">
                {translate("agent:liveVerifyCredentialsLabel")}
              </span>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={disabled}
                onClick={onAddCredRow}
                className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
              >
                <Plus className="size-3" />
                {translate("agent:liveVerifyAddCredential")}
              </Button>
            </div>
            <p className="text-[11px] leading-relaxed text-muted-foreground">
              {translate("agent:liveVerifyCredentialsNotice")}
            </p>
            {credRows.length > 0 && (
              <div className="space-y-1.5">
                {credRows.map((row, idx) => (
                  <div key={row.id} className="flex items-center gap-1.5">
                    <Input
                      type="text"
                      value={row.key}
                      disabled={disabled}
                      autoComplete="off"
                      aria-label={`${translate("agent:liveVerifyCredentialKeyPlaceholder")} ${idx + 1}`}
                      placeholder={translate("agent:liveVerifyCredentialKeyPlaceholder")}
                      onChange={(e) => onUpdateCredRow(row.id, "key", e.target.value)}
                      className="h-8 flex-1 cyber-input font-mono text-xs"
                    />
                    <Input
                      type="password"
                      value={row.value}
                      disabled={disabled}
                      autoComplete="new-password"
                      aria-label={`${translate("agent:liveVerifyCredentialValuePlaceholder")} ${idx + 1}`}
                      placeholder={translate("agent:liveVerifyCredentialValuePlaceholder")}
                      onChange={(e) => onUpdateCredRow(row.id, "value", e.target.value)}
                      className="h-8 flex-1 cyber-input font-mono text-xs"
                    />
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      disabled={disabled}
                      aria-label={translate("agent:liveVerifyRemoveCredential")}
                      onClick={() => onRemoveCredRow(row.id)}
                      className="h-8 w-8 shrink-0 p-0 text-muted-foreground hover:text-severity-critical"
                    >
                      <Trash2 className="size-3.5" />
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
}

export interface RoleCredentialsSectionProps {
  roleCreds: RoleCredentialInputs;
  onUpdateRoleCred: (
    role: RoleCredentialSlot,
    field: "username" | "password",
    value: string,
  ) => void;
  configuredRoles?: Array<RoleCredentialSlot | string> | null;
  hasRoleCredentials?: boolean;
  disabled: boolean;
}

export function RoleCredentialsSection({
  roleCreds,
  onUpdateRoleCred,
  configuredRoles,
  hasRoleCredentials,
  disabled,
}: RoleCredentialsSectionProps) {
  const { t: translate } = useTranslation();
  const filledCount = ROLE_SLOTS.filter(
    (role) => roleCreds[role].username.trim() || roleCreds[role].password,
  ).length;

  return (
    <details
      data-role-credentials-section=""
      className="border-t border-border/50 pt-2.5"
    >
      <summary className="flex cursor-pointer items-center justify-between gap-2 font-mono text-xs text-muted-foreground hover:text-foreground">
        <span>{translate("agent:liveVerifyRoleCredsTitle")}</span>
        {filledCount > 0 ? (
          <span className="font-normal tabular-nums text-muted-foreground">
            {translate("agent:liveVerifyRoleCredsCount", { count: filledCount })}
          </span>
        ) : null}
      </summary>
      <div className="mt-2.5 space-y-2">
        <ConfiguredRolesLabel
          configuredRoles={configuredRoles}
          hasRoleCredentials={hasRoleCredentials}
        />
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          {translate("agent:liveVerifyRoleCredsHint")}
        </p>
        <div className="divide-y divide-border/50 border-y border-border/50">
          {ROLE_SLOTS.map((role) => (
            <div
              key={role}
              className="grid grid-cols-1 items-center gap-2 py-2 sm:grid-cols-[4.5rem_1fr_1fr]"
            >
              <span className="font-mono text-xs text-foreground">{role}</span>
              <Input
                type="text"
                value={roleCreds[role].username}
                disabled={disabled}
                autoComplete="off"
                aria-label={translate("agent:liveVerifyRoleCredsUsernameAria", { role })}
                placeholder={translate("agent:liveVerifyRoleCredsUsernamePlaceholder")}
                onChange={(e) => onUpdateRoleCred(role, "username", e.target.value)}
                className="h-8 cyber-input font-mono text-xs"
              />
              <Input
                type="password"
                value={roleCreds[role].password}
                disabled={disabled}
                autoComplete="off"
                aria-label={translate("agent:liveVerifyRoleCredsPasswordAria", { role })}
                placeholder={translate("agent:liveVerifyRoleCredsPasswordPlaceholder")}
                onChange={(e) => onUpdateRoleCred(role, "password", e.target.value)}
                className="h-8 cyber-input font-mono text-xs"
              />
            </div>
          ))}
        </div>
      </div>
    </details>
  );
}
