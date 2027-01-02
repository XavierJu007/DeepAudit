import { useRef, type Dispatch, type SetStateAction } from "react";
import { useTranslation } from "react-i18next";
import { Plus, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { LiveVerificationMode } from "@/shared/api/agentTasks";
import {
  emptyRoleCredentialInputs,
  ROLE_SLOTS,
  type CredentialRow,
  type RoleCredentialInputs,
} from "./formHelpers";

interface LiveVerificationSectionProps {
  isStaticOnlyDomain: boolean;
  saving: boolean;
  liveMode: LiveVerificationMode;
  onLiveModeChange: (mode: LiveVerificationMode) => void;
  stagingUrl: string;
  onStagingUrlChange: (value: string) => void;
  stagingUrlError: string;
  onStagingUrlErrorChange: (value: string) => void;
  allowPrivateStaging: boolean;
  onAllowPrivateStagingChange: (value: boolean) => void;
  liveTriggerScope: "critical_high" | "all_active";
  onLiveTriggerScopeChange: (scope: "critical_high" | "all_active") => void;
  allowDependencyCache: boolean;
  onAllowDependencyCacheChange: (value: boolean) => void;
  credentialRows: CredentialRow[];
  onCredentialRowsChange: Dispatch<SetStateAction<CredentialRow[]>>;
  roleCreds: RoleCredentialInputs;
  onRoleCredsChange: Dispatch<SetStateAction<RoleCredentialInputs>>;
  roleCredsError: string;
  onRoleCredsErrorChange: (value: string) => void;
}

export function LiveVerificationSection({
  isStaticOnlyDomain,
  saving,
  liveMode,
  onLiveModeChange,
  stagingUrl,
  onStagingUrlChange,
  stagingUrlError,
  onStagingUrlErrorChange,
  allowPrivateStaging,
  onAllowPrivateStagingChange,
  liveTriggerScope,
  onLiveTriggerScopeChange,
  allowDependencyCache,
  onAllowDependencyCacheChange,
  credentialRows,
  onCredentialRowsChange,
  roleCreds,
  onRoleCredsChange,
  roleCredsError,
  onRoleCredsErrorChange,
}: LiveVerificationSectionProps) {
  const { t: translate } = useTranslation();
  const credSeqRef = useRef(0);

  if (isStaticOnlyDomain) {
    return (
      <p
        data-static-only-domain-note=""
        className="border-l-2 border-border-strong pl-2.5 text-xs leading-relaxed text-muted-foreground"
      >
        {translate("agent:auditDomainStaticOnlyNote")}
      </p>
    );
  }

  return (
    <details
      data-live-verification-section=""
      className="rounded-lg border border-border bg-muted/30 p-3"
    >
      <summary className="flex cursor-pointer items-center justify-between gap-2 rounded font-mono text-xs font-bold uppercase text-muted-foreground hover:text-foreground">
        <span>{translate("agent:liveVerifySectionTitle")}</span>
        <span className="font-normal normal-case text-muted-foreground">
          {liveMode === "disabled"
            ? translate("agent:liveVerifyModeDisabled")
            : liveMode === "managed_stack"
              ? translate("agent:liveVerifyModeManagedStack")
              : translate("agent:liveVerifyModeExternalStaging")}
        </span>
      </summary>

      <div className="mt-3 space-y-3 border-t border-border/50 pt-3 text-xs">
        <p className="leading-relaxed text-muted-foreground">
          {translate("agent:liveVerifySectionHint")}
        </p>

        <div className="space-y-1.5">
          <Label
            htmlFor="agent-live-verify-mode"
            className="block font-mono text-xs text-muted-foreground"
          >
            {translate("agent:liveVerifyModeLabel")}
          </Label>
          <Select
            value={liveMode}
            onValueChange={val => {
              const nextMode = val as LiveVerificationMode;
              if (nextMode !== liveMode) {
                onLiveModeChange(nextMode);
                if (nextMode !== "external_staging") {
                  onStagingUrlChange("");
                  onAllowPrivateStagingChange(false);
                  onCredentialRowsChange([]);
                }
                onRoleCredsChange(emptyRoleCredentialInputs());
                onRoleCredsErrorChange("");
              }
              onStagingUrlErrorChange("");
            }}
            disabled={saving}
          >
            <SelectTrigger
              id="agent-live-verify-mode"
              aria-label={translate("agent:liveVerifyModeLabel")}
              className="h-9 cyber-input font-mono text-xs"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="cyber-dialog border-border">
              <SelectItem value="disabled" className="font-mono text-xs">
                {translate("agent:liveVerifyModeDisabled")}
              </SelectItem>
              <SelectItem value="managed_stack" className="font-mono text-xs">
                {translate("agent:liveVerifyModeManagedStack")}
              </SelectItem>
              <SelectItem value="external_staging" className="font-mono text-xs">
                {translate("agent:liveVerifyModeExternalStaging")}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>

        {liveMode === "managed_stack" && (
          <div className="space-y-2.5 border-l-2 border-primary/50 pl-3">
            <p className="leading-relaxed text-muted-foreground">
              {translate("agent:liveVerifyManagedStackNote")}
            </p>
            <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
              <ChoiceIndicator
                type="checkbox"
                checked={allowDependencyCache}
                disabled={saving}
                onChange={e => onAllowDependencyCacheChange(e.target.checked)}
                className="mt-0.5"
              />
              <span className="space-y-0.5">
                <span className="block font-medium text-foreground">
                  {translate("agent:liveVerifyAllowDepCacheLabel")}
                </span>
                <span className="block leading-relaxed">
                  {translate("agent:liveVerifyAllowDepCacheHint")}
                </span>
              </span>
            </label>
          </div>
        )}

        {liveMode === "external_staging" && (
          <div className="space-y-3 border-l-2 border-primary/50 pl-3">
            <div className="space-y-1">
              <Label
                htmlFor="agent-live-staging-url"
                className="block font-mono text-xs text-muted-foreground"
              >
                {translate("agent:liveVerifyStagingUrlLabel")}
              </Label>
              <Input
                id="agent-live-staging-url"
                type="url"
                value={stagingUrl}
                disabled={saving}
                placeholder={translate("agent:liveVerifyStagingUrlPlaceholder")}
                onChange={e => {
                  onStagingUrlChange(e.target.value);
                  if (stagingUrlError) onStagingUrlErrorChange("");
                }}
                className="h-9 cyber-input font-mono text-xs"
              />
              {stagingUrlError && (
                <p role="alert" className="text-xs text-severity-critical">
                  {stagingUrlError}
                </p>
              )}
            </div>

            <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
              <ChoiceIndicator
                type="checkbox"
                checked={allowPrivateStaging}
                disabled={saving}
                onChange={e => onAllowPrivateStagingChange(e.target.checked)}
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
                  disabled={saving}
                  onClick={() => {
                    const nextId = `cred-${++credSeqRef.current}`;
                    onCredentialRowsChange(prev => [...prev, { id: nextId, key: "", value: "" }]);
                  }}
                  className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
                >
                  <Plus className="size-3" />
                  {translate("agent:liveVerifyAddCredential")}
                </Button>
              </div>
              <p className="text-[11px] leading-relaxed text-muted-foreground">
                {translate("agent:liveVerifyCredentialsNotice")}
              </p>
              {credentialRows.length > 0 && (
                <div className="space-y-1.5">
                  {credentialRows.map((row, idx) => (
                    <div key={row.id} className="flex items-center gap-1.5">
                      <Input
                        type="text"
                        value={row.key}
                        disabled={saving}
                        autoComplete="off"
                        aria-label={`${translate("agent:liveVerifyCredentialKeyPlaceholder")} ${idx + 1}`}
                        placeholder={translate("agent:liveVerifyCredentialKeyPlaceholder")}
                        onChange={e =>
                          onCredentialRowsChange(prev =>
                            prev.map(item => (item.id === row.id ? { ...item, key: e.target.value } : item))
                          )
                        }
                        className="h-8 flex-1 cyber-input font-mono text-xs"
                      />
                      <Input
                        type="password"
                        value={row.value}
                        disabled={saving}
                        autoComplete="new-password"
                        aria-label={`${translate("agent:liveVerifyCredentialValuePlaceholder")} ${idx + 1}`}
                        placeholder={translate("agent:liveVerifyCredentialValuePlaceholder")}
                        onChange={e =>
                          onCredentialRowsChange(prev =>
                            prev.map(item => (item.id === row.id ? { ...item, value: e.target.value } : item))
                          )
                        }
                        className="h-8 flex-1 cyber-input font-mono text-xs"
                      />
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={saving}
                        aria-label={translate("agent:liveVerifyRemoveCredential")}
                        onClick={() => onCredentialRowsChange(prev => prev.filter(item => item.id !== row.id))}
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

        {liveMode !== "disabled" && (
          <>
            <details
              data-role-credentials-section=""
              className="border-t border-border/50 pt-2.5"
            >
              <summary className="flex cursor-pointer items-center justify-between gap-2 font-mono text-xs text-muted-foreground hover:text-foreground">
                <span>{translate("agent:liveVerifyRoleCredsTitle")}</span>
                {(() => {
                  const filledCount = ROLE_SLOTS.filter(
                    role => roleCreds[role].username.trim() || roleCreds[role].password,
                  ).length;
                  return filledCount > 0 ? (
                    <span className="font-normal tabular-nums text-muted-foreground">
                      {translate("agent:liveVerifyRoleCredsCount", { count: filledCount })}
                    </span>
                  ) : null;
                })()}
              </summary>
              <div className="mt-2.5 space-y-2">
                <p className="text-[11px] leading-relaxed text-muted-foreground">
                  {translate("agent:liveVerifyRoleCredsHint")}
                </p>
                <div className="divide-y divide-border/50 border-y border-border/50">
                  {ROLE_SLOTS.map(role => (
                    <div
                      key={role}
                      className="grid grid-cols-1 items-center gap-2 py-2 sm:grid-cols-[4.5rem_1fr_1fr]"
                    >
                      <span className="font-mono text-xs text-foreground">{role}</span>
                      <Input
                        type="text"
                        value={roleCreds[role].username}
                        disabled={saving}
                        autoComplete="off"
                        aria-label={translate("agent:liveVerifyRoleCredsUsernameAria", { role })}
                        placeholder={translate("agent:liveVerifyRoleCredsUsernamePlaceholder")}
                        onChange={e => {
                          const value = e.target.value;
                          onRoleCredsChange(prev => ({
                            ...prev,
                            [role]: { ...prev[role], username: value },
                          }));
                          if (roleCredsError) onRoleCredsErrorChange("");
                        }}
                        className="h-8 cyber-input font-mono text-xs"
                      />
                      <Input
                        type="password"
                        value={roleCreds[role].password}
                        disabled={saving}
                        autoComplete="off"
                        aria-label={translate("agent:liveVerifyRoleCredsPasswordAria", { role })}
                        placeholder={translate("agent:liveVerifyRoleCredsPasswordPlaceholder")}
                        onChange={e => {
                          const value = e.target.value;
                          onRoleCredsChange(prev => ({
                            ...prev,
                            [role]: { ...prev[role], password: value },
                          }));
                          if (roleCredsError) onRoleCredsErrorChange("");
                        }}
                        className="h-8 cyber-input font-mono text-xs"
                      />
                    </div>
                  ))}
                </div>
                {roleCredsError && (
                  <p role="alert" className="text-xs text-severity-critical">
                    {roleCredsError}
                  </p>
                )}
              </div>
            </details>

            <div className="space-y-1.5 border-t border-border/50 pt-2.5">
              <span className="block font-mono text-xs text-muted-foreground">
                {translate("agent:liveVerifyTriggerSeveritiesLabel")}
              </span>
              <div role="radiogroup" aria-label={translate("agent:liveVerifyTriggerSeveritiesLabel")} className="flex flex-wrap gap-4">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                  <ChoiceIndicator
                    type="radio"
                    name="live-verify-trigger-scope"
                    checked={liveTriggerScope === "critical_high"}
                    disabled={saving}
                    onChange={() => onLiveTriggerScopeChange("critical_high")}
                  />
                  <span>{translate("agent:liveVerifyTriggerCriticalHigh")}</span>
                </label>
                <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                  <ChoiceIndicator
                    type="radio"
                    name="live-verify-trigger-scope"
                    checked={liveTriggerScope === "all_active"}
                    disabled={saving}
                    onChange={() => onLiveTriggerScopeChange("all_active")}
                  />
                  <span>{translate("agent:liveVerifyTriggerAllActive")}</span>
                </label>
              </div>
            </div>
          </>
        )}
      </div>
    </details>
  );
}
