import { Crosshair, Loader2 } from "lucide-react";
import { type FormEvent, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  type AgentFinding,
  type BlindReproduceRequest,
  type BlindReproResult,
  blindReproduceAgentFinding,
  type RoleCredentialSlot,
} from "@/shared/api/agentTasks";
import { tierLabel } from "../../workbench";
import {
  BlindReproModeSection,
  RoleCredentialsSection,
} from "./blind-reproduce/BlindReproConfigFields";
import { BlindReproSummaryBlock } from "./blind-reproduce/BlindReproSummaryBlock";
import {
  type BlindReproMode,
  buildRoleCredentialsPayload,
  type CredEntry,
  emptyRoleCredentialInputs,
  extractApiErrorDetail,
  isValidHttpUrl,
  type RoleCredentialInputs,
  verdictText,
} from "./blind-reproduce/blindReproHelpers";

export {
  BlindReproSummaryBlock,
  ConfiguredRolesLabel,
} from "./blind-reproduce/BlindReproSummaryBlock";
export {
  extractApiErrorDetail,
  normalizeConfiguredRoles,
  statusTone,
} from "./blind-reproduce/blindReproHelpers";

export function BlindReproduceDialog({
  open,
  onOpenChange,
  taskId,
  finding,
  configuredRoles,
  hasRoleCredentials,
  onCompleted,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId: string;
  finding: AgentFinding;
  configuredRoles?: Array<RoleCredentialSlot | string> | null;
  hasRoleCredentials?: boolean;
  onCompleted: (updated: AgentFinding) => void;
}) {
  const { t: translate } = useTranslation();
  const [mode, setMode] = useState<BlindReproMode>("managed_stack");
  const [stagingUrl, setStagingUrl] = useState("");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [allowDepCache, setAllowDepCache] = useState(false);
  const [enableEnrichment, setEnableEnrichment] = useState(true);
  const [credRows, setCredRows] = useState<CredEntry[]>([]);
  const [roleCreds, setRoleCreds] = useState<RoleCredentialInputs>(emptyRoleCredentialInputs);
  const [credSeq, setCredSeq] = useState(0);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [latestResult, setLatestResult] = useState<{
    tier: AgentFinding["verification_tier"];
    blindRepro: BlindReproResult;
  } | null>(null);

  function handleOpenChange(next: boolean) {
    if (!next) {
      setCredRows([]);
      setRoleCreds(emptyRoleCredentialInputs());
      setError("");
    }
    onOpenChange(next);
  }

  async function handleRun(event: FormEvent) {
    event.preventDefault();
    if (running) return;
    setError("");

    const builtRoles = buildRoleCredentialsPayload(roleCreds);
    if (builtRoles.incompleteRole) {
      setError(
        translate("agent:liveVerifyRoleCredsIncomplete", { role: builtRoles.incompleteRole }),
      );
      return;
    }

    const payload: BlindReproduceRequest = {
      mode,
      enable_enrichment_retry: enableEnrichment,
      ...(builtRoles.payload ? { role_credentials: builtRoles.payload } : {}),
    };

    if (mode === "external_staging") {
      const trimmed = stagingUrl.trim();
      if (!isValidHttpUrl(trimmed)) {
        setError(translate("agent:liveVerifyStagingUrlRequired"));
        return;
      }
      payload.staging_url = trimmed;
      payload.allow_private_staging = allowPrivate;
      const cleanedCreds: Record<string, string> = {};
      for (const row of credRows) {
        const k = row.key.trim();
        if (k) cleanedCreds[k] = row.value;
      }
      if (Object.keys(cleanedCreds).length > 0) {
        payload.staging_credentials = cleanedCreds;
      }
    } else {
      payload.allow_dependency_cache = allowDepCache;
    }

    setRoleCreds(emptyRoleCredentialInputs());
    setRunning(true);
    try {
      const res = await blindReproduceAgentFinding(taskId, finding.id, payload);
      setCredRows([]);
      const mergedFinding: AgentFinding = {
        ...finding,
        ...res.finding,
        verification_tier: (res.finding?.verification_tier ??
          res.verification_tier) as AgentFinding["verification_tier"],
        status: res.finding?.status ?? res.status,
        is_verified: res.finding?.is_verified ?? res.is_verified,
        framework_caveat: res.finding?.framework_caveat ?? res.framework_caveat,
        blind_repro: res.finding?.blind_repro ?? res.blind_repro,
      };
      setLatestResult({
        tier: mergedFinding.verification_tier,
        blindRepro: mergedFinding.blind_repro ?? res.blind_repro,
      });
      const vLabel = verdictText(res.verdict, translate).label;
      toast.success(translate("agent:blindReproCompletedToast", { verdict: vLabel }));
      onCompleted(mergedFinding);
    } catch (err) {
      const detail = extractApiErrorDetail(err, translate("agent:blindReproFailed"));
      setError(detail);
      toast.error(detail);
    } finally {
      setRunning(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="cyber-dialog flex max-h-[88dvh] w-[min(94vw,36rem)] max-w-none flex-col gap-0 overflow-hidden p-0">
        <DialogHeader className="cyber-dialog-header flex-shrink-0 px-5 py-4">
          <DialogTitle className="flex items-center gap-2 font-mono text-sm font-bold text-foreground">
            <Crosshair className="size-4 text-primary" />
            {translate("agent:blindReproDialogTitle")}
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            {translate("agent:blindReproDialogSubtitle")}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleRun} className="flex min-h-0 flex-1 flex-col">
          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 py-4 text-xs">
            <BlindReproModeSection
              mode={mode}
              onModeChange={(next) => {
                setMode(next);
                setError("");
              }}
              allowDepCache={allowDepCache}
              onAllowDepCacheChange={setAllowDepCache}
              stagingUrl={stagingUrl}
              onStagingUrlChange={(value) => {
                setStagingUrl(value);
                if (error) setError("");
              }}
              allowPrivate={allowPrivate}
              onAllowPrivateChange={setAllowPrivate}
              credRows={credRows}
              onAddCredRow={() => {
                const next = credSeq + 1;
                setCredSeq(next);
                setCredRows((prev) => [...prev, { id: `br-cred-${next}`, key: "", value: "" }]);
              }}
              onUpdateCredRow={(id, field, value) =>
                setCredRows((prev) =>
                  prev.map((item) => (item.id === id ? { ...item, [field]: value } : item)),
                )
              }
              onRemoveCredRow={(id) =>
                setCredRows((prev) => prev.filter((item) => item.id !== id))
              }
              disabled={running}
            />

            <RoleCredentialsSection
              roleCreds={roleCreds}
              onUpdateRoleCred={(role, field, value) => {
                setRoleCreds((prev) => ({
                  ...prev,
                  [role]: { ...prev[role], [field]: value },
                }));
                if (error) setError("");
              }}
              configuredRoles={configuredRoles}
              hasRoleCredentials={hasRoleCredentials}
              disabled={running}
            />

            <label className="flex cursor-pointer items-start gap-2.5 border-t border-border/50 pt-3 text-xs text-muted-foreground">
              <ChoiceIndicator
                type="checkbox"
                checked={enableEnrichment}
                disabled={running}
                onChange={(e) => setEnableEnrichment(e.target.checked)}
                className="mt-0.5"
              />
              <span className="font-medium text-foreground">
                {translate("agent:blindReproEnableEnrichmentLabel")}
              </span>
            </label>

            {error && (
              <div
                role="alert"
                className="border-l-2 border-severity-critical/70 bg-severity-critical/5 px-3 py-2 text-xs text-severity-critical"
              >
                {error}
              </div>
            )}

            {latestResult && (
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 font-mono text-[11px] text-muted-foreground">
                  <span>{translate("agent:verification")}</span>
                  <span className="font-semibold text-foreground">
                    {tierLabel(latestResult.tier)}
                  </span>
                </div>
                <BlindReproSummaryBlock result={latestResult.blindRepro} />
              </div>
            )}
          </div>

          <DialogFooter className="cyber-dialog-footer items-center bg-muted px-5 py-3">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={running}
              onClick={() => handleOpenChange(false)}
              className="font-mono text-muted-foreground hover:text-foreground"
            >
              {translate("common:close")}
            </Button>
            <Button
              type="submit"
              size="sm"
              disabled={running}
              className="cyber-btn-primary gap-1.5 font-mono font-bold"
            >
              {running ? (
                <Loader2 className="size-3.5 motion-safe:animate-spin" />
              ) : (
                <Crosshair className="size-3.5" />
              )}
              {running
                ? translate("agent:blindReproRunning")
                : translate("agent:blindReproRunButton")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
