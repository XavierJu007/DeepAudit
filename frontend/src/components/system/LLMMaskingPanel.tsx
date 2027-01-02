import { Lock, Shield, ShieldCheck, ShieldOff } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type {
  MaskingCategories,
  MaskingConfig,
  MaskingEnforcement,
} from "@/shared/api/llmConfig";
import {
  PII_CATEGORIES,
  resolveMaskingPolicy,
  SECRET_CATEGORIES,
} from "./llm-masking/helpers";
import { MaskingListsSection } from "./llm-masking/MaskingListsSection";
import { MaskingPreviewSection } from "./llm-masking/MaskingPreviewSection";

export interface LLMMaskingPanelProps {
  value: MaskingConfig;
  onChange: (next: MaskingConfig) => void;
  enforcement?: MaskingEnforcement;
  disabled?: boolean;
}

export function LLMMaskingPanel({
  value,
  onChange,
  enforcement,
  disabled = false,
}: LLMMaskingPanelProps) {
  const { t: translate } = useTranslation();
  const {
    isForced,
    isServerDisabled,
    effectiveEnabled,
    effectiveSecrets,
    effectivePersonal,
    allowLocalBypass,
    controlsDisabled,
    masterDisabled,
    secretsDisabled,
    secretCategoriesDisabled,
    personalDisabled,
    piiCategoriesDisabled,
    skipLocalDisabled,
  } = resolveMaskingPolicy(value, enforcement, disabled);

  function patchConfig(patch: Partial<MaskingConfig>) {
    onChange({ ...value, ...patch });
  }

  function toggleCategory(key: keyof MaskingCategories, checked: boolean) {
    onChange({
      ...value,
      categories: {
        ...value.categories,
        [key]: checked,
      },
    });
  }

  const StatusIcon = isForced ? Lock : effectiveEnabled ? ShieldCheck : ShieldOff;

  return (
    <div className="divide-y divide-border/60">
      {/* Header & Master Switch */}
      <div className="pb-6 space-y-5">
        <div className="flex items-start justify-between flex-wrap gap-4">
          <div className="flex items-start gap-3 min-w-0">
            <Shield className="h-5 w-5 text-primary shrink-0 mt-0.5" />
            <div className="min-w-0 space-y-1">
              <h3 className="text-base font-bold uppercase tracking-wider text-foreground">
                {translate("system:maskingTitle")}
              </h3>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {translate("system:maskingDescription")}
              </p>
            </div>
          </div>

          <span
            className={`inline-flex shrink-0 items-center gap-1.5 font-mono text-xs font-medium ${
              isForced
                ? "text-primary"
                : effectiveEnabled
                  ? "text-success"
                  : "text-muted-foreground"
            }`}
          >
            <StatusIcon className="h-3.5 w-3.5" />
            {isForced
              ? translate("system:maskingStatusEnforced")
              : effectiveEnabled
                ? translate("system:maskingStatusEnabled")
                : translate("system:maskingStatusDisabled")}
          </span>
        </div>

        {(isForced || isServerDisabled) && (
          <div
            role="note"
            className={`flex items-start gap-2.5 border-l-2 pl-3.5 py-1 text-xs ${
              isForced
                ? "border-primary/60 text-foreground"
                : "border-warning/60 text-foreground"
            }`}
          >
            {isForced ? (
              <Lock className="h-4 w-4 shrink-0 mt-0.5 text-primary" />
            ) : (
              <ShieldOff className="h-4 w-4 shrink-0 mt-0.5 text-warning" />
            )}
            <div className="space-y-1">
              <p className="font-medium">
                {translate(isForced ? "system:maskingNoticeForced" : "system:maskingNoticeDisabled")}
              </p>
              {isForced && enforcement?.forcePii && (
                <p className="text-muted-foreground">{translate("system:maskingNoticeForcedPii")}</p>
              )}
            </div>
          </div>
        )}

        {/* Master Switch */}
        <div className="flex items-center justify-between gap-4 pt-2">
          <div className="space-y-1 min-w-0">
            <Label htmlFor="masking-enabled" className="text-sm font-semibold text-foreground">
              {translate("system:maskingEnabledLabel")}
            </Label>
            <p className="text-xs text-muted-foreground">
              {translate("system:maskingEnabledHelp")}
            </p>
          </div>
          <Switch
            id="masking-enabled"
            checked={effectiveEnabled}
            disabled={masterDisabled}
            onCheckedChange={checked => patchConfig({ enabled: checked })}
          />
        </div>
      </div>

      {/* Category Controls */}
      <div className="py-6 grid grid-cols-1 lg:grid-cols-2 gap-8 lg:gap-0 lg:divide-x lg:divide-border/50">
        {/* Secrets */}
        <div className="space-y-4 lg:pr-8">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <Label htmlFor="masking-secrets" className="text-sm font-semibold text-foreground">
                {translate("system:maskingSecretsLabel")}
              </Label>
              <p className="text-xs text-muted-foreground">
                {translate("system:maskingSecretsHelp")}
              </p>
            </div>
            <Switch
              id="masking-secrets"
              checked={effectiveSecrets}
              disabled={secretsDisabled}
              onCheckedChange={checked => patchConfig({ secrets: checked })}
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-3 border-t border-border/40">
            {SECRET_CATEGORIES.map(({ key, labelKey }) => {
              const id = `masking-cat-${key}`;
              return (
                <div key={key} className="flex items-center gap-2.5">
                  <Checkbox
                    id={id}
                    checked={isForced ? true : value.categories[key]}
                    disabled={secretCategoriesDisabled}
                    onCheckedChange={checked => toggleCategory(key, checked === true)}
                  />
                  <Label
                    htmlFor={id}
                    className="text-xs text-foreground font-normal cursor-pointer"
                  >
                    {translate(labelKey)}
                  </Label>
                </div>
              );
            })}
          </div>
        </div>

        {/* Personal Information (PII) */}
        <div className="space-y-4 lg:pl-8">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <Label htmlFor="masking-personal" className="text-sm font-semibold text-foreground">
                {translate("system:maskingPersonalLabel")}
              </Label>
              <p className="text-xs text-muted-foreground">
                {translate("system:maskingPersonalHelp")}
              </p>
            </div>
            <Switch
              id="masking-personal"
              checked={effectivePersonal}
              disabled={personalDisabled}
              onCheckedChange={checked => patchConfig({ personal: checked })}
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-3 border-t border-border/40">
            {PII_CATEGORIES.map(({ key, labelKey }) => {
              const id = `masking-cat-${key}`;
              const catForced = Boolean(enforcement?.forcePii) && !isServerDisabled && key !== "privateIp";
              return (
                <div key={key} className="flex items-center gap-2.5">
                  <Checkbox
                    id={id}
                    checked={catForced ? true : value.categories[key]}
                    disabled={piiCategoriesDisabled || catForced}
                    onCheckedChange={checked => toggleCategory(key, checked === true)}
                  />
                  <Label
                    htmlFor={id}
                    className="text-xs text-foreground font-normal cursor-pointer"
                  >
                    {translate(labelKey)}
                  </Label>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Replacement & Bypass Options */}
      <div className="py-6 space-y-4">
        <h4 className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
          {translate("system:maskingOptionsTitle")}
        </h4>
        <div className="divide-y divide-border/40">
          <div className="py-3 first:pt-0 last:pb-0 flex items-start justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <Label htmlFor="masking-shape" className="text-sm font-medium text-foreground">
                {translate("system:maskingShapeLabel")}
              </Label>
              <p className="text-xs text-muted-foreground">
                {translate("system:maskingShapeHelp")}
              </p>
            </div>
            <Switch
              id="masking-shape"
              checked={value.shape}
              disabled={controlsDisabled}
              onCheckedChange={checked => patchConfig({ shape: checked })}
            />
          </div>

          <div className="py-3 first:pt-0 last:pb-0 flex items-start justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <Label htmlFor="masking-skip-local" className="text-sm font-medium text-foreground">
                {translate("system:maskingSkipLocalLabel")}
              </Label>
              <p className="text-xs text-muted-foreground">
                {translate(
                  allowLocalBypass
                    ? "system:maskingSkipLocalHelp"
                    : "system:maskingSkipLocalRestricted"
                )}
              </p>
            </div>
            <Switch
              id="masking-skip-local"
              checked={allowLocalBypass ? value.skipTrustedLocal : false}
              disabled={skipLocalDisabled}
              onCheckedChange={checked => patchConfig({ skipTrustedLocal: checked })}
            />
          </div>
        </div>
      </div>

      {/* Custom Words & Allowlist */}
      <MaskingListsSection
        words={value.words}
        allow={value.allow}
        wordsAnyCase={value.wordsAnyCase}
        wordsWhole={value.wordsWhole}
        controlsDisabled={controlsDisabled}
        isForced={isForced}
        onPatchConfig={patchConfig}
      />

      {/* Live Dry-Run Previewer */}
      <MaskingPreviewSection value={value} disabled={disabled} />
    </div>
  );
}
