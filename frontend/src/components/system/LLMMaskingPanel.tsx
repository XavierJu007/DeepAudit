import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  Lock,
  Shield,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/shared/api/database";
import type {
  MaskingCategories,
  MaskingConfig,
  MaskingEnforcement,
  MaskingPreviewResponse,
} from "@/shared/api/llmConfig";

export interface LLMMaskingPanelProps {
  value: MaskingConfig;
  onChange: (next: MaskingConfig) => void;
  enforcement?: MaskingEnforcement;
  disabled?: boolean;
}

const DEFAULT_PREVIEW_SAMPLE = [
  "OPENAI_API_KEY=sk-proj-DemoFakeKey1234567890abcdef",
  "contact: alice@acme-internal.org",
  "mobile: 13829475610",
  "note: Basic authentication is enabled for the internal health endpoint.",
].join("\n");

const SECRET_CATEGORIES: ReadonlyArray<{ key: keyof MaskingCategories; labelKey: string }> = [
  { key: "credentials", labelKey: "system:maskingCatCredentials" },
  { key: "privateKeys", labelKey: "system:maskingCatPrivateKeys" },
  { key: "authorization", labelKey: "system:maskingCatAuthorization" },
  { key: "webhooks", labelKey: "system:maskingCatWebhooks" },
];

const PII_CATEGORIES: ReadonlyArray<{ key: keyof MaskingCategories; labelKey: string }> = [
  { key: "email", labelKey: "system:maskingCatEmail" },
  { key: "phone", labelKey: "system:maskingCatPhone" },
  { key: "idCard", labelKey: "system:maskingCatIdCard" },
  { key: "bankCard", labelKey: "system:maskingCatBankCard" },
  { key: "privateIp", labelKey: "system:maskingCatPrivateIp" },
];

function parseEntryList(draft: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const part of draft.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    result.push(trimmed);
  }
  return result;
}

function arraysEqual(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((item, idx) => item === b[idx]);
}

function formatElapsedMs(ms: number): string {
  return Number.isInteger(ms) ? String(ms) : ms.toFixed(1);
}

export function LLMMaskingPanel({
  value,
  onChange,
  enforcement,
  disabled = false,
}: LLMMaskingPanelProps) {
  const { t: translate } = useTranslation();

  const [wordsDraft, setWordsDraft] = useState(() => value.words.join(", "));
  const [allowDraft, setAllowDraft] = useState(() => value.allow.join(", "));
  const lastEmittedWords = useRef<string[]>(value.words);
  const lastEmittedAllow = useRef<string[]>(value.allow);

  const [sampleText, setSampleText] = useState(DEFAULT_PREVIEW_SAMPLE);
  const [previewing, setPreviewing] = useState(false);
  const [previewResult, setPreviewResult] = useState<MaskingPreviewResponse | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);

  useEffect(() => {
    if (!arraysEqual(value.words, lastEmittedWords.current)) {
      lastEmittedWords.current = value.words;
      setWordsDraft(value.words.join(", "));
    }
  }, [value.words]);

  useEffect(() => {
    if (!arraysEqual(value.allow, lastEmittedAllow.current)) {
      lastEmittedAllow.current = value.allow;
      setAllowDraft(value.allow.join(", "));
    }
  }, [value.allow]);

  const isForced = enforcement?.mode === "force";
  const isServerDisabled = enforcement?.mode === "disabled";
  const effectiveEnabled = isForced ? true : isServerDisabled ? false : value.enabled;
  const effectiveSecrets = isForced ? true : isServerDisabled ? false : value.secrets;
  const effectivePersonal = isServerDisabled
    ? false
    : enforcement?.forcePii
      ? true
      : value.personal;
  const allowLocalBypass = Boolean(enforcement?.allowLocalBypass) && !isForced;

  const controlsDisabled = disabled || isServerDisabled || !effectiveEnabled;
  const masterDisabled = disabled || Boolean(enforcement?.locked);
  const secretsDisabled = controlsDisabled || isForced;
  const secretCategoriesDisabled = secretsDisabled || !effectiveSecrets;
  const personalDisabled = controlsDisabled || Boolean(enforcement?.forcePii);
  const piiCategoriesDisabled = controlsDisabled || !effectivePersonal;
  const skipLocalDisabled = controlsDisabled || !allowLocalBypass;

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

  function handleWordsChange(draft: string) {
    setWordsDraft(draft);
    const parsed = parseEntryList(draft);
    if (!arraysEqual(parsed, lastEmittedWords.current)) {
      lastEmittedWords.current = parsed;
      patchConfig({ words: parsed });
    }
  }

  function handleAllowChange(draft: string) {
    setAllowDraft(draft);
    const parsed = parseEntryList(draft);
    if (!arraysEqual(parsed, lastEmittedAllow.current)) {
      lastEmittedAllow.current = parsed;
      patchConfig({ allow: parsed });
    }
  }

  async function handlePreview() {
    if (disabled || previewing || !sampleText.trim()) return;
    setPreviewing(true);
    setPreviewError(null);
    try {
      const result = await api.previewMasking({
        text: sampleText,
        maskingConfig: { ...value, enabled: true },
      });
      setPreviewResult(result);
    } catch (error) {
      const message = error instanceof Error ? error.message : translate("common:unknownError");
      setPreviewResult(null);
      setPreviewError(translate("system:maskingPreviewFailed", { message }));
    } finally {
      setPreviewing(false);
    }
  }

  const StatusIcon = isForced ? Lock : effectiveEnabled ? ShieldCheck : ShieldOff;

  return (
    <div className="space-y-6">
      {/* Header & Enforcement Notice */}
      <div className="cyber-card p-6 space-y-4">
        <div className="flex items-start justify-between flex-wrap gap-4">
          <div className="flex items-start gap-3 min-w-0">
            <div className="shrink-0 mt-0.5 rounded-md border border-primary/30 bg-primary/10 p-2 text-primary">
              <Shield className="h-5 w-5" />
            </div>
            <div className="min-w-0 space-y-1">
              <h3 className="text-base font-bold uppercase tracking-wider text-foreground">
                {translate("system:maskingTitle")}
              </h3>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {translate("system:maskingDescription")}
              </p>
            </div>
          </div>

          <Badge
            variant="outline"
            className={`px-2.5 py-1 text-xs font-mono ${
              isForced
                ? "border-primary/40 bg-primary/10 text-primary"
                : effectiveEnabled
                  ? "border-success/40 bg-success/10 text-success"
                  : "border-border bg-surface-sunken text-muted-foreground"
            }`}
          >
            <StatusIcon className="h-3.5 w-3.5" />
            {isForced
              ? translate("system:maskingStatusEnforced")
              : effectiveEnabled
                ? translate("system:maskingStatusEnabled")
                : translate("system:maskingStatusDisabled")}
          </Badge>
        </div>

        {(isForced || isServerDisabled) && (
          <div
            role="note"
            className={`flex items-start gap-2.5 rounded-md border p-3 text-xs ${
              isForced
                ? "border-primary/30 bg-primary/10 text-foreground"
                : "border-warning/40 bg-warning/10 text-foreground"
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
        <div className="flex items-center justify-between gap-4 rounded-md border border-border bg-surface-sunken p-4">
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
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Secrets */}
        <div className="cyber-card p-6 space-y-4">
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
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-3 border-t border-border border-dashed">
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
        <div className="cyber-card p-6 space-y-4">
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
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-3 border-t border-border border-dashed">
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
      <div className="cyber-card p-6 space-y-4">
        <h4 className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
          {translate("system:maskingOptionsTitle")}
        </h4>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="flex items-start justify-between gap-4 rounded-md border border-border bg-surface-sunken p-4">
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

          <div className="flex items-start justify-between gap-4 rounded-md border border-border bg-surface-sunken p-4">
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
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-card p-6 space-y-3">
          <Label htmlFor="masking-words" className="text-xs font-bold uppercase text-muted-foreground">
            {translate("system:maskingWordsLabel")}
          </Label>
          <Textarea
            id="masking-words"
            rows={3}
            value={wordsDraft}
            disabled={controlsDisabled}
            placeholder={translate("system:maskingWordsPlaceholder")}
            onChange={event => handleWordsChange(event.target.value)}
            className="cyber-input font-mono text-xs"
          />
          <p className="text-xs text-muted-foreground">{translate("system:maskingWordsHelp")}</p>
          <div className="flex flex-wrap gap-6 pt-2">
            <div className="flex items-center gap-2">
              <Checkbox
                id="masking-words-any-case"
                checked={value.wordsAnyCase}
                disabled={controlsDisabled}
                onCheckedChange={checked => patchConfig({ wordsAnyCase: checked === true })}
              />
              <Label
                htmlFor="masking-words-any-case"
                className="text-xs font-normal text-foreground cursor-pointer"
              >
                {translate("system:maskingWordsAnyCase")}
              </Label>
            </div>
            <div className="flex items-center gap-2">
              <Checkbox
                id="masking-words-whole"
                checked={value.wordsWhole}
                disabled={controlsDisabled}
                onCheckedChange={checked => patchConfig({ wordsWhole: checked === true })}
              />
              <Label
                htmlFor="masking-words-whole"
                className="text-xs font-normal text-foreground cursor-pointer"
              >
                {translate("system:maskingWordsWhole")}
              </Label>
            </div>
          </div>
        </div>

        <div className="cyber-card p-6 space-y-3">
          <Label htmlFor="masking-allow" className="text-xs font-bold uppercase text-muted-foreground">
            {translate("system:maskingAllowLabel")}
          </Label>
          <Textarea
            id="masking-allow"
            rows={3}
            value={allowDraft}
            disabled={controlsDisabled}
            placeholder={translate("system:maskingAllowPlaceholder")}
            onChange={event => handleAllowChange(event.target.value)}
            className="cyber-input font-mono text-xs"
          />
          <p className="text-xs text-muted-foreground">{translate("system:maskingAllowHelp")}</p>
          {isForced && (
            <p role="note" className="text-xs text-warning flex items-start gap-1.5 pt-1">
              <Lock className="h-3.5 w-3.5 shrink-0 mt-0.5" />
              <span>{translate("system:maskingAllowForcedNote")}</span>
            </p>
          )}
        </div>
      </div>

      {/* Live Dry-Run Previewer */}
      <div className="cyber-card p-6 space-y-4">
        <div className="flex items-start justify-between flex-wrap gap-4">
          <div className="space-y-1 min-w-0">
            <h4 className="text-sm font-bold uppercase tracking-wider text-foreground">
              {translate("system:maskingPreviewTitle")}
            </h4>
            <p className="text-xs text-muted-foreground">
              {translate("system:maskingPreviewDescription")}
            </p>
          </div>
          <Button
            type="button"
            onClick={handlePreview}
            disabled={disabled || previewing || !sampleText.trim()}
            className="cyber-btn-primary h-9"
          >
            {previewing ? (
              <>
                <div className="loading-spinner w-4 h-4 mr-2" />
                {translate("system:maskingPreviewRunning")}
              </>
            ) : (
              <>
                <Eye className="w-4 h-4 mr-2" />
                {translate("system:maskingPreviewButton")}
              </>
            )}
          </Button>
        </div>

        <div className="space-y-2">
          <Label
            htmlFor="masking-preview-sample"
            className="text-xs font-bold uppercase text-muted-foreground"
          >
            {translate("system:maskingPreviewSampleLabel")}
          </Label>
          <Textarea
            id="masking-preview-sample"
            rows={4}
            value={sampleText}
            disabled={disabled}
            onChange={event => setSampleText(event.target.value)}
            className="cyber-input font-mono text-xs"
          />
        </div>

        {previewError && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive"
          >
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
            <span>{previewError}</span>
          </div>
        )}

        {previewResult && (
          <div className="space-y-3 pt-3 border-t border-border border-dashed">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <Label className="text-xs font-bold uppercase text-muted-foreground">
                {translate("system:maskingPreviewOutputLabel")}
              </Label>
              <div className="flex items-center flex-wrap gap-2">
                <Badge
                  variant="outline"
                  className={`px-2 py-0.5 text-xs font-mono ${
                    previewResult.roundtripOk
                      ? "border-success/40 bg-success/10 text-success"
                      : "border-warning/40 bg-warning/10 text-warning"
                  }`}
                >
                  {previewResult.roundtripOk ? (
                    <CheckCircle2 className="h-3.5 w-3.5" />
                  ) : (
                    <AlertTriangle className="h-3.5 w-3.5" />
                  )}
                  {translate(
                    previewResult.roundtripOk
                      ? "system:maskingPreviewRoundtripOk"
                      : "system:maskingPreviewRoundtripWarn"
                  )}
                </Badge>
                <Badge
                  variant="outline"
                  className="px-2 py-0.5 text-xs font-mono bg-surface-sunken text-muted-foreground"
                >
                  {translate("system:maskingPreviewHits", { count: previewResult.count })}
                </Badge>
                <span className="font-mono text-xs text-muted-foreground">
                  {translate("system:maskingPreviewElapsed", {
                    ms: formatElapsedMs(previewResult.elapsedMs),
                  })}
                </span>
              </div>
            </div>

            <pre className="rounded-md border border-border bg-surface-sunken p-3 font-mono text-xs text-foreground whitespace-pre-wrap break-words overflow-x-auto">
              {previewResult.masked}
            </pre>

            {previewResult.hits.length > 0 ? (
              <div className="flex flex-wrap gap-2">
                {previewResult.hits.map((hit, index) => (
                  <Badge
                    key={`${hit.kind}-${hit.placeholder}-${index}`}
                    variant="outline"
                    title={translate("system:maskingPreviewHitTitle", {
                      by: hit.by,
                      placeholder: hit.placeholder,
                    })}
                    className="px-2 py-0.5 text-xs font-mono normal-case tracking-normal bg-surface-sunken text-foreground border-border"
                  >
                    {`${hit.kind} · ${hit.head} · ${hit.length}`}
                  </Badge>
                ))}
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                {translate("system:maskingPreviewNoHits")}
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
