import { AlertTriangle, CheckCircle2, Eye } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/shared/api/database";
import type { MaskingConfig, MaskingPreviewResponse } from "@/shared/api/llmConfig";
import { DEFAULT_PREVIEW_SAMPLE, formatElapsedMs } from "./helpers";

interface MaskingPreviewSectionProps {
  value: MaskingConfig;
  disabled: boolean;
}

export function MaskingPreviewSection({ value, disabled }: MaskingPreviewSectionProps) {
  const { t: translate } = useTranslation();

  const [sampleText, setSampleText] = useState(DEFAULT_PREVIEW_SAMPLE);
  const [previewing, setPreviewing] = useState(false);
  const [previewResult, setPreviewResult] = useState<MaskingPreviewResponse | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);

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

  return (
    <div className="pt-6 space-y-4">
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
          className="flex items-start gap-2 border-l-2 border-destructive pl-3 py-1 text-xs text-destructive"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{previewError}</span>
        </div>
      )}

      {previewResult && (
        <div className="space-y-3 pt-4 border-t border-border/50">
          <div className="flex items-center justify-between flex-wrap gap-2">
            <Label className="text-xs font-bold uppercase text-muted-foreground">
              {translate("system:maskingPreviewOutputLabel")}
            </Label>
            <div className="flex items-center flex-wrap gap-x-3 gap-y-1">
              <span
                className={`inline-flex items-center gap-1 font-mono text-xs font-medium ${
                  previewResult.roundtripOk ? "text-success" : "text-warning"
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
                    : "system:maskingPreviewRoundtripWarn",
                )}
              </span>
              <span className="font-mono text-xs text-muted-foreground">
                {translate("system:maskingPreviewHits", { count: previewResult.count })}
              </span>
              <span className="font-mono text-xs text-muted-foreground">
                {translate("system:maskingPreviewElapsed", {
                  ms: formatElapsedMs(previewResult.elapsedMs),
                })}
              </span>
            </div>
          </div>

          <pre className="rounded-md bg-surface-sunken p-3.5 font-mono text-xs text-foreground whitespace-pre-wrap break-words overflow-x-auto">
            {previewResult.masked}
          </pre>

          {previewResult.hits.length > 0 ? (
            <div className="flex flex-wrap gap-x-4 gap-y-1.5 font-mono text-xs text-foreground">
              {previewResult.hits.map((hit, index) => (
                <span
                  key={`${hit.kind}-${hit.placeholder}-${index}`}
                  title={translate("system:maskingPreviewHitTitle", {
                    by: hit.by,
                    placeholder: hit.placeholder,
                  })}
                >
                  {`${hit.kind} · ${hit.head} · ${hit.length}`}
                </span>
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
  );
}
