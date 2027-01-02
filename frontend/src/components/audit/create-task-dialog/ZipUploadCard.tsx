import { Loader2, Package, Upload } from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { FileUploadField } from "@/components/ui/FileUploadField";
import { validateZipFile } from "@/features/projects/services/repoZipScan";
import { uiLocale } from "@/i18n";
import { formatFileSize, type useZipFile } from "../hooks/useZipFile";

interface ZipUploadCardProps {
  zipState: ReturnType<typeof useZipFile>;
  canManageSource: boolean;
  onUpload: () => void;
  uploading: boolean;
}

function ZipFilePickerRow({
  zipState,
  uploading,
  onUpload,
  ariaLabel,
  className = "flex gap-2 items-center",
}: {
  zipState: ReturnType<typeof useZipFile>;
  uploading: boolean;
  onUpload: () => void;
  ariaLabel: string;
  className?: string;
}) {
  const { t: translate } = useTranslation();

  return (
    <div className={className}>
      <FileUploadField
        accept=".zip"
        file={zipState.zipFile}
        placeholder={translate("common:dropFileOrClick")}
        ariaLabel={ariaLabel}
        disabled={uploading}
        className="flex-1"
        onFileChange={(file, input) => {
          if (!file) {
            zipState.handleFileSelect(null, input);
            return;
          }
          const validation = validateZipFile(file);
          if (!validation.valid) {
            toast.error(validation.error || translate("common:invalidFile"));
            input.value = "";
            return;
          }
          zipState.handleFileSelect(file, input);
        }}
      />
      {zipState.zipFile && (
        <Button
          size="sm"
          onClick={onUpload}
          disabled={uploading}
          className="h-9 px-3 cyber-btn-primary"
        >
          {uploading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Upload className="w-4 h-4" />}
        </Button>
      )}
    </div>
  );
}

/**
 * Display stored ZIP metadata, read-only member notice, or new archive upload controls.
 */
export function ZipUploadCard({
  zipState,
  canManageSource,
  onUpload,
  uploading,
}: ZipUploadCardProps) {
  const { t: translate } = useTranslation();

  if (zipState.loading) {
    return (
      <div className="flex items-center gap-3 p-3 border border-border rounded bg-blue-50 dark:bg-blue-950/20">
        <Loader2 className="w-5 h-5 animate-spin text-blue-600 dark:text-blue-400" />
        <span className="text-sm font-mono text-blue-600 dark:text-blue-400">
          {translate("audit:checkingFile")}
        </span>
      </div>
    );
  }

  if (!canManageSource) {
    const info = zipState.storedZipInfo;
    return (
      <div className="space-y-1 rounded border border-border bg-muted/40 p-3 text-sm">
        {info?.has_file && <p className="break-all font-semibold">{info.original_filename}</p>}
        <p className="text-muted-foreground">
          {translate(info?.has_file ? "projects:zipReadOnly" : "projects:zipUnavailable")}
        </p>
      </div>
    );
  }

  if (zipState.storedZipInfo?.has_file) {
    return (
      <div className="p-3 border border-border rounded bg-emerald-50 dark:bg-emerald-950/20 space-y-3">
        <div className="flex items-center gap-3">
          <div className="p-1.5 bg-emerald-500/20 rounded">
            <Package className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="flex-1">
            <p className="text-sm font-bold text-emerald-700 dark:text-emerald-300 font-mono">
              {zipState.storedZipInfo.original_filename}
            </p>
            <p className="text-xs text-emerald-600 dark:text-emerald-500 font-mono">
              {zipState.storedZipInfo.file_size && formatFileSize(zipState.storedZipInfo.file_size)}
              {zipState.storedZipInfo.uploaded_at &&
                ` / ${new Date(zipState.storedZipInfo.uploaded_at).toLocaleDateString(uiLocale())}`}
            </p>
          </div>
        </div>

        <div className="flex gap-4 pt-2 border-t border-emerald-500/20">
          <label className="flex items-center gap-2 cursor-pointer font-mono text-sm">
            <ChoiceIndicator
              type="radio"
              name="zip_source"
              checked={zipState.useStoredZip}
              onChange={() => zipState.switchToStored()}
            />
            <span className="text-emerald-700 dark:text-emerald-300">
              {translate("audit:useThisFile")}
            </span>
          </label>
          <label className="flex items-center gap-2 cursor-pointer font-mono text-sm">
            <ChoiceIndicator
              type="radio"
              name="zip_source"
              checked={!zipState.useStoredZip}
              onChange={() => zipState.switchToUpload()}
            />
            <span className="text-emerald-700 dark:text-emerald-300">
              {translate("common:uploadNewFile")}
            </span>
          </label>
        </div>

        {!zipState.useStoredZip && (
          <ZipFilePickerRow
            zipState={zipState}
            uploading={uploading}
            onUpload={onUpload}
            ariaLabel={translate("common:uploadNewFile")}
          />
        )}
      </div>
    );
  }

  return (
    <div className="p-3 border border-dashed border-amber-500/50 rounded bg-amber-50 dark:bg-amber-950/20">
      <div className="flex items-start gap-3">
        <div className="p-1.5 bg-amber-500/20 rounded">
          <Upload className="w-4 h-4 text-amber-600 dark:text-amber-400" />
        </div>
        <div className="flex-1">
          <p className="text-sm font-bold text-amber-700 dark:text-amber-300 font-mono uppercase">
            {translate("audit:uploadZipFile")}
          </p>
          <ZipFilePickerRow
            zipState={zipState}
            uploading={uploading}
            onUpload={onUpload}
            ariaLabel={translate("audit:uploadZipFile")}
            className="flex gap-2 items-center mt-2"
          />
        </div>
      </div>
    </div>
  );
}
