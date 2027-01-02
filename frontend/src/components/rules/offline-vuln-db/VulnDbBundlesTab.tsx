import { Trash2, Upload } from "lucide-react";
import type { FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { FileUploadField } from "@/components/ui/FileUploadField";
import type { VulnDbBundle } from "@/shared/api/vulnDb";

export interface VulnDbBundlesTabProps {
  isAdmin: boolean;
  bundles: VulnDbBundle[];
  selectedFile: File | null;
  importing: boolean;
  deletingId: string | null;
  onSelectFile: (file: File | null) => void;
  onImportSubmit: (event: FormEvent) => void;
  onDeleteBundle: (bundleId: string) => void;
}

export function VulnDbBundlesTab({
  isAdmin,
  bundles,
  selectedFile,
  importing,
  deletingId,
  onSelectFile,
  onImportSubmit,
  onDeleteBundle,
}: VulnDbBundlesTabProps) {
  const { t: translate } = useTranslation();

  return (
    <div role="tabpanel" className="space-y-5">
      {isAdmin ? (
        <form onSubmit={onImportSubmit} className="flex flex-wrap items-end gap-3 border-b border-border/60 pb-5">
          <div className="min-w-[240px] flex-1 space-y-1.5">
            <label
              htmlFor="vuln-db-bundle-upload"
              className="block text-xs font-medium text-muted-foreground"
            >
              {translate("rulesPrompts:vulnDbUploadLabel")}
            </label>
            <FileUploadField
              id="vuln-db-bundle-upload"
              accept=".json,.zip"
              disabled={importing}
              file={selectedFile}
              hint=".json / .zip"
              onFileChange={onSelectFile}
              onClear={() => onSelectFile(null)}
            />
          </div>
          <Button
            type="submit"
            size="sm"
            className="cyber-btn-primary h-9"
            disabled={!selectedFile || importing}
          >
            <Upload className="mr-1.5 h-4 w-4" />
            {importing ? translate("rulesPrompts:vulnDbImporting") : translate("rulesPrompts:vulnDbImportButton")}
          </Button>
        </form>
      ) : (
        <p className="border-l-2 border-border pl-3 text-xs text-muted-foreground">
          {translate("rulesPrompts:vulnDbAdminOnlyNote")}
        </p>
      )}

      {bundles.length === 0 ? (
        <p className="py-10 text-center text-sm text-muted-foreground">{translate("rulesPrompts:vulnDbNoBundles")}</p>
      ) : (
        <div className="overflow-x-auto border-t border-border/60">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-border/70 text-xs font-mono text-muted-foreground">
              <tr>
                <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbBundleFilename")}</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbBundleEntries")}</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbBundleSha256")}</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">{translate("rulesPrompts:vulnDbBundleImportedAt")}</th>
                {isAdmin && (
                  <th scope="col" className="py-2.5 text-right font-medium">{translate("rulesPrompts:vulnDbBundleActions")}</th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50">
              {bundles.map((bundle) => (
                <tr key={bundle.id}>
                  <td className="py-3 pr-4 font-mono text-xs text-foreground">{bundle.filename}</td>
                  <td className="py-3 pr-4 font-mono text-xs tabular-nums text-foreground">{bundle.entry_count}</td>
                  <td className="py-3 pr-4 font-mono text-xs text-muted-foreground">{bundle.sha256.slice(0, 8)}</td>
                  <td className="py-3 pr-4 font-mono text-xs text-muted-foreground">{bundle.imported_at}</td>
                  {isAdmin && (
                    <td className="py-3 text-right">
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        aria-label={`${translate("rulesPrompts:vulnDbDeleteBundle")} ${bundle.filename}`}
                        disabled={deletingId === bundle.id}
                        onClick={() => onDeleteBundle(bundle.id)}
                        className="h-8 w-8 text-muted-foreground hover:bg-rose-500/20 hover:text-rose-600 dark:hover:text-rose-400"
                      >
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
