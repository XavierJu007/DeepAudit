import { Database, Download, Info, Trash2, Upload } from "lucide-react";
import { type ChangeEvent, useRef } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import type { DatabaseBannerMessage } from "./helpers";
import { StatusBanner } from "./StatusBanner";

interface DatabaseOperationsSectionProps {
  isAdmin: boolean;
  loading: boolean;
  message: DatabaseBannerMessage | null;
  onExport: () => void;
  onImport: (event: ChangeEvent<HTMLInputElement>) => void;
  onClear: () => void;
}

export function DatabaseOperationsSection({
  isAdmin,
  loading,
  message,
  onExport,
  onImport,
  onClear,
}: DatabaseOperationsSectionProps) {
  const { t: translate } = useTranslation();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  return (
    <section className={`${isAdmin ? "py-6" : "pt-6"} space-y-6`}>
      <div className="flex items-center gap-2.5">
        <Database className="w-4 h-4 text-primary" />
        <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:dataManagement")}
        </h3>
      </div>
      <div className="space-y-6">
        {message && <StatusBanner banner={message} />}

        <div className="grid gap-6 md:grid-cols-3 md:gap-0 md:divide-x md:divide-border/60">
          <div className="flex flex-col gap-3 md:px-6 md:first:pl-0 md:last:pr-0">
            <h4 className="text-sm font-semibold uppercase text-foreground flex items-center gap-2">
              <Download className="h-4 w-4 text-sky-700 dark:text-sky-400" />
              {translate("system:exportData")}
            </h4>
            <p className="text-xs text-muted-foreground">
              {translate("system:databaseBackupScope")}
            </p>
            <Button
              variant="outline"
              onClick={onExport}
              disabled={loading}
              className="w-full cyber-btn-outline h-10 mt-auto"
            >
              <Download className="mr-2 h-4 w-4" />
              {translate("system:exportData")}
            </Button>
          </div>

          <div className="flex flex-col gap-3 md:px-6 md:first:pl-0 md:last:pr-0">
            <h4 className="text-sm font-semibold uppercase text-foreground flex items-center gap-2">
              <Upload className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />
              {translate("system:importData")}
            </h4>
            <p className="text-xs text-muted-foreground">
              {translate("system:restoreDataFromAJsonFileUpTo50")}
            </p>
            <Button
              variant="outline"
              onClick={() => fileInputRef.current?.click()}
              disabled={loading}
              className="w-full cyber-btn-outline h-10 mt-auto"
            >
              <Upload className="mr-2 h-4 w-4" />
              {translate("system:importData")}
            </Button>
            <input
              ref={fileInputRef}
              id="import-file"
              type="file"
              accept=".json"
              onChange={onImport}
              className="hidden"
            />
          </div>

          <div className="flex flex-col gap-3 md:px-6 md:first:pl-0 md:last:pr-0">
            <h4 className="text-sm font-semibold uppercase text-rose-700 dark:text-rose-400 flex items-center gap-2">
              <Trash2 className="h-4 w-4" />
              {translate("system:clearData")}
            </h4>
            <p className="text-xs text-muted-foreground">
              {translate("system:permanentlyDeleteAllData")}
            </p>
            <Button
              variant="outline"
              onClick={onClear}
              disabled={loading}
              className="w-full bg-rose-500/20 hover:bg-rose-500/30 text-rose-700 dark:text-rose-400 border border-rose-500/30 h-10 mt-auto"
            >
              <Trash2 className="mr-2 h-4 w-4" />
              {translate("system:clearData")}
            </Button>
          </div>
        </div>

        <div className="pt-4 border-t border-border/60 flex items-start gap-2.5 text-sm text-muted-foreground">
          <Info className="h-4 w-4 text-sky-700 dark:text-sky-400 mt-0.5 shrink-0" />
          <p>
            <strong className="uppercase text-sky-700 dark:text-sky-400">
              {translate("system:tip")}
            </strong>
            {translate("system:dataIsStoredInPostgresqlAndSyncsAcrossUsers")}
          </p>
        </div>
      </div>
    </section>
  );
}
