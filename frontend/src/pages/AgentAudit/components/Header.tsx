import { useTranslation } from "react-i18next";
import { ArrowLeft, Download, Loader2, Plus, RotateCcw, Square } from "lucide-react";
import { Link } from "react-router-dom";
import { ShadowLensLogo } from "@/assets/brand/ShadowLensLogo";
import { Button } from "@/components/ui/button";
import { isV2Task } from "../workbench";
import { formatTitle } from "../utils";
import type { HeaderProps } from "../types";
import { StatusBadge } from "./StatusBadge";

const control = "h-8 gap-1.5 rounded-md px-2 text-[11px] shadow-none sm:px-2.5 sm:text-xs [&_svg]:size-3.5";

export function Header({ task, isRunning, canCancel, isCancelling, onCancel, canResume, isResuming, onResume, onExport, onNewAudit }: HeaderProps) {
  const { t: translate } = useTranslation();
  if (!task) return null;
  const v2 = isV2Task(task);
  const engineLabel = { standard: translate("agent:standardEngine"), deep_joern: "Joern", deep_codeql: "CodeQL" }[task.engine_mode];
  const name = formatTitle(task.name || "") || task.id.slice(0, 8);
  return <header className="relative flex min-h-14 shrink-0 flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-border bg-card px-4 py-2 lg:flex-nowrap lg:px-5">
    <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-primary/45 to-transparent" />
    <div className="flex min-w-0 basis-full items-center gap-2.5 pl-16 md:pl-0 lg:flex-1">
      <Link to="/audit-tasks" aria-label={translate("agent:backToAuditTasks")} title={translate("agent:backToAuditTasks")} className="grid size-7 shrink-0 place-items-center rounded-md text-muted-foreground hover:bg-surface-hover hover:text-foreground">
        <ArrowLeft className="size-4" />
      </Link>
      <div className="flex shrink-0 items-center gap-2 border-r border-border pr-2.5">
        <span aria-label="ShadowLens" className="relative inline-flex items-center justify-center rounded-lg border border-primary/30 bg-primary/10 p-1.5 text-primary">
          <ShadowLensLogo variant="micro" size={18} />
          {isRunning && <span className="absolute -right-1 -top-1 size-2 rounded-full bg-emerald-500"><span className="absolute inset-0 rounded-full bg-emerald-500 motion-safe:animate-ping" /></span>}
        </span>
        <span className="hidden flex-col leading-none xl:flex">
          <strong className="font-display text-sm tracking-wide text-foreground">Shadow<span className="text-primary">Lens</span></strong>
          <span className="mt-0.5 text-[9px] uppercase tracking-[0.16em] text-muted-foreground">{translate("common:uiSecurityAgent")}</span>
        </span>
      </div>
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1 lg:flex-nowrap">
        <span className="rounded border border-border bg-surface-sunken px-1.5 py-0.5 font-mono text-[10px] tracking-wider text-muted-foreground">TASK</span>
        <h1 className="min-w-0 truncate font-mono text-sm font-semibold" title={name}>{name}</h1>
        <StatusBadge status={task.status} size="sm" />
        <span className="shrink-0 text-[11px] text-muted-foreground">{v2
          ? `${engineLabel} / ${task.target_files?.length ? translate("agent:targetedDeepScanFiles", { length: task.target_files.length }) : translate("agent:fullRepositoryDeepScan")}`
          : translate("agent:legacyV1RecordReadOnly")}</span>
      </div>
    </div>
    <div className="ml-auto flex min-w-0 flex-wrap items-center justify-end gap-1.5">
      {v2 && canResume && <Button size="sm" variant="outline" disabled={isResuming} onClick={onResume}
        className={`${control} border-emerald-500/35 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300`}>
        {isResuming ? <Loader2 className="motion-safe:animate-spin" /> : <RotateCcw />}{translate("agent:resumeFromCheckpoint")}
      </Button>}
      {v2 && canCancel && isRunning && <Button size="sm" variant="outline" disabled={isCancelling} onClick={onCancel}
        className={`${control} border-severity-critical/35 bg-severity-critical/10 text-severity-critical hover:bg-severity-critical/20`}>
        {isCancelling ? <Loader2 className="motion-safe:animate-spin" /> : <Square />}{translate("agent:stopTask")}
      </Button>}
      <Button size="sm" variant="outline" onClick={onExport} className={`${control} border-brand-secondary/35 bg-brand-secondary/10 text-brand-secondary hover:bg-brand-secondary/20`}>
        <Download />{translate("common:exportReport")}
      </Button>
      <Button size="sm" onClick={onNewAudit} className={`${control} bg-primary text-primary-foreground hover:bg-primary/90`}><Plus />{translate("agent:newAudit")}</Button>
    </div>
    {isRunning && <div className="pointer-events-none absolute inset-x-1/4 bottom-0 h-px bg-gradient-to-r from-transparent via-emerald-500/60 to-transparent" />}
  </header>;
}
