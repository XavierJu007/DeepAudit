import { Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import type { Project } from "@/shared/types";

interface DeleteProjectDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  project: Project | null;
  onConfirm: () => void;
}

export function DeleteProjectDialog({
  open,
  onOpenChange,
  project,
  onConfirm,
}: DeleteProjectDialogProps) {
  const { t: translate } = useTranslation();

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent className="border-border cyber-dialog p-0 !fixed">
        {/* Terminal Header */}
        <div className="flex items-center gap-2 px-4 py-3 bg-rose-500/10 border-b border-rose-500/30">
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-3 rounded-full bg-red-500/80" />
            <div className="w-3 h-3 rounded-full bg-yellow-500/80" />
            <div className="w-3 h-3 rounded-full bg-green-500/80" />
          </div>
          <span className="ml-2 font-mono text-xs text-rose-600 dark:text-rose-400 tracking-wider">
            confirm_delete@shadowlens
          </span>
        </div>

        <AlertDialogHeader className="p-6">
          <AlertDialogTitle className="font-mono text-lg uppercase tracking-wider flex items-center gap-2 text-foreground">
            <Trash2 className="w-5 h-5 text-rose-600 dark:text-rose-400" />
            {translate("common:confirmDeletion")}
          </AlertDialogTitle>
          <AlertDialogDescription className="text-muted-foreground font-mono">
            {translate("projects:recycleProjectPrompt", { name: project?.name })}
          </AlertDialogDescription>
        </AlertDialogHeader>

        <div className="px-6 pb-6">
          <div className="bg-sky-500/10 border border-sky-500/30 p-4 rounded">
            <p className="text-sky-800 dark:text-sky-300 font-bold mb-2 font-mono uppercase text-sm">
              {translate("projects:systemNotice")}
            </p>
            <ul className="list-none text-sky-700 dark:text-sky-400/90 space-y-1 text-xs font-mono">
              <li className="flex items-center gap-2">
                <span className="text-sky-700 dark:text-sky-400">&gt;</span>{" "}
                {translate("projects:projectMovesToTheRecycleBin")}
              </li>
              <li className="flex items-center gap-2">
                <span className="text-sky-700 dark:text-sky-400">&gt;</span>{" "}
                {translate("projects:recoverable")}
              </li>
              <li className="flex items-center gap-2">
                <span className="text-sky-700 dark:text-sky-400">&gt;</span>{" "}
                {translate("projects:auditDataIsRetained")}
              </li>
              <li className="flex items-center gap-2">
                <span className="text-sky-700 dark:text-sky-400">&gt;</span>{" "}
                {translate("projects:deletePermanentlyFromTheRecycleBin")}
              </li>
            </ul>
          </div>
        </div>

        <AlertDialogFooter className="p-4 border-t border-border bg-muted/50">
          <AlertDialogCancel className="cyber-btn-outline">{translate("common:cancel")}</AlertDialogCancel>
          <AlertDialogAction
            onClick={onConfirm}
            className="cyber-btn bg-rose-500/90 border-rose-500/50 text-foreground hover:bg-rose-500"
          >
            {translate("common:confirmDeletion")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
