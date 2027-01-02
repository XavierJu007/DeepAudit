/**
 * File Selection Dialog
 * Cyberpunk Terminal Aesthetic
 */

import { FileText, FolderOpen, Terminal } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { FileSelectionToolbar } from "./file-selection/FileSelectionToolbar";
import { FileTreeList } from "./file-selection/FileTreeList";
import type { FileSelectionDialogProps } from "./file-selection/types";
import { useFileSelectionState } from "./file-selection/useFileSelectionState";

export type { FileSelectionDialogProps };

export default function FileSelectionDialog(props: FileSelectionDialogProps) {
  const { open, onOpenChange, excludePatterns } = props;
  const state = useFileSelectionState(props);
  const { translate } = state;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="!max-w-[1000px] !w-[95vw] max-h-[85vh] flex flex-col p-0 cyber-dialog !fixed">
        <DialogHeader className="cyber-card-header flex-shrink-0">
          <div className="flex items-center gap-3">
            <FolderOpen className="w-5 h-5 text-primary" />
            <DialogTitle className="text-lg font-bold uppercase tracking-wider text-foreground">
              {translate("audit:selectFilesToAudit")}
            </DialogTitle>
          </div>
          {excludePatterns && excludePatterns.length > 0 && (
            <Badge className="cyber-badge-muted font-mono text-xs ml-auto">
              {translate("audit:excluded")} {excludePatterns.length} {translate("audit:patterns")}
            </Badge>
          )}
        </DialogHeader>

        <div className="p-5 flex-1 flex flex-col min-h-0 space-y-3 overflow-y-auto">
          <FileSelectionToolbar
            searchTerm={state.searchTerm}
            onSearchTermChange={state.setSearchTerm}
            filterType={state.filterType}
            onFilterTypeChange={state.setFilterType}
            fileTypes={state.fileTypes}
            viewMode={state.viewMode}
            onViewModeChange={state.setViewMode}
            totalCount={state.files.length}
            filteredCount={state.filteredFiles.length}
            selectedCount={state.selectedFiles.size}
            onSelectAll={state.handleSelectAll}
            onDeselectAll={state.handleDeselectAll}
            onInvertSelection={state.handleInvertSelection}
            onExpandAll={state.handleExpandAll}
            onCollapseAll={state.handleCollapseAll}
            onResetFilters={state.handleResetFilters}
          />

          <FileTreeList
            loading={state.loading}
            viewMode={state.viewMode}
            folderTree={state.folderTree}
            filteredFiles={state.filteredFiles}
            selectedFiles={state.selectedFiles}
            expandedFolders={state.expandedFolders}
            hasActiveFilters={Boolean(state.searchTerm || state.filterType)}
            onToggleFile={state.handleToggleFile}
            onToggleFolder={state.handleToggleFolder}
            onExpandFolder={state.handleExpandFolder}
          />
        </div>

        <DialogFooter className="p-5 border-t border-border bg-muted flex-shrink-0 flex justify-between">
          <div className="text-xs font-mono text-muted-foreground flex items-center gap-2">
            <Terminal className="w-3 h-3" />
            {translate("audit:clickAFolderToExpandOrCollapseItSelect")}
          </div>
          <div className="flex gap-3">
            <Button
              variant="outline"
              onClick={() => onOpenChange(false)}
              className="px-4 h-10 cyber-btn-outline font-mono"
            >
              {translate("common:cancel")}
            </Button>
            <Button
              onClick={state.handleConfirm}
              disabled={state.selectedFiles.size === 0}
              className="px-5 h-10 cyber-btn-primary font-mono font-bold uppercase"
            >
              <FileText className="w-4 h-4 mr-2" />
              {translate("audit:confirmSelection")}
              {state.selectedFiles.size})
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
