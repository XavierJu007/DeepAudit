import {
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Filter,
  RefreshCw,
  RotateCcw,
  Search,
  Square,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import type { FileTypeCount, FileViewMode } from "./types";

interface FileSelectionToolbarProps {
  searchTerm: string;
  onSearchTermChange: (value: string) => void;
  filterType: string;
  onFilterTypeChange: (value: string) => void;
  fileTypes: readonly FileTypeCount[];
  viewMode: FileViewMode;
  onViewModeChange: (mode: FileViewMode) => void;
  totalCount: number;
  filteredCount: number;
  selectedCount: number;
  onSelectAll: () => void;
  onDeselectAll: () => void;
  onInvertSelection: () => void;
  onExpandAll: () => void;
  onCollapseAll: () => void;
  onResetFilters: () => void;
}

export function FileSelectionToolbar({
  searchTerm,
  onSearchTermChange,
  filterType,
  onFilterTypeChange,
  fileTypes,
  viewMode,
  onViewModeChange,
  totalCount,
  filteredCount,
  selectedCount,
  onSelectAll,
  onDeselectAll,
  onInvertSelection,
  onExpandAll,
  onCollapseAll,
  onResetFilters,
}: FileSelectionToolbarProps) {
  const { t: translate } = useTranslation();
  const hasActiveFilters = Boolean(searchTerm || filterType);

  return (
    <>
      {/* 工具栏 */}
      <div className="flex items-center gap-2 flex-wrap">
        {/* 搜索框 */}
        <div className="relative flex-1 min-w-[200px]">
          <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-muted-foreground w-4 h-4" />
          <Input
            placeholder={translate("audit:searchFiles")}
            value={searchTerm}
            onChange={(e) => onSearchTermChange(e.target.value)}
            className="!pl-10 h-9 cyber-input"
          />
        </div>

        {/* 文件类型筛选 */}
        {fileTypes.length > 0 && (
          <div className="flex items-center gap-1">
            <Filter className="w-4 h-4 text-muted-foreground" />
            <ThemedSelect
              ariaLabel={translate("audit:allTypes")}
              value={filterType}
              onValueChange={onFilterTypeChange}
              triggerClassName="h-9 w-auto min-w-[8rem] px-2 font-mono text-xs"
              options={[
                { value: "", label: translate("audit:allTypes") },
                ...fileTypes.slice(0, 10).map(([ext, count]) => ({
                  value: ext,
                  label: `.${ext} (${count})`,
                })),
              ]}
            />
          </div>
        )}

        {/* 视图切换 */}
        <div className="flex border border-border rounded overflow-hidden">
          <button
            onClick={() => onViewModeChange("tree")}
            className={`px-3 py-1.5 text-xs font-mono uppercase ${viewMode === "tree" ? "bg-primary text-primary-foreground" : "bg-muted text-muted-foreground hover:bg-muted"}`}
          >
            {translate("audit:tree")}
          </button>
          <button
            onClick={() => onViewModeChange("flat")}
            className={`px-3 py-1.5 text-xs font-mono uppercase border-l border-border ${viewMode === "flat" ? "bg-primary text-primary-foreground" : "bg-muted text-muted-foreground hover:bg-muted"}`}
          >
            {translate("audit:list")}
          </button>
        </div>
      </div>

      {/* 操作按钮 */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={onSelectAll}
            className="h-8 px-3 cyber-btn-outline font-mono text-xs"
          >
            <CheckSquare className="w-3 h-3 mr-1" />
            {translate("audit:selectAll")}
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={onDeselectAll}
            className="h-8 px-3 cyber-btn-outline font-mono text-xs"
          >
            <Square className="w-3 h-3 mr-1" />
            {translate("audit:clear")}
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={onInvertSelection}
            className="h-8 px-3 cyber-btn-outline font-mono text-xs"
          >
            <RefreshCw className="w-3 h-3 mr-1" />
            {translate("audit:invertSelection")}
          </Button>
          {viewMode === "tree" && (
            <>
              <Button
                variant="outline"
                size="sm"
                onClick={onExpandAll}
                className="h-8 px-3 cyber-btn-outline font-mono text-xs"
              >
                <ChevronDown className="w-3 h-3 mr-1" />
                {translate("common:expand")}
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={onCollapseAll}
                className="h-8 px-3 cyber-btn-outline font-mono text-xs"
              >
                <ChevronRight className="w-3 h-3 mr-1" />
                {translate("common:collapse")}
              </Button>
            </>
          )}
          {hasActiveFilters && (
            <Button
              variant="outline"
              size="sm"
              onClick={onResetFilters}
              className="h-8 px-3 cyber-btn-outline font-mono text-xs text-muted-foreground"
            >
              <RotateCcw className="w-3 h-3 mr-1" />
              {translate("audit:resetFilters")}
            </Button>
          )}
        </div>
        <div className="text-sm font-mono text-muted-foreground">
          {hasActiveFilters
            ? translate("audit:filteredFileCount", { visible: filteredCount, total: totalCount })
            : translate("audit:fileCount", { total: totalCount })}
          {" / "}
          <span className="text-primary font-bold">
            {translate("audit:selectedFileCount", { selected: selectedCount })}
          </span>
        </div>
      </div>
    </>
  );
}
