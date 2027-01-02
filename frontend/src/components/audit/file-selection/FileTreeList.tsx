import {
  ChevronDown,
  ChevronRight,
  File,
  FileCode,
  FileJson,
  FileText,
  Folder,
  FolderOpen,
} from "lucide-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import {
  classifyFileIcon,
  countFolderFiles,
  formatFileSize,
  getFolderSelectionState,
} from "./fileTreeUtils";
import type { FileNode, FileViewMode, FolderNode } from "./types";

interface FileTreeListProps {
  loading: boolean;
  viewMode: FileViewMode;
  folderTree: FolderNode;
  filteredFiles: FileNode[];
  selectedFiles: Set<string>;
  expandedFolders: Set<string>;
  hasActiveFilters: boolean;
  onToggleFile: (path: string) => void;
  onToggleFolder: (folderPath: string) => void;
  onExpandFolder: (folderPath: string) => void;
}

const renderFileIcon = (path: string) => {
  const kind = classifyFileIcon(path);
  if (kind === "code") {
    return <FileCode className="w-4 h-4 text-sky-400" />;
  }
  if (kind === "config") {
    return <FileJson className="w-4 h-4 text-amber-400" />;
  }
  return <File className="w-4 h-4 text-muted-foreground" />;
};

export function FileTreeList({
  loading,
  viewMode,
  folderTree,
  filteredFiles,
  selectedFiles,
  expandedFolders,
  hasActiveFilters,
  onToggleFile,
  onToggleFolder,
  onExpandFolder,
}: FileTreeListProps) {
  const { t: translate } = useTranslation();

  const renderFolderTree = (node: FolderNode, depth: number = 0): ReactNode[] => {
    const items: ReactNode[] = [];

    Array.from(node.subfolders.values())
      .sort((a, b) => a.name.localeCompare(b.name))
      .forEach((folder) => {
        const isExpanded = expandedFolders.has(folder.path);
        const selectionState = getFolderSelectionState(
          folder.path,
          filteredFiles,
          selectedFiles,
        );

        items.push(
          <div key={`folder-${folder.path}`}>
            <div
              className="flex items-center space-x-2 p-2 hover:bg-muted border border-transparent hover:border-border cursor-pointer transition-colors rounded"
              style={{ paddingLeft: `${depth * 16 + 8}px` }}
            >
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  onExpandFolder(folder.path);
                }}
                className="p-0.5 hover:bg-muted rounded"
              >
                {isExpanded ? (
                  <ChevronDown className="w-4 h-4 text-muted-foreground" />
                ) : (
                  <ChevronRight className="w-4 h-4 text-muted-foreground" />
                )}
              </button>
              <div onClick={(e) => e.stopPropagation()}>
                <Checkbox
                  checked={
                    selectionState === "some" ? "indeterminate" : selectionState === "all"
                  }
                  onCheckedChange={() => onToggleFolder(folder.path)}
                  className="border-border data-[state=checked]:bg-primary data-[state=checked]:border-primary data-[state=indeterminate]:bg-primary/40"
                />
              </div>
              {isExpanded ? (
                <FolderOpen className="w-4 h-4 text-amber-400" />
              ) : (
                <Folder className="w-4 h-4 text-amber-400" />
              )}
              <span
                className="text-sm font-mono font-medium flex-1 text-foreground"
                onClick={() => onExpandFolder(folder.path)}
              >
                {folder.name}
              </span>
              <Badge className="cyber-badge-muted font-mono text-xs">
                {countFolderFiles(folder.path, filteredFiles)}
              </Badge>
            </div>
            {isExpanded && renderFolderTree(folder, depth + 1)}
          </div>,
        );
      });

    [...node.files]
      .sort((a, b) => a.path.localeCompare(b.path))
      .forEach((file) => {
        const fileName = file.path.split("/").pop() || file.path;
        items.push(
          <div
            key={`file-${file.path}`}
            className="flex items-center space-x-3 p-2 hover:bg-muted border border-transparent hover:border-border cursor-pointer transition-colors rounded"
            style={{ paddingLeft: `${depth * 16 + 32}px` }}
            onClick={() => onToggleFile(file.path)}
          >
            <div onClick={(e) => e.stopPropagation()}>
              <Checkbox
                checked={selectedFiles.has(file.path)}
                onCheckedChange={() => onToggleFile(file.path)}
                className="border-border data-[state=checked]:bg-primary data-[state=checked]:border-primary"
              />
            </div>
            {renderFileIcon(file.path)}
            <span
              className="text-sm font-mono flex-1 min-w-0 truncate text-foreground"
              title={file.path}
            >
              {fileName}
            </span>
            {file.size > 0 && (
              <Badge className="cyber-badge-muted font-mono text-xs flex-shrink-0">
                {formatFileSize(file.size)}
              </Badge>
            )}
          </div>,
        );
      });

    return items;
  };

  const renderFlatList = () =>
    filteredFiles.map((file) => (
      <div
        key={file.path}
        className="flex items-center space-x-3 p-2 hover:bg-muted border border-transparent hover:border-border cursor-pointer transition-colors rounded"
        onClick={() => onToggleFile(file.path)}
      >
        <div onClick={(e) => e.stopPropagation()}>
          <Checkbox
            checked={selectedFiles.has(file.path)}
            onCheckedChange={() => onToggleFile(file.path)}
            className="border-border data-[state=checked]:bg-primary data-[state=checked]:border-primary"
          />
        </div>
        {renderFileIcon(file.path)}
        <div className="flex-1 min-w-0">
          <p className="text-sm font-mono truncate text-foreground" title={file.path}>
            {file.path}
          </p>
        </div>
        {file.size > 0 && (
          <Badge className="cyber-badge-muted font-mono text-xs flex-shrink-0">
            {formatFileSize(file.size)}
          </Badge>
        )}
      </div>
    ));

  return (
    <div className="border border-border cyber-bg-elevated relative h-[450px] overflow-hidden rounded">
      {loading ? (
        <div className="absolute inset-0 flex items-center justify-center">
          <div className="loading-spinner" />
        </div>
      ) : filteredFiles.length > 0 ? (
        <div className="h-full overflow-auto custom-scrollbar">
          <div className="p-2">
            {viewMode === "tree" ? renderFolderTree(folderTree) : renderFlatList()}
          </div>
        </div>
      ) : (
        <div className="absolute inset-0 flex flex-col items-center justify-center text-muted-foreground">
          <FileText className="w-12 h-12 mb-2 opacity-20" />
          <p className="font-mono text-sm">
            {hasActiveFilters
              ? translate("audit:noMatchingFiles")
              : translate("audit:noFilesFound")}
          </p>
        </div>
      )}
    </div>
  );
}
