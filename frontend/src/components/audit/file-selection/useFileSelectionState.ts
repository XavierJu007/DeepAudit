import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { api } from "@/shared/config/database";
import {
  buildFolderTree,
  collectAllFolderPaths,
  computeFileTypes,
  filterFiles,
} from "./fileTreeUtils";
import type { FileNode, FileSelectionDialogProps, FileViewMode } from "./types";

export function useFileSelectionState({
  open,
  onOpenChange,
  projectId,
  branch,
  excludePatterns,
  onConfirm,
}: FileSelectionDialogProps) {
  const { t: translate } = useTranslation();
  const translateRef = useRef(translate);
  translateRef.current = translate;

  const [files, setFiles] = useState<FileNode[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedFiles, setSelectedFiles] = useState<Set<string>>(new Set());
  const [searchTerm, setSearchTerm] = useState("");
  const [expandedFolders, setExpandedFolders] = useState<Set<string>>(new Set());
  const [viewMode, setViewMode] = useState<FileViewMode>("tree");
  const [filterType, setFilterType] = useState<string>("");
  const requestIdRef = useRef(0);
  const excludeKey = JSON.stringify(excludePatterns ?? []);

  useEffect(() => {
    const loadFiles = async (requestId: number, patterns: string[]) => {
      try {
        setLoading(true);
        const data = await api.getProjectFiles(projectId, branch, patterns);
        if (requestId !== requestIdRef.current) return;
        setFiles(data);
        setSelectedFiles(new Set(data.map((f) => f.path)));
        setExpandedFolders(collectAllFolderPaths(data));
      } catch (error) {
        if (requestId !== requestIdRef.current) return;
        console.error("Failed to load files:", error);
        toast.error(translateRef.current("audit:couldNotLoadFileList"));
      } finally {
        if (requestId === requestIdRef.current) {
          setLoading(false);
        }
      }
    };

    if (open && projectId) {
      const requestId = ++requestIdRef.current;
      const patterns = excludeKey ? (JSON.parse(excludeKey) as string[]) : [];
      void loadFiles(requestId, patterns);
    } else {
      requestIdRef.current += 1;
      setFiles([]);
      setSelectedFiles(new Set());
      setSearchTerm("");
      setExpandedFolders(new Set());
      setFilterType("");
      setLoading(false);
    }
    return () => {
      requestIdRef.current += 1;
    };
  }, [open, projectId, branch, excludeKey]);

  const fileTypes = useMemo(() => computeFileTypes(files), [files]);

  const filteredFiles = useMemo(
    () => filterFiles(files, searchTerm, filterType),
    [files, searchTerm, filterType],
  );

  const folderTree = useMemo(() => buildFolderTree(filteredFiles), [filteredFiles]);

  const handleToggleFile = useCallback((path: string) => {
    setSelectedFiles((prev) => {
      const newSelected = new Set(prev);
      if (newSelected.has(path)) {
        newSelected.delete(path);
      } else {
        newSelected.add(path);
      }
      return newSelected;
    });
  }, []);

  const handleToggleFolder = useCallback(
    (folderPath: string) => {
      const folderFiles = filteredFiles.filter(
        (f) => f.path.startsWith(`${folderPath}/`) || f.path === folderPath,
      );

      setSelectedFiles((prev) => {
        const newSelected = new Set(prev);
        const allSelected = folderFiles.every((f) => newSelected.has(f.path));

        if (allSelected) {
          folderFiles.forEach((f) => newSelected.delete(f.path));
        } else {
          folderFiles.forEach((f) => newSelected.add(f.path));
        }
        return newSelected;
      });
    },
    [filteredFiles],
  );

  const handleExpandFolder = useCallback((folderPath: string) => {
    setExpandedFolders((prev) => {
      const newExpanded = new Set(prev);
      if (newExpanded.has(folderPath)) {
        newExpanded.delete(folderPath);
      } else {
        newExpanded.add(folderPath);
      }
      return newExpanded;
    });
  }, []);

  const handleExpandAll = useCallback(() => {
    setExpandedFolders(collectAllFolderPaths(filteredFiles));
  }, [filteredFiles]);

  const handleCollapseAll = useCallback(() => {
    setExpandedFolders(new Set());
  }, []);

  const handleSelectAll = useCallback(() => {
    setSelectedFiles(new Set(filteredFiles.map((f) => f.path)));
  }, [filteredFiles]);

  const handleDeselectAll = useCallback(() => {
    const filteredPaths = new Set(filteredFiles.map((f) => f.path));
    setSelectedFiles((prev) => {
      const newSelected = new Set(prev);
      filteredPaths.forEach((p) => newSelected.delete(p));
      return newSelected;
    });
  }, [filteredFiles]);

  const handleInvertSelection = useCallback(() => {
    const filteredPaths = new Set(filteredFiles.map((f) => f.path));
    setSelectedFiles((prev) => {
      const newSelected = new Set(prev);
      filteredPaths.forEach((p) => {
        if (newSelected.has(p)) {
          newSelected.delete(p);
        } else {
          newSelected.add(p);
        }
      });
      return newSelected;
    });
  }, [filteredFiles]);

  const handleResetFilters = useCallback(() => {
    setSearchTerm("");
    setFilterType("");
  }, []);

  const handleConfirm = useCallback(() => {
    if (selectedFiles.size === 0) {
      toast.error(translate("audit:selectAtLeastOneFile"));
      return;
    }
    onConfirm(Array.from(selectedFiles));
    onOpenChange(false);
  }, [selectedFiles, translate, onConfirm, onOpenChange]);

  return {
    translate,
    files,
    loading,
    selectedFiles,
    searchTerm,
    setSearchTerm,
    expandedFolders,
    viewMode,
    setViewMode,
    filterType,
    setFilterType,
    fileTypes,
    filteredFiles,
    folderTree,
    handleToggleFile,
    handleToggleFolder,
    handleExpandFolder,
    handleExpandAll,
    handleCollapseAll,
    handleSelectAll,
    handleDeselectAll,
    handleInvertSelection,
    handleResetFilters,
    handleConfirm,
  };
}
