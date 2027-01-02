export interface FileSelectionDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  projectId: string;
  branch?: string;
  excludePatterns?: string[];
  onConfirm: (selectedFiles: string[]) => void;
}

export interface FileNode {
  path: string;
  size: number;
}

export interface FolderNode {
  name: string;
  path: string;
  files: FileNode[];
  subfolders: Map<string, FolderNode>;
  expanded: boolean;
}

export type FileViewMode = "tree" | "flat";

export type FolderSelectionState = "all" | "some" | "none";

export type FileTypeCount = readonly [string, number];
