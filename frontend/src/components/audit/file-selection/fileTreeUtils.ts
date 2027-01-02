import type { FileNode, FileTypeCount, FolderNode, FolderSelectionState } from "./types";

const CODE_EXTENSIONS = new Set([
  "js",
  "ts",
  "tsx",
  "jsx",
  "py",
  "java",
  "go",
  "rs",
  "cpp",
  "c",
  "h",
  "cs",
  "php",
  "rb",
  "swift",
  "kt",
  "sh",
]);

const CONFIG_EXTENSIONS = new Set(["json", "yml", "yaml", "toml", "xml", "ini"]);

export type FileIconKind = "code" | "config" | "default";

/** Return the normalized lowercase extension segment for a file path. */
export const getExtension = (path: string): string => {
  const ext = path.split(".").pop()?.toLowerCase() || "";
  return ext;
};

/** Classify a file path into its icon category. */
export const classifyFileIcon = (path: string): FileIconKind => {
  const ext = getExtension(path);
  if (CODE_EXTENSIONS.has(ext)) {
    return "code";
  }
  if (CONFIG_EXTENSIONS.has(ext)) {
    return "config";
  }
  return "default";
};

/** Build a hierarchical folder tree from a flat list of project files. */
export const buildFolderTree = (files: FileNode[]): FolderNode => {
  const root: FolderNode = {
    name: "",
    path: "",
    files: [],
    subfolders: new Map(),
    expanded: true,
  };

  files.forEach((file) => {
    const parts = file.path.split("/");
    let current = root;

    for (let i = 0; i < parts.length - 1; i++) {
      const folderName = parts[i];
      const folderPath = parts.slice(0, i + 1).join("/");

      let nextFolder = current.subfolders.get(folderName);
      if (!nextFolder) {
        nextFolder = {
          name: folderName,
          path: folderPath,
          files: [],
          subfolders: new Map(),
          expanded: true,
        };
        current.subfolders.set(folderName, nextFolder);
      }
      current = nextFolder;
    }

    current.files.push(file);
  });

  return root;
};

/** Collect every ancestor folder path present across a list of files. */
export const collectAllFolderPaths = (files: FileNode[]): Set<string> => {
  const folders = new Set<string>();
  files.forEach((f) => {
    const parts = f.path.split("/");
    for (let i = 1; i < parts.length; i++) {
      folders.add(parts.slice(0, i).join("/"));
    }
  });
  return folders;
};

/** Count files by extension and sort by descending frequency. */
export const computeFileTypes = (files: FileNode[]): FileTypeCount[] => {
  const types = new Map<string, number>();
  files.forEach((f) => {
    const ext = getExtension(f.path);
    if (ext) {
      types.set(ext, (types.get(ext) || 0) + 1);
    }
  });
  return Array.from(types.entries()).sort((a, b) => b[1] - a[1]);
};

/** Filter files by case-insensitive path substring and extension filter. */
export const filterFiles = (
  files: FileNode[],
  searchTerm: string,
  filterType: string,
): FileNode[] => {
  let result = files;

  if (searchTerm) {
    const term = searchTerm.toLowerCase();
    result = result.filter((f) => f.path.toLowerCase().includes(term));
  }

  if (filterType) {
    result = result.filter((f) => getExtension(f.path) === filterType);
  }

  return result;
};

/** Format byte size into a compact human-readable label. */
export const formatFileSize = (bytes: number): string => {
  if (bytes === 0) return "";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
};

/** Count visible files belonging to a folder subtree. */
export const countFolderFiles = (folderPath: string, filteredFiles: FileNode[]): number => {
  const prefix = `${folderPath}/`;
  return filteredFiles.filter((f) => f.path.startsWith(prefix)).length;
};

/** Determine whether all, some, or none of a folder's visible files are selected. */
export const getFolderSelectionState = (
  folderPath: string,
  filteredFiles: FileNode[],
  selectedFiles: Set<string>,
): FolderSelectionState => {
  const prefix = `${folderPath}/`;
  const folderFiles = filteredFiles.filter((f) => f.path.startsWith(prefix));
  if (folderFiles.length === 0) return "none";

  const selectedCount = folderFiles.filter((f) => selectedFiles.has(f.path)).length;
  if (selectedCount === 0) return "none";
  if (selectedCount === folderFiles.length) return "all";
  return "some";
};
