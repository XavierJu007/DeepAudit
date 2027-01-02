import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { api } from "@/shared/config/database";
import { getZipFileInfo, type ZipFileMeta } from "@/shared/utils/zipStorage";
import { isRepositoryProject } from "@/shared/utils/projectUtils";
import { getProjectCapabilities } from "@/shared/utils/permissions";
import type { Project } from "@/shared/types";

export function useProjectSource({
  projects,
  projectId,
  loading,
  user,
  initialProjectId,
  onProjectSwitch,
}: {
  projects: Project[];
  projectId: string;
  loading: boolean;
  user: Parameters<typeof getProjectCapabilities>[1];
  initialProjectId?: string;
  onProjectSwitch: () => void;
}) {
  const { t: translate } = useTranslation();
  const [branch, setBranch] = useState("");
  const [branches, setBranches] = useState<string[]>([]);
  const [loadingBranches, setLoadingBranches] = useState(false);
  const [archive, setArchive] = useState<ZipFileMeta | null>(null);
  const [replacement, setReplacement] = useState<File | null>(null);
  const prevProjectIdRef = useRef<string | undefined>(initialProjectId);
  const onProjectSwitchRef = useRef(onProjectSwitch);
  onProjectSwitchRef.current = onProjectSwitch;

  const project = !loading ? projects.find(item => item.id === projectId) : undefined;
  const canManageSource = getProjectCapabilities(project, user).can_manage_source;
  const repo = !!project && isRepositoryProject(project);

  useEffect(() => {
    let active = true;
    if (project && prevProjectIdRef.current !== undefined && project.id !== prevProjectIdRef.current) {
      onProjectSwitchRef.current();
    }
    if (project) prevProjectIdRef.current = project.id;
    setArchive(null);
    setReplacement(null);
    setBranches([]);
    setBranch(project?.default_branch || "");
    setLoadingBranches(repo);
    if (project && !repo) {
      getZipFileInfo(project.id).then(info => { if (active) setArchive(info); });
    } else if (project) {
      const fallback = project.default_branch || "main";
      api.getProjectBranches(project.id).then(result => {
        if (!active) return;
        setBranches(result.branches.length ? result.branches : [fallback]);
        setBranch(result.default_branch || result.branches[0] || fallback);
        if (result.error) toast.error(result.error);
      }).catch(() => {
        if (!active) return;
        setBranches([fallback]);
        setBranch(fallback);
        toast.error(translate("agent:couldNotLoadBranchesUsingTheProjectDefault"));
      }).finally(() => { if (active) setLoadingBranches(false); });
    }
    return () => { active = false; };
  }, [project, repo]);

  const sourceReady = repo
    ? !!project?.repository_url && !!branch.trim() && !loadingBranches
    : !!archive?.has_file || (canManageSource && !!replacement);

  return {
    project,
    canManageSource,
    repo,
    branch,
    setBranch,
    branches,
    loadingBranches,
    archive,
    setArchive,
    replacement,
    setReplacement,
    sourceReady,
  };
}
