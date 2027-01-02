import { useEffect, useState } from "react";

import { api } from "@/shared/config/database";
import { useDebounce } from "@/shared/hooks/useDebounce";
import type { Project, ProjectScope } from "@/shared/types";
import { sanitizeLogData } from "@/shared/utils/logRedaction";

import { PAGE_SIZE } from "./projectHelpers";

export function useProjectsList(isAdmin: boolean) {
  const [scope, setScope] = useState<ProjectScope>("all");
  const [projects, setProjects] = useState<Project[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [listStatus, setListStatus] = useState<"loading" | "ready" | "error">("loading");
  const [listVersion, setListVersion] = useState(0);
  const [searchTerm, setSearchTerm] = useState("");
  const [sourceType, setSourceType] = useState("all");

  const trimmedSearch = searchTerm.trim();
  const search = useDebounce(trimmedSearch, 275);
  const hasFilters = Boolean(search || sourceType !== "all");
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const ready = listStatus === "ready";

  useEffect(() => {
    setListStatus("loading");
    if (search !== trimmedSearch) return;

    let ignore = false;
    api
      .getProjectsPage({
        skip: (page - 1) * PAGE_SIZE,
        limit: PAGE_SIZE,
        ...(isAdmin && { scope }),
        search: search || undefined,
        source_type: sourceType === "all" ? undefined : sourceType,
      })
      .then(({ items, total }) => {
        if (ignore) return;
        const lastPage = Math.max(1, Math.ceil(total / PAGE_SIZE));
        if (page > lastPage) {
          setPage(lastPage);
          return;
        }
        setProjects(items);
        setTotal(total);
        setListStatus("ready");
      })
      .catch((error) => {
        if (ignore) return;
        console.error("Failed to load projects:", sanitizeLogData(error));
        setListStatus("error");
      });
    return () => {
      ignore = true;
    };
  }, [page, trimmedSearch, search, sourceType, listVersion, isAdmin, scope]);

  const refreshProjects = () => setListVersion((version) => version + 1);

  const handleScopeChange = (nextScope: ProjectScope) => {
    setScope(nextScope);
    setPage(1);
  };

  const handleSearchChange = (nextSearch: string) => {
    setSearchTerm(nextSearch);
    setPage(1);
  };

  const handleSourceTypeChange = (nextSourceType: string) => {
    setSourceType(nextSourceType);
    setPage(1);
  };

  return {
    scope,
    projects,
    total,
    page,
    setPage,
    listStatus,
    searchTerm,
    sourceType,
    hasFilters,
    totalPages,
    ready,
    refreshProjects,
    handleScopeChange,
    handleSearchChange,
    handleSourceTypeChange,
  };
}
