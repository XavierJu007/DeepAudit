import { useTranslation } from "react-i18next";

import type { Project } from "@/shared/types";
import { isRepositoryProject, isZipProject } from "@/shared/utils/projectUtils";

interface ProjectsStatsBarProps {
  ready: boolean;
  total: number;
  hasFilters: boolean;
  projects: Project[];
}

export function ProjectsStatsBar({
  ready,
  total,
  hasFilters,
  projects,
}: ProjectsStatsBarProps) {
  const { t: translate } = useTranslation();

  const stats = [
    {
      label: translate(hasFilters ? "projects:matchingProjects" : "projects:totalProjects"),
      value: ready ? total : "—",
      valueClass: "",
    },
    {
      label: translate("common:activeProjects"),
      value: ready ? total : "—",
      valueClass: "text-emerald-700 dark:text-emerald-400",
    },
    {
      label: translate("projects:repositoriesOnPage"),
      value: ready ? projects.filter(isRepositoryProject).length : "—",
      valueClass: "text-sky-700 dark:text-sky-400",
    },
    {
      label: translate("projects:zipUploadsOnPage"),
      value: ready ? projects.filter(isZipProject).length : "—",
      valueClass: "text-amber-700 dark:text-amber-400",
    },
  ];

  return (
    <div className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-y border-border/60 py-4 relative z-10">
      {stats.map((item) => (
        <div key={item.label} className="md:px-6 md:first:pl-0 md:last:pr-0">
          <p className="stat-label">{item.label}</p>
          <p className={`stat-value tabular-nums ${item.valueClass}`.trim()}>{item.value}</p>
        </div>
      ))}
    </div>
  );
}
