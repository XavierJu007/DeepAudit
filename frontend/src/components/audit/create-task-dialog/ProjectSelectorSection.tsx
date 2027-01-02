import { Globe, Loader2, Package, Search } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import type { Project } from "@/shared/types";
import { isRepositoryProject } from "@/shared/utils/projectUtils";

interface ProjectSelectorSectionProps {
  projects: Project[];
  hasAnyProjects: boolean;
  loading: boolean;
  searchTerm: string;
  onSearchTermChange: (value: string) => void;
  selectedProjectId: string;
  onSelectProject: (projectId: string) => void;
}

/**
 * Searchable project list with selection state for CreateTaskDialog.
 */
export function ProjectSelectorSection({
  projects,
  hasAnyProjects,
  loading,
  searchTerm,
  onSearchTermChange,
  selectedProjectId,
  onSelectProject,
}: ProjectSelectorSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <span className="text-sm font-mono font-bold uppercase text-muted-foreground">
          {translate("common:selectProject")}
        </span>
        <Badge className="cyber-badge-muted font-mono text-xs">
          {projects.length} {translate("common:items")}
        </Badge>
      </div>

      <div className="relative">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
        <Input
          placeholder={translate("common:searchProjects")}
          value={searchTerm}
          onChange={(e) => onSearchTermChange(e.target.value)}
          className="!pl-9 h-10 cyber-input"
        />
      </div>

      <ScrollArea className="h-[180px] border border-border rounded bg-muted/50">
        {loading ? (
          <div className="flex items-center justify-center h-full">
            <Loader2 className="w-5 h-5 animate-spin text-primary" />
          </div>
        ) : projects.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-muted-foreground font-mono">
            <Package className="w-8 h-8 mb-2 opacity-50" />
            <span className="text-sm">
              {searchTerm
                ? translate("audit:noMatches")
                : translate(hasAnyProjects ? "projects:noScannableProjects" : "common:noProjectsYet")}
            </span>
          </div>
        ) : (
          <div className="p-1">
            {projects.map((project) => (
              <ProjectCard
                key={project.id}
                project={project}
                selected={selectedProjectId === project.id}
                onSelect={() => onSelectProject(project.id)}
              />
            ))}
          </div>
        )}
      </ScrollArea>
    </div>
  );
}

function ProjectCard({
  project,
  selected,
  onSelect,
}: {
  project: Project;
  selected: boolean;
  onSelect: () => void;
}) {
  const isRepo = isRepositoryProject(project);

  return (
    <div
      className={`flex items-center gap-3 p-3 cursor-pointer rounded transition-all ${
        selected
          ? "bg-primary/10 border border-primary/50"
          : "hover:bg-muted border border-transparent"
      }`}
      onClick={onSelect}
    >
      <Checkbox
        checked={selected}
        className="border-border data-[state=checked]:bg-primary data-[state=checked]:border-primary"
      />

      <div className={`p-1.5 rounded ${isRepo ? "bg-blue-500/20" : "bg-amber-500/20"}`}>
        {isRepo ? (
          <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400" />
        ) : (
          <Package className="w-4 h-4 text-amber-600 dark:text-amber-400" />
        )}
      </div>

      <div className="flex-1 min-w-0 overflow-hidden">
        <div className="flex items-center gap-2">
          <span
            className={`font-mono text-base truncate ${
              selected ? "text-foreground font-bold" : "text-foreground"
            }`}
          >
            {project.name}
          </span>
          <Badge
            className={`text-xs px-1 py-0 font-mono ${
              isRepo
                ? "bg-blue-500/20 text-blue-600 dark:text-blue-400 border-blue-500/30"
                : "bg-amber-500/20 text-amber-600 dark:text-amber-400 border-amber-500/30"
            }`}
          >
            {isRepo ? "REPO" : "ZIP"}
          </Badge>
        </div>
        {project.description && (
          <p
            className="text-sm text-muted-foreground mt-0.5 font-mono line-clamp-2"
            title={project.description}
          >
            {project.description}
          </p>
        )}
      </div>
    </div>
  );
}
