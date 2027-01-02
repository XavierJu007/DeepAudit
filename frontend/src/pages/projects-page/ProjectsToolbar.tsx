import { Plus, Search } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { ProjectScope } from "@/shared/types";

interface ProjectsToolbarProps {
  isAdmin: boolean;
  scope: ProjectScope;
  onScopeChange: (scope: ProjectScope) => void;
  searchTerm: string;
  onSearchChange: (value: string) => void;
  sourceType: string;
  onSourceTypeChange: (value: string) => void;
  onNewProject: () => void;
}

export function ProjectsToolbar({
  isAdmin,
  scope,
  onScopeChange,
  searchTerm,
  onSearchChange,
  sourceType,
  onSourceTypeChange,
  onNewProject,
}: ProjectsToolbarProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center relative z-10">
      {isAdmin && (
        <div className="flex items-center gap-4 border-b border-border/60 sm:mr-2">
          {(["all", "mine"] as const).map((value) => {
            const active = scope === value;
            return (
              <button
                key={value}
                type="button"
                aria-pressed={active}
                onClick={() => onScopeChange(value)}
                className={`-mb-px whitespace-nowrap border-b-2 px-1 pb-2 pt-1.5 text-xs transition-colors motion-reduce:transition-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                  active
                    ? "border-primary font-medium text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {translate(value === "all" ? "projects:allProjects" : "projects:myProjects")}
              </button>
            );
          })}
        </div>
      )}
      <div className="min-w-48 flex-1 relative">
        <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-muted-foreground w-4 h-4 z-10" />
        <Input
          aria-label={translate("common:searchProjects")}
          placeholder={translate("common:searchProjects")}
          value={searchTerm}
          onChange={(e) => onSearchChange(e.target.value)}
          className="cyber-input !pl-10"
        />
      </div>
      <Select value={sourceType} onValueChange={onSourceTypeChange}>
        <SelectTrigger aria-label={translate("projects:projectSource")} className="cyber-input sm:w-48">
          <SelectValue />
        </SelectTrigger>
        <SelectContent className="cyber-dialog border-border">
          <SelectItem value="all">{translate("projects:allSources")}</SelectItem>
          <SelectItem value="repository">{translate("common:remoteRepository")}</SelectItem>
          <SelectItem value="zip">{translate("common:zipUpload")}</SelectItem>
        </SelectContent>
      </Select>
      <Button className="cyber-btn-primary h-10" onClick={onNewProject}>
        <Plus className="w-4 h-4 mr-2" />
        {translate("projects:newProject")}
      </Button>
    </div>
  );
}
