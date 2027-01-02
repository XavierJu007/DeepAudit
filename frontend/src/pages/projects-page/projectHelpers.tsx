import { Folder, GitBranch, Github, Key } from "lucide-react";

import { uiLocale } from "@/i18n";
import { SUPPORTED_LANGUAGES } from "@/shared/constants";
import type { CreateProjectForm } from "@/shared/types";

export const PAGE_SIZE = 24;

export type ProjectActor = { id: string; role: string } | null | undefined;

export function isSafeHref(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

function formatLanguageName(lang: string): string {
  const nameMap: Record<string, string> = {
    javascript: "JavaScript",
    typescript: "TypeScript",
    python: "Python",
    java: "Java",
    go: "Go",
    rust: "Rust",
    cpp: "C++",
    csharp: "C#",
    php: "PHP",
    ruby: "Ruby",
    swift: "Swift",
    kotlin: "Kotlin",
  };
  return nameMap[lang] || lang.charAt(0).toUpperCase() + lang.slice(1);
}

export const SUPPORTED_LANGUAGE_LABELS: string[] = SUPPORTED_LANGUAGES.map(formatLanguageName);

export function repositoryUrlHintKey(platform: CreateProjectForm["repository_type"]) {
  if (platform === "gitblit") return "projects:gitblitRepositoryUrlHint" as const;
  if (platform === "other") return "projects:forSshKeyAuthenticationUseAnSshUrlStarting" as const;
  return "projects:forTokenAuthenticationUseAnHttpsUrl" as const;
}

export function formatProjectDate(dateString: string): string {
  return new Date(dateString).toLocaleDateString(uiLocale());
}

export function parseProgrammingLanguages(raw?: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function createEmptyProjectForm(): CreateProjectForm {
  return {
    name: "",
    description: "",
    source_type: "repository",
    repository_url: "",
    default_branch: "main",
    programming_languages: [],
  };
}

export function getRepositoryIcon(type?: string) {
  switch (type) {
    case "github":
      return <Github className="w-5 h-5" />;
    case "gitlab":
      return <GitBranch className="w-5 h-5 text-orange-500" />;
    case "gitea":
      return <GitBranch className="w-5 h-5 text-green-600" />;
    case "bitbucket":
      return <GitBranch className="w-5 h-5 text-blue-600" />;
    case "gitblit":
      return <GitBranch className="w-5 h-5 text-sky-600" />;
    case "other":
      return <Key className="w-5 h-5 text-cyan-500" />;
    default:
      return <Folder className="w-5 h-5 text-muted-foreground" />;
  }
}
