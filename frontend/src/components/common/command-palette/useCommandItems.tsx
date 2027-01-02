import type { i18n as I18nInstance, TFunction } from "i18next";
import {
  Bot,
  FolderGit2,
  Languages,
  LayoutDashboard,
  ListTodo,
  MessageSquare,
  Settings,
  Shield,
  Trash2,
  UserCircle,
  Users,
  Volume2,
  VolumeX,
  Zap,
} from "lucide-react";
import { useTheme } from "next-themes";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { routeMetadata } from "@/app/navigation";
import { playThemeSfx, useSfxEnabled } from "@/shared/audio/themeSfx";
import {
  DEFAULT_THEME,
  normalizeTheme,
  THEME_META,
  THEMES,
  type ThemeName,
} from "@/shared/config/themes";
import { useAuth } from "@/shared/context/AuthContext";
import {
  type CommandGroup,
  type CommandItem,
  GROUP_ORDER,
} from "./types";

const ROUTE_ICONS: Record<string, ReactNode> = {
  "/": <Bot className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/dashboard": <LayoutDashboard className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/projects": <FolderGit2 className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/instant-analysis": <Zap className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/audit-tasks": <ListTodo className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/audit-rules": <Shield className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/prompts": <MessageSquare className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/settings": <Settings className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/admin": <Users className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/recycle-bin": <Trash2 className="h-4 w-4 shrink-0" aria-hidden="true" />,
  "/account": <UserCircle className="h-4 w-4 shrink-0" aria-hidden="true" />,
};

const ROUTE_KEYWORDS: Record<string, string> = {
  "/": "agent audit home start 新建 首页 审计",
  "/dashboard": "dashboard overview stats metrics 仪表盘 概览",
  "/projects": "projects repositories repos git 项目 仓库",
  "/instant-analysis": "instant analysis quick scan 即时 分析 扫描",
  "/audit-tasks": "audit tasks history queue 任务 历史",
  "/audit-rules": "audit rules policy security 规则 安全",
  "/prompts": "prompt templates manager 提示词 模板",
  "/settings": "personal settings preferences api 设置 配置",
  "/admin": "user management admin users 用户 管理 管理员",
  "/recycle-bin": "recycle bin trash deleted restore 回收站 删除",
  "/account": "account profile security password 账号 个人",
};

const THEME_KEYWORDS: Record<ThemeName, string> = {
  nixie: "nixie vacuum tube brass dark theme 辉光 仪器 主题",
  tactical: "obsidian tactical linear hairline dark theme 曜石 极简 主题",
  arcade: "arcade rpg pixel retro dark theme 复古 像素 主题",
  daylight: "editorial daylight light alabaster paper theme 暖纸 编辑 浅色 主题",
};

export function useCommandItems(
  i18n: I18nInstance,
  translate: TFunction
): CommandItem[] {
  const { theme, setTheme } = useTheme();
  const { isAdmin } = useAuth();
  const navigate = useNavigate();
  const [sfxEnabled, setSfxEnabled] = useSfxEnabled();
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const activeTheme: ThemeName = mounted ? normalizeTheme(theme) : DEFAULT_THEME;
  const activeLanguage = i18n.resolvedLanguage === "en" ? "en" : "zh";
  const nextLanguage = activeLanguage === "en" ? "zh" : "en";

  return useMemo<CommandItem[]>(() => {
    const navGroupLabel = translate("common:cmdGroupNavigation");
    const quickGroupLabel = translate("common:cmdGroupQuickActions");
    const appearanceGroupLabel = translate("common:cmdGroupAppearance");
    const preferencesGroupLabel = translate("common:cmdGroupPreferences");

    const navItems: CommandItem[] = routeMetadata
      .filter(
        (route) =>
          (route.visible || route.path === "/account") &&
          (!route.adminOnly || isAdmin)
      )
      .map((route) => {
        const label = translate(route.titleKey);
        return {
          id: `nav:${route.path}`,
          group: "navigation",
          groupLabel: navGroupLabel,
          label,
          keywords: `${route.path} ${ROUTE_KEYWORDS[route.path] ?? ""}`,
          icon:
            ROUTE_ICONS[route.path] ?? (
              <LayoutDashboard className="h-4 w-4 shrink-0" aria-hidden="true" />
            ),
          hint: route.path,
          shouldRestoreFocus: false,
          onSelect: () => {
            navigate(route.path);
          },
        };
      });

    const quickItems: CommandItem[] = [
      {
        id: "quick:new-agent-audit",
        group: "quick",
        groupLabel: quickGroupLabel,
        label: translate("common:cmdNewAgentAudit"),
        keywords: "new agent audit start create 新建 审计 开始",
        icon: <Bot className="h-4 w-4 shrink-0" aria-hidden="true" />,
        hint: "/",
        shouldRestoreFocus: false,
        onSelect: () => navigate("/"),
      },
      {
        id: "quick:instant-analysis",
        group: "quick",
        groupLabel: quickGroupLabel,
        label: translate("common:cmdStartInstantAnalysis"),
        keywords: "instant analysis quick scan 即时 分析",
        icon: <Zap className="h-4 w-4 shrink-0" aria-hidden="true" />,
        hint: "/instant-analysis",
        shouldRestoreFocus: false,
        onSelect: () => navigate("/instant-analysis"),
      },
      {
        id: "quick:projects",
        group: "quick",
        groupLabel: quickGroupLabel,
        label: translate("common:cmdOpenProjects"),
        keywords: "projects repositories repos 项目 仓库",
        icon: <FolderGit2 className="h-4 w-4 shrink-0" aria-hidden="true" />,
        hint: "/projects",
        shouldRestoreFocus: false,
        onSelect: () => navigate("/projects"),
      },
      {
        id: "quick:audit-tasks",
        group: "quick",
        groupLabel: quickGroupLabel,
        label: translate("common:cmdViewAuditTasks"),
        keywords: "audit tasks history queue 审计 任务 历史",
        icon: <ListTodo className="h-4 w-4 shrink-0" aria-hidden="true" />,
        hint: "/audit-tasks",
        shouldRestoreFocus: false,
        onSelect: () => navigate("/audit-tasks"),
      },
    ];

    const themeItems: CommandItem[] = THEMES.map((themeId) => {
      const meta = THEME_META[themeId];
      const label = translate(meta.labelKey, {
        defaultValue: meta.fallbackLabel,
      });
      const isActive = activeTheme === themeId;
      return {
        id: `theme:${themeId}`,
        group: "appearance",
        groupLabel: appearanceGroupLabel,
        label,
        keywords: `${themeId} ${meta.fallbackLabel} ${THEME_KEYWORDS[themeId]}`,
        icon: (
          <span
            aria-hidden="true"
            className="h-3 w-3 shrink-0 rounded-full border border-border-strong/60"
            style={{ backgroundColor: meta.swatches[1] }}
          />
        ),
        active: isActive,
        shouldRestoreFocus: true,
        onSelect: () => {
          setTheme(themeId);
          playThemeSfx(themeId, "switch");
        },
      };
    });

    const nextLangLabel =
      nextLanguage === "zh"
        ? i18n.getFixedT("zh")("common:chinese")
        : "EN";

    const preferenceItems: CommandItem[] = [
      {
        id: "pref:language",
        group: "preferences",
        groupLabel: preferencesGroupLabel,
        label: translate("common:switchLanguage"),
        keywords: "language locale english chinese en zh 语言 切换 英文 中文",
        icon: <Languages className="h-4 w-4 shrink-0" aria-hidden="true" />,
        hint: nextLangLabel,
        shouldRestoreFocus: true,
        onSelect: () => {
          void i18n.changeLanguage(nextLanguage);
        },
      },
      {
        id: "pref:sfx",
        group: "preferences",
        groupLabel: preferencesGroupLabel,
        label: translate("common:cmdToggleSfx"),
        keywords: "sound sfx audio mute volume 音效 声音 静音",
        icon: sfxEnabled ? (
          <Volume2 className="h-4 w-4 shrink-0" aria-hidden="true" />
        ) : (
          <VolumeX className="h-4 w-4 shrink-0" aria-hidden="true" />
        ),
        hint: sfxEnabled
          ? translate("common:soundOn")
          : translate("common:soundOff"),
        shouldRestoreFocus: true,
        onSelect: () => {
          const next = !sfxEnabled;
          setSfxEnabled(next);
          if (next) {
            playThemeSfx(
              activeTheme,
              activeTheme === "arcade" ? "coin" : "switch"
            );
          }
        },
      },
    ];

    return [...navItems, ...quickItems, ...themeItems, ...preferenceItems];
  }, [
    translate,
    isAdmin,
    navigate,
    activeTheme,
    setTheme,
    i18n,
    nextLanguage,
    sfxEnabled,
    setSfxEnabled,
  ]);
}

export function filterCommandItems(
  commands: CommandItem[],
  query: string
): CommandItem[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return commands;
  return commands.filter((item) => {
    const haystack =
      `${item.label} ${item.groupLabel} ${item.keywords}`.toLowerCase();
    return haystack.includes(needle);
  });
}

export function groupCommandItems(filteredItems: CommandItem[]): CommandGroup[] {
  const groups: CommandGroup[] = [];

  for (const groupId of GROUP_ORDER) {
    const entries: Array<{ item: CommandItem; flatIndex: number }> = [];
    for (let i = 0; i < filteredItems.length; i += 1) {
      const item = filteredItems[i];
      if (item.group === groupId) {
        entries.push({ item, flatIndex: i });
      }
    }
    if (entries.length > 0) {
      groups.push({
        id: groupId,
        label: entries[0].item.groupLabel,
        items: entries,
      });
    }
  }

  return groups;
}
