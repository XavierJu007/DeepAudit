import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { useTheme } from "next-themes";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";
import {
  Bot,
  CornerDownLeft,
  FolderGit2,
  Languages,
  LayoutDashboard,
  ListTodo,
  MessageSquare,
  Search,
  Settings,
  Shield,
  Trash2,
  UserCircle,
  Users,
  Volume2,
  VolumeX,
  Zap,
} from "lucide-react";
import { routeMetadata } from "@/app/navigation";
import { playThemeSfx, useSfxEnabled } from "@/shared/audio/themeSfx";
import {
  DEFAULT_THEME,
  THEMES,
  THEME_META,
  normalizeTheme,
  type ThemeName,
} from "@/shared/config/themes";
import { useAuth } from "@/shared/context/AuthContext";
import { cn } from "@/shared/utils/utils";

export const OPEN_COMMAND_PALETTE_EVENT = "shadowlens:open-command-palette";

type CommandGroupId = "quick" | "navigation" | "appearance" | "preferences";

interface CommandItem {
  id: string;
  group: CommandGroupId;
  groupLabel: string;
  label: string;
  keywords: string;
  icon: ReactNode;
  hint?: string;
  active?: boolean;
  shouldRestoreFocus?: boolean;
  onSelect: () => void;
}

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

const GROUP_ORDER: readonly CommandGroupId[] = [
  "navigation",
  "quick",
  "appearance",
  "preferences",
];

function isCommandShortcut(event: KeyboardEvent): boolean {
  return (
    (event.metaKey || event.ctrlKey) &&
    !event.altKey &&
    !event.shiftKey &&
    !event.repeat &&
    event.key.toLowerCase() === "k"
  );
}

export function CommandPalette() {
  const { i18n, t: translate } = useTranslation();
  const { theme, setTheme } = useTheme();
  const { isAdmin } = useAuth();
  const navigate = useNavigate();
  const [sfxEnabled, setSfxEnabled] = useSfxEnabled();

  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [mounted, setMounted] = useState(false);

  const inputRef = useRef<HTMLInputElement>(null);
  const optionRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const restoreFocusOnCloseRef = useRef(true);

  const titleId = useId();
  const listboxId = useId();

  useEffect(() => {
    setMounted(true);
  }, []);

  const activeTheme: ThemeName = mounted ? normalizeTheme(theme) : DEFAULT_THEME;
  const activeLanguage = i18n.resolvedLanguage === "en" ? "en" : "zh";
  const nextLanguage = activeLanguage === "en" ? "zh" : "en";

  const closePalette = useCallback((restoreFocus = true) => {
    restoreFocusOnCloseRef.current = restoreFocus;
    setOpen(false);
    setQuery("");
    setActiveIndex(0);
  }, []);

  const openPalette = useCallback(() => {
    if (typeof document !== "undefined") {
      previousFocusRef.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
    }
    restoreFocusOnCloseRef.current = true;
    setQuery("");
    setActiveIndex(0);
    setOpen(true);
  }, []);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (isCommandShortcut(event)) {
        event.preventDefault();
        if (open) {
          closePalette(true);
        } else {
          openPalette();
        }
        return;
      }
      if (open && event.key === "Escape") {
        event.preventDefault();
        closePalette(true);
      }
    };

    const handleOpenEvent = () => {
      openPalette();
    };

    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener(OPEN_COMMAND_PALETTE_EVENT, handleOpenEvent);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener(OPEN_COMMAND_PALETTE_EVENT, handleOpenEvent);
    };
  }, [open, openPalette, closePalette]);

  useEffect(() => {
    if (open) {
      inputRef.current?.focus();
      return;
    }
    if (
      restoreFocusOnCloseRef.current &&
      previousFocusRef.current &&
      previousFocusRef.current.isConnected
    ) {
      previousFocusRef.current.focus();
      previousFocusRef.current = null;
    }
  }, [open]);

  const commands = useMemo<CommandItem[]>(() => {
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

  const filteredItems = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return commands;
    return commands.filter((item) => {
      const haystack =
        `${item.label} ${item.groupLabel} ${item.keywords}`.toLowerCase();
      return haystack.includes(needle);
    });
  }, [commands, query]);

  const groupedItems = useMemo(() => {
    const groups: Array<{
      id: CommandGroupId;
      label: string;
      items: Array<{ item: CommandItem; flatIndex: number }>;
    }> = [];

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
  }, [filteredItems]);

  const safeActiveIndex =
    filteredItems.length === 0
      ? -1
      : Math.min(Math.max(activeIndex, 0), filteredItems.length - 1);
  const activeItem =
    safeActiveIndex >= 0 ? filteredItems[safeActiveIndex] : undefined;

  useEffect(() => {
    if (!open || !activeItem) return;
    optionRefs.current[activeItem.id]?.scrollIntoView?.({ block: "nearest" });
  }, [open, activeItem]);

  const executeItem = useCallback(
    (item: CommandItem) => {
      closePalette(item.shouldRestoreFocus ?? true);
      item.onSelect();
    },
    [closePalette]
  );

  const handleInputKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (filteredItems.length === 0) return;
      setActiveIndex((prev) => (prev + 1) % filteredItems.length);
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      if (filteredItems.length === 0) return;
      setActiveIndex(
        (prev) => (prev - 1 + filteredItems.length) % filteredItems.length
      );
      return;
    }
    if (event.key === "Enter") {
      if (!activeItem) return;
      event.preventDefault();
      executeItem(activeItem);
    }
  };

  if (!open || typeof document === "undefined") {
    return null;
  }

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 px-4 pt-[12vh] backdrop-blur-[2px]"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          closePalette(true);
        }
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="w-full max-w-lg overflow-hidden rounded-lg border border-border/80 bg-popover text-popover-foreground shadow-xl"
      >
        <h2 id={titleId} className="sr-only">
          {translate("common:uiCommandPalette")}
        </h2>

        {/* Search Input */}
        <div className="flex items-center gap-2.5 border-b border-border/70 px-3.5 py-2.5">
          <Search
            className="h-4 w-4 shrink-0 text-muted-foreground"
            aria-hidden="true"
          />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls={listboxId}
            aria-activedescendant={
              activeItem ? `${listboxId}-${activeItem.id}` : undefined
            }
            aria-autocomplete="list"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={handleInputKeyDown}
            placeholder={translate("common:uiSearchForACommandToRun")}
            autoComplete="off"
            spellCheck={false}
            className="w-full bg-transparent text-sm text-foreground placeholder:text-muted-foreground focus:outline-none"
          />
        </div>

        {/* Results List */}
        <div
          id={listboxId}
          role="listbox"
          aria-label={translate("common:uiCommandPalette")}
          className="max-h-80 overflow-y-auto custom-scrollbar p-1.5"
        >
          {groupedItems.length === 0 ? (
            <div className="px-3 py-8 text-center text-sm text-muted-foreground">
              {translate("common:cmdNoResults")}
            </div>
          ) : (
            groupedItems.map((group, groupIdx) => (
              <div
                key={group.id}
                role="group"
                aria-labelledby={`${listboxId}-group-${group.id}`}
                className={cn(groupIdx > 0 && "mt-1.5 pt-1.5 border-t border-border/50")}
              >
                <div
                  id={`${listboxId}-group-${group.id}`}
                  className="px-2.5 py-1 text-[11px] font-medium text-muted-foreground"
                >
                  {group.label}
                </div>
                {group.items.map(({ item, flatIndex }) => {
                  const isSelected = flatIndex === safeActiveIndex;
                  const optionId = `${listboxId}-${item.id}`;
                  return (
                    <div
                      key={item.id}
                      id={optionId}
                      ref={(node) => {
                        optionRefs.current[item.id] = node;
                      }}
                      role="option"
                      aria-selected={isSelected}
                      data-sfx="none"
                      onMouseEnter={() => setActiveIndex(flatIndex)}
                      onClick={() => executeItem(item)}
                      className={cn(
                        "flex cursor-pointer items-center justify-between gap-3 rounded-md px-2.5 py-2 text-sm transition-colors",
                        isSelected
                          ? "bg-surface-hover text-foreground"
                          : "text-muted-foreground hover:bg-surface-hover hover:text-foreground"
                      )}
                    >
                      <span className="flex min-w-0 items-center gap-2.5">
                        <span
                          className={cn(
                            "flex shrink-0 items-center justify-center",
                            isSelected ? "text-foreground" : "text-muted-foreground"
                          )}
                        >
                          {item.icon}
                        </span>
                        <span className="truncate font-sans text-foreground">
                          {item.label}
                        </span>
                      </span>

                      <span className="flex shrink-0 items-center gap-2">
                        {item.active && (
                          <span
                            className="inline-flex h-1.5 w-1.5 rounded-full bg-primary"
                            aria-label={translate("common:cmdActive")}
                          />
                        )}
                        {item.hint && (
                          <span className="font-mono text-[11px] text-muted-foreground/80">
                            {item.hint}
                          </span>
                        )}
                        {isSelected && (
                          <CornerDownLeft
                            className="h-3.5 w-3.5 text-muted-foreground/75"
                            aria-hidden="true"
                          />
                        )}
                      </span>
                    </div>
                  );
                })}
              </div>
            ))
          )}
        </div>

        {/* Footer Keycap Hints */}
        <div className="flex items-center justify-between border-t border-border/70 px-3.5 py-2 text-[11px] text-muted-foreground">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <kbd className="rounded border border-border/60 bg-surface-sunken px-1 py-0.5 font-mono text-[10px] leading-none">
                ↑↓
              </kbd>
              <span>{translate("common:cmdHintNavigate")}</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <kbd className="rounded border border-border/60 bg-surface-sunken px-1 py-0.5 font-mono text-[10px] leading-none">
                ↵
              </kbd>
              <span>{translate("common:cmdHintExecute")}</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <kbd className="rounded border border-border/60 bg-surface-sunken px-1 py-0.5 font-mono text-[10px] leading-none">
                Esc
              </kbd>
              <span>{translate("common:cmdHintClose")}</span>
            </span>
          </div>
          <span className="font-mono text-[10px] text-muted-foreground/70">
            {translate("common:uiCommandPalette")}
          </span>
        </div>
      </div>
    </div>,
    document.body
  );
}

export default CommandPalette;
