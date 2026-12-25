/**
 * ShadowLens Sidebar Shell
 * Precision optical navigation rail (240px expanded / 64px collapsed)
 */

import { useEffect, useState, type ReactNode } from "react";
import { useTheme } from "next-themes";
import { useTranslation } from "react-i18next";
import { Link, useLocation } from "react-router-dom";
import {
  Menu,
  X,
  LayoutDashboard,
  FolderGit2,
  Zap,
  ListTodo,
  Settings,
  Users,
  Trash2,
  ChevronLeft,
  ChevronRight,
  UserCircle,
  Shield,
  MessageSquare,
  Bot,
  FlaskConical,
  Scale,
  Search,
  ArrowUpRight,
} from "lucide-react";
import { OPEN_COMMAND_PALETTE_EVENT } from "@/components/common/CommandPalette";
import { Button } from "@/components/ui/button";
import { LanguageToggle } from "@/components/ui/language-toggle";
import { SfxToggle } from "@/components/ui/sfx-toggle";
import { ThemeToggle } from "@/components/ui/theme-toggle";
import { ThemeIcon, type PixelIconName } from "@/components/theme/PixelIcons";
import { NixieTubeClock } from "@/components/theme/NixieTubeDisplay";
import { TacticalRadarScope } from "@/components/theme/TacticalRadarScope";
import {
  ShadowLensLogo,
  ShadowLensWordmark,
} from "@/assets/brand/ShadowLensLogo";
import { LegalNoticeDialog } from "@/components/legal/LegalNoticeDialog";
import { routeMetadata } from "@/app/navigation";
import { useAuth } from "@/shared/context/AuthContext";
import { useBranding } from "@/shared/config/branding";
import {
  DEFAULT_THEME,
  normalizeTheme,
  type ThemeName,
} from "@/shared/config/themes";
import { cn } from "@/shared/utils/utils";
import { version } from "../../../package.json";

const routeIconConfig: Record<
  string,
  { pixel: PixelIconName; fallback: ReactNode }
> = {
  "/": { pixel: "bot", fallback: <Bot className="h-[18px] w-[18px]" /> },
  "/dashboard": {
    pixel: "dashboard",
    fallback: <LayoutDashboard className="h-[18px] w-[18px]" />,
  },
  "/projects": {
    pixel: "folder",
    fallback: <FolderGit2 className="h-[18px] w-[18px]" />,
  },
  "/instant-analysis": {
    pixel: "zap",
    fallback: <Zap className="h-[18px] w-[18px]" />,
  },
  "/audit-tasks": {
    pixel: "list",
    fallback: <ListTodo className="h-[18px] w-[18px]" />,
  },
  "/audit-rules": {
    pixel: "shield",
    fallback: <Shield className="h-[18px] w-[18px]" />,
  },
  "/prompts": {
    pixel: "message",
    fallback: <MessageSquare className="h-[18px] w-[18px]" />,
  },
  "/benchmark-lab": {
    pixel: "target",
    fallback: <FlaskConical className="h-[18px] w-[18px]" />,
  },
  "/settings": {
    pixel: "settings",
    fallback: <Settings className="h-[18px] w-[18px]" />,
  },
  "/admin": {
    pixel: "users",
    fallback: <Users className="h-[18px] w-[18px]" />,
  },
  "/recycle-bin": {
    pixel: "trash",
    fallback: <Trash2 className="h-[18px] w-[18px]" />,
  },
};

interface SidebarProps {
  collapsed: boolean;
  setCollapsed: (collapsed: boolean) => void;
}

export default function Sidebar({ collapsed, setCollapsed }: SidebarProps) {
  const { t: translate } = useTranslation();
  const { theme } = useTheme();
  const { isAdmin } = useAuth();
  const branding = useBranding();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [legalOpen, setLegalOpen] = useState(false);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const activeTheme: ThemeName = mounted ? normalizeTheme(theme) : DEFAULT_THEME;

  const visibleRoutes = routeMetadata.filter(
    (route) => route.visible && (!route.adminOnly || isAdmin)
  );

  const isAccountActive = location.pathname === "/account";
  const isApplePlatform =
    typeof navigator !== "undefined" &&
    /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
  const shortcutLabel = isApplePlatform ? "⌘K" : "Ctrl+K";

  const handleOpenCommandPalette = () => {
    setMobileOpen(false);
    window.dispatchEvent(new CustomEvent(OPEN_COMMAND_PALETTE_EVENT));
  };

  return (
    <>
      {/* Mobile Menu Trigger */}
      <Button
        variant="ghost"
        size="sm"
        className="fixed top-3.5 left-3.5 z-50 md:hidden h-9 w-9 p-0 border border-border bg-card text-muted-foreground hover:bg-surface-hover hover:text-foreground"
        onClick={() => setMobileOpen(!mobileOpen)}
        aria-label={mobileOpen ? translate("common:uiClose", { defaultValue: "Close" }) : "Menu"}
      >
        {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
      </Button>

      {/* Mobile Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-background/75 backdrop-blur-sm md:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Precision Optical Sidebar */}
      <aside
        className={cn(
          "sl-sidebar fixed top-0 left-0 z-40 h-screen border-r border-border bg-surface-sunken text-foreground transition-all duration-200 ease-in-out",
          collapsed ? "w-16" : "w-60",
          mobileOpen ? "translate-x-0" : "-translate-x-full md:translate-x-0"
        )}
      >
        <div className="flex h-full flex-col relative">
          {/* Brand Header */}
          <div
            className={cn(
              "relative flex h-14 shrink-0 items-center border-b border-border",
              collapsed ? "justify-center px-2" : "px-4"
            )}
          >
            <Link
              to="/"
              className={cn(
                "flex items-center gap-2.5 group min-w-0 focus-ring rounded-md",
                collapsed ? "justify-center p-1" : "flex-1 py-1"
              )}
              onClick={() => setMobileOpen(false)}
              title={collapsed ? branding.appName : undefined}
            >
              <ShadowLensLogo
                variant={collapsed ? "micro" : "standard"}
                size={collapsed ? 24 : 28}
                className="transition-transform duration-200 group-hover:scale-105"
              />
              {!collapsed && (
                <ShadowLensWordmark className="text-[17px] truncate" />
              )}
            </Link>

            {/* Desktop Collapse Button */}
            <button
              type="button"
              className="hidden md:flex absolute -right-3 top-1/2 -translate-y-1/2 z-50 h-6 w-6 items-center justify-center rounded-full border border-border bg-card text-muted-foreground shadow-sm transition-colors hover:border-border-strong hover:bg-surface-hover hover:text-foreground"
              onClick={() => setCollapsed(!collapsed)}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              {collapsed ? (
                <ChevronRight className="h-3.5 w-3.5" />
              ) : (
                <ChevronLeft className="h-3.5 w-3.5" />
              )}
            </button>
          </div>

          {/* Theme Signature Status Strip */}
          {!collapsed && activeTheme === "nixie" && (
            <div className="shrink-0 flex items-center gap-2 border-b border-border bg-card/55 px-3 py-2">
              <NixieTubeClock size="xs" showSeconds={false} className="shrink-0" />
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.11em] text-primary leading-tight">
                  <span
                    aria-hidden="true"
                    className="h-1.5 w-1.5 shrink-0 rounded-full"
                    style={{
                      backgroundColor: "hsl(var(--nixie-glow))",
                      boxShadow: "0 0 6px hsl(var(--nixie-glow) / 0.72)",
                    }}
                  />
                  <span className="truncate">NIXIE // NX-18</span>
                </div>
                <div className="truncate font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground mt-0.5">
                  {translate("common:nixieClockLabel", {
                    defaultValue: "LOCAL TIME",
                  })}
                </div>
              </div>
            </div>
          )}

          {!collapsed && activeTheme === "tactical" && (
            <div className="shrink-0 flex items-center gap-2.5 border-b border-border bg-card/45 px-3 py-2">
              <TacticalRadarScope compact size={28} className="shrink-0" />
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-primary leading-tight">
                  <span
                    aria-hidden="true"
                    className="h-1.5 w-1.5 shrink-0 rounded-full bg-primary animate-pulse"
                  />
                  <span className="truncate">
                    {translate("common:tacticalRadarOnline", {
                      defaultValue: "OBSIDIAN // READY",
                    })}
                  </span>
                </div>
                <div className="truncate font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground mt-0.5">
                  {translate("common:tacticalSweepActive", {
                    defaultValue: "PRECISION ENGINE ACTIVE",
                  })}
                </div>
              </div>
            </div>
          )}

          {!collapsed && activeTheme === "arcade" && (
            <div className="shrink-0 flex items-center justify-between gap-2 border-b border-border bg-card/60 px-3 py-1.5">
              <span className="inline-flex min-w-0 items-center gap-1.5 font-display text-[11px] font-semibold uppercase tracking-wider text-primary">
                <ThemeIcon
                  name="coin"
                  fallback={<span className="h-2 w-2 bg-primary" />}
                  className="h-3.5 w-3.5 shrink-0 text-brand-secondary"
                />
                <span className="truncate">
                  {translate("common:arcadeCabinetBadge", {
                    defaultValue: "1P · ARCADE MODE",
                  })}
                </span>
              </span>
              <span
                aria-hidden="true"
                className="sl-arcade-blink inline-block h-2.5 w-1.5 shrink-0 bg-brand-secondary"
              />
            </div>
          )}

          {/* Command Palette Trigger */}
          <div className="shrink-0 px-2 pt-2.5">
            <button
              type="button"
              onClick={handleOpenCommandPalette}
              aria-label={
                collapsed ? translate("common:uiCommandPalette") : undefined
              }
              title={`${translate("common:uiCommandPalette")} (${shortcutLabel})`}
              className={cn(
                "focus-ring flex w-full items-center rounded-md text-xs text-muted-foreground transition-colors duration-150 hover:bg-surface-hover hover:text-foreground",
                collapsed
                  ? "h-9 justify-center px-0"
                  : "justify-between gap-2 px-3 py-1.5"
              )}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <Search className="h-4 w-4 shrink-0" aria-hidden="true" />
                {!collapsed && (
                  <span className="truncate font-sans">
                    {translate("common:cmdPaletteTrigger")}
                  </span>
                )}
              </span>
              {!collapsed && (
                <kbd className="shrink-0 font-mono text-[10px] tracking-wide text-muted-foreground/75">
                  {shortcutLabel}
                </kbd>
              )}
            </button>
          </div>

          {/* Primary Navigation */}
          <nav className="flex-1 min-h-0 overflow-y-auto overflow-x-hidden custom-scrollbar py-2 px-2">
            <div className="space-y-0.5">
              {visibleRoutes.map((route) => {
                const isActive = location.pathname === route.path;
                const label = translate(route.titleKey);
                const iconEntry = routeIconConfig[route.path];
                return (
                  <Link
                    key={route.path}
                    to={route.path}
                    aria-current={isActive ? "page" : undefined}
                    aria-label={collapsed ? label : undefined}
                    title={collapsed ? label : undefined}
                    onClick={() => setMobileOpen(false)}
                    className={cn(
                      "sl-nav-item focus-ring relative flex items-center rounded-md text-sm transition-colors duration-150",
                      collapsed
                        ? "justify-center h-10 w-full px-0"
                        : "gap-3 px-3 py-2",
                      isActive
                        ? "bg-surface-selected text-foreground font-medium"
                        : "text-muted-foreground hover:bg-surface-hover hover:text-foreground"
                    )}
                  >
                    {isActive && (
                      <span
                        aria-hidden="true"
                        className="absolute left-0 top-1/2 -translate-y-1/2 h-5 w-0.5 rounded-r bg-primary"
                      />
                    )}

                    <span
                      className={cn(
                        "flex shrink-0 items-center justify-center",
                        isActive ? "text-primary" : "text-current"
                      )}
                    >
                      <ThemeIcon
                        name={iconEntry?.pixel ?? "dashboard"}
                        fallback={
                          iconEntry?.fallback ?? (
                            <LayoutDashboard className="h-[18px] w-[18px]" />
                          )
                        }
                        className="h-[18px] w-[18px]"
                      />
                    </span>

                    {!collapsed && (
                      <span className="truncate font-sans">{label}</span>
                    )}
                  </Link>
                );
              })}
            </div>
          </nav>

          {/* Footer Controls & AGPL Attribution */}
          <div className="shrink-0 border-t border-border bg-surface-sunken p-2.5 space-y-2">
            {/* Theme Row (full-width so EN/ZH theme names never truncate) */}
            <div className={cn("flex items-center", collapsed && "flex-col gap-1.5")}>
              <ThemeToggle
                collapsed={collapsed}
                className={collapsed ? undefined : "w-full"}
              />
              {collapsed && (
                <>
                  <SfxToggle compact className="shrink-0" />
                  <LanguageToggle compact />
                </>
              )}
            </div>

            {/* Account + SFX + Language Row */}
            <div className={cn("flex items-center", collapsed ? "justify-center" : "gap-1")}>
              <Link
                to="/account"
                aria-current={isAccountActive ? "page" : undefined}
                aria-label={collapsed ? translate("common:account") : undefined}
                title={collapsed ? translate("common:account") : undefined}
                onClick={() => setMobileOpen(false)}
                className={cn(
                  "focus-ring relative flex items-center rounded-md text-sm transition-colors duration-150",
                  collapsed ? "justify-center h-9 w-full" : "min-w-0 flex-1 gap-2.5 px-2.5 py-2",
                  isAccountActive
                    ? "bg-surface-selected text-foreground font-medium"
                    : "text-muted-foreground hover:bg-surface-hover hover:text-foreground"
                )}
              >
                {isAccountActive && (
                  <span
                    aria-hidden="true"
                    className="absolute left-0 top-1/2 -translate-y-1/2 h-4 w-0.5 rounded-r bg-primary"
                  />
                )}
                <span
                  className={cn(
                    "flex shrink-0 items-center justify-center",
                    isAccountActive ? "text-primary" : "text-current"
                  )}
                >
                  <ThemeIcon
                    name="account"
                    fallback={<UserCircle className="h-[18px] w-[18px]" />}
                    className="h-[18px] w-[18px]"
                  />
                </span>
                {!collapsed && (
                  <span className="truncate font-sans">
                    {translate("common:account")}
                  </span>
                )}
              </Link>
              {!collapsed && (
                <div className="flex shrink-0 items-center gap-1">
                  <SfxToggle compact className="shrink-0" />
                  <LanguageToggle compact />
                </div>
              )}
            </div>

            {/* AGPL-3.0 Source & Legal Row */}
            {collapsed ? (
              <div className="flex justify-center pt-0.5">
                <button
                  type="button"
                  onClick={() => setLegalOpen(true)}
                  className="inline-flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-surface-hover hover:text-foreground"
                  title={`${branding.license} · ${translate("common:legalSourceCode", { defaultValue: "Source" })}`}
                  aria-label={translate("common:legalNoticeTitle", {
                    defaultValue: "License & Source Code",
                  })}
                >
                  <Scale className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <div className="flex items-center justify-between gap-1 whitespace-nowrap px-0.5 pt-1 text-[11px] text-muted-foreground overflow-hidden">
                <div className="flex items-center gap-0.5 min-w-0">
                  <button
                    type="button"
                    onClick={() => setLegalOpen(true)}
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded px-0.5 py-0.5 transition-colors hover:bg-surface-hover hover:text-foreground"
                  >
                    <Scale className="h-3 w-3 shrink-0" />
                    <span className="font-mono">
                      {translate("common:legalLicense", {
                        defaultValue: branding.license,
                      })}
                    </span>
                  </button>
                  {branding.sourceRepoUrl ? (
                    <>
                      <span aria-hidden="true" className="shrink-0">
                        ·
                      </span>
                      <a
                        href={branding.sourceRepoUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded px-0.5 py-0.5 transition-colors hover:bg-surface-hover hover:text-foreground"
                      >
                        <span>
                          {translate("common:legalSourceCode", {
                            defaultValue: "Source",
                          })}
                        </span>
                        <ArrowUpRight className="h-3 w-3 shrink-0" />
                      </a>
                    </>
                  ) : null}
                </div>
                <span className="shrink-0 whitespace-nowrap font-mono tabular-nums text-muted-foreground/80">
                  v{version}
                </span>
              </div>
            )}
          </div>
        </div>
      </aside>

      <LegalNoticeDialog open={legalOpen} onOpenChange={setLegalOpen} />
    </>
  );
}
