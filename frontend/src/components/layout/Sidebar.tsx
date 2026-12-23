/**
 * ShadowLens Sidebar Shell
 * Precision optical navigation rail (240px expanded / 64px collapsed)
 */

import { useState, type ReactNode } from "react";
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
  Scale,
  ArrowUpRight,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { LanguageToggle } from "@/components/ui/language-toggle";
import { ThemeToggle } from "@/components/ui/theme-toggle";
import {
  ShadowLensLogo,
  ShadowLensWordmark,
} from "@/assets/brand/ShadowLensLogo";
import { LegalNoticeDialog } from "@/components/legal/LegalNoticeDialog";
import { routeMetadata } from "@/app/navigation";
import { useAuth } from "@/shared/context/AuthContext";
import { useBranding } from "@/shared/config/branding";
import { cn } from "@/shared/utils/utils";
import { version } from "../../../package.json";

const routeIcons: Record<string, ReactNode> = {
  "/": <Bot className="h-[18px] w-[18px]" />,
  "/dashboard": <LayoutDashboard className="h-[18px] w-[18px]" />,
  "/projects": <FolderGit2 className="h-[18px] w-[18px]" />,
  "/instant-analysis": <Zap className="h-[18px] w-[18px]" />,
  "/audit-tasks": <ListTodo className="h-[18px] w-[18px]" />,
  "/audit-rules": <Shield className="h-[18px] w-[18px]" />,
  "/prompts": <MessageSquare className="h-[18px] w-[18px]" />,
  "/settings": <Settings className="h-[18px] w-[18px]" />,
  "/admin": <Users className="h-[18px] w-[18px]" />,
  "/recycle-bin": <Trash2 className="h-[18px] w-[18px]" />,
};

interface SidebarProps {
  collapsed: boolean;
  setCollapsed: (collapsed: boolean) => void;
}

export default function Sidebar({ collapsed, setCollapsed }: SidebarProps) {
  const { t: translate } = useTranslation();
  const { isAdmin } = useAuth();
  const branding = useBranding();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [legalOpen, setLegalOpen] = useState(false);

  const visibleRoutes = routeMetadata.filter(
    (route) => route.visible && (!route.adminOnly || isAdmin)
  );

  const isAccountActive = location.pathname === "/account";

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
          "fixed top-0 left-0 z-40 h-screen border-r border-border bg-surface-sunken text-foreground transition-all duration-200 ease-in-out",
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

          {/* Primary Navigation */}
          <nav className="flex-1 min-h-0 overflow-y-auto overflow-x-hidden custom-scrollbar py-3 px-2">
            <div className="space-y-0.5">
              {visibleRoutes.map((route) => {
                const isActive = location.pathname === route.path;
                const label = translate(route.titleKey);
                return (
                  <Link
                    key={route.path}
                    to={route.path}
                    aria-current={isActive ? "page" : undefined}
                    aria-label={collapsed ? label : undefined}
                    title={collapsed ? label : undefined}
                    onClick={() => setMobileOpen(false)}
                    className={cn(
                      "focus-ring relative flex items-center rounded-md text-sm transition-colors duration-150",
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
                      {routeIcons[route.path] || (
                        <LayoutDashboard className="h-[18px] w-[18px]" />
                      )}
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
            {/* Theme & Language Row */}
            <div
              className={cn(
                "flex items-center",
                collapsed ? "flex-col gap-1.5" : "gap-1.5"
              )}
            >
              <ThemeToggle
                collapsed={collapsed}
                className={collapsed ? undefined : "flex-1 min-w-0"}
              />
              <LanguageToggle compact />
            </div>

            {/* Account Link */}
            <Link
              to="/account"
              aria-current={isAccountActive ? "page" : undefined}
              aria-label={collapsed ? translate("common:account") : undefined}
              title={collapsed ? translate("common:account") : undefined}
              onClick={() => setMobileOpen(false)}
              className={cn(
                "focus-ring relative flex items-center rounded-md text-sm transition-colors duration-150",
                collapsed ? "justify-center h-9 w-full" : "gap-3 px-3 py-2",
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
              <UserCircle
                className={cn(
                  "h-[18px] w-[18px] shrink-0",
                  isAccountActive ? "text-primary" : "text-current"
                )}
              />
              {!collapsed && (
                <span className="truncate font-sans">
                  {translate("common:account")}
                </span>
              )}
            </Link>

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
              <div className="flex items-center justify-between gap-1 whitespace-nowrap px-1 pt-1 text-[11px] text-muted-foreground">
                <div className="flex items-center gap-1 min-w-0">
                  <button
                    type="button"
                    onClick={() => setLegalOpen(true)}
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded px-1 py-0.5 transition-colors hover:bg-surface-hover hover:text-foreground"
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
                      <span aria-hidden="true">·</span>
                      <a
                        href={branding.sourceRepoUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap rounded px-1 py-0.5 transition-colors hover:bg-surface-hover hover:text-foreground"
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
