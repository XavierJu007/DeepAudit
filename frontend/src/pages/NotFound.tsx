/**
 * NotFound Page
 * Cyberpunk Terminal Aesthetic
 */

import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import PageMeta from "@/components/layout/PageMeta";
import { Button } from "@/components/ui/button";
import { Terminal, AlertTriangle, Home } from "lucide-react";

export default function NotFound() {
  const { t: translate } = useTranslation();
  return (
    <>
      <PageMeta title={translate("common:pageNotFound")} description="" />
      <div className="relative flex flex-col items-center justify-center min-h-screen p-6 cyber-bg-elevated overflow-hidden">
        {/* Grid background */}
        <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

        {/* Content */}
        <div className="relative z-10 text-center max-w-lg mx-auto">
          {/* Error Icon */}
          <div className="w-24 h-24 bg-rose-500/15 border border-rose-500/35 rounded-lg flex items-center justify-center mx-auto mb-8">
            <AlertTriangle className="w-12 h-12 text-rose-700 dark:text-rose-400" />
          </div>

          {/* Error Code */}
          <div className="mb-6">
            <span className="text-8xl font-mono font-bold text-primary">
              404
            </span>
          </div>

          {/* Terminal-style error message */}
          <div className="cyber-card p-0 mb-8 font-mono">
            <div className="cyber-card-header">
              <Terminal className="w-4 h-4 text-primary" />
              <span className="text-sm font-bold uppercase tracking-wider text-foreground">ERROR_LOG</span>
            </div>
            <div className="p-4 text-left">
              <div className="text-emerald-700 dark:text-emerald-400 text-sm">
                <span className="text-muted-foreground">[{new Date().toISOString()}]</span>
              </div>
              <div className="text-rose-700 dark:text-rose-400 text-sm mt-1">
                <span className="text-muted-foreground">ERROR:</span> PAGE_NOT_FOUND
              </div>
              <div className="text-amber-700 dark:text-amber-400 text-sm mt-1">
                <span className="text-muted-foreground">STATUS:</span> 404
              </div>
              <div className="text-muted-foreground text-sm mt-1">
                <span className="text-muted-foreground">MESSAGE:</span> {translate("common:theRequestedPageIsMissingOrHasBeenRemoved")}
              </div>
            </div>
          </div>

          {/* Description */}
          <p className="text-muted-foreground mb-8 text-sm">
            {translate("common:checkTheUrlAndTryAgain")}
          </p>

          {/* Back Button */}
          <Link to="/">
            <Button className="cyber-btn-primary h-12 px-8 text-base font-bold uppercase">
              <Home className="w-5 h-5 mr-2" />
              {translate("common:goToHomePage")}
            </Button>
          </Link>
        </div>

        {/* Footer */}
        <p className="absolute bottom-6 left-1/2 -translate-x-1/2 text-xs text-muted-foreground font-mono uppercase">
          &copy; {new Date().getFullYear()} ShadowLens
        </p>
      </div>
    </>
  );
}
