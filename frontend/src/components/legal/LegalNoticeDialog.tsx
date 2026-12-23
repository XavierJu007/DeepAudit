import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ExternalLink, GitBranch, Scale, Code2 } from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { ShadowLensLogo } from "@/assets/brand/ShadowLensLogo";
import { GNU_AGPL_V3_URL, useBranding } from "@/shared/config/branding";
import { version } from "../../../package.json";

export interface LegalNoticeDialogProps {
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  trigger?: ReactNode;
}

export function LegalNoticeDialog({
  open,
  onOpenChange,
  trigger,
}: LegalNoticeDialogProps) {
  const { t } = useTranslation();
  const branding = useBranding();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {trigger ? <DialogTrigger asChild>{trigger}</DialogTrigger> : null}
      <DialogContent className="sm:max-w-lg bg-card border-border text-foreground gap-0 p-0">
        <DialogHeader className="px-6 pt-6 pb-4 border-b border-border bg-surface-sunken space-y-2">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-md border border-border bg-card">
              <ShadowLensLogo variant="standard" size={22} />
            </div>
            <div className="min-w-0">
              <DialogTitle className="font-sans text-base font-semibold normal-case tracking-tight text-foreground">
                {t("common:legalNoticeTitle", {
                  defaultValue: "License & Source Code",
                })}
              </DialogTitle>
              <div className="mt-0.5 flex items-center gap-2 text-xs text-muted-foreground">
                <span>{branding.appName}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">v{version}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-primary">{branding.license}</span>
              </div>
            </div>
          </div>
          <DialogDescription className="font-sans text-sm leading-relaxed text-muted-foreground pt-1">
            {t("common:legalNoticeSummary", {
              defaultValue:
                "ShadowLens is a modified derivative of DeepAudit, licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). Remote network users are entitled to obtain the full Corresponding Source of this running version free of charge.",
            })}
          </DialogDescription>
        </DialogHeader>

        <div className="px-6 py-5 space-y-4">
          <div className="rounded-md border border-border bg-surface-sunken px-3.5 py-2.5 text-xs text-muted-foreground leading-relaxed">
            {t("common:legalModifiedNotice", {
              defaultValue:
                "Modified from lintsinghua/DeepAudit (v4.0.5) on 2026-12-23.",
            })}
          </div>

          <div className="space-y-2">
            {branding.sourceRepoUrl ? (
              <a
                href={branding.sourceRepoUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center justify-between gap-3 rounded-md border border-border bg-surface-sunken px-3.5 py-2.5 text-foreground transition-colors hover:border-border-strong hover:bg-surface-hover"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <Code2 className="h-4 w-4 shrink-0 text-primary" />
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-foreground">
                      {t("common:legalViewSource", {
                        defaultValue: "View ShadowLens Source",
                      })}
                    </div>
                    <div className="truncate font-mono text-xs text-muted-foreground">
                      {branding.sourceRepoUrl}
                    </div>
                  </div>
                </div>
                <ExternalLink className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
              </a>
            ) : null}

            {branding.upstreamRepoUrl ? (
              <a
                href={branding.upstreamRepoUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center justify-between gap-3 rounded-md border border-border bg-surface-sunken px-3.5 py-2.5 text-foreground transition-colors hover:border-border-strong hover:bg-surface-hover"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <GitBranch className="h-4 w-4 shrink-0 text-brand-secondary" />
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-foreground">
                      {t("common:legalViewUpstream", {
                        defaultValue: "Upstream DeepAudit Repository",
                      })}
                    </div>
                    <div className="truncate font-mono text-xs text-muted-foreground">
                      {branding.upstreamRepoUrl}
                    </div>
                  </div>
                </div>
                <ExternalLink className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
              </a>
            ) : null}

            <a
              href={GNU_AGPL_V3_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center justify-between gap-3 rounded-md border border-border bg-surface-sunken px-3.5 py-2.5 text-foreground transition-colors hover:border-border-strong hover:bg-surface-hover"
            >
              <div className="flex items-center gap-3 min-w-0">
                <Scale className="h-4 w-4 shrink-0 text-muted-foreground" />
                <div className="min-w-0">
                  <div className="text-sm font-medium text-foreground">
                    {t("common:legalViewLicense", {
                      defaultValue: "Read GNU AGPL-3.0 License",
                    })}
                  </div>
                  <div className="truncate font-mono text-xs text-muted-foreground">
                    {GNU_AGPL_V3_URL}
                  </div>
                </div>
              </div>
              <ExternalLink className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
            </a>
          </div>
        </div>

        <DialogFooter className="flex items-center justify-between sm:justify-between px-6 py-3.5 border-t border-border bg-surface-sunken">
          <span className="text-xs text-muted-foreground font-mono tabular-nums">
            {t("common:legalVersion", { defaultValue: "Version" })} v{version}
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => onOpenChange?.(false)}
            className="font-sans text-xs h-8 px-3 border-border bg-card hover:bg-surface-hover text-foreground"
          >
            {t("common:legalClose", { defaultValue: "Close" })}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default LegalNoticeDialog;
