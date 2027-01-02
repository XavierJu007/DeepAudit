import { useTranslation } from "react-i18next";
import { Info } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { CombinedConfig, UpdateConfigFn } from "./helpers";
import { SshKeySection, type SshKeySectionProps } from "./SshKeySection";

interface GitIntegrationTabProps extends SshKeySectionProps {
  config: CombinedConfig;
  onUpdateConfig: UpdateConfigFn;
}

export function GitIntegrationTab({ config, onUpdateConfig, ...sshProps }: GitIntegrationTabProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      <div className="space-y-6">
        <div className="space-y-2">
          <Label htmlFor="githubToken" className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:githubTokenOptional")}
          </Label>
          <Input
            id="githubToken"
            type="password"
            value={config.githubToken}
            onChange={e => onUpdateConfig("githubToken", e.target.value)}
            placeholder="ghp_xxxxxxxxxxxx"
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">
            {translate("system:forPrivateRepositoriesGetATokenFrom")}{" "}
            <a
              href="https://github.com/settings/tokens"
              target="_blank"
              rel="noopener noreferrer"
              className="text-primary hover:underline"
            >
              github.com/settings/tokens
            </a>
          </p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="gitlabToken" className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:gitlabTokenOptional")}
          </Label>
          <Input
            id="gitlabToken"
            type="password"
            value={config.gitlabToken}
            onChange={e => onUpdateConfig("gitlabToken", e.target.value)}
            placeholder="glpat-xxxxxxxxxxxx"
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">
            {translate("system:forPrivateRepositoriesGetATokenFrom")}{" "}
            <a
              href="https://gitlab.com/-/profile/personal_access_tokens"
              target="_blank"
              rel="noopener noreferrer"
              className="text-primary hover:underline"
            >
              gitlab.com/-/profile/personal_access_tokens
            </a>
          </p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="giteaToken" className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:giteaTokenOptional")}
          </Label>
          <Input
            id="giteaToken"
            type="password"
            value={config.giteaToken}
            onChange={e => onUpdateConfig("giteaToken", e.target.value)}
            placeholder="sha1_xxxxxxxxxxxx"
            className="h-10 cyber-input"
          />
          <p className="text-xs text-muted-foreground">
            {translate("system:forPrivateGiteaRepositoriesGetATokenFrom")}{" "}
            <span className="text-primary">[your-gitea-instance]/user/settings/applications</span>
          </p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="bitbucketToken" className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:bitbucketTokenOptional")}
          </Label>
          <Input
            id="bitbucketToken"
            type="password"
            value={config.bitbucketToken}
            onChange={e => onUpdateConfig("bitbucketToken", e.target.value)}
            aria-describedby="bitbucket-token-help"
            className="h-10 cyber-input"
          />
          <p id="bitbucket-token-help" className="text-xs text-muted-foreground">
            {translate("system:bitbucketTokenHelp")}
          </p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="gitblitToken" className="text-xs font-bold text-muted-foreground uppercase">
            {translate("system:gitblitTokenOptional")}
          </Label>
          <Input
            id="gitblitToken"
            type="password"
            value={config.gitblitToken}
            onChange={e => onUpdateConfig("gitblitToken", e.target.value)}
            placeholder={translate("system:gitblitCredentialFormat")}
            className="h-10 cyber-input"
          />
        </div>
        <div className="border-l-2 border-border-strong pl-3.5 py-0.5 text-xs space-y-1 text-muted-foreground">
          <p className="font-semibold text-foreground flex items-center gap-1.5">
            <Info className="w-3.5 h-3.5 text-sky-700 dark:text-sky-400" />
            {translate("common:tip")}
          </p>
          <p>{translate("system:publicRepositoriesDoNotRequireAToken")}</p>
          <p>{translate("system:privateRepositoriesRequireATokenForTheirHostingPlatform")}</p>
        </div>
      </div>

      <SshKeySection {...sshProps} />
    </>
  );
}
