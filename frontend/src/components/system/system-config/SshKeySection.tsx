import { useTranslation } from "react-i18next";
import { CheckCircle2, Copy, Key, ServerCrash, Terminal, Trash2 } from "lucide-react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import type { SshKeyState } from "./helpers";

export interface SshKeySectionProps {
  isAdmin: boolean;
  sshKey: SshKeyState;
  generatingKey: boolean;
  clearingKnownHosts: boolean;
  testingKey: boolean;
  testRepoUrl: string;
  onTestRepoUrlChange: (value: string) => void;
  onGenerateKey: () => void;
  onCopyPublicKey: () => void;
  onTestKey: () => void;
  onClearKnownHosts: () => void;
  onRequestDeleteKey: () => void;
}

export function SshKeySection({
  isAdmin,
  sshKey,
  generatingKey,
  clearingKnownHosts,
  testingKey,
  testRepoUrl,
  onTestRepoUrlChange,
  onGenerateKey,
  onCopyPublicKey,
  onTestKey,
  onClearKnownHosts,
  onRequestDeleteKey,
}: SshKeySectionProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="pt-8 border-t border-border/60 space-y-5">
      <div className="flex items-center gap-3 mb-2">
        <Key className="w-5 h-5 text-emerald-400" />
        <h3 className="text-lg font-bold uppercase tracking-wider text-foreground">
          {translate("system:sshKeys")}
        </h3>
      </div>

      <div className="border-l-2 border-emerald-500/50 pl-3.5 py-0.5 space-y-1">
        <p className="text-sm text-foreground font-medium">{translate("system:accessGitRepositoriesOverSsh")}</p>
        <p className="text-xs text-muted-foreground leading-relaxed">
          {translate("system:generateAnSshKeyPairAndAddThePublic")}
        </p>
      </div>

      {!sshKey.has_key ? (
        <div className="text-center py-8">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-muted/50 mb-4">
            <Key className="w-8 h-8 text-muted-foreground" />
          </div>
          <p className="text-sm text-muted-foreground mb-4">{translate("system:noSshKeyYet")}</p>
          <Button onClick={onGenerateKey} disabled={generatingKey} className="cyber-btn-primary h-10">
            {generatingKey ? (
              <>
                <div className="loading-spinner w-4 h-4 mr-2" />
                {translate("system:generating")}
              </>
            ) : (
              <>
                <Key className="w-4 h-4 mr-2" />
                {translate("system:generateSshKey")}
              </>
            )}
          </Button>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <Label className="text-xs font-bold text-muted-foreground uppercase flex items-center gap-2">
                <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                {translate("system:sshPublicKey")}
              </Label>
              <Button size="sm" variant="ghost" onClick={onCopyPublicKey} className="h-8 text-xs">
                <Copy className="w-3 h-3 mr-1" />
                {translate("common:copy")}
              </Button>
            </div>
            <Textarea
              value={sshKey.public_key || ""}
              readOnly
              className="cyber-input font-mono text-xs h-24 resize-none"
            />

            {sshKey.fingerprint && (
              <div className="space-y-1">
                <Label className="text-xs font-bold text-muted-foreground uppercase block">
                  {translate("system:publicKeyFingerprintSha256")}
                </Label>
                <pre className="px-3 py-2 bg-surface-sunken rounded-md text-xs text-emerald-700 dark:text-emerald-400 font-mono break-all whitespace-pre-wrap">
                  <code>{sshKey.fingerprint}</code>
                </pre>
              </div>
            )}

            <p className="text-xs text-muted-foreground">
              {translate("system:addThisPublicKeyToYour")}{" "}
              <a
                href="https://github.com/settings/keys"
                target="_blank"
                rel="noopener noreferrer"
                className="text-primary hover:underline"
              >
                GitHub
              </a>{" "}
              {translate("system:or")}{" "}
              <a
                href="https://gitlab.com/-/profile/keys"
                target="_blank"
                rel="noopener noreferrer"
                className="text-primary hover:underline"
              >
                GitLab
              </a>{" "}
              {translate("system:account")}
            </p>
          </div>

          <div className="space-y-2 pt-5 border-t border-border/60">
            <Label className="text-xs font-bold text-muted-foreground uppercase">
              {translate("system:testSshConnection")}
            </Label>
            <div className="flex gap-2">
              <Input
                placeholder="git@github.com:username/repo.git"
                value={testRepoUrl}
                onChange={e => onTestRepoUrlChange(e.target.value)}
                className="cyber-input font-mono text-xs"
              />
              <Button
                variant="outline"
                onClick={onTestKey}
                disabled={testingKey}
                className="cyber-btn-outline whitespace-nowrap"
              >
                {testingKey ? (
                  <>
                    <div className="loading-spinner w-4 h-4 mr-2" />
                    {translate("system:testing")}
                  </>
                ) : (
                  <>
                    <Terminal className="w-4 h-4 mr-2" />
                    {translate("system:testConnection")}
                  </>
                )}
              </Button>
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-5 border-t border-border/60">
            {isAdmin && (
              <Button
                variant="outline"
                onClick={onClearKnownHosts}
                disabled={clearingKnownHosts}
                className="cyber-btn-outline h-10"
              >
                {clearingKnownHosts ? (
                  <>
                    <div className="loading-spinner w-4 h-4 mr-2" />
                    {translate("system:clearing")}
                  </>
                ) : (
                  <>
                    <ServerCrash className="w-4 h-4 mr-2" />
                    {translate("system:clearKnownHosts")}
                  </>
                )}
              </Button>
            )}
            <Button
              variant="destructive"
              onClick={onRequestDeleteKey}
              className="bg-rose-500/20 hover:bg-rose-500/30 text-rose-400 border border-rose-500/30 h-10"
            >
              <Trash2 className="w-4 h-4 mr-2" />
              {translate("system:deleteKey")}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

interface DeleteSshKeyDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  deletingKey: boolean;
  onConfirmDelete: () => void;
}

export function DeleteSshKeyDialog({
  open,
  onOpenChange,
  deletingKey,
  onConfirmDelete,
}: DeleteSshKeyDialogProps) {
  const { t: translate } = useTranslation();

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent className="border-rose-500/30 cyber-dialog">
        <AlertDialogHeader>
          <AlertDialogTitle className="text-lg font-bold uppercase text-foreground flex items-center gap-2">
            <Trash2 className="w-5 h-5 text-rose-400" />
            {translate("system:deleteSshKey")}
          </AlertDialogTitle>
          <AlertDialogDescription className="text-muted-foreground">
            {translate("system:deletingTheKeyRemovesSshAccessToGitRepositories")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel className="cyber-btn-outline" disabled={deletingKey}>
            {translate("common:cancel")}
          </AlertDialogCancel>
          <AlertDialogAction
            onClick={onConfirmDelete}
            disabled={deletingKey}
            className="bg-rose-500/20 hover:bg-rose-500/30 text-rose-400 border border-rose-500/30"
          >
            {deletingKey ? (
              <>
                <div className="loading-spinner w-4 h-4 mr-2" />
                {translate("system:deleting")}
              </>
            ) : (
              translate("common:confirmDeletion")
            )}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
