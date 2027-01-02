import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Eye, GitPullRequest, Loader2, Send } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import {
  runTaskPrReview,
  type PRReviewResponse,
  type WebhookProvider,
} from "@/shared/api/automation";
import { extractErrorDetail, extractInlineComments } from "./helpers";

export interface PrReviewDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId?: string;
  canTriage: boolean;
}

export function PrReviewDialog({ open, onOpenChange, taskId, canTriage }: PrReviewDialogProps) {
  const { t: translate } = useTranslation();
  const [prProvider, setPrProvider] = useState<WebhookProvider>("github");
  const [prRepo, setPrRepo] = useState("");
  const [prNumber, setPrNumber] = useState("");
  const [prCommitSha, setPrCommitSha] = useState("");
  const [prOnlyNew, setPrOnlyNew] = useState(true);
  const [prPostStatus, setPrPostStatus] = useState(false);
  const [prPreview, setPrPreview] = useState<PRReviewResponse | null>(null);
  const [prPreviewKey, setPrPreviewKey] = useState<string | null>(null);
  const [prError, setPrError] = useState("");
  const [prLoading, setPrLoading] = useState(false);
  const [prPublishing, setPrPublishing] = useState(false);
  const prRequestIdRef = useRef(0);

  const inlineComments = useMemo(() => extractInlineComments(prPreview), [prPreview]);
  const currentPrKey = JSON.stringify([
    prProvider,
    prRepo.trim(),
    prNumber.trim(),
    prCommitSha.trim(),
    prOnlyNew,
    prPostStatus,
  ]);

  function resetPrPreview() {
    prRequestIdRef.current += 1;
    setPrPreview(null);
    setPrPreviewKey(null);
    setPrError("");
    setPrLoading(false);
  }

  useEffect(() => {
    prRequestIdRef.current += 1;
    setPrPreview(null);
    setPrPreviewKey(null);
    setPrError("");
    setPrLoading(false);
    setPrPublishing(false);
    return () => {
      prRequestIdRef.current += 1;
    };
  }, [taskId]);

  useEffect(() => {
    if (!open) {
      prRequestIdRef.current += 1;
      setPrPreview(null);
      setPrPreviewKey(null);
      setPrError("");
      setPrLoading(false);
      setPrPublishing(false);
    }
  }, [open]);

  function handleOpenChange(next: boolean) {
    if (!next) {
      resetPrPreview();
      setPrPublishing(false);
    }
    onOpenChange(next);
  }

  async function handlePrReview(dryRun: boolean) {
    if (!taskId || prLoading || prPublishing) return;
    const trimmedRepo = prRepo.trim();
    const parsedNum = Number(prNumber.trim());
    if (!trimmedRepo || !Number.isInteger(parsedNum) || parsedNum <= 0) {
      setPrError(translate("agent:prReviewValidationError"));
      return;
    }
    const reqKey = currentPrKey;
    if (dryRun) {
      setPrLoading(true);
    } else {
      if (!canTriage || !prPreview?.dry_run || prPreviewKey !== reqKey) return;
      setPrPublishing(true);
    }
    const reqId = ++prRequestIdRef.current;
    setPrError("");
    const trimmedSha = prCommitSha.trim();
    try {
      const response = await runTaskPrReview(taskId, {
        provider: prProvider,
        repo: trimmedRepo,
        pr_number: parsedNum,
        ...(trimmedSha ? { commit_sha: trimmedSha } : {}),
        only_new: prOnlyNew,
        post_commit_status: prPostStatus,
        dry_run: dryRun,
      });
      if (reqId !== prRequestIdRef.current) return;
      if (dryRun) {
        setPrPreview(response);
        setPrPreviewKey(reqKey);
      } else {
        toast.success(
          translate("agent:prReviewPublishedSuccess", { count: response.inline_comments_count }),
        );
        onOpenChange(false);
        setPrPreview(null);
        setPrPreviewKey(null);
      }
    } catch (err) {
      if (reqId !== prRequestIdRef.current) return;
      const msg = await extractErrorDetail(err, translate("agent:prReviewFailed"));
      setPrError(msg);
      toast.error(msg);
    } finally {
      if (reqId === prRequestIdRef.current) {
        setPrLoading(false);
        setPrPublishing(false);
      }
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="sm:max-w-2xl max-h-[85vh] overflow-y-auto bg-card border-border">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <GitPullRequest className="size-4 text-primary" />
            {translate("agent:prReviewModalTitle")}
          </DialogTitle>
          <DialogDescription className="text-xs">
            {translate("agent:prReviewModalDesc")}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-1">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="pr-review-provider" className="text-xs text-muted-foreground">
                {translate("agent:prReviewProviderLabel")}
              </Label>
              <ThemedSelect
                id="pr-review-provider"
                ariaLabel={translate("agent:prReviewProviderLabel")}
                value={prProvider}
                onValueChange={(value) => {
                  setPrProvider(value as WebhookProvider);
                  resetPrPreview();
                }}
                options={[
                  { value: "github", label: "GitHub" },
                  { value: "gitlab", label: "GitLab" },
                ]}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pr-review-number" className="text-xs text-muted-foreground">
                {translate("agent:prReviewNumberLabel")}
              </Label>
              <Input
                id="pr-review-number"
                type="number"
                min={1}
                step={1}
                value={prNumber}
                onChange={(e) => {
                  setPrNumber(e.target.value);
                  resetPrPreview();
                }}
                placeholder="42"
                className="h-9 font-mono text-xs"
              />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="pr-review-repo" className="text-xs text-muted-foreground">
                {translate("agent:prReviewRepoLabel")}
              </Label>
              <Input
                id="pr-review-repo"
                value={prRepo}
                onChange={(e) => {
                  setPrRepo(e.target.value);
                  resetPrPreview();
                }}
                placeholder={translate("agent:prReviewRepoPlaceholder")}
                className="h-9 font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pr-review-sha" className="text-xs text-muted-foreground">
                {translate("agent:prReviewCommitShaLabel")}
              </Label>
              <Input
                id="pr-review-sha"
                value={prCommitSha}
                onChange={(e) => {
                  setPrCommitSha(e.target.value);
                  resetPrPreview();
                }}
                placeholder="HEAD"
                className="h-9 font-mono text-xs"
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-6 text-xs">
            <label className="inline-flex cursor-pointer items-center gap-2 text-foreground">
              <ChoiceIndicator
                id="pr-review-only-new"
                type="checkbox"
                checked={prOnlyNew}
                onChange={(e) => {
                  setPrOnlyNew(e.target.checked);
                  resetPrPreview();
                }}
              />
              <span>{translate("agent:prReviewOnlyNewLabel")}</span>
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2 text-foreground">
              <ChoiceIndicator
                id="pr-review-post-status"
                type="checkbox"
                checked={prPostStatus}
                onChange={(e) => {
                  setPrPostStatus(e.target.checked);
                  resetPrPreview();
                }}
              />
              <span>{translate("agent:prReviewPostStatusLabel")}</span>
            </label>
          </div>
          {prError && (
            <p role="alert" className="border-l-2 border-destructive/70 pl-2.5 text-xs text-destructive">
              {prError}
            </p>
          )}
          {prPreview && (
            <div data-pr-review-preview="" className="space-y-3 border-t border-border/70 pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-mono text-foreground">
                  {translate("agent:prReviewPreviewSummary", {
                    count: prPreview.inline_comments_count,
                    status: prPreview.commit_status,
                  })}
                </span>
                <span className="text-muted-foreground">
                  {prPreview.repo}#{prPreview.pr_number}
                </span>
              </div>
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap border-l-2 border-primary/40 bg-surface-sunken px-3 py-2 font-mono text-[11px] text-foreground">
                {prPreview.summary_markdown}
              </pre>
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-foreground">
                  {translate("agent:prReviewInlineCommentsTitle", { count: inlineComments.length })}
                </h4>
                {inlineComments.length === 0 ? (
                  <p className="text-xs text-muted-foreground">
                    {translate("agent:prReviewNoInlineComments")}
                  </p>
                ) : (
                  <ul className="divide-y divide-border/50 border-y border-border/60">
                    {inlineComments.map((comment, idx) => (
                      <li key={`${comment.path}-${comment.line ?? idx}-${idx}`} className="py-2.5 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                          <span className="text-foreground">
                            {comment.line ? `${comment.path}:${comment.line}` : comment.path}
                          </span>
                          {comment.body.includes("suggestion") && (
                            <span className="text-primary">{translate("agent:prReviewSuggestionTag")}</span>
                          )}
                        </div>
                        <pre className="max-h-40 overflow-auto whitespace-pre-wrap bg-surface-sunken px-2.5 py-2 font-mono text-[11px] text-foreground">
                          {comment.body}
                        </pre>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <p className="text-[11px] text-muted-foreground">
                {translate("agent:prReviewConfirmHint")}
              </p>
            </div>
          )}
        </div>
        <DialogFooter className="gap-2">
          <Button type="button" variant="ghost" size="sm" onClick={() => handleOpenChange(false)}>
            {translate("common:cancel")}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={prLoading || prPublishing}
            onClick={() => void handlePrReview(true)}
            className="gap-1.5"
          >
            {prLoading ? (
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
            ) : (
              <Eye className="size-3.5" />
            )}
            {prLoading ? translate("agent:prReviewPreviewing") : translate("agent:prReviewPreviewBtn")}
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={
              !canTriage ||
              !prPreview?.dry_run ||
              prPreviewKey !== currentPrKey ||
              prLoading ||
              prPublishing
            }
            onClick={() => void handlePrReview(false)}
            className="gap-1.5"
          >
            {prPublishing ? (
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
            ) : (
              <Send className="size-3.5" />
            )}
            {prPublishing
              ? translate("agent:prReviewPublishing")
              : translate("agent:prReviewPublishBtn")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
