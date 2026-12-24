import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowRight, ChevronDown, ChevronRight, History, Loader2, Send } from "lucide-react";
import { uiLocale } from "@/i18n";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  MEMORY_DAYS_OPTIONS,
  REMEMBER_FP_STATUSES,
  type ReviewSubmitOptions,
} from "@/shared/api/researchWorkbench";
import type { FindingReview } from "@/shared/types";

export interface FindingReviewTimelineProps {
  currentStatus: string;
  statusOptions: readonly string[];
  onSubmitReview: (
    toStatus: string,
    note?: string,
    options?: ReviewSubmitOptions,
  ) => Promise<void> | void;
  loadReviews: () => Promise<FindingReview[]>;
  statusLabel?: (status: string) => string;
  namespace?: "audit" | "agent";
  disabled?: boolean;
}

export function FindingReviewTimeline({
  currentStatus,
  statusOptions,
  onSubmitReview,
  loadReviews,
  statusLabel,
  namespace = "audit",
  disabled = false,
}: FindingReviewTimelineProps) {
  const { t } = useTranslation();
  const [selectedStatus, setSelectedStatus] = useState(currentStatus);
  const [note, setNote] = useState("");
  const [rememberFp, setRememberFp] = useState(false);
  const [memoryDays, setMemoryDays] = useState<number>(90);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");

  const [historyOpen, setHistoryOpen] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [reviews, setReviews] = useState<FindingReview[] | null>(null);

  const showRememberFp = REMEMBER_FP_STATUSES.has(selectedStatus);

  useEffect(() => {
    setSelectedStatus(currentStatus);
  }, [currentStatus]);

  useEffect(() => {
    if (!REMEMBER_FP_STATUSES.has(selectedStatus)) {
      setRememberFp(false);
    }
  }, [selectedStatus]);

  const formatStatus = (status: string | null | undefined) => {
    if (!status) return "—";
    return statusLabel ? statusLabel(status) : status;
  };

  async function fetchHistory() {
    setLoadingHistory(true);
    setHistoryError("");
    try {
      const data = await loadReviews();
      setReviews(Array.isArray(data) ? data : []);
    } catch (err) {
      setHistoryError(err instanceof Error ? err.message : t("common:requestFailed", { defaultValue: "Failed to load" }));
    } finally {
      setLoadingHistory(false);
    }
  }

  async function handleToggleHistory() {
    const next = !historyOpen;
    setHistoryOpen(next);
    if (next) {
      await fetchHistory();
    }
  }

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    if (disabled || submitting) return;
    const trimmedNote = note.trim();
    const shouldRemember = showRememberFp && rememberFp;
    if (selectedStatus === currentStatus && !trimmedNote && !shouldRemember) return;
    setSubmitting(true);
    setSubmitError("");
    try {
      if (shouldRemember) {
        await onSubmitReview(selectedStatus, trimmedNote || undefined, {
          rememberFp: true,
          memoryDays,
        });
      } else {
        await onSubmitReview(selectedStatus, trimmedNote || undefined);
      }
      setNote("");
      setRememberFp(false);
      if (historyOpen) {
        await fetchHistory();
      } else {
        setReviews(null);
      }
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : t("common:couldNotUpdateStatus", { defaultValue: "Could not update status" }));
    } finally {
      setSubmitting(false);
    }
  }

  const options = statusOptions.includes(currentStatus) ? statusOptions : [currentStatus, ...statusOptions];
  const canSubmit = !disabled && !submitting && (selectedStatus !== currentStatus || Boolean(note.trim()) || (showRememberFp && rememberFp));

  return (
    <div className="space-y-2 border-t border-border/60 pt-3">
      {!disabled && (
        <form onSubmit={e => void handleSubmit(e)} className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label={t("audit:reviewStatus", { defaultValue: "Review status" })}
              value={selectedStatus}
              onChange={e => setSelectedStatus(e.target.value)}
              className="h-8 rounded-md border border-input bg-background px-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              {options.map(option => (
                <option key={option} value={option}>
                  {formatStatus(option)}
                </option>
              ))}
            </select>
            <Input
              type="text"
              value={note}
              onChange={e => setNote(e.target.value)}
              placeholder={t("audit:reviewNotePlaceholder", { defaultValue: "Add a review note (optional)..." })}
              className="h-8 min-w-[10rem] flex-1 bg-background text-xs"
              maxLength={2000}
            />
            <Button type="submit" size="sm" className="h-8 gap-1 px-3 text-xs" disabled={!canSubmit}>
              {submitting ? <Loader2 className="size-3 animate-spin" /> : <Send className="size-3" />}
              {t("audit:submitReview", { defaultValue: "Submit Review" })}
            </Button>
          </div>
          {showRememberFp && (
            <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-foreground/90">
                <input
                  type="checkbox"
                  checked={rememberFp}
                  onChange={e => setRememberFp(e.target.checked)}
                  className="size-3.5 rounded border-input accent-primary"
                />
                <span>{t("audit:rememberForProject", { defaultValue: "Remember for project" })}</span>
              </label>
              <select
                aria-label={t("audit:memoryDuration", { defaultValue: "Memory duration" })}
                value={memoryDays}
                disabled={!rememberFp}
                onChange={e => setMemoryDays(Number(e.target.value))}
                className="h-7 rounded border border-input bg-background px-2 text-xs text-foreground disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
              >
                {MEMORY_DAYS_OPTIONS.map(days => (
                  <option key={days} value={days}>
                    {t(`audit:memoryDays${days}`, { defaultValue: `${days} days` })}
                  </option>
                ))}
              </select>
            </div>
          )}
        </form>
      )}
      {submitError && (
        <p role="alert" className="text-xs text-destructive">
          {submitError}
        </p>
      )}
      <div>
        <button
          type="button"
          aria-expanded={historyOpen}
          onClick={() => void handleToggleHistory()}
          className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
        >
          {historyOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
          <History className="size-3.5" />
          <span>{t(`${namespace}:reviewHistory`, { defaultValue: "Review History" })}</span>
          {reviews !== null && <span className="font-mono tabular-nums">({reviews.length})</span>}
        </button>
        {historyOpen && (
          <div className="mt-2 space-y-2 border-t border-border pt-2">
            {loadingHistory && (
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <Loader2 className="size-3 animate-spin" />
                <span>{t("common:loading", { defaultValue: "Loading..." })}</span>
              </div>
            )}
            {historyError && (
              <p role="alert" className="text-xs text-destructive">
                {historyError}
              </p>
            )}
            {!loadingHistory && !historyError && reviews !== null && reviews.length === 0 && (
              <p className="text-xs text-muted-foreground">
                {t("audit:noReviewHistory", { defaultValue: "No review history yet" })}
              </p>
            )}
            {!loadingHistory && !historyError && reviews && reviews.length > 0 && (
              <ol className="space-y-2">
                {reviews.map(review => (
                  <li key={review.id} className="rounded-md border border-border bg-card px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="inline-flex items-center gap-1 font-mono font-medium text-foreground">
                        <span>{formatStatus(review.from_status)}</span>
                        <ArrowRight className="size-3 text-muted-foreground" />
                        <span className="text-primary">{formatStatus(review.to_status)}</span>
                      </span>
                      <span className="text-muted-foreground">{review.reviewer_name || review.reviewer_id || "—"}</span>
                      <span className="ml-auto font-mono text-[11px] text-muted-foreground tabular-nums">
                        {new Date(review.created_at).toLocaleString(uiLocale())}
                      </span>
                    </div>
                    {review.note && (
                      <p className="mt-1 whitespace-pre-wrap text-foreground/90">{review.note}</p>
                    )}
                  </li>
                ))}
              </ol>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
