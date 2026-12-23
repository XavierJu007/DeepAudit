import { Fragment, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown, ChevronLeft, ChevronRight, ChevronUp, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { uiLocale } from "@/i18n";
import { getAuditLogs, type AuditLogPage, type SecurityAuditLogItem } from "@/shared/api/auditLogs";
import { DEFAULT_CONFIG } from "@/shared/constants";
import { useDebounce } from "@/shared/hooks/useDebounce";

const PAGE_SIZE = 50;

const KNOWN_ACTIONS = [
  "auth.login",
  "auth.register",
  "user.create",
  "user.update",
  "user.toggle_status",
  "user.delete",
  "config.update",
  "project.create",
  "project.delete",
  "project.restore",
  "project.permanent_delete",
  "task.create",
  "task.cancel",
  "agent_task.create",
  "agent_task.cancel",
  "finding.review",
  "retention.run",
] as const;

const DAY_OPTIONS = [1, 7, 30, 90] as const;

function StatusIndicator({ status }: { status: string }) {
  const { t } = useTranslation();
  const isSuccess = status === "success";
  const isFailure = status === "failure";
  const dot = isSuccess
    ? "bg-emerald-500"
    : isFailure
      ? "bg-rose-500"
      : "bg-muted-foreground/50";
  const textColor = isSuccess
    ? "text-emerald-700 dark:text-emerald-400"
    : isFailure
      ? "text-rose-700 dark:text-rose-400"
      : "text-muted-foreground";
  const label = isSuccess
    ? t("auth:auditLogsStatusSuccess")
    : isFailure
      ? t("auth:auditLogsStatusFailure")
      : status;

  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap text-xs font-medium">
      <span aria-hidden="true" className={`size-2 shrink-0 rounded-full ${dot}`} />
      <span className={textColor}>{label}</span>
    </span>
  );
}

function formatDetails(details: SecurityAuditLogItem["details"]): string | null {
  if (!details || Object.keys(details).length === 0) return null;
  try {
    return JSON.stringify(details, null, 2);
  } catch {
    return String(details);
  }
}

export function AuditLogViewer() {
  const { t } = useTranslation();
  const [query, setQuery] = useState("");
  const search = useDebounce(query.trim(), DEFAULT_CONFIG.DEBOUNCE_DELAY);
  const [action, setAction] = useState("all");
  const [status, setStatus] = useState("all");
  const [days, setDays] = useState("all");
  const [page, setPage] = useState(1);
  const [result, setResult] = useState<AuditLogPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [version, setVersion] = useState(0);

  const reload = () => setVersion((v) => v + 1);

  useEffect(() => {
    if (query.trim() !== search) return;
    let active = true;
    setLoading(true);
    setFailed(false);
    void getAuditLogs({
      skip: (page - 1) * PAGE_SIZE,
      limit: PAGE_SIZE,
      action: action === "all" ? undefined : action,
      status: status === "all" ? undefined : status,
      search: search || undefined,
      days: days === "all" ? undefined : Number(days),
    })
      .then((data) => {
        if (!active) return;
        const lastPage = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
        if (page > lastPage) {
          setPage(lastPage);
        } else {
          setResult(data);
        }
      })
      .catch(() => {
        if (active) setFailed(true);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [page, action, status, days, search, query, version]);

  const totalPages = Math.ceil((result?.total ?? 0) / PAGE_SIZE);

  return (
    <section className="min-w-0 space-y-4">
      <p className="text-sm text-muted-foreground">{t("auth:auditLogsDescription")}</p>

      <div className="flex flex-wrap items-center gap-3 border-b border-border/60 pb-4">
        <Input
          type="search"
          className="cyber-input min-w-52 flex-1"
          placeholder={t("auth:auditLogsSearchPlaceholder")}
          aria-label={t("auth:auditLogsSearchPlaceholder")}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(1);
          }}
        />
        <Select
          value={action}
          onValueChange={(value) => {
            setAction(value);
            setPage(1);
          }}
        >
          <SelectTrigger aria-label={t("auth:auditLogAction")} className="cyber-input w-48 max-sm:flex-1">
            <SelectValue />
          </SelectTrigger>
          <SelectContent className="cyber-dialog max-h-72">
            <SelectItem value="all">{t("auth:auditLogsAllActions")}</SelectItem>
            {KNOWN_ACTIONS.map((item) => (
              <SelectItem key={item} value={item} className="font-mono text-xs">
                {item}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          value={status}
          onValueChange={(value) => {
            setStatus(value);
            setPage(1);
          }}
        >
          <SelectTrigger aria-label={t("common:uiStatus")} className="cyber-input w-36 max-sm:flex-1">
            <SelectValue />
          </SelectTrigger>
          <SelectContent className="cyber-dialog">
            <SelectItem value="all">{t("auth:allStatuses")}</SelectItem>
            <SelectItem value="success">{t("auth:auditLogsStatusSuccess")}</SelectItem>
            <SelectItem value="failure">{t("auth:auditLogsStatusFailure")}</SelectItem>
          </SelectContent>
        </Select>
        <Select
          value={days}
          onValueChange={(value) => {
            setDays(value);
            setPage(1);
          }}
        >
          <SelectTrigger aria-label={t("auth:auditLogTime")} className="cyber-input w-36 max-sm:flex-1">
            <SelectValue />
          </SelectTrigger>
          <SelectContent className="cyber-dialog">
            <SelectItem value="all">{t("auth:auditLogsAllTime")}</SelectItem>
            {DAY_OPTIONS.map((d) => (
              <SelectItem key={d} value={String(d)}>
                {t("auth:auditLogsLastDays", { days: d })}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button
          variant="outline"
          size="sm"
          onClick={reload}
          disabled={loading}
          className="cyber-btn-ghost h-10 shrink-0"
        >
          <RefreshCw className={`mr-2 size-3.5 ${loading ? "animate-spin" : ""}`} />
          {t("common:refresh")}
        </Button>
      </div>

      {result && !failed && (
        <div className="flex items-center justify-between text-xs text-muted-foreground tabular-nums">
          <span>{t("auth:auditLogsTotalEvents", { count: result.total })}</span>
        </div>
      )}

      {failed ? (
        <div role="alert" className="flex items-center justify-center gap-3 p-6 text-sm">
          <span>{t("auth:auditLogsLoadFailed")}</span>
          <Button variant="outline" size="sm" onClick={reload}>
            {t("common:retry")}
          </Button>
        </div>
      ) : loading && !result ? (
        <p role="status" className="p-8 text-center text-sm text-muted-foreground">
          {t("common:loading")}
        </p>
      ) : !result?.items.length ? (
        <p role="status" className="p-8 text-center text-sm text-muted-foreground">
          {t("auth:noAuditLogs")}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-border/60 text-xs uppercase tracking-wider text-muted-foreground">
              <tr>
                <th scope="col" className="whitespace-nowrap px-3 py-3 first:pl-0">
                  {t("auth:auditLogTime")}
                </th>
                <th scope="col" className="whitespace-nowrap px-3 py-3">
                  {t("auth:auditLogActor")}
                </th>
                <th scope="col" className="whitespace-nowrap px-3 py-3">
                  {t("auth:auditLogAction")}
                </th>
                <th scope="col" className="whitespace-nowrap px-3 py-3">
                  {t("auth:auditLogResource")}
                </th>
                <th scope="col" className="whitespace-nowrap px-3 py-3">
                  {t("common:uiStatus")}
                </th>
                <th scope="col" className="px-3 py-3">
                  {t("auth:auditLogSummary")}
                </th>
                <th scope="col" className="whitespace-nowrap px-3 py-3 last:pr-0 last:text-right">
                  {t("auth:auditLogDetails")}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {result.items.map((item) => {
                const isExpanded = expandedId === item.id;
                const formattedDetails = formatDetails(item.details);
                return (
                  <Fragment key={item.id}>
                    <tr className="hover:bg-muted/40 motion-safe:transition-colors">
                      <td className="whitespace-nowrap px-3 py-3 first:pl-0 font-mono text-xs text-muted-foreground tabular-nums">
                        {new Date(item.created_at).toLocaleString(uiLocale())}
                      </td>
                      <td className="max-w-48 break-all px-3 py-3 text-xs">
                        {item.actor_email || (
                          <span className="text-muted-foreground">{t("auth:auditLogSystemActor")}</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 font-mono text-xs text-foreground">
                        {item.action}
                      </td>
                      <td className="max-w-40 break-all px-3 py-3 text-xs text-muted-foreground">
                        <span className="font-mono text-foreground">{item.resource_type}</span>
                        {item.resource_id && (
                          <div className="truncate font-mono text-xs text-muted-foreground" title={item.resource_id}>
                            {item.resource_id}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        <StatusIndicator status={item.status} />
                      </td>
                      <td className="min-w-48 max-w-md break-words px-3 py-3 text-xs text-foreground">
                        {item.summary}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 last:pr-0 text-right">
                        <Button
                          variant="ghost"
                          size="sm"
                          aria-expanded={isExpanded}
                          aria-label={isExpanded ? t("auth:hideDetails") : t("common:viewDetails")}
                          className="cyber-btn-ghost h-8 gap-1 px-2 text-xs"
                          onClick={() => setExpandedId(isExpanded ? null : item.id)}
                        >
                          {isExpanded ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
                          <span>{isExpanded ? t("auth:hideDetails") : t("common:viewDetails")}</span>
                        </Button>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-muted/20">
                        <td colSpan={7} className="px-4 py-4">
                          <div className="space-y-3 text-xs">
                            <div className="flex flex-wrap gap-x-6 gap-y-2 text-muted-foreground">
                              <span>
                                <span className="font-semibold text-foreground">{t("auth:auditLogIpAddress")}:</span>{" "}
                                <span className="font-mono">{item.ip_address || "—"}</span>
                              </span>
                              <span>
                                <span className="font-semibold text-foreground">{t("auth:auditLogActorId")}:</span>{" "}
                                <span className="font-mono break-all">{item.actor_id || "—"}</span>
                              </span>
                              <span>
                                <span className="font-semibold text-foreground">{t("auth:auditLogResourceId")}:</span>{" "}
                                <span className="font-mono break-all">{item.resource_id || "—"}</span>
                              </span>
                            </div>
                            {formattedDetails ? (
                              <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all border-l-2 border-primary/40 bg-background/60 p-3 font-mono text-xs text-foreground">
                                {formattedDetails}
                              </pre>
                            ) : (
                              <p className="text-muted-foreground">{t("auth:auditLogNoDetails")}</p>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {totalPages > 1 && (
        <nav aria-label={t("common:uiPagination")} className="flex items-center justify-end gap-3 border-t border-border/60 pt-4 text-sm">
          <Button
            variant="outline"
            size="icon"
            aria-label={t("common:uiPrevious")}
            disabled={page === 1 || loading}
            onClick={() => setPage(page - 1)}
          >
            <ChevronLeft />
          </Button>
          <span className="tabular-nums">{t("projects:pageIndicator", { page, totalPages })}</span>
          <Button
            variant="outline"
            size="icon"
            aria-label={t("common:uiNext")}
            disabled={page === totalPages || loading}
            onClick={() => setPage(page + 1)}
          >
            <ChevronRight />
          </Button>
        </nav>
      )}
    </section>
  );
}
