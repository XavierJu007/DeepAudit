import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import {
  Database,
  FileCode2,
  Gauge,
  Globe,
  KeyRound,
  Layers,
  Lock,
  ScanSearch,
  ShieldCheck,
  ShieldEllipsis,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import type { AuditBlackboardNote } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { locationLabel } from "../../workbench";

export interface ProjectMapSecurityControl {
  name: string;
  category?: string;
  scope?: string;
  file_path?: string | null;
  line?: number | null;
  status?: string;
}

export interface DefenseFallbackItem {
  name?: string;
  category?: string;
  scope?: string;
  file_path?: string;
  line?: number;
}

export type ControlCategoryKey =
  | "auth_session"
  | "password"
  | "captcha"
  | "authz"
  | "crypto"
  | "validation"
  | "database"
  | "web_boundary"
  | "rate_limit"
  | "other"
  | `custom:${string}`;

export interface SecurityControlGroup {
  key: ControlCategoryKey;
  label: string;
  icon: LucideIcon;
  accentClass: string;
  controls: ProjectMapSecurityControl[];
  issueCount: number;
  warningCount: number;
}

export function controlStatusTone(status?: string): {
  dot: string;
  text: string;
  badge: string;
  level: "critical" | "warning" | "ok" | "neutral";
} {
  const norm = (status ?? "").toLowerCase();
  if (norm.includes("bypass") || norm.includes("weak") || norm.includes("missing") || norm.includes("fail")) {
    return {
      dot: "bg-severity-critical",
      text: "text-severity-critical",
      badge: "border-severity-critical/35 bg-severity-critical/10 text-severity-critical",
      level: "critical",
    };
  }
  if (norm.includes("partial") || norm.includes("warn") || norm.includes("review")) {
    return {
      dot: "bg-warning",
      text: "text-warning",
      badge: "border-warning/35 bg-warning/10 text-warning",
      level: "warning",
    };
  }
  if (
    norm.includes("active") ||
    norm.includes("verified") ||
    norm.includes("enforced") ||
    norm.includes("ok") ||
    norm.includes("pass")
  ) {
    return {
      dot: "bg-success",
      text: "text-success",
      badge: "border-success/35 bg-success/10 text-success",
      level: "ok",
    };
  }
  return {
    dot: "bg-muted-foreground/60",
    text: "text-muted-foreground",
    badge: "border-border/70 bg-surface-sunken text-muted-foreground",
    level: "neutral",
  };
}

export function parseFileLineRef(raw: string): SourceLocationTarget | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const match = trimmed.match(/^(.+?):(\d+)(?:-(\d+))?$/);
  if (match) {
    const filePath = match[1].trim();
    const lineStart = Number.parseInt(match[2], 10);
    const lineEnd = match[3] ? Number.parseInt(match[3], 10) : lineStart;
    if (filePath && Number.isFinite(lineStart) && lineStart > 0) {
      return {
        filePath,
        lineStart,
        lineEnd: Number.isFinite(lineEnd) && lineEnd >= lineStart ? lineEnd : lineStart,
      };
    }
  }
  if (trimmed.includes("/") && !/\s/.test(trimmed)) {
    return { filePath: trimmed };
  }
  return null;
}

export function SourceRefLink({
  label,
  target,
  onOpenSource,
  className,
}: {
  label: string;
  target: SourceLocationTarget | null;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  className?: string;
}) {
  const { t: translate, i18n } = useTranslation();
  const isZh = (i18n.resolvedLanguage || i18n.language || "").toLowerCase().startsWith("zh");
  if (!label) return null;
  if (!onOpenSource || !target) {
    return <span className={cn("break-all font-mono text-[11px] text-muted-foreground", className)}>{label}</span>;
  }
  return (
    <button
      type="button"
      onClick={() => onOpenSource(target)}
      title={translate("agent:sourceDrawerOpenFile", {
        location: label,
        defaultValue: isZh ? "查看源码 {{location}}" : "Open source {{location}}",
      })}
      className={cn(
        "break-all text-left font-mono text-[11px] text-primary/90 underline-offset-2 transition-colors hover:text-primary hover:underline",
        className,
      )}
    >
      {label}
    </button>
  );
}

export function EvidenceRefList({
  refs,
  onOpenSource,
}: {
  refs: string[];
  onOpenSource?: (loc: SourceLocationTarget) => void;
}) {
  if (refs.length === 0) return null;
  if (!onOpenSource) {
    return <span className="break-all font-mono text-[11px] text-muted-foreground">{refs.join(" · ")}</span>;
  }
  return (
    <span className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5 font-mono text-[11px]">
      {refs.map((ref, idx) => (
        <span key={`${ref}-${idx}`} className="inline-flex items-baseline gap-1.5">
          {idx > 0 && (
            <span aria-hidden="true" className="text-muted-foreground/60">
              ·
            </span>
          )}
          <SourceRefLink label={ref} target={parseFileLineRef(ref)} onOpenSource={onOpenSource} />
        </span>
      ))}
    </span>
  );
}

export function deriveSecurityControls(
  rawControls: unknown,
  notes: AuditBlackboardNote[] | null,
  reconDefenses?: DefenseFallbackItem[],
): ProjectMapSecurityControl[] {
  if (Array.isArray(rawControls) && rawControls.length > 0) {
    return rawControls.filter(
      (item): item is ProjectMapSecurityControl =>
        Boolean(item) && typeof item === "object" && typeof (item as { name?: unknown }).name === "string" &&
        (item as { name: string }).name.trim().length > 0,
    );
  }
  const derived: ProjectMapSecurityControl[] = [];
  const seen = new Set<string>();
  for (const note of notes ?? []) {
    if (note.note_type !== "defense_primitive") continue;
    const p = note.payload ?? {};
    const name = String(p.name ?? note.note_key ?? "").trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    derived.push({
      name,
      category: typeof p.category === "string" ? p.category : undefined,
      scope: typeof p.scope === "string" ? p.scope : undefined,
      file_path: typeof p.file_path === "string" ? p.file_path : null,
      line: typeof p.line === "number" ? p.line : typeof p.line_start === "number" ? p.line_start : null,
      status: typeof p.status === "string" ? p.status : undefined,
    });
  }
  for (const def of reconDefenses ?? []) {
    const name = (def.name ?? "").trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    derived.push({
      name,
      category: def.category,
      scope: def.scope,
      file_path: def.file_path ?? null,
      line: typeof def.line === "number" ? def.line : null,
    });
  }
  return derived;
}

interface BuiltinCategorySpec {
  key: Exclude<ControlCategoryKey, `custom:${string}`>;
  i18nKey: string;
  zh: string;
  en: string;
  icon: LucideIcon;
  accentClass: string;
  pattern?: RegExp;
}

const BUILTIN_CATEGORIES: BuiltinCategorySpec[] = [
  { key: "captcha", i18nKey: "agent:stageArchitectControlCatCaptcha", zh: "验证码", en: "Captcha", icon: ScanSearch, accentClass: "text-brand-secondary", pattern: /(?:^|[\s_./:-])(captcha|kaptcha|recaptcha|turnstile|hcaptcha|geetest|verify_?code|otp|totp|mfa)(?:$|[\s_./:-])|验证码|图形验证|人机验证/i },
  { key: "password", i18nKey: "agent:stageArchitectControlCatPassword", zh: "口令校验", en: "Password Verification", icon: KeyRound, accentClass: "text-warning", pattern: /(?:^|[\s_./:-])(password|passwd|pwd|bcrypt|argon2|pbkdf2|scrypt|credential|hash)(?:$|[\s_./:-])|口令|密码/i },
  { key: "crypto", i18nKey: "agent:stageArchitectControlCatCrypto", zh: "加密与密钥", en: "Crypto & Keys", icon: Lock, accentClass: "text-primary", pattern: /(?:^|[\s_./:-])(crypto|cryptography|cipher|encrypt|encryption|decrypt|hmac|aes|rsa|tls|ssl|key|keys|secret|secrets|signing|signature)(?:$|[\s_./:-])|加密|密钥|解密/i },
  { key: "authz", i18nKey: "agent:stageArchitectControlCatAuthz", zh: "权限与过滤", en: "Authorization & Filtering", icon: ShieldCheck, accentClass: "text-success", pattern: /(?:^|[\s_./:-])(authz|authorization|rbac|acl|perm|permission|permissions|role|roles|explicit_authz|router_inherited|filter|interceptor|guard|access_?control)(?:$|[\s_./:-])|权限|越权|过滤|鉴权|授权/i },
  { key: "auth_session", i18nKey: "agent:stageArchitectControlCatAuthSession", zh: "登录与会话", en: "Auth & Session", icon: KeyRound, accentClass: "text-primary", pattern: /(?:^|[\s_./:-])(auth|authn|authentication|login|signin|session|jwt|token|cookie|oauth|oidc|sso|authenticated_only|principal)(?:$|[\s_./:-])|登录|会话|认证|身份/i },
  { key: "validation", i18nKey: "agent:stageArchitectControlCatValidation", zh: "输入校验与净化", en: "Validation & Sanitization", icon: ShieldEllipsis, accentClass: "text-brand-secondary", pattern: /(?:^|[\s_./:-])(validation|validate|validator|sanitization|sanitize|sanitizer|escape|template_escape|xss|encoding)(?:$|[\s_./:-])|校验|净化|转义/i },
  { key: "database", i18nKey: "agent:stageArchitectControlCatDatabase", zh: "参数化与数据访问", en: "Parameterized DB & ORM", icon: Database, accentClass: "text-success", pattern: /(?:^|[\s_./:-])(orm|db|database|sql|sqli|parameterized|parameterized_db|prepared|prepared_?statement|mybatis)(?:$|[\s_./:-])|参数化|数据库/i },
  { key: "web_boundary", i18nKey: "agent:stageArchitectControlCatWebBoundary", zh: "CSRF / CORS 与响应头", en: "CSRF, CORS & Headers", icon: Globe, accentClass: "text-primary", pattern: /(?:^|[\s_./:-])(csrf|cors|csrf_cors|xsrf|csp|helmet|headers?|same_?site)(?:$|[\s_./:-])|跨域|响应头/i },
  { key: "rate_limit", i18nKey: "agent:stageArchitectControlCatRateLimit", zh: "限流与防刷", en: "Rate Limiting", icon: Gauge, accentClass: "text-warning", pattern: /(?:^|[\s_./:-])(rate_?limit|throttle|limiter|quota|brute_?force)(?:$|[\s_./:-])|限流|防刷|频控/i },
  { key: "other", i18nKey: "agent:stageArchitectControlCatOther", zh: "其他防御机制", en: "Other Controls", icon: Layers, accentClass: "text-muted-foreground" },
];

const DISPLAY_ORDER: string[] = [
  "auth_session", "password", "captcha", "authz", "crypto",
  "validation", "database", "web_boundary", "rate_limit",
];

function matchBuiltin(text: string): BuiltinCategorySpec | null {
  const normalized = text.replace(/([a-z0-9])([A-Z])/g, "$1 $2");
  for (const spec of BUILTIN_CATEGORIES) {
    if (spec.pattern?.test(normalized)) return spec;
  }
  return null;
}

export function classifyControlCategory(ctrl: ProjectMapSecurityControl): {
  key: ControlCategoryKey;
  spec: BuiltinCategorySpec | null;
  customLabel: string | null;
} {
  const rawCat = (ctrl.category ?? "").trim();
  const isGeneric = !rawCat || rawCat.toLowerCase() === "other";

  if (!isGeneric) {
    const matched = matchBuiltin(rawCat);
    if (matched) return { key: matched.key, spec: matched, customLabel: null };
    return {
      key: `custom:${rawCat.toLowerCase()}`,
      spec: null,
      customLabel: rawCat,
    };
  }

  const inferred = matchBuiltin(ctrl.name);
  if (inferred) return { key: inferred.key, spec: inferred, customLabel: null };
  const otherSpec = BUILTIN_CATEGORIES[BUILTIN_CATEGORIES.length - 1];
  return { key: "other", spec: otherSpec, customLabel: null };
}

export interface SecurityControlsSectionProps {
  controls: ProjectMapSecurityControl[];
  onOpenSource?: (loc: SourceLocationTarget) => void;
}

export function SecurityControlsSection({ controls, onOpenSource }: SecurityControlsSectionProps) {
  const { t: translate, i18n } = useTranslation();
  const isZh = (i18n.resolvedLanguage || i18n.language || "").toLowerCase().startsWith("zh");

  const groups = useMemo<SecurityControlGroup[]>(() => {
    const map = new Map<ControlCategoryKey, SecurityControlGroup>();
    for (const ctrl of controls) {
      const { key, spec, customLabel } = classifyControlCategory(ctrl);
      let group = map.get(key);
      if (!group) {
        const label = spec
          ? translate(spec.i18nKey, { defaultValue: isZh ? spec.zh : spec.en })
          : customLabel ?? translate("agent:stageArchitectControlCatOther", { defaultValue: isZh ? "其他防御机制" : "Other Controls" });
        group = {
          key,
          label,
          icon: spec?.icon ?? Layers,
          accentClass: spec?.accentClass ?? "text-muted-foreground",
          controls: [],
          issueCount: 0,
          warningCount: 0,
        };
        map.set(key, group);
      }
      const tone = controlStatusTone(ctrl.status);
      if (tone.level === "critical") group.issueCount += 1;
      else if (tone.level === "warning") group.warningCount += 1;
      group.controls.push(ctrl);
    }

    return [...map.values()].sort((a, b) => {
      const rank = (key: ControlCategoryKey) => {
        const idx = DISPLAY_ORDER.indexOf(key);
        if (idx !== -1) return idx;
        return key === "other" ? 1000 : 500;
      };
      const ra = rank(a.key);
      const rb = rank(b.key);
      if (ra !== rb) return ra - rb;
      return a.label.localeCompare(b.label);
    });
  }, [controls, translate, isZh]);

  if (controls.length === 0) return null;

  return (
    <div className="space-y-3" data-testid="security-controls-section">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
          <ShieldCheck className="size-3.5 text-success" aria-hidden="true" />
          <span>
            {translate("agent:stageArchitectControls", {
              defaultValue: isZh ? "防御原语逐项核查" : "Security controls audit",
            })}
          </span>
          <span className="font-mono tabular-nums">({controls.length})</span>
        </h4>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
          {translate("agent:stageArchitectControlsGroupedSummary", {
            groups: groups.length,
            controls: controls.length,
            defaultValue: isZh
              ? "{{groups}} 类机制 · {{controls}} 项控制"
              : "{{groups}} categories · {{controls}} controls",
          })}
        </span>
      </div>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {groups.map((group) => {
          const Icon = group.icon;
          return (
            <article
              key={group.key}
              data-control-category={group.key}
              className="flex min-w-0 flex-col overflow-hidden rounded-lg border border-border/70 bg-card/85 shadow-sm transition-colors hover:border-border-strong"
            >
              <header className="flex items-center justify-between gap-2 border-b border-border/60 bg-surface-raised/60 px-3.5 py-2.5">
                <div className="flex min-w-0 items-center gap-2">
                  <Icon className={cn("size-3.5 shrink-0", group.accentClass)} aria-hidden="true" />
                  <h5 className="truncate text-xs font-semibold text-foreground">{group.label}</h5>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {group.issueCount > 0 && (
                    <span
                      className="inline-flex items-center gap-1 rounded-sm border border-severity-critical/35 bg-severity-critical/10 px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums text-severity-critical"
                      title={translate("agent:stageArchitectControlIssuesTitle", {
                        count: group.issueCount,
                        defaultValue: isZh ? "{{count}} 项存在风险或缺失" : "{{count}} weak/missing",
                      })}
                    >
                      <span aria-hidden="true" className="size-1.5 rounded-full bg-severity-critical" />
                      {group.issueCount}
                    </span>
                  )}
                  {group.warningCount > 0 && (
                    <span
                      className="inline-flex items-center gap-1 rounded-sm border border-warning/35 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums text-warning"
                      title={translate("agent:stageArchitectControlWarningsTitle", {
                        count: group.warningCount,
                        defaultValue: isZh ? "{{count}} 项需复核或部分生效" : "{{count}} partial/review",
                      })}
                    >
                      <span aria-hidden="true" className="size-1.5 rounded-full bg-warning" />
                      {group.warningCount}
                    </span>
                  )}
                  <span
                    data-testid="control-category-count"
                    aria-label={translate("agent:stageArchitectControlCount", {
                      count: group.controls.length,
                      defaultValue: isZh ? "{{count}} 项" : "{{count}} item(s)",
                    })}
                    className="rounded-sm border border-border/70 bg-surface-sunken px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums text-muted-foreground"
                  >
                    {group.controls.length}
                  </span>
                </div>
              </header>

              <ul className="divide-y divide-border/40 text-xs">
                {group.controls.map((ctrl, idx) => {
                  const filePath = ctrl.file_path?.trim() || null;
                  const lineNo = typeof ctrl.line === "number" && Number.isFinite(ctrl.line) && ctrl.line > 0 ? ctrl.line : null;
                  const loc = locationLabel(filePath, lineNo);
                  const tone = controlStatusTone(ctrl.status);
                  const rawCat = ctrl.category?.trim();
                  const showRawCat = Boolean(
                    rawCat &&
                      rawCat.toLowerCase() !== "other" &&
                      rawCat.toLowerCase() !== group.label.toLowerCase(),
                  );
                  const targetLine = lineNo ?? 1;

                  return (
                    <li key={`${ctrl.name}-${loc || "noloc"}-${idx}`} className="space-y-1.5 px-3.5 py-2.5">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
                          <span className="break-words font-medium text-foreground">{ctrl.name}</span>
                          {showRawCat && (
                            <span className="rounded-sm border border-border/60 bg-surface-sunken/80 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                              {rawCat}
                            </span>
                          )}
                        </div>
                        {ctrl.status && (
                          <span
                            className={cn(
                              "inline-flex shrink-0 items-center gap-1 rounded-sm border px-1.5 py-0.5 text-[10px] font-medium",
                              tone.badge,
                            )}
                          >
                            <span aria-hidden="true" className={cn("size-1.5 rounded-full", tone.dot)} />
                            {ctrl.status}
                          </span>
                        )}
                      </div>

                      {ctrl.scope && (
                        <div className="flex items-baseline gap-1.5 text-[11px] leading-relaxed text-muted-foreground">
                          <span className="shrink-0 text-[10px] font-medium uppercase tracking-wide text-muted-foreground/75">
                            {translate("agent:stageArchitectControlScope", {
                              defaultValue: isZh ? "作用域" : "Scope",
                            })}
                          </span>
                          <span className="min-w-0 break-words">{ctrl.scope}</span>
                        </div>
                      )}

                      <div className="flex items-center pt-0.5">
                        {filePath && onOpenSource ? (
                          <button
                            type="button"
                            onClick={() =>
                              onOpenSource({
                                filePath,
                                lineStart: targetLine,
                                lineEnd: targetLine,
                              })
                            }
                            title={translate("agent:sourceDrawerOpenFile", {
                              location: loc,
                              defaultValue: isZh ? "查看源码 {{location}}" : "Open source {{location}}",
                            })}
                            className="inline-flex max-w-full items-center gap-1.5 rounded-sm border border-border/60 bg-surface-sunken/70 px-2 py-0.5 text-left font-mono text-[11px] text-primary transition-colors hover:border-primary/50 hover:bg-surface-hover focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                          >
                            <FileCode2 className="size-3 shrink-0 opacity-80" aria-hidden="true" />
                            <span className="break-all">{loc}</span>
                          </button>
                        ) : (
                          <span className="inline-flex max-w-full items-center gap-1.5 font-mono text-[11px] text-muted-foreground">
                            <FileCode2 className="size-3 shrink-0 opacity-60" aria-hidden="true" />
                            <span className="break-all">
                              {loc ||
                                translate("agent:stageArchitectControlNoLocation", {
                                  defaultValue: isZh ? "无源码定位" : "No source location",
                                })}
                            </span>
                          </span>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            </article>
          );
        })}
      </div>
    </div>
  );
}
