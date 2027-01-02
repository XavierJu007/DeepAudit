/**
 * ShadowLens Register Page
 * Two-column theme theater with interactive stage and optical registration card
 */

import { ArrowUpRight, AtSign, Lock, Mail, Scale, User } from "lucide-react";
import { useTheme } from "next-themes";
import { type FormEvent, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import {
  ShadowLensLogo,
  ShadowLensWordmark,
} from "@/assets/brand/ShadowLensLogo";
import { LegalNoticeDialog } from "@/components/legal/LegalNoticeDialog";
import { AuthThemeStage } from "@/components/theme/AuthThemeStage";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { LanguageToggle } from "@/components/ui/language-toggle";
import { SfxToggle } from "@/components/ui/sfx-toggle";
import { ThemeToggleCompact } from "@/components/ui/theme-toggle";
import { apiClient } from "@/shared/api/serverClient";
import { USERNAME_PATTERN } from "@/shared/api/users";
import { useBranding } from "@/shared/config/branding";
import {
  DEFAULT_THEME,
  normalizeTheme,
  type ThemeName,
} from "@/shared/config/themes";
import { cn } from "@/shared/utils/utils";
import { version } from "../../package.json";

function CardRegistrationMarks() {
  return (
    <>
      <span aria-hidden="true" className="pointer-events-none absolute -left-[5px] -top-[5px] z-[3] h-[9px] w-[9px]">
        <span className="absolute left-0 top-[4px] h-px w-[9px] bg-border-strong/75" />
        <span className="absolute left-[4px] top-0 h-[9px] w-px bg-border-strong/75" />
      </span>
      <span aria-hidden="true" className="pointer-events-none absolute -right-[5px] -top-[5px] z-[3] h-[9px] w-[9px]">
        <span className="absolute left-0 top-[4px] h-px w-[9px] bg-border-strong/75" />
        <span className="absolute left-[4px] top-0 h-[9px] w-px bg-border-strong/75" />
      </span>
      <span aria-hidden="true" className="pointer-events-none absolute -bottom-[5px] -left-[5px] z-[3] h-[9px] w-[9px]">
        <span className="absolute left-0 top-[4px] h-px w-[9px] bg-border-strong/75" />
        <span className="absolute left-[4px] top-0 h-[9px] w-px bg-border-strong/75" />
      </span>
      <span aria-hidden="true" className="pointer-events-none absolute -bottom-[5px] -right-[5px] z-[3] h-[9px] w-[9px]">
        <span className="absolute left-0 top-[4px] h-px w-[9px] bg-border-strong/75" />
        <span className="absolute left-[4px] top-0 h-[9px] w-px bg-border-strong/75" />
      </span>
    </>
  );
}

export default function Register() {
  const { t: translate } = useTranslation();
  const { theme } = useTheme();
  const branding = useBranding();
  const [mounted, setMounted] = useState(false);
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [loading, setLoading] = useState(false);
  const [legalOpen, setLegalOpen] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    setMounted(true);
  }, []);

  const activeTheme: ThemeName = mounted ? normalizeTheme(theme) : DEFAULT_THEME;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedUsername = username.trim();
    if (trimmedUsername && !USERNAME_PATTERN.test(trimmedUsername)) {
      toast.error(translate("auth:invalidUsername"));
      return;
    }
    setLoading(true);
    try {
      await apiClient.post("/auth/register", {
        email,
        password,
        full_name: fullName,
        ...(trimmedUsername ? { username: trimmedUsername } : {}),
      });
      toast.success(translate("auth:accountCreatedSignInToContinue"));
      navigate("/login");
    } catch (error: unknown) {
      const detail =
        typeof error === "object" && error !== null && "response" in error
          ? (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail
          : undefined;
      if (Array.isArray(detail)) {
        const messages = detail
          .map((err: unknown) => {
            if (typeof err === "object" && err !== null) {
              const record = err as { msg?: unknown; message?: unknown };
              if (record.msg) return String(record.msg);
              if (record.message) return String(record.message);
            }
            return JSON.stringify(err);
          })
          .join("; ");
        toast.error(messages || translate("auth:registrationFailed"));
      } else if (detail && typeof detail === "object") {
        const record = detail as { msg?: unknown; message?: unknown };
        toast.error(
          record.msg
            ? String(record.msg)
            : record.message
              ? String(record.message)
              : JSON.stringify(detail)
        );
      } else {
        toast.error(
          (typeof detail === "string" && detail) || translate("auth:registrationFailed")
        );
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen brand-backdrop flex flex-col justify-between px-4 py-5 relative overflow-hidden">
      {/* Top Controls */}
      <header className="relative z-10 flex w-full items-center justify-end gap-1.5">
        <SfxToggle compact />
        <ThemeToggleCompact />
        <LanguageToggle compact />
      </header>

      {/* Two-Column Theme Theater */}
      <main className="relative z-10 mx-auto my-auto w-full max-w-[1080px] py-4 lg:py-6">
        <div className="grid grid-cols-1 items-center gap-6 lg:grid-cols-[1.18fr_0.82fr] lg:gap-10">
          <div className="w-full min-w-0">
            <AuthThemeStage theme={activeTheme} />
          </div>

          <div className="w-full max-w-[420px] mx-auto">
            <div className="mb-6 flex flex-col items-center text-center">
              <ShadowLensLogo variant="standard" size={40} className="mb-3" />
              <ShadowLensWordmark className="text-2xl items-center" />
              <p className="mt-2 text-sm text-muted-foreground">
                {translate("common:uiCreateNewAccount")}
              </p>
            </div>

            <div
              className={cn(
                "sl-panel relative p-6 sm:p-7",
                activeTheme === "tactical" &&
                  "overflow-hidden border-border-strong/65 bg-card/95 shadow-[inset_0_1px_0_rgb(255_255_255_/_0.07),0_24px_56px_rgb(0_0_0_/_0.58)]",
                activeTheme === "daylight" &&
                  "rounded-[4px] border-border-strong/60 bg-card shadow-[0_1px_2px_rgb(20_20_19_/_0.04),0_20px_48px_rgb(20_20_19_/_0.06)]",
              )}
              data-sl-track
            >
              <span className="sl-hover-fx" aria-hidden="true" />
              {activeTheme === "tactical" && (
                <>
                  <span
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-x-0 top-0 z-[2] h-px"
                    style={{
                      background:
                        "linear-gradient(90deg, transparent, hsl(var(--primary) / 0.65), rgb(226 232 240 / 0.35), transparent)",
                    }}
                  />
                  <div className="relative z-[2] mb-5 border-b border-border/80 pb-3.5">
                    <h2 className="text-[15px] font-semibold tracking-[-0.015em] text-foreground">
                      Create workspace account
                    </h2>
                  </div>
                </>
              )}
              {activeTheme === "daylight" && (
                <>
                  <CardRegistrationMarks />
                  <div className="relative z-[2] mb-5 border-b border-border/80 pb-3.5">
                    <h2 className="font-display text-[22px] font-normal leading-tight tracking-[-0.02em] text-foreground">
                      Create account
                    </h2>
                  </div>
                </>
              )}
              <form onSubmit={handleSubmit} className="relative z-[2] flex flex-col gap-4">
                <div className="space-y-1.5">
                  <Label
                    htmlFor="fullName"
                    className="font-sans text-xs font-medium text-muted-foreground"
                  >
                    {translate("auth:name")}
                  </Label>
                  <div className="relative">
                    <Input
                      id="fullName"
                      autoComplete="name"
                      placeholder={translate("auth:yourName")}
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      required
                      className="h-10 pl-10 font-sans text-sm bg-surface-sunken border-border text-foreground placeholder:text-muted-foreground"
                    />
                    <User className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label
                    htmlFor="username"
                    className="font-sans text-xs font-medium text-muted-foreground"
                  >
                    {translate("auth:usernameOptional")}
                  </Label>
                  <div className="relative">
                    <Input
                      id="username"
                      type="text"
                      autoComplete="username"
                      placeholder={translate("auth:usernamePlaceholder")}
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      pattern="[A-Za-z0-9_.-]{3,32}"
                      className="h-10 pl-10 font-sans text-sm bg-surface-sunken border-border text-foreground placeholder:text-muted-foreground"
                    />
                    <AtSign className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {translate("auth:usernameRules")}
                  </p>
                </div>

                <div className="space-y-1.5">
                  <Label
                    htmlFor="email"
                    className="font-sans text-xs font-medium text-muted-foreground"
                  >
                    {translate("auth:emailAddress")}
                  </Label>
                  <div className="relative">
                    <Input
                      id="email"
                      type="email"
                      autoComplete="email"
                      placeholder="your@email.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                      className="h-10 pl-10 font-sans text-sm bg-surface-sunken border-border text-foreground placeholder:text-muted-foreground"
                    />
                    <Mail className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label
                    htmlFor="password"
                    className="font-sans text-xs font-medium text-muted-foreground"
                  >
                    {translate("auth:password")}
                  </Label>
                  <div className="relative">
                    <Input
                      id="password"
                      type="password"
                      autoComplete="new-password"
                      placeholder="••••••••"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                      className="h-10 pl-10 font-sans text-sm bg-surface-sunken border-border text-foreground placeholder:text-muted-foreground"
                    />
                    <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                  </div>
                </div>

                <Button
                  type="submit"
                  className="mt-1 h-10 w-full bg-primary font-sans text-sm font-semibold text-primary-foreground shadow-primary transition-colors hover:bg-primary/90"
                  disabled={loading}
                >
                  {loading ? (
                    <span className="inline-flex items-center gap-2">
                      <span className="h-4 w-4 animate-spin rounded-full border-2 border-primary-foreground/30 border-t-primary-foreground" />
                      {translate("auth:registering")}
                    </span>
                  ) : (
                    translate("auth:register")
                  )}
                </Button>
              </form>

              <div className="relative z-[2] mt-5 border-t border-border pt-4 text-center">
                <p className="text-sm text-muted-foreground">
                  {translate("auth:alreadyHaveAnAccount")}{" "}
                  <button
                    type="button"
                    className="font-medium text-primary hover:underline focus-ring rounded-sm"
                    onClick={() => navigate("/login")}
                  >
                    {translate("auth:existingAccountSignIn")}
                  </button>
                </p>
              </div>
            </div>
          </div>
        </div>
      </main>

      {/* Bottom AGPL-3.0 & Source Footer */}
      <footer className="relative z-10 flex flex-wrap items-center justify-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
        <button
          type="button"
          onClick={() => setLegalOpen(true)}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 transition-colors hover:bg-surface-hover hover:text-foreground"
        >
          <Scale className="h-3.5 w-3.5" />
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
              className="inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 transition-colors hover:bg-surface-hover hover:text-foreground"
            >
              <span>
                {translate("common:legalSourceCode", {
                  defaultValue: "Source",
                })}
              </span>
              <ArrowUpRight className="h-3 w-3" />
            </a>
          </>
        ) : null}
        <span aria-hidden="true">·</span>
        <span className="font-mono tabular-nums">
          {translate("common:uiVersion")} {version}
        </span>
      </footer>

      <LegalNoticeDialog open={legalOpen} onOpenChange={setLegalOpen} />
    </div>
  );
}
