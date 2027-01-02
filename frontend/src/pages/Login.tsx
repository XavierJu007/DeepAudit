/**
 * ShadowLens Login Page
 * Two-column theme theater with interactive stage and optical authentication card
 */

import { ArrowUpRight, Lock, Scale, User } from "lucide-react";
import { useTheme } from "next-themes";
import { type FormEvent, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { useLocation, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import {
  ShadowLensLogo,
  ShadowLensWordmark,
} from "@/assets/brand/ShadowLensLogo";
import { LegalNoticeDialog } from "@/components/legal/LegalNoticeDialog";
import { AuthThemeStage } from "@/components/theme/AuthThemeStage";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { LanguageToggle } from "@/components/ui/language-toggle";
import { SfxToggle } from "@/components/ui/sfx-toggle";
import { ThemeToggleCompact } from "@/components/ui/theme-toggle";
import { apiClient, safeReturnTo } from "@/shared/api/serverClient";
import { useBranding } from "@/shared/config/branding";
import {
  DEFAULT_THEME,
  normalizeTheme,
  type ThemeName,
} from "@/shared/config/themes";
import { useAuth } from "@/shared/context/AuthContext";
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

export default function Login() {
  const { t: translate } = useTranslation();
  const { theme } = useTheme();
  const branding = useBranding();
  const [mounted, setMounted] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);
  const [loading, setLoading] = useState(false);
  const [legalOpen, setLegalOpen] = useState(false);
  const registrationEnabled = branding.publicRegistrationEnabled;
  const navigate = useNavigate();
  const location = useLocation();
  const { login, isAuthenticated } = useAuth();

  useEffect(() => {
    setMounted(true);
  }, []);

  const activeTheme: ThemeName = mounted ? normalizeTheme(theme) : DEFAULT_THEME;

  const previous = location.state?.from;
  const from =
    safeReturnTo(new URLSearchParams(location.search).get("returnTo")) ??
    safeReturnTo(
      previous &&
        previous.pathname + (previous.search || "") + (previous.hash || "")
    ) ??
    "/";

  useEffect(() => {
    const savedEmail = localStorage.getItem("remembered_email");
    if (savedEmail) {
      setEmail(savedEmail);
      setRememberMe(true);
    }
  }, []);

  useEffect(() => {
    if (isAuthenticated && !loading) {
      navigate(from, { replace: true });
    }
  }, [isAuthenticated, navigate, from, loading]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const identifier = email.trim();
    if (!identifier) {
      toast.error(translate("auth:signInFailedCheckYourEmailAndPassword"));
      return;
    }
    setLoading(true);
    try {
      const formData = new URLSearchParams();
      formData.append("username", identifier);
      formData.append("password", password);

      const response = await apiClient.post("/auth/login", formData, {
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
      });

      if (rememberMe) {
        localStorage.setItem("remembered_email", identifier);
      } else {
        localStorage.removeItem("remembered_email");
      }

      try {
        await login(response.data.access_token, rememberMe);
      } catch {
        toast.error(translate("auth:couldNotLoadAccount"));
        return;
      }
      toast.success(translate("auth:signedIn"));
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
        toast.error(messages || translate("auth:signInFailed"));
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
          (typeof detail === "string" && detail) ||
            translate("auth:signInFailedCheckYourEmailAndPassword")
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
                {translate("common:uiAutonomousSecurityAgent")}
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
                      Sign in to ShadowLens
                    </h2>
                  </div>
                </>
              )}
              {activeTheme === "daylight" && (
                <>
                  <CardRegistrationMarks />
                  <div className="relative z-[2] mb-5 border-b border-border/80 pb-3.5">
                    <h2 className="font-display text-[22px] font-normal leading-tight tracking-[-0.02em] text-foreground">
                      Sign in
                    </h2>
                  </div>
                </>
              )}
              <form onSubmit={handleSubmit} className="relative z-[2] flex flex-col gap-4">
                <div className="space-y-1.5">
                  <Label
                    htmlFor="email"
                    className="font-sans text-xs font-medium text-muted-foreground"
                  >
                    {translate("auth:emailOrUsername")}
                  </Label>
                  <div className="relative">
                    <Input
                      id="email"
                      name="username"
                      type="text"
                      autoComplete="username"
                      placeholder={translate("auth:emailOrUsernamePlaceholder")}
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                      className="h-10 pl-10 font-sans text-sm bg-surface-sunken border-border text-foreground placeholder:text-muted-foreground"
                    />
                    <User className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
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
                      autoComplete="current-password"
                      placeholder="••••••••"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                      className="h-10 pl-10 font-sans text-sm bg-surface-sunken border-border text-foreground placeholder:text-muted-foreground"
                    />
                    <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                  </div>
                </div>

                <div className="flex items-center justify-between pt-0.5">
                  <div className="flex items-center gap-2">
                    <Checkbox
                      id="remember"
                      checked={rememberMe}
                      onCheckedChange={(checked) => setRememberMe(checked === true)}
                      className="h-4 w-4 border-border data-[state=checked]:bg-primary data-[state=checked]:border-primary data-[state=checked]:text-primary-foreground"
                    />
                    <Label
                      htmlFor="remember"
                      className="cursor-pointer font-sans text-sm font-normal text-muted-foreground"
                    >
                      {translate("auth:rememberMe")}
                    </Label>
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
                      {translate("auth:verifying")}
                    </span>
                  ) : (
                    translate("auth:signIn")
                  )}
                </Button>
              </form>

              {registrationEnabled && (
                <div className="relative z-[2] mt-5 border-t border-border pt-4 text-center">
                  <p className="text-sm text-muted-foreground">
                    {translate("auth:noAccountYet")}{" "}
                    <button
                      type="button"
                      className="font-medium text-primary hover:underline focus-ring rounded-sm"
                      onClick={() => navigate("/register")}
                    >
                      {translate("auth:registerNow")}
                    </button>
                  </p>
                </div>
              )}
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
