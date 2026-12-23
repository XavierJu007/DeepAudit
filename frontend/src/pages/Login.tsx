/**
 * ShadowLens Login Page
 * Centered optical authentication card over theme-aware backdrop
 */

import { useState, useEffect, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate, useLocation } from "react-router-dom";
import { toast } from "sonner";
import { Lock, Mail, Scale, ArrowUpRight } from "lucide-react";
import { useAuth } from "@/shared/context/AuthContext";
import { apiClient, safeReturnTo } from "@/shared/api/serverClient";
import { useBranding } from "@/shared/config/branding";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Checkbox } from "@/components/ui/checkbox";
import { LanguageToggle } from "@/components/ui/language-toggle";
import { ThemeToggleCompact } from "@/components/ui/theme-toggle";
import {
  ShadowLensLogo,
  ShadowLensWordmark,
} from "@/assets/brand/ShadowLensLogo";
import { LegalNoticeDialog } from "@/components/legal/LegalNoticeDialog";
import { version } from "../../package.json";

export default function Login() {
  const { t: translate } = useTranslation();
  const branding = useBranding();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);
  const [loading, setLoading] = useState(false);
  const [legalOpen, setLegalOpen] = useState(false);
  const registrationEnabled = branding.publicRegistrationEnabled;
  const navigate = useNavigate();
  const location = useLocation();
  const { login, isAuthenticated } = useAuth();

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
    setLoading(true);
    try {
      const formData = new URLSearchParams();
      formData.append("username", email);
      formData.append("password", password);

      const response = await apiClient.post("/auth/login", formData, {
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
      });

      if (rememberMe) {
        localStorage.setItem("remembered_email", email);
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
    } catch (error: any) {
      const detail = error.response?.data?.detail;
      if (Array.isArray(detail)) {
        const messages = detail
          .map((err: any) => err.msg || err.message || JSON.stringify(err))
          .join("; ");
        toast.error(messages || translate("auth:signInFailed"));
      } else if (detail && typeof detail === "object") {
        toast.error(detail.msg || detail.message || JSON.stringify(detail));
      } else {
        toast.error(
          detail || translate("auth:signInFailedCheckYourEmailAndPassword")
        );
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen brand-backdrop flex flex-col justify-between px-4 py-5 relative overflow-hidden">
      {/* Top Controls */}
      <header className="relative z-10 flex w-full items-center justify-end gap-2">
        <ThemeToggleCompact />
        <LanguageToggle compact />
      </header>

      {/* Centered Optical Auth Card */}
      <main className="relative z-10 mx-auto my-auto w-full max-w-[400px] py-8">
        <div className="mb-7 flex flex-col items-center text-center">
          <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-xl border border-border bg-card/90 shadow-panel backdrop-blur-md">
            <ShadowLensLogo variant="standard" size={34} />
          </div>
          <ShadowLensWordmark className="text-2xl items-center" />
          <p className="mt-2 text-sm text-muted-foreground">
            {translate("common:uiAutonomousSecurityAgent")}
          </p>
        </div>

        <div className="rounded-[var(--radius-panel)] border border-border bg-card/95 p-6 shadow-panel backdrop-blur-md sm:p-7">
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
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
            <div className="mt-5 border-t border-border pt-4 text-center">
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
