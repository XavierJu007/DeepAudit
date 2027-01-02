/**
 * Account Page
 * Cyberpunk Terminal Aesthetic
 */

import { uiLocale } from "@/i18n";
import { useTranslation } from "react-i18next";
import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import {
  AtSign,
  User,
  Mail,
  Phone,
  Shield,
  Calendar,
  Save,
  KeyRound,
  LogOut,
  UserPlus,
  GitBranch,
  Terminal
} from "lucide-react";
import { isAxiosError } from "axios";
import { apiClient } from "@/shared/api/serverClient";
import { USERNAME_PATTERN } from "@/shared/api/users";
import { useAuth } from "@/shared/context/AuthContext";
import { toast } from "sonner";

function logSafeError(context: string, error: unknown): void {
  const detail = isAxiosError(error)
    ? (error.response?.status ?? error.code ?? "axios_error")
    : error instanceof Error
      ? error.message
      : "unknown";
  console.error(context, detail);
}

export default function Account() {
  const { t: translate } = useTranslation();
  const navigate = useNavigate();
  const { logout, user: profile, isAdmin, refreshUser } = useAuth();
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [showLogoutDialog, setShowLogoutDialog] = useState(false);
  const [form, setForm] = useState({
    full_name: "",
    username: "",
    phone: "",
    github_username: "",
    gitlab_username: "",
  });
  const [passwordForm, setPasswordForm] = useState({
    current_password: "",
    new_password: "",
    confirm_password: "",
  });
  const [changingPassword, setChangingPassword] = useState(false);

  useEffect(() => {
    void refreshUser()
      .catch(() => toast.error(translate("auth:couldNotLoadAccount")))
      .finally(() => setLoading(false));
  }, [refreshUser]);

  useEffect(() => {
    if (profile) setForm({
      full_name: profile.full_name || "",
      username: profile.username || "",
      phone: profile.phone || "",
      github_username: profile.github_username || "",
      gitlab_username: profile.gitlab_username || "",
    });
  }, [profile]);

  const handleSave = async () => {
    const trimmedUsername = form.username.trim();
    if (trimmedUsername && !USERNAME_PATTERN.test(trimmedUsername)) {
      toast.error(translate("auth:invalidUsername"));
      return;
    }
    try {
      setSaving(true);
      const payload: {
        full_name: string;
        phone: string;
        github_username: string;
        gitlab_username: string;
        username?: string | null;
      } = {
        full_name: form.full_name,
        phone: form.phone,
        github_username: form.github_username,
        gitlab_username: form.gitlab_username,
      };
      if (trimmedUsername !== (profile?.username ?? "")) {
        payload.username = trimmedUsername || null;
      }
      await apiClient.put('/users/me', payload);
      await refreshUser().catch(() => toast.error(translate("auth:couldNotLoadAccount")));
      toast.success(translate("auth:accountUpdated"));
    } catch (error) {
      logSafeError('Failed to update profile:', error);
      const detail = isAxiosError<{ detail?: unknown }>(error) ? error.response?.data?.detail : undefined;
      toast.error(typeof detail === "string" ? detail : translate("common:updateFailed"));
    } finally {
      setSaving(false);
    }
  };

  const handleChangePassword = async () => {
    if (!passwordForm.new_password || !passwordForm.confirm_password) {
      toast.error(translate("auth:enterANewPassword"));
      return;
    }
    if (passwordForm.new_password !== passwordForm.confirm_password) {
      toast.error(translate("auth:passwordsDoNotMatch"));
      return;
    }
    if (passwordForm.new_password.length < 6) {
      toast.error(translate("auth:useAtLeast6Characters"));
      return;
    }

    try {
      setChangingPassword(true);
      await apiClient.put('/users/me', { password: passwordForm.new_password });
      toast.success(translate("auth:passwordUpdated"));
      logout();
      navigate("/login", { replace: true });
    } catch (error) {
      logSafeError('Failed to change password:', error);
      toast.error(translate("auth:couldNotUpdatePassword"));
    } finally {
      setChangingPassword(false);
    }
  };

  const formatDate = (dateString?: string) => {
    if (!dateString) return "-";
    return new Date(dateString).toLocaleDateString(uiLocale(), {
      year: 'numeric',
      month: 'long',
      day: 'numeric'
    });
  };

  const getInitials = (name?: string, email?: string) => {
    if (name) return name.charAt(0).toUpperCase();
    if (email) return email.charAt(0).toUpperCase();
    return "U";
  };

  const handleLogout = () => {
    logout();
    toast.success(translate("auth:signedOut"));
    navigate('/login');
  };

  const handleSwitchAccount = () => {
    logout();
    navigate('/login');
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-screen cyber-bg-elevated">
        <div className="text-center space-y-4">
          <div className="loading-spinner mx-auto" />
          <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">{translate("common:loading")}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      <div className="relative z-10 max-w-5xl space-y-8">
        <header className="flex items-center gap-2.5 border-b border-border/60 pb-4 max-md:pl-14">
          <User className="w-5 h-5 text-primary" />
          <h1 className="text-xl font-semibold tracking-tight text-foreground">{translate("auth:profile")}</h1>
        </header>

        <div className="grid grid-cols-1 lg:grid-cols-[260px_1fr] gap-8">
          {/* Profile Summary */}
          <aside className="flex flex-col items-center text-center lg:border-r lg:border-border/60 lg:pr-8">
            <div className="relative inline-block mb-4">
              <Avatar className="w-24 h-24 border-2 border-primary/30">
                <AvatarImage src={profile?.avatar_url} />
                <AvatarFallback className="bg-primary/20 text-primary text-2xl font-bold">
                  {getInitials(profile?.full_name, profile?.email)}
                </AvatarFallback>
              </Avatar>
              <div className="absolute -bottom-1 -right-1 w-6 h-6 bg-emerald-500 rounded-full border-2 border-background flex items-center justify-center">
                <div className="w-2 h-2 bg-foreground rounded-full animate-pulse" />
              </div>
            </div>
            <h2 className="text-lg font-semibold text-foreground break-words">
              {profile?.full_name || translate("auth:nameNotSet")}
            </h2>
            {profile?.username && (
              <p className="font-mono text-xs text-muted-foreground break-all">@{profile.username}</p>
            )}
            <p className="text-muted-foreground text-sm break-all">{profile?.email}</p>

            <div className="w-full mt-6 pt-6 border-t border-border/60 space-y-3 text-left">
              <div className="flex items-center gap-2.5 text-sm">
                <Shield className="w-4 h-4 shrink-0 text-violet-700 dark:text-violet-400" />
                <span className="text-muted-foreground">{translate("auth:role")}</span>
                <span className="text-violet-700 dark:text-violet-400 font-semibold uppercase">
                  {isAdmin ? translate("auth:administrator") : translate("auth:member")}
                </span>
              </div>
              <div className="flex items-center gap-2.5 text-sm">
                <Calendar className="w-4 h-4 shrink-0 text-sky-600 dark:text-sky-400" />
                <span className="text-muted-foreground">{translate("auth:registered")}</span>
                <span className="text-foreground font-mono text-xs">{formatDate(profile?.created_at)}</span>
              </div>
            </div>

            <div className="w-full mt-6 pt-6 border-t border-border/60 space-y-2">
              <Button
                variant="outline"
                onClick={handleSwitchAccount}
                className="w-full cyber-btn-outline h-10"
              >
                <UserPlus className="w-4 h-4 mr-2" />
                {translate("auth:switchAccount")}
              </Button>
              <Button
                variant="destructive"
                onClick={() => setShowLogoutDialog(true)}
                className="w-full bg-rose-500/15 hover:bg-rose-500/25 text-rose-700 dark:text-rose-400 border border-rose-500/40 dark:border-rose-500/30 font-semibold h-10"
              >
                <LogOut className="w-4 h-4 mr-2" />
                {translate("auth:signOut")}
              </Button>
            </div>
          </aside>

          {/* Edit Form */}
          <section className="min-w-0 space-y-6">
            <div className="flex items-center gap-2 border-b border-border/60 pb-3">
              <Terminal className="w-4 h-4 text-primary" />
              <h2 className="text-sm font-semibold uppercase tracking-wider text-foreground">{translate("common:profileDetails")}</h2>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="min-w-0 space-y-2">
                <Label htmlFor="email" className="text-xs font-bold text-muted-foreground uppercase flex items-center gap-2">
                  <Mail className="w-3 h-3" /> {translate("auth:email")}
                </Label>
                <Input
                  id="email"
                  value={profile?.email || ""}
                  disabled
                  className="cyber-input bg-muted text-muted-foreground cursor-not-allowed"
                />
                <p className="text-xs text-muted-foreground">{translate("auth:emailAddressCannotBeChanged")}</p>
              </div>
              <div className="min-w-0 space-y-2">
                <Label htmlFor="full_name" className="text-xs font-bold text-muted-foreground uppercase flex items-center gap-2">
                  <User className="w-3 h-3" /> {translate("auth:name")}
                </Label>
                <Input
                  id="full_name"
                  value={form.full_name}
                  onChange={(e) => setForm({ ...form, full_name: e.target.value })}
                  placeholder={translate("auth:enterName")}
                  className="cyber-input"
                />
              </div>
              <div className="min-w-0 space-y-2">
                <Label htmlFor="username" className="text-xs font-bold text-muted-foreground uppercase flex items-center gap-2">
                  <AtSign className="w-3 h-3" /> {translate("auth:usernameOptional")}
                </Label>
                <Input
                  id="username"
                  value={form.username}
                  onChange={(e) => setForm({ ...form, username: e.target.value })}
                  placeholder={translate("auth:usernamePlaceholder")}
                  pattern="[A-Za-z0-9_.-]{3,32}"
                  className="cyber-input font-mono"
                />
                <p className="text-xs text-muted-foreground">{translate("auth:usernameRules")}</p>
              </div>
              <div className="min-w-0 space-y-2">
                <Label htmlFor="phone" className="text-xs font-bold text-muted-foreground uppercase flex items-center gap-2">
                  <Phone className="w-3 h-3" /> {translate("auth:phoneNumber")}
                </Label>
                <Input
                  id="phone"
                  value={form.phone}
                  onChange={(e) => setForm({ ...form, phone: e.target.value })}
                  placeholder={translate("auth:enterPhoneNumber")}
                  className="cyber-input"
                />
              </div>
            </div>

            <div className="pt-6 border-t border-border/60">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-4 flex items-center gap-2">
                <GitBranch className="w-4 h-4" />
                {translate("auth:codeHostingAccounts")}
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="min-w-0 space-y-2">
                  <Label htmlFor="github" className="text-xs font-bold text-muted-foreground uppercase flex items-center gap-2">
                    <GitBranch className="w-3 h-3" /> {translate("auth:githubUsername")}
                  </Label>
                  <Input
                    id="github"
                    value={form.github_username}
                    onChange={(e) => setForm({ ...form, github_username: e.target.value })}
                    placeholder="your-github-username"
                    className="cyber-input"
                  />
                </div>
                <div className="min-w-0 space-y-2">
                  <Label htmlFor="gitlab" className="text-xs font-bold text-muted-foreground uppercase flex items-center gap-2">
                    <GitBranch className="w-3 h-3" /> {translate("auth:gitlabUsername")}
                  </Label>
                  <Input
                    id="gitlab"
                    value={form.gitlab_username}
                    onChange={(e) => setForm({ ...form, gitlab_username: e.target.value })}
                    placeholder="your-gitlab-username"
                    className="cyber-input"
                  />
                </div>
              </div>
            </div>

            <div className="flex justify-end pt-2">
              <Button onClick={handleSave} disabled={saving} className="cyber-btn-primary h-10">
                {saving ? (
                  <>
                    <div className="loading-spinner w-4 h-4 mr-2" />
                    {translate("auth:saving")}
                  </>
                ) : (
                  <>
                    <Save className="w-4 h-4 mr-2" />
                    {translate("common:saveChanges")}
                  </>
                )}
              </Button>
            </div>
          </section>
        </div>

        {/* Password Change */}
        <section className="border-t border-b border-border/60 py-8 space-y-5">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-amber-600 dark:text-amber-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-foreground">{translate("auth:changePassword")}</h2>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-[1fr_1fr_auto] gap-4 items-end">
            <div className="min-w-0 space-y-2">
              <Label htmlFor="new_password" className="text-xs font-bold text-muted-foreground uppercase">{translate("auth:newPassword")}</Label>
              <Input
                id="new_password"
                type="password"
                value={passwordForm.new_password}
                onChange={(e) => setPasswordForm({ ...passwordForm, new_password: e.target.value })}
                placeholder={translate("auth:enterNewPassword")}
                className="cyber-input"
              />
            </div>
            <div className="min-w-0 space-y-2">
              <Label htmlFor="confirm_password" className="text-xs font-bold text-muted-foreground uppercase">{translate("auth:confirmPassword")}</Label>
              <Input
                id="confirm_password"
                type="password"
                value={passwordForm.confirm_password}
                onChange={(e) => setPasswordForm({ ...passwordForm, confirm_password: e.target.value })}
                placeholder={translate("auth:reEnterNewPassword")}
                className="cyber-input"
              />
            </div>
            <div className="flex items-end">
              <Button
                variant="outline"
                onClick={handleChangePassword}
                disabled={changingPassword}
                className="cyber-btn-outline h-10 shrink-0"
              >
                {changingPassword ? (
                  <>
                    <div className="loading-spinner w-4 h-4 mr-2" />
                    {translate("auth:updating")}
                  </>
                ) : (
                  <>
                    <KeyRound className="w-4 h-4 mr-2" />
                    {translate("auth:updatePassword")}
                  </>
                )}
              </Button>
            </div>
          </div>
        </section>
      </div>

      {/* Logout Confirmation Dialog */}
      <AlertDialog open={showLogoutDialog} onOpenChange={setShowLogoutDialog}>
        <AlertDialogContent className="border-rose-500/30 cyber-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle className="text-lg font-bold uppercase text-foreground flex items-center gap-2">
              <LogOut className="w-5 h-5 text-rose-700 dark:text-rose-400" />
              {translate("auth:confirmSignOutTitle")}
            </AlertDialogTitle>
            <AlertDialogDescription className="text-muted-foreground">
              {translate("auth:signInAgainToAccessYourAccount")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel className="cyber-btn-outline">
              {translate("common:cancel")}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={handleLogout}
              className="bg-rose-500/15 hover:bg-rose-500/25 text-rose-700 dark:text-rose-400 border border-rose-500/40 dark:border-rose-500/30 font-semibold"
            >
              {translate("auth:confirmSignOut")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
