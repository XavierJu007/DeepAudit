import { Users } from "lucide-react";
import { useTranslation } from "react-i18next";
import { UserManagement } from "@/components/admin/UserManagement";

export default function AdminDashboard() {
  const { t } = useTranslation();
  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />
      <div className="relative z-10 space-y-6">
        <header className="flex items-center gap-2.5 border-b border-border/60 pb-4 max-md:pl-14">
          <Users className="size-5 text-primary" />
          <h1 className="text-xl font-semibold tracking-tight text-foreground">{t("common:userManagement")}</h1>
        </header>
        <UserManagement />
      </div>
    </div>
  );
}
