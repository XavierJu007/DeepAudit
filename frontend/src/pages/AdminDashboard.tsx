import { ScrollText, Shield, Users } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AuditLogViewer } from "@/components/admin/AuditLogViewer";
import { UserManagement } from "@/components/admin/UserManagement";

export default function AdminDashboard() {
  const { t } = useTranslation();
  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />
      <div className="relative z-10 space-y-6">
        <header className="flex items-center gap-2.5 max-md:pl-14">
          <Shield className="size-5 text-primary" />
          <h1 className="text-xl font-semibold tracking-tight text-foreground">{t("auth:adminConsole")}</h1>
        </header>

        <Tabs defaultValue="users" className="w-full">
          <TabsList className="mb-6 flex h-auto w-full items-center justify-start gap-6 rounded-none border-0 border-b border-border/60 bg-transparent p-0">
            <TabsTrigger
              value="users"
              className="flex flex-none items-center gap-2 -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2.5 pt-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-nowrap"
            >
              <Users className="size-3.5" />
              {t("common:userManagement")}
            </TabsTrigger>
            <TabsTrigger
              value="audit-logs"
              className="flex flex-none items-center gap-2 -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2.5 pt-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-nowrap"
            >
              <ScrollText className="size-3.5" />
              {t("auth:auditLogs")}
            </TabsTrigger>
          </TabsList>

          <TabsContent value="users" className="mt-0 space-y-6 focus-visible:outline-none">
            <UserManagement />
          </TabsContent>
          <TabsContent value="audit-logs" className="mt-0 focus-visible:outline-none">
            <AuditLogViewer />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
