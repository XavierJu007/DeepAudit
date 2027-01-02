/**
 * Personal Settings Page
 * Cyberpunk Terminal Aesthetic
 */

import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { DatabaseManager } from "@/components/database/DatabaseManager";
import { EngineDoctorPanel } from "@/components/system/EngineDoctorPanel";
import { MCPConfigPanel } from "@/components/system/MCPConfigPanel";
import { NornelleIntegrationPanel } from "@/components/system/NornelleIntegrationPanel";
import { SystemConfig } from "@/components/system/SystemConfig";
import { RoleModelRoutingCard } from "@/components/settings/RoleModelRoutingCard";
import { Settings, Database, Terminal, Stethoscope, Plug, Link2 } from "lucide-react";

const VALID_SETTINGS_TABS = new Set(["config", "data", "doctor", "mcp", "nornelle"] as const);
type SettingsTab = "config" | "data" | "doctor" | "mcp" | "nornelle";

export default function SettingsPage() {
  const { t: translate } = useTranslation();
  const [searchParams, setSearchParams] = useSearchParams();
  const [configRevision, setConfigRevision] = useState(0);
  const rawTab = searchParams.get("tab") ?? "";
  const activeTab: SettingsTab = VALID_SETTINGS_TABS.has(rawTab as SettingsTab)
    ? (rawTab as SettingsTab)
    : "config";

  function handleTabChange(next: string) {
    if (!VALID_SETTINGS_TABS.has(next as SettingsTab)) return;
    setSearchParams(
      (prev) => {
        const params = new URLSearchParams(prev);
        params.set("tab", next);
        return params;
      },
      { replace: true },
    );
  }

  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      <div className="relative z-10 max-w-5xl space-y-6">
        {/* Header */}
        <div className="flex items-center gap-2.5 max-md:pl-14">
          <Terminal className="w-5 h-5 text-primary" />
          <h1 className="text-xl font-semibold tracking-tight text-foreground">{translate("common:personalSettings")}</h1>
        </div>

        {/* Main Content Tabs */}
        <Tabs value={activeTab} onValueChange={handleTabChange} className="w-full">
          <TabsList className="flex w-full items-center justify-start gap-6 border-0 border-b border-border bg-transparent p-0 h-auto rounded-none mb-6">
            <TabsTrigger
              value="config"
              className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-normal flex items-center gap-2"
            >
              <Settings className="w-3.5 h-3.5" />
              {translate("system:modelAndRepository")}
            </TabsTrigger>
            <TabsTrigger
              value="data"
              className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-normal flex items-center gap-2"
            >
              <Database className="w-3.5 h-3.5" />
              {translate("system:personalData")}
            </TabsTrigger>
            <TabsTrigger
              value="doctor"
              className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-normal flex items-center gap-2"
            >
              <Stethoscope className="w-3.5 h-3.5" />
              {translate("system:engineDoctor")}
            </TabsTrigger>
            <TabsTrigger
              value="mcp"
              className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-normal flex items-center gap-2"
            >
              <Plug className="w-3.5 h-3.5" />
              {translate("system:mcpServer")}
            </TabsTrigger>
            <TabsTrigger
              value="nornelle"
              className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px pb-2.5 pt-1 px-1 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-normal flex items-center gap-2"
            >
              <Link2 className="w-3.5 h-3.5" />
              {translate("system:nornelleBridge")}
            </TabsTrigger>
          </TabsList>

          {/* System Config */}
          <TabsContent value="config" className="data-[state=active]:flex flex-col gap-6">
            <SystemConfig onConfigChanged={() => setConfigRevision((rev) => rev + 1)} />
            <RoleModelRoutingCard refreshKey={configRevision} />
          </TabsContent>

          {/* Data Management */}
          <TabsContent value="data" className="space-y-6">
            <DatabaseManager />
          </TabsContent>

          {/* Engine Doctor */}
          <TabsContent value="doctor" className="space-y-6">
            <EngineDoctorPanel />
          </TabsContent>

          {/* MCP Server */}
          <TabsContent value="mcp" className="space-y-6">
            <MCPConfigPanel />
          </TabsContent>

          {/* Nornelle Bridge */}
          <TabsContent value="nornelle" className="space-y-6">
            <NornelleIntegrationPanel />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
