import { useAuth } from "@/shared/context/AuthContext";
import { EndpointsSection } from "./nornelle-integration/EndpointsSection";
import { SelfCheckSection } from "./nornelle-integration/SelfCheckSection";
import { SessionsAndEventsSection } from "./nornelle-integration/SessionsAndEventsSection";
import { TelemetryStripSection } from "./nornelle-integration/TelemetryStripSection";
import { useNornelleIntegration } from "./nornelle-integration/useNornelleIntegration";

export function NornelleIntegrationPanel() {
  const { isAdmin } = useAuth();
  const {
    status,
    loading,
    loadError,
    checking,
    selfCheck,
    clearingCache,
    copiedKey,
    endpoints,
    loadStatus,
    handleCopy,
    handleSelfCheck,
    handleClearCache,
  } = useNornelleIntegration(isAdmin);

  const sessions = status?.stream.sessions ?? [];
  const recentEvents = status?.stream.recent_events ?? [];

  return (
    <div className="divide-y divide-border/60">
      <EndpointsSection
        protocolVersion={status?.protocol_version}
        endpoints={endpoints}
        loading={loading}
        loadError={loadError}
        checking={checking}
        copiedKey={copiedKey}
        onSelfCheck={() => void handleSelfCheck()}
        onRefresh={() => void loadStatus()}
        onCopy={(key, label, url) => void handleCopy(key, label, url)}
      />

      <TelemetryStripSection
        status={status}
        isAdmin={isAdmin}
        clearingCache={clearingCache}
        onClearCache={() => void handleClearCache()}
      />

      <SessionsAndEventsSection
        sessions={sessions}
        recentEvents={recentEvents}
        loading={loading}
        hasStatus={status !== null}
      />

      {selfCheck && <SelfCheckSection selfCheck={selfCheck} />}
    </div>
  );
}
