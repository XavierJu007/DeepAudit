import { useTranslation } from "react-i18next";

import type {
  NornelleRecentEvent,
  NornelleStreamSession,
} from "@/shared/api/nornelleIntegration";
import { formatTimestamp } from "./helpers";

interface SessionsAndEventsSectionProps {
  sessions: NornelleStreamSession[];
  recentEvents: NornelleRecentEvent[];
  loading: boolean;
  hasStatus: boolean;
}

export function SessionsAndEventsSection({
  sessions,
  recentEvents,
  loading,
  hasStatus,
}: SessionsAndEventsSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <section className="py-6 space-y-6">
      <div className="space-y-3">
        <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:nornelleSessionsTitle", { count: sessions.length })}
        </h4>

        {sessions.length === 0 ? (
          <p className="text-xs text-muted-foreground py-2">
            {loading && !hasStatus
              ? translate("system:nornelleLoading")
              : translate("system:nornelleNoSessions")}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border/60 text-xs font-medium uppercase tracking-wider text-muted-foreground">
                  <th className="py-2 pr-4">{translate("system:nornelleColSession")}</th>
                  <th className="py-2 pr-4">{translate("system:nornelleColUser")}</th>
                  <th className="py-2 pr-4">{translate("system:nornelleColTransport")}</th>
                  <th className="py-2 pr-4">{translate("system:nornelleColConnectedAt")}</th>
                  <th className="py-2 pr-4">{translate("system:nornelleColFrames")}</th>
                  <th className="py-2">{translate("system:nornelleColHeartbeats")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {sessions.map((session) => (
                  <tr key={session.session_id} className="align-top">
                    <td className="py-2.5 pr-4 font-mono text-xs font-medium text-foreground whitespace-nowrap">
                      {session.session_id}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-muted-foreground whitespace-nowrap">
                      {session.user_id}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs uppercase text-foreground whitespace-nowrap">
                      {session.transport}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-muted-foreground whitespace-nowrap">
                      {formatTimestamp(session.connected_at)}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-muted-foreground whitespace-nowrap">
                      {session.frames_in}/{session.frames_out}
                    </td>
                    <td className="py-2.5 font-mono text-xs text-muted-foreground whitespace-nowrap">
                      {session.heartbeats_in}/{session.heartbeats_out}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="pt-4 border-t border-border/50 space-y-3">
        <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:nornelleEventsTitle", { count: recentEvents.length })}
        </h4>

        {recentEvents.length === 0 ? (
          <p className="text-xs text-muted-foreground py-2">
            {loading && !hasStatus
              ? translate("system:nornelleLoading")
              : translate("system:nornelleNoEvents")}
          </p>
        ) : (
          <ul className="divide-y divide-border/50">
            {recentEvents.map((event, idx) => (
              <li
                key={`${event.event_type}-${event.timestamp}-${idx}`}
                className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2.5"
              >
                <div className="min-w-0 flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
                  <span className="font-mono text-xs font-medium text-foreground">
                    {event.event_type}
                  </span>
                  {event.project_id && (
                    <span className="font-mono text-xs text-muted-foreground">
                      {event.project_id}
                    </span>
                  )}
                  <span className="text-xs text-muted-foreground break-words">
                    {event.summary}
                  </span>
                </div>
                <span className="font-mono text-xs text-muted-foreground whitespace-nowrap">
                  {formatTimestamp(event.timestamp)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
