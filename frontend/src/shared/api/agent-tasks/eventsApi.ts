/**
 * Agent Task event list, export, and SSE streaming API functions.
 */

import i18n from "@/i18n";
import { EventSourceParserStream } from "eventsource-parser/stream";
import { apiClient, getAccessToken, handleAuthExpired, SessionExpiredError } from "../serverClient";
import type { AgentEvent } from "./coreTypes";

/**
 * 获取 Agent 任务事件列表
 */
export async function listAgentEvents(
  taskId: string,
  params?: { after_sequence?: number; before_sequence?: number; limit?: number },
  signal?: AbortSignal,
): Promise<AgentEvent[]> {
  const response = await apiClient.get<AgentEvent[]>(`/agent-tasks/${encodeURIComponent(taskId)}/events/list`, {
    params, signal,
    // The live journal holds its oldest page in place for the duration of a backward read.
    ...(params?.before_sequence && !params.after_sequence && { timeout: 30_000 }),
  });
  return response.data;
}

export async function exportAgentEvents(
  taskId: string, format: "json" | "markdown", agentId?: string,
): Promise<Blob> {
  const response = await apiClient.get<Blob>(`/agent-tasks/${encodeURIComponent(taskId)}/events/export`, {
    params: { format, agent_id: agentId },
    responseType: "blob",
  });
  return response.data;
}

export const getAgentEvents = listAgentEvents;

export const SSE_IDLE_TIMEOUT_MS = 45_000;

function eventStreamUrl(taskId: string, afterSequence: number) {
  return apiClient.getUri({ url: `/agent-tasks/${encodeURIComponent(taskId)}/events`, params: { after_sequence: afterSequence } });
}

/**
 * 使用 fetch 流式获取事件（支持自定义 headers）
 */
export async function* streamAgentEvents(
  taskId: string,
  afterSequence = 0,
  signal?: AbortSignal,
  onOpen?: () => void,
): AsyncGenerator<Partial<AgentEvent>, void, unknown> {
  const controller = new AbortController();
  let idleTimer: ReturnType<typeof setTimeout> | undefined;
  const resetIdleTimer = () => {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      controller.abort(new DOMException(i18n.t("common:requestTimeout"), "TimeoutError"));
    }, SSE_IDLE_TIMEOUT_MS);
  };
  const abort = () => controller.abort(signal?.reason);
  if (signal?.aborted) abort();
  signal?.addEventListener("abort", abort, { once: true });
  resetIdleTimer();
  try {
    const token = getAccessToken();
    const response = await fetch(eventStreamUrl(taskId, afterSequence), {
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        Accept: "text/event-stream",
      },
      signal: controller.signal,
    });
    if (response.status === 401) {
      handleAuthExpired(token);
      throw new SessionExpiredError(i18n.t("common:yourSessionIsMissingOrHasExpiredSignIn"));
    }
    if (!response.ok) throw new Error(i18n.t("agent:eventStreamError", { status: response.statusText }));
    if (!response.body) throw new Error(i18n.t("common:uiNoResponseBody"));

    const reader = response.body.pipeThrough(new TextDecoderStream(), { signal: controller.signal })
      .pipeThrough(new EventSourceParserStream({ onComment: resetIdleTimer })).getReader();
    try {
      resetIdleTimer();
      onOpen?.();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        resetIdleTimer();
        try {
          const frame = JSON.parse(value.data);
          if (frame && typeof frame === "object" && !Array.isArray(frame)) {
            yield { ...frame, event_type: frame.event_type || frame.type || value.event, id: frame.id || value.id };
          }
        } catch {
          // Non-JSON keepalives from older deployments.
        }
      }
    } finally {
      await reader.cancel().catch(() => undefined);
      reader.releaseLock();
    }
  } finally {
    clearTimeout(idleTimer);
    signal?.removeEventListener("abort", abort);
    controller.abort();
  }
}
