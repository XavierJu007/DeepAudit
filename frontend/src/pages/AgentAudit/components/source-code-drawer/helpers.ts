import type { useTranslation } from "react-i18next";
import type { TaintStepLocation } from "./types";

type TranslateFn = ReturnType<typeof useTranslation>["t"];

const CONTEXT_BEFORE = 25;
const CONTEXT_AFTER = 35;
const DEFAULT_WINDOW_LINES = 200;

export interface RoleStyle {
  border: string;
  rowBg: string;
  lineNo: string;
  pill: string;
  dot: string;
}

const ROLE_STYLES: Record<string, RoleStyle> = {
  source: {
    border: "border-severity-low",
    rowBg: "bg-severity-low/12",
    lineNo: "text-severity-low",
    pill: "border-severity-low/40 bg-severity-low/10 text-severity-low",
    dot: "bg-severity-low",
  },
  propagator: {
    border: "border-severity-medium",
    rowBg: "bg-severity-medium/12",
    lineNo: "text-severity-medium",
    pill: "border-severity-medium/40 bg-severity-medium/10 text-severity-medium",
    dot: "bg-severity-medium",
  },
  guard: {
    border: "border-diff-add",
    rowBg: "bg-diff-add/12",
    lineNo: "text-diff-add",
    pill: "border-diff-add/40 bg-diff-add/10 text-diff-add",
    dot: "bg-diff-add",
  },
  sink: {
    border: "border-severity-critical",
    rowBg: "bg-severity-critical/12",
    lineNo: "text-severity-critical",
    pill: "border-severity-critical/40 bg-severity-critical/10 text-severity-critical",
    dot: "bg-severity-critical",
  },
};

const DEFAULT_ROLE_STYLE: RoleStyle = {
  border: "border-primary",
  rowBg: "bg-primary/12",
  lineNo: "text-primary",
  pill: "border-primary/40 bg-primary/10 text-primary",
  dot: "bg-primary",
};

export function getRoleStyle(role?: string | null): RoleStyle {
  if (!role) return DEFAULT_ROLE_STYLE;
  return ROLE_STYLES[role.toLowerCase()] ?? DEFAULT_ROLE_STYLE;
}

export function clampStepIndex(index: number, count: number): number {
  if (count <= 0) return 0;
  return Math.min(Math.max(index, 0), count - 1);
}

export function basename(filePath: string): string {
  const parts = filePath.split("/");
  return parts[parts.length - 1] || filePath;
}

export function computeLineWindow(lineStart?: number, lineEnd?: number): { start: number; end: number } {
  if (lineStart != null && lineStart > 0) {
    const start = Math.max(1, lineStart - CONTEXT_BEFORE);
    const anchorEnd = lineEnd != null && lineEnd >= lineStart ? lineEnd : lineStart;
    const end = Math.max(anchorEnd + CONTEXT_AFTER, start + 120);
    return { start, end };
  }
  return { start: 1, end: DEFAULT_WINDOW_LINES };
}

export interface SplitPair {
  leftStep: TaintStepLocation;
  rightStep: TaintStepLocation;
  peerStep: TaintStepLocation;
  activeIsLeft: boolean;
}

/** Pair Source/Caller with Sink/Callee (or current hop when inspecting another file). */
export function resolveSplitPair(
  steps: TaintStepLocation[],
  activeStep: TaintStepLocation | null,
  canSplitCompare: boolean,
): SplitPair | null {
  if (!canSplitCompare) return null;
  const sourceStep = steps.find((s) => s.role.toLowerCase() === "source" && s.file) ?? steps[0];
  const sinkStep =
    [...steps].reverse().find((s) => s.role.toLowerCase() === "sink" && s.file && s.file !== sourceStep.file) ??
    [...steps].reverse().find((s) => s.file && s.file !== sourceStep.file) ??
    null;
  if (!sourceStep || !sinkStep) return null;
  const rightStep =
    activeStep && activeStep.file && activeStep.file !== sourceStep.file ? activeStep : sinkStep;
  const activeIsLeft = Boolean(activeStep && activeStep.file === sourceStep.file);
  return {
    leftStep: sourceStep,
    rightStep,
    peerStep: activeIsLeft ? rightStep : sourceStep,
    activeIsLeft,
  };
}

export function buildLineRoleMapByFile(steps: TaintStepLocation[]): Map<string, Map<number, string>> {
  const map = new Map<string, Map<number, string>>();
  for (const step of steps) {
    if (!step.file || !step.line) continue;
    let fileMap = map.get(step.file);
    if (!fileMap) {
      fileMap = new Map<number, string>();
      map.set(step.file, fileMap);
    }
    fileMap.set(step.line, step.role);
  }
  return map;
}

export function formatRoleLabel(role: string | undefined, translate: TranslateFn): string {
  switch ((role ?? "").toLowerCase()) {
    case "source":
      return translate("agent:sourceDrawerRoleSource", { defaultValue: "源头" });
    case "propagator":
      return translate("agent:sourceDrawerRolePropagator", { defaultValue: "传播" });
    case "guard":
      return translate("agent:sourceDrawerRoleGuard", { defaultValue: "防御" });
    case "sink":
      return translate("agent:sourceDrawerRoleSink", { defaultValue: "汇点" });
    default:
      return role || "";
  }
}

export function formatDispatchKindLabel(
  dispatchKind: string | null | undefined,
  translate: TranslateFn,
): string | null {
  if (!dispatchKind) return null;
  switch (dispatchKind.toLowerCase()) {
    case "virtual_dispatch":
      return translate("agent:sourceDrawerDispatchVirtual", { defaultValue: "虚分派" });
    case "di_injection":
      return translate("agent:sourceDrawerDispatchDi", { defaultValue: "依赖注入" });
    case "closure_capture":
      return translate("agent:sourceDrawerDispatchClosure", { defaultValue: "闭包捕获" });
    default:
      return dispatchKind;
  }
}

export function formatPaneLabel(
  step: TaintStepLocation,
  side: "left" | "right",
  translate: TranslateFn,
): string {
  const roleLower = step.role.toLowerCase();
  if (side === "left" || roleLower === "source") {
    return translate("agent:sourceDrawerPaneSource", { defaultValue: "源头 / 调用方" });
  }
  if (roleLower === "sink") {
    return translate("agent:sourceDrawerPaneSink", { defaultValue: "汇点 / 被调方" });
  }
  return translate("agent:sourceDrawerPaneCurrent", { defaultValue: "当前跳转" });
}
