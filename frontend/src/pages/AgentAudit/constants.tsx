/**
 * Agent Audit Constants
 * Shared semantic styling and icon definitions for the ShadowLens AgentAudit workbench.
 */

import {
  Brain, Wrench, Target, Bug, Zap, Terminal,
  AlertTriangle, CircleAlert, Layers3, ClipboardList, MessageSquare, Shield, ShieldCheck
} from "lucide-react";

// ============ Severity Colors (ShadowLens semantic severity tokens) ============

export const SEVERITY_COLORS: Record<string, string> = {
  critical: "text-severity-critical bg-severity-critical/10 border border-severity-critical/35",
  high: "text-severity-high bg-severity-high/10 border border-severity-high/35",
  medium: "text-severity-medium bg-severity-medium/10 border border-severity-medium/35",
  low: "text-severity-low bg-severity-low/10 border border-severity-low/35",
  info: "text-severity-info bg-severity-info/10 border border-severity-info/30",
};

// ============ Log Type Configurations ============

export const LOG_TYPE_CONFIG = {
  THINK:  { icon: Brain,         card: "border-primary/25 border-l-primary bg-primary/5 text-primary" },
  OUTPUT: { icon: MessageSquare, card: "border-primary/25 border-l-primary bg-primary/5 text-primary" },
  TOOL:   { icon: Wrench,        card: "border-severity-medium/30 border-l-severity-medium bg-severity-medium/5 text-severity-medium" },
  PHASE:  { icon: Target,        card: "border-brand-secondary/30 border-l-brand-secondary bg-brand-secondary/5 text-brand-secondary" },
  AGENT:  { icon: Zap,           card: "border-severity-low/30 border-l-severity-low bg-severity-low/5 text-severity-low" },
  VULN:   { icon: Bug,           card: "border-severity-critical/35 border-l-severity-critical bg-severity-critical/10 text-severity-critical" },
  CRITIC: { icon: Shield,        card: "border-brand-secondary/35 border-l-brand-secondary bg-brand-secondary/5 text-brand-secondary" },
  VERIFY: { icon: ShieldCheck,   card: "border-emerald-500/30 border-l-emerald-500 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300" },
  SLICE:  { icon: Layers3,       card: "border-primary/25 border-l-primary bg-primary/5 text-primary" },
  BOARD:  { icon: ClipboardList, card: "border-brand-secondary/25 border-l-brand-secondary bg-brand-secondary/5 text-brand-secondary" },
  INFO:   { icon: Terminal,      card: "border-border border-l-muted-foreground bg-card text-muted-foreground" },
  WARN:   { icon: AlertTriangle, card: "border-severity-medium/35 border-l-severity-medium bg-severity-medium/10 text-severity-medium" },
  ERROR:  { icon: CircleAlert,   card: "border-severity-critical/40 border-l-severity-critical bg-severity-critical/10 text-severity-critical" },
};
