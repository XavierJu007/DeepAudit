/**
 * Optical Launchpad (Splash Screen)
 * Instant, theme-adaptive entry point for the ShadowLens AgentAudit workbench.
 */

import { useState, useRef, useCallback, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ArrowRight, ClipboardList, CornerDownLeft, Terminal, X } from "lucide-react";
import { ShadowLensLogo, ShadowLensWordmark } from "@/assets/brand/ShadowLensLogo";
import { Button } from "@/components/ui/button";
import { version } from "../../../../package.json";

interface SplashScreenProps {
  onComplete: () => void;
}

interface CommandRecord {
  id: number;
  input: string;
  output?: string;
  isError?: boolean;
}

const HELP_TEXT = [
  "Available commands:",
  "  audit, start, scan  - Start a new Agent security audit",
  "  tasks, recent       - View audit task history",
  "  help                - Show available commands",
  "  clear               - Clear command output",
].join("\n");

export function SplashScreen({ onComplete }: SplashScreenProps) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [commandHistory, setCommandHistory] = useState<CommandRecord[]>([]);
  const [currentInput, setCurrentInput] = useState("");
  const nextIdRef = useRef(1);
  const inputRef = useRef<HTMLInputElement>(null);
  const outputRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (outputRef.current) {
      outputRef.current.scrollTop = outputRef.current.scrollHeight;
    }
  }, [commandHistory]);

  const executeCommand = useCallback(
    (rawCommand: string) => {
      const trimmed = rawCommand.trim();
      if (!trimmed) return;
      const normalized = trimmed.toLowerCase();

      if (normalized === "clear") {
        setCommandHistory([]);
        return;
      }

      if (normalized === "audit" || normalized === "start" || normalized === "scan") {
        setCommandHistory((prev) => [
          ...prev,
          { id: nextIdRef.current++, input: trimmed, output: "Opening audit configuration..." },
        ]);
        onComplete();
        return;
      }

      if (normalized === "tasks" || normalized === "recent") {
        setCommandHistory((prev) => [
          ...prev,
          { id: nextIdRef.current++, input: trimmed, output: "Opening audit task history..." },
        ]);
        navigate("/audit-tasks");
        return;
      }

      if (normalized === "help") {
        setCommandHistory((prev) => [
          ...prev,
          { id: nextIdRef.current++, input: trimmed, output: HELP_TEXT },
        ]);
        return;
      }

      setCommandHistory((prev) => [
        ...prev,
        {
          id: nextIdRef.current++,
          input: trimmed,
          output: `Command not found: ${normalized}. Type 'help' for available commands.`,
          isError: true,
        },
      ]);
    },
    [navigate, onComplete],
  );

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    executeCommand(currentInput);
    setCurrentInput("");
  };

  const subtitle = t("common:launchpadSubtitle", {
    defaultValue:
      "Precision multi-agent code security auditing with deterministic code intelligence and sandboxed verification.",
  });
  const startLabel = t("common:launchpadStartAudit", {
    defaultValue: "Start Security Audit",
  });
  const historyLabel = t("common:launchpadViewTasks", {
    defaultValue: "Audit History",
  });
  const commandPlaceholder = t("common:launchpadQuickCommandPlaceholder", {
    defaultValue: "Quick command: audit, tasks, help...",
  });

  return (
    <div className="splash-launchpad brand-backdrop relative flex min-h-dvh w-full flex-col overflow-y-auto text-foreground">
      <main className="relative z-10 flex flex-1 items-center justify-center px-4 py-12 sm:px-6">
        <section
          aria-label="ShadowLens Optical Launchpad"
          className="splash-decoration relative w-full max-w-[600px] px-6 py-10 text-center sm:px-10 sm:py-12"
        >
          {/* Brand Focal Point */}
          <div className="flex flex-col items-center">
            <div className="mb-5 inline-flex items-center justify-center rounded-2xl border border-border/80 bg-surface-sunken/70 p-3.5 shadow-sm">
              <ShadowLensLogo size={72} />
            </div>

            <ShadowLensWordmark className="font-display text-3xl font-semibold tracking-tight text-foreground sm:text-4xl" />

            <p className="mt-3 max-w-[460px] text-sm leading-relaxed text-muted-foreground sm:text-[15px]">
              {subtitle}
            </p>

            <div className="mt-3 inline-flex items-center gap-2 rounded-full border border-border/80 bg-surface-sunken/80 px-3 py-1 font-mono text-[11px] text-muted-foreground">
              <span aria-hidden="true" className="size-1.5 rounded-full bg-brand-secondary" />
              <span>v{version}</span>
              <span aria-hidden="true" className="text-border">·</span>
              <span>6-Phase Adversarial Engine</span>
            </div>
          </div>

          {/* Primary & Secondary Actions */}
          <div className="mt-8 flex flex-col items-center justify-center gap-3 sm:flex-row">
            <Button
              type="button"
              size="lg"
              onClick={onComplete}
              className="w-full gap-2 px-6 font-medium shadow-sm sm:w-auto"
            >
              <span>{startLabel}</span>
              <ArrowRight className="size-4" aria-hidden="true" />
            </Button>

            <Button
              type="button"
              size="lg"
              variant="outline"
              onClick={() => navigate("/audit-tasks")}
              className="w-full gap-2 border-border bg-card/70 px-5 text-foreground hover:bg-surface-hover sm:w-auto"
            >
              <ClipboardList className="size-4 text-muted-foreground" aria-hidden="true" />
              <span>{historyLabel}</span>
            </Button>
          </div>

          {/* Compact Quick-Command Bar */}
          <div className="mx-auto mt-8 w-full max-w-[440px] text-left">
            <form
              onSubmit={handleSubmit}
              className="flex items-center gap-2 rounded-lg border border-border bg-surface-sunken/90 px-3 py-2 font-mono text-xs transition-colors focus-within:border-primary/60 focus-within:ring-2 focus-within:ring-primary/20"
            >
              <Terminal className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
              <input
                ref={inputRef}
                type="text"
                value={currentInput}
                onChange={(e) => setCurrentInput(e.target.value)}
                placeholder={commandPlaceholder}
                aria-label={commandPlaceholder}
                spellCheck={false}
                autoComplete="off"
                className="min-w-0 flex-1 bg-transparent font-mono text-xs text-foreground placeholder:text-muted-foreground focus:outline-none"
              />
              <button
                type="submit"
                aria-label="Run command"
                className="inline-flex size-6 shrink-0 items-center justify-center rounded border border-border/80 bg-card text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground"
              >
                <CornerDownLeft className="size-3" aria-hidden="true" />
              </button>
            </form>

            {commandHistory.length > 0 && (
              <div className="mt-2.5 overflow-hidden rounded-lg border border-border bg-surface-sunken/95 font-mono text-xs">
                <div className="flex items-center justify-between border-b border-border/80 bg-card/60 px-3 py-1.5 text-[11px] text-muted-foreground">
                  <span>Output</span>
                  <button
                    type="button"
                    onClick={() => setCommandHistory([])}
                    aria-label="Clear command output"
                    className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-muted-foreground transition-colors hover:bg-surface-hover hover:text-foreground"
                  >
                    <X className="size-3" aria-hidden="true" />
                    <span>Clear</span>
                  </button>
                </div>
                <div
                  ref={outputRef}
                  role="log"
                  aria-live="polite"
                  className="custom-scrollbar max-h-44 space-y-2 overflow-y-auto p-3"
                >
                  {commandHistory.map((entry) => (
                    <div key={entry.id} className="space-y-1">
                      <div className="flex items-center gap-1.5 text-foreground">
                        <span className="text-primary" aria-hidden="true">$</span>
                        <span>{entry.input}</span>
                      </div>
                      {entry.output && (
                        <pre
                          className={`whitespace-pre-wrap pl-4 font-mono text-[11px] leading-relaxed ${
                            entry.isError ? "text-severity-critical" : "text-muted-foreground"
                          }`}
                        >
                          {entry.output}
                        </pre>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}

export default SplashScreen;
