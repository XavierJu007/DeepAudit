import { useState, type MouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";

const OBSIDIAN_FINDINGS = [
  {
    id: "sqli",
    channel: "CH 01 // AST",
    nodeLabel: "AST",
    nodeDetail: "Symbol & call graph",
    beamColor: "#828FFF",
    title: "SQL Injection · parameterized query",
    location: "db/queries.py:42",
    severity: "Critical",
    severityClass: "bg-severity-critical",
    severityTextClass: "text-severity-critical",
    status: "Grounded",
    hunk: "@@ -40,3 +40,3 @@",
    removed: `-  cursor.execute(f"SELECT * FROM users WHERE id = {uid}")`,
    added: `+  cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))`,
  },
  {
    id: "ssrf",
    channel: "CH 02 // TAINT",
    nodeLabel: "Cross-File Taint",
    nodeDetail: "Source → sink trace",
    beamColor: "#E2E8F0",
    title: "SSRF Redirect · outbound allowlist",
    location: "api/webhook.py:118",
    severity: "High",
    severityClass: "bg-severity-high",
    severityTextClass: "text-severity-high",
    status: "Re-anchored",
    hunk: "@@ -116,3 +116,3 @@",
    removed: `-  return httpx.get(payload.callback_url)`,
    added: `+  return httpx.get(verify_allowed_host(payload.callback_url))`,
  },
  {
    id: "path",
    channel: "CH 03 // PROOF",
    nodeLabel: "Disk Proof",
    nodeDetail: "Exact hunk anchor",
    beamColor: "#F59E0B",
    title: "Path Traversal · canonical root check",
    location: "core/export.py:77",
    severity: "Medium",
    severityClass: "bg-warning",
    severityTextClass: "text-warning",
    status: "Needs review",
    hunk: "@@ -75,3 +75,3 @@",
    removed: `-  target = EXPORT_DIR / req.filename`,
    added: `+  target = resolve_within(EXPORT_DIR, req.filename)`,
  },
] as const;

const PRISM_TICKS = Array.from({ length: 36 }, (_, idx) => {
  const angle = (idx * 10 * Math.PI) / 180;
  const isMajor = idx % 3 === 0;
  const inner = isMajor ? 77.5 : 81.5;
  const outer = 86;
  return {
    idx,
    isMajor,
    x1: Number((248 + Math.cos(angle) * inner).toFixed(2)),
    y1: Number((99 + Math.sin(angle) * inner).toFixed(2)),
    x2: Number((248 + Math.cos(angle) * outer).toFixed(2)),
    y2: Number((99 + Math.sin(angle) * outer).toFixed(2)),
  };
});

export function ObsidianAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [pointerTilt, setPointerTilt] = useState(0);
  const activeFinding = OBSIDIAN_FINDINGS[selectedIndex] ?? OBSIDIAN_FINDINGS[0];

  const handleChamberPointerMove = (e: MouseEvent<HTMLDivElement>) => {
    if (
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ) {
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.height <= 0) return;
    const normalized = ((e.clientY - rect.top) / rect.height) * 2 - 1;
    setPointerTilt(Math.max(-1, Math.min(1, normalized)));
  };

  const rayShift = pointerTilt * 8 + (selectedIndex - 1) * 4;
  const entryY = 99 + rayShift * 0.28;
  const entryX = 248 - ((entryY - 44) / 90) * 44;
  const beamTargets = [
    { exitX: 268, exitY: 84, nodeX: 396, nodeY: 44 },
    { exitX: 275, exitY: 99, nodeX: 396, nodeY: 99 },
    { exitX: 282, exitY: 114, nodeX: 396, nodeY: 154 },
  ] as const;

  return (
    <section
      data-auth-stage="tactical"
      data-sl-track
      className={cn(
        "sl-panel relative w-full overflow-hidden rounded-[10px] border border-border-strong/60 bg-card shadow-[inset_0_1px_0_rgb(255_255_255_/_0.07),0_28px_64px_rgb(0_0_0_/_0.68)]",
        className,
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 z-[2] h-px"
        style={{
          background:
            "linear-gradient(90deg, transparent 4%, hsl(var(--primary) / 0.72) 38%, rgb(226 232 240 / 0.42) 55%, transparent 96%)",
        }}
      />

      {/* Top editorial band */}
      <div className="relative z-[1] px-5 pt-4 sm:px-6 sm:pt-5">
        <div className="flex items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-2 font-mono text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
            <span aria-hidden="true" className="h-1.5 w-1.5 shrink-0 bg-primary" />
            <span className="truncate text-foreground/90">OPTICS 04 // OBSIDIAN ENGINE</span>
            <span aria-hidden="true" className="hidden h-3 w-px bg-border sm:inline" />
            <span className="hidden truncate font-sans text-[11px] font-medium normal-case tracking-[-0.01em] text-muted-foreground sm:inline">
              {t("common:authTacticalTitle", {
                defaultValue: "ShadowLens · Audit Triage",
              })}
            </span>
          </div>
        </div>

        <h2 className="mt-2.5 bg-gradient-to-b from-white via-[#E6E9F0] to-[#8C95A6] bg-clip-text text-[26px] font-semibold leading-[1.12] tracking-[-0.035em] text-transparent sm:text-[30px]">
          Inspect every line through an optical prism.
        </h2>
      </div>

      {/* Interactive dark-glass Optical Prism Refraction centerpiece */}
      <div
        onMouseMove={handleChamberPointerMove}
        onMouseLeave={() => setPointerTilt(0)}
        className="relative z-[1] mt-3 overflow-hidden border-y border-border/60 bg-[#050608]/85"
        style={{
          backgroundImage:
            "radial-gradient(ellipse at 44% 50%, hsl(var(--primary) / 0.14) 0%, transparent 62%)",
        }}
      >
        <svg
          data-optical-prism="true"
          viewBox="0 0 560 198"
          aria-hidden="true"
          className="block h-auto w-full select-none"
        >
          <defs>
            <linearGradient id="sl-prism-incident" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="rgba(226,232,240,0.08)" />
              <stop offset="55%" stopColor="rgba(241,245,249,0.72)" />
              <stop offset="100%" stopColor="#FFFFFF" />
            </linearGradient>
            <linearGradient id="sl-prism-face-left" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="rgba(255,255,255,0.16)" />
              <stop offset="100%" stopColor="rgba(15,18,26,0.78)" />
            </linearGradient>
            <linearGradient id="sl-prism-face-right" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="rgba(130,143,255,0.14)" />
              <stop offset="100%" stopColor="rgba(10,12,18,0.88)" />
            </linearGradient>
            <radialGradient id="sl-prism-core-halo" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor={activeFinding.beamColor} stopOpacity="0.22" />
              <stop offset="100%" stopColor={activeFinding.beamColor} stopOpacity="0" />
            </radialGradient>
            <filter id="sl-prism-glow" x="-30%" y="-60%" width="160%" height="220%">
              <feGaussianBlur stdDeviation="2.6" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <pattern id="sl-prism-grid" width="20" height="20" patternUnits="userSpaceOnUse">
              <circle cx="1" cy="1" r="0.6" fill="rgba(226,232,240,0.08)" />
            </pattern>
          </defs>

          <rect x="0" y="0" width="560" height="198" fill="url(#sl-prism-grid)" />
          <circle cx="248" cy="99" r="72" fill="url(#sl-prism-core-halo)" />

          {/* Concentric Leica aperture rings & radial graduation ticks */}
          <circle cx="248" cy="99" r="44" fill="none" stroke="rgba(226,232,240,0.07)" strokeWidth="0.6" />
          <circle cx="248" cy="99" r="66" fill="none" stroke="rgba(226,232,240,0.055)" strokeWidth="0.6" />
          <circle cx="248" cy="99" r="86" fill="none" stroke="rgba(226,232,240,0.045)" strokeWidth="0.6" />
          <g stroke="rgba(226,232,240,0.16)" strokeWidth="0.6">
            {PRISM_TICKS.map((tick) => (
              <line
                key={tick.idx}
                x1={tick.x1}
                y1={tick.y1}
                x2={tick.x2}
                y2={tick.y2}
                strokeOpacity={tick.isMajor ? 0.9 : 0.42}
              />
            ))}
          </g>

          {/* Subtle optical axis */}
          <line x1="16" y1="99" x2="210" y2="99" stroke="rgba(226,232,240,0.09)" strokeWidth="0.6" strokeDasharray="3 3" />

          {/* Incident crisp white/silver light ray */}
          <line
            x1="16"
            y1={108 + rayShift * 0.9}
            x2={entryX}
            y2={entryY}
            stroke="url(#sl-prism-incident)"
            strokeWidth="1.8"
            className="transition-all duration-200 motion-reduce:transition-none"
          />
          <line
            x1="16"
            y1={108 + rayShift * 0.9}
            x2={entryX}
            y2={entryY}
            stroke="#FFFFFF"
            strokeWidth="0.9"
            filter="url(#sl-prism-glow)"
            opacity="0.7"
            className="transition-all duration-200 motion-reduce:transition-none"
          />

          {/* Faceted crystal prism */}
          <polygon
            points="248,44 204,134 241,134"
            fill="url(#sl-prism-face-left)"
            stroke="rgba(226,232,240,0.28)"
            strokeWidth="0.7"
          />
          <polygon
            points="248,44 241,134 292,134"
            fill="url(#sl-prism-face-right)"
            stroke="rgba(226,232,240,0.24)"
            strokeWidth="0.7"
          />
          <polygon
            points="248,44 204,134 292,134"
            fill="none"
            stroke="rgba(241,245,249,0.45)"
            strokeWidth="0.95"
          />

          {/* Internal dispersion caustic fan */}
          {OBSIDIAN_FINDINGS.map((finding, idx) => {
            const target = beamTargets[idx];
            const isActive = idx === selectedIndex;
            return (
              <line
                key={`inner-${finding.id}`}
                x1={entryX}
                y1={entryY}
                x2={target.exitX}
                y2={target.exitY}
                stroke={finding.beamColor}
                strokeWidth={isActive ? 1.5 : 0.7}
                opacity={isActive ? 0.92 : 0.25}
                className="transition-all duration-200 motion-reduce:transition-none"
              />
            );
          })}

          {/* Prism entry point glint */}
          <circle
            cx={entryX}
            cy={entryY}
            r="2.4"
            fill="#FFFFFF"
            filter="url(#sl-prism-glow)"
            className="transition-all duration-200 motion-reduce:transition-none"
          />

          {/* 3 spectral refracted audit beams & callout nodes */}
          {OBSIDIAN_FINDINGS.map((finding, idx) => {
            const target = beamTargets[idx];
            const isActive = idx === selectedIndex;
            const nodeY = target.nodeY + pointerTilt * (idx - 1) * 2;
            return (
              <g key={finding.id}>
                <line
                  data-prism-beam={idx}
                  data-active={isActive ? "true" : "false"}
                  x1={target.exitX}
                  y1={target.exitY}
                  x2={target.nodeX}
                  y2={nodeY}
                  stroke={finding.beamColor}
                  strokeWidth={isActive ? 2.1 : 0.9}
                  strokeOpacity={isActive ? 1 : 0.28}
                  filter={isActive ? "url(#sl-prism-glow)" : undefined}
                  className="transition-all duration-200 motion-reduce:transition-none"
                />
                <line
                  x1={target.nodeX}
                  y1={nodeY}
                  x2={412}
                  y2={nodeY}
                  stroke={finding.beamColor}
                  strokeWidth="0.7"
                  strokeOpacity={isActive ? 0.85 : 0.22}
                  className="transition-all duration-200 motion-reduce:transition-none"
                />
                <rect
                  x={target.nodeX - 3}
                  y={nodeY - 3}
                  width="6"
                  height="6"
                  fill={isActive ? finding.beamColor : "#0A0B0F"}
                  stroke={finding.beamColor}
                  strokeWidth="1"
                  strokeOpacity={isActive ? 1 : 0.45}
                  className="transition-all duration-200 motion-reduce:transition-none"
                />
                <text
                  x="420"
                  y={nodeY - 1}
                  fill={isActive ? "#F8FAFC" : "#94A3B8"}
                  fontSize="11.5"
                  fontWeight="600"
                  style={{ fontFamily: "var(--font-ui)" }}
                >
                  {finding.nodeLabel}
                </text>
                <text
                  x="420"
                  y={nodeY + 12}
                  fill={isActive ? finding.beamColor : "#64748B"}
                  fontSize="9"
                  style={{ fontFamily: "var(--font-code)" }}
                >
                  {finding.nodeDetail}
                </text>
              </g>
            );
          })}

          <text
            x="18"
            y="182"
            fill="rgba(148,163,184,0.68)"
            fontSize="8.5"
            letterSpacing="0.14em"
            style={{ fontFamily: "var(--font-code)" }}
          >
            INCIDENT // SRC
          </text>
        </svg>

        <div className="flex items-center justify-between gap-2 border-t border-border/60 bg-[#07080B]/90 px-3.5 py-1.5 font-mono text-[10px] tabular-nums tracking-[0.12em] text-muted-foreground">
          <span>f/1.4 · 0.3s · 0% FP</span>
          <span style={{ color: activeFinding.beamColor }}>{activeFinding.channel}</span>
        </div>
      </div>

      {/* Compact recessed grounded triage dock */}
      <div role="listbox" aria-label="Audit triage preview" className="relative z-[1] divide-y divide-border/70">
        {OBSIDIAN_FINDINGS.map((finding, idx) => {
          const isSelected = idx === selectedIndex;
          return (
            <button
              key={finding.id}
              type="button"
              role="option"
              aria-selected={isSelected}
              data-finding-index={idx}
              data-highlighted={isSelected ? "true" : "false"}
              onMouseEnter={() => setSelectedIndex(idx)}
              onFocus={() => setSelectedIndex(idx)}
              onClick={() => setSelectedIndex(idx)}
              className={cn(
                "flex w-full items-center justify-between gap-3 px-4 py-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-primary sm:px-5",
                isSelected ? "bg-surface-selected" : "hover:bg-surface-hover/60",
              )}
            >
              <div className="flex min-w-0 items-center gap-2.5">
                <span
                  aria-hidden="true"
                  className={cn(
                    "h-1.5 w-1.5 shrink-0 transition-colors",
                    isSelected ? "bg-primary shadow-[0_0_8px_hsl(var(--primary)/0.65)]" : finding.severityClass,
                  )}
                />
                <span
                  className={cn(
                    "truncate text-xs font-medium tracking-[-0.01em]",
                    isSelected ? "text-foreground" : "text-muted-foreground",
                  )}
                >
                  {finding.title}
                </span>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <span className="hidden font-mono text-[10px] tabular-nums text-muted-foreground sm:inline">
                  {finding.location}
                </span>
                <span className={cn("text-[11px] font-medium", finding.severityTextClass)}>
                  {finding.severity}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Live 2-line disk-anchored unified diff preview */}
      <div className="relative z-[1] border-t border-border bg-surface-sunken/85 px-4 py-3 sm:px-5">
        <div className="mb-1.5 flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2 font-mono text-[10px] text-muted-foreground">
            <span className="truncate text-foreground">{activeFinding.location}</span>
            <span aria-hidden="true" className="text-border-strong">·</span>
            <span className="tabular-nums">{activeFinding.hunk}</span>
          </div>
          <span className="inline-flex shrink-0 items-center gap-1.5 font-mono text-[10px] font-medium text-primary">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary" />
            {activeFinding.status}
          </span>
        </div>
        <div className="overflow-x-auto rounded-[4px] bg-background/70 font-mono text-[11px] leading-relaxed">
          <div className="whitespace-pre bg-diff-remove-bg px-3 py-1 text-diff-remove">
            {activeFinding.removed}
          </div>
          <div className="whitespace-pre bg-diff-add-bg px-3 py-1 text-diff-add">
            {activeFinding.added}
          </div>
        </div>
      </div>

      {/* Quiet Linear telemetry footer */}
      <div className="relative z-[1] flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-2.5 text-[11px] text-muted-foreground sm:px-5">
        <div className="flex items-center gap-3 tabular-nums">
          <span>
            <strong className="font-medium text-foreground">06</strong>{" "}
            {t("common:authTacticalPhases", { defaultValue: "phases" })}
          </span>
          <span aria-hidden="true" className="h-3 w-px bg-border" />
          <span>
            <strong className="font-medium text-foreground">20+</strong>{" "}
            {t("common:authTacticalProviders", { defaultValue: "providers" })}
          </span>
          <span aria-hidden="true" className="hidden h-3 w-px bg-border sm:inline" />
          <span className="hidden sm:inline">Disk-anchored</span>
        </div>
        <span className="inline-flex items-center gap-1.5 font-mono text-[10px] tabular-nums text-muted-foreground">
          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary" />
          0.3s
        </span>
      </div>
    </section>
  );
}
