import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { ArcadePixelBattle } from "@/components/theme/ArcadePixelBattle";
import { DotMatrixBar } from "@/components/theme/DotMatrixDisplay";
import {
  NixieTubeClock,
  NixieTubeNumber,
} from "@/components/theme/NixieTubeDisplay";
import {
  PixelCoin,
  PixelShield,
  PixelSpark,
} from "@/components/theme/PixelIcons";
import { playThemeSfx } from "@/shared/audio/themeSfx";
import type { ThemeName } from "@/shared/config/themes";
import { cn } from "@/shared/utils/utils";

const PIPELINE_PHASES = [
  { index: "01", name: "Baseline" },
  { index: "02", name: "Architect" },
  { index: "03", name: "Hunt" },
  { index: "04", name: "Critic" },
  { index: "05", name: "Verify" },
  { index: "06", name: "Report" },
] as const;

const NIXIE_CAPABILITIES = [
  {
    title: "Tree-sitter AST",
    detail: "Symbol & call-graph grounding",
  },
  {
    title: "SQLite FTS5",
    detail: "Deterministic hybrid code index",
  },
  {
    title: "HardGate",
    detail: "Adversarial finding validation",
  },
  {
    title: "AGPL-3.0 Isolation",
    detail: "Clean core & extension boundary",
  },
] as const;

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
    badgeClass: "border-severity-critical/30 bg-severity-critical/10 text-severity-critical",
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
    badgeClass: "border-severity-high/30 bg-severity-high/10 text-severity-high",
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
    badgeClass: "border-warning/30 bg-warning/10 text-warning",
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

const DAYLIGHT_INDEX_ITEMS = [
  {
    index: "01",
    label: "AST Index",
    detail: "Tree-sitter + FTS5",
    location: "auth/session.py:88",
    cwe: "CWE-384",
    stamp: "Verified on disk",
    removed: `-  session.bind(request.cookies.get("sid"))`,
    added: `+  session.rotate_and_bind(verify_csrf(request))`,
    note: "Session identifier is rotated immediately after credential verification, preventing fixation across privilege boundaries.",
  },
  {
    index: "02",
    label: "Adversarial",
    detail: "Critic / Verifier",
    location: "api/orders.py:134",
    cwe: "CWE-639",
    stamp: "Verified on disk",
    removed: `-  return db.query(Order).get(order_id)`,
    added: `+  return db.query(Order).filter_by(id=order_id, owner=user.id).one()`,
    note: "Adversarial Critic confirms ownership scoping is enforced on the exact data-access query path.",
  },
  {
    index: "03",
    label: "HardGate",
    detail: "Disk-anchored proof",
    location: "core/storage.py:61",
    cwe: "CWE-22",
    stamp: "Verified on disk",
    removed: `-  return open(BASE_DIR / user_path, "rb").read()`,
    added: `+  return open(resolve_within(BASE_DIR, user_path), "rb").read()`,
    note: "Every reported line span is re-checked directly against disk contents before leaving the pipeline.",
  },
  {
    index: "04",
    label: "Patch Diff",
    detail: "Exact line hunk",
    location: "net/fetch.py:49",
    cwe: "CWE-918",
    stamp: "Verified on disk",
    removed: `-  return client.get(request.args["target"])`,
    added: `+  return client.get(assert_public_host(request.args["target"]))`,
    note: "Minimal unified patch hunks align directly with the verified vulnerable statement and surrounding guards.",
  },
] as const;

const DAYLIGHT_STRATA_GEOMETRY = [
  { y: 33, exitY: 65, ctrlX1: 165, ctrlX2: 198 },
  { y: 69, exitY: 79, ctrlX1: 165, ctrlX2: 198 },
  { y: 105, exitY: 95, ctrlX1: 165, ctrlX2: 198 },
  { y: 141, exitY: 109, ctrlX1: 165, ctrlX2: 198 },
] as const;

function FolioRegistrationMarks() {
  return (
    <>
      <span aria-hidden="true" className="pointer-events-none absolute -left-[5px] -top-[5px] z-[3] h-[9px] w-[9px]">
        <span className="absolute left-0 top-[4px] h-px w-[9px] bg-border-strong/75" />
        <span className="absolute left-[4px] top-0 h-[9px] w-px bg-border-strong/75" />
      </span>
      <span aria-hidden="true" className="pointer-events-none absolute -right-[5px] -top-[5px] z-[3] h-[9px] w-[9px]">
        <span className="absolute left-0 top-[4px] h-px w-[9px] bg-border-strong/75" />
        <span className="absolute left-[4px] top-0 h-[9px] w-px bg-border-strong/75" />
      </span>
      <span aria-hidden="true" className="pointer-events-none absolute -bottom-[5px] -left-[5px] z-[3] h-[9px] w-[9px]">
        <span className="absolute left-0 top-[4px] h-px w-[9px] bg-border-strong/75" />
        <span className="absolute left-[4px] top-0 h-[9px] w-px bg-border-strong/75" />
      </span>
      <span aria-hidden="true" className="pointer-events-none absolute -bottom-[5px] -right-[5px] z-[3] h-[9px] w-[9px]">
        <span className="absolute left-0 top-[4px] h-px w-[9px] bg-border-strong/75" />
        <span className="absolute left-[4px] top-0 h-[9px] w-px bg-border-strong/75" />
      </span>
    </>
  );
}

const WORLDLINE_INITIAL = "1.048596";
const WORLDLINE_DIGIT_POSITIONS = [0, 2, 3, 4, 5, 6, 7] as const;
const WORLDLINE_ROLL_TICKS = 9;
const WORLDLINE_TICK_MS = 84;
const WORLDLINE_SETTLE_MS = 760;

function formatUtcOffsetLabel(): string {
  const totalMinutes = -new Date().getTimezoneOffset();
  const sign = totalMinutes >= 0 ? "+" : "-";
  const abs = Math.abs(totalMinutes);
  const hours = String(Math.floor(abs / 60)).padStart(2, "0");
  const minutes = String(abs % 60).padStart(2, "0");
  return `UTC${sign}${hours}:${minutes}`;
}

function generateWorldlineTarget(previous: string): string {
  let candidate = previous;
  let attempts = 0;
  while (candidate === previous && attempts < 6) {
    const integerPart = Math.random() < 0.28 ? "1" : "0";
    const frac = String(Math.floor(Math.random() * 1000000)).padStart(6, "0");
    candidate = `${integerPart}.${frac}`;
    attempts += 1;
  }
  return candidate;
}

function BrassScrew({ className }: { className?: string }) {
  return (
    <svg
      width={10}
      height={10}
      viewBox="0 0 10 10"
      aria-hidden="true"
      className={cn("pointer-events-none select-none", className)}
    >
      <circle
        cx={5}
        cy={5}
        r={4}
        fill="hsl(var(--nixie-brass) / 0.2)"
        stroke="hsl(var(--nixie-brass) / 0.68)"
        strokeWidth="0.9"
      />
      <line
        x1={2.4}
        y1={7.4}
        x2={7.6}
        y2={2.6}
        stroke="hsl(var(--nixie-brass) / 0.85)"
        strokeWidth="1"
        strokeLinecap="round"
      />
    </svg>
  );
}

function ArcadeAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();

  return (
    <section
      data-auth-stage="arcade"
      data-sl-track
      className={cn(
        "sl-panel relative w-full border-2 border-[#5B4F43] bg-[#1D1B26] p-4 sm:p-5 shadow-[inset_0_0_0_2px_#121118,inset_0_0_0_3px_hsl(40_45%_72%_/_0.45),4px_4px_0_#07060B]",
        className,
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      {/* Gold pixel dialog rivets */}
      <span aria-hidden="true" className="pointer-events-none absolute left-2 top-2 h-1.5 w-1.5 bg-[#F2B84B]" />
      <span aria-hidden="true" className="pointer-events-none absolute right-2 top-2 h-1.5 w-1.5 bg-[#F2B84B]" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-2 left-2 h-1.5 w-1.5 bg-[#F2B84B]" />
      <span aria-hidden="true" className="pointer-events-none absolute bottom-2 right-2 h-1.5 w-1.5 bg-[#F2B84B]" />

      {/* Cozy Eastward RPG marquee header */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b-2 border-[#5B4F43] pb-2.5">
        <div className="inline-flex items-center gap-2 border-2 border-[#D8C297]/55 bg-[#121118] px-2.5 py-1 shadow-[2px_2px_0_#07060B]">
          <PixelCoin className="h-3.5 w-3.5 shrink-0 text-[#F2B84B]" />
          <span className="font-display text-[10px] sm:text-[11px] font-semibold uppercase tracking-wider text-[#F6ECD9]">
            {t("common:authArcadeCabinetHeader", {
              defaultValue: "INSERT COIN · CODE AUDIT CABINET",
            })}
          </span>
          <PixelSpark className="h-3 w-3 shrink-0 text-[#52C78B]" />
          <span
            aria-hidden="true"
            className="sl-arcade-blink inline-block h-2.5 w-1.5 bg-[#F2B84B]"
          />
        </div>
        <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-[#D8C297]">
          LV.06
        </span>
      </div>

      {/* Interactive Eastward 16-bit night-alley battle */}
      <ArcadePixelBattle />

      {/* RPG HP / EXP readout strip */}
      <div className="mt-3 grid grid-cols-2 gap-3 border-2 border-[#5B4F43] bg-[#121118]/90 px-3 py-2">
        <div className="space-y-1">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
            <span className="font-semibold text-[#52C78B]">HP</span>
            <span className="tabular-nums text-[#F6ECD9]">96/100</span>
          </div>
          <DotMatrixBar value={96} max={100} segments={10} tone="secondary" label="HP" />
        </div>
        <div className="space-y-1">
          <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider">
            <span className="font-semibold text-[#F2B84B]">EXP</span>
            <span className="tabular-nums text-[#F6ECD9]">84%</span>
          </div>
          <DotMatrixBar value={84} max={100} segments={10} tone="primary" label="EXP" />
        </div>
      </div>

      {/* 3-item warm parchment-beveled RPG feature strip */}
      <div className="mt-3 grid grid-cols-3 gap-2">
        <div className="flex items-center justify-center gap-1.5 border-2 border-[#5B4F43] bg-[#121118]/85 px-2 py-2 shadow-[2px_2px_0_#07060B]">
          <PixelShield className="h-3.5 w-3.5 shrink-0 text-[#52C78B]" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-[#F6ECD9]">
            {t("common:authArcadeChipAst", { defaultValue: "AST SCAN" })}
          </span>
        </div>
        <div className="flex items-center justify-center gap-1.5 border-2 border-[#5B4F43] bg-[#121118]/85 px-2 py-2 shadow-[2px_2px_0_#07060B]">
          <PixelSpark className="h-3.5 w-3.5 shrink-0 text-[#F2B84B]" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-[#F6ECD9]">
            {t("common:authArcadeChipMultiAgent", { defaultValue: "6-PHASE AI" })}
          </span>
        </div>
        <div className="flex items-center justify-center gap-1.5 border-2 border-[#5B4F43] bg-[#121118]/85 px-2 py-2 shadow-[2px_2px_0_#07060B]">
          <PixelCoin className="h-3.5 w-3.5 shrink-0 text-[#F2B84B]" />
          <span className="truncate font-display text-[10px] font-semibold uppercase tracking-wide text-[#F6ECD9]">
            {t("common:authArcadeChipSandbox", { defaultValue: "SANDBOX POC" })}
          </span>
        </div>
      </div>
    </section>
  );
}

function ObsidianAuthStage({ className }: { className?: string }) {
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
          <kbd className="shrink-0 rounded-[4px] border border-border-strong/60 bg-surface-raised px-1.5 py-0.5 font-mono text-[10px] font-medium text-muted-foreground shadow-[inset_0_-1px_0_rgb(0_0_0_/_0.45)]">
            ⌘K
          </kbd>
        </div>

        <h2 className="mt-2.5 bg-gradient-to-b from-white via-[#E6E9F0] to-[#8C95A6] bg-clip-text text-[26px] font-semibold leading-[1.12] tracking-[-0.035em] text-transparent sm:text-[30px]">
          Inspect every line through an optical prism.
        </h2>
      </div>

      {/* Interactive dark-glass Optical Prism Refraction centerpiece */}
      <div
        onMouseMove={handleChamberPointerMove}
        onMouseLeave={() => setPointerTilt(0)}
        className="relative z-[1] mx-5 my-3.5 overflow-hidden rounded-[6px] border border-border/80 bg-[#050608] sm:mx-6"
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
      <div role="listbox" aria-label="Audit triage preview" className="relative z-[1] divide-y divide-border/70 border-t border-border">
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
                <span className={cn("rounded-[3px] border px-1.5 py-0.5 text-[10px] font-medium", finding.badgeClass)}>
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
          <span className="shrink-0 rounded-[4px] border border-primary/35 bg-primary/10 px-2 py-0.5 font-mono text-[10px] font-medium text-primary">
            {activeFinding.status}
          </span>
        </div>
        <div className="overflow-x-auto rounded-[4px] border border-border bg-background/80 font-mono text-[11px] leading-relaxed">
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
        <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-border bg-surface-raised px-2 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-primary" />
          0.3s
        </span>
      </div>
    </section>
  );
}

function NixieAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();
  const [mode, setMode] = useState<"clock" | "worldline">("clock");
  const [worldlineDisplay, setWorldlineDisplay] = useState(WORLDLINE_INITIAL);
  const [isRolling, setIsRolling] = useState(false);

  const isRollingRef = useRef(false);
  const worldlineRef = useRef(WORLDLINE_INITIAL);
  const rollIntervalRef = useRef<number | null>(null);
  const rollTimeoutRef = useRef<number | null>(null);

  const utcOffsetLabel = useMemo(() => formatUtcOffsetLabel(), []);

  const clearRollTimers = () => {
    if (rollIntervalRef.current !== null) {
      window.clearInterval(rollIntervalRef.current);
      rollIntervalRef.current = null;
    }
    if (rollTimeoutRef.current !== null) {
      window.clearTimeout(rollTimeoutRef.current);
      rollTimeoutRef.current = null;
    }
  };

  useEffect(() => {
    return () => {
      clearRollTimers();
      isRollingRef.current = false;
    };
  }, []);

  const settleWorldline = (target: string) => {
    clearRollTimers();
    worldlineRef.current = target;
    setWorldlineDisplay(target);
    isRollingRef.current = false;
    setIsRolling(false);
    playThemeSfx("nixie", "click");
  };

  const triggerWorldlineShift = () => {
    if (isRollingRef.current) return;

    const target = generateWorldlineTarget(worldlineRef.current);
    setMode("worldline");
    clearRollTimers();
    playThemeSfx("nixie", "confirm");

    const reducedMotion =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (reducedMotion) {
      settleWorldline(target);
      return;
    }

    isRollingRef.current = true;
    setIsRolling(true);

    let tick = 0;
    const renderRollFrame = (lockedCount: number) => {
      const chars = target.split("");
      for (let i = 0; i < WORLDLINE_DIGIT_POSITIONS.length; i += 1) {
        const pos = WORLDLINE_DIGIT_POSITIONS[i];
        if (i >= lockedCount) {
          chars[pos] = String(Math.floor(Math.random() * 10));
        }
      }
      setWorldlineDisplay(chars.join(""));
    };

    renderRollFrame(0);
    rollIntervalRef.current = window.setInterval(() => {
      tick += 1;
      const lockedCount = Math.floor(
        (tick / WORLDLINE_ROLL_TICKS) * WORLDLINE_DIGIT_POSITIONS.length,
      );
      if (tick >= WORLDLINE_ROLL_TICKS) {
        settleWorldline(target);
        return;
      }
      renderRollFrame(lockedCount);
    }, WORLDLINE_TICK_MS);

    rollTimeoutRef.current = window.setTimeout(() => {
      if (isRollingRef.current) {
        settleWorldline(target);
      }
    }, WORLDLINE_SETTLE_MS);
  };

  const handleSelectClock = () => {
    clearRollTimers();
    isRollingRef.current = false;
    setIsRolling(false);
    setMode("clock");
  };

  const handleSelectWorldline = () => {
    setMode("worldline");
  };

  return (
    <section
      data-auth-stage="nixie"
      data-sl-track
      className={cn(
        "sl-panel sl-nixie-instrument relative w-full p-5 sm:p-6",
        className,
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      <BrassScrew className="absolute left-2.5 top-2.5" />
      <BrassScrew className="absolute right-2.5 top-2.5" />
      <BrassScrew className="absolute bottom-2.5 left-2.5" />
      <BrassScrew className="absolute bottom-2.5 right-2.5" />

      {/* Header nameplate with subtle brushed-brass serial plate */}
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[hsl(var(--nixie-brass)/0.36)] pb-3">
        <div className="min-w-0 space-y-1">
          <div className="inline-flex items-center gap-2 font-mono text-[10px] sm:text-[11px] font-semibold uppercase tracking-[0.16em] text-[hsl(var(--nixie-hot))]">
            <span
              aria-hidden="true"
              className="h-1.5 w-1.5 shrink-0 rounded-full bg-[hsl(var(--nixie-glow))] shadow-[0_0_8px_hsl(var(--nixie-glow)/0.9)]"
            />
            <span className="truncate">
              {t("common:authNixieTitle", {
                defaultValue: "SHADOWLENS // SERIES NX-18",
              })}
            </span>
          </div>
          <p className="max-w-[46ch] text-xs leading-relaxed text-muted-foreground">
            {t("common:authNixieSubtitle", {
              defaultValue:
                "Analog Nixie chronometer and deterministic 6-phase adversarial code audit workbench.",
            })}
          </p>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1">
          <span className="rounded-sm border border-[hsl(var(--nixie-brass)/0.5)] bg-surface-sunken/90 px-2 py-0.5 font-mono text-[10px] font-medium tabular-nums tracking-[0.12em] text-[hsl(var(--nixie-brass))]">
            SL-IN18 // REV 04
          </span>
          <span className="font-mono text-[9px] tabular-nums tracking-[0.12em] text-muted-foreground">
            {utcOffsetLabel}
          </span>
        </div>
      </div>

      {/* Smoked-glass IN-18 Nixie tube housing bay */}
      <div className="mt-4 rounded-md border border-[hsl(var(--nixie-brass)/0.34)] bg-surface-sunken/95 px-3 py-3 shadow-[inset_0_2px_14px_rgb(0_0_0_/_0.72)]">
        <div className="flex min-h-[126px] w-full flex-col items-center justify-center">
          <div className="w-full max-w-full overflow-x-auto py-1">
            <div className="mx-auto flex w-max items-center justify-center">
              {mode === "clock" ? (
                <NixieTubeClock size="lg" showSeconds className="shrink-0" />
              ) : (
                <button
                  type="button"
                  data-sfx="none"
                  data-rolling={isRolling ? "true" : "false"}
                  onClick={triggerWorldlineShift}
                  aria-label={t("common:authNixieShift", {
                    defaultValue: "SHIFT WORLDLINE",
                  })}
                  className="shrink-0 cursor-pointer rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[hsl(var(--nixie-brass))]"
                >
                  <NixieTubeNumber
                    value={worldlineDisplay}
                    size="lg"
                    ariaLabel={`${t("common:authNixieModeWorldline", {
                      defaultValue: "WORLDLINE DEMO",
                    })}: ${worldlineDisplay}`}
                  />
                </button>
              )}
            </div>
          </div>

          <div className="mt-1.5 flex h-4 items-center justify-center font-mono text-[9px] uppercase tracking-[0.18em]">
            {mode === "clock" ? (
              <span className="text-muted-foreground">
                {t("common:nixieClockLabel", { defaultValue: "LOCAL TIME" })}
              </span>
            ) : (
              <span className="text-[hsl(var(--nixie-brass))]">
                {t("common:authNixieWorldlineNote", {
                  defaultValue: "INTERACTIVE DIVERGENCE DEMO",
                })}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Brass rocker controls */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex items-center gap-1.5">
          <button
            type="button"
            aria-pressed={mode === "clock"}
            onClick={handleSelectClock}
            className={cn(
              "rounded-sm border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[hsl(var(--nixie-brass))]",
              mode === "clock"
                ? "border-[hsl(var(--nixie-brass))] bg-[hsl(var(--nixie-brass)/0.18)] text-[hsl(var(--nixie-hot))] shadow-[inset_0_1px_0_rgb(255_235_195_/_0.2)]"
                : "border-border bg-surface-sunken/85 text-muted-foreground hover:border-[hsl(var(--nixie-brass)/0.65)] hover:text-foreground",
            )}
          >
            [{t("common:authNixieModeClock", { defaultValue: "CLOCK" })}]
          </button>
          <button
            type="button"
            aria-pressed={mode === "worldline"}
            onClick={handleSelectWorldline}
            className={cn(
              "rounded-sm border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[hsl(var(--nixie-brass))]",
              mode === "worldline"
                ? "border-[hsl(var(--nixie-brass))] bg-[hsl(var(--nixie-brass)/0.18)] text-[hsl(var(--nixie-hot))] shadow-[inset_0_1px_0_rgb(255_235_195_/_0.2)]"
                : "border-border bg-surface-sunken/85 text-muted-foreground hover:border-[hsl(var(--nixie-brass)/0.65)] hover:text-foreground",
            )}
          >
            [{t("common:authNixieModeWorldline", { defaultValue: "WORLDLINE DEMO" })}]
          </button>
        </div>

        <button
          type="button"
          data-sfx="none"
          data-rolling={isRolling ? "true" : "false"}
          onClick={triggerWorldlineShift}
          className="rounded-sm border border-[hsl(var(--nixie-brass)/0.8)] bg-[hsl(var(--nixie-glow)/0.14)] px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[hsl(var(--nixie-core))] transition-colors hover:border-[hsl(var(--nixie-glow)/0.85)] hover:bg-[hsl(var(--nixie-glow)/0.22)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[hsl(var(--nixie-glow))]"
        >
          [{t("common:authNixieShift", { defaultValue: "SHIFT WORLDLINE" })}]
        </button>
      </div>

      {/* 6-Phase brass conduit rail */}
      <div className="mt-4 border-t border-[hsl(var(--nixie-brass)/0.28)] pt-3.5">
        <div className="mb-2.5 flex items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
          <span>{t("common:authPipelineTitle", { defaultValue: "6-PHASE ENGINE" })}</span>
          <span className="tabular-nums text-[hsl(var(--nixie-brass))]">01 — 06</span>
        </div>

        <div className="relative">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute left-4 right-4 top-[9px] h-[2px] rounded-full bg-[hsl(var(--nixie-brass)/0.42)]"
          />
          <ol className="relative grid grid-cols-6 gap-1">
            {PIPELINE_PHASES.map((phase) => (
              <li key={phase.index} className="flex flex-col items-center text-center">
                <span className="flex h-5 w-5 items-center justify-center rounded-full border border-[hsl(var(--nixie-brass)/0.72)] bg-card">
                  <span className="h-1.5 w-1.5 rounded-full bg-[hsl(var(--nixie-glow))] shadow-[0_0_5px_hsl(var(--nixie-glow)/0.85)]" />
                </span>
                <span className="mt-1.5 font-mono text-[10px] font-medium text-foreground">
                  {phase.name}
                </span>
              </li>
            ))}
          </ol>
        </div>
      </div>

      {/* Restrained 2×2 spec plate */}
      <div className="mt-4 grid grid-cols-2 gap-2.5">
        {NIXIE_CAPABILITIES.map((cap) => (
          <div
            key={cap.title}
            className="rounded-md border border-[hsl(var(--nixie-brass)/0.28)] bg-surface-sunken/65 px-3 py-2 shadow-[inset_0_1px_0_rgb(255_225_175_/_0.05)]"
          >
            <div className="font-mono text-[11px] font-medium text-foreground">
              {cap.title}
            </div>
            <div className="mt-0.5 text-[11px] leading-snug text-muted-foreground">
              {cap.detail}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}

function DaylightAuthStage({ className }: { className?: string }) {
  const { t } = useTranslation();
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const [pinnedIndex, setPinnedIndex] = useState<number | null>(null);
  const highlightedIndex = hoveredIndex ?? pinnedIndex;
  const activeItem = DAYLIGHT_INDEX_ITEMS[highlightedIndex ?? 0] ?? DAYLIGHT_INDEX_ITEMS[0];

  const rawTitle = t("common:authDaylightTitle", {
    defaultValue: "FOLIO 01 — OPTICAL ARCHITECTURE",
  });
  const mastheadTitle = rawTitle.replace(/^FIG\.\s*/, "FOLIO ");

  return (
    <section
      data-auth-stage="daylight"
      data-sl-track
      className={cn(
        "sl-panel relative w-full rounded-[4px] border border-border-strong/55 bg-card shadow-[0_1px_2px_rgb(20_20_19_/_0.04),0_20px_44px_rgb(20_20_19_/_0.05)]",
        className,
      )}
    >
      <span className="sl-hover-fx" aria-hidden="true" />
      <FolioRegistrationMarks />

      {/* Swiss masthead strip separated by vertical hairlines */}
      <div className="relative z-[1] grid grid-cols-[1fr_auto_auto] items-center border-b border-border-strong/50 font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
        <div className="flex min-w-0 items-center gap-2 px-4 py-2 sm:px-5">
          <span aria-hidden="true" className="h-px w-4 shrink-0 bg-primary" />
          <span className="truncate">{mastheadTitle}</span>
        </div>
        <div className="border-l border-border-strong/50 px-3 py-2 font-medium tracking-[0.2em] text-foreground sm:px-4">
          SHADOWLENS
        </div>
        <div className="border-l border-border-strong/50 px-3 py-2 tabular-nums sm:px-4">
          REV 04
        </div>
      </div>

      {/* Monumental editorial display headline */}
      <div className="relative z-[1] border-b border-border/80 px-5 pb-4 pt-5 sm:px-6 sm:pt-6">
        <h2 className="font-display text-[32px] font-normal leading-[1.06] tracking-[-0.03em] text-foreground sm:text-[38px]">
          Every finding, <em className="italic text-primary">grounded</em> to exact source.
        </h2>
        <p className="mt-2.5 max-w-[54ch] text-[13px] leading-relaxed text-muted-foreground">
          {t("common:authDaylightSubtitle", {
            defaultValue:
              "Deterministic index, multi-agent adversarial review, and AGPL-3.0 clean isolation.",
          })}
        </p>
      </div>

      {/* Interactive engraved architectural optical doublet lens & code strata SVG */}
      <div className="relative z-[1] mx-5 mt-4 rounded-[3px] border border-border-strong/45 bg-surface-sunken/70 p-2.5 sm:mx-6 sm:p-3">
        <svg
          data-engraved-optics="true"
          viewBox="0 0 560 174"
          aria-hidden="true"
          className="block h-auto w-full select-none"
        >
          {/* Outer drafting hairline border */}
          <rect
            x="6"
            y="6"
            width="548"
            height="162"
            fill="none"
            stroke="rgb(20 20 19 / 0.14)"
            strokeWidth="0.6"
          />

          {/* Top drafting millimeter ticks */}
          <g stroke="rgb(20 20 19 / 0.22)" strokeWidth="0.55">
            {Array.from({ length: 27 }, (_, idx) => {
              const x = 24 + idx * 20;
              const isMajor = idx % 5 === 0;
              return (
                <line
                  key={`top-tick-${idx}`}
                  x1={x}
                  y1={6}
                  x2={x}
                  y2={isMajor ? 13 : 10}
                />
              );
            })}
          </g>

          {/* Horizontal optical axis */}
          <line
            x1="18"
            y1="87"
            x2="266"
            y2="87"
            stroke="rgb(20 20 19 / 0.2)"
            strokeWidth="0.6"
            strokeDasharray="2.5 3"
          />

          {/* Incoming collimated parallel rays */}
          <g stroke="rgb(20 20 19 / 0.28)" strokeWidth="0.65">
            <line x1="18" y1="63" x2="50" y2="63" />
            <line x1="18" y1="79" x2="50" y2="79" />
            <line x1="18" y1="95" x2="50" y2="95" />
            <line x1="18" y1="111" x2="50" y2="111" />
          </g>

          {/* Leica optical doublet barrel cross-section */}
          <g stroke="#141413" strokeWidth="0.7" fill="none">
            <line x1="38" y1="38" x2="128" y2="38" strokeOpacity="0.6" />
            <line x1="38" y1="136" x2="128" y2="136" strokeOpacity="0.6" />
            <line x1="38" y1="38" x2="38" y2="48" strokeOpacity="0.5" />
            <line x1="128" y1="38" x2="128" y2="48" strokeOpacity="0.5" />
            <line x1="38" y1="126" x2="38" y2="136" strokeOpacity="0.5" />
            <line x1="128" y1="126" x2="128" y2="136" strokeOpacity="0.5" />
            {/* Barrel cut hatch ticks */}
            {Array.from({ length: 9 }, (_, i) => (
              <g key={`hatch-${i}`} strokeOpacity="0.28" strokeWidth="0.5">
                <line x1={43 + i * 10} y1={38} x2={47 + i * 10} y2={34} />
                <line x1={43 + i * 10} y1={136} x2={47 + i * 10} y2={140} />
              </g>
            ))}
          </g>

          {/* Front positive crown meniscus element */}
          <path
            d="M 54 46 C 45 72, 45 102, 54 128 L 70 128 C 78 102, 78 72, 70 46 Z"
            fill="rgb(20 20 19 / 0.035)"
            stroke="#141413"
            strokeWidth="0.8"
          />

          {/* Iris aperture stop blades */}
          <g stroke="#141413" strokeWidth="0.9">
            <line x1="83" y1="42" x2="83" y2="69" />
            <line x1="80" y1="69" x2="86" y2="69" />
            <line x1="83" y1="105" x2="83" y2="132" />
            <line x1="80" y1="105" x2="86" y2="105" />
          </g>

          {/* Rear achromatic flint doublet element */}
          <path
            d="M 94 50 C 99 73, 99 101, 94 124 L 114 124 C 122 101, 122 73, 114 50 Z"
            fill="rgb(20 20 19 / 0.03)"
            stroke="#141413"
            strokeWidth="0.8"
          />
          <path
            d="M 103 50 C 107 73, 107 101, 103 124"
            fill="none"
            stroke="rgb(20 20 19 / 0.35)"
            strokeWidth="0.6"
          />

          {/* Lens optical specification caption */}
          <text
            x="83"
            y="153"
            textAnchor="middle"
            fill="#6B675F"
            fontSize="8"
            letterSpacing="0.1em"
            style={{ fontFamily: "var(--font-code)" }}
          >
            f/1.4 · 50mm DOUBLET
          </text>

          {/* Vertical focal reference caliper */}
          <line
            x1="266"
            y1="24"
            x2="266"
            y2="150"
            stroke="rgb(20 20 19 / 0.25)"
            strokeWidth="0.6"
          />

          {/* Optical projection rays & 4 numbered horizontal audit strata */}
          {DAYLIGHT_INDEX_ITEMS.map((item, idx) => {
            const geom = DAYLIGHT_STRATA_GEOMETRY[idx];
            const isHighlighted = highlightedIndex === idx;
            const visualActive = highlightedIndex === null ? idx === 0 : isHighlighted;
            return (
              <g key={item.index}>
                <path
                  data-strata-ray={idx}
                  data-active={visualActive ? "true" : "false"}
                  d={`M 118 ${geom.exitY} C ${geom.ctrlX1} ${geom.exitY}, ${geom.ctrlX2} ${geom.y}, 266 ${geom.y}`}
                  fill="none"
                  stroke={visualActive ? "hsl(var(--primary))" : "rgb(20 20 19 / 0.26)"}
                  strokeWidth={visualActive ? 1.3 : 0.65}
                  className="transition-colors duration-150 motion-reduce:transition-none"
                />
                <circle
                  cx={266}
                  cy={geom.y}
                  r={visualActive ? 2.5 : 1.7}
                  fill={visualActive ? "hsl(var(--primary))" : "#141413"}
                />
                <g
                  data-strata-band={idx}
                  data-highlighted={isHighlighted ? "true" : "false"}
                >
                  <rect
                    x="274"
                    y={geom.y - 13}
                    width="262"
                    height="26"
                    fill={visualActive ? "hsl(var(--primary) / 0.075)" : "#FFFFFF"}
                    stroke={visualActive ? "hsl(var(--primary) / 0.7)" : "rgb(20 20 19 / 0.2)"}
                    strokeWidth={visualActive ? 0.9 : 0.65}
                  />
                  <line
                    x1="274"
                    y1={geom.y - 13}
                    x2="274"
                    y2={geom.y + 13}
                    stroke={visualActive ? "hsl(var(--primary))" : "rgb(20 20 19 / 0.28)"}
                    strokeWidth={visualActive ? 2 : 0.75}
                  />
                  <text
                    x="284"
                    y={geom.y + 3.5}
                    fill={visualActive ? "hsl(var(--primary))" : "#6B675F"}
                    fontSize="9"
                    fontWeight="600"
                    style={{ fontFamily: "var(--font-code)" }}
                  >
                    {item.index}
                  </text>
                  <text
                    x="306"
                    y={geom.y + 3.5}
                    fill="#141413"
                    fontSize="10.5"
                    fontWeight="500"
                    style={{ fontFamily: "var(--font-ui)" }}
                  >
                    {item.label}
                  </text>
                  {/* Engraved code-line specimen ticks */}
                  <line x1="422" y1={geom.y - 4} x2="500" y2={geom.y - 4} stroke="rgb(20 20 19 / 0.16)" strokeWidth="0.7" />
                  <line
                    x1="422"
                    y1={geom.y + 1}
                    x2={visualActive ? 522 : 482}
                    y2={geom.y + 1}
                    stroke={visualActive ? "hsl(var(--primary))" : "rgb(20 20 19 / 0.34)"}
                    strokeWidth={visualActive ? 1.15 : 0.75}
                  />
                  <line x1="422" y1={geom.y + 6} x2="490" y2={geom.y + 6} stroke="rgb(20 20 19 / 0.14)" strokeWidth="0.7" />
                </g>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Interactive 4-cell Swiss index grid */}
      <div className="relative z-[1] mx-5 mt-3 grid grid-cols-2 border border-border-strong/50 sm:mx-6 sm:grid-cols-4">
        {DAYLIGHT_INDEX_ITEMS.map((item, idx) => {
          const active = highlightedIndex === idx;
          return (
            <button
              key={item.index}
              type="button"
              data-sfx="none"
              data-callout-legend={idx}
              data-highlighted={active ? "true" : "false"}
              onMouseEnter={() => setHoveredIndex(idx)}
              onMouseLeave={() => setHoveredIndex(null)}
              onFocus={() => setHoveredIndex(idx)}
              onBlur={() => setHoveredIndex(null)}
              onClick={() => setPinnedIndex((prev) => (prev === idx ? null : idx))}
              className={cn(
                "flex flex-col items-start border-border-strong/45 px-2.5 py-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-primary",
                idx % 2 === 1 && "border-l",
                idx >= 2 && "border-t sm:border-t-0",
                idx === 2 && "sm:border-l",
                active
                  ? "bg-surface-selected/75 shadow-[inset_0_-2px_0_hsl(var(--primary))]"
                  : "bg-card hover:bg-surface-sunken/55",
              )}
            >
              <span className={cn("text-[11px] font-medium", active ? "text-primary" : "text-foreground")}>
                <span className="mr-1 font-mono text-[10px] tabular-nums text-primary">{item.index}</span>
                {item.label}
              </span>
              <span className="mt-0.5 truncate text-[10px] text-muted-foreground">{item.detail}</span>
            </button>
          );
        })}
      </div>

      {/* Editorial specimen caption & diff footnote */}
      <article className="relative z-[1] mx-5 mt-3 border-b border-t border-border/90 bg-surface-sunken/45 px-3.5 py-2.5 sm:mx-6">
        <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-mono text-[10.5px] text-foreground">
            <span className="font-medium">{activeItem.location}</span>
            <span aria-hidden="true" className="text-border-strong">·</span>
            <span className="text-muted-foreground">{activeItem.cwe}</span>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-[3px] border border-primary/40 bg-card px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-[0.06em] text-primary">
            <span aria-hidden="true" className="h-1.5 w-1.5 bg-primary" />
            {activeItem.stamp}
          </span>
        </div>
        <div className="overflow-x-auto rounded-[3px] border border-border/80 bg-card font-mono text-[10.5px] leading-snug">
          <div className="whitespace-pre border-b border-border/60 bg-diff-remove-bg px-2.5 py-1 text-diff-remove">
            {activeItem.removed}
          </div>
          <div className="whitespace-pre bg-diff-add-bg px-2.5 py-1 text-diff-add">
            {activeItem.added}
          </div>
        </div>
        <p className="mt-1.5 text-[11px] leading-relaxed text-muted-foreground">
          {activeItem.note}
        </p>
      </article>

      {/* Swiss numbered 6-phase horizontal index */}
      <div className="relative z-[1] px-5 py-3.5 sm:px-6">
        <div className="flex items-center justify-between font-mono text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
          <span>{t("common:authPipelineTitle", { defaultValue: "6-PHASE ENGINE" })}</span>
          <span className="tabular-nums text-foreground">01 — 06</span>
        </div>
        <ol className="mt-2 grid grid-cols-3 border-b border-t border-border-strong/50 sm:grid-cols-6">
          {PIPELINE_PHASES.map((phase, idx) => (
            <li
              key={phase.index}
              className={cn(
                "flex flex-col gap-0.5 border-border/80 px-2 py-1.5",
                idx % 3 !== 0 && "border-l",
                idx >= 3 && "border-t sm:border-t-0",
                idx === 3 && "sm:border-l",
              )}
            >
              <span className="font-mono text-[9.5px] font-medium tabular-nums text-primary">
                {phase.index}
              </span>
              <span className="font-display text-[12.5px] font-medium leading-tight text-foreground">
                {phase.name}
              </span>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}

export function AuthThemeStage({
  theme,
  className,
}: {
  theme: ThemeName;
  className?: string;
}) {
  switch (theme) {
    case "arcade":
      return <ArcadeAuthStage className={className} />;
    case "tactical":
      return <ObsidianAuthStage className={className} />;
    case "daylight":
      return <DaylightAuthStage className={className} />;
    case "nixie":
    default:
      return <NixieAuthStage className={className} />;
  }
}
