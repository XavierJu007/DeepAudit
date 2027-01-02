import { useState } from "react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import { PIPELINE_PHASES } from "./constants";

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

export function DaylightAuthStage({ className }: { className?: string }) {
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
      <div className="relative z-[1] px-5 py-3 sm:px-6 border-b border-border/70 bg-surface-sunken/35">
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
      <div className="relative z-[1] grid grid-cols-2 border-b border-border/80 sm:grid-cols-4 sm:divide-x divide-border/60">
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
                "flex flex-col items-start border-border/60 px-3 py-2.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-primary sm:px-3.5",
                idx % 2 === 1 && "border-l sm:border-l-0",
                idx >= 2 && "border-t sm:border-t-0",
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
      <article className="relative z-[1] bg-surface-sunken/40 px-5 py-3 sm:px-6 border-b border-border/70">
        <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-mono text-[10.5px] text-foreground">
            <span className="font-medium">{activeItem.location}</span>
            <span aria-hidden="true" className="text-border-strong">·</span>
            <span className="text-muted-foreground">{activeItem.cwe}</span>
          </div>
          <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-[0.08em] text-primary">
            <span aria-hidden="true" className="h-1.5 w-1.5 bg-primary" />
            {activeItem.stamp}
          </span>
        </div>
        <div className="overflow-x-auto rounded-[3px] bg-card/85 font-mono text-[10.5px] leading-snug">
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
