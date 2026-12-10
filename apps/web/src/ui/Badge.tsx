import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

export type Tone = "neutral" | "crit" | "high" | "med" | "low" | "ok";

const tones: Record<Tone, string> = {
  neutral: "bg-subtle text-muted border-line",
  crit: "bg-crit-bg text-crit border-crit/25",
  high: "bg-high-bg text-high border-high/25",
  med: "bg-med-bg text-med border-med/25",
  low: "bg-low-bg text-low border-low/25",
  ok: "bg-ok-bg text-ok border-ok/25",
};

export function Badge({ tone = "neutral", children, className, title }: {
  tone?: Tone; children: ReactNode; className?: string; title?: string;
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex h-5 items-center gap-1 rounded border px-1.5 text-2xs font-semibold tracking-wide whitespace-nowrap uppercase",
        tones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

const SEV: Record<string, Tone> = { CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low" };
export const severityTone = (s?: string | null): Tone => SEV[(s ?? "").toUpperCase()] ?? "neutral";

export function SeverityBadge({ severity }: { severity?: string | null }) {
  const s = (severity ?? "").toUpperCase();
  return <Badge tone={severityTone(s)}>{s && s !== "NONE" ? s : "N/A"}</Badge>;
}

export function KevBadge() {
  return <Badge tone="crit" title="CISA Known Exploited Vulnerability">KEV</Badge>;
}

/** CVSS number with a severity-colored dot. */
export function Cvss({ score }: { score?: number | null }) {
  if (score === null || score === undefined) return <span className="text-faint">—</span>;
  const tone = score >= 9 ? "bg-crit" : score >= 7 ? "bg-high" : score >= 4 ? "bg-med" : "bg-low";
  return (
    <span className="inline-flex items-center gap-1.5 tabular font-medium">
      <span className={cn("size-1.5 rounded-full", tone)} aria-hidden />
      {score.toFixed(1)}
    </span>
  );
}

export function StatusDot({ status, label }: { status: "up" | "down" | "unknown" | string; label?: string }) {
  const c = status === "up" ? "bg-ok" : status === "down" ? "bg-crit" : "bg-faint";
  return (
    <span className="inline-flex items-center gap-2">
      <span className={cn("size-2 rounded-full", c)} aria-hidden />
      {label && <span>{label}</span>}
      <span className="sr-only">{status}</span>
    </span>
  );
}
