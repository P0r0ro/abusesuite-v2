import { ClipboardCopy, FileDown, FileUp, Pause, Play, RotateCcw, Square, Trash2 } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { saveBlob } from "@/lib/api";
import type { ScanState } from "@/lib/batchScan";
import { copyText } from "@/lib/clipboard";
import { stamp } from "@/lib/sheets";
import { cn } from "@/lib/cn";
import { fmtNum } from "@/lib/format";
import { Button } from "@/ui/Button";

export function FileButton({ onFile, accept, label = "Load file" }: { onFile: (f: File) => void; accept: string; label?: string }) {
  const ref = useRef<HTMLInputElement>(null);
  return (
    <>
      <input ref={ref} type="file" accept={accept} className="hidden" onChange={(e) => { const f = e.target.files?.[0]; if (f) onFile(f); e.target.value = ""; }} />
      <Button size="sm" onClick={() => ref.current?.click()}><FileUp /> {label}</Button>
    </>
  );
}

export function ScanControls({ state, counts, total, reason, canStart, onStart, onStop, onResume, onClear, startLabel }: {
  state: ScanState; counts: { queued: number; running: number; done: number; error: number }; total: number;
  reason: string | null; canStart: boolean; onStart: () => void; onStop: () => void; onResume: () => void; onClear: () => void;
  startLabel: string;
}) {
  const finished = counts.done + counts.error;
  const pct = total ? Math.round((finished / total) * 100) : 0;
  const running = state === "running";
  const eta = useEta(running, finished, counts.queued + counts.running);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {running ? (
          <Button variant="danger" onClick={onStop}><Square /> Stop</Button>
        ) : (
          <Button variant="primary" onClick={onStart} disabled={!canStart}><Play /> {startLabel}</Button>
        )}
        {!running && (state === "paused" || state === "stopped" || counts.error > 0) && counts.queued + counts.error > 0 && (
          <Button onClick={onResume}>{state === "paused" ? <Pause /> : <RotateCcw />} {counts.error && !counts.queued ? "Retry failed" : "Resume"}</Button>
        )}
        {!running && total > 0 && <Button variant="ghost" onClick={onClear}><Trash2 /> Clear results</Button>}
        {total > 0 && (
          <span className="ml-auto text-xs text-muted tabular">
            {fmtNum(finished)} / {fmtNum(total)}
            {counts.error > 0 && <span className="text-crit"> · {fmtNum(counts.error)} failed</span>}
            {eta && <span> · {eta} left</span>}
          </span>
        )}
      </div>
      {total > 0 && (
        <div className="h-1 overflow-hidden rounded-full bg-subtle" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Scan progress">
          <div className={cn("h-full transition-[width]", state === "paused" ? "bg-high" : "bg-fg")} style={{ width: `${pct}%` }} />
        </div>
      )}
      {reason && <p role="status" className="rounded-md border border-high/30 bg-high-bg px-3 py-2 text-[13px] text-high">Paused: {reason}</p>}
    </div>
  );
}

const plural = (noun: string) => (/(s|sh|ch|x)$/.test(noun) ? `${noun}es` : `${noun}s`);

/** Remaining time from the observed rate since this run started (or resumed). */
function useEta(running: boolean, finished: number, remaining: number): string | null {
  const start = useRef<{ t: number; n: number } | null>(null);
  const [, tick] = useState(0);
  useEffect(() => {
    if (!running) { start.current = null; return; }
    start.current = { t: Date.now(), n: finished };
    const id = setInterval(() => tick((x) => x + 1), 5000);
    return () => clearInterval(id);
  }, [running]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!running || !start.current || !remaining) return null;
  const done = finished - start.current.n;
  const elapsed = (Date.now() - start.current.t) / 1000;
  if (done < 2 || elapsed < 3) return null;
  const sec = (remaining * elapsed) / done;
  return sec < 60 ? "<1 min" : sec < 3600 ? `~${Math.ceil(sec / 60)} min` : `~${(sec / 3600).toFixed(1)} h`;
}

/** Optional tag (EDR / source vendor) stamped on every row of the next run. */
export function SourceTagField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <label className="flex items-center gap-2 text-xs text-muted">
      <span className="shrink-0">Source tag</span>
      <input
        value={value} onChange={(e) => onChange(e.target.value)} placeholder="optional, e.g. SentinelOne"
        className="h-7 min-w-0 flex-1 rounded-md border border-line bg-panel px-2 text-[13px] text-fg placeholder:text-faint focus:border-ring focus:outline-none"
      />
    </label>
  );
}

export function ExtractionSummary({ found, skipped, duplicates, noun, ranges, tooLarge, named }: {
  found: number; skipped?: number; duplicates: number; noun: string; ranges?: number; tooLarge?: string[]; named?: number;
}) {
  return (
    <p className="text-xs text-muted">
      <span className="font-medium text-fg tabular">{fmtNum(found)}</span> {found === 1 ? noun : plural(noun)} ready
      {ranges ? <> · {fmtNum(ranges)} range{ranges === 1 ? "" : "s"} expanded</> : null}
      {named ? <> · {fmtNum(named)} with file name</> : null}
      {skipped ? <> · {fmtNum(skipped)} private/reserved skipped</> : null}
      {duplicates ? <> · {fmtNum(duplicates)} duplicate{duplicates === 1 ? "" : "s"} removed</> : null}
      {tooLarge?.length ? (
        <span className="text-high" title={tooLarge.join("\n")}> · {fmtNum(tooLarge.length)} range{tooLarge.length === 1 ? "" : "s"} wider than /20 ignored</span>
      ) : null}
    </p>
  );
}

/** Copy or download the cleaned, de-duplicated list without running a scan. */
export function CleanListActions({ lines, noun, filePrefix }: { lines: string[]; noun: string; filePrefix: string }) {
  if (!lines.length) return null;
  const text = lines.join("\n") + "\n";
  return (
    <div className="flex items-center gap-1">
      <Button size="sm" variant="ghost" onClick={() => copyText(text).then(
        () => toast.success(`${fmtNum(lines.length)} ${lines.length === 1 ? noun : plural(noun)} copied`),
        () => toast.error("Copy failed"),
      )}><ClipboardCopy /> Copy clean list</Button>
      <Button size="sm" variant="ghost" onClick={() => saveBlob(new Blob([text], { type: "text/plain" }), `${filePrefix}-clean-${stamp()}.txt`)}>
        <FileDown /> .txt
      </Button>
    </div>
  );
}

export function Meter({ value, tone }: { value: number; tone: string }) {
  return (
    <span className="flex w-full items-center gap-2">
      <span className="w-7 text-right font-medium tabular">{value}</span>
      <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-subtle"><span className={cn("block h-full", tone)} style={{ width: `${Math.min(100, value)}%` }} /></span>
    </span>
  );
}

export function KV({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[9rem_1fr] gap-3 border-b border-line py-2 text-[13px] last:border-0">
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0 break-words">{children ?? "—"}</dd>
    </div>
  );
}
