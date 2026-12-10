import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "./api";

export type ItemStatus = "queued" | "running" | "done" | "error";
export interface ScanItem<R, M = unknown> {
  key: string;
  target: string;
  meta?: M;
  status: ItemStatus;
  result?: R;
  error?: string;
}
export type ScanState = "idle" | "running" | "paused" | "stopped" | "done";

class Cancelled extends Error {}

function sleep(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    if (signal.aborted) return reject(new Cancelled());
    const t = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => { clearTimeout(t); reject(new Cancelled()); }, { once: true });
  });
}

/**
 * Runs lookups for a list of targets with bounded concurrency.
 * - stop() aborts in-flight requests and pending waits immediately;
 *   a generation counter guarantees a stopped run never writes results
 *   into a newer run (the old stop/restart race).
 * - Short 429s are retried after Retry-After; quota exhaustion or missing
 *   keys pause the whole run with a reason; other errors mark the item.
 */
export function useBatchScan<R, M = unknown>(
  fetchOne: (target: string, signal: AbortSignal) => Promise<R>,
  { concurrency = 2 }: { concurrency?: number } = {},
) {
  const itemsRef = useRef<ScanItem<R, M>[]>([]);
  const [items, setItems] = useState<ScanItem<R, M>[]>([]);
  const [state, setState] = useState<ScanState>("idle");
  const [reason, setReason] = useState<string | null>(null);
  const gen = useRef(0);
  const ctrl = useRef<AbortController | null>(null);
  const frame = useRef<number | null>(null);
  const fetchRef = useRef(fetchOne);
  fetchRef.current = fetchOne;

  // Batch React updates to one per animation frame: thousands of rows stay smooth.
  const flush = useCallback(() => {
    if (frame.current !== null) return;
    frame.current = requestAnimationFrame(() => {
      frame.current = null;
      setItems([...itemsRef.current]);
    });
  }, []);

  useEffect(() => () => { ctrl.current?.abort(); if (frame.current) cancelAnimationFrame(frame.current); }, []);

  const run = useCallback(async (indexes: number[]) => {
    const myGen = ++gen.current;
    ctrl.current?.abort();
    const ac = new AbortController();
    ctrl.current = ac;
    setState("running");
    setReason(null);
    let next = 0;
    let halted: string | null = null;

    const update = (i: number, patch: Partial<ScanItem<R, M>>) => {
      if (gen.current !== myGen) return;
      itemsRef.current[i] = { ...itemsRef.current[i], ...patch };
      flush();
    };

    const worker = async () => {
      while (!ac.signal.aborted && !halted) {
        const i = indexes[next++];
        if (i === undefined) return;
        update(i, { status: "running", error: undefined });
        let attempts = 0;
        for (;;) {
          try {
            const result = await fetchRef.current(itemsRef.current[i].target, ac.signal);
            update(i, { status: "done", result });
            break;
          } catch (e) {
            if (e instanceof Cancelled || ac.signal.aborted) { update(i, { status: "queued" }); return; }
            attempts++;
            if (e instanceof ApiError) {
              if (e.status === 429 && (e.retryAfter ?? 60) <= 60 && attempts < 6) { await sleep((e.retryAfter ?? 5) * 1000, ac.signal).catch(() => {}); continue; }
              if (e.status === 429 || e.status === 503) { halted = e.message; update(i, { status: "queued" }); return; }
              if (e.status >= 500 && attempts < 2) { await sleep(3000, ac.signal).catch(() => {}); continue; }
            }
            update(i, { status: "error", error: e instanceof Error ? e.message : String(e) });
            break;
          }
        }
      }
    };

    await Promise.all(Array.from({ length: Math.max(1, concurrency) }, worker));
    if (gen.current !== myGen) return;
    flush();
    if (halted) { setReason(halted); setState("paused"); }
    else setState(ac.signal.aborted ? "stopped" : "done");
  }, [concurrency, flush]);

  const start = useCallback((targets: { target: string; meta?: M }[]) => {
    itemsRef.current = targets.map((t, i) => ({ key: `${i}:${t.target}`, target: t.target, meta: t.meta, status: "queued" }));
    setItems([...itemsRef.current]);
    void run(itemsRef.current.map((_, i) => i));
  }, [run]);

  /** Continue queued items and retry failed ones, keeping finished results. */
  const resume = useCallback(() => {
    const idx = itemsRef.current.flatMap((it, i) => (it.status === "queued" || it.status === "error" ? [i] : []));
    if (idx.length) void run(idx);
  }, [run]);

  const stop = useCallback(() => {
    gen.current++;
    ctrl.current?.abort();
    itemsRef.current = itemsRef.current.map((it) => (it.status === "running" ? { ...it, status: "queued" } : it));
    setItems([...itemsRef.current]);
    setState("stopped");
  }, []);

  const clear = useCallback(() => { stop(); itemsRef.current = []; setItems([]); setState("idle"); setReason(null); }, [stop]);

  const patchMeta = useCallback((key: string, meta: Partial<M>) => {
    itemsRef.current = itemsRef.current.map((it) => (it.key === key ? { ...it, meta: { ...(it.meta as M), ...meta } } : it));
    setItems([...itemsRef.current]);
  }, []);

  /** Same patch for every item the predicate selects (bulk edits on thousands of rows). */
  const patchMetaWhere = useCallback((pick: (it: ScanItem<R, M>) => boolean, meta: Partial<M>) => {
    itemsRef.current = itemsRef.current.map((it) => (pick(it) ? { ...it, meta: { ...(it.meta as M), ...meta } } : it));
    setItems([...itemsRef.current]);
  }, []);

  const counts = items.reduce(
    (a, it) => { a[it.status]++; return a; },
    { queued: 0, running: 0, done: 0, error: 0 } as Record<ItemStatus, number>,
  );
  return { items, state, reason, counts, start, resume, stop, clear, patchMeta, patchMetaWhere };
}
