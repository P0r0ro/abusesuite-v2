/**
 * Result grid for scan pages, modelled on the Sentinel / Log Analytics results
 * view: sortable columns, a column chooser, per-column filters (value lists or
 * numeric ranges) shown as removable chips, and exports of either the
 * displayed columns or every column. Rows are virtualized (10k+ is fine).
 */
import * as P from "@radix-ui/react-popover";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowDown, ArrowUp, Columns3, Download, Filter, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { cn } from "@/lib/cn";
import { fmtNum } from "@/lib/format";
import { stamp, writeCsv, writeXlsx, type CellStyle, type ExportColumn, type XlsxOptions } from "@/lib/sheets";
import { Button } from "./Button";
import { Menu } from "./Controls";
import { Input } from "./Field";

type Scalar = string | number | boolean | null | undefined;

export interface GridColumn<T> {
  id: string;
  header: string;
  /** CSS grid track, e.g. "8rem" or "minmax(10rem,1fr)". */
  width: string;
  /** Raw value: used for export, sorting and filtering. */
  value: (row: T) => Scalar;
  /** Cell rendering; defaults to the value as text. */
  cell?: (row: T) => ReactNode;
  sortValue?: (row: T) => string | number | null | undefined;
  /** "values": pick from distinct values; "range": numeric min/max. */
  filter?: "values" | "range";
  /** For "values" filters on multi-valued fields (categories, names). */
  filterValues?: (row: T) => string[];
  /** Hidden until chosen in the column chooser. */
  hidden?: boolean;
  align?: "right";
  /** Excel: column width in characters, cell colouring, hyperlink. */
  xlsxWidth?: number;
  xlsxStyle?: (row: T) => CellStyle | undefined;
  xlsxLink?: (row: T) => string | undefined;
}

export type ColumnFilter = { kind: "values"; values: string[] } | { kind: "range"; min?: number; max?: number };

const EMPTY = "(empty)";
const asText = (v: Scalar) => (v === null || v === undefined || v === "" ? "" : typeof v === "boolean" ? (v ? "Yes" : "No") : String(v));

function load<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

export function useResultGrid<T>({ columns, rows, storageKey, defaultSort }: {
  columns: GridColumn<T>[]; rows: T[]; storageKey: string; defaultSort?: { id: string; desc: boolean };
}) {
  const defaults = useMemo(() => columns.filter((c) => !c.hidden).map((c) => c.id), [columns]);
  const [shown, setShown] = useState<string[] | null>(() => load<string[] | null>(`grid:${storageKey}:cols`, null));
  const [filters, setFilters] = useState<Record<string, ColumnFilter>>({});
  const [sort, setSort] = useState<{ id: string; desc: boolean } | null>(defaultSort ?? null);

  useEffect(() => {
    try {
      if (shown) localStorage.setItem(`grid:${storageKey}:cols`, JSON.stringify(shown));
      else localStorage.removeItem(`grid:${storageKey}:cols`);
    } catch { /* storage unavailable: preference is per session only */ }
  }, [shown, storageKey]);

  // Columns that appear later (e.g. "Resolution" once a sheet is loaded) follow their default.
  const visibleIds = useMemo(() => {
    if (!shown) return new Set(defaults);
    const known = load<string[]>(`grid:${storageKey}:known`, []);
    const s = new Set(shown);
    for (const c of columns) if (!c.hidden && !known.includes(c.id)) s.add(c.id);
    return s;
  }, [shown, defaults, columns, storageKey]);
  useEffect(() => {
    try { localStorage.setItem(`grid:${storageKey}:known`, JSON.stringify(columns.map((c) => c.id))); } catch { /* ignore */ }
  }, [columns, storageKey]);

  const visible = useMemo(() => columns.filter((c) => visibleIds.has(c.id)), [columns, visibleIds]);

  const toggleColumn = useCallback((id: string) => {
    setShown(() => {
      const next = new Set(visibleIds);
      if (next.has(id)) { if (next.size > 1) next.delete(id); } else next.add(id);
      return columns.filter((c) => next.has(c.id)).map((c) => c.id);
    });
  }, [visibleIds, columns]);

  const setFilter = useCallback((id: string, f: ColumnFilter | null) => {
    setFilters((cur) => {
      const next = { ...cur };
      if (!f || (f.kind === "range" && f.min === undefined && f.max === undefined)) delete next[id];
      else next[id] = f;
      return next;
    });
  }, []);

  const displayed = useMemo(() => {
    const active = Object.entries(filters)
      .map(([id, f]) => [columns.find((c) => c.id === id), f] as const)
      .filter(([c]) => c) as [GridColumn<T>, ColumnFilter][];
    let out = active.length
      ? rows.filter((r) => active.every(([c, f]) => {
          if (f.kind === "values") {
            const vals = c.filterValues ? c.filterValues(r) : [asText(c.value(r))];
            const norm = vals.length ? vals.map((v) => v || EMPTY) : [EMPTY];
            return norm.some((v) => f.values.includes(v));
          }
          const n = Number(c.value(r));
          if (c.value(r) === null || c.value(r) === undefined || c.value(r) === "" || Number.isNaN(n)) return false;
          return (f.min === undefined || n >= f.min) && (f.max === undefined || n <= f.max);
        }))
      : rows;
    const col = sort && columns.find((c) => c.id === sort.id);
    if (col) {
      const get = col.sortValue ?? ((r: T) => { const v = col.value(r); return typeof v === "boolean" ? Number(v) : v; });
      const dir = sort!.desc ? -1 : 1;
      out = [...out].sort((a, b) => {
        const x = get(a), y = get(b);
        if (x === y) return 0;
        if (x === null || x === undefined || x === "") return 1;
        if (y === null || y === undefined || y === "") return -1;
        return (x < y ? -1 : 1) * dir;
      });
    }
    return out;
  }, [rows, filters, sort, columns]);

  return {
    columns, rows, visible, visibleIds, displayed, filters, sort,
    setSort, setFilter, toggleColumn,
    clearFilters: () => setFilters({}),
    resetColumns: () => setShown(null),
    showAllColumns: () => setShown(columns.map((c) => c.id)),
  };
}

export type Grid<T> = ReturnType<typeof useResultGrid<T>>;

// ── Toolbar pieces ──────────────────────────────────────────────────────────

export function ColumnChooser<T>({ grid }: { grid: Grid<T> }) {
  return (
    <P.Root>
      <P.Trigger asChild>
        <Button size="sm"><Columns3 /> Columns <span className="text-faint tabular">{grid.visible.length}/{grid.columns.length}</span></Button>
      </P.Trigger>
      <P.Portal>
        <P.Content align="end" sideOffset={4} className="z-[60] w-64 rounded-md border border-line bg-panel p-1 shadow-lg">
          <div className="flex items-center justify-between px-2 py-1.5 text-xs text-muted">
            <span>Displayed columns</span>
            <span className="flex gap-2">
              <button type="button" className="underline hover:text-fg" onClick={grid.showAllColumns}>All</button>
              <button type="button" className="underline hover:text-fg" onClick={grid.resetColumns}>Default</button>
            </span>
          </div>
          <div className="max-h-80 overflow-y-auto">
            {grid.columns.map((c) => (
              <label key={c.id} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-[13px] hover:bg-hover">
                <input type="checkbox" className="size-3.5 accent-current" checked={grid.visibleIds.has(c.id)} onChange={() => grid.toggleColumn(c.id)} />
                {c.header}
              </label>
            ))}
          </div>
        </P.Content>
      </P.Portal>
    </P.Root>
  );
}

export function ExportMenu<T>({ grid, filePrefix, sheet, options }: {
  grid: Grid<T>; filePrefix: string; sheet: string; options?: (scope: { rows: T[]; columns: GridColumn<T>[] }) => XlsxOptions<T>;
}) {
  const toExport = (cols: GridColumn<T>[]): ExportColumn<T>[] =>
    cols.map((c) => ({ header: c.header, width: c.xlsxWidth, value: c.value, style: c.xlsxStyle, link: c.xlsxLink }));
  const rows = grid.displayed;
  const xlsx = (cols: GridColumn<T>[]) =>
    void writeXlsx(`${filePrefix}-${stamp()}.xlsx`, sheet, toExport(cols), rows, options?.({ rows, columns: cols }));
  const csv = (cols: GridColumn<T>[]) => writeCsv(`${filePrefix}-${stamp()}.csv`, toExport(cols), rows);
  const n = fmtNum(rows.length);
  return (
    <Menu
      trigger={<Button size="sm"><Download /> Export</Button>}
      items={[
        { label: <span>Excel · displayed columns <span className="text-faint">({grid.visible.length})</span></span>, onSelect: () => xlsx(grid.visible) },
        { label: <span>Excel · all columns <span className="text-faint">({grid.columns.length})</span></span>, onSelect: () => xlsx(grid.columns) },
        "sep",
        { label: "CSV · displayed columns", onSelect: () => csv(grid.visible) },
        { label: "CSV · all columns", onSelect: () => csv(grid.columns) },
        "sep",
        { label: <span className="text-xs text-muted">Exports the {n} row{rows.length === 1 ? "" : "s"} currently shown</span>, onSelect: () => {} },
      ]}
    />
  );
}

/** Removable chips for active column filters. */
export function FilterChips<T>({ grid, extra }: { grid: Grid<T>; extra?: ReactNode }) {
  const entries = Object.entries(grid.filters);
  if (!entries.length && !extra) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5 border-b border-line px-3 py-2">
      <Filter className="size-3.5 text-faint" aria-hidden />
      {extra}
      {entries.map(([id, f]) => {
        const c = grid.columns.find((x) => x.id === id);
        const text = f.kind === "values"
          ? (f.values.length <= 2 ? f.values.join(", ") : `${f.values.length} values`)
          : f.min !== undefined && f.max !== undefined ? `${f.min} – ${f.max}` : f.min !== undefined ? `≥ ${f.min}` : `≤ ${f.max}`;
        return (
          <span key={id} className="inline-flex h-6 items-center gap-1 rounded-full border border-line bg-subtle pr-1 pl-2.5 text-xs">
            <span className="text-muted">{c?.header ?? id}:</span> {text}
            <button type="button" aria-label={`Remove filter on ${c?.header ?? id}`} className="rounded-full p-0.5 text-muted hover:bg-hover hover:text-fg" onClick={() => grid.setFilter(id, null)}>
              <X className="size-3" />
            </button>
          </span>
        );
      })}
      {entries.length > 1 && <button type="button" className="ml-1 text-xs text-muted underline hover:text-fg" onClick={grid.clearFilters}>Clear all</button>}
    </div>
  );
}

// ── Column filter popover ───────────────────────────────────────────────────

function ValuesFilter<T>({ grid, col, close }: { grid: Grid<T>; col: GridColumn<T>; close: () => void }) {
  // Counts come from the rows the *other* filters leave, like Sentinel.
  const counts = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of grid.rows) {
      const vals = col.filterValues ? col.filterValues(r) : [asText(col.value(r))];
      for (const v of vals.length ? vals : [""]) m.set(v || EMPTY, (m.get(v || EMPTY) ?? 0) + 1);
    }
    return [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [grid.rows, col]);
  const current = grid.filters[col.id];
  const [picked, setPicked] = useState<Set<string>>(new Set(current?.kind === "values" ? current.values : []));
  const [q, setQ] = useState("");
  const shown = counts.filter(([v]) => v.toLowerCase().includes(q.toLowerCase()));
  const toggle = (v: string) => setPicked((p) => { const n = new Set(p); if (n.has(v)) n.delete(v); else n.add(v); return n; });
  return (
    <div className="w-72">
      <div className="p-2"><Input autoFocus aria-label={`Search ${col.header} values`} placeholder="Search values…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      <div className="flex justify-between px-3 pb-1 text-xs text-muted">
        <button type="button" className="underline hover:text-fg" onClick={() => setPicked(new Set(shown.map(([v]) => v)))}>Select {q ? "matches" : "all"}</button>
        <button type="button" className="underline hover:text-fg" onClick={() => setPicked(new Set())}>None</button>
      </div>
      <ul className="max-h-64 overflow-y-auto px-1">
        {shown.slice(0, 500).map(([v, n]) => (
          <li key={v}>
            <label className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-[13px] hover:bg-hover">
              <input type="checkbox" className="size-3.5 shrink-0 accent-current" checked={picked.has(v)} onChange={() => toggle(v)} />
              <span className={cn("truncate", v === EMPTY && "italic text-faint")} title={v}>{v}</span>
              <span className="ml-auto text-xs text-faint tabular">{fmtNum(n)}</span>
            </label>
          </li>
        ))}
        {!shown.length && <li className="px-2 py-3 text-center text-xs text-muted">No values</li>}
      </ul>
      <div className="flex justify-end gap-2 border-t border-line p-2">
        <Button size="sm" variant="ghost" onClick={() => { grid.setFilter(col.id, null); close(); }}>Clear</Button>
        <Button size="sm" variant="primary" onClick={() => { grid.setFilter(col.id, picked.size ? { kind: "values", values: [...picked] } : null); close(); }}>Apply</Button>
      </div>
    </div>
  );
}

function RangeFilter<T>({ grid, col, close }: { grid: Grid<T>; col: GridColumn<T>; close: () => void }) {
  const current = grid.filters[col.id];
  const [min, setMin] = useState(current?.kind === "range" && current.min !== undefined ? String(current.min) : "");
  const [max, setMax] = useState(current?.kind === "range" && current.max !== undefined ? String(current.max) : "");
  const num = (s: string) => (s.trim() === "" || Number.isNaN(Number(s)) ? undefined : Number(s));
  const apply = () => { grid.setFilter(col.id, { kind: "range", min: num(min), max: num(max) }); close(); };
  return (
    <form className="w-60 p-2" onSubmit={(e) => { e.preventDefault(); apply(); }}>
      <div className="grid grid-cols-2 gap-2">
        <label className="text-xs text-muted">Min<Input autoFocus inputMode="decimal" value={min} onChange={(e) => setMin(e.target.value)} className="mt-1" /></label>
        <label className="text-xs text-muted">Max<Input inputMode="decimal" value={max} onChange={(e) => setMax(e.target.value)} className="mt-1" /></label>
      </div>
      <div className="mt-2 flex justify-end gap-2">
        <Button size="sm" variant="ghost" type="button" onClick={() => { grid.setFilter(col.id, null); close(); }}>Clear</Button>
        <Button size="sm" variant="primary" type="submit">Apply</Button>
      </div>
    </form>
  );
}

function HeaderFilter<T>({ grid, col }: { grid: Grid<T>; col: GridColumn<T> }) {
  const [open, setOpen] = useState(false);
  const active = !!grid.filters[col.id];
  return (
    <P.Root open={open} onOpenChange={setOpen}>
      <P.Trigger asChild>
        <button type="button" aria-label={`Filter ${col.header}`}
          className={cn("rounded p-0.5 hover:bg-hover hover:text-fg", active ? "text-fg" : "text-faint opacity-60 group-hover:opacity-100")}>
          <Filter className={cn("size-3", active && "fill-current")} />
        </button>
      </P.Trigger>
      <P.Portal>
        <P.Content align="start" sideOffset={4} className="z-[60] rounded-md border border-line bg-panel shadow-lg">
          {open && (col.filter === "range"
            ? <RangeFilter grid={grid} col={col} close={() => setOpen(false)} />
            : <ValuesFilter grid={grid} col={col} close={() => setOpen(false)} />)}
        </P.Content>
      </P.Portal>
    </P.Root>
  );
}

// ── Table ───────────────────────────────────────────────────────────────────

export function GridTable<T>({ grid, rowKey, onRowClick, height = "min(70vh, 720px)", empty }: {
  grid: Grid<T>; rowKey: (r: T) => string; onRowClick?: (r: T) => void; height?: string; empty?: ReactNode;
}) {
  const parent = useRef<HTMLDivElement>(null);
  const rows = grid.displayed;
  const v = useVirtualizer({ count: rows.length, getScrollElement: () => parent.current, estimateSize: () => 36, overscan: 12 });
  const cols = grid.visible;
  const style = { gridTemplateColumns: cols.map((c) => c.width).join(" ") };

  return (
    <div ref={parent} className="overflow-auto" style={{ maxHeight: height }} role="table" aria-rowcount={rows.length}>
      <div className="min-w-full" style={{ minWidth: "max-content" }}>
        <div role="row" className="sticky top-0 z-10 grid h-8 border-b border-line bg-subtle/90 backdrop-blur" style={style}>
          {cols.map((c) => (
            <div key={c.id} role="columnheader" className={cn("group flex items-center gap-1 px-3 text-xs font-medium text-muted", c.align === "right" && "justify-end")}>
              <button type="button" className="inline-flex min-w-0 items-center gap-1 hover:text-fg"
                onClick={() => grid.setSort(grid.sort?.id === c.id ? { id: c.id, desc: !grid.sort.desc } : { id: c.id, desc: true })}>
                <span className="truncate">{c.header}</span>
                {grid.sort?.id === c.id && (grid.sort.desc ? <ArrowDown className="size-3 shrink-0" /> : <ArrowUp className="size-3 shrink-0" />)}
              </button>
              {c.filter && <HeaderFilter grid={grid} col={c} />}
            </div>
          ))}
        </div>
        {!rows.length && empty}
        <div style={{ height: v.getTotalSize(), position: "relative" }}>
          {v.getVirtualItems().map((vi) => {
            const r = rows[vi.index];
            return (
              <div
                key={rowKey(r)}
                role="row"
                tabIndex={onRowClick ? 0 : undefined}
                onClick={onRowClick ? () => onRowClick(r) : undefined}
                onKeyDown={onRowClick ? (e) => e.key === "Enter" && onRowClick(r) : undefined}
                className={cn("absolute inset-x-0 grid h-9 items-center border-b border-line text-[13px]", onRowClick && "cursor-pointer hover:bg-hover focus-visible:bg-hover focus-visible:outline-none")}
                style={{ ...style, transform: `translateY(${vi.start}px)` }}
              >
                {cols.map((c) => (
                  <div key={c.id} role="cell" className={cn("flex min-w-0 items-center px-3", c.align === "right" && "justify-end tabular")}>
                    {c.cell ? c.cell(r) : <span className="truncate" title={asText(c.value(r))}>{asText(c.value(r))}</span>}
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

// ── Level cards ─────────────────────────────────────────────────────────────

export interface LevelCard { key: string; label: string; count: number; hint?: string; tone: "neutral" | "crit" | "high" | "med" | "low" | "ok" }

const CARD_TONE: Record<LevelCard["tone"], string> = {
  neutral: "text-fg",
  crit: "text-crit",
  high: "text-high",
  med: "text-med",
  low: "text-low",
  ok: "text-ok",
};
const CARD_ACTIVE: Record<LevelCard["tone"], string> = {
  neutral: "border-fg/40 bg-subtle",
  crit: "border-crit/50 bg-crit-bg",
  high: "border-high/50 bg-high-bg",
  med: "border-med/50 bg-med-bg",
  low: "border-low/50 bg-low-bg",
  ok: "border-ok/50 bg-ok-bg",
};
const BAR: Record<LevelCard["tone"], string> = { neutral: "bg-faint/40", crit: "bg-crit", high: "bg-high", med: "bg-med", low: "bg-low", ok: "bg-ok" };

/**
 * Counter cards for a batch (threat / clean / …). Clicking a card filters the
 * table to that level; clicking it again clears it. The bar below shows the
 * mix at a glance.
 */
export function LevelCards({ total, cards, active, onToggle, label }: {
  total: number; cards: LevelCard[]; active: string | null; onToggle: (key: string | null) => void; label: string;
}) {
  const sum = cards.reduce((a, c) => a + c.count, 0) || 1;
  return (
    <div className="border-b border-line p-3">
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6" role="group" aria-label={label}>
        <button type="button" onClick={() => onToggle(null)} aria-pressed={active === null}
          className={cn("rounded-md border px-3 py-2 text-left transition-colors", active === null ? CARD_ACTIVE.neutral : "border-line hover:bg-hover")}>
          <div className="text-2xs font-medium tracking-wide text-muted uppercase">Total</div>
          <div className="text-lg font-semibold tabular">{fmtNum(total)}</div>
        </button>
        {cards.map((c) => (
          <button key={c.key} type="button" onClick={() => onToggle(active === c.key ? null : c.key)} aria-pressed={active === c.key}
            title={c.hint} disabled={!c.count && active !== c.key}
            className={cn("rounded-md border px-3 py-2 text-left transition-colors disabled:opacity-50", active === c.key ? CARD_ACTIVE[c.tone] : "border-line hover:bg-hover")}>
            <div className={cn("text-2xs font-medium tracking-wide uppercase", CARD_TONE[c.tone])}>{c.label}</div>
            <div className={cn("text-lg font-semibold tabular", c.count ? CARD_TONE[c.tone] : "text-faint")}>
              {fmtNum(c.count)}
              {total > 0 && c.count > 0 && <span className="ml-1 text-xs font-normal text-muted">{Math.round((c.count / total) * 100)}%</span>}
            </div>
          </button>
        ))}
      </div>
      <div className="mt-2 flex h-1.5 overflow-hidden rounded-full bg-subtle" aria-hidden>
        {cards.map((c) => c.count > 0 && <div key={c.key} className={BAR[c.tone]} style={{ width: `${(c.count / sum) * 100}%` }} />)}
      </div>
    </div>
  );
}
