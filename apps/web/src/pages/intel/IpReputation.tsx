import { Copy, ExternalLink, KeyRound, PencilLine, X } from "lucide-react";
import { copyText } from "@/lib/clipboard";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useAuth } from "@/auth/auth";
import { categoryNames } from "@/lib/abuseCategories";
import { api } from "@/lib/api";
import { useBatchScan, type ScanItem } from "@/lib/batchScan";
import { fmtDate, fmtNum } from "@/lib/format";
import { IP_LEVEL_META, ipLevel, type IpLevel } from "@/lib/levels";
import { extractIps } from "@/lib/iocs";
import { useIntelStatus } from "@/lib/queries";
import { readTable } from "@/lib/sheets";
import type { IpReport } from "@/lib/types";
import { Badge, type Tone } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Tabs } from "@/ui/Controls";
import { Dialog, Sheet } from "@/ui/Dialog";
import { Field, Input, Select, Textarea } from "@/ui/Field";
import { EmptyState, Mono, PageHeader, Panel } from "@/ui/Panel";
import { ColumnChooser, ExportMenu, FilterChips, GridTable, LevelCards, useResultGrid, type GridColumn, type LevelCard } from "@/ui/ResultGrid";
import { CleanListActions, ExtractionSummary, FileButton, KV, Meter, ScanControls, SourceTagField } from "./ScanShell";
import { ipSummary } from "@/lib/summaries";

interface Meta { resolution?: string; source?: string }
type Item = ScanItem<IpReport, Meta>;

export const riskTone = (s?: number | null): Tone => (s === null || s === undefined ? "neutral" : s >= 75 ? "crit" : s >= 25 ? "high" : s > 0 ? "low" : "ok");
const riskBar = (s: number) => (s >= 75 ? "bg-crit" : s >= 25 ? "bg-high" : s > 0 ? "bg-low" : "bg-ok");
const profileUrl = (ip: string) => `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`;

export default function IpReputation() {
  const { isAdmin } = useAuth();
  const intel = useIntelStatus();
  const keys = intel.data?.abuseipdb ?? [];
  const usable = keys.filter((k) => k.state === "ok");
  const [params, setParams] = useSearchParams();
  const [mode, setMode] = useState<"list" | "pairs">("list");
  const [text, setText] = useState(params.get("q") ?? "");
  const [maxAge, setMaxAge] = useState("90");
  const [pairs, setPairs] = useState<{ target: string; meta: Meta }[]>([]);
  const [pairSource, setPairSource] = useState("");
  const [pairInfo, setPairInfo] = useState("");
  const [level, setLevel] = useState<IpLevel | null>(null);
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<Item | null>(null);
  const [bulkOpen, setBulkOpen] = useState(false);

  const scan = useBatchScan<IpReport, Meta>(
    (ip, signal) => api.get<IpReport>(`/intel/ip/${encodeURIComponent(ip)}`, { max_age_days: maxAge }, signal),
    { concurrency: 3 },
  );
  const extracted = useMemo(() => extractIps(text), [text]);

  // Deep link from the command palette: /ip?q=1.2.3.4 runs immediately.
  useEffect(() => {
    const q = params.get("q");
    if (q && extractIps(q).public.length) {
      scan.start(extractIps(q).public.map((t) => ({ target: t })));
      setParams({}, { replace: true });
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  async function loadPairs(file: File) {
    try {
      const rows = await readTable(file);
      if (!rows.length) throw new Error("The file is empty");
      const header = rows[0].map((h) => h.toLowerCase());
      let ipCol = header.findIndex((h) => /\b(ip|address|indicator|ioc)\b/.test(h));
      let resCol = header.findIndex((h) => /resol|verdict|classification|status|comment/.test(h));
      const hasHeader = ipCol >= 0;
      const body = hasHeader ? rows.slice(1) : rows;
      if (ipCol < 0) ipCol = rows[0].findIndex((c) => extractIps(c).public.length + extractIps(c).skipped.length > 0);
      if (ipCol < 0) throw new Error("No column with IP addresses found");
      if (resCol < 0) resCol = ipCol === 0 ? 1 : 0;
      // One lookup per IP; every distinct resolution seen for it is kept ("A; B").
      const byIp = new Map<string, string[]>();
      let skipped = 0;
      let dupes = 0;
      for (const r of body) {
        const ex = extractIps(r[ipCol] ?? "");
        skipped += ex.skipped.length;
        const res = (r[resCol] ?? "").trim();
        for (const ip of ex.public) {
          const list = byIp.get(ip);
          if (!list) { byIp.set(ip, res ? [res] : []); continue; }
          dupes++;
          if (res && !list.includes(res)) list.push(res);
        }
      }
      const out = [...byIp].map(([target, res]) => ({ target, meta: { resolution: res.join("; ") } as Meta }));
      setPairs(out);
      setPairInfo(`${file.name}: ${out.length} unique public IPs${dupes ? `, ${dupes} duplicate rows merged` : ""}${skipped ? `, ${skipped} private skipped` : ""}. IP column “${hasHeader ? rows[0][ipCol] : `#${ipCol + 1}`}”, resolution column “${hasHeader ? rows[0][resCol] ?? "—" : `#${resCol + 1}`}”.`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not read the file");
    }
  }

  async function loadText(file: File) {
    try {
      const rows = await readTable(file);
      setText(rows.map((r) => r.join(" ")).join("\n"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not read the file");
    }
  }

  const start = () => {
    const source = pairSource.trim() || undefined;
    if (mode === "list") scan.start(extracted.public.map((t) => ({ target: t, meta: { source } })));
    else scan.start(pairs.map((p) => ({ ...p, meta: { ...p.meta, source } })));
  };

  const hasPairs = scan.items.some((it) => it.meta?.resolution !== undefined);
  const hasSource = scan.items.some((it) => it.meta?.source);
  const lvl = (r: Item) => ipLevel(r.status, r.result?.abuse_score);
  const yn = (v?: boolean | null) => (v === null || v === undefined ? undefined : v);

  const columns = useMemo<GridColumn<Item>[]>(() => [
    { id: "ip", header: "IP address", width: "minmax(10rem,1.2fr)", xlsxWidth: 22, value: (r) => r.target, cell: (r) => <Mono className="truncate">{r.target}</Mono> },
    ...(hasPairs ? [{
      id: "res", header: "Resolution", width: "minmax(10rem,1.5fr)", xlsxWidth: 30, filter: "values" as const, value: (r: Item) => r.meta?.resolution,
      cell: (r: Item) => (
        <input
          aria-label={`Resolution for ${r.target}`}
          value={r.meta?.resolution ?? ""}
          onClick={(e) => e.stopPropagation()}
          onKeyDown={(e) => e.stopPropagation()}
          onChange={(e) => scan.patchMeta(r.key, { resolution: e.target.value })}
          className="h-7 w-full rounded border border-transparent bg-transparent px-1.5 hover:border-line focus:border-ring focus:outline-none"
        />
      ),
    } satisfies GridColumn<Item>] : []),
    ...(hasSource ? [{ id: "source", header: "Source", width: "8rem", xlsxWidth: 16, filter: "values" as const, value: (r: Item) => r.meta?.source } satisfies GridColumn<Item>] : []),
    {
      id: "level", header: "Threat level", width: "8.5rem", xlsxWidth: 14, filter: "values",
      value: (r) => IP_LEVEL_META[lvl(r)].label,
      sortValue: (r) => r.status === "done" ? (r.result?.abuse_score ?? 0) : -1,
      cell: (r) => r.status === "running" ? <span className="text-xs text-faint">checking…</span>
        : <Badge tone={IP_LEVEL_META[lvl(r)].tone} title={r.error ?? IP_LEVEL_META[lvl(r)].hint}>{IP_LEVEL_META[lvl(r)].label}</Badge>,
      xlsxStyle: (r) => IP_LEVEL_META[lvl(r)].xlsx,
    },
    {
      id: "score", header: "Risk score", width: "9rem", xlsxWidth: 11, filter: "range", align: undefined,
      value: (r) => r.result?.abuse_score ?? (r.status === "error" ? "error" : undefined),
      sortValue: (r) => r.result?.abuse_score ?? -1,
      cell: (r) => r.status === "done" ? <Meter value={r.result?.abuse_score ?? 0} tone={riskBar(r.result?.abuse_score ?? 0)} /> : null,
      xlsxStyle: (r) => r.status === "done" ? IP_LEVEL_META[lvl(r)].xlsx : undefined,
    },
    {
      id: "cats", header: "Reported for", width: "minmax(10rem,1.5fr)", xlsxWidth: 40, filter: "values",
      value: (r) => categoryNames(r.result?.top_categories).join(", "),
      filterValues: (r) => categoryNames(r.result?.top_categories),
      cell: (r) => <span className="truncate text-muted" title={categoryNames(r.result?.top_categories).join(", ")}>{categoryNames(r.result?.top_categories).slice(0, 3).join(", ")}</span>,
    },
    {
      id: "summary", header: "Summary", width: "minmax(16rem,2.5fr)", xlsxWidth: 70, hidden: true,
      value: (r) => (r.status === "done" ? ipSummary(r.result) : undefined),
      cell: (r) => <span className="truncate text-muted" title={ipSummary(r.result)}>{r.status === "done" ? ipSummary(r.result) : ""}</span>,
    },
    { id: "cc", header: "Country", width: "5.5rem", xlsxWidth: 9, filter: "values", value: (r) => r.result?.country_code, cell: (r) => <span className="text-muted">{r.result?.country_code ?? ""}</span> },
    { id: "isp", header: "ISP / organisation", width: "minmax(12rem,2fr)", xlsxWidth: 32, filter: "values", value: (r) => r.result?.isp },
    { id: "usage", header: "Usage type", width: "minmax(9rem,1fr)", xlsxWidth: 24, filter: "values", value: (r) => r.result?.usage_type, cell: (r) => <span className="truncate text-muted">{r.result?.usage_type}</span> },
    { id: "reports", header: "Reports", width: "6rem", xlsxWidth: 10, filter: "range", align: "right", value: (r) => r.result?.total_reports },
    { id: "users", header: "Reporters", width: "6.5rem", xlsxWidth: 11, filter: "range", align: "right", hidden: true, value: (r) => r.result?.distinct_users },
    {
      id: "last", header: "Last report", width: "7.5rem", xlsxWidth: 20,
      value: (r) => r.result?.last_reported_at, sortValue: (r) => r.result?.last_reported_at ?? "",
      cell: (r) => <span className="text-muted tabular">{r.result?.last_reported_at ? fmtDate(r.result.last_reported_at) : ""}</span>,
    },
    { id: "domain", header: "Domain", width: "minmax(9rem,1fr)", xlsxWidth: 24, filter: "values", hidden: true, value: (r) => r.result?.domain },
    { id: "hosts", header: "Hostnames", width: "minmax(10rem,1fr)", xlsxWidth: 30, hidden: true, value: (r) => r.result?.hostnames?.join(", ") },
    { id: "tor", header: "Tor", width: "4.5rem", xlsxWidth: 6, filter: "values", hidden: true, value: (r) => yn(r.result?.is_tor) },
    { id: "wl", header: "Whitelisted", width: "6.5rem", xlsxWidth: 11, filter: "values", hidden: true, value: (r) => yn(r.result?.is_whitelisted) },
    { id: "ver", header: "IP version", width: "6rem", xlsxWidth: 9, filter: "values", hidden: true, value: (r) => (r.result?.ip_version ? `v${r.result.ip_version}` : undefined) },
    { id: "error", header: "Error", width: "minmax(10rem,1fr)", xlsxWidth: 30, hidden: true, value: (r) => r.error },
    { id: "link", header: "AbuseIPDB", width: "minmax(12rem,1fr)", xlsxWidth: 45, hidden: true, value: (r) => profileUrl(r.target), xlsxLink: (r) => profileUrl(r.target) },
  ], [hasPairs, hasSource, scan.patchMeta]); // eslint-disable-line react-hooks/exhaustive-deps

  // Counter cards narrow the rows; column filters and the text box narrow further.
  const levelRows = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return scan.items.filter((it) => {
      if (level && lvl(it) !== level) return false;
      if (!f) return true;
      const r = it.result;
      return `${it.target} ${r?.isp ?? ""} ${r?.country_code ?? ""} ${r?.domain ?? ""} ${it.meta?.resolution ?? ""}`.toLowerCase().includes(f);
    });
  }, [scan.items, level, filter]);  
  const grid = useResultGrid({ columns, rows: levelRows, storageKey: "ip", defaultSort: undefined });

  const levelCounts = useMemo(() => {
    const c: Record<IpLevel, number> = { high: 0, medium: 0, low: 0, clean: 0, failed: 0, pending: 0 };
    for (const it of scan.items) c[lvl(it)]++;
    return c;
  }, [scan.items]);  
  const cards: LevelCard[] = (["high", "medium", "low", "clean", "failed"] as const).map((k) => ({
    key: k, label: IP_LEVEL_META[k].label, hint: IP_LEVEL_META[k].hint, tone: IP_LEVEL_META[k].tone, count: levelCounts[k],
  }));
  const exportOptions = ({ rows }: { rows: Item[] }) => {
    const c: Record<IpLevel, number> = { high: 0, medium: 0, low: 0, clean: 0, failed: 0, pending: 0 };
    for (const it of rows) c[lvl(it)]++;
    return {
      rowStyle: (r: Item) => { const t = IP_LEVEL_META[lvl(r)].tint; return t ? { fill: t } : undefined; },
      summary: {
        title: "IP reputation (AbuseIPDB)",
        rows: [
          { label: "IPs in this export", value: rows.length },
          ...(["high", "medium", "low", "clean", "failed", "pending"] as const).filter((k) => c[k] || k !== "pending").map((k) => ({
            label: `${IP_LEVEL_META[k].label} (${IP_LEVEL_META[k].hint.toLowerCase()})`, value: c[k], style: IP_LEVEL_META[k].xlsx,
          })),
          { label: "Report window", value: `${maxAge} days` },
        ],
      },
    };
  };

  const total = scan.items.length;
  const noKeys = intel.isSuccess && !keys.length;

  return (
    <>
      <PageHeader
        title="IP reputation"
        description="Check IP addresses against AbuseIPDB. Requests go through the AbuseSuite server; keys never reach the browser."
        actions={
          <span className="text-xs text-muted">
            {keys.length ? <>{usable.length}/{keys.length} keys usable{usable.some((k) => k.remaining !== null) && <> · {usable.reduce((a, k) => a + (k.remaining ?? 0), 0).toLocaleString()} checks left today</>}</> : null}
          </span>
        }
      />
      {noKeys && (
        <div className="mb-4 flex items-center justify-between gap-3 rounded-md border border-high/30 bg-high-bg px-3 py-2 text-[13px] text-high">
          No AbuseIPDB key is configured.
          {isAdmin ? <Link to="/admin/keys" className="inline-flex items-center gap-1 font-medium underline"><KeyRound className="size-3.5" /> Add a key</Link> : <span>Ask an administrator to add one.</span>}
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-[24rem_minmax(0,1fr)]">
        <Panel title="Input">
          <Tabs value={mode} onValueChange={(v) => setMode(v as "list" | "pairs")} items={[{ value: "list", label: "IP list" }, { value: "pairs", label: "IP + resolution sheet" }]}>
            {mode === "list" ? (
              <div className="space-y-2">
                <Textarea
                  aria-label="IP addresses or raw text"
                  rows={12}
                  spellCheck={false}
                  className="font-mono text-xs"
                  placeholder={"Paste IPs, CIDR ranges (up to /20), logs or e-mail text.\nDefanged forms like 1.2.3[.]4 are recognised.\nDuplicates, private and reserved ranges are removed."}
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                />
                <div className="flex items-center justify-between gap-2">
                  <ExtractionSummary found={extracted.public.length} skipped={extracted.skipped.length} duplicates={extracted.duplicates}
                    ranges={extracted.ranges} tooLarge={extracted.tooLarge} noun="IP" />
                  <FileButton accept=".txt,.csv,.tsv,.log,.xlsx" onFile={loadText} />
                </div>
                <CleanListActions lines={extracted.public} noun="IP" filePrefix="ips" />
              </div>
            ) : (
              <div className="space-y-3">
                <p className="text-[13px] text-muted">Load a sheet with an IP column and a resolution/verdict column. Resolutions are kept next to the results and in the export.</p>
                <FileButton accept=".xlsx,.csv,.tsv" onFile={loadPairs} label="Load sheet" />
                {pairInfo && <p className="text-xs text-muted">{pairInfo}</p>}
              </div>
            )}
          </Tabs>
          <div className="mt-4 space-y-3 border-t border-line pt-4">
            <SourceTagField value={pairSource} onChange={setPairSource} />
            <Field label="Report window">
              {(id) => (
                <Select id={id} value={maxAge} onChange={(e) => setMaxAge(e.target.value)} disabled={scan.state === "running"}>
                  <option value="30">Last 30 days</option><option value="90">Last 90 days</option>
                  <option value="180">Last 180 days</option><option value="365">Last 365 days</option>
                </Select>
              )}
            </Field>
            <ScanControls
              state={scan.state} counts={scan.counts} total={total} reason={scan.reason}
              canStart={!noKeys && (mode === "list" ? extracted.public.length > 0 : pairs.length > 0)}
              startLabel={`Check ${mode === "list" ? extracted.public.length || "" : pairs.length || ""} IPs`.replace("  ", " ")}
              onStart={start} onStop={scan.stop} onResume={scan.resume} onClear={scan.clear}
            />
          </div>
        </Panel>

        <Panel
          title="Results"
          bodyClassName="p-0"
          actions={total > 0 && (
            <div className="flex items-center gap-2">
              <ColumnChooser grid={grid} />
              <ExportMenu grid={grid} filePrefix="ip-reputation" sheet="IP reputation" options={exportOptions} />
            </div>
          )}
        >
          {total > 0 ? (
            <>
              <LevelCards label="Threat levels" total={total} cards={cards} active={level} onToggle={(k) => setLevel(k as IpLevel | null)} />
              <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
                <Input aria-label="Search results" placeholder="Search IP, ISP, country, resolution…" value={filter} onChange={(e) => setFilter(e.target.value)} className="max-w-xs" />
                <span className="text-xs text-muted tabular">{fmtNum(grid.displayed.length)} of {fmtNum(total)} shown</span>
                {hasPairs && <Button size="sm" className="ml-auto" onClick={() => setBulkOpen(true)}><PencilLine /> Bulk edit resolutions</Button>}
              </div>
              <FilterChips grid={grid} extra={level && (
                <span className="inline-flex h-6 items-center gap-1 rounded-full border border-line bg-subtle pr-1 pl-2.5 text-xs">
                  <span className="text-muted">Level:</span> {IP_LEVEL_META[level].label}
                  <button type="button" aria-label="Remove level filter" className="rounded-full p-0.5 text-muted hover:bg-hover hover:text-fg" onClick={() => setLevel(null)}><X className="size-3" /></button>
                </span>
              )} />
              <GridTable grid={grid} rowKey={(r) => r.key} onRowClick={(r) => r.result && setOpen(r)}
                empty={<p className="px-4 py-8 text-center text-[13px] text-muted">Nothing matches these filters.</p>} />
            </>
          ) : (
            <EmptyState title="No results yet">Paste addresses or load a file, then start the check.</EmptyState>
          )}
        </Panel>
      </div>

      <BulkResolutionDialog
        open={bulkOpen} onOpenChange={setBulkOpen} items={scan.items}
        onApply={(from, to) => {
          scan.patchMetaWhere((it) => from.has(it.meta?.resolution ?? ""), { resolution: to });
          toast.success("Resolutions updated");
        }}
      />
      <Sheet
        open={!!open}
        onOpenChange={(o) => !o && setOpen(null)}
        title={<Mono className="text-[15px]">{open?.target}</Mono>}
        actions={open && <a href={profileUrl(open.target)} target="_blank" rel="noreferrer" className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-[13px] text-muted hover:bg-hover hover:text-fg">AbuseIPDB <ExternalLink className="size-3.5" /></a>}
      >
        {open?.result && (
          <>
            <div className="mb-4 flex items-center gap-3">
              <Badge tone={riskTone(open.result.abuse_score)}>Risk {open.result.abuse_score ?? 0}%</Badge>
              {open.result.is_tor && <Badge tone="high">Tor exit</Badge>}
              {open.result.is_whitelisted && <Badge tone="ok">Whitelisted</Badge>}
              {open.result.cached && <span className="text-xs text-faint">cached result</span>}
            </div>
            <dl>
              <KV label="ISP">{open.result.isp}</KV>
              <KV label="Usage type">{open.result.usage_type}</KV>
              <KV label="Domain">{open.result.domain}</KV>
              <KV label="Hostnames">{open.result.hostnames.join(", ") || null}</KV>
              <KV label="Country">{[open.result.country, open.result.country_code].filter(Boolean).join(" · ") || null}</KV>
              <KV label="Reports">{open.result.total_reports} from {open.result.distinct_users} reporters</KV>
              <KV label="Last reported">{open.result.last_reported_at ? fmtDate(open.result.last_reported_at) : null}</KV>
              <KV label="Reported for">{categoryNames(open.result.top_categories).join(", ") || null}</KV>
              {open.result.comments?.length ? (
                <KV label="Recent comments">
                  <ul className="space-y-1">{open.result.comments.map((c, i) => <li key={i} className="text-muted">“{c}”</li>)}</ul>
                </KV>
              ) : null}
              <KV label="Summary">
                <span className="flex items-start gap-2">
                  <span className="min-w-0 flex-1">{ipSummary(open.result)}</span>
                  <Button variant="ghost" size="icon" aria-label="Copy summary" onClick={() => copyText(ipSummary(open.result)).then(() => toast.success("Summary copied"))}><Copy /></Button>
                </span>
              </KV>
              {open.meta?.resolution !== undefined && <KV label="Resolution">{open.meta.resolution}</KV>}
              {open.meta?.source && <KV label="Source">{open.meta.source}</KV>}
            </dl>
          </>
        )}
      </Sheet>
    </>
  );
}

/** Replace several resolution values at once (e.g. normalise "FP", "false pos" to one value). */
function BulkResolutionDialog({ open, onOpenChange, items, onApply }: {
  open: boolean; onOpenChange: (o: boolean) => void; items: Item[]; onApply: (from: Set<string>, to: string) => void;
}) {
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [value, setValue] = useState("");
  const counts = useMemo(() => {
    const m = new Map<string, number>();
    for (const it of items) { const r = it.meta?.resolution ?? ""; m.set(r, (m.get(r) ?? 0) + 1); }
    return [...m].sort((a, b) => a[0].localeCompare(b[0]));
  }, [items]);
  const affected = counts.filter(([r]) => picked.has(r)).reduce((a, [, n]) => a + n, 0);
  const toggle = (r: string) => setPicked((p) => { const n = new Set(p); if (n.has(r)) n.delete(r); else n.add(r); return n; });
  const close = (o: boolean) => { if (!o) { setPicked(new Set()); setValue(""); } onOpenChange(o); };
  return (
    <Dialog
      open={open} onOpenChange={close} title="Bulk edit resolutions"
      description="Pick the current values to replace, then enter the new one."
      footer={<>
        <Button variant="ghost" onClick={() => close(false)}>Cancel</Button>
        <Button variant="primary" disabled={!picked.size || !value.trim()} onClick={() => { onApply(picked, value.trim()); close(false); }}>
          Apply to {affected} row{affected === 1 ? "" : "s"}
        </Button>
      </>}
    >
      <div className="mb-2 flex gap-2 text-xs">
        <button type="button" className="text-muted underline hover:text-fg" onClick={() => setPicked(new Set(counts.map(([r]) => r)))}>Select all</button>
        <button type="button" className="text-muted underline hover:text-fg" onClick={() => setPicked(new Set())}>None</button>
      </div>
      <ul className="mb-4 max-h-64 divide-y divide-line overflow-y-auto rounded-md border border-line">
        {counts.map(([r, n]) => (
          <li key={r}>
            <label className="flex cursor-pointer items-center gap-2.5 px-3 py-2 text-[13px] hover:bg-hover">
              <input type="checkbox" className="size-4 accent-current" checked={picked.has(r)} onChange={() => toggle(r)} />
              <span className={r ? "truncate" : "italic text-faint"}>{r || "(empty)"}</span>
              <span className="ml-auto text-xs text-muted tabular">{n}</span>
            </label>
          </li>
        ))}
      </ul>
      <Field label="New resolution">
        {(id) => <Input id={id} value={value} onChange={(e) => setValue(e.target.value)} placeholder="e.g. False positive" />}
      </Field>
    </Dialog>
  );
}
