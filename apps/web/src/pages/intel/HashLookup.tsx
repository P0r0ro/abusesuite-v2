import { Copy, ExternalLink, KeyRound, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useAuth } from "@/auth/auth";
import { api } from "@/lib/api";
import { useBatchScan, type ScanItem } from "@/lib/batchScan";
import { fmtBytes, fmtEpoch, fmtNum } from "@/lib/format";
import { HASH_LEVEL_META, hashLevel, type HashLevel } from "@/lib/levels";
import { extractHashes, hashKind } from "@/lib/iocs";
import { useIntelStatus } from "@/lib/queries";
import { readTable } from "@/lib/sheets";
import type { HashReport } from "@/lib/types";
import { Badge, type Tone } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Sheet } from "@/ui/Dialog";
import { Input, Textarea } from "@/ui/Field";
import { EmptyState, Mono, PageHeader, Panel } from "@/ui/Panel";
import { ColumnChooser, ExportMenu, FilterChips, GridTable, LevelCards, useResultGrid, type GridColumn, type LevelCard } from "@/ui/ResultGrid";
import { CleanListActions, ExtractionSummary, FileButton, KV, ScanControls, SourceTagField } from "./ScanShell";
import { hashSummary } from "@/lib/summaries";
import { copyText } from "@/lib/clipboard";

interface Meta { files?: string[]; source?: string }
type Item = ScanItem<HashReport, Meta>;
const VERDICT_TONE: Record<string, Tone> = { malicious: "crit", suspicious: "high", clean: "ok", unknown: "neutral" };
const vtUrl = (h: string) => `https://www.virustotal.com/gui/file/${h}`;
const short = (h: string) => (h.length > 20 ? `${h.slice(0, 12)}…${h.slice(-6)}` : h);

export default function HashLookup() {
  const { isAdmin } = useAuth();
  const intel = useIntelStatus();
  const keys = intel.data?.vt ?? [];
  const usable = keys.filter((k) => k.state === "ok").length;
  const [params, setParams] = useSearchParams();
  const [text, setText] = useState(params.get("q") ?? "");
  const [level, setLevel] = useState<HashLevel | null>(null);
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<Item | null>(null);

  // The server paces VirusTotal per key (public API: 4/min); one worker per usable key.
  const scan = useBatchScan<HashReport, Meta>(
    (h, signal) => api.get<HashReport>(`/intel/hash/${h}`, undefined, signal),
    { concurrency: Math.min(4, Math.max(1, usable)) },
  );
  const extracted = useMemo(() => extractHashes(text), [text]);
  // Clean list: one hash per line, with the file name(s) found next to it (tab-separated).
  const cleanLines = useMemo(
    () => extracted.hashes.map((h) => (extracted.names.has(h) ? `${h}\t${extracted.names.get(h)!.join(", ")}` : h)),
    [extracted],
  );
  const [source, setSource] = useState("");
  const startScan = () => scan.start(extracted.hashes.map((t) => ({ target: t, meta: { files: extracted.names.get(t), source: source.trim() || undefined } })));

  useEffect(() => {
    const q = params.get("q");
    const hs = q ? extractHashes(q).hashes : [];
    if (hs.length) { scan.start(hs.map((t) => ({ target: t }))); setParams({}, { replace: true }); }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const hasFiles = scan.items.some((it) => it.meta?.files?.length);
  const hasSource = scan.items.some((it) => it.meta?.source);
  const lvl = (r: Item) => hashLevel(r.status, r.result?.verdict);
  const epochDay = (e?: number | null) => (e ? new Date(e * 1000).toISOString().slice(0, 10) : undefined);

  const columns = useMemo<GridColumn<Item>[]>(() => [
    {
      id: "hash", header: "Hash", width: "minmax(14rem,1.4fr)", xlsxWidth: 66, value: (r) => r.target,
      cell: (r) => <span className="flex min-w-0 items-center gap-2"><Badge className="w-14 justify-center">{hashKind(r.target)}</Badge><Mono className="truncate">{short(r.target)}</Mono></span>,
    },
    { id: "kind", header: "Hash type", width: "6rem", xlsxWidth: 9, filter: "values", hidden: true, value: (r) => hashKind(r.target)?.toUpperCase() },
    ...(hasFiles ? [{
      id: "file", header: "Your file name", width: "minmax(10rem,1.2fr)", xlsxWidth: 30, filter: "values" as const,
      value: (r: Item) => r.meta?.files?.join(", "), filterValues: (r: Item) => r.meta?.files ?? [],
    } satisfies GridColumn<Item>] : []),
    ...(hasSource ? [{ id: "source", header: "Source", width: "8rem", xlsxWidth: 16, filter: "values" as const, value: (r: Item) => r.meta?.source } satisfies GridColumn<Item>] : []),
    {
      id: "verdict", header: "Verdict", width: "8.5rem", xlsxWidth: 13, filter: "values",
      value: (r) => HASH_LEVEL_META[lvl(r)].label,
      sortValue: (r) => ({ malicious: 4, suspicious: 3, clean: 2, unknown: 1, failed: 0, pending: -1 })[lvl(r)],
      cell: (r) => r.status === "running" ? <span className="text-xs text-faint">checking…</span>
        : <Badge tone={HASH_LEVEL_META[lvl(r)].tone} title={r.error ?? HASH_LEVEL_META[lvl(r)].hint}>{HASH_LEVEL_META[lvl(r)].label}</Badge>,
      xlsxStyle: (r) => HASH_LEVEL_META[lvl(r)].xlsx,
    },
    {
      id: "det", header: "Malicious", width: "7rem", xlsxWidth: 10, filter: "range", align: "right",
      value: (r) => r.result?.malicious, sortValue: (r) => r.result?.malicious ?? -1,
      cell: (r) => r.result?.engines ? <span><span className={r.result.malicious ? "font-medium text-crit" : ""}>{r.result.malicious}</span><span className="text-faint"> / {r.result.engines}</span></span> : "",
      xlsxStyle: (r) => (r.result?.malicious ? HASH_LEVEL_META[lvl(r)].xlsx : undefined),
    },
    { id: "susp", header: "Suspicious", width: "6.5rem", xlsxWidth: 10, filter: "range", align: "right", hidden: true, value: (r) => r.result?.suspicious },
    { id: "engines", header: "Engines", width: "6rem", xlsxWidth: 9, align: "right", hidden: true, value: (r) => r.result?.engines },
    { id: "label", header: "Threat label", width: "minmax(10rem,1.3fr)", xlsxWidth: 30, filter: "values", value: (r) => r.result?.threat_label ?? r.result?.top_detection ?? undefined },
    { id: "top", header: "Top detection", width: "minmax(10rem,1.2fr)", xlsxWidth: 36, hidden: true, value: (r) => r.result?.top_detection },
    {
      id: "cats", header: "Categories", width: "minmax(9rem,1fr)", xlsxWidth: 24, filter: "values", hidden: true,
      value: (r) => r.result?.threat_categories?.join(", "), filterValues: (r) => r.result?.threat_categories ?? [],
    },
    { id: "type", header: "File type", width: "minmax(7rem,0.8fr)", xlsxWidth: 18, filter: "values", value: (r) => r.result?.file_type, cell: (r) => <span className="truncate text-muted">{r.result?.file_type}</span> },
    { id: "size", header: "Size", width: "6rem", xlsxWidth: 10, align: "right", hidden: true, value: (r) => r.result?.size, cell: (r) => <span className="text-muted">{r.result?.size ? fmtBytes(r.result.size) : ""}</span> },
    {
      id: "name", header: hasFiles ? "Name on VT" : "Name", width: "minmax(10rem,1.2fr)", xlsxWidth: 36,
      value: (r) => r.result?.names?.join(", "),
      cell: (r) => <span className="truncate text-muted" title={r.result?.names?.join("\n")}>{r.result?.names?.[0]}</span>,
    },
    { id: "signer", header: "Signed by", width: "minmax(9rem,1fr)", xlsxWidth: 24, filter: "values", hidden: true, value: (r) => r.result?.signature },
    { id: "seen", header: "First seen", width: "7.5rem", xlsxWidth: 12, value: (r) => epochDay(r.result?.first_seen), cell: (r) => <span className="text-muted tabular">{r.result?.first_seen ? fmtEpoch(r.result.first_seen) : ""}</span> },
    { id: "md5", header: "MD5", width: "18rem", xlsxWidth: 34, hidden: true, value: (r) => r.result?.md5, cell: (r) => <Mono className="truncate">{r.result?.md5}</Mono> },
    { id: "sha1", header: "SHA-1", width: "20rem", xlsxWidth: 42, hidden: true, value: (r) => r.result?.sha1, cell: (r) => <Mono className="truncate">{r.result?.sha1}</Mono> },
    { id: "sha256", header: "SHA-256", width: "24rem", xlsxWidth: 66, hidden: true, value: (r) => r.result?.sha256, cell: (r) => <Mono className="truncate">{r.result?.sha256}</Mono> },
    { id: "error", header: "Error", width: "minmax(10rem,1fr)", xlsxWidth: 30, hidden: true, value: (r) => r.error },
    { id: "link", header: "VirusTotal", width: "minmax(12rem,1fr)", xlsxWidth: 50, hidden: true, value: (r) => vtUrl(r.target), xlsxLink: (r) => vtUrl(r.target) },
    {
      id: "summary", header: "Summary", width: "minmax(16rem,2.5fr)", xlsxWidth: 80, hidden: true,
      value: (r) => (r.status === "done" ? hashSummary(r.result) : undefined),
      cell: (r) => <span className="truncate text-muted" title={hashSummary(r.result)}>{r.status === "done" ? hashSummary(r.result) : ""}</span>,
    },
  ], [hasFiles, hasSource]);  

  const levelRows = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return scan.items.filter((it) => {
      if (level && lvl(it) !== level) return false;
      if (!f) return true;
      const r = it.result;
      return `${it.target} ${(it.meta?.files ?? []).join(" ")} ${r?.threat_label ?? ""} ${(r?.names ?? []).join(" ")} ${r?.file_type ?? ""}`.toLowerCase().includes(f);
    });
  }, [scan.items, level, filter]);  
  const grid = useResultGrid({ columns, rows: levelRows, storageKey: "hash" });

  const levelCounts = useMemo(() => {
    const c: Record<HashLevel, number> = { malicious: 0, suspicious: 0, clean: 0, unknown: 0, failed: 0, pending: 0 };
    for (const it of scan.items) c[lvl(it)]++;
    return c;
  }, [scan.items]);  
  const cards: LevelCard[] = (["malicious", "suspicious", "clean", "unknown", "failed"] as const).map((k) => ({
    key: k, label: HASH_LEVEL_META[k].label, hint: HASH_LEVEL_META[k].hint, tone: HASH_LEVEL_META[k].tone, count: levelCounts[k],
  }));
  const exportOptions = ({ rows }: { rows: Item[] }) => {
    const c: Record<HashLevel, number> = { malicious: 0, suspicious: 0, clean: 0, unknown: 0, failed: 0, pending: 0 };
    for (const it of rows) c[lvl(it)]++;
    return {
      rowStyle: (r: Item) => { const t = HASH_LEVEL_META[lvl(r)].tint; return t ? { fill: t } : undefined; },
      summary: {
        title: "Hash lookup (VirusTotal)",
        rows: [
          { label: "Hashes in this export", value: rows.length },
          { label: "Threats (malicious + suspicious)", value: c.malicious + c.suspicious, style: HASH_LEVEL_META.malicious.xlsx },
          ...(["malicious", "suspicious", "clean", "unknown", "failed", "pending"] as const).filter((k) => c[k] || k !== "pending").map((k) => ({
            label: HASH_LEVEL_META[k].label, value: c[k], style: HASH_LEVEL_META[k].xlsx,
          })),
        ],
      },
    };
  };

  const total = scan.items.length;
  const noKeys = intel.isSuccess && !keys.length;

  return (
    <>
      <PageHeader
        title="Hash lookup"
        description="Check MD5, SHA-1 and SHA-256 hashes against VirusTotal. Lookups are paced on the server to respect the API quota."
        actions={<span className="text-xs text-muted">{keys.length ? `${usable}/${keys.length} keys usable` : null}</span>}
      />
      {noKeys && (
        <div className="mb-4 flex items-center justify-between gap-3 rounded-md border border-high/30 bg-high-bg px-3 py-2 text-[13px] text-high">
          No VirusTotal key is configured.
          {isAdmin ? <Link to="/admin/keys" className="inline-flex items-center gap-1 font-medium underline"><KeyRound className="size-3.5" /> Add a key</Link> : <span>Ask an administrator to add one.</span>}
        </div>
      )}
      <div className="grid gap-4 xl:grid-cols-[24rem_minmax(0,1fr)]">
        <Panel title="Input">
          <div className="space-y-2">
            <Textarea
              aria-label="Hashes or raw text" rows={14} spellCheck={false} className="font-mono text-xs"
              placeholder={"Paste hashes or any text containing them\n(EDR exports, e-mails, reports).\nDuplicates are removed; file names on the\nsame line are kept next to the hash."}
              value={text} onChange={(e) => setText(e.target.value)}
            />
            <div className="flex items-center justify-between gap-2">
              <ExtractionSummary found={extracted.hashes.length} duplicates={extracted.duplicates} named={extracted.names.size} noun="hash" />
              <FileButton accept=".txt,.csv,.tsv,.log,.xlsx" onFile={async (f) => {
                try { setText((await readTable(f)).map((r) => r.join(" ")).join("\n")); }
                catch (e) { toast.error(e instanceof Error ? e.message : "Could not read the file"); }
              }} />
            </div>
            <CleanListActions lines={cleanLines} noun="hash" filePrefix="hashes" />
          </div>
          <div className="mt-4 space-y-3 border-t border-line pt-4">
            <SourceTagField value={source} onChange={setSource} />
            <ScanControls
              state={scan.state} counts={scan.counts} total={total} reason={scan.reason}
              canStart={!noKeys && extracted.hashes.length > 0}
              startLabel={`Look up ${extracted.hashes.length || ""} hashes`.replace("  ", " ")}
              onStart={startScan}
              onStop={scan.stop} onResume={scan.resume} onClear={scan.clear}
            />
          </div>
        </Panel>

        <Panel
          title="Results"
          bodyClassName="p-0"
          actions={total > 0 && (
            <div className="flex items-center gap-2">
              <ColumnChooser grid={grid} />
              <ExportMenu grid={grid} filePrefix="hash-lookup" sheet="Hash lookup" options={exportOptions} />
            </div>
          )}
        >
          {total > 0 ? (
            <>
              <LevelCards label="Verdicts" total={total} cards={cards} active={level} onToggle={(k) => setLevel(k as HashLevel | null)} />
              <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
                <Input aria-label="Search results" placeholder="Search hash, file name, label…" value={filter} onChange={(e) => setFilter(e.target.value)} className="max-w-xs" />
                <span className="text-xs text-muted tabular">{fmtNum(grid.displayed.length)} of {fmtNum(total)} shown</span>
              </div>
              <FilterChips grid={grid} extra={level && (
                <span className="inline-flex h-6 items-center gap-1 rounded-full border border-line bg-subtle pr-1 pl-2.5 text-xs">
                  <span className="text-muted">Verdict:</span> {HASH_LEVEL_META[level].label}
                  <button type="button" aria-label="Remove verdict filter" className="rounded-full p-0.5 text-muted hover:bg-hover hover:text-fg" onClick={() => setLevel(null)}><X className="size-3" /></button>
                </span>
              )} />
              <GridTable grid={grid} rowKey={(r) => r.key} onRowClick={(r) => r.result && setOpen(r)}
                empty={<p className="px-4 py-8 text-center text-[13px] text-muted">Nothing matches these filters.</p>} />
            </>
          ) : (
            <EmptyState title="No results yet">Paste hashes or load a file, then start the lookup.</EmptyState>
          )}
        </Panel>
      </div>

      <Sheet
        open={!!open}
        onOpenChange={(o) => !o && setOpen(null)}
        title={<Mono className="text-[13px]">{open && short(open.target)}</Mono>}
        actions={open && (
          <>
            <Button variant="ghost" size="icon" aria-label="Copy hash" onClick={() => copyText(open.target).then(() => toast.success("Hash copied"))}><Copy /></Button>
            <a href={vtUrl(open.target)} target="_blank" rel="noreferrer" className="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-[13px] text-muted hover:bg-hover hover:text-fg">VirusTotal <ExternalLink className="size-3.5" /></a>
          </>
        )}
      >
        {open?.result && (
          open.result.found ? (
            <>
              <div className="mb-4 flex items-center gap-3">
                <Badge tone={VERDICT_TONE[open.result.verdict]}>{open.result.verdict}</Badge>
                <span className="text-[13px] tabular">{open.result.malicious} malicious · {open.result.suspicious} suspicious · {open.result.engines} engines</span>
              </div>
              <dl>
                {open.meta?.files?.length ? <KV label="Your file name">{open.meta.files.join(", ")}</KV> : null}
                {open.meta?.source ? <KV label="Source">{open.meta.source}</KV> : null}
                <KV label="Threat label">{open.result.threat_label}</KV>
                <KV label="Top detection">{open.result.top_detection}</KV>
                <KV label="Categories">{open.result.threat_categories?.join(", ") || null}</KV>
                <KV label="Families">{open.result.threat_names?.join(", ") || null}</KV>
                {open.result.detections?.length ? (
                  <KV label="Engine detections">
                    <ul className="space-y-0.5">
                      {open.result.detections.map((d) => (
                        <li key={d.engine} className="grid grid-cols-[8rem_1fr] gap-2"><span className="truncate text-muted">{d.engine}</span><Mono className="truncate text-xs">{d.result}</Mono></li>
                      ))}
                    </ul>
                  </KV>
                ) : null}
                <KV label="Summary">
                  <span className="flex items-start gap-2">
                    <span className="min-w-0 flex-1">{hashSummary(open.result)}</span>
                    <Button variant="ghost" size="icon" aria-label="Copy summary" onClick={() => copyText(hashSummary(open.result)).then(() => toast.success("Summary copied"))}><Copy /></Button>
                  </span>
                </KV>
                <KV label="File type">{open.result.file_type}</KV>
                <KV label="Size">{fmtBytes(open.result.size)}</KV>
                <KV label="Names">{open.result.names?.join(", ") || null}</KV>
                <KV label="Signed by">{open.result.signature}</KV>
                <KV label="Tags">{open.result.tags?.join(", ") || null}</KV>
                <KV label="First seen">{fmtEpoch(open.result.first_seen)}</KV>
                <KV label="Last analysis">{fmtEpoch(open.result.last_analysis)}</KV>
                <KV label="MD5"><Mono className="break-all">{open.result.md5}</Mono></KV>
                <KV label="SHA-1"><Mono className="break-all">{open.result.sha1}</Mono></KV>
                <KV label="SHA-256"><Mono className="break-all">{open.result.sha256}</Mono></KV>
              </dl>
            </>
          ) : <EmptyState title="Not known to VirusTotal">No sample with this hash has been submitted.</EmptyState>
        )}
      </Sheet>
    </>
  );
}
