import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Download, FileText, Search, X } from "lucide-react";
import { useAuth } from "@/auth/auth";
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, downloadFrom } from "@/lib/api";
import { fmtDate, fmtNum } from "@/lib/format";
import type { Cve, CvePage } from "@/lib/types";
import { useDebounced, useUrlState } from "@/lib/useUrlState";
import { Cvss, KevBadge, SeverityBadge } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Segmented } from "@/ui/Controls";
import { DataTable, Pagination, type ColumnDef, type SortingState } from "@/ui/DataTable";
import { Input, Select } from "@/ui/Field";
import { EmptyState, ErrorNote, Mono, PageHeader, Panel } from "@/ui/Panel";
import { AffectedChip } from "./AffectedChip";

const DEFAULTS = {
  search: "", pql: "", severity: "", vendor: "", product: "", source: "", kev: "",
  sort: "published_date", order: "desc", page: "1", per: "50",
};
const SOURCES = [["", "All sources"], ["NVD", "NVD"], ["MITRE", "CVE List"], ["CISA_KEV", "CISA KEV"], ["REDHAT", "Red Hat"]];

export default function CveList() {
  const [s, set] = useUrlState(DEFAULTS);
  const nav = useNavigate();
  const [search, setSearch] = useState(s.search);
  const [vendor, setVendor] = useState(s.vendor);
  const [product, setProduct] = useState(s.product);
  const dSearch = useDebounced(search), dVendor = useDebounced(vendor), dProduct = useDebounced(product);
  const [exporting, setExporting] = useState(false);
  // Query mode: PQL applied on Enter (partial queries would only error while typing).
  const [mode, setMode] = useState<"text" | "pql">(s.pql ? "pql" : "text");
  const [pqlText, setPqlText] = useState(s.pql);
  // Selection survives paging, so CVEs from several pages can go into one article.
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const toggleSel = (id: string) => setSelected((cur) => { const n = new Set(cur); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const { can } = useAuth();

  useEffect(() => { if (dSearch !== s.search) set({ search: dSearch }); }, [dSearch]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (dVendor !== s.vendor) set({ vendor: dVendor }); }, [dVendor]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (dProduct !== s.product) set({ product: dProduct }); }, [dProduct]); // eslint-disable-line react-hooks/exhaustive-deps

  const params = {
    page: Number(s.page), per_page: Number(s.per), sort_by: s.sort, sort_order: s.order,
    search: s.search, pql: s.pql || undefined, severity: s.severity, vendor: s.vendor, product: s.product, source: s.source,
    kev_only: s.kev === "1" || undefined,
  };
  const q = useQuery({
    queryKey: ["cves", params],
    queryFn: ({ signal }) => api.get<CvePage>("/cves", params, signal),
    placeholderData: keepPreviousData,
  });

  const sorting: SortingState = [{ id: s.sort, desc: s.order === "desc" }];
  const filtered = !!(s.search || s.pql || s.severity || s.vendor || s.product || s.source || s.kev);
  const pageIds = (q.data?.cves ?? []).map((c) => c.cve_id);
  const allOnPage = pageIds.length > 0 && pageIds.every((id) => selected.has(id));

  const columns = useMemo<ColumnDef<Cve, unknown>[]>(() => [
    {
      id: "select", enableSorting: false,
      header: () => (
        <input type="checkbox" aria-label="Select all on this page" className="size-3.5 accent-current align-middle" checked={allOnPage}
          onChange={() => setSelected((cur) => { const n = new Set(cur); pageIds.forEach((id) => (allOnPage ? n.delete(id) : n.add(id))); return n; })} />
      ),
      cell: ({ row }) => (
        <input type="checkbox" aria-label={`Select ${row.original.cve_id}`} className="size-3.5 accent-current align-middle"
          checked={selected.has(row.original.cve_id)} onClick={(e) => e.stopPropagation()} onChange={() => toggleSel(row.original.cve_id)} />
      ),
      meta: { className: "w-8 pr-0" },
    },
    { id: "cve_id", header: "CVE", cell: ({ row }) => <Mono className="font-medium">{row.original.cve_id}</Mono>, meta: { className: "w-40 whitespace-nowrap" } },
    {
      id: "vendor", header: "Vendor · product",
      cell: ({ row }) => {
        const c = row.original;
        return (
          <div className="flex min-w-0 items-center gap-2">
            <span className="min-w-0 truncate">
              <span className="font-medium">{c.vendor_display ?? <span className="text-faint">Unknown</span>}</span>
              {c.product_display && <span className="text-muted"> · {c.product_display}</span>}
            </span>
            <AffectedChip cve={c} />
          </div>
        );
      },
      meta: { className: "max-w-[22rem]" },
    },
    {
      id: "description", header: "Description", enableSorting: false,
      cell: ({ row }) => <span className="line-clamp-1 text-muted" title={row.original.description ?? ""}>{row.original.description}</span>,
      meta: { className: "hidden xl:table-cell max-w-[28rem]" },
    },
    {
      id: "severity", header: "Severity",
      cell: ({ row }) => <div className="flex items-center gap-1.5"><SeverityBadge severity={row.original.severity} />{row.original.kev_flag && <KevBadge />}</div>,
      meta: { className: "w-36" },
    },
    { id: "cvss_score", header: "CVSS", cell: ({ row }) => <Cvss score={row.original.cvss_score} />, meta: { align: "right", className: "w-16" } },
    { id: "published_date", header: "Published", cell: ({ row }) => <span className="text-muted tabular">{fmtDate(row.original.published_date)}</span>, meta: { className: "w-28 whitespace-nowrap" } },
  ], [selected, allOnPage, pageIds.join()]); // eslint-disable-line react-hooks/exhaustive-deps

  async function doExport() {
    setExporting(true);
    try {
      await downloadFrom("/export/cves", { ...params, page: undefined, per_page: undefined, mode: "filtered" }, "cves.xlsx");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Export failed");
    } finally {
      setExporting(false);
    }
  }

  return (
    <>
      <PageHeader
        title="CVE database"
        description={q.data ? `${fmtNum(q.data.total)} ${filtered ? "matching" : "tracked"} vulnerabilities` : "Search and filter tracked vulnerabilities."}
        actions={<Button onClick={doExport} loading={exporting}><Download /> Export XLSX</Button>}
      />
      <Panel bodyClassName="p-0">
        <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
          <Segmented label="Search mode" value={mode} onChange={(m) => { setMode(m); if (m === "text") { setPqlText(""); set({ pql: "" }); } else { setSearch(""); set({ search: "" }); } }}
            options={[{ value: "text", label: "Text" }, { value: "pql", label: "Query" }]} />
          {mode === "text" ? (
            <div className="relative min-w-56 flex-1">
              <Search className="pointer-events-none absolute top-2 left-2.5 size-4 text-faint" aria-hidden />
              <Input aria-label="Search" placeholder="CVE ID, vendor, product or text…" value={search} onChange={(e) => setSearch(e.target.value)} className="pl-8" />
            </div>
          ) : (
            <form className="relative min-w-56 flex-1" onSubmit={(e) => { e.preventDefault(); set({ pql: pqlText.trim() }); }}>
              <Input aria-label="PQL query" spellCheck={false} className="pr-16 font-mono text-xs"
                placeholder='vendor:fortinet AND cvss:>=9   (press Enter)' value={pqlText} onChange={(e) => setPqlText(e.target.value)} />
              <kbd className="pointer-events-none absolute top-1.5 right-2 rounded border border-line px-1.5 text-2xs text-faint">Enter</kbd>
            </form>
          )}
          <Input aria-label="Vendor" placeholder="Vendor" value={vendor} onChange={(e) => setVendor(e.target.value)} className="w-36" />
          <Input aria-label="Product" placeholder="Product" value={product} onChange={(e) => setProduct(e.target.value)} className="w-36" />
          <Select aria-label="Severity" value={s.severity} onChange={(e) => set({ severity: e.target.value })} className="w-36">
            <option value="">All severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="CRITICAL,HIGH">Critical + high</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </Select>
          <Select aria-label="Source" value={s.source} onChange={(e) => set({ source: e.target.value })} className="w-32">
            {SOURCES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </Select>
          <Segmented label="Exploitation" value={s.kev || "all"} onChange={(v) => set({ kev: v === "all" ? "" : "1" })}
            options={[{ value: "all", label: "All" }, { value: "1", label: "KEV only" }]} />
          {filtered && (
            <Button variant="ghost" size="sm" onClick={() => { setSearch(""); setPqlText(""); setVendor(""); setProduct(""); set({ search: "", pql: "", severity: "", vendor: "", product: "", source: "", kev: "" }); }}>
              <X /> Clear
            </Button>
          )}
        </div>
        {selected.size > 0 && (
          <div className="flex flex-wrap items-center gap-2 border-b border-line bg-subtle/60 px-3 py-2 text-[13px]">
            <span className="font-medium tabular">{selected.size} selected</span>
            <span className="truncate text-xs text-muted">{[...selected].slice(0, 4).join(", ")}{selected.size > 4 && ` +${selected.size - 4}`}</span>
            <span className="ml-auto flex gap-2">
              {can("knowledge") && (
                <Button size="sm" variant="primary" onClick={() => nav(`/articles?cves=${encodeURIComponent([...selected].join(","))}`)}>
                  <FileText /> Create article
                </Button>
              )}
              <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}><X /> Clear</Button>
            </span>
          </div>
        )}
        <ErrorNote error={q.error} />
        <DataTable
          data={q.data?.cves ?? []}
          columns={columns}
          loading={q.isFetching}
          rowKey={(c) => c.cve_id}
          onRowClick={(c) => nav(`/cves/${c.cve_id}`)}
          sorting={sorting}
          onSortingChange={(up) => {
            const next = typeof up === "function" ? up(sorting) : up;
            if (next[0]) set({ sort: next[0].id, order: next[0].desc ? "desc" : "asc" });
          }}
          empty={<EmptyState title="No CVEs match these filters">Try a broader search, or clear the filters.</EmptyState>}
        />
        <div className="flex items-center justify-between">
          <div className="pl-3">
            <Select aria-label="Rows per page" value={s.per} onChange={(e) => set({ per: e.target.value })} className="h-7 w-28 text-xs">
              {[25, 50, 100, 200].map((n) => <option key={n} value={n}>{n} / page</option>)}
            </Select>
          </div>
          <div className="flex-1">
            <Pagination page={Number(s.page)} perPage={Number(s.per)} total={q.data?.total ?? 0} onPage={(p) => set({ page: String(p) }, { resetPage: false })} />
          </div>
        </div>
      </Panel>
    </>
  );
}
