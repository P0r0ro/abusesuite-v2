import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CheckCheck, Download, Scissors, Search, X } from "lucide-react";
import { useAuth } from "@/auth/auth";
import { RefineDialog } from "./Rules";
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, downloadFrom } from "@/lib/api";
import { fmtDateTime, fmtNum, fmtRelative } from "@/lib/format";
import type { Alert, Rule } from "@/lib/types";
import { useDebounced, useUrlState } from "@/lib/useUrlState";
import { Badge, Cvss, KevBadge, SeverityBadge, type Tone } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Segmented, Tooltip } from "@/ui/Controls";
import { DataTable, Pagination, type ColumnDef } from "@/ui/DataTable";
import { Dialog } from "@/ui/Dialog";
import { Field, Input, Select, Textarea } from "@/ui/Field";
import { EmptyState, ErrorNote, Mono, PageHeader, Panel, Stat } from "@/ui/Panel";

interface AlertList { items: Alert[]; total: number; page: number; per_page: number }
interface AlertStats { total: number; sent: number; failed: number; stored: number; sent_in_period: number; new_cve_alerts: number }

// Opens on delivered alerts; "any" shows every status.
const DEFAULTS = { period: "week", from: "", to: "", status: "sent", q: "", isnew: "", page: "1" };
const STATUS_TONE: Record<string, Tone> = { sent: "ok", failed: "crit", stored: "neutral", closed: "low" };

export default function AlertsPage() {
  const [s, set] = useUrlState(DEFAULTS);
  const [q, setQ] = useState(s.q);
  const dq = useDebounced(q);
  useEffect(() => { if (dq !== s.q) set({ q: dq }); }, [dq]); // eslint-disable-line react-hooks/exhaustive-deps
  const [closing, setClosing] = useState<Alert | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [bulk, setBulk] = useState<null | { kind: "ids"; ids: number[] } | { kind: "filter"; count: number }>(null);
  const [refining, setRefining] = useState<{ rule: Rule; alert: Alert } | null>(null);
  const nav = useNavigate();
  const { isAdmin, can } = useAuth();
  const canRefine = isAdmin || can("soc_rule_refine");
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => api.get<Rule[]>("/filters"), enabled: canRefine, staleTime: 60_000 });

  const custom = s.period === "custom";
  const range = custom ? { date_from: s.from || undefined, date_to: s.to || undefined } : {};
  const period = custom ? undefined : s.period === "all" ? undefined : s.period;
  const params = {
    page: Number(s.page), per_page: 50, period, ...range,
    status: s.status === "any" ? "" : s.status, pql: s.q, is_new: s.isnew === "" ? undefined : s.isnew === "1",
  };
  const list = useQuery({ queryKey: ["alerts", params], queryFn: () => api.get<AlertList>("/alerts", params), placeholderData: keepPreviousData });
  const filterKey = JSON.stringify({ ...params, page: undefined });
  useEffect(() => setSelected(new Set()), [filterKey]);
  const openOnPage = (list.data?.items ?? []).filter((a) => a.status !== "closed").map((a) => a.id);
  const allOnPage = openOnPage.length > 0 && openOnPage.every((id) => selected.has(id));
  const toggleSel = (id: number) => setSelected((cur) => { const n = new Set(cur); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const statParams = custom ? range : { period: s.period }; // "all" is understood as no cutoff
  const stats = useQuery({ queryKey: ["alerts", "stats", statParams], queryFn: () => api.get<AlertStats>("/alerts/stats", statParams) });
  const openRefine = (a: Alert) => {
    const rule = rules.data?.find((r) => r.name === a.rule_name);
    if (!rule) { toast.error(`Rule “${a.rule_name}” no longer exists`); return; }
    setRefining({ rule, alert: a });
  };

  const columns = useMemo<ColumnDef<Alert, unknown>[]>(() => [
    {
      id: "select", enableSorting: false,
      header: () => (
        <input type="checkbox" aria-label="Select all open alerts on this page" className="size-3.5 accent-current align-middle"
          checked={allOnPage} disabled={openOnPage.length === 0}
          onChange={() => setSelected((cur) => { const n = new Set(cur); openOnPage.forEach((id) => (allOnPage ? n.delete(id) : n.add(id))); return n; })} />
      ),
      cell: ({ row }) => row.original.status === "closed" ? null : (
        <input type="checkbox" aria-label={`Select ${row.original.cve_id}`} className="size-3.5 accent-current align-middle"
          checked={selected.has(row.original.id)} onClick={(e) => e.stopPropagation()} onChange={() => toggleSel(row.original.id)} />
      ),
      meta: { className: "w-8 pr-0" },
    },
    { id: "sent_at", header: "When", cell: ({ row }) => <span className="whitespace-nowrap text-muted tabular" title={fmtDateTime(row.original.sent_at)}>{fmtRelative(row.original.sent_at)}</span>, meta: { className: "w-24" } },
    { id: "cve_id", header: "CVE", cell: ({ row }) => <Mono className="font-medium">{row.original.cve_id}</Mono>, meta: { className: "w-40" } },
    {
      id: "what", header: "Vendor · product", enableSorting: false,
      cell: ({ row }) => {
        const c = row.original.cve;
        return c ? (
          <span className="truncate"><span className="font-medium">{c.vendor_display ?? "Unknown"}</span>{c.product_display && <span className="text-muted"> · {c.product_display}</span>}</span>
        ) : <span className="text-faint">—</span>;
      },
    },
    {
      id: "sev", header: "Severity", enableSorting: false,
      cell: ({ row }) => <div className="flex items-center gap-1.5"><SeverityBadge severity={row.original.cve?.severity} />{row.original.cve?.kev_flag && <KevBadge />}</div>,
      meta: { className: "w-36" },
    },
    { id: "cvss", header: "CVSS", enableSorting: false, cell: ({ row }) => <Cvss score={row.original.cve?.cvss_score} />, meta: { align: "right", className: "w-16" } },
    { id: "rule", header: "Rule", cell: ({ row }) => <span className="line-clamp-1 text-muted">{row.original.rule_name}</span>, meta: { className: "hidden lg:table-cell max-w-56" } },
    {
      id: "status", header: "Status",
      cell: ({ row }) => {
        const a = row.original;
        return (
          <span title={a.status === "failed" ? a.error_message ?? "" : a.closed_by_name ? `Closed by ${a.closed_by_name}` : undefined}>
            <Badge tone={STATUS_TONE[a.status] ?? "neutral"}>{a.status}</Badge>
            {!a.is_new_cve && <span className="ml-1.5 text-2xs text-faint" title={a.error_message?.startsWith("Updated: ") ? a.error_message.slice(9) : undefined}>update</span>}
          </span>
        );
      },
      meta: { className: "w-28" },
    },
    {
      id: "act", header: "", enableSorting: false,
      cell: ({ row }) => (
        <span className="flex justify-end gap-1">
          {canRefine && (
            <Tooltip content="Refine rule: stop alerts like this one">
              <Button size="icon" variant="ghost" aria-label={`Refine rule ${row.original.rule_name}`} onClick={(e) => { e.stopPropagation(); openRefine(row.original); }}>
                <Scissors />
              </Button>
            </Tooltip>
          )}
          {row.original.status !== "closed" && (
            <Button size="sm" variant="ghost" onClick={(e) => { e.stopPropagation(); setClosing(row.original); }}>
              <CheckCircle2 /> Close
            </Button>
          )}
        </span>
      ),
      meta: { align: "right", className: "w-32" },
    },
  ], [canRefine, rules.data, selected, allOnPage, openOnPage.join()]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <PageHeader
        title="Alerts"
        description="CVEs that matched a rule. Close an alert once it has been triaged."
        actions={
          <Button onClick={() => downloadFrom("/export/alerts", { mode: "filtered", period, ...range, status: params.status, pql: s.q, is_new: params.is_new }, "alerts.xlsx").catch((e) => toast.error(e.message))}>
            <Download /> Export XLSX
          </Button>
        }
      />
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Alerts in period" value={fmtNum(stats.data?.total)} />
        <Stat label="Delivered" value={fmtNum(stats.data?.sent)} />
        <Stat label="Failed to send" value={fmtNum(stats.data?.failed)} tone={stats.data?.failed ? "crit" : undefined} />
        <Stat label="New CVEs alerted" value={fmtNum(stats.data?.new_cve_alerts)} />
      </div>
      <Panel bodyClassName="p-0">
        <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
          <div className="relative min-w-56 flex-1">
            <Search className="pointer-events-none absolute top-2 left-2.5 size-4 text-faint" aria-hidden />
            <Input aria-label="Search alerts" placeholder="CVE ID or rule name…" value={q} onChange={(e) => setQ(e.target.value)} className="pl-8" />
          </div>
          <Segmented label="Period" value={s.period} onChange={(v) => set({ period: v })}
            options={[{ value: "today", label: "Today" }, { value: "week", label: "7 days" }, { value: "month", label: "30 days" }, { value: "all", label: "All" }, { value: "custom", label: "Custom" }]} />
          {custom && (
            <span className="flex items-center gap-1.5 text-xs text-muted">
              <Input type="date" aria-label="From date" value={s.from} max={s.to || undefined} onChange={(e) => set({ from: e.target.value })} className="w-36" />
              –
              <Input type="date" aria-label="To date" value={s.to} min={s.from || undefined} onChange={(e) => set({ to: e.target.value })} className="w-36" />
            </span>
          )}
          <Select aria-label="Status" value={s.status} onChange={(e) => set({ status: e.target.value })} className="w-32">
            <option value="any">Any status</option><option value="sent">Sent</option><option value="failed">Failed</option>
            <option value="stored">Stored</option><option value="closed">Closed</option>
          </Select>
          <Select aria-label="New or updated" value={s.isnew} onChange={(e) => set({ isnew: e.target.value })} className="w-36">
            <option value="">New + updates</option><option value="1">New CVEs</option><option value="0">Updates</option>
          </Select>
          {s.status !== "closed" && (list.data?.total ?? 0) > 0 && (
            <Button size="sm" variant="ghost" onClick={() => setBulk({ kind: "filter", count: list.data!.total })}
              title="Close every open alert that matches these filters, on all pages">
              <CheckCheck /> Close all in view
            </Button>
          )}
        </div>
        {selected.size > 0 && (
          <div className="flex flex-wrap items-center gap-2 border-b border-line bg-subtle/60 px-3 py-2 text-[13px]">
            <span className="font-medium tabular">{selected.size} selected</span>
            <span className="ml-auto flex gap-2">
              <Button size="sm" variant="primary" onClick={() => setBulk({ kind: "ids", ids: [...selected] })}><CheckCircle2 /> Close selected</Button>
              <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}><X /> Clear</Button>
            </span>
          </div>
        )}
        <ErrorNote error={list.error} />
        <DataTable
          data={list.data?.items ?? []}
          columns={columns}
          loading={list.isFetching}
          rowKey={(a) => String(a.id)}
          onRowClick={(a) => nav(`/cves/${a.cve_id}`)}
          empty={<EmptyState title="No alerts in this view">Alerts appear when a scan finds a CVE matching an enabled rule.</EmptyState>}
        />
        <Pagination page={Number(s.page)} perPage={50} total={list.data?.total ?? 0} onPage={(p) => set({ page: String(p) }, { resetPage: false })} />
      </Panel>
      <CloseDialog alert={closing} onClose={() => setClosing(null)} />
      <BulkCloseDialog
        target={bulk}
        filter={{ status: params.status || undefined, period, date_from: range.date_from, date_to: range.date_to, pql: s.q || undefined, is_new: params.is_new }}
        onClose={() => setBulk(null)}
        onDone={() => setSelected(new Set())}
      />
      {refining && (
        <RefineDialog
          rule={refining.rule}
          onClose={() => setRefining(null)}
          context={`From the ${refining.alert.cve_id} alert. Adds NOT conditions so CVEs like this stop matching.`}
          seed={refining.alert.cve?.product_display ? { type: "product", value: refining.alert.cve.product_display } : undefined}
        />
      )}
    </>
  );
}

function CloseDialog({ alert, onClose }: { alert: Alert | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [notes, setNotes] = useState("");
  useEffect(() => setNotes(""), [alert]);
  const m = useMutation({
    mutationFn: () => api.post<{ webhook_error?: string | null }>(`/alerts/${alert!.id}/close`, { notes: notes.trim() || null }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["alerts"] });
      if (r?.webhook_error) toast.warning(`Closed, but the case update to the CRM failed: ${r.webhook_error}`);
      else toast.success(`${alert!.cve_id} closed`);
      onClose();
    },
  });
  return (
    <Dialog
      open={!!alert}
      onOpenChange={(o) => !o && onClose()}
      title={`Close alert ${alert?.cve_id ?? ""}`}
      description="Record how this was triaged. Connected case integrations are updated."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={m.isPending} onClick={() => m.mutate()}>Close alert</Button></>}
    >
      <Field label="Resolution notes" hint="Optional. Shown in the audit log and sent to case integrations.">
        {(id, d) => <Textarea id={id} aria-describedby={d} rows={4} value={notes} onChange={(e) => setNotes(e.target.value)} maxLength={4000} placeholder="e.g. Not deployed in our estate; FortiOS 7.4 patched on 12 Mar." />}
      </Field>
      <div className="mt-3"><ErrorNote error={m.error} /></div>
    </Dialog>
  );
}

type BulkTarget = null | { kind: "ids"; ids: number[] } | { kind: "filter"; count: number };

function BulkCloseDialog({ target, filter, onClose, onDone }: {
  target: BulkTarget; filter: Record<string, string | boolean | undefined>; onClose: () => void; onDone: () => void;
}) {
  const qc = useQueryClient();
  const [notes, setNotes] = useState("");
  useEffect(() => setNotes(""), [target]);
  const count = target?.kind === "ids" ? target.ids.length : target?.count ?? 0;
  const m = useMutation({
    mutationFn: () => api.post<{ closed: number; webhook_errors: number }>("/alerts/close-bulk", {
      ...(target?.kind === "ids" ? { ids: target.ids } : { filter }),
      notes: notes.trim() || null,
    }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["alerts"] });
      if (r.webhook_errors) toast.warning(`Closed ${fmtNum(r.closed)} alerts, but ${r.webhook_errors} case updates to the CRM failed`);
      else toast.success(`Closed ${fmtNum(r.closed)} alert${r.closed === 1 ? "" : "s"}`);
      onDone();
      onClose();
    },
  });
  return (
    <Dialog
      open={!!target}
      onOpenChange={(o) => !o && onClose()}
      title={target?.kind === "ids" ? `Close ${fmtNum(count)} selected alert${count === 1 ? "" : "s"}` : "Close all alerts in this view"}
      description={target?.kind === "filter"
        ? `Closes every open alert matching the current filters, on all pages (up to ${fmtNum(count)}). Already closed alerts are skipped.`
        : "Connected case integrations are updated for each alert."}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={m.isPending} onClick={() => m.mutate()}>Close alerts</Button></>}
    >
      <Field label="Resolution notes" hint="Optional. Saved on every alert and sent to case integrations.">
        {(id, d) => <Textarea id={id} aria-describedby={d} rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} maxLength={4000} placeholder="e.g. Not deployed in our estate." />}
      </Field>
      <div className="mt-3"><ErrorNote error={m.error} /></div>
    </Dialog>
  );
}
