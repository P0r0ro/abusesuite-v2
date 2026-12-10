import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { useAuth } from "@/auth/auth";
import { api } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useDebounced, useUrlState } from "@/lib/useUrlState";
import { Badge, type Tone } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Switch } from "@/ui/Controls";
import { DataTable, Pagination, type ColumnDef } from "@/ui/DataTable";
import { Confirm } from "@/ui/Dialog";
import { Input, Select } from "@/ui/Field";
import { EmptyState, ErrorNote, Mono, PageHeader, Panel } from "@/ui/Panel";

interface Log { id: number; worker_type: string; level: string; message: string; timestamp: string | null; task_id: string | null; details: unknown }
const LEVEL: Record<string, Tone> = { ERROR: "crit", CRITICAL: "crit", WARNING: "high", INFO: "neutral", DEBUG: "neutral" };

export default function LogsPage() {
  const { isAdmin } = useAuth();
  const qc = useQueryClient();
  const [s, set] = useUrlState({ worker: "", level: "", q: "", page: "1" });
  const [q, setQ] = useState(s.q);
  const dq = useDebounced(q);
  useEffect(() => { if (dq !== s.q) set({ q: dq }); }, [dq]); // eslint-disable-line react-hooks/exhaustive-deps
  const [live, setLive] = useState(true);
  const [expanded, setExpanded] = useState<number | null>(null);
  const types = useQuery({ queryKey: ["log-types"], queryFn: () => api.get<{ type: string; count: number }[]>("/logs/worker-types") });
  const params = { page: Number(s.page), per_page: 100, worker_type: s.worker, level: s.level, search: s.q };
  const logs = useQuery({
    queryKey: ["logs", params],
    queryFn: () => api.get<{ items: Log[]; total: number }>("/logs", params),
    placeholderData: keepPreviousData,
    refetchInterval: live && s.page === "1" ? 5000 : false,
  });

  const columns = useMemo<ColumnDef<Log, unknown>[]>(() => [
    { id: "t", header: "Time", cell: ({ row }) => <span className="whitespace-nowrap text-muted tabular">{fmtDateTime(row.original.timestamp)}</span>, meta: { className: "w-44" } },
    { id: "lvl", header: "Level", cell: ({ row }) => <Badge tone={LEVEL[row.original.level] ?? "neutral"}>{row.original.level}</Badge>, meta: { className: "w-24" } },
    { id: "w", header: "Worker", cell: ({ row }) => <span className="text-muted">{row.original.worker_type}</span>, meta: { className: "w-32" } },
    {
      id: "m", header: "Message",
      cell: ({ row }) => (
        <div className="min-w-0">
          <div className={expanded === row.original.id ? "font-mono text-xs whitespace-pre-wrap" : "truncate"}>{row.original.message}</div>
          {expanded === row.original.id && row.original.details != null && (
            <pre className="mt-2 max-h-72 overflow-auto rounded bg-subtle p-2 font-mono text-2xs whitespace-pre-wrap">{JSON.stringify(row.original.details, null, 2)}</pre>
          )}
          {expanded === row.original.id && row.original.task_id && <div className="mt-1 text-2xs text-faint">task <Mono className="text-2xs">{row.original.task_id}</Mono></div>}
        </div>
      ),
      meta: { className: "max-w-0 w-full" },
    },
  ], [expanded]);

  return (
    <>
      <PageHeader
        title="Worker logs"
        description="What the background workers did: scans, imports, alerts and failures."
        actions={
          <>
            <label className="flex items-center gap-2 text-[13px] text-muted"><Switch checked={live} onCheckedChange={setLive} /> Live</label>
            {isAdmin && (
              <Confirm
                title={s.worker ? `Clear ${s.worker} logs?` : "Clear all worker logs?"}
                danger
                confirmLabel="Clear"
                onConfirm={async () => { await api.del(`/logs/clear${s.worker ? `?worker_type=${encodeURIComponent(s.worker)}` : ""}`); toast.success("Logs cleared"); qc.invalidateQueries({ queryKey: ["logs"] }); }}
                trigger={(open) => <Button variant="danger" onClick={open}><Trash2 /> Clear</Button>}
              />
            )}
          </>
        }
      />
      <Panel bodyClassName="p-0">
        <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
          <Input aria-label="Search logs" placeholder="Search messages…" value={q} onChange={(e) => setQ(e.target.value)} className="max-w-sm" />
          <Select aria-label="Worker" value={s.worker} onChange={(e) => set({ worker: e.target.value })} className="w-44">
            <option value="">All workers</option>
            {types.data?.map((t) => <option key={t.type} value={t.type}>{t.type} ({t.count})</option>)}
          </Select>
          <Select aria-label="Level" value={s.level} onChange={(e) => set({ level: e.target.value })} className="w-32">
            <option value="">All levels</option><option>ERROR</option><option>WARNING</option><option>INFO</option>
          </Select>
        </div>
        <ErrorNote error={logs.error} />
        <DataTable
          data={logs.data?.items ?? []}
          columns={columns}
          loading={logs.isLoading}
          rowKey={(l) => String(l.id)}
          onRowClick={(l) => setExpanded((x) => (x === l.id ? null : l.id))}
          empty={<EmptyState title="No log entries" />}
        />
        <Pagination page={Number(s.page)} perPage={100} total={logs.data?.total ?? 0} onPage={(p) => set({ page: String(p) }, { resetPage: false })} />
      </Panel>
    </>
  );
}
