import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { DataTable, Pagination, type ColumnDef } from "@/ui/DataTable";
import { Input } from "@/ui/Field";
import { EmptyState, ErrorNote, Mono, PageHeader, Panel } from "@/ui/Panel";

interface Entry { id: number; occurred_at: string | null; actor_name: string | null; action: string; target_type: string | null; target_id: string | null; metadata: unknown; ip_address: string | null }

export default function AuditPage() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState("");
  const per = 100;
  const q = useQuery({
    queryKey: ["audit", page, action],
    queryFn: () => api.get<{ total: number; entries: Entry[] }>("/auth/audit-log", { limit: per, offset: (page - 1) * per, action: action.trim() || undefined }),
    placeholderData: keepPreviousData,
  });
  const columns = useMemo<ColumnDef<Entry, unknown>[]>(() => [
    { id: "t", header: "When", cell: ({ row }) => <span className="whitespace-nowrap text-muted tabular">{fmtDateTime(row.original.occurred_at)}</span>, meta: { className: "w-44" } },
    { id: "a", header: "Who", cell: ({ row }) => row.original.actor_name ?? <span className="text-faint">system</span>, meta: { className: "w-40" } },
    { id: "act", header: "Action", cell: ({ row }) => <Mono>{row.original.action}</Mono>, meta: { className: "w-56" } },
    { id: "tg", header: "Target", cell: ({ row }) => <span className="text-muted">{[row.original.target_type, row.original.target_id].filter(Boolean).join(" ")}</span> },
    { id: "m", header: "Details", cell: ({ row }) => <Mono className="line-clamp-1 text-xs text-muted">{row.original.metadata ? JSON.stringify(row.original.metadata) : ""}</Mono>, meta: { className: "max-w-md" } },
    { id: "ip", header: "IP", cell: ({ row }) => <Mono className="text-xs text-faint">{row.original.ip_address}</Mono>, meta: { className: "w-32" } },
  ], []);
  return (
    <>
      <PageHeader title="Audit log" description="Sign-ins and every administrative change." />
      <Panel bodyClassName="p-0">
        <div className="border-b border-line p-3">
          <Input aria-label="Action" placeholder="Exact action, e.g. auth.login.failure" value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }} className="max-w-sm" />
        </div>
        <ErrorNote error={q.error} />
        <DataTable data={q.data?.entries ?? []} columns={columns} loading={q.isLoading} rowKey={(e) => String(e.id)} empty={<EmptyState title="No entries" />} />
        <Pagination page={page} perPage={per} total={q.data?.total ?? 0} onPage={setPage} />
      </Panel>
    </>
  );
}
