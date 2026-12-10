import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Send, Trash2 } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { useAuth } from "@/auth/auth";
import { api } from "@/lib/api";
import { fmtRelative } from "@/lib/format";
import { Badge } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Switch } from "@/ui/Controls";
import { Confirm, Dialog } from "@/ui/Dialog";
import { Field, Input, Select, Textarea } from "@/ui/Field";
import { EmptyState, ErrorNote, Mono, PageHeader, Panel } from "@/ui/Panel";

interface Integration {
  id: number; name: string; type: string; url: string; method: string; headers: Record<string, string>;
  auth_type: string | null; auth_token: string | null; payload_template: string | null; enabled: boolean;
  last_used: string | null; last_status: string | null; last_error: string | null;
}
const TYPES: Record<string, string> = { webhook: "Generic webhook", ms_crm: "Microsoft Dynamics CRM", jira: "Jira", custom: "Custom template" };

export default function IntegrationsPage() {
  const { isAdmin } = useAuth();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["integrations"], queryFn: () => api.get<Integration[]>("/integrations") });
  const [edit, setEdit] = useState<Integration | "new" | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["integrations"] });
  const test = useMutation({
    mutationFn: (i: Integration) => api.post<{ status: string; status_code?: number; error?: string }>(`/integrations/${i.id}/test`),
    onSuccess: (r, i) => { refresh(); if (r.status === "success") toast.success(`${i.name}: HTTP ${r.status_code}`); else toast.error(`${i.name}: ${r.error ?? "failed"}`); },
  });

  return (
    <>
      <PageHeader
        title="Integrations"
        description="Alerts and closed cases are posted to these endpoints (CRM, ticketing, chat)."
        actions={isAdmin && <Button variant="primary" onClick={() => setEdit("new")}><Plus /> Add integration</Button>}
      />
      <ErrorNote error={list.error} />
      {list.data && !list.data.length && <Panel><EmptyState title="No integrations">Connect a CRM or webhook to open cases automatically.</EmptyState></Panel>}
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {list.data?.map((i) => (
          <Panel key={i.id} className={i.enabled ? undefined : "opacity-70"}>
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h3 className="truncate font-medium">{i.name}</h3>
                <p className="text-xs text-muted">{TYPES[i.type] ?? i.type}</p>
              </div>
              {isAdmin && <Switch checked={i.enabled} label={`Enable ${i.name}`} onCheckedChange={() => api.post(`/integrations/${i.id}/toggle`).then(refresh).catch((e) => toast.error(e.message))} />}
            </div>
            <Mono className="mt-3 block truncate text-xs text-muted">{i.method} {i.url}</Mono>
            <div className="mt-3 flex items-center gap-2 text-xs">
              {i.last_status ? <Badge tone={i.last_status === "success" ? "ok" : "crit"} title={i.last_error ?? undefined}>{i.last_status}</Badge> : <Badge>never used</Badge>}
              {i.last_used && <span className="text-faint">{fmtRelative(i.last_used)}</span>}
            </div>
            {i.last_error && i.last_status !== "success" && <p className="mt-2 line-clamp-2 text-xs text-crit">{i.last_error}</p>}
            {isAdmin && (
              <div className="mt-4 flex gap-2 border-t border-line pt-3">
                <Button size="sm" onClick={() => test.mutate(i)} loading={test.isPending && test.variables?.id === i.id}><Send /> Send test</Button>
                <Button size="sm" variant="ghost" onClick={() => setEdit(i)}>Edit</Button>
                <Confirm
                  title={`Delete ${i.name}?`} danger confirmLabel="Delete"
                  onConfirm={async () => { await api.del(`/integrations/${i.id}`); refresh(); }}
                  trigger={(open) => <Button size="sm" variant="ghost" className="ml-auto" onClick={open} aria-label="Delete"><Trash2 /></Button>}
                />
              </div>
            )}
          </Panel>
        ))}
      </div>
      {edit && <Editor item={edit === "new" ? null : edit} onClose={() => { setEdit(null); refresh(); }} />}
    </>
  );
}

function Editor({ item, onClose }: { item: Integration | null; onClose: () => void }) {
  const [f, setF] = useState({
    name: item?.name ?? "", type: item?.type ?? "webhook", url: item?.url ?? "", method: item?.method ?? "POST",
    auth_type: item?.auth_type ?? "none", auth_token: item?.auth_token ?? "", payload_template: item?.payload_template ?? "",
    headers: Object.entries(item?.headers ?? {}).map(([k, v]) => `${k}: ${v}`).join("\n"), enabled: item?.enabled ?? true,
  });
  const save = useMutation({
    mutationFn: () => {
      const headers = Object.fromEntries(f.headers.split("\n").map((l) => l.split(/:(.*)/s).map((s) => s.trim())).filter(([k, v]) => k && v !== undefined));
      const body = { ...f, headers, auth_type: f.auth_type === "none" ? null : f.auth_type, auth_token: f.auth_token || null, payload_template: f.payload_template || null };
      return item ? api.put(`/integrations/${item.id}`, body) : api.post("/integrations", body);
    },
    onSuccess: () => { toast.success("Saved"); onClose(); },
  });
  const set = (p: Partial<typeof f>) => setF((x) => ({ ...x, ...p }));
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} size="lg" title={item ? `Edit ${item.name}` : "Add integration"}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={save.isPending} disabled={!f.name || !f.url} onClick={() => save.mutate()}>Save</Button></>}>
      <div className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name">{(id) => <Input id={id} value={f.name} onChange={(e) => set({ name: e.target.value })} />}</Field>
          <Field label="Type">{(id) => <Select id={id} value={f.type} onChange={(e) => set({ type: e.target.value })}>{Object.entries(TYPES).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select>}</Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-[7rem_1fr]">
          <Field label="Method">{(id) => <Select id={id} value={f.method} onChange={(e) => set({ method: e.target.value })}><option>POST</option><option>PUT</option></Select>}</Field>
          <Field label="URL" hint="Internal addresses must be in WEBHOOK_ALLOWED_NETWORKS on the server.">{(id, h) => <Input id={id} aria-describedby={h} value={f.url} onChange={(e) => set({ url: e.target.value })} placeholder="https://crm.corp.example/api/cases" />}</Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-[10rem_1fr]">
          <Field label="Authentication">{(id) => <Select id={id} value={f.auth_type} onChange={(e) => set({ auth_type: e.target.value })}><option value="none">None</option><option value="bearer">Bearer token</option><option value="api_key">X-API-Key</option><option value="basic">Basic (user:pass)</option></Select>}</Field>
          {f.auth_type !== "none" && <Field label="Secret" hint={item?.auth_token ? "Leave as is to keep the stored secret." : undefined}>{(id, h) => <Input id={id} aria-describedby={h} type="password" autoComplete="off" value={f.auth_token} onChange={(e) => set({ auth_token: e.target.value })} />}</Field>}
        </div>
        <Field label="Extra headers" hint="One per line, “Name: value”. Stored values show as •••• and are kept unless replaced.">
          {(id, h) => <Textarea id={id} aria-describedby={h} rows={3} className="font-mono text-xs" value={f.headers} onChange={(e) => set({ headers: e.target.value })} />}
        </Field>
        {(f.type === "custom" || f.type === "webhook") && (
          <Field label="Payload template (JSON)" hint="Optional. Placeholders like {{cve.cve_id}}, {{cve.vendor}}, {{rule_name}}, {{user.full_name}}.">
            {(id, h) => <Textarea id={id} aria-describedby={h} rows={6} className="font-mono text-xs" value={f.payload_template} onChange={(e) => set({ payload_template: e.target.value })} />}
          </Field>
        )}
        <ErrorNote error={save.error} />
      </div>
    </Dialog>
  );
}
