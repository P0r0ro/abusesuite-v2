import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Plus, UserX } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";
import { ME_KEY, useAuth } from "@/auth/auth";
import { api } from "@/lib/api";
import { fmtRelative } from "@/lib/format";
import type { User } from "@/lib/types";
import { Badge } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Switch, Tabs } from "@/ui/Controls";
import { DataTable, type ColumnDef } from "@/ui/DataTable";
import { Confirm, Dialog } from "@/ui/Dialog";
import { Field, Input, Select } from "@/ui/Field";
import { ErrorNote, PageHeader, Panel } from "@/ui/Panel";

const TOGGLES: { key: string; label: string; group: "Pages" | "Actions" }[] = [
  { key: "dashboard", label: "Overview", group: "Pages" }, { key: "cve_database", label: "CVE database", group: "Pages" },
  { key: "alerts", label: "Alerts", group: "Pages" }, { key: "rules_manager", label: "Rules", group: "Pages" },
  { key: "knowledge", label: "Knowledge articles", group: "Pages" }, { key: "ip_reputation", label: "IP reputation", group: "Pages" },
  { key: "hash_lookup", label: "Hash lookup", group: "Pages" }, { key: "health", label: "Health", group: "Pages" },
  { key: "logs", label: "Worker logs", group: "Pages" }, { key: "integrations", label: "Integrations", group: "Pages" },
  { key: "soc_rule_create", label: "Create rules", group: "Actions" }, { key: "soc_rule_edit", label: "Edit and enable/disable rules", group: "Actions" },
  { key: "soc_rule_refine", label: "Add exclusions to rules", group: "Actions" }, { key: "soc_rule_delete", label: "Delete rules", group: "Actions" },
  { key: "soc_ka_delete", label: "Delete knowledge articles", group: "Actions" },
  { key: "soc_mail_settings", label: "See and change mail settings", group: "Actions" },
];
const MIN_PW = 12;

export default function UsersPage() {
  const [tab, setTab] = useState("users");
  return (
    <>
      <PageHeader title="Users & access" description="Accounts, roles, and what SOC analysts can see and change." />
      <Tabs value={tab} onValueChange={setTab} items={[{ value: "users", label: "Users" }, { value: "access", label: "SOC permissions" }]}>
        {tab === "users" ? <UsersTab /> : <AccessTab />}
      </Tabs>
    </>
  );
}

function UsersTab() {
  const { me } = useAuth();
  const qc = useQueryClient();
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[] | { users: User[] }>("/auth/users").then((r) => (Array.isArray(r) ? r : r.users)) });
  const [edit, setEdit] = useState<User | "new" | null>(null);
  const columns = useMemo<ColumnDef<User, unknown>[]>(() => [
    { id: "name", header: "Name", accessorFn: (u) => u.full_name, cell: ({ row }) => <div><div className="font-medium">{row.original.full_name}</div><div className="text-xs text-muted">{row.original.username}</div></div> },
    { id: "role", header: "Role", accessorFn: (u) => u.role, cell: ({ row }) => <Badge tone={row.original.role === "ADMIN" ? "low" : "neutral"}>{row.original.role === "ADMIN" ? "admin" : "soc"}</Badge>, meta: { className: "w-24" } },
    { id: "status", header: "Status", accessorFn: (u) => u.is_active, cell: ({ row }) => <Badge tone={row.original.is_active ? "ok" : "neutral"}>{row.original.is_active ? "active" : "disabled"}</Badge>, meta: { className: "w-24" } },
    { id: "last", header: "Last sign-in", accessorFn: (u) => u.last_login_at ?? "", cell: ({ row }) => <span className="text-muted">{row.original.last_login_at ? fmtRelative(row.original.last_login_at) : "never"}</span>, meta: { className: "w-32" } },
  ], []);
  return (
    <Panel bodyClassName="p-0" title={users.data ? `${users.data.length} ${users.data.length === 1 ? "account" : "accounts"}` : "Accounts"} actions={<Button size="sm" variant="primary" onClick={() => setEdit("new")}><Plus /> Add user</Button>}>
      <ErrorNote error={users.error} />
      <DataTable data={users.data ?? []} columns={columns} loading={users.isLoading} rowKey={(u) => String(u.id)} onRowClick={setEdit}
        rowClassName={(u) => (u.is_active ? undefined : "opacity-60")} />
      {edit && <UserDialog user={edit === "new" ? null : edit} isSelf={edit !== "new" && edit.id === me?.id} onClose={() => { setEdit(null); qc.invalidateQueries({ queryKey: ["users"] }); }} />}
    </Panel>
  );
}

function UserDialog({ user, isSelf, onClose }: { user: User | null; isSelf: boolean; onClose: () => void }) {
  const [f, setF] = useState({ username: user?.username ?? "", full_name: user?.full_name ?? "", role: user?.role ?? "SOC", password: "" });
  const pwError = f.password && f.password.length < MIN_PW ? `At least ${MIN_PW} characters` : undefined;
  const save = useMutation({
    mutationFn: () => user
      ? api.patch(`/auth/users/${user.id}`, { full_name: f.full_name, role: isSelf ? undefined : f.role, ...(f.password ? { password: f.password } : {}) })
      : api.post("/auth/users", f),
    onSuccess: () => { toast.success(user ? "User updated" : "User created"); onClose(); },
  });
  const setActive = useMutation({
    mutationFn: (active: boolean) => (active ? api.patch(`/auth/users/${user!.id}`, { is_active: true }) : api.del(`/auth/users/${user!.id}`)),
    onSuccess: (_, active) => { toast.success(active ? "Account re-enabled" : "Account disabled and signed out"); onClose(); },
    onError: (e) => toast.error(e.message),
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={user ? user.full_name : "Add user"}
      footer={
        <>
          {user && !isSelf && (user.is_active ? (
            <Confirm title={`Disable ${user.username}?`} body="They are signed out everywhere and can no longer sign in." danger confirmLabel="Disable"
              onConfirm={() => setActive.mutateAsync(false)} trigger={(open) => <Button variant="danger" className="mr-auto" onClick={open}><UserX /> Disable</Button>} />
          ) : <Button className="mr-auto" onClick={() => setActive.mutate(true)}>Re-enable</Button>)}
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={save.isPending} disabled={!f.full_name || (!user && (!f.username || f.password.length < MIN_PW)) || !!pwError} onClick={() => save.mutate()}>Save</Button>
        </>
      }>
      <div className="space-y-4">
        {!user && <Field label="Username">{(id) => <Input id={id} autoComplete="off" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value.toLowerCase() })} />}</Field>}
        <Field label="Full name">{(id) => <Input id={id} value={f.full_name} onChange={(e) => setF({ ...f, full_name: e.target.value })} />}</Field>
        <Field label="Role" hint={isSelf ? "You cannot change your own role." : "Admins manage users, keys and operations. SOC permissions are set on the next tab."}>
          {(id, h) => <Select id={id} aria-describedby={h} disabled={isSelf} value={f.role} onChange={(e) => setF({ ...f, role: e.target.value as User["role"] })}><option value="SOC">SOC analyst</option><option value="ADMIN">Administrator</option></Select>}
        </Field>
        <Field label={user ? <span className="inline-flex items-center gap-1"><KeyRound className="size-3.5" /> New password</span> : "Password"} error={pwError}
          hint={user ? "Leave empty to keep the current password. Setting one signs the user out." : `At least ${MIN_PW} characters.`}>
          {(id, h) => <Input id={id} aria-describedby={h} type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />}
        </Field>
        <ErrorNote error={save.error} />
      </div>
    </Dialog>
  );
}

function AccessTab() {
  const qc = useQueryClient();
  const t = useQuery({ queryKey: ["toggles"], queryFn: () => api.get<{ toggles: Record<string, boolean> }>("/auth/toggles") });
  const set = useMutation({
    mutationFn: ({ key, enabled }: { key: string; enabled: boolean }) => api.post("/auth/toggles", { component: key, enabled }),
    onMutate: ({ key, enabled }) => qc.setQueryData(["toggles"], (old: { toggles: Record<string, boolean> } | undefined) => ({ toggles: { ...(old?.toggles ?? {}), [key]: enabled } })),
    onSettled: () => { qc.invalidateQueries({ queryKey: ["toggles"] }); qc.invalidateQueries({ queryKey: ME_KEY }); },
    onError: (e) => toast.error(e.message),
  });
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {(["Pages", "Actions"] as const).map((g) => (
        <Panel key={g} title={g === "Pages" ? "Pages SOC analysts can open" : "Changes SOC analysts can make"} description="Enforced by the server, not only hidden in the menu.">
          <ul className="divide-y divide-line">
            {TOGGLES.filter((x) => x.group === g).map((x) => (
              <li key={x.key} className="flex items-center justify-between py-2.5 text-[13px]">
                <label htmlFor={`t-${x.key}`}>{x.label}</label>
                <Switch id={`t-${x.key}`} checked={!!t.data?.toggles[x.key]} disabled={!t.data} onCheckedChange={(v) => set.mutate({ key: x.key, enabled: v })} />
              </li>
            ))}
          </ul>
        </Panel>
      ))}
    </div>
  );
}
