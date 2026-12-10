import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, HelpCircle, MoreHorizontal, Pencil, Plus, RefreshCw, Scissors, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";
import { useAuth } from "@/auth/auth";
import { api } from "@/lib/api";
import { fmtNum } from "@/lib/format";
import type { Rule } from "@/lib/types";
import { Badge, Cvss, SeverityBadge } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Menu, Switch } from "@/ui/Controls";
import { DataTable, type ColumnDef } from "@/ui/DataTable";
import { Confirm, Dialog } from "@/ui/Dialog";
import { Field, Input, Select, Textarea } from "@/ui/Field";
import { EmptyState, ErrorNote, Mono, PageHeader, Panel } from "@/ui/Panel";

interface TestResult {
  total_tested: number; total_in_db?: number; truncated?: boolean; matches: number; elapsed_seconds: number;
  matched_cves: { cve_id: string; vendor: string | null; product: string | null; severity: string | null; cvss_score: number | null }[];
  test_alert?: { status: string; error?: string };
}

export default function RulesPage() {
  const { isAdmin, can } = useAuth();
  const perm = {
    create: isAdmin || can("soc_rule_create"), edit: isAdmin || can("soc_rule_edit"),
    del: isAdmin || can("soc_rule_delete"), refine: isAdmin || can("soc_rule_refine"),
  };
  const qc = useQueryClient();
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => api.get<Rule[]>("/filters") });
  const [editing, setEditing] = useState<Rule | "new" | null>(null);
  const [testing, setTesting] = useState<Rule | null>(null);
  const [refining, setRefining] = useState<Rule | null>(null);
  const [filter, setFilter] = useState("");

  const toggle = useMutation({
    mutationFn: (r: Rule) => api.put(`/filters/${r.id}`, { enabled: !r.enabled }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["rules"] }),
    onError: (e) => toast.error(e.message),
  });
  const del = async (r: Rule) => {
    await api.del(`/filters/${r.id}`);
    toast.success(`Rule ${r.id} deleted`);
    qc.invalidateQueries({ queryKey: ["rules"] });
  };

  const data = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return (rules.data ?? []).filter((r) => !f || `${r.id} ${r.name} ${r.description} ${r.pql}`.toLowerCase().includes(f));
  }, [rules.data, filter]);

  const columns = useMemo<ColumnDef<Rule, unknown>[]>(() => [
    {
      id: "enabled", header: "On", enableSorting: false,
      cell: ({ row }) => (
        <span onClick={(e) => e.stopPropagation()}>
          <Switch checked={row.original.enabled} disabled={!perm.edit} label={`Enable ${row.original.name}`} onCheckedChange={() => toggle.mutate(row.original)} />
        </span>
      ),
      meta: { className: "w-14" },
    },
    { accessorKey: "id", header: "ID", cell: ({ row }) => <Mono className="text-muted">{row.original.id}</Mono>, meta: { className: "w-16" } },
    {
      accessorKey: "name", header: "Rule",
      cell: ({ row }) => (
        <div className="min-w-0">
          <div className="truncate font-medium">{row.original.name}</div>
          <Mono className="block truncate text-xs text-faint" >{row.original.pql}</Mono>
        </div>
      ),
      meta: { className: "max-w-[40rem]" },
    },
    {
      id: "mod", header: "Updates", enableSorting: false,
      cell: ({ row }) => row.original.alert_on_modified ? <Badge>re-alert</Badge> : <span className="text-faint">—</span>,
      meta: { className: "w-24 hidden md:table-cell" },
    },
    {
      id: "act", header: "", enableSorting: false,
      cell: ({ row }) => {
        const r = row.original;
        return (
          <div className="flex justify-end" onClick={(e) => e.stopPropagation()}>
            <Button size="sm" variant="ghost" onClick={() => setTesting(r)}><FlaskConical /> Test</Button>
            <Confirm
              title={`Delete rule ${r.id}?`}
              body={<>“{r.name}” stops alerting immediately. A backup of the rules file is kept on the server.</>}
              confirmLabel="Delete rule"
              danger
              onConfirm={() => del(r).catch((e) => { toast.error(e.message); throw e; })}
              trigger={(open) => (
                <Menu
                  trigger={<Button size="icon" variant="ghost" aria-label="More actions"><MoreHorizontal /></Button>}
                  items={[
                    ...(perm.edit ? [{ label: "Edit", icon: <Pencil />, onSelect: () => setEditing(r) }] : []),
                    ...(perm.refine ? [{ label: "Exclude noise…", icon: <Scissors />, onSelect: () => setRefining(r) }] : []),
                    ...(perm.del ? ["sep" as const, { label: "Delete", icon: <Trash2 />, danger: true, onSelect: open }] : []),
                  ]}
                />
              )}
            />
          </div>
        );
      },
      meta: { className: "w-36" },
    },
  ], [perm.edit, perm.refine, perm.del]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <PageHeader
        title="Rules"
        description="A CVE that matches any enabled rule raises an alert. Rules are written in PQL."
        actions={
          <>
            {isAdmin && (
              <Button onClick={() => api.post<{ total?: number }>("/filters/reload").then(() => { toast.success("Rules reloaded from disk"); qc.invalidateQueries({ queryKey: ["rules"] }); }).catch((e) => toast.error(e.message))}>
                <RefreshCw /> Reload from file
              </Button>
            )}
            {perm.create && <Button variant="primary" onClick={() => setEditing("new")}><Plus /> New rule</Button>}
          </>
        }
      />
      <Panel bodyClassName="p-0">
        <div className="flex items-center gap-2 border-b border-line p-3">
          <Input aria-label="Filter rules" placeholder="Filter by name, ID or PQL…" value={filter} onChange={(e) => setFilter(e.target.value)} className="max-w-sm" />
          <span className="ml-auto text-xs text-muted">
            {rules.data && `${rules.data.filter((r) => r.enabled).length} of ${rules.data.length} enabled`}
          </span>
        </div>
        <ErrorNote error={rules.error} />
        <DataTable
          data={data}
          columns={columns}
          loading={rules.isLoading}
          rowKey={(r) => String(r.id)}
          onRowClick={perm.edit ? (r) => setEditing(r) : (r) => setTesting(r)}
          rowClassName={(r) => (r.enabled ? undefined : "opacity-60")}
          empty={<EmptyState title="No rules">Create a rule to start alerting on CVEs that matter to you.</EmptyState>}
        />
      </Panel>
      {editing && <RuleEditor rule={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
      {testing && <TestDialog title={`Test: ${testing.name}`} body={{ rule_id: testing.id }} onClose={() => setTesting(null)} />}
      {refining && <RefineDialog rule={refining} onClose={() => setRefining(null)} />}
    </>
  );
}

function PqlHelp() {
  const help = useQuery({
    queryKey: ["pql-help"],
    queryFn: () => api.get<{ pql_syntax: { syntax: string; description: string; example: string }[]; fields?: { name: string }[] | string[] }>("/filters/query-help"),
    staleTime: Infinity,
  });
  return (
    <details className="rounded-md border border-line bg-subtle/50 text-xs">
      <summary className="flex cursor-pointer items-center gap-1.5 px-3 py-2 text-muted"><HelpCircle className="size-3.5" /> PQL syntax</summary>
      <table className="w-full">
        <tbody>
          {(help.data?.pql_syntax ?? []).map((x) => (
            <tr key={x.syntax} className="border-t border-line">
              <td className="px-3 py-1.5 font-mono whitespace-nowrap">{x.syntax}</td>
              <td className="px-3 py-1.5 text-muted">{x.description}</td>
              <td className="px-3 py-1.5 font-mono text-faint">{x.example}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="border-t border-line px-3 py-2 text-faint">
        <span className="font-mono">vendor</span> and <span className="font-mono">product</span> match both the identifier (e.g. <span className="font-mono">paloaltonetworks</span>) and the display name (“Palo Alto Networks”).
      </p>
    </details>
  );
}

function RuleEditor({ rule, onClose }: { rule: Rule | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [form, setForm] = useState({
    name: rule?.name ?? "", description: rule?.description ?? "", pql: rule?.pql ?? "",
    enabled: rule?.enabled ?? true, alert_on_modified: rule?.alert_on_modified ?? false,
  });
  const [testOpen, setTestOpen] = useState(false);
  const save = useMutation({
    mutationFn: () => (rule ? api.put(`/filters/${rule.id}`, form) : api.post("/filters/create", form)),
    onSuccess: () => { toast.success(rule ? "Rule saved" : "Rule created"); qc.invalidateQueries({ queryKey: ["rules"] }); onClose(); },
  });
  const set = (p: Partial<typeof form>) => setForm((f) => ({ ...f, ...p }));
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      size="lg"
      title={rule ? `Edit rule ${rule.id}` : "New rule"}
      footer={
        <>
          <Button className="mr-auto" onClick={() => setTestOpen(true)} disabled={!form.pql.trim()}><FlaskConical /> Test against database</Button>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={save.isPending} disabled={!form.name.trim() || !form.pql.trim()} onClick={() => save.mutate()}>
            {rule ? "Save" : "Create rule"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Name">{(id) => <Input id={id} value={form.name} onChange={(e) => set({ name: e.target.value })} maxLength={200} />}</Field>
        <Field label="Description">{(id) => <Input id={id} value={form.description} onChange={(e) => set({ description: e.target.value })} />}</Field>
        <RuleBuilder initiallyOpen={!rule} onInsert={(q) => set({ pql: form.pql.trim() ? `(${form.pql.trim()}) AND ${q}` : q })} />
        <Field label="PQL query" hint='Example: (vendor:fortinet OR vendor:"palo alto") AND cvss:>=7'>
          {(id, d) => (
            <Textarea id={id} aria-describedby={d} rows={6} spellCheck={false} className="font-mono text-[12.5px]"
              value={form.pql} onChange={(e) => set({ pql: e.target.value })} />
          )}
        </Field>
        <PqlHelp />
        <div className="flex flex-wrap gap-6">
          <label className="flex items-center gap-2 text-[13px]"><Switch checked={form.enabled} onCheckedChange={(v) => set({ enabled: v })} /> Enabled</label>
          <label className="flex items-center gap-2 text-[13px]"><Switch checked={form.alert_on_modified} onCheckedChange={(v) => set({ alert_on_modified: v })} /> Alert again when a matched CVE changes <span className="text-muted">(severity, CVSS score, or added to CISA KEV)</span></label>
        </div>
        <ErrorNote error={save.error} />
      </div>
      {testOpen && <TestDialog title="Test query" body={{ pql: form.pql }} onClose={() => setTestOpen(false)} />}
    </Dialog>
  );
}

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
const quote = (v: string) => (/[\s:()"]/.test(v) ? `"${v.replace(/"/g, "")}"` : v);
const anyOf = (field: string, raw: string) => {
  const vals = raw.split(",").map((x) => x.trim()).filter(Boolean).map(quote);
  return vals.length > 1 ? `(${vals.map((v) => `${field}:${v}`).join(" OR ")})` : vals.length ? `${field}:${vals[0]}` : "";
};

/** Guided query builder: fill fields, insert the generated PQL. */
function RuleBuilder({ initiallyOpen, onInsert }: { initiallyOpen: boolean; onInsert: (pql: string) => void }) {
  const [open, setOpen] = useState(initiallyOpen);
  const [f, setF] = useState({ vendor: "", product: "", keyword: "", cvss: "", kev: false, sev: [] as string[] });
  const pql = [
    anyOf("vendor", f.vendor), anyOf("product", f.product), anyOf("description", f.keyword),
    f.sev.length ? `severity:${f.sev.join(",")}` : "",
    f.cvss.trim() && !Number.isNaN(Number(f.cvss)) ? `cvss:>=${Number(f.cvss)}` : "",
    f.kev ? "kev:true" : "",
  ].filter(Boolean).join(" AND ");
  const upd = (p: Partial<typeof f>) => setF((x) => ({ ...x, ...p }));
  if (!open) {
    return <button type="button" className="text-xs text-muted underline hover:text-fg" onClick={() => setOpen(true)}>Build a query from fields…</button>;
  }
  return (
    <div className="rounded-md border border-line bg-subtle/40 p-3">
      <div className="mb-2 flex items-center justify-between text-xs font-medium text-muted">
        <span>Build from fields <span className="font-normal text-faint">· separate alternatives with commas</span></span>
        <button type="button" className="underline hover:text-fg" onClick={() => setOpen(false)}>Hide</button>
      </div>
      <div className="grid gap-2 sm:grid-cols-3">
        <Input aria-label="Vendor" placeholder="Vendor, e.g. fortinet" value={f.vendor} onChange={(e) => upd({ vendor: e.target.value })} />
        <Input aria-label="Product" placeholder="Product, e.g. fortios" value={f.product} onChange={(e) => upd({ product: e.target.value })} />
        <Input aria-label="Description keyword" placeholder="Description has…" value={f.keyword} onChange={(e) => upd({ keyword: e.target.value })} />
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <div role="group" aria-label="Severity" className="flex gap-1">
          {SEVERITIES.map((sv) => (
            <button key={sv} type="button" aria-pressed={f.sev.includes(sv)}
              onClick={() => upd({ sev: f.sev.includes(sv) ? f.sev.filter((x) => x !== sv) : [...f.sev, sv] })}
              className={`h-7 rounded-md border px-2 text-xs ${f.sev.includes(sv) ? "border-fg/40 bg-panel font-medium text-fg" : "border-line text-muted hover:text-fg"}`}>
              {sv[0] + sv.slice(1).toLowerCase()}
            </button>
          ))}
        </div>
        <Input aria-label="Minimum CVSS" inputMode="decimal" placeholder="Min CVSS" value={f.cvss} onChange={(e) => upd({ cvss: e.target.value })} className="h-7 w-24" />
        <label className="flex items-center gap-2 text-xs"><Switch checked={f.kev} onCheckedChange={(v) => upd({ kev: v })} /> KEV only</label>
        <Button size="sm" className="ml-auto" disabled={!pql} onClick={() => { onInsert(pql); setF({ vendor: "", product: "", keyword: "", cvss: "", kev: false, sev: [] }); }}>
          <Plus /> Insert
        </Button>
      </div>
      {pql && <pre className="mt-2 truncate font-mono text-xs text-muted" title={pql}>{pql}</pre>}
    </div>
  );
}

export function TestDialog({ title, body, onClose }: { title: string; body: { rule_id?: number; pql?: string }; onClose: () => void }) {
  const { isAdmin } = useAuth();
  const [sendMail, setSendMail] = useState(false);
  const run = useMutation({ mutationFn: () => api.post<TestResult>("/filters/test", { ...body, limit: 100, send_test_alert: sendMail }) });
  const r = run.data;
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      size="lg"
      title={title}
      description="Runs the rule over every CVE in the database. Nothing is alerted unless you ask for a test e-mail."
      footer={
        <>
          {isAdmin && <label className="mr-auto flex items-center gap-2 text-[13px]"><Switch checked={sendMail} onCheckedChange={setSendMail} /> E-mail me a sample alert</label>}
          <Button onClick={onClose}>Close</Button>
          <Button variant="primary" loading={run.isPending} onClick={() => run.mutate()}>{r ? "Run again" : "Run test"}</Button>
        </>
      }
    >
      {run.isPending && <p className="text-[13px] text-muted">Scanning the database… this can take up to a minute.</p>}
      <ErrorNote error={run.error} />
      {r && (
        <div className="space-y-3">
          <p className="text-[13px]">
            <span className="font-semibold tabular">{fmtNum(r.matches)}</span> matches in {fmtNum(r.total_tested)} CVEs
            <span className="text-muted"> · {r.elapsed_seconds}s</span>
            {r.truncated && <span className="text-high"> · stopped early (time limit), results are partial</span>}
          </p>
          {r.test_alert && <p className="text-[13px] text-muted">Test e-mail: {r.test_alert.status}{r.test_alert.error ? ` (${r.test_alert.error})` : ""}</p>}
          {r.matched_cves.length > 0 && (
            <div className="max-h-80 overflow-y-auto rounded-md border border-line">
              <table className="w-full text-[13px]">
                <tbody>
                  {r.matched_cves.map((c) => (
                    <tr key={c.cve_id} className="border-b border-line last:border-0">
                      <td className="px-3 py-1.5"><Mono>{c.cve_id}</Mono></td>
                      <td className="px-3 py-1.5 truncate">{c.vendor ?? "—"}{c.product && <span className="text-muted"> · {c.product}</span>}</td>
                      <td className="px-3 py-1.5"><SeverityBadge severity={c.severity} /></td>
                      <td className="px-3 py-1.5 text-right"><Cvss score={c.cvss_score} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {r.matches > r.matched_cves.length && <p className="text-xs text-faint">Showing the first {r.matched_cves.length}.</p>}
        </div>
      )}
    </Dialog>
  );
}

export type Neg = { type: "keyword" | "product" | "version" | "cvss"; value: string };

export function RefineDialog({ rule, onClose, seed, context }: { rule: Rule; onClose: () => void; seed?: Neg; context?: string }) {
  const qc = useQueryClient();
  const [negs, setNegs] = useState<Neg[]>([seed ?? { type: "keyword", value: "" }]);
  const valid = negs.filter((n) => n.value.trim());
  const preview = useMutation({ mutationFn: () => api.post<{ refined_pql: string }>("/filters/refine", { rule_id: rule.id, negations: valid, preview_only: true }) });
  const apply = useMutation({
    mutationFn: () => api.post("/filters/refine", { rule_id: rule.id, negations: valid }),
    onSuccess: () => { toast.success("Rule refined"); qc.invalidateQueries({ queryKey: ["rules"] }); onClose(); },
  });
  const upd = (i: number, p: Partial<Neg>) => setNegs((xs) => xs.map((x, j) => (j === i ? { ...x, ...p } : x)));
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      size="lg"
      title={`Exclude noise from “${rule.name}”`}
      description={context ?? "Adds NOT conditions to the rule so recurring false positives stop alerting."}
      footer={
        <>
          <Button className="mr-auto" disabled={!valid.length} loading={preview.isPending} onClick={() => preview.mutate()}>Preview</Button>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!valid.length} loading={apply.isPending} onClick={() => apply.mutate()}>Apply</Button>
        </>
      }
    >
      <div className="space-y-2">
        {negs.map((n, i) => (
          <div key={i} className="flex gap-2">
            <Select aria-label="Exclusion type" value={n.type} onChange={(e) => upd(i, { type: e.target.value as Neg["type"] })} className="w-40">
              <option value="keyword">Description has</option>
              <option value="product">Product is</option>
              <option value="version">Version mentions</option>
              <option value="cvss">CVSS below</option>
            </Select>
            <Input aria-label="Value" value={n.value} onChange={(e) => upd(i, { value: e.target.value })} placeholder={n.type === "cvss" ? "7.0" : "e.g. FortiClient"} />
            <Button variant="ghost" size="icon" aria-label="Remove" onClick={() => setNegs((xs) => xs.filter((_, j) => j !== i))} disabled={negs.length === 1}><Trash2 /></Button>
          </div>
        ))}
        <Button size="sm" variant="ghost" onClick={() => setNegs((xs) => [...xs, { type: "keyword", value: "" }])}><Plus /> Add exclusion</Button>
      </div>
      <div className="mt-4 space-y-2">
        <div className="text-xs font-medium text-muted">Current query</div>
        <pre className="rounded-md border border-line bg-subtle/50 p-3 font-mono text-xs whitespace-pre-wrap">{rule.pql}</pre>
        {preview.data && (
          <>
            <div className="text-xs font-medium text-muted">After</div>
            <pre className="rounded-md border border-line bg-subtle/50 p-3 font-mono text-xs whitespace-pre-wrap">{preview.data.refined_pql}</pre>
          </>
        )}
        <ErrorNote error={preview.error || apply.error} />
      </div>
    </Dialog>
  );
}
