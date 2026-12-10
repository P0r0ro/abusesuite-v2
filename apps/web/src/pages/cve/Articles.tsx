import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import DOMPurify from "dompurify";
import { Copy, Download, Eye, Plus, Trash2, Wand2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { useAuth } from "@/auth/auth";
import { api, downloadFrom } from "@/lib/api";
import { fmtDate } from "@/lib/format";
import { Badge, SeverityBadge } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Switch } from "@/ui/Controls";
import { DataTable, type ColumnDef } from "@/ui/DataTable";
import { Confirm, Dialog } from "@/ui/Dialog";
import { Field, Input, Select, Textarea } from "@/ui/Field";
import { EmptyState, ErrorNote, Mono, PageHeader, Panel } from "@/ui/Panel";
import { copyHtml as copyHtmlToClipboard } from "@/lib/clipboard";

interface Category { name: string; component: string; cve_ids: string[]; analysis: string }
interface Article {
  id: number; title: string; cve_ids: string[]; severity_assessment: string | null; author: string | null;
  is_batch: boolean; poc_available: boolean; user_interaction: boolean; categories: Category[];
  references: string[]; mitigation: string | null; created_at: string | null; updated_at: string | null;
  report_data?: { severity?: string } | null;
}
interface Draft {
  title: string; cve_ids: string[]; severity: string; poc_available: boolean; user_interaction: boolean;
  is_batch: boolean; categories: Category[]; mitigation: string; references: string[];
}

const EMPTY: Draft = {
  title: "", cve_ids: [], severity: "", poc_available: false, user_interaction: false, is_batch: false,
  categories: [{ name: "", component: "", cve_ids: [], analysis: "" }], mitigation: "", references: [],
};
const splitIds = (s: string) => [...new Set((s.toUpperCase().match(/CVE-\d{4}-\d{4,}/g) ?? []))];

export default function ArticlesPage() {
  const { isAdmin, can } = useAuth();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["kas"], queryFn: () => api.get<Article[]>("/knowledge-articles") });
  const [editing, setEditing] = useState<Article | "new" | null>(null);
  const [viewing, setViewing] = useState<Article | null>(null);
  const [filter, setFilter] = useState("");
  // /articles?cves=CVE-1,CVE-2 (from the CVE list or a CVE page) opens a new, pre-filled article.
  const [params, setParams] = useSearchParams();
  const [seed, setSeed] = useState<string[]>([]);
  useEffect(() => {
    const ids = (params.get("cves") ?? "").split(",").map((x) => x.trim().toUpperCase()).filter((x) => /^CVE-\d{4}-\d+$/.test(x));
    if (ids.length) { setSeed(ids); setEditing("new"); setParams({}, { replace: true }); }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const data = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return (list.data ?? []).filter((a) => !f || `${a.title} ${a.cve_ids.join(" ")} ${a.author ?? ""}`.toLowerCase().includes(f));
  }, [list.data, filter]);

  const columns = useMemo<ColumnDef<Article, unknown>[]>(() => [
    { accessorKey: "title", header: "Title", cell: ({ row }) => <span className="font-medium">{row.original.title}</span> },
    {
      id: "cves", header: "CVEs", enableSorting: false,
      cell: ({ row }) => {
        const ids = row.original.cve_ids;
        return <span className="text-muted"><Mono>{ids.slice(0, 2).join(", ")}</Mono>{ids.length > 2 && ` +${ids.length - 2}`}</span>;
      },
      meta: { className: "hidden md:table-cell" },
    },
    { id: "sev", header: "Severity", enableSorting: false, cell: ({ row }) => <SeverityBadge severity={row.original.severity_assessment ?? row.original.report_data?.severity} />, meta: { className: "w-28" } },
    { id: "author", header: "Author", accessorFn: (a) => a.author ?? "", meta: { className: "hidden lg:table-cell w-40 text-muted" } },
    { id: "updated", header: "Updated", accessorFn: (a) => a.updated_at ?? a.created_at ?? "", cell: ({ getValue }) => <span className="text-muted tabular">{fmtDate(getValue() as string)}</span>, meta: { className: "w-28" } },
  ], []);

  return (
    <>
      <PageHeader
        title="Knowledge articles"
        description="Analyst write-ups for CVEs, formatted for pasting into the CRM."
        actions={<Button variant="primary" onClick={() => setEditing("new")}><Plus /> New article</Button>}
      />
      <Panel bodyClassName="p-0">
        <div className="border-b border-line p-3">
          <Input aria-label="Filter articles" placeholder="Filter by title, CVE or author…" value={filter} onChange={(e) => setFilter(e.target.value)} className="max-w-sm" />
        </div>
        <ErrorNote error={list.error} />
        <DataTable
          data={data}
          columns={columns}
          loading={list.isLoading}
          rowKey={(a) => String(a.id)}
          onRowClick={setViewing}
          empty={<EmptyState title="No articles yet">Write one when a CVE needs context beyond the alert.</EmptyState>}
        />
      </Panel>

      {viewing && (
        <ArticleViewer
          article={viewing}
          canDelete={isAdmin || can("soc_ka_delete")}
          onEdit={() => { setEditing(viewing); setViewing(null); }}
          onDeleted={() => { setViewing(null); qc.invalidateQueries({ queryKey: ["kas"] }); }}
          onClose={() => setViewing(null)}
        />
      )}
      {editing && <ArticleEditor article={editing === "new" ? null : editing} seed={editing === "new" ? seed : []} onClose={() => { setEditing(null); setSeed([]); }} />}
    </>
  );
}

function toDraft(a: Article | null, seed: string[] = []): Draft {
  if (!a) return { ...structuredClone(EMPTY), cve_ids: seed, is_batch: seed.length > 1 };
  return {
    title: a.title, cve_ids: a.cve_ids, severity: a.severity_assessment ?? a.report_data?.severity ?? "",
    poc_available: a.poc_available, user_interaction: a.user_interaction, is_batch: a.is_batch,
    categories: a.categories.length ? a.categories : structuredClone(EMPTY.categories),
    mitigation: a.mitigation ?? "", references: a.references,
  };
}

/** Preview HTML in a sandboxed (script-less) frame. */
function HtmlFrame({ html }: { html: string }) {
  return (
    <iframe
      title="Article preview"
      sandbox=""
      srcDoc={`<!doctype html><html><body style="margin:0;background:#fff">${html}</body></html>`}
      className="h-[60vh] w-full rounded-md border border-line bg-white"
    />
  );
}

async function copyHtml(html: string) {
  const clean = DOMPurify.sanitize(html);
  try {
    await copyHtmlToClipboard(clean, new DOMParser().parseFromString(clean, "text/html").body.innerText);
    toast.success("Copied, ready to paste into the CRM");
  } catch {
    toast.error("Clipboard access was blocked by the browser");
  }
}

function usePreview(draft: Draft | null) {
  return useQuery({
    queryKey: ["ka-preview", draft],
    queryFn: () => api.post<{ html_content: string }>("/knowledge-articles/preview", draft),
    enabled: !!draft,
  });
}

function ArticleViewer({ article, canDelete, onEdit, onDeleted, onClose }: {
  article: Article; canDelete: boolean; onEdit: () => void; onDeleted: () => void; onClose: () => void;
}) {
  const preview = usePreview(toDraft(article));
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      size="xl"
      title={article.title}
      description={<>{article.cve_ids.join(", ")}{article.author && <> · by {article.author}</>}</>}
      footer={
        <>
          {canDelete && (
            <Confirm
              title="Delete this article?"
              danger
              confirmLabel="Delete"
              onConfirm={async () => { await api.del(`/knowledge-articles/${article.id}`); toast.success("Article deleted"); onDeleted(); }}
              trigger={(open) => <Button variant="danger" className="mr-auto" onClick={open}><Trash2 /> Delete</Button>}
            />
          )}
          <Button onClick={() => downloadFrom(`/knowledge-articles/${article.id}/export`, undefined, "article.html").catch((e) => toast.error(e.message))}><Download /> HTML file</Button>
          <Button onClick={() => preview.data && copyHtml(preview.data.html_content)} disabled={!preview.data}><Copy /> Copy for CRM</Button>
          <Button variant="primary" onClick={onEdit}>Edit</Button>
        </>
      }
    >
      <ErrorNote error={preview.error} />
      {preview.data ? <HtmlFrame html={preview.data.html_content} /> : <div className="h-[60vh] animate-pulse rounded-md bg-subtle" />}
    </Dialog>
  );
}

function ArticleEditor({ article, seed = [], onClose }: { article: Article | null; seed?: string[]; onClose: () => void }) {
  const qc = useQueryClient();
  const [d, setD] = useState<Draft>(() => toDraft(article, seed));
  const [cveText, setCveText] = useState(d.cve_ids.join(", "));
  const [refText, setRefText] = useState(d.references.join("\n"));
  const [showPreview, setShowPreview] = useState(false);
  const draft: Draft = { ...d, cve_ids: splitIds(cveText), references: refText.split("\n").map((s) => s.trim()).filter(Boolean) };
  const preview = usePreview(showPreview ? draft : null);

  const lookup = useMutation({
    mutationFn: () => api.post<{ cves: { cve_id: string; vendor?: string; product?: string; severity?: string; description?: string }[]; missing: string[] }>(
      "/knowledge-articles/lookup-cves", { cve_ids: draft.cve_ids }),
    onSuccess: (r) => {
      if (r.missing.length) toast.warning(`Not in database: ${r.missing.join(", ")}`);
      const first = r.cves[0];
      if (!first) return;
      const sevRank = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
      const worst = r.cves.map((c) => (c.severity ?? "").toUpperCase()).sort((a, b) => sevRank.indexOf(b) - sevRank.indexOf(a))[0];
      setD((x) => ({
        ...x,
        title: x.title || [first.vendor, first.product].filter(Boolean).join(" ") + " vulnerabilit" + (r.cves.length > 1 ? "ies" : "y"),
        severity: x.severity || worst || "",
        is_batch: r.cves.length > 1,
        categories: x.categories.map((c, i) => (i === 0 && !c.analysis ? { ...c, component: c.component || first.product || "", analysis: first.description ?? "" } : c)),
      }));
      toast.success(`Filled from ${r.cves.length} CVE${r.cves.length > 1 ? "s" : ""}`);
    },
    onError: (e) => toast.error(e.message),
  });
  // Pre-selected CVEs: fill title/severity/analysis straight away.
  useEffect(() => { if (seed.length) lookup.mutate(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const save = useMutation({
    mutationFn: () => (article ? api.put(`/knowledge-articles/${article.id}`, draft) : api.post("/knowledge-articles", draft)),
    onSuccess: () => { toast.success("Article saved"); qc.invalidateQueries({ queryKey: ["kas"] }); onClose(); },
  });

  const setCat = (i: number, p: Partial<Category>) => setD((x) => ({ ...x, categories: x.categories.map((c, j) => (j === i ? { ...c, ...p } : c)) }));

  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      size="xl"
      title={article ? "Edit article" : "New article"}
      footer={
        <>
          <Button className="mr-auto" onClick={() => setShowPreview((v) => !v)}><Eye /> {showPreview ? "Back to editor" : "Preview"}</Button>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={save.isPending} disabled={!draft.title.trim() || !draft.cve_ids.length} onClick={() => save.mutate()}>Save</Button>
        </>
      }
    >
      {showPreview ? (
        preview.data ? <HtmlFrame html={preview.data.html_content} /> : <ErrorNote error={preview.error} />
      ) : (
        <div className="space-y-4">
          <div className="flex items-end gap-2">
            <Field label="CVEs" className="flex-1" hint="Paste IDs separated by spaces, commas or lines.">
              {(id, h) => <Input id={id} aria-describedby={h} value={cveText} onChange={(e) => setCveText(e.target.value)} placeholder="CVE-2024-3400, CVE-2024-21762" />}
            </Field>
            <Button className="mb-5" onClick={() => lookup.mutate()} loading={lookup.isPending} disabled={!draft.cve_ids.length}><Wand2 /> Fill from database</Button>
          </div>
          <div className="grid gap-4 sm:grid-cols-[1fr_10rem]">
            <Field label="Title">{(id) => <Input id={id} value={d.title} onChange={(e) => setD({ ...d, title: e.target.value })} />}</Field>
            <Field label="Severity">
              {(id) => (
                <Select id={id} value={d.severity} onChange={(e) => setD({ ...d, severity: e.target.value })}>
                  <option value="">—</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option>
                </Select>
              )}
            </Field>
          </div>
          <div className="flex flex-wrap gap-6 text-[13px]">
            <label className="flex items-center gap-2"><Switch checked={d.poc_available} onCheckedChange={(v) => setD({ ...d, poc_available: v })} /> Public exploit / PoC</label>
            <label className="flex items-center gap-2"><Switch checked={d.user_interaction} onCheckedChange={(v) => setD({ ...d, user_interaction: v })} /> Requires user interaction</label>
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted">Analysis</span>
              <Button size="sm" variant="ghost" onClick={() => setD((x) => ({ ...x, categories: [...x.categories, { name: "", component: "", cve_ids: [], analysis: "" }] }))}><Plus /> Add section</Button>
            </div>
            {d.categories.map((c, i) => (
              <div key={i} className="space-y-2 rounded-md border border-line p-3">
                <div className="flex gap-2">
                  <Input aria-label="Section name" placeholder="Section (e.g. Remote code execution)" value={c.name} onChange={(e) => setCat(i, { name: e.target.value })} />
                  <Input aria-label="Component" placeholder="Component" value={c.component} onChange={(e) => setCat(i, { component: e.target.value })} className="w-48" />
                  {d.categories.length > 1 && <Button variant="ghost" size="icon" aria-label="Remove section" onClick={() => setD((x) => ({ ...x, categories: x.categories.filter((_, j) => j !== i) }))}><Trash2 /></Button>}
                </div>
                <Textarea aria-label="Analysis" rows={5} value={c.analysis} onChange={(e) => setCat(i, { analysis: e.target.value })} placeholder="What is affected, how it is exploited, and what it means for us." />
              </div>
            ))}
          </div>
          <Field label="Mitigation">{(id) => <Textarea id={id} rows={4} value={d.mitigation} onChange={(e) => setD({ ...d, mitigation: e.target.value })} />}</Field>
          <Field label="References" hint="One URL per line.">{(id, h) => <Textarea id={id} aria-describedby={h} rows={3} className="font-mono text-xs" value={refText} onChange={(e) => setRefText(e.target.value)} />}</Field>
          {d.is_batch && <Badge>batch article ({draft.cve_ids.length} CVEs)</Badge>}
          <ErrorNote error={save.error} />
        </div>
      )}
    </Dialog>
  );
}
