import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { useAuth } from "@/auth/auth";
import { api, downloadFrom } from "@/lib/api";
import { fmtRelative } from "@/lib/format";
import { Badge, type Tone } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Segmented } from "@/ui/Controls";
import { Field, Input, Select, Textarea } from "@/ui/Field";
import { EmptyState, ErrorNote, PageHeader, Panel } from "@/ui/Panel";

interface FB { id: number; kind: string; tool: string | null; title: string; description: string; created_by: string | null; status: string; created_at: string | null }
const STATUS_TONE: Record<string, Tone> = { open: "high", done: "ok", wontfix: "neutral" };

export default function FeedbackPage() {
  const { isAdmin } = useAuth();
  const qc = useQueryClient();
  const [f, setF] = useState({ kind: "bug", tool: "", title: "", description: "" });
  const [show, setShow] = useState<"open" | "all">("open");
  const list = useQuery({ queryKey: ["feedback", show], queryFn: () => api.get<{ items: FB[] }>("/feedback", { status: show === "open" ? "open" : undefined }) });
  const submit = useMutation({
    mutationFn: () => api.post<FB & { email_sent: boolean }>("/feedback", { ...f, tool: f.tool || null }),
    onSuccess: (r) => {
      toast.success(r.email_sent ? "Thanks, the team has been notified" : "Thanks, saved");
      setF({ kind: "bug", tool: "", title: "", description: "" });
      qc.invalidateQueries({ queryKey: ["feedback"] });
    },
  });
  const setStatus = useMutation({
    mutationFn: ({ id, status }: { id: number; status: string }) => api.patch(`/feedback/${id}`, { status }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["feedback"] }),
    onError: (e) => toast.error(e.message),
  });

  return (
    <>
      <PageHeader title="Feedback" description="Report a problem or suggest an improvement."
        actions={isAdmin && <Button onClick={() => downloadFrom("/feedback/export", undefined, "feedback.csv").catch((e) => toast.error(e.message))}><Download /> Export</Button>} />
      <div className="grid gap-4 lg:grid-cols-[26rem_1fr]">
        <Panel title="New feedback">
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); submit.mutate(); }}>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Type">{(id) => <Select id={id} value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}><option value="bug">Problem</option><option value="feature">Idea</option><option value="question">Question</option></Select>}</Field>
              <Field label="Area">{(id) => (
                <Select id={id} value={f.tool} onChange={(e) => setF({ ...f, tool: e.target.value })}>
                  <option value="">General</option><option value="cve">CVE / alerts</option><option value="ip">IP reputation</option><option value="hash">Hash lookup</option>
                </Select>
              )}</Field>
            </div>
            <Field label="Summary">{(id) => <Input id={id} value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} maxLength={200} required />}</Field>
            <Field label="Details" hint="What happened, what you expected, and where.">{(id, h) => <Textarea id={id} aria-describedby={h} rows={6} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} required />}</Field>
            <ErrorNote error={submit.error} />
            <Button type="submit" variant="primary" loading={submit.isPending} disabled={!f.title.trim() || !f.description.trim()}>Send</Button>
          </form>
        </Panel>
        <Panel title="Submitted" actions={<Segmented label="Show" value={show} onChange={setShow} options={[{ value: "open", label: "Open" }, { value: "all", label: "All" }]} />} bodyClassName="p-0">
          {list.data?.items.length ? (
            <ul className="divide-y divide-line">
              {list.data.items.map((x) => (
                <li key={x.id} className="px-4 py-3">
                  <div className="flex items-center gap-2">
                    <Badge>{x.kind}</Badge>
                    <span className="min-w-0 flex-1 truncate font-medium">{x.title}</span>
                    {isAdmin ? (
                      <Select aria-label="Status" value={x.status} onChange={(e) => setStatus.mutate({ id: x.id, status: e.target.value })} className="h-7 w-28 text-xs">
                        <option value="open">open</option><option value="done">done</option><option value="wontfix">won't fix</option>
                      </Select>
                    ) : <Badge tone={STATUS_TONE[x.status]}>{x.status}</Badge>}
                  </div>
                  <p className="mt-1 line-clamp-3 text-[13px] whitespace-pre-line text-muted">{x.description}</p>
                  <p className="mt-1 text-xs text-faint">{x.created_by} · {x.tool ?? "general"} · {fmtRelative(x.created_at)}</p>
                </li>
              ))}
            </ul>
          ) : <EmptyState title="Nothing here" />}
        </Panel>
      </div>
    </>
  );
}
