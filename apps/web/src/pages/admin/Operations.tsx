import { useMutation, useQuery } from "@tanstack/react-query";
import { CloudDownload, DatabaseZap, Play, RefreshCw, Sparkles, Upload } from "lucide-react";
import { useRef, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { fmtNum } from "@/lib/format";
import { useTask } from "@/lib/useTask";
import { Badge } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Switch } from "@/ui/Controls";
import { Confirm } from "@/ui/Dialog";
import { PageHeader, Panel } from "@/ui/Panel";

interface IdentityStats { total: number; missing_vendor_or_product: number; by_method: Record<string, number> }

function TaskLine({ task, label }: { task: ReturnType<typeof useTask>; label: string }) {
  if (!task.id) return null;
  const r = task.data?.result as Record<string, unknown> | string | null | undefined;
  const prog = r && typeof r === "object" && "processed" in r && "total" in r ? r as { processed: number; total: number; changed?: number } : null;
  return (
    <div className="mt-3 space-y-1.5 rounded-md border border-line bg-subtle/40 px-3 py-2 text-xs">
      <div className="flex items-center justify-between gap-3">
        <span className="text-muted">{label}</span>
        <Badge tone={task.failed ? "crit" : task.done ? "ok" : "neutral"}>{(task.status ?? "queued").toLowerCase()}</Badge>
      </div>
      {prog && (
        <>
          <div className="h-1 overflow-hidden rounded-full bg-subtle"><div className="h-full bg-fg transition-[width]" style={{ width: `${prog.total ? (prog.processed / prog.total) * 100 : 0}%` }} /></div>
          <div className="text-muted tabular">{fmtNum(prog.processed)} / {fmtNum(prog.total)}{prog.changed !== undefined && ` · ${fmtNum(prog.changed)} changed`}</div>
        </>
      )}
      {task.done && r && !prog && <pre className="max-h-40 overflow-auto font-mono text-2xs whitespace-pre-wrap text-muted">{typeof r === "string" ? r : JSON.stringify(r, null, 2)}</pre>}
    </div>
  );
}

function Op({ icon, title, children, action }: { icon: ReactNode; title: string; children: ReactNode; action: ReactNode }) {
  return (
    <div className="flex flex-col gap-3 border-b border-line py-4 first:pt-0 last:border-0 last:pb-0 sm:flex-row sm:items-start">
      <div className="mt-0.5 text-muted [&_svg]:size-5">{icon}</div>
      <div className="min-w-0 flex-1">
        <h3 className="font-medium">{title}</h3>
        <div className="mt-0.5 text-[13px] text-muted">{children}</div>
      </div>
      <div className="shrink-0">{action}</div>
    </div>
  );
}

export default function Operations() {
  const scan = useTask("scan");
  const init = useTask("init");
  const upload = useTask("upload");
  const recompute = useTask("recompute");
  const cpe = useTask("cpe");
  const [onlyWeak, setOnlyWeak] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const [uploading, setUploading] = useState(0);
  const stats = useQuery({ queryKey: ["identity-stats"], queryFn: () => api.get<IdentityStats>("/cves/identity/stats") });

  const start = (task: ReturnType<typeof useTask>, path: string, query?: Record<string, string | boolean>) =>
    api.post<{ task_id: string }>(path, {}, query).then((r) => { task.setId(r.task_id); toast.success("Queued on the worker"); }).catch((e) => toast.error(e.message));

  const doUpload = useMutation({
    mutationFn: (file: File) => new Promise<{ task_id: string }>((resolve, reject) => {
      // XHR for upload progress on multi-GB archives.
      const xhr = new XMLHttpRequest();
      const fd = new FormData();
      fd.append("file", file);
      xhr.open("POST", "/api/dashboard/upload-mitre");
      xhr.withCredentials = true;
      xhr.upload.onprogress = (e) => e.lengthComputable && setUploading(Math.round((e.loaded / e.total) * 100));
      xhr.onload = () => (xhr.status < 300 ? resolve(JSON.parse(xhr.responseText)) : reject(new Error(JSON.parse(xhr.responseText || "{}").detail ?? `Upload failed (${xhr.status})`)));
      xhr.onerror = () => reject(new Error("Upload failed"));
      xhr.send(fd);
    }),
    onSuccess: (r) => { upload.setId(r.task_id); setUploading(0); toast.success("Upload received; import running"); },
    onError: (e) => { setUploading(0); toast.error(e.message); },
  });

  const weak = stats.data ? Object.entries(stats.data.by_method).filter(([m]) => ["description", "llm", "reference", "cna_domain", "legacy", "none", "unknown"].includes(m)).reduce((a, [, n]) => a + n, 0) : 0;

  return (
    <>
      <PageHeader title="Operations" description="Ingestion, imports and maintenance jobs. Jobs run on the worker; one ingestion job runs at a time." />
      <div className="grid gap-4 xl:grid-cols-[1fr_22rem]">
        <Panel>
          <Op icon={<Play />} title="Run a scan now" action={<Button onClick={() => start(scan, "/dashboard/trigger-scan")} loading={scan.running}>Run scan</Button>}>
            Fetch changes from every source, apply rules and send alerts, the same as the scheduled cycle.
            <TaskLine task={scan} label="Scan" />
          </Op>
          <Op
            icon={<CloudDownload />}
            title="Full mirror from source APIs"
            action={
              <Confirm
                title="Start a full mirror?"
                body="Downloads every CVE from NVD, CISA KEV and Red Hat. Takes several hours and holds the ingestion lock, so scheduled scans wait until it finishes."
                confirmLabel="Start"
                onConfirm={() => start(init, "/dashboard/initialize-db")}
                trigger={(open) => <Button onClick={open} loading={init.running}>Start</Button>}
              />
            }
          >
            Use on a new installation. Existing records are merged, not replaced.
            <TaskLine task={init} label="Full mirror" />
          </Op>
          <Op
            icon={<Upload />}
            title="Import CVE List (MITRE) archive"
            action={
              <>
                <input ref={fileRef} type="file" accept=".zip" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; if (f) doUpload.mutate(f); e.target.value = ""; }} />
                <Button onClick={() => fileRef.current?.click()} loading={doUpload.isPending}>{uploading ? `${uploading}%` : "Upload .zip"}</Button>
              </>
            }
          >
            ZIP of the <span className="font-mono">cves/</span> folder from the cvelistV5 repository. Faster than the API for a first load.
            <TaskLine task={upload} label="MITRE import" />
          </Op>
          <Op
            icon={<Sparkles />}
            title="Re-resolve vendor & product"
            action={
              <div className="flex flex-col items-end gap-2">
                <Button onClick={() => start(recompute, "/cves/identity/recompute", { only_weak: onlyWeak })} loading={recompute.running}>Run</Button>
                <label className="flex items-center gap-2 text-xs text-muted"><Switch checked={onlyWeak} onCheckedChange={setOnlyWeak} /> weak only</label>
              </div>
            }
          >
            Recomputes the affected products of every CVE from the stored source records. Run once after upgrading, and after a CPE dictionary sync.
            <TaskLine task={recompute} label="Identity recompute" />
          </Op>
          <Op icon={<RefreshCw />} title="Sync CPE dictionary" action={<Button onClick={() => start(cpe, "/vendor-product/sync-cpe")} loading={cpe.running}>Sync</Button>}>
            Refreshes the vendor/product catalogue used to normalise names. Runs weekly on its own.
            <TaskLine task={cpe} label="CPE sync" />
          </Op>
        </Panel>

        <Panel title="Identity quality" description="How each CVE's vendor/product was determined">
          {stats.data ? (
            <>
              <dl className="space-y-1.5 text-[13px]">
                {Object.entries(stats.data.by_method).sort((a, b) => b[1] - a[1]).map(([m, n]) => (
                  <div key={m} className="flex justify-between gap-3">
                    <dt className="text-muted">{m.replace(/_/g, " ")}</dt>
                    <dd className="tabular">{fmtNum(n)} <span className="text-faint">({((n / Math.max(1, stats.data!.total)) * 100).toFixed(1)}%)</span></dd>
                  </div>
                ))}
              </dl>
              <div className="mt-3 border-t border-line pt-3 text-[13px]">
                <div className="flex justify-between"><span className="text-muted">Missing vendor or product</span><span className="tabular">{fmtNum(stats.data.missing_vendor_or_product)}</span></div>
                <div className="flex justify-between"><span className="text-muted">Weak evidence</span><span className="tabular">{fmtNum(weak)}</span></div>
              </div>
            </>
          ) : <DatabaseZap className="size-5 text-faint" />}
        </Panel>
      </div>
    </>
  );
}
