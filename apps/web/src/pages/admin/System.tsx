import { useMutation } from "@tanstack/react-query";
import { CheckCircle2, Mail, Workflow, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { useTask } from "@/lib/useTask";
import { Button } from "@/ui/Button";
import { ErrorNote, Mono, PageHeader, Panel } from "@/ui/Panel";

interface ChainStep { step: string; status: string; error?: string; [k: string]: unknown }

export default function SystemPage() {
  const smtp = useMutation({ mutationFn: () => api.post<{ result: { status: string; error?: string } }>("/test/smtp") });
  const chain = useMutation({ mutationFn: () => api.post<{ results?: ChainStep[]; steps?: ChainStep[] } & Record<string, unknown>>("/test/full-chain") });
  const pipe = useTask("pipeline-test");
  const pipeRun = useMutation({ mutationFn: () => api.post<{ task_id: string }>("/test/pipeline"), onSuccess: (r) => pipe.setId(r.task_id) });
  const steps = chain.data?.results ?? chain.data?.steps ?? [];

  return (
    <>
      <PageHeader title="Tests" description="Check the alert path end to end: mail relay, sources, rules and the database. Mail switches are under Mail settings." />
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Tests">
          <div className="space-y-5">
            <div>
              <div className="flex items-center justify-between gap-3">
                <div><h3 className="font-medium">Send a test e-mail</h3><p className="text-[13px] text-muted">Goes to the default alert recipients through the relay.</p></div>
                <Button onClick={() => smtp.mutate()} loading={smtp.isPending}><Mail /> Send</Button>
              </div>
              {smtp.data && <Result ok={smtp.data.result.status === "sent"} text={smtp.data.result.status === "sent" ? "Accepted by the relay" : smtp.data.result.error ?? "Failed"} />}
              <ErrorNote error={smtp.error} />
            </div>
            <div className="border-t border-line pt-5">
              <div className="flex items-center justify-between gap-3">
                <div><h3 className="font-medium">Full chain check</h3><p className="text-[13px] text-muted">Mail, NVD fetch (last 24h), rule matching and database, without alerting.</p></div>
                <Button onClick={() => chain.mutate()} loading={chain.isPending}><Workflow /> Run</Button>
              </div>
              {steps.length > 0 && (
                <ul className="mt-3 space-y-1.5 text-[13px]">
                  {steps.map((s, i) => (
                    <li key={i} className="flex items-center gap-2">
                      {s.status === "ok" || s.status === "sent" ? <CheckCircle2 className="size-4 text-ok" /> : <XCircle className="size-4 text-crit" />}
                      <span className="w-20 font-medium capitalize">{s.step}</span>
                      <span className="truncate text-muted">{s.error ?? Object.entries(s).filter(([k]) => !["step", "status"].includes(k)).map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join(" · ")}</span>
                    </li>
                  ))}
                </ul>
              )}
              <ErrorNote error={chain.error} />
            </div>
            <div className="border-t border-line pt-5">
              <div className="flex items-center justify-between gap-3">
                <div><h3 className="font-medium">Run a real scan cycle</h3><p className="text-[13px] text-muted">Queues the scheduled scan now. Matching CVEs are alerted.</p></div>
                <Button onClick={() => pipeRun.mutate()} loading={pipeRun.isPending || pipe.running}>Run</Button>
              </div>
              {pipe.id && <p className="mt-2 text-[13px] text-muted">Task <Mono className="text-xs">{pipe.id.slice(0, 8)}</Mono>: {(pipe.status ?? "queued").toLowerCase()}</p>}
              {pipe.done && pipe.data?.result != null && <pre className="mt-2 max-h-48 overflow-auto rounded bg-subtle p-2 font-mono text-2xs whitespace-pre-wrap">{JSON.stringify(pipe.data.result, null, 2)}</pre>}
            </div>
          </div>
        </Panel>
      </div>
    </>
  );
}

function Result({ ok, text }: { ok: boolean; text: string }) {
  return (
    <p className={`mt-2 flex items-center gap-2 text-[13px] ${ok ? "text-ok" : "text-crit"}`}>
      {ok ? <CheckCircle2 className="size-4" /> : <XCircle className="size-4" />}{text}
    </p>
  );
}
