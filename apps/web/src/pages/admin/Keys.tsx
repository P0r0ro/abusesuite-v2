import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import type { IntelStatus, KeyStatus } from "@/lib/types";
import { Badge } from "@/ui/Badge";
import { Button } from "@/ui/Button";
import { Input } from "@/ui/Field";
import { ErrorNote, Mono, PageHeader, Panel } from "@/ui/Panel";

const SERVICES = [
  { id: "abuseipdb", name: "AbuseIPDB", hint: "Free keys allow 1,000 checks a day. Keys are used in turn, the one with the most quota left first." },
  { id: "vt", name: "VirusTotal", hint: "Public keys allow 4 lookups a minute and 500 a day. Lookups are spread across keys." },
] as const;

export default function KeysPage() {
  const q = useQuery({ queryKey: ["intel-keys"], queryFn: () => api.get<IntelStatus>("/settings/intel-keys") });
  return (
    <>
      <PageHeader title="API keys" description="Stored encrypted on the server. They are never sent to browsers; analysts only see whether a key works." />
      <ErrorNote error={q.error} />
      <div className="grid gap-4 lg:grid-cols-2">
        {SERVICES.map((s) => <ServiceKeys key={s.id} service={s.id} name={s.name} hint={s.hint} current={q.data?.[s.id]} />)}
      </div>
    </>
  );
}

function ServiceKeys({ service, name, hint, current }: { service: string; name: string; hint: string; current?: KeyStatus[] }) {
  const qc = useQueryClient();
  const [keep, setKeep] = useState<KeyStatus[]>([]);
  const [added, setAdded] = useState<string[]>([]);
  useEffect(() => { if (current) setKeep(current); }, [current]);
  const dirty = added.some((a) => a.trim()) || (current && keep.length !== current.length);
  const save = useMutation({
    mutationFn: () => api.put(`/settings/intel-keys/${service}`, {
      keys: [...keep.map((k) => ({ id: k.id })), ...added.map((v) => v.trim()).filter(Boolean).map((value) => ({ value }))],
    }),
    onSuccess: () => {
      setAdded([]);
      toast.success(`${name} keys saved`);
      qc.invalidateQueries({ queryKey: ["intel-keys"] });
      qc.invalidateQueries({ queryKey: ["intel", "status"] });
    },
  });
  return (
    <Panel title={name} description={hint}>
      <ul className="divide-y divide-line">
        {keep.map((k) => (
          <li key={k.id} className="flex items-center gap-3 py-2 text-[13px]">
            <Mono className="flex-1">{k.masked}</Mono>
            <Badge tone={k.state === "ok" ? "ok" : k.state === "invalid" ? "crit" : "high"}>{k.state === "parked" ? "out of quota" : k.state}</Badge>
            {k.remaining !== null && <span className="w-24 text-right text-xs text-muted tabular">{k.remaining.toLocaleString()} left</span>}
            <Button size="icon" variant="ghost" aria-label="Remove key" onClick={() => setKeep((xs) => xs.filter((x) => x.id !== k.id))}><Trash2 /></Button>
          </li>
        ))}
        {added.map((v, i) => (
          <li key={`new-${i}`} className="flex items-center gap-2 py-2">
            <Input aria-label="New API key" type="password" autoComplete="off" spellCheck={false} placeholder="Paste key" value={v}
              onChange={(e) => setAdded((xs) => xs.map((x, j) => (j === i ? e.target.value : x)))} className="font-mono" />
            <Button size="icon" variant="ghost" aria-label="Discard" onClick={() => setAdded((xs) => xs.filter((_, j) => j !== i))}><Trash2 /></Button>
          </li>
        ))}
        {!keep.length && !added.length && <li className="py-3 text-[13px] text-muted">No keys configured.</li>}
      </ul>
      <div className="mt-3 flex items-center gap-2">
        <Button size="sm" variant="ghost" onClick={() => setAdded((xs) => [...xs, ""])} disabled={keep.length + added.length >= 10}><Plus /> Add key</Button>
        <div className="ml-auto flex gap-2">
          {dirty && <Button size="sm" onClick={() => { setKeep(current ?? []); setAdded([]); }}>Discard</Button>}
          <Button size="sm" variant="primary" disabled={!dirty} loading={save.isPending} onClick={() => save.mutate()}>Save</Button>
        </div>
      </div>
      <div className="mt-2"><ErrorNote error={save.error} /></div>
    </Panel>
  );
}
