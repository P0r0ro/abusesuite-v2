import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { Segmented, Switch } from "@/ui/Controls";
import { ErrorNote, PageHeader, Panel } from "@/ui/Panel";

type SummaryMode = "always" | "hits" | "off";
interface Switches { cve_alerts: boolean; scan_summary: SummaryMode; health_report: boolean; feedback: boolean; canary: boolean }
interface MailSettings {
  smtp_from: string;
  switches: Switches;
  defaults: Switches;
  recipients: Record<"cve_alerts" | "scan_summary_hits" | "scan_summary_empty" | "health_report" | "feedback" | "canary", string[]>;
}

const KEY = ["mail-settings"];
const SUMMARY_LABEL: Record<SummaryMode, string> = { always: "Every scan", hits: "Only with matches", off: "Off" };

export default function MailSettingsPage() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: KEY, queryFn: () => api.get<MailSettings>("/settings/mail") });
  const save = useMutation({
    mutationFn: (changes: Partial<Switches>) => api.put<MailSettings>("/settings/mail", changes),
    onMutate: (changes) => qc.setQueryData<MailSettings>(KEY, (old) => old && { ...old, switches: { ...old.switches, ...changes } }),
    onSuccess: (data) => { qc.setQueryData(KEY, data); toast.success("Saved. Applies to the next e-mail."); },
    onError: (e) => { toast.error(e.message); qc.invalidateQueries({ queryKey: KEY }); },
  });
  const d = q.data;
  const s = d?.switches;
  const set = <K extends keyof Switches>(k: K, v: Switches[K]) => save.mutate({ [k]: v } as Partial<Switches>);

  const to = (list?: string[]) => (list?.length ? list.join(", ") : <span className="text-high">no recipients</span>);
  const differs = (k: keyof Switches) =>
    d && d.switches[k] !== d.defaults[k] ? (
      <span className="text-faint"> · server default: {k === "scan_summary" ? SUMMARY_LABEL[d.defaults[k] as SummaryMode].toLowerCase() : d.defaults[k] ? "on" : "off"}</span>
    ) : null;

  const rows: { key: keyof Switches; title: string; help: string; recipients: ReactNode; control: ReactNode }[] = s ? [
    {
      key: "scan_summary", title: "Scan summary",
      help: s.cve_alerts ? "One e-mail per scan with the counts and the first 20 matches." : "One e-mail per scan listing every matched and updated CVE. This is the team's alert.",
      recipients: s.scan_summary === "always" ? <>with matches: {to(d?.recipients.scan_summary_hits)} · without: {to(d?.recipients.scan_summary_empty)}</> : to(d?.recipients.scan_summary_hits),
      control: <Segmented label="Scan summary" value={s.scan_summary} onChange={(v) => set("scan_summary", v)}
        options={(["always", "hits", "off"] as const).map((m) => ({ value: m, label: SUMMARY_LABEL[m] }))} />,
    },
    {
      key: "cve_alerts", title: "One e-mail per CVE",
      help: "A separate e-mail for each CVE that matches a rule, and for each update of one.",
      recipients: to(d?.recipients.cve_alerts),
      control: <Switch id="m-cve" checked={s.cve_alerts} onCheckedChange={(v) => set("cve_alerts", v)} />,
    },
    {
      key: "health_report", title: "Daily health report",
      help: "The report is always kept under Health; this only controls the e-mail.",
      recipients: to(d?.recipients.health_report),
      control: <Switch id="m-health" checked={s.health_report} onCheckedChange={(v) => set("health_report", v)} />,
    },
    {
      key: "feedback", title: "Feedback",
      help: "An e-mail when someone sends a bug report or idea. Feedback is always kept in the app.",
      recipients: to(d?.recipients.feedback),
      control: <Switch id="m-feedback" checked={s.feedback} onCheckedChange={(v) => set("feedback", v)} />,
    },
    {
      key: "canary", title: "Daily mail check",
      help: "A small test e-mail every morning that proves mail still goes out (feeds the Kuma mail monitor).",
      recipients: to(d?.recipients.canary),
      control: <Switch id="m-canary" checked={s.canary} onCheckedChange={(v) => set("canary", v)} />,
    },
  ] : [];

  const warn = s && !s.cve_alerts && s.scan_summary === "off";

  return (
    <>
      <PageHeader title="Mail settings" description="Choose which e-mails the suite sends. Changes apply within 30 seconds." />
      <Panel title="E-mails" description={d ? `Sent from ${d.smtp_from}` : undefined}>
        <ErrorNote error={q.error} />
        {warn && <p className="mb-3 rounded-md border border-line bg-subtle px-3 py-2 text-[13px] text-high">Per-CVE e-mails and the scan summary are both off: nobody is told about matched CVEs. They still appear on the Alerts page.</p>}
        <ul className="divide-y divide-line">
          {rows.map((r) => (
            <li key={r.key} className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 text-[13px]">
                <div className="font-medium">{r.title}{differs(r.key)}</div>
                <div className="text-muted">{r.help}</div>
                <div className="mt-0.5 text-xs text-faint">To: {r.recipients}</div>
              </div>
              <div className="shrink-0">{r.control}</div>
            </li>
          ))}
        </ul>
        <p className="mt-4 border-t border-line pt-3 text-xs text-faint">
          The sender and recipients are set in the server's settings. Every change is recorded in the audit log.
        </p>
      </Panel>
    </>
  );
}
