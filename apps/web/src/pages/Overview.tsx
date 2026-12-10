import { ArrowRight } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "@/auth/auth";
import { fmtNum, fmtRelative } from "@/lib/format";
import { useDeepHealth, useIntelStatus, useOverview } from "@/lib/queries";
import { Badge, Cvss, KevBadge, SeverityBadge, StatusDot } from "@/ui/Badge";
import { EmptyState, ErrorNote, Mono, PageHeader, Panel, Skeleton, Stat } from "@/ui/Panel";

const COMPONENT_LABELS: Record<string, string> = {
  postgres: "Database", redis: "Redis", workers: "Workers", beat: "Scheduler", mail_relay: "Mail relay", pipeline: "Ingestion queue",
};
const SOURCE_LABELS: Record<string, string> = { NVD: "NVD", CISA_KEV: "CISA KEV", MITRE: "CVE List (MITRE)", REDHAT: "Red Hat" };
const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const SEV_BAR: Record<string, string> = { CRITICAL: "bg-crit", HIGH: "bg-high", MEDIUM: "bg-med", LOW: "bg-low" };

export default function OverviewPage() {
  const { me, can } = useAuth();
  const ov = useOverview();
  const health = useDeepHealth();
  const intel = useIntelStatus();
  const nav = useNavigate();
  const d = ov.data;

  const sevTotal = d ? SEV_ORDER.reduce((a, s) => a + (d.severity_distribution[s] ?? 0), 0) : 0;
  const lastSync = health.data?.components.pipeline?.last_sync ?? {};

  return (
    <>
      <PageHeader
        title={`Good ${new Date().getHours() < 12 ? "morning" : new Date().getHours() < 18 ? "afternoon" : "evening"}${me?.full_name ? `, ${me.full_name.split(" ")[0]}` : ""}`}
        description="Vulnerability intake, alerting and platform health at a glance."
      />
      <ErrorNote error={ov.error} />

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="CVEs tracked" value={d ? fmtNum(d.total_cves) : <Skeleton className="h-7 w-24" />} />
        <Stat label="Known exploited (KEV)" value={d ? fmtNum(d.kev_count) : <Skeleton className="h-7 w-16" />} tone={d?.kev_count ? "crit" : undefined} />
        <Stat label="Alerts today" value={d ? fmtNum(d.today_alerts) : <Skeleton className="h-7 w-12" />} />
        <Stat label="Active rules" value={d ? fmtNum(d.active_filters) : <Skeleton className="h-7 w-12" />} />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Panel
          className="xl:col-span-2"
          title="Recently ingested"
          actions={can("cve_database") && <Link to="/cves" className="inline-flex items-center gap-1 text-xs text-muted hover:text-fg">All CVEs <ArrowRight className="size-3" /></Link>}
          bodyClassName="p-0"
        >
          {d && !d.recent_cves.length && <EmptyState title="Nothing ingested yet">CVEs appear here after the first scan or import.</EmptyState>}
          <ul className="divide-y divide-line">
            {(d?.recent_cves ?? []).map((c) => (
              <li key={c.cve_id}>
                <button type="button" onClick={() => nav(`/cves/${c.cve_id}`)} className="flex w-full items-center gap-3 px-4 py-2.5 text-left hover:bg-hover">
                  <Mono className="w-36 shrink-0">{c.cve_id}</Mono>
                  <span className="min-w-0 flex-1 truncate">
                    <span className="font-medium">{c.vendor_display ?? "Unknown vendor"}</span>
                    {c.product_display && <span className="text-muted"> · {c.product_display}</span>}
                  </span>
                  {c.kev_flag && <KevBadge />}
                  <SeverityBadge severity={c.severity} />
                  <span className="w-12 text-right"><Cvss score={c.cvss_score} /></span>
                  <span className="hidden w-20 text-right text-xs text-faint sm:block">{fmtRelative(c.first_seen)}</span>
                </button>
              </li>
            ))}
            {ov.isLoading && Array.from({ length: 6 }).map((_, i) => <li key={i} className="px-4 py-3"><Skeleton className="h-4" /></li>)}
          </ul>
        </Panel>

        <div className="space-y-4">
          <Panel
            title="Platform health"
            actions={health.data && <Badge tone={health.data.status === "healthy" ? "ok" : "crit"}>{health.data.status}</Badge>}
          >
            <ul className="space-y-2">
              {Object.entries(COMPONENT_LABELS).map(([k, label]) => {
                const c = health.data?.components[k];
                return (
                  <li key={k} className="flex items-center justify-between gap-3">
                    <StatusDot status={c?.status ?? "unknown"} label={label} />
                    <span className="truncate text-xs text-faint" title={c?.detail}>{c?.detail ?? (health.isLoading ? "…" : "")}</span>
                  </li>
                );
              })}
            </ul>
            <div className="mt-4 border-t border-line pt-3">
              <div className="mb-2 text-xs font-medium text-muted">Last successful source sync</div>
              <ul className="space-y-1.5 text-[13px]">
                {Object.entries(SOURCE_LABELS).map(([k, label]) => (
                  <li key={k} className="flex justify-between gap-3">
                    <span>{label}</span>
                    <span className="text-muted tabular">{lastSync[k] ? fmtRelative(lastSync[k]) : "never"}</span>
                  </li>
                ))}
              </ul>
            </div>
          </Panel>

          <Panel title="Severity mix">
            {d ? (
              <>
                <div className="flex h-2 overflow-hidden rounded-full bg-subtle" role="img" aria-label="Severity distribution">
                  {SEV_ORDER.map((s) => {
                    const n = d.severity_distribution[s] ?? 0;
                    return n ? <div key={s} className={SEV_BAR[s]} style={{ width: `${(n / sevTotal) * 100}%` }} /> : null;
                  })}
                </div>
                <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1.5 text-[13px]">
                  {SEV_ORDER.map((s) => (
                    <div key={s} className="flex items-center justify-between">
                      <dt className="flex items-center gap-2 text-muted"><span className={`size-2 rounded-sm ${SEV_BAR[s]}`} />{s.toLowerCase()}</dt>
                      <dd className="tabular">{fmtNum(d.severity_distribution[s] ?? 0)}</dd>
                    </div>
                  ))}
                </dl>
              </>
            ) : <Skeleton className="h-16" />}
          </Panel>

          {(can("ip_reputation") || can("hash_lookup")) && (
            <Panel title="Threat intel keys">
              <ul className="space-y-2 text-[13px]">
                {([["abuseipdb", "AbuseIPDB"], ["vt", "VirusTotal"]] as const).map(([k, label]) => {
                  const keys = intel.data?.[k] ?? [];
                  const ok = keys.filter((x) => x.state === "ok").length;
                  return (
                    <li key={k} className="flex items-center justify-between">
                      <StatusDot status={keys.length ? (ok ? "up" : "down") : "unknown"} label={label} />
                      <span className="text-xs text-muted">{keys.length ? `${ok}/${keys.length} keys usable` : "not configured"}</span>
                    </li>
                  );
                })}
              </ul>
            </Panel>
          )}
        </div>
      </div>
    </>
  );
}
