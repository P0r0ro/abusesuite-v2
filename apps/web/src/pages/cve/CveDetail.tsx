import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ExternalLink, FileText } from "lucide-react";
import { useAuth } from "@/auth/auth";
import type { ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError } from "@/lib/api";
import { fmtDate, fmtDateTime } from "@/lib/format";
import type { Cve } from "@/lib/types";
import { Badge, Cvss, KevBadge, SeverityBadge } from "@/ui/Badge";
import { EmptyState, ErrorNote, Mono, Panel, Skeleton } from "@/ui/Panel";

const METHOD_LABEL: Record<string, string> = {
  nvd_cpe: "NVD CPE (vulnerable configuration)", cna: "CNA record", cna_cpe: "CNA CPE", adp: "CISA ADP enrichment",
  kev: "CISA KEV catalog", heuristic_known: "Known-vendor heuristic", redhat: "Red Hat component", legacy: "Legacy value",
  description: "Description heuristic", llm: "LLM extraction", reference: "Reference URL", cna_domain: "CNA domain",
};

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[9rem_1fr] gap-3 py-1.5">
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

export default function CveDetail() {
  const { id = "" } = useParams();
  const q = useQuery({ queryKey: ["cve", id], queryFn: () => api.get<Cve>(`/cves/${encodeURIComponent(id)}`) });
  const c = q.data;
  const { can } = useAuth();

  if (q.error instanceof ApiError && q.error.status === 404) {
    return (
      <EmptyState title={`${id} is not in the database`} action={<Link className="text-[13px] underline" to="/cves">Back to CVEs</Link>}>
        It may not be published yet, or not ingested by a source we follow.
        {" "}<a className="underline" href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noreferrer">Check NVD</a>.
      </EmptyState>
    );
  }

  return (
    <div className="space-y-4">
      <Link to="/cves" className="inline-flex items-center gap-1 text-xs text-muted hover:text-fg"><ArrowLeft className="size-3.5" /> CVE database</Link>
      <ErrorNote error={q.error} />

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-mono text-xl font-semibold tracking-tight">{id}</h1>
            {c && <SeverityBadge severity={c.severity} />}
            {c?.kev_flag && <KevBadge />}
          </div>
          {c ? (
            <p className="mt-1 text-[15px]">
              <span className="font-medium">{c.vendor_display ?? "Unknown vendor"}</span>
              {c.product_display && <span className="text-muted"> · {c.product_display}</span>}
            </p>
          ) : <Skeleton className="mt-2 h-5 w-64" />}
        </div>
        <div className="flex gap-2 text-[13px]">
          {can("knowledge") && (
            <Link to={`/articles?cves=${encodeURIComponent(id)}`} className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-panel px-3 hover:bg-hover">
              <FileText className="size-3.5 text-faint" /> Write article
            </Link>
          )}
          {[["NVD", `https://nvd.nist.gov/vuln/detail/${id}`], ["CVE.org", `https://www.cve.org/CVERecord?id=${id}`]].map(([l, u]) => (
            <a key={l} href={u} target="_blank" rel="noreferrer" className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-panel px-3 hover:bg-hover">
              {l} <ExternalLink className="size-3.5 text-faint" />
            </a>
          ))}
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Panel title="Description">
            {c ? <p className="leading-6 whitespace-pre-line">{c.description || "No description provided."}</p> : <Skeleton className="h-20" />}
          </Panel>

          <Panel title="Affected products" description={c ? `${c.affected.length || 0} identified, best evidence first` : undefined} bodyClassName="p-0">
            {c && c.affected.length ? (
              <table className="w-full text-[13px]">
                <thead>
                  <tr className="border-b border-line text-left text-xs text-muted">
                    <th className="px-4 py-2 font-medium">Vendor</th>
                    <th className="px-4 py-2 font-medium">Product</th>
                    <th className="px-4 py-2 font-medium">Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {c.affected.map((a, i) => (
                    <tr key={i} className="border-b border-line last:border-0">
                      <td className="px-4 py-2 font-medium">{a.vendor_label ?? a.vendor ?? "—"}{i === 0 && <Badge className="ml-2">primary</Badge>}</td>
                      <td className="px-4 py-2">{a.product_label ?? a.product ?? "—"}</td>
                      <td className="px-4 py-2 text-xs text-muted">{a.sources.join(", ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="px-4 py-6 text-[13px] text-muted">{c ? "No affected products could be determined yet." : "…"}</p>
            )}
          </Panel>

          {c && c.references.length > 0 && (
            <Panel title="References" bodyClassName="p-0">
              <ul className="divide-y divide-line">
                {c.references.slice(0, 40).map((r, i) => {
                  const url = typeof r === "string" ? r : r.url;
                  const tags = typeof r === "string" ? [] : r.tags ?? [];
                  return (
                    <li key={i} className="flex items-center gap-2 px-4 py-2 text-[13px]">
                      <a href={url} target="_blank" rel="noreferrer noopener" className="min-w-0 flex-1 truncate text-fg underline-offset-2 hover:underline">{url}</a>
                      {tags.slice(0, 3).map((t) => <Badge key={t}>{t}</Badge>)}
                    </li>
                  );
                })}
              </ul>
            </Panel>
          )}
        </div>

        <div className="space-y-4">
          <Panel title="Scoring">
            {c ? (
              <dl className="text-[13px]">
                <Row label="CVSS"><Cvss score={c.cvss_score} /></Row>
                {c.cvss_vector && <Row label="Vector"><Mono className="break-all text-xs">{c.cvss_vector}</Mono></Row>}
                {Object.entries(c.cvss_scores ?? {}).map(([prov, sc]) => (
                  <Row key={prov} label={prov}>
                    <span className="tabular">{sc.score ?? "—"}</span>
                    {sc.version && <span className="ml-1.5 text-xs text-faint">v{sc.version}</span>}
                  </Row>
                ))}
                {c.weaknesses.length > 0 && <Row label="Weakness">{c.weaknesses.join(", ")}</Row>}
              </dl>
            ) : <Skeleton className="h-24" />}
          </Panel>

          <Panel title="Timeline">
            {c ? (
              <dl className="text-[13px]">
                <Row label="Published">{fmtDate(c.published_date)}</Row>
                <Row label="Modified">{fmtDate(c.modified_date)}</Row>
                {c.kev_added && <Row label="Added to KEV">{fmtDate(c.kev_added)}</Row>}
                <Row label="First seen here">{fmtDateTime(c.first_seen)}</Row>
                <Row label="Alert sent">{c.alert_sent ? "Yes" : "No"}</Row>
              </dl>
            ) : <Skeleton className="h-24" />}
          </Panel>

          <Panel title="Provenance">
            {c ? (
              <dl className="text-[13px]">
                <Row label="Sources">{c.sources.join(", ") || c.source}</Row>
                <Row label="Identified via">{METHOD_LABEL[c.extraction_method ?? ""] ?? c.extraction_method ?? "—"}</Row>
                {c.cpe_names.length > 0 && (
                  <Row label="CPEs">
                    <ul className="space-y-0.5">
                      {c.cpe_names.slice(0, 8).map((cpe) => <li key={cpe}><Mono className="block truncate text-xs" >{cpe}</Mono></li>)}
                      {c.cpe_names.length > 8 && <li className="text-xs text-faint">+{c.cpe_names.length - 8} more</li>}
                    </ul>
                  </Row>
                )}
              </dl>
            ) : <Skeleton className="h-20" />}
          </Panel>
        </div>
      </div>
    </div>
  );
}
