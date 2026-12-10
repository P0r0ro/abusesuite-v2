/** One-line, paste-ready summaries for CRM notes and exports. */
import { categoryNames } from "./abuseCategories";
import type { HashReport, IpReport } from "./types";

export function ipSummary(r?: IpReport): string {
  if (!r) return "";
  const parts: string[] = [];
  const cats = categoryNames(r.top_categories);
  if (cats.length) parts.push(cats.join(", "));
  if (r.is_tor) parts.push("Tor exit node");
  if (r.comments?.length) parts.push(`comments: ${r.comments.map((c) => `"${c}"`).join(" | ")}`);
  if (!parts.length) {
    if (r.abuse_score) parts.push(`abuse score ${r.abuse_score}%`);
    if (r.total_reports) parts.push(`${r.total_reports} reports`);
  }
  if (!parts.length) return "No abuse reported";
  return `Reported for ${parts.join("; ")}`;
}

export function hashSummary(r?: HashReport): string {
  if (!r) return "";
  if (!r.found) return "Not known to VirusTotal";
  const parts: string[] = [`${r.malicious ?? 0}/${r.engines ?? 0} engines malicious${r.suspicious ? `, ${r.suspicious} suspicious` : ""}`];
  if (r.threat_label) parts.push(`label ${r.threat_label}`);
  if (r.threat_categories?.length) parts.push(`categories ${r.threat_categories.join(", ")}`);
  if (r.detections?.length) parts.push(`detections ${r.detections.slice(0, 5).map((d) => `${d.engine}: ${d.result}`).join(" | ")}`);
  if (r.file_type) parts.push(r.file_type);
  if (r.signature) parts.push(`signed by ${r.signature}`);
  return parts.join("; ");
}
