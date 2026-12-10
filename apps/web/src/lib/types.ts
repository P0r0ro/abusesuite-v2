export type Role = "ADMIN" | "SOC";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE" | "UNKNOWN" | string;

export interface Me {
  id: number;
  username: string;
  full_name?: string;
  role: Role;
  toggles: Record<string, boolean>;
  kuma_port?: number; // admins only
}

export interface AffectedEntry {
  vendor: string | null;
  product: string | null;
  vendor_label: string | null;
  product_label: string | null;
  rank: number;
  sources: string[];
}

export interface CvssScore {
  score?: number;
  version?: string;
  vector?: string;
  severity?: string;
}

export interface Cve {
  id: number;
  cve_id: string;
  vendor: string | null;
  product: string | null;
  vendor_display: string | null;
  product_display: string | null;
  extraction_method: string | null;
  extraction_rank: number | null;
  affected: AffectedEntry[];
  affected_count: number;
  description: string | null;
  severity: Severity | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  source: string;
  sources: string[];
  published_date: string | null;
  modified_date: string | null;
  kev_flag: boolean;
  kev_added: string | null;
  first_seen: string | null;
  last_seen: string | null;
  alert_sent: boolean;
  cpe_names: string[];
  references: (string | { url: string; tags?: string[] })[];
  cvss_scores: Record<string, CvssScore>;
  weaknesses: string[];
}

export interface Page {
  total: number;
  page: number;
  per_page: number;
}
export interface CvePage extends Page {
  cves: Cve[];
  pages: number;
}

export interface Alert {
  id: number;
  cve_id: string;
  sent_at: string | null;
  recipient: string | null;
  status: string;
  error_message: string | null;
  filter_rule_id: number | null;
  rule_name: string | null;
  is_new_cve: boolean;
  closed_by_name: string | null;
  closed_at: string | null;
  close_notes: string | null;
  cve: {
    vendor_display: string | null;
    product_display: string | null;
    severity: Severity | null;
    cvss_score: number | null;
    kev_flag: boolean;
  } | null;
}

export interface Rule {
  id: number;
  name: string;
  enabled: boolean;
  alert_on_modified: boolean;
  description: string;
  pql: string;
}

export interface Overview {
  total_cves: number;
  today_alerts: number;
  active_filters: number;
  kev_count: number;
  severity_distribution: Record<string, number>;
  source_distribution: Record<string, number>;
  recent_cves: Cve[];
  recent_alerts: Alert[];
}

export interface HealthComponent {
  status: "up" | "down" | "unknown";
  detail?: string;
  last_sync?: Record<string, string | null>;
}
export interface DeepHealth {
  status: "healthy" | "degraded";
  timestamp: string;
  components: Record<string, HealthComponent>;
}

export interface KeyStatus {
  id: string;
  masked: string;
  state: "ok" | "parked" | "invalid";
  remaining: number | null;
}
export interface IntelStatus {
  abuseipdb: KeyStatus[];
  vt: KeyStatus[];
}

export interface IpReport {
  ip: string;
  is_public: boolean | null;
  ip_version: number | null;
  is_whitelisted: boolean | null;
  abuse_score: number | null;
  country_code: string | null;
  country: string | null;
  usage_type: string | null;
  isp: string | null;
  domain: string | null;
  hostnames: string[];
  is_tor: boolean | null;
  total_reports: number | null;
  distinct_users: number | null;
  last_reported_at: string | null;
  top_categories: number[];
  /** Reporter-written comments (untrusted; render as text). */
  comments?: string[];
  cached?: boolean;
}

export interface HashReport {
  hash: string;
  found: boolean;
  verdict: "malicious" | "suspicious" | "clean" | "unknown";
  malicious?: number;
  suspicious?: number;
  engines?: number;
  score?: number;
  threat_label?: string | null;
  threat_categories?: string[];
  threat_names?: string[];
  top_detection?: string | null;
  detections?: { engine: string; result: string }[];
  file_type?: string | null;
  size?: number | null;
  names?: string[];
  md5?: string;
  sha1?: string;
  sha256?: string;
  first_seen?: number | null;
  last_analysis?: number | null;
  tags?: string[];
  signature?: string | null;
  cached?: boolean;
}

export interface User {
  id: number;
  username: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  created_at: string | null;
  last_login_at: string | null;
}
