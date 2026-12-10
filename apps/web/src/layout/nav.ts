import {
  Activity, Bell, BookOpen, Database, FileSearch, Fingerprint, Gauge, KeyRound, LayoutDashboard,
  HeartPulse, ListFilter, Mail, MessageSquare, Plug, ScrollText, Server, ShieldCheck, Users, type LucideIcon,
} from "lucide-react";

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  toggle?: string;   // SOC visibility toggle
  admin?: boolean;
  keywords?: string;
  /** Opens outside the app (new tab); `to` is then built at runtime. */
  external?: boolean;
}

/** Uptime Kuma runs on its own port of the same host, behind the admin login. */
export const kumaUrl = (port?: number) => `${location.protocol}//${location.hostname}:${port ?? 3443}/`;
export interface NavSection { label?: string; items: NavItem[] }

export const NAV: NavSection[] = [
  { items: [{ to: "/", label: "Overview", icon: LayoutDashboard, toggle: "dashboard", keywords: "home dashboard" }] },
  {
    label: "Vulnerabilities",
    items: [
      { to: "/cves", label: "CVE database", icon: Database, toggle: "cve_database", keywords: "search vendor product" },
      { to: "/alerts", label: "Alerts", icon: Bell, toggle: "alerts", keywords: "cases close" },
      { to: "/rules", label: "Rules", icon: ListFilter, toggle: "rules_manager", keywords: "filters pql" },
      { to: "/articles", label: "Knowledge articles", icon: BookOpen, toggle: "knowledge", keywords: "ka report" },
    ],
  },
  {
    label: "Threat intel",
    items: [
      { to: "/ip", label: "IP reputation", icon: ShieldCheck, toggle: "ip_reputation", keywords: "abuseipdb abusef" },
      { to: "/hash", label: "Hash lookup", icon: Fingerprint, toggle: "hash_lookup", keywords: "virustotal vt abusevt" },
    ],
  },
  {
    label: "Admin",
    items: [
      { to: "/admin/operations", label: "Operations", icon: Gauge, admin: true, keywords: "init scan recompute upload mitre" },
      { to: "/admin/health", label: "Health", icon: Activity, toggle: "health", keywords: "reports status" },
      { to: "/admin/logs", label: "Worker logs", icon: ScrollText, toggle: "logs" },
      { to: "/admin/integrations", label: "Integrations", icon: Plug, toggle: "integrations", keywords: "webhook crm jira" },
      { to: "/admin/users", label: "Users & access", icon: Users, admin: true, keywords: "roles toggles permissions" },
      { to: "/admin/keys", label: "API keys", icon: KeyRound, admin: true, keywords: "abuseipdb virustotal" },
      { to: "/admin/audit", label: "Audit log", icon: FileSearch, admin: true },
      { to: "/admin/mail", label: "Mail settings", icon: Mail, toggle: "soc_mail_settings", keywords: "email smtp alerts summary recipients notifications" },
      { to: "/admin/system", label: "Tests", icon: Server, admin: true, keywords: "smtp postfix test chain mail" },
      { to: "kuma", label: "Monitoring", icon: HeartPulse, admin: true, external: true, keywords: "uptime kuma status monitors" },
    ],
  },
  { items: [{ to: "/feedback", label: "Feedback", icon: MessageSquare, keywords: "bug idea" }] },
];
