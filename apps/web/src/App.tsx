import { lazy, Suspense, type ReactNode } from "react";
import { Route, Routes } from "react-router-dom";
import { RequireAdmin, RequireAuth, RequireToggle } from "@/auth/auth";
import { Shell } from "@/layout/Shell";
import Login from "@/pages/Login";
import { EmptyState, Skeleton } from "@/ui/Panel";

const Overview = lazy(() => import("@/pages/Overview"));
const CveList = lazy(() => import("@/pages/cve/CveList"));
const CveDetail = lazy(() => import("@/pages/cve/CveDetail"));
const Alerts = lazy(() => import("@/pages/cve/Alerts"));
const Rules = lazy(() => import("@/pages/cve/Rules"));
const Articles = lazy(() => import("@/pages/cve/Articles"));
const Ip = lazy(() => import("@/pages/intel/IpReputation"));
const Hash = lazy(() => import("@/pages/intel/HashLookup"));
const Operations = lazy(() => import("@/pages/admin/Operations"));
const Health = lazy(() => import("@/pages/admin/Health"));
const Logs = lazy(() => import("@/pages/admin/Logs"));
const Integrations = lazy(() => import("@/pages/admin/Integrations"));
const Users = lazy(() => import("@/pages/admin/Users"));
const Keys = lazy(() => import("@/pages/admin/Keys"));
const Audit = lazy(() => import("@/pages/admin/Audit"));
const System = lazy(() => import("@/pages/admin/System"));
const MailSettings = lazy(() => import("@/pages/admin/MailSettings"));
const Feedback = lazy(() => import("@/pages/Feedback"));

const page = (el: ReactNode, toggle?: string) => (
  <Suspense fallback={<div className="space-y-3"><Skeleton className="h-7 w-48" /><Skeleton className="h-64" /></div>}>
    {toggle ? <RequireToggle toggle={toggle}>{el}</RequireToggle> : el}
  </Suspense>
);
const admin = (el: ReactNode) => page(<RequireAdmin>{el}</RequireAdmin>);

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<RequireAuth><Shell /></RequireAuth>}>
        <Route index element={page(<Overview />, "dashboard")} />
        <Route path="cves" element={page(<CveList />, "cve_database")} />
        <Route path="cves/:id" element={page(<CveDetail />, "cve_database")} />
        <Route path="alerts" element={page(<Alerts />, "alerts")} />
        <Route path="rules" element={page(<Rules />, "rules_manager")} />
        <Route path="articles" element={page(<Articles />, "knowledge")} />
        <Route path="ip" element={page(<Ip />, "ip_reputation")} />
        <Route path="hash" element={page(<Hash />, "hash_lookup")} />
        <Route path="admin/operations" element={admin(<Operations />)} />
        <Route path="admin/health" element={page(<Health />, "health")} />
        <Route path="admin/logs" element={page(<Logs />, "logs")} />
        <Route path="admin/integrations" element={page(<Integrations />, "integrations")} />
        <Route path="admin/users" element={admin(<Users />)} />
        <Route path="admin/keys" element={admin(<Keys />)} />
        <Route path="admin/audit" element={admin(<Audit />)} />
        <Route path="admin/system" element={admin(<System />)} />
        <Route path="admin/mail" element={page(<MailSettings />, "soc_mail_settings")} />
        <Route path="feedback" element={page(<Feedback />)} />
        <Route path="*" element={<EmptyState title="Page not found">The link may be out of date.</EmptyState>} />
      </Route>
    </Routes>
  );
}
