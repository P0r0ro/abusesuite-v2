import { useState, type FormEvent } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { useAuth } from "@/auth/auth";
import { ApiError } from "@/lib/api";
import { Button } from "@/ui/Button";
import { Field, Input } from "@/ui/Field";

/** Only same-host, same-scheme targets (any port: Kuma lives on its own port). */
function safeReturn(url: string | null): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === location.protocol && u.hostname === location.hostname ? u.toString() : null;
  } catch {
    return null;
  }
}

export default function Login() {
  const { me, login } = useAuth();
  const [params] = useSearchParams();
  const nav = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const next = params.get("next");
  const external = safeReturn(params.get("return"));

  if (me && !busy) {
    if (external) { location.assign(external); return null; }
    return <Navigate to={next?.startsWith("/") && !next.startsWith("//") ? next : "/"} replace />;
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(username.trim(), password);
      if (external) location.assign(external);
      else nav(next?.startsWith("/") && !next.startsWith("//") ? next : "/", { replace: true });
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 429
          ? "Too many attempts. Wait a few minutes and try again."
          : err instanceof ApiError && err.status === 401
            ? "Incorrect username or password."
            : err instanceof Error ? err.message : "Sign-in failed.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-dvh items-center justify-center bg-bg px-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center gap-2.5">
          <img src="/favicon.svg" alt="" className="size-8 rounded dark:invert" />
          <div>
            <h1 className="text-[15px] font-semibold tracking-tight">AbuseSuite</h1>
            <p className="text-xs text-muted">Internal security operations</p>
          </div>
        </div>
        <form onSubmit={submit} className="space-y-4 rounded-lg border border-line bg-panel p-5" noValidate>
          <Field label="Username">
            {(id) => <Input id={id} autoComplete="username" autoFocus required value={username} onChange={(e) => setUsername(e.target.value)} />}
          </Field>
          <Field label="Password">
            {(id) => <Input id={id} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />}
          </Field>
          {error && <p role="alert" className="text-[13px] text-crit">{error}</p>}
          <Button type="submit" variant="primary" className="w-full justify-center" loading={busy} disabled={!username || !password}>
            Sign in
          </Button>
        </form>
        <p className="mt-4 text-center text-xs text-faint">Access is logged. Ask an administrator for an account.</p>
      </div>
    </div>
  );
}
