import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, type ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { api, ApiError, setUnauthorizedHandler } from "@/lib/api";
import type { Me } from "@/lib/types";

interface AuthCtx {
  me: Me | null;
  loading: boolean;
  isAdmin: boolean;
  /** Page/feature visibility for SOC users; admins see everything. */
  can: (toggle: string) => boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const Ctx = createContext<AuthCtx | null>(null);
export const ME_KEY = ["auth", "me"];

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ME_KEY,
    queryFn: async () => {
      try {
        return await api.get<Me>("/auth/me");
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    staleTime: 60_000,
    retry: 1,
  });

  useEffect(() => {
    // Any 401 from a data call means the session ended (expiry, admin reset).
    setUnauthorizedHandler(() => qc.setQueryData(ME_KEY, null));
  }, [qc]);

  // Drop every cached query except the session itself. qc.clear() would also
  // remove the ME_KEY query that this provider observes, and the observer would
  // keep showing the stale (signed-out) value: login then appeared to do nothing.
  const resetData = useCallback((me: Me | null) => {
    qc.removeQueries({ predicate: (query) => query.queryKey[0] !== ME_KEY[0] });
    qc.setQueryData(ME_KEY, me);
  }, [qc]);

  const login = useCallback(async (username: string, password: string) => {
    await api.post("/auth/login", { username, password });
    resetData(await api.get<Me>("/auth/me"));
  }, [resetData]);

  const logout = useCallback(async () => {
    try { await api.post("/auth/logout"); } finally {
      resetData(null);
    }
  }, [resetData]);

  const value = useMemo<AuthCtx>(() => {
    const me = q.data ?? null;
    const isAdmin = me?.role === "ADMIN";
    return {
      me,
      loading: q.isLoading,
      isAdmin,
      can: (t) => isAdmin || (me?.toggles?.[t] ?? true),
      login,
      logout,
    };
  }, [q.data, q.isLoading, login, logout]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth() {
  const c = useContext(Ctx);
  if (!c) throw new Error("useAuth outside AuthProvider");
  return c;
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { me, loading } = useAuth();
  const loc = useLocation();
  if (loading) return null;
  if (!me) return <Navigate to={`/login?next=${encodeURIComponent(loc.pathname + loc.search)}`} replace />;
  return <>{children}</>;
}

export function RequireAdmin({ children }: { children: ReactNode }) {
  const { isAdmin } = useAuth();
  return isAdmin ? <>{children}</> : <Navigate to="/" replace />;
}

export function RequireToggle({ toggle, children }: { toggle: string; children: ReactNode }) {
  const { can } = useAuth();
  return can(toggle) ? <>{children}</> : <Navigate to="/" replace />;
}
