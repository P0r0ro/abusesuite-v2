import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import type { DeepHealth, IntelStatus, Overview } from "./types";

export const useOverview = () =>
  useQuery({ queryKey: ["overview"], queryFn: () => api.get<Overview>("/dashboard/overview"), refetchInterval: 60_000 });

/** Deep health returns 503 when degraded but still carries the JSON body. */
export const useDeepHealth = () =>
  useQuery({
    queryKey: ["health", "deep"],
    queryFn: async () => {
      const res = await fetch("/api/health/deep", { credentials: "same-origin" });
      return (await res.json()) as DeepHealth;
    },
    refetchInterval: 30_000,
  });

export const useIntelStatus = () =>
  useQuery({ queryKey: ["intel", "status"], queryFn: () => api.get<IntelStatus>("/intel/status"), staleTime: 30_000 });
