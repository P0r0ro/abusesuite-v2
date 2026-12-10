import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "./api";

export interface TaskStatus {
  task_id: string;
  status: "PENDING" | "STARTED" | "PROGRESS" | "SUCCESS" | "FAILURE" | "RETRY" | "REVOKED" | string;
  result: unknown;
}

/** Poll a Celery task until it finishes. The id is remembered per slot so a
 *  reload of the page keeps showing progress. */
export function useTask(slot: string) {
  const key = `abs.task.${slot}`;
  const [id, setId] = useState<string | null>(() => sessionStorage.getItem(key));
  useEffect(() => { if (id) sessionStorage.setItem(key, id); else sessionStorage.removeItem(key); }, [id, key]);
  const q = useQuery({
    queryKey: ["task", id],
    queryFn: () => api.get<TaskStatus>(`/dashboard/task-status/${id}`),
    enabled: !!id,
    refetchInterval: (query) => {
      const s = query.state.data?.status;
      return s === "SUCCESS" || s === "FAILURE" || s === "REVOKED" ? false : 2000;
    },
  });
  const status = q.data?.status;
  const done = status === "SUCCESS" || status === "FAILURE" || status === "REVOKED";
  return { id, setId, status, data: q.data, running: !!id && !done, done, failed: status === "FAILURE" };
}
