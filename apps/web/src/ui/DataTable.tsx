import {
  flexRender, getCoreRowModel, getSortedRowModel, useReactTable,
  type ColumnDef, type OnChangeFn, type SortingState, type VisibilityState,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight } from "lucide-react";
import { useState, type ReactNode } from "react";
import { cn } from "@/lib/cn";
import { fmtNum } from "@/lib/format";
import { Button } from "./Button";
import { Skeleton } from "./Panel";

export type { ColumnDef, SortingState };

/**
 * Dense table. Sorting is client-side unless `sorting`/`onSortingChange` are
 * given (server-side). Columns declare `meta: { className, align }`.
 */
export function DataTable<T>({
  data, columns, loading, empty, onRowClick, rowKey, sorting, onSortingChange,
  columnVisibility, rowClassName, stickyHeader = true,
}: {
  data: T[];
  columns: ColumnDef<T, unknown>[];
  loading?: boolean;
  empty?: ReactNode;
  onRowClick?: (row: T) => void;
  rowKey: (row: T, i: number) => string;
  sorting?: SortingState;
  onSortingChange?: OnChangeFn<SortingState>;
  columnVisibility?: VisibilityState;
  rowClassName?: (row: T) => string | undefined;
  stickyHeader?: boolean;
}) {
  const [localSort, setLocalSort] = useState<SortingState>([]);
  const manual = !!onSortingChange;
  const table = useReactTable({
    data,
    columns,
    state: { sorting: sorting ?? localSort, columnVisibility },
    onSortingChange: onSortingChange ?? setLocalSort,
    manualSorting: manual,
    enableSortingRemoval: false,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: manual ? undefined : getSortedRowModel(),
    getRowId: (r, i) => rowKey(r, i),
  });
  const cols = table.getVisibleLeafColumns().length;

  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-[13px]">
        <thead className={cn(stickyHeader && "sticky top-0 z-10")}>
          {table.getHeaderGroups().map((hg) => (
            <tr key={hg.id} className="border-b border-line bg-subtle/60 backdrop-blur">
              {hg.headers.map((h) => {
                const meta = h.column.columnDef.meta as { className?: string; align?: "right" } | undefined;
                const sortable = h.column.getCanSort();
                const dir = h.column.getIsSorted();
                return (
                  <th
                    key={h.id}
                    scope="col"
                    aria-sort={dir === "asc" ? "ascending" : dir === "desc" ? "descending" : undefined}
                    className={cn("h-8 px-3 text-left text-xs font-medium whitespace-nowrap text-muted", meta?.align === "right" && "text-right", meta?.className)}
                  >
                    {h.isPlaceholder ? null : sortable ? (
                      <button
                        type="button"
                        onClick={h.column.getToggleSortingHandler()}
                        className={cn("inline-flex items-center gap-1 hover:text-fg", meta?.align === "right" && "flex-row-reverse")}
                      >
                        {flexRender(h.column.columnDef.header, h.getContext())}
                        {dir === "asc" ? <ArrowUp className="size-3" /> : dir === "desc" ? <ArrowDown className="size-3" /> : null}
                      </button>
                    ) : (
                      flexRender(h.column.columnDef.header, h.getContext())
                    )}
                  </th>
                );
              })}
            </tr>
          ))}
        </thead>
        <tbody>
          {loading && !data.length
            ? Array.from({ length: 8 }).map((_, i) => (
                <tr key={i} className="border-b border-line">
                  <td colSpan={cols} className="px-3 py-2.5"><Skeleton className="h-4 w-full" /></td>
                </tr>
              ))
            : table.getRowModel().rows.map((row) => (
                <tr
                  key={row.id}
                  onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                  onKeyDown={onRowClick ? (e) => { if (e.key === "Enter") onRowClick(row.original); } : undefined}
                  tabIndex={onRowClick ? 0 : undefined}
                  className={cn(
                    "border-b border-line last:border-b-0",
                    onRowClick && "cursor-pointer hover:bg-hover focus-visible:bg-hover focus-visible:outline-none",
                    loading && "opacity-60",
                    rowClassName?.(row.original),
                  )}
                >
                  {row.getVisibleCells().map((cell) => {
                    const meta = cell.column.columnDef.meta as { className?: string; align?: "right" } | undefined;
                    return (
                      <td key={cell.id} className={cn("h-9 px-3 py-1.5 align-middle", meta?.align === "right" && "text-right tabular", meta?.className)}>
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    );
                  })}
                </tr>
              ))}
          {!loading && !data.length && (
            <tr><td colSpan={cols}>{empty ?? <div className="py-12 text-center text-muted">No results</div>}</td></tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

export function Pagination({ page, perPage, total, onPage }: {
  page: number; perPage: number; total: number; onPage: (p: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / perPage));
  const from = total ? (page - 1) * perPage + 1 : 0;
  const to = Math.min(page * perPage, total);
  return (
    <div className="flex items-center justify-between gap-3 border-t border-line px-3 py-2 text-xs text-muted">
      <span className="tabular">{fmtNum(from)}–{fmtNum(to)} of {fmtNum(total)}</span>
      <div className="flex items-center gap-1">
        <Button size="sm" variant="ghost" disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page"><ChevronLeft /></Button>
        <span className="px-1 tabular">Page {page} / {fmtNum(pages)}</span>
        <Button size="sm" variant="ghost" disabled={page >= pages} onClick={() => onPage(page + 1)} aria-label="Next page"><ChevronRight /></Button>
      </div>
    </div>
  );
}
