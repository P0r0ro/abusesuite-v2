import * as P from "@radix-ui/react-popover";
import type { Cve } from "@/lib/types";

/** "+N" chip listing the other affected vendor/products of a CVE. */
export function AffectedChip({ cve }: { cve: Cve }) {
  const others = (cve.affected ?? []).slice(1);
  if (!others.length) return null;
  return (
    <P.Root>
      <P.Trigger asChild>
        <button
          type="button"
          onClick={(e) => e.stopPropagation()}
          onKeyDown={(e) => e.stopPropagation()}
          className="shrink-0 rounded border border-line bg-subtle px-1.5 text-2xs font-medium text-muted tabular hover:text-fg"
          aria-label={`${others.length} more affected products`}
        >
          +{others.length}
        </button>
      </P.Trigger>
      <P.Portal>
        <P.Content
          align="start"
          sideOffset={4}
          onClick={(e) => e.stopPropagation()}
          className="z-[60] max-h-72 w-72 overflow-y-auto rounded-md border border-line bg-panel p-1 text-[13px] shadow-lg"
        >
          <div className="px-2 py-1 text-2xs font-medium text-faint uppercase">Also affected</div>
          <ul>
            {others.map((a, i) => (
              <li key={i} className="flex items-baseline justify-between gap-2 rounded px-2 py-1 hover:bg-hover">
                <span className="truncate">
                  <span className="font-medium">{a.vendor_label ?? a.vendor ?? "?"}</span>
                  {(a.product_label ?? a.product) && <span className="text-muted"> · {a.product_label ?? a.product}</span>}
                </span>
                <span className="shrink-0 text-2xs text-faint">{a.sources.join(", ")}</span>
              </li>
            ))}
          </ul>
        </P.Content>
      </P.Portal>
    </P.Root>
  );
}
