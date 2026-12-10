import * as S from "@radix-ui/react-switch";
import * as T from "@radix-ui/react-tabs";
import * as Tip from "@radix-ui/react-tooltip";
import * as M from "@radix-ui/react-dropdown-menu";
import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

export function Switch({ checked, onCheckedChange, label, disabled, id }: {
  checked: boolean; onCheckedChange: (v: boolean) => void; label?: string; disabled?: boolean; id?: string;
}) {
  return (
    <S.Root
      id={id}
      checked={checked}
      onCheckedChange={onCheckedChange}
      disabled={disabled}
      aria-label={label}
      className="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-line bg-subtle transition-colors data-[state=checked]:border-accent data-[state=checked]:bg-accent disabled:opacity-50"
    >
      <S.Thumb className="block size-3.5 translate-x-0.5 rounded-full bg-panel shadow transition-transform data-[state=checked]:translate-x-[18px] data-[state=checked]:bg-accent-fg" />
    </S.Root>
  );
}

export function Tabs({ value, onValueChange, items, children, className }: {
  value: string;
  onValueChange: (v: string) => void;
  items: { value: string; label: ReactNode; count?: number }[];
  children?: ReactNode;
  className?: string;
}) {
  return (
    <T.Root value={value} onValueChange={onValueChange} className={className}>
      <T.List className="mb-4 flex gap-1 border-b border-line" aria-label="Sections">
        {items.map((i) => (
          <T.Trigger
            key={i.value}
            value={i.value}
            className="-mb-px inline-flex h-9 items-center gap-2 border-b-2 border-transparent px-3 text-[13px] font-medium text-muted transition-colors hover:text-fg data-[state=active]:border-fg data-[state=active]:text-fg"
          >
            {i.label}
            {i.count !== undefined && <span className="rounded bg-subtle px-1.5 text-2xs tabular text-muted">{i.count}</span>}
          </T.Trigger>
        ))}
      </T.List>
      {children}
    </T.Root>
  );
}
export const TabPanel = T.Content;

export function Tooltip({ content, children, side = "top" }: { content: ReactNode; children: ReactNode; side?: "top" | "right" | "bottom" | "left" }) {
  return (
    <Tip.Root delayDuration={300}>
      <Tip.Trigger asChild>{children}</Tip.Trigger>
      <Tip.Portal>
        <Tip.Content side={side} sideOffset={6} className="z-[60] max-w-xs rounded-md border border-line bg-panel px-2 py-1 text-xs shadow-md">
          {content}
        </Tip.Content>
      </Tip.Portal>
    </Tip.Root>
  );
}
export const TooltipProvider = Tip.Provider;

export function Menu({ trigger, items, align = "end" }: {
  trigger: ReactNode;
  items: ({ label: ReactNode; onSelect: () => void; danger?: boolean; icon?: ReactNode } | "sep")[];
  align?: "start" | "end";
}) {
  return (
    <M.Root>
      <M.Trigger asChild>{trigger}</M.Trigger>
      <M.Portal>
        <M.Content align={align} sideOffset={4} className="z-[60] min-w-44 rounded-md border border-line bg-panel p-1 shadow-lg">
          {items.map((it, i) =>
            it === "sep" ? (
              <M.Separator key={i} className="my-1 h-px bg-line" />
            ) : (
              <M.Item
                key={i}
                onSelect={it.onSelect}
                className={cn(
                  "flex cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-[13px] outline-none data-[highlighted]:bg-hover [&_svg]:size-4 [&_svg]:text-muted",
                  it.danger && "text-crit [&_svg]:text-crit",
                )}
              >
                {it.icon}
                {it.label}
              </M.Item>
            ),
          )}
        </M.Content>
      </M.Portal>
    </M.Root>
  );
}

/** Segmented control for small option sets (filters). */
export function Segmented<T extends string>({ value, onChange, options, label }: {
  value: T; onChange: (v: T) => void; options: { value: T; label: ReactNode }[]; label: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex h-8 items-center rounded-md border border-line bg-panel p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={cn(
            "h-full rounded px-2.5 text-xs font-medium transition-colors",
            value === o.value ? "bg-subtle text-fg shadow-[inset_0_0_0_1px_var(--line)]" : "text-muted hover:text-fg",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}
