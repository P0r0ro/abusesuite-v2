import { Command } from "cmdk";
import * as D from "@radix-ui/react-dialog";
import { ArrowRight, Database, Fingerprint, Search, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/auth/auth";
import { extractHashes, extractIps } from "@/lib/iocs";
import { kumaUrl, NAV } from "./nav";

const CVE_RE = /^cve-\d{4}-\d{4,}$/i;

export function CommandPalette({ open, setOpen }: { open: boolean; setOpen: (o: boolean) => void }) {
  const nav = useNavigate();
  const { me, isAdmin, can } = useAuth();
  const [q, setQ] = useState("");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setOpen(!open); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, setOpen]);
  useEffect(() => { if (!open) setQ(""); }, [open]);

  const go = (to: string) => { setOpen(false); nav(to); };
  const term = q.trim();
  const quick = useMemo(() => {
    const out: { key: string; label: string; to: string; icon: typeof Database }[] = [];
    if (CVE_RE.test(term)) out.push({ key: "cve", label: `Open ${term.toUpperCase()}`, to: `/cves/${term.toUpperCase()}`, icon: Database });
    const ip = extractIps(term).public[0];
    if (ip && ip === term) out.push({ key: "ip", label: `Check IP ${ip}`, to: `/ip?q=${encodeURIComponent(ip)}`, icon: ShieldCheck });
    const h = extractHashes(term).hashes[0];
    if (h && h === term.toLowerCase()) out.push({ key: "hash", label: `Look up hash ${h.slice(0, 16)}…`, to: `/hash?q=${h}`, icon: Fingerprint });
    if (term.length >= 2 && !out.length) out.push({ key: "search", label: `Search CVEs for “${term}”`, to: `/cves?search=${encodeURIComponent(term)}`, icon: Search });
    return out;
  }, [term]);

  return (
    <D.Root open={open} onOpenChange={setOpen}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-50 bg-black/40" />
        <D.Content className="fixed top-[12vh] left-1/2 z-50 w-[calc(100vw-2rem)] max-w-xl -translate-x-1/2 overflow-hidden rounded-lg border border-line bg-panel shadow-2xl">
          <D.Title className="sr-only">Command palette</D.Title>
          <D.Description className="sr-only">Jump to a page, CVE, IP or hash</D.Description>
          <Command label="Command palette" shouldFilter loop>
            <div className="flex items-center gap-2 border-b border-line px-3">
              <Search className="size-4 text-faint" aria-hidden />
              <Command.Input
                value={q}
                onValueChange={setQ}
                placeholder="Go to page, or paste a CVE ID, IP or hash…"
                className="h-11 w-full bg-transparent text-[14px] outline-none placeholder:text-faint"
              />
            </div>
            <Command.List className="max-h-[50vh] overflow-y-auto p-1.5">
              <Command.Empty className="px-3 py-6 text-center text-[13px] text-muted">Nothing found.</Command.Empty>
              {quick.length > 0 && (
                <Command.Group heading="Quick action" className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-2xs [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-faint">
                  {quick.map((x) => (
                    <Item key={x.key} value={`${x.label} ${term}`} onSelect={() => go(x.to)}>
                      <x.icon className="size-4 text-muted" />{x.label}
                      <ArrowRight className="ml-auto size-3.5 text-faint" />
                    </Item>
                  ))}
                </Command.Group>
              )}
              {NAV.map((s, i) => {
                const items = s.items.filter((it) => (it.admin ? isAdmin : !it.toggle || can(it.toggle)));
                if (!items.length) return null;
                return (
                  <Command.Group key={i} heading={s.label ?? "General"} className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-2xs [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-faint">
                    {items.map((it) => (
                      <Item key={it.to} value={`${it.label} ${it.keywords ?? ""}`} onSelect={() => (it.external ? (window.open(kumaUrl(me?.kuma_port), "_blank", "noopener"), setOpen(false)) : go(it.to))}>
                        <it.icon className="size-4 text-muted" />{it.label}
                      </Item>
                    ))}
                  </Command.Group>
                );
              })}
            </Command.List>
          </Command>
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}

function Item({ children, value, onSelect }: { children: React.ReactNode; value: string; onSelect: () => void }) {
  return (
    <Command.Item
      value={value}
      onSelect={onSelect}
      className="flex h-9 cursor-pointer items-center gap-2.5 rounded-md px-2 text-[13px] data-[selected=true]:bg-hover"
    >
      {children}
    </Command.Item>
  );
}
