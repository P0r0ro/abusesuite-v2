import { ExternalLink, LogOut, Menu as MenuIcon, Monitor, Moon, PanelLeftClose, PanelLeftOpen, Search, Sun, X } from "lucide-react";
import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "@/auth/auth";
import { cn } from "@/lib/cn";
import { Button } from "@/ui/Button";
import { Menu, Tooltip } from "@/ui/Controls";
import { Kbd } from "@/ui/Panel";
import { CommandPalette } from "./CommandPalette";
import { kumaUrl, NAV } from "./nav";
import { useTheme } from "./theme";

export function Shell() {
  const { me, isAdmin, can, logout } = useAuth();
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem("abs.nav") === "collapsed");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [theme, setTheme] = useTheme();
  const loc = useLocation();

  useEffect(() => setMobileOpen(false), [loc.pathname]);
  useEffect(() => localStorage.setItem("abs.nav", collapsed ? "collapsed" : "open"), [collapsed]);

  const sections = NAV.map((s) => ({
    ...s,
    items: s.items.filter((it) => (it.admin ? isAdmin : !it.toggle || can(it.toggle))),
  })).filter((s) => s.items.length);

  const nav = (compact: boolean) => (
    <nav aria-label="Main" className="flex-1 space-y-4 overflow-y-auto px-2 py-3">
      {sections.map((s, i) => (
        <div key={i}>
          {s.label && !compact && <div className="mb-1 px-2 text-2xs font-medium tracking-wide text-faint uppercase">{s.label}</div>}
          {s.label && compact && i > 0 && <div className="mx-2 mb-2 h-px bg-line" />}
          <ul className="space-y-0.5">
            {s.items.map((it) => {
              const cls = cn("flex h-8 items-center gap-2.5 rounded-md px-2 text-[13px] text-muted transition-colors hover:bg-hover hover:text-fg", compact && "justify-center px-0");
              const link = it.external ? (
                <a href={kumaUrl(me?.kuma_port)} target="_blank" rel="noreferrer" className={cls}>
                  <it.icon className="size-4 shrink-0" aria-hidden />
                  {compact ? <span className="sr-only">{it.label}</span> : <><span className="truncate">{it.label}</span><ExternalLink className="ml-auto size-3 text-faint" aria-hidden /></>}
                </a>
              ) : (
                <NavLink
                  to={it.to}
                  end={it.to === "/"}
                  className={({ isActive }) => cn(
                    "flex h-8 items-center gap-2.5 rounded-md px-2 text-[13px] transition-colors",
                    isActive ? "bg-hover font-medium text-fg" : "text-muted hover:bg-hover hover:text-fg",
                    compact && "justify-center px-0",
                  )}
                >
                  <it.icon className="size-4 shrink-0" aria-hidden />
                  {compact ? <span className="sr-only">{it.label}</span> : <span className="truncate">{it.label}</span>}
                </NavLink>
              );
              return <li key={it.to}>{compact ? <Tooltip content={it.label} side="right">{link}</Tooltip> : link}</li>;
            })}
          </ul>
        </div>
      ))}
    </nav>
  );

  const brand = (compact: boolean) => (
    <div className={cn("flex h-12 shrink-0 items-center gap-2 border-b border-line px-3", compact && "justify-center px-0")}>
      <img src="/favicon.svg" alt="" className="size-6 rounded dark:invert" />
      {!compact && <span className="font-semibold tracking-tight">AbuseSuite</span>}
    </div>
  );

  const ThemeIcon = theme === "dark" ? Moon : theme === "light" ? Sun : Monitor;

  return (
    <div className="flex h-dvh overflow-hidden">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[70] focus:rounded focus:bg-panel focus:px-3 focus:py-2">Skip to content</a>

      {/* Desktop sidebar */}
      <aside className={cn("hidden shrink-0 flex-col border-r border-line bg-panel transition-[width] md:flex", collapsed ? "w-14" : "w-56")}>
        {brand(collapsed)}
        {nav(collapsed)}
        <div className={cn("border-t border-line p-2", collapsed && "flex justify-center")}>
          <Button variant="ghost" size={collapsed ? "icon" : "sm"} onClick={() => setCollapsed(!collapsed)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"} className={cn(!collapsed && "w-full justify-start")}>
            {collapsed ? <PanelLeftOpen /> : <><PanelLeftClose /> Collapse</>}
          </Button>
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 md:hidden">
          <div className="absolute inset-0 bg-black/40" onClick={() => setMobileOpen(false)} aria-hidden />
          <aside className="absolute inset-y-0 left-0 flex w-64 flex-col border-r border-line bg-panel">
            <div className="flex items-center justify-between pr-2">
              {brand(false)}
              <Button variant="ghost" size="icon" onClick={() => setMobileOpen(false)} aria-label="Close menu"><X /></Button>
            </div>
            {nav(false)}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-12 shrink-0 items-center gap-2 border-b border-line bg-panel px-3 md:px-5">
          <Button variant="ghost" size="icon" className="md:hidden" onClick={() => setMobileOpen(true)} aria-label="Open menu"><MenuIcon /></Button>
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            className="flex h-8 w-full max-w-md items-center gap-2 rounded-md border border-line bg-bg px-2.5 text-[13px] text-faint transition-colors hover:border-line-strong"
          >
            <Search className="size-4" aria-hidden />
            <span className="truncate">Search CVE, IP, hash or page…</span>
            <span className="ml-auto hidden gap-0.5 sm:flex"><Kbd>Ctrl</Kbd><Kbd>K</Kbd></span>
          </button>
          <div className="ml-auto flex items-center gap-1">
            <Tooltip content={`Theme: ${theme}`}>
              <Button variant="ghost" size="icon" aria-label="Change theme"
                onClick={() => setTheme(theme === "system" ? "light" : theme === "light" ? "dark" : "system")}>
                <ThemeIcon />
              </Button>
            </Tooltip>
            <Menu
              trigger={
                <button type="button" className="flex h-8 items-center gap-2 rounded-md px-2 text-[13px] hover:bg-hover" aria-label="Account menu">
                  <span className="flex size-6 items-center justify-center rounded-full bg-subtle text-2xs font-semibold uppercase">
                    {(me?.full_name || me?.username || "?").slice(0, 2)}
                  </span>
                  <span className="hidden text-left leading-tight sm:block">
                    <span className="block max-w-36 truncate font-medium">{me?.full_name || me?.username}</span>
                    <span className="block text-2xs text-faint">{me?.role === "ADMIN" ? "Administrator" : "SOC analyst"}</span>
                  </span>
                </button>
              }
              items={[{ label: "Sign out", icon: <LogOut />, onSelect: () => void logout() }]}
            />
          </div>
        </header>
        <main id="main" className="flex-1 overflow-y-auto">
          <div className="mx-auto max-w-[1440px] px-4 py-5 md:px-6">
            <Outlet />
          </div>
        </main>
      </div>
      <CommandPalette open={paletteOpen} setOpen={setPaletteOpen} />
    </div>
  );
}
