const dateFmt = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "2-digit" });
const dtFmt = new Intl.DateTimeFormat(undefined, {
  year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit",
});
const numFmt = new Intl.NumberFormat();

/** API timestamps are naive UTC ISO strings. */
export function parseUtc(s?: string | null): Date | null {
  if (!s) return null;
  const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(s) ? s : `${s}Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}
export const fmtDate = (s?: string | null) => { const d = parseUtc(s); return d ? dateFmt.format(d) : "—"; };
export const fmtDateTime = (s?: string | null) => { const d = parseUtc(s); return d ? dtFmt.format(d) : "—"; };
export const fmtNum = (n?: number | null) => (n === null || n === undefined ? "—" : numFmt.format(n));
export const fmtEpoch = (sec?: number | null) => (sec ? dateFmt.format(new Date(sec * 1000)) : "—");

export function fmtRelative(s?: string | null): string {
  const d = parseUtc(s);
  if (!d) return "—";
  const sec = Math.round((Date.now() - d.getTime()) / 1000);
  if (sec < 60) return "just now";
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  if (sec < 86400 * 30) return `${Math.floor(sec / 86400)}d ago`;
  return fmtDate(s);
}

export function fmtBytes(n?: number | null) {
  if (!n) return "—";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 && i ? 1 : 0)} ${u[i]}`;
}
