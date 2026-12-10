/**
 * Indicator extraction from free text (logs, e-mails, spreadsheets).
 * Handles defanged forms ("1.2.3[.]4", "1[.]2.3.4", "hxxp://"), dedupes in
 * input order and separates non-routable addresses so they are never sent
 * to AbuseIPDB.
 */

export function refang(text: string): string {
  return text
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, ".")
    .replace(/\[:\]/g, ":")
    .replace(/hxxp/gi, "http");
}

const V4 = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.]*\d)/g;
// Candidate IPv6 tokens; validated by parseV6.
const V6 = /(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?![0-9a-f:.])/gi;

export function parseV4(s: string): number | null {
  const p = s.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x) || (x.length > 1 && x[0] === "0")) return null;
    const v = Number(x);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

/** IPv6 to 8 hextets, or null if invalid. */
export function parseV6(s: string): number[] | null {
  let str = s.toLowerCase();
  let tail: number[] = [];
  const v4m = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(str);
  if (v4m) {
    const n = parseV4(v4m[1]);
    if (n === null) return null;
    tail = [(n >>> 16) & 0xffff, n & 0xffff];
    str = str.slice(0, -v4m[1].length) + (str.endsWith("::" + v4m[1]) ? "" : "0");
    if (str.endsWith(":0")) str = str.slice(0, -2);
    else if (str.endsWith(":")) str = str.endsWith("::") ? str : str.slice(0, -1);
  }
  const parts = str.split("::");
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const rest = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const want = 8 - tail.length;
  if (parts.length === 1 && head.length !== want) return null;
  if (parts.length === 2 && head.length + rest.length > want - 1) return null;
  const hx = (x: string) => (/^[0-9a-f]{1,4}$/.test(x) ? parseInt(x, 16) : NaN);
  const out = [...head.map(hx), ...Array(want - head.length - rest.length).fill(0), ...rest.map(hx), ...tail];
  return out.length === 8 && out.every((x) => Number.isFinite(x)) ? out : null;
}

const V4_SPECIAL: [string, number][] = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
const V4_NETS = V4_SPECIAL.map(([a, bits]) => {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return [(parseV4(a)! & mask) >>> 0, mask] as const;
});

export function isSpecialV4(n: number): boolean {
  return V4_NETS.some(([net, mask]) => ((n & mask) >>> 0) === net);
}

export function isSpecialV6(h: number[]): boolean {
  if (h.every((x) => x === 0)) return true; // ::
  if (h.slice(0, 7).every((x) => x === 0) && h[7] === 1) return true; // ::1
  if ((h[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
  if ((h[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((h[0] & 0xff00) === 0xff00) return true; // multicast
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true; // documentation
  if (h[0] === 0x0064 && h[1] === 0xff9b) return true; // NAT64
  if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) {
    return isSpecialV4(((h[6] << 16) | h[7]) >>> 0); // IPv4-mapped
  }
  return false;
}

export interface IpExtraction {
  public: string[];
  skipped: string[]; // private, reserved, documentation…
  duplicates: number;
  /** IPv4 CIDR ranges expanded into single addresses. */
  ranges: number;
  /** Ranges wider than MAX_CIDR_HOSTS addresses, not expanded. */
  tooLarge: string[];
}

/** Largest IPv4 range expanded (a /20). Wider ones would burn the daily quota. */
export const MAX_CIDR_HOSTS = 4096;
const V4_CIDR = /(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})(?![\d.])/g;

const v4ToStr = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");

export function extractIps(text: string): IpExtraction {
  let clean = refang(text);
  const seen = new Set<string>();
  const out: IpExtraction = { public: [], skipped: [], duplicates: 0, ranges: 0, tooLarge: [] };
  const push = (ip: string, special: boolean) => {
    if (seen.has(ip)) { out.duplicates++; return; }
    seen.add(ip);
    (special ? out.skipped : out.public).push(ip);
  };
  // IPv4 CIDR: expand, then blank the range out so the base is not read twice.
  clean = clean.replace(V4_CIDR, (whole, base: string, bitsStr: string) => {
    const n = parseV4(base);
    const bits = Number(bitsStr);
    if (n === null || bits > 32) return whole;
    const size = 2 ** (32 - bits);
    if (size > MAX_CIDR_HOSTS) { out.tooLarge.push(whole); return " "; }
    const start = bits === 0 ? 0 : (n & ((0xffffffff << (32 - bits)) >>> 0)) >>> 0;
    out.ranges++;
    for (let i = 0; i < size; i++) {
      const a = (start + i) >>> 0;
      push(v4ToStr(a), isSpecialV4(a));
    }
    return " ";
  });
  for (const m of clean.matchAll(V4)) {
    const n = parseV4(m[0]);
    if (n !== null) push(m[0], isSpecialV4(n));
  }
  for (const m of clean.matchAll(V6)) {
    const h = parseV6(m[0]);
    if (h && m[0].includes(":")) push(m[0].toLowerCase(), isSpecialV6(h));
  }
  return out;
}

export type HashKind = "md5" | "sha1" | "sha256";
const HASH = /(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])/gi;

export function hashKind(h: string): HashKind | null {
  return h.length === 32 ? "md5" : h.length === 40 ? "sha1" : h.length === 64 ? "sha256" : null;
}

export interface HashExtraction {
  hashes: string[];
  duplicates: number;
  /** File names seen next to each hash on the same line (EDR exports, sheets). */
  names: Map<string, string[]>;
}

// A token that looks like a file name or path: has an extension, no URL scheme.
const FILE_TOKEN = /^[^:/\\]*(?:[/\\][^/\\]*)*\.[A-Za-z0-9]{1,10}$|^[A-Za-z]:\\/;
const basename = (t: string) => t.split(/[/\\]/).pop() || t;

export function extractHashes(text: string): HashExtraction {
  const seen = new Set<string>();
  const names = new Map<string, string[]>();
  let duplicates = 0;
  for (const line of text.split(/\r?\n/)) {
    const lineHashes = [...line.matchAll(HASH)].map((m) => m[0].toLowerCase()).filter((h) => !/^0+$/.test(h)); // zeros: empty-file placeholders
    if (!lineHashes.length) continue;
    const files = line
      .replace(HASH, " ")
      .split(/[\s,;|"'[\]]+/)
      .filter((t) => t && !/^\d+(\.\d+)*$/.test(t) && !t.includes("://") && FILE_TOKEN.test(t))
      .map(basename)
      .filter(Boolean);
    lineHashes.forEach((h, i) => {
      if (seen.has(h)) duplicates++;
      else seen.add(h);
      // N-th hash pairs with the N-th file name; a single name covers the whole line.
      const name = files.length === lineHashes.length ? files[i] : files.length === 1 ? files[0] : undefined;
      if (name) {
        const list = names.get(h) ?? [];
        if (!list.includes(name)) list.push(name);
        names.set(h, list);
      }
    });
  }
  return { hashes: [...seen], duplicates, names };
}
