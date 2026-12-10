/**
 * Threat levels for scan results, shared by the on-screen counters, the
 * table badges and the Excel colouring so all three always agree.
 */
import type { CellStyle } from "./sheets";
import type { Tone } from "@/ui/Badge";

export type IpLevel = "high" | "medium" | "low" | "clean" | "failed" | "pending";

/** AbuseIPDB confidence score bands. */
export const IP_BANDS = { high: 75, medium: 25, low: 1 } as const;

export function ipLevel(status: string, score: number | null | undefined): IpLevel {
  if (status === "error") return "failed";
  if (status !== "done") return "pending";
  const s = score ?? 0;
  return s >= IP_BANDS.high ? "high" : s >= IP_BANDS.medium ? "medium" : s >= IP_BANDS.low ? "low" : "clean";
}

export const IP_LEVEL_META: Record<IpLevel, { label: string; hint: string; tone: Tone; xlsx: CellStyle; tint?: string }> = {
  high:    { label: "High risk", hint: "Abuse score 75–100", tone: "crit", xlsx: { fill: "FFC7CE", color: "9C0006", bold: true }, tint: "FFF1F2" },
  medium:  { label: "Medium",    hint: "Abuse score 25–74",  tone: "high", xlsx: { fill: "FFEB9C", color: "9C5700", bold: true }, tint: "FFFBEB" },
  low:     { label: "Low",       hint: "Abuse score 1–24",   tone: "low",  xlsx: { fill: "DDEBF7", color: "1F4E78", bold: true } },
  clean:   { label: "Clean",     hint: "Abuse score 0",      tone: "ok",   xlsx: { fill: "C6EFCE", color: "006100", bold: true } },
  failed:  { label: "Failed",    hint: "Lookup failed",      tone: "neutral", xlsx: { fill: "E4E4E7", color: "3F3F46", bold: true } },
  pending: { label: "Pending",   hint: "Not checked yet",    tone: "neutral", xlsx: { color: "71717A" } },
};

export type HashLevel = "malicious" | "suspicious" | "clean" | "unknown" | "failed" | "pending";

export function hashLevel(status: string, verdict: string | undefined): HashLevel {
  if (status === "error") return "failed";
  if (status !== "done") return "pending";
  return (verdict as HashLevel) ?? "unknown";
}

export const HASH_LEVEL_META: Record<HashLevel, { label: string; hint: string; tone: Tone; xlsx: CellStyle; tint?: string }> = {
  malicious:  { label: "Malicious",  hint: "Flagged malicious by engines", tone: "crit", xlsx: { fill: "FFC7CE", color: "9C0006", bold: true }, tint: "FFF1F2" },
  suspicious: { label: "Suspicious", hint: "Only suspicious detections",   tone: "high", xlsx: { fill: "FFEB9C", color: "9C5700", bold: true }, tint: "FFFBEB" },
  clean:      { label: "Clean",      hint: "No detections",                tone: "ok",   xlsx: { fill: "C6EFCE", color: "006100", bold: true } },
  unknown:    { label: "Not found",  hint: "Unknown to VirusTotal",        tone: "neutral", xlsx: { fill: "F4F4F5", color: "52525B", bold: true } },
  failed:     { label: "Failed",     hint: "Lookup failed",                tone: "neutral", xlsx: { fill: "E4E4E7", color: "3F3F46", bold: true } },
  pending:    { label: "Pending",    hint: "Not checked yet",              tone: "neutral", xlsx: { color: "71717A" } },
};
