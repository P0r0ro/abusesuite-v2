import { Workbook } from "exceljs";
import { describe, expect, it, vi } from "vitest";

const saved: Blob[] = [];
vi.mock("./api", () => ({ saveBlob: (b: Blob) => saved.push(b) }));

import { writeXlsx } from "./sheets";

describe("writeXlsx", () => {
  it("colours cells, tints rows, links URLs and adds a summary sheet", async () => {
    const rows = [{ ip: "8.8.8.8", score: 90 }, { ip: "1.1.1.1", score: 0 }];
    await writeXlsx("t.xlsx", "IPs", [
      { header: "IP", value: (r) => r.ip, link: (r) => `https://www.abuseipdb.com/check/${r.ip}` },
      { header: "Score", value: (r) => r.score, style: (r) => (r.score > 50 ? { fill: "FFC7CE", color: "9C0006", bold: true } : undefined) },
    ], rows, {
      rowStyle: (r) => (r.score > 50 ? { fill: "FFF1F2" } : undefined),
      summary: { title: "Test", rows: [{ label: "High", value: 1, style: { fill: "FFC7CE" } }] },
    });
    const wb = new Workbook();
    const buf = await new Promise<ArrayBuffer>((res) => { const fr = new FileReader(); fr.onload = () => res(fr.result as ArrayBuffer); fr.readAsArrayBuffer(saved[0]); });
    await wb.xlsx.load(buf);
    expect(wb.worksheets.map((w) => w.name)).toEqual(["IPs", "Summary"]);
    expect(String(wb.getWorksheet("Summary")!.getRow(2).getCell(1).value)).toMatch(/^Exported /);
    const ws = wb.getWorksheet("IPs")!;
    expect(ws.getRow(1).getCell(1).value).toBe("IP");
    const score = ws.getRow(2).getCell(2);
    expect((score.fill as { fgColor: { argb: string } }).fgColor.argb).toBe("FFFFC7CE");
    expect(score.font?.bold).toBe(true);
    expect((ws.getRow(2).getCell(1).value as { hyperlink: string }).hyperlink).toContain("8.8.8.8");
    expect((ws.getRow(3).getCell(2).fill as { fgColor?: unknown } | undefined)?.fgColor).toBeUndefined();
    expect((ws.getRow(2).getCell(1).fill as { fgColor: { argb: string } }).fgColor.argb).toBe("FFFFF1F2");
    expect(ws.autoFilter).toBeTruthy();
  });
});
