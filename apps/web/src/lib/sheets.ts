/** Spreadsheet import/export. ExcelJS is loaded only when needed. */

export type Table = string[][];

function parseCsv(text: string): Table {
  const rows: Table = [];
  let row: string[] = [], cell = "", q = false;
  const delim = (text.split("\n", 1)[0].match(/;/g)?.length ?? 0) > (text.split("\n", 1)[0].match(/,/g)?.length ?? 0) ? ";" : ",";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (ch === '"') q = false;
      else cell += ch;
    } else if (ch === '"') q = true;
    else if (ch === delim || ch === "\t") { row.push(cell); cell = ""; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.filter((r) => r.some((c) => c.trim()));
}

export async function readTable(file: File): Promise<Table> {
  const name = file.name.toLowerCase();
  if (name.endsWith(".xlsx")) {
    const { Workbook } = await import("exceljs");
    const wb = new Workbook();
    await wb.xlsx.load(await file.arrayBuffer());
    const ws = wb.worksheets[0];
    const out: Table = [];
    ws?.eachRow({ includeEmpty: false }, (r) => {
      const vals = (r.values as unknown[]).slice(1).map((v) => {
        if (v === null || v === undefined) return "";
        if (typeof v === "object") {
          const o = v as { text?: string; result?: unknown; richText?: { text: string }[]; hyperlink?: string };
          if (o.richText) return o.richText.map((t) => t.text).join("");
          if (o.text !== undefined) return String(o.text);
          if (o.result !== undefined) return String(o.result);
          if (v instanceof Date) return v.toISOString();
        }
        return String(v);
      });
      out.push(vals);
    });
    return out;
  }
  if (name.endsWith(".xls")) throw new Error("Legacy .xls is not supported. Save it as .xlsx or .csv first.");
  const text = await file.text();
  return name.endsWith(".csv") || name.endsWith(".tsv") ? parseCsv(text) : text.split(/\r?\n/).map((l) => [l]);
}

/** Excel cell colours as RRGGBB hex (no #). */
export interface CellStyle { fill?: string; color?: string; bold?: boolean }

export interface ExportColumn<T> {
  header: string;
  width?: number;
  value: (row: T) => string | number | boolean | null | undefined;
  /** Excel only: colour this cell. */
  style?: (row: T) => CellStyle | undefined;
  /** Excel only: make the cell a hyperlink to this URL. */
  link?: (row: T) => string | undefined;
}

export interface XlsxOptions<T> {
  /** Light tint for the whole row (applied before cell styles). */
  rowStyle?: (row: T) => CellStyle | undefined;
  /** Optional second sheet with counts, legend and context. */
  summary?: { title: string; rows: { label: string; value: string | number; style?: CellStyle }[] };
}

const argb = (hex: string) => `FF${hex.replace("#", "").toUpperCase()}`;
const excelValue = (v: string | number | boolean | null | undefined) => (typeof v === "boolean" ? (v ? "Yes" : "No") : v ?? "");

export async function writeXlsx<T>(filename: string, sheet: string, columns: ExportColumn<T>[], rows: T[], opts: XlsxOptions<T> = {}) {
  const { Workbook } = await import("exceljs");
  const wb = new Workbook();
  wb.creator = "AbuseSuite";
  const thin = { style: "thin" as const, color: { argb: "FFE4E4E7" } };

  const ws = wb.addWorksheet(sheet, { views: [{ state: "frozen", ySplit: 1 }] });
  ws.columns = columns.map((c) => ({ header: c.header, width: c.width ?? 18 }));
  const head = ws.getRow(1);
  head.height = 22;
  head.eachCell((cell) => {
    cell.font = { bold: true, color: { argb: "FFFFFFFF" } };
    cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FF18181B" } };
    cell.alignment = { vertical: "middle" };
  });
  for (const r of rows) {
    const row = ws.addRow(columns.map((c) => excelValue(c.value(r))));
    const tint = opts.rowStyle?.(r);
    columns.forEach((c, i) => {
      const cell = row.getCell(i + 1);
      cell.border = { bottom: thin };
      const st = c.style?.(r) ?? tint;
      if (st?.fill) cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(st.fill) } };
      if (st?.color || st?.bold) cell.font = { bold: !!st.bold, color: st.color ? { argb: argb(st.color) } : undefined };
      const url = c.link?.(r);
      if (url) {
        cell.value = { text: String(excelValue(c.value(r)) || url), hyperlink: url };
        cell.font = { color: { argb: "FF0563C1" }, underline: true };
      }
    });
  }
  ws.autoFilter = { from: { row: 1, column: 1 }, to: { row: 1, column: columns.length } };

  // Results first (and active) so the file opens on the data; summary second.
  if (opts.summary) {
    const sum = wb.addWorksheet("Summary");
    sum.columns = [{ width: 34 }, { width: 22 }];
    const t = sum.addRow([opts.summary.title]);
    t.font = { bold: true, size: 14 };
    sum.addRow([`Exported ${new Date().toLocaleString()}`]).font = { color: { argb: "FF71717A" } };
    sum.addRow([]);
    for (const line of opts.summary.rows) {
      const r = sum.addRow([line.label, line.value]);
      r.getCell(1).border = { bottom: thin };
      r.getCell(2).border = { bottom: thin };
      r.getCell(2).alignment = { horizontal: "right" };
      if (line.style) {
        for (const i of [1, 2]) {
          const c = r.getCell(i);
          if (line.style.fill) c.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(line.style.fill) } };
          c.font = { bold: line.style.bold ?? true, color: line.style.color ? { argb: argb(line.style.color) } : undefined };
        }
      }
    }
  }

  wb.views = [{ x: 0, y: 0, width: 20000, height: 12000, firstSheet: 0, activeTab: 0, visibility: "visible" }];
  const buf = await wb.xlsx.writeBuffer();
  const { saveBlob } = await import("./api");
  saveBlob(new Blob([buf], { type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" }), filename);
}

export function writeCsv<T>(filename: string, columns: ExportColumn<T>[], rows: T[]) {
  const esc = (v: unknown) => {
    const s = v === null || v === undefined ? "" : String(v);
    // Neutralise spreadsheet formula injection from untrusted fields.
    const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
    return /[",\n;]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  const text = [columns.map((c) => esc(c.header)).join(","), ...rows.map((r) => columns.map((c) => esc(c.value(r))).join(","))].join("\r\n");
  import("./api").then(({ saveBlob }) => saveBlob(new Blob(["﻿" + text], { type: "text/csv" }), filename));
}

export const stamp = () => new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");
