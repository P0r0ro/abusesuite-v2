"""Export API routes – Excel export for CVEs and Alerts."""

from __future__ import annotations

import io
import logging
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from typing import Optional
from sqlalchemy import select, or_
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.cve import CVE
from app.models.alert_log import AlertLog

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/export", tags=["Export"])

# ── Styling constants ────────────────────────────────
HEADER_FONT = Font(name="Calibri", bold=True, color="FFFFFF", size=11)
HEADER_FILL = PatternFill(start_color="7C3AED", end_color="7C3AED", fill_type="solid")
HEADER_ALIGNMENT = Alignment(horizontal="center", vertical="center", wrap_text=True)
THIN_BORDER = Border(
    left=Side(style="thin", color="D0D0D0"),
    right=Side(style="thin", color="D0D0D0"),
    top=Side(style="thin", color="D0D0D0"),
    bottom=Side(style="thin", color="D0D0D0"),
)

SEVERITY_FILLS = {
    "CRITICAL": PatternFill(start_color="FFE0E0", end_color="FFE0E0", fill_type="solid"),
    "HIGH": PatternFill(start_color="FFF0E0", end_color="FFF0E0", fill_type="solid"),
    "MEDIUM": PatternFill(start_color="FFFFF0", end_color="FFFFF0", fill_type="solid"),
    "LOW": PatternFill(start_color="E0FFFF", end_color="E0FFFF", fill_type="solid"),
}

STATUS_FILLS = {
    "sent": PatternFill(start_color="E0FFE0", end_color="E0FFE0", fill_type="solid"),
    "failed": PatternFill(start_color="FFE0E0", end_color="FFE0E0", fill_type="solid"),
    "stored": PatternFill(start_color="F0F0F0", end_color="F0F0F0", fill_type="solid"),
}


def _style_header(ws, headers: list[str]):
    """Apply styling to header row."""
    for col_idx, header in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col_idx, value=header)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = HEADER_ALIGNMENT
        cell.border = THIN_BORDER
    ws.freeze_panes = "A2"


def _auto_width(ws, headers: list[str], min_width=12, max_width=60):
    """Auto-fit column widths based on content."""
    for col_idx, header in enumerate(headers, 1):
        col_letter = ws.cell(row=1, column=col_idx).column_letter
        max_len = len(header)
        for row in ws.iter_rows(min_row=2, min_col=col_idx, max_col=col_idx):
            for cell in row:
                if cell.value:
                    max_len = max(max_len, min(len(str(cell.value)), max_width))
        ws.column_dimensions[col_letter].width = max(min_width, max_len + 2)


def _apply_period_filter(query, period: Optional[str]):
    """Parse Wazuh-style period (Nd, Nw, Nm, Ny) or legacy names."""
    if not period:
        return query
    now = datetime.utcnow()
    cutoff = None

    # Wazuh-style: Nd, Nw, Nm, Ny
    if len(period) >= 2 and period[-1] in ("d", "w", "m", "y"):
        try:
            n = int(period[:-1])
            unit = period[-1]
            if unit == "d":
                cutoff = now - timedelta(days=n)
            elif unit == "w":
                cutoff = now - timedelta(weeks=n)
            elif unit == "m":
                cutoff = now - timedelta(days=n * 30)
            elif unit == "y":
                cutoff = now - timedelta(days=n * 365)
        except ValueError:
            pass

    # Legacy period names
    if cutoff is None:
        if period == "today":
            cutoff = now.replace(hour=0, minute=0, second=0, microsecond=0)
        elif period == "week":
            cutoff = now - timedelta(days=7)
        elif period == "month":
            cutoff = now - timedelta(days=30)
        elif period == "year":
            cutoff = now - timedelta(days=365)

    if cutoff:
        return query.where(AlertLog.sent_at >= cutoff)
    return query


# ── CVE Export ───────────────────────────────────────

EXPORT_MAX_ROWS = 200_000


@router.get("/cves")
async def export_cves(
    mode: str = Query("filtered", description="filtered or all"),
    severity: Optional[str] = None,
    vendor: Optional[str] = None,
    product: Optional[str] = None,
    search: Optional[str] = None,
    source: Optional[str] = None,
    kev_only: bool = False,
    sort_by: str = Query("published_date"),
    sort_order: str = Query("desc", pattern="^(asc|desc)$"),
    pql: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    """Export CVEs to Excel. Rows are streamed from the database into a
    write-only workbook spooled to disk, so large exports stay flat in memory."""
    import tempfile
    from openpyxl.cell import WriteOnlyCell
    from app.api.routes_cves import build_cve_filters, cve_order

    where = [] if mode == "all" else build_cve_filters(
        severity=severity, vendor=vendor, product=product, search=search,
        source=source, kev_only=kev_only, pql=pql)
    cols = (CVE.cve_id, CVE.vendor, CVE.product, CVE.vendor_label, CVE.product_label, CVE.severity,
            CVE.cvss_score, CVE.sources, CVE.kev_flag, CVE.kev_added, CVE.published_date,
            CVE.affected, CVE.description, CVE.references)
    stmt = select(*cols).where(*where).order_by(*cve_order(sort_by, sort_order)).limit(EXPORT_MAX_ROWS)

    wb = Workbook(write_only=True)
    ws = wb.create_sheet("CVEs")
    headers = ["CVE ID", "Vendor", "Product", "Other affected", "Severity", "CVSS", "KEV", "KEV added",
               "Published", "Sources", "Description", "References"]
    widths = [17, 24, 28, 36, 11, 7, 6, 11, 11, 20, 80, 50]
    for i, w in enumerate(widths):
        ws.column_dimensions[chr(65 + i)].width = w
    ws.freeze_panes = "A2"

    def header_cell(v):
        c = WriteOnlyCell(ws, value=v)
        c.font = Font(bold=True)
        c.fill = PatternFill("solid", fgColor="F4F4F5")
        return c
    ws.append([header_cell(h) for h in headers])

    def ref_url(r):
        return r.get("url", "") if isinstance(r, dict) else str(r)

    count = 0
    result = await db.stream(stmt.execution_options(yield_per=2000))
    async for r in result:
        others = [
            " ".join(x for x in (a.get("vendor_label") or a.get("vendor"), a.get("product_label") or a.get("product")) if x)
            for a in (r.affected or [])[1:6]
        ]
        sev = WriteOnlyCell(ws, value=r.severity or "")
        if r.severity in SEVERITY_FILLS:
            sev.fill = SEVERITY_FILLS[r.severity]
        ws.append([
            r.cve_id, r.vendor_label or r.vendor or "", r.product_label or r.product or "", "; ".join(others), sev,
            r.cvss_score, "Yes" if r.kev_flag else "", r.kev_added.strftime("%Y-%m-%d") if r.kev_added else "",
            r.published_date.strftime("%Y-%m-%d") if r.published_date else "", ", ".join(r.sources or []),
            (r.description or "")[:2000], "\n".join(ref_url(x) for x in (r.references or [])[:5]),
        ])
        count += 1

    spool = tempfile.SpooledTemporaryFile(max_size=32 * 1024 * 1024)
    wb.save(spool)
    spool.seek(0)
    filename = f"abusesuite-cves-{datetime.utcnow():%Y%m%d-%H%M}.xlsx"

    def chunks():
        try:
            while data := spool.read(1024 * 1024):
                yield data
        finally:
            spool.close()

    return StreamingResponse(
        chunks(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"',
                 "X-Export-Rows": str(count), "X-Export-Truncated": str(count >= EXPORT_MAX_ROWS).lower()},
    )


# ── Alert Export ─────────────────────────────────────

@router.get("/alerts")
async def export_alerts(
    mode: str = Query("filtered", description="filtered or all"),
    period: Optional[str] = None,
    status: Optional[str] = None,
    is_new: Optional[bool] = None,
    pql: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    """Export alerts to Excel (.xlsx)."""
    query = select(AlertLog).order_by(AlertLog.sent_at.desc())

    if mode != "all":
        if status:
            query = query.where(AlertLog.status == status)
        if date_from or date_to:
            from app.api.routes_alerts import _apply_period
            query = _apply_period(query, None, date_from, date_to)
        elif period:
            query = _apply_period_filter(query, period)
        if pql:
            from app.api.routes_cves import like_pattern
            search = like_pattern(pql)
            query = query.where(
                or_(
                    AlertLog.cve_id.ilike(search, escape="\\"),
                    AlertLog.rule_name.ilike(search, escape="\\"),
                )
            )
        if is_new is not None:
            query = query.where(AlertLog.is_new_cve == is_new)

    result = await db.execute(query)
    alerts = result.scalars().all()

    # Build Excel
    wb = Workbook()
    ws = wb.active
    ws.title = "Alerts"

    headers = ["CVE ID", "Status", "Type", "Rule", "Sent At", "Recipient", "Error"]
    _style_header(ws, headers)

    for row_idx, alert in enumerate(alerts, 2):
        ws.cell(row=row_idx, column=1, value=alert.cve_id).border = THIN_BORDER

        status_cell = ws.cell(row=row_idx, column=2, value=alert.status or "unknown")
        status_cell.border = THIN_BORDER
        status_cell.alignment = Alignment(horizontal="center")
        if alert.status in STATUS_FILLS:
            status_cell.fill = STATUS_FILLS[alert.status]

        type_val = "New" if alert.is_new_cve else "Duplicate" if alert.is_new_cve is False else "N/A"
        ws.cell(row=row_idx, column=3, value=type_val).border = THIN_BORDER
        ws.cell(row=row_idx, column=4, value=alert.rule_name or "N/A").border = THIN_BORDER

        sent_at = alert.sent_at.strftime("%Y-%m-%d %H:%M:%S") if alert.sent_at else "N/A"
        ws.cell(row=row_idx, column=5, value=sent_at).border = THIN_BORDER
        ws.cell(row=row_idx, column=6, value=alert.recipient or "N/A").border = THIN_BORDER
        ws.cell(row=row_idx, column=7, value=alert.error_message or "").border = THIN_BORDER

    _auto_width(ws, headers)

    buffer = io.BytesIO()
    wb.save(buffer)
    buffer.seek(0)

    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M")
    filename = f"AbuseCVE_Alerts_{mode}_{timestamp}.xlsx"

    return StreamingResponse(
        buffer,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
