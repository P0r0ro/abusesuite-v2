"""Knowledge Article Service – human-composed vulnerability reports.

Handles saving analyst-composed reports and rendering them as styled HTML
with Shruti/Segoe UI fonts for CRM copy-paste compatibility.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Optional, List

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.cve import CVE
from app.models.knowledge_article import KnowledgeArticle

logger = logging.getLogger(__name__)


# ── HTML Report Renderer ─────────────────────────────────

def render_report_html(data: dict) -> str:
    """Render a structured wizard payload into CRM-ready styled HTML.

    Uses inline styles with Shruti (titles) and Segoe UI (body) fonts
    so the formatting survives copy-paste into CRM systems.
    """
    title = _esc(data.get("title", "Vulnerability Report"))
    severity = _esc(data.get("severity", "N/A"))
    cve_ids = data.get("cve_ids", [])
    poc_available = data.get("poc_available", False)
    user_interaction = data.get("user_interaction", False)
    is_batch = data.get("is_batch", False)
    categories = data.get("categories", [])
    mitigation_raw = data.get("mitigation", "")
    references = data.get("references", [])

    # Styles
    TITLE_FONT = "font-family: 'Shruti', 'Segoe UI', Arial, sans-serif;"
    BODY_FONT = "font-family: 'Segoe UI', 'Helvetica Neue', Arial, sans-serif; font-size: 12pt;"
    MAIN_TITLE = f"{TITLE_FONT} font-size: 18pt; font-weight: bold; margin: 0 0 4px 0;"
    CVE_TITLE = f"{TITLE_FONT} font-size: 18pt; font-weight: normal; margin: 0 0 16px 0; color: #333;"
    SECTION_HEADING = f"{BODY_FONT} font-weight: bold; font-size: 13pt; margin: 20px 0 8px 0; border-bottom: 2px solid #27272a; padding-bottom: 4px; color: #333;"
    BODY_STYLE = f"{BODY_FONT} color: #222; line-height: 1.6;"
    LABEL_STYLE = f"{BODY_FONT} font-weight: bold; color: #333;"

    cve_str = ", ".join(_esc(c) for c in cve_ids)

    # Header section
    html = f"""<div style="{BODY_FONT} max-width: 800px; padding: 20px;">
<p style="{MAIN_TITLE}">Vulnerability Report</p>
<p style="{CVE_TITLE}">{title}</p>

<table style="{BODY_FONT} border-collapse: collapse; margin-bottom: 16px;">
<tr><td style="{LABEL_STYLE} padding: 4px 16px 4px 0;">CVE ID(s):</td><td style="{BODY_STYLE}">{cve_str}</td></tr>
<tr><td style="{LABEL_STYLE} padding: 4px 16px 4px 0;">Severity:</td><td style="{BODY_STYLE}">{severity}</td></tr>
<tr><td style="{LABEL_STYLE} padding: 4px 16px 4px 0;">PoC Available:</td><td style="{BODY_STYLE}">{"Yes" if poc_available else "No"}</td></tr>
<tr><td style="{LABEL_STYLE} padding: 4px 16px 4px 0;">User Interaction:</td><td style="{BODY_STYLE}">{"Required" if user_interaction else "Not Required"}</td></tr>
</table>
"""

    # Synopsis / Categories
    if is_batch and categories:
        html += f'<p style="{SECTION_HEADING}">Synopsis</p>\n'
        for cat in categories:
            cat_name = _esc(cat.get("name", ""))
            component = _esc(cat.get("component", ""))
            cat_cves = cat.get("cve_ids", [])
            analysis = _md_to_html(cat.get("analysis", ""), body_style=BODY_STYLE)

            cat_cve_str = ", ".join(_esc(c) for c in cat_cves)
            heading = cat_name
            if component:
                heading += f" — {component}"

            html += f"""<div style="margin: 12px 0 16px 0; padding: 12px; border-left: 3px solid #27272a; background: #f4f4f5;">
<p style="{BODY_FONT} font-weight: bold; font-size: 12pt; margin: 0 0 4px 0; color: #333;">{heading}</p>
<p style="{BODY_FONT} color: #555; margin: 0 0 8px 0; font-size: 11pt;">CVE(s): {cat_cve_str}</p>
<div style="{BODY_STYLE} margin: 0;">{analysis}</div>
</div>
"""
    elif categories:
        # Single CVE with one category
        html += f'<p style="{SECTION_HEADING}">Synopsis</p>\n'
        for cat in categories:
            analysis = _md_to_html(cat.get("analysis", ""), body_style=BODY_STYLE)
            html += f'<div style="{BODY_STYLE}">{analysis}</div>\n'
    else:
        html += f'<p style="{SECTION_HEADING}">Synopsis</p>\n'
        html += f'<p style="{BODY_STYLE}">No analysis provided.</p>\n'

    # Mitigation
    if mitigation_raw:
        mitigation_html = _md_to_html(mitigation_raw, body_style=BODY_STYLE)
        html += f'<p style="{SECTION_HEADING}">Mitigation</p>\n'
        html += f'<div style="{BODY_STYLE}">{mitigation_html}</div>\n'

    # References
    if references:
        html += f'<p style="{SECTION_HEADING}">References</p>\n'
        html += '<ul style="margin: 0; padding-left: 20px;">\n'
        for ref in references:
            ref_esc = _esc(ref)
            html += f'<li style="{BODY_STYLE} margin-bottom: 4px;"><a href="{ref_esc}" style="color: #27272a;">{ref_esc}</a></li>\n'
        html += '</ul>\n'

    # Footer
    html += f"""
<hr style="border: none; border-top: 1px solid #ddd; margin: 24px 0 12px 0;">
<p style="{BODY_FONT} color: #888; font-size: 10pt;">Generated by AbuseCVE | {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}</p>
</div>"""

    return html


def render_report_html_dark(data: dict) -> str:
    """Render report HTML in the AbuseCVE dark theme for on-screen preview."""
    title = _esc(data.get("title", "Vulnerability Report"))
    severity = _esc(data.get("severity", "N/A"))
    cve_ids = data.get("cve_ids", [])
    poc_available = data.get("poc_available", False)
    user_interaction = data.get("user_interaction", False)
    is_batch = data.get("is_batch", False)
    categories = data.get("categories", [])
    mitigation_raw = data.get("mitigation", "")
    references = data.get("references", [])

    cve_str = ", ".join(_esc(c) for c in cve_ids)

    DARK_BODY = "color:#E0E0E0;line-height:1.6;"

    html = f"""<div style="font-family:'Segoe UI','Inter',sans-serif;color:#E0E0E0;padding:30px;">
<h1 style="font-family:'Shruti','Segoe UI',sans-serif;font-size:18pt;font-weight:bold;color:#A855F7;margin:0 0 4px 0;">Vulnerability Report</h1>
<h2 style="font-family:'Shruti','Segoe UI',sans-serif;font-size:18pt;font-weight:normal;color:#E0E0E0;margin:0 0 20px 0;">{title}</h2>

<div style="padding:14px;background:rgba(0,0,0,0.3);border-radius:8px;margin-bottom:20px;">
<p style="margin:4px 0;"><strong style="color:#A0A0B0;">CVE ID(s):</strong> <span style="color:#C084FC;">{cve_str}</span></p>
<p style="margin:4px 0;"><strong style="color:#A0A0B0;">Severity:</strong> <span style="color:#FF8C00;font-weight:bold;">{severity}</span></p>
<p style="margin:4px 0;"><strong style="color:#A0A0B0;">PoC Available:</strong> {"Yes" if poc_available else "No"}</p>
<p style="margin:4px 0;"><strong style="color:#A0A0B0;">User Interaction:</strong> {"Required" if user_interaction else "Not Required"}</p>
</div>
"""

    if is_batch and categories:
        html += '<h3 style="color:#A855F7;border-bottom:1px solid rgba(124,58,237,0.4);padding-bottom:6px;margin:20px 0 12px 0;">Synopsis</h3>\n'
        for cat in categories:
            cat_name = _esc(cat.get("name", ""))
            component = _esc(cat.get("component", ""))
            cat_cves = cat.get("cve_ids", [])
            analysis = _md_to_html(cat.get("analysis", ""), body_style=DARK_BODY)
            cat_cve_str = ", ".join(_esc(c) for c in cat_cves)
            heading = cat_name
            if component:
                heading += f" — {component}"
            html += f"""<div style="margin:10px 0 14px 0;padding:12px;border-left:3px solid #7C3AED;background:rgba(124,58,237,0.08);border-radius:0 8px 8px 0;">
<p style="font-weight:bold;color:#C084FC;margin:0 0 4px 0;">{heading}</p>
<p style="color:#888;font-size:11pt;margin:0 0 8px 0;">CVE(s): {cat_cve_str}</p>
<div style="{DARK_BODY}margin:0;">{analysis}</div>
</div>
"""
    elif categories:
        html += '<h3 style="color:#A855F7;border-bottom:1px solid rgba(124,58,237,0.4);padding-bottom:6px;margin:20px 0 12px 0;">Synopsis</h3>\n'
        for cat in categories:
            analysis = _md_to_html(cat.get("analysis", ""), body_style=DARK_BODY)
            html += f'<div style="{DARK_BODY}">{analysis}</div>\n'

    if mitigation_raw:
        mitigation_html = _md_to_html(mitigation_raw, body_style=DARK_BODY)
        html += '<h3 style="color:#A855F7;border-bottom:1px solid rgba(124,58,237,0.4);padding-bottom:6px;margin:20px 0 12px 0;">Mitigation</h3>\n'
        html += f'<div style="{DARK_BODY}">{mitigation_html}</div>\n'

    if references:
        html += '<h3 style="color:#A855F7;border-bottom:1px solid rgba(124,58,237,0.4);padding-bottom:6px;margin:20px 0 12px 0;">References</h3>\n'
        for ref in references:
            ref_esc = _esc(ref)
            html += f'<a href="{ref_esc}" style="color:#A855F7;display:block;margin:4px 0;font-size:13px;">{ref_esc}</a>\n'

    html += f"""
<hr style="border:none;border-top:1px solid rgba(124,58,237,0.2);margin:24px 0 12px 0;">
<p style="color:#666;font-size:10pt;">Generated by AbuseCVE | {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}</p>
</div>"""

    return html


def _esc(text) -> str:
    """Escape HTML entities."""
    if not text:
        return ""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


# Regex for markdown conversion — compiled once, reused everywhere.
import re as _re

_BOLD_RE = _re.compile(r"\*\*(.+?)\*\*", _re.DOTALL)


def _md_to_html(text, body_style: str = "", bullet_style: str = "") -> str:
    """Convert analyst-authored markdown to HTML.

    Supports:
      - **bold** → <strong>bold</strong>
      - lines starting with "* " → <ul><li>...</li></ul>
      - blank lines → paragraph breaks (<br/><br/>)

    The input text is HTML-escaped first, so downstream rendering is safe
    for pasting into CRM systems. Inline styles are optionally injected
    so both the light (CRM) and dark (preview) renderers can share logic.
    """
    if not text:
        return ""
    escaped = _esc(text)
    lines = escaped.split("\n")

    html_parts: list[str] = []
    in_list = False
    for raw in lines:
        stripped = raw.lstrip()
        if stripped.startswith("* "):
            if not in_list:
                html_parts.append(f'<ul style="margin:6px 0;padding-left:22px;{bullet_style}">')
                in_list = True
            item = stripped[2:]
            html_parts.append(f'<li style="{body_style} margin-bottom:4px;">{item}</li>')
        else:
            if in_list:
                html_parts.append("</ul>")
                in_list = False
            if raw.strip() == "":
                html_parts.append("<br/>")
            else:
                html_parts.append(raw)
                html_parts.append("<br/>")
    if in_list:
        html_parts.append("</ul>")

    joined = "".join(html_parts)
    # Inline bold conversion (safe — we've already escaped HTML)
    joined = _BOLD_RE.sub(r"<strong>\1</strong>", joined)
    return joined


# ── Service Functions ────────────────────────────────────

async def save_knowledge_article(
    session: AsyncSession,
    data: dict,
) -> dict:
    """Save a human-composed Knowledge Article from the wizard.

    Args:
        data: Wizard payload with title, cve_ids, severity, poc_available,
              user_interaction, is_batch, categories, mitigation, references, author.

    Returns:
        Saved KA dict with rendered HTML content.
    """
    # Render both light (CRM) and dark (preview) HTML
    crm_html = render_report_html(data)
    preview_html = render_report_html_dark(data)

    # Build summary from first category analysis
    summary = ""
    categories = data.get("categories", [])
    if categories:
        summary = (categories[0].get("analysis", "") or "")[:500]

    ka = KnowledgeArticle(
        title=data.get("title", "Vulnerability Report"),
        cve_ids=data.get("cve_ids", []),
        content=crm_html,
        summary=summary,
        severity_assessment=data.get("severity"),
        affected_products=None,
        recommendations=data.get("mitigation"),
        author=data.get("author", "Analyst"),
        status="published",
        report_data=data,
        is_batch=data.get("is_batch", False),
        poc_available=data.get("poc_available", False),
        user_interaction=data.get("user_interaction", False),
        categories=categories,
        references=data.get("references", []),
        mitigation=data.get("mitigation"),
    )
    session.add(ka)
    await session.flush()

    result = ka.to_dict()
    result["html_content"] = crm_html
    result["preview_html"] = preview_html
    return result


async def update_knowledge_article(
    session: AsyncSession,
    ka_id: int,
    data: dict,
) -> dict:
    """Update an existing KA with new wizard data."""
    result = await session.execute(
        select(KnowledgeArticle).where(KnowledgeArticle.id == ka_id)
    )
    ka = result.scalar_one_or_none()
    if not ka:
        return {"error": "Knowledge Article not found"}

    # Re-render HTML
    crm_html = render_report_html(data)
    preview_html = render_report_html_dark(data)

    categories = data.get("categories", [])
    summary = ""
    if categories:
        summary = (categories[0].get("analysis", "") or "")[:500]

    ka.title = data.get("title", ka.title)
    ka.cve_ids = data.get("cve_ids", ka.cve_ids)
    ka.content = crm_html
    ka.summary = summary
    ka.severity_assessment = data.get("severity", ka.severity_assessment)
    ka.recommendations = data.get("mitigation", ka.recommendations)
    ka.author = data.get("author", ka.author)
    ka.report_data = data
    ka.is_batch = data.get("is_batch", ka.is_batch)
    ka.poc_available = data.get("poc_available", ka.poc_available)
    ka.user_interaction = data.get("user_interaction", ka.user_interaction)
    ka.categories = categories
    ka.references = data.get("references", ka.references)
    ka.mitigation = data.get("mitigation", ka.mitigation)

    await session.flush()

    result_dict = ka.to_dict()
    result_dict["html_content"] = crm_html
    result_dict["preview_html"] = preview_html
    return result_dict


async def get_cves_by_ids(
    session: AsyncSession,
    cve_ids: List[str],
) -> List[dict]:
    """Fetch CVE records by their IDs for populating the wizard."""
    if not cve_ids:
        return []
    result = await session.execute(select(CVE).where(CVE.cve_id.in_(cve_ids)))
    cves = result.scalars().all()
    return [c.to_dict() for c in cves]


async def render_existing_ka(
    session: AsyncSession,
    ka_id: int,
) -> Optional[dict]:
    """Re-render an existing KA's HTML from stored report_data."""
    result = await session.execute(
        select(KnowledgeArticle).where(KnowledgeArticle.id == ka_id)
    )
    ka = result.scalar_one_or_none()
    if not ka:
        return None

    ka_dict = ka.to_dict()

    if ka.report_data:
        ka_dict["html_content"] = render_report_html(ka.report_data)
        ka_dict["preview_html"] = render_report_html_dark(ka.report_data)
    else:
        ka_dict["html_content"] = ka.content or ""
        ka_dict["preview_html"] = ka.content or ""

    return ka_dict
