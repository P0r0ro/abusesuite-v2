"""Feedback: bug reports and suggestions from analysts (stored in Postgres)."""

from __future__ import annotations

import logging
from io import BytesIO
from typing import Literal, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select

from app.api.routes_auth import require_admin, require_auth
from app.database import async_session
from app.models.feedback import Feedback

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/feedback", tags=["Feedback"])


class FeedbackIn(BaseModel):
    kind: Literal["bug", "feature", "data", "other"]
    tool: Literal["cve", "ip", "hash", "general"] = "general"
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=1, max_length=5000)


class FeedbackStatus(BaseModel):
    status: Literal["open", "done", "wontfix"]


@router.post("")
async def submit_feedback(data: FeedbackIn, request: Request):
    user = require_auth(request)
    async with async_session() as s:
        row = Feedback(kind=data.kind, tool=data.tool, title=data.title.strip(),
                       description=data.description.strip(), created_by_id=user.get("id"),
                       created_by_name=user.get("full_name") or user.get("username"))
        s.add(row)
        await s.commit()
        await s.refresh(row)
        out = row.to_dict()

    from app.config import settings
    from app.services import mail_switches

    email_sent = False
    if not (await mail_switches.current())["feedback"]:
        return {**out, "email_sent": False}
    try:
        from app.services.smtp_service import send_email
        from app.services.smtp_service import render
        body = render("message", section=f"Feedback #{out['id']}", heading=out["title"],
                      paragraphs=[out["description"]],
                      rows=[("Type", out["kind"]), ("Tool", out["tool"] or "general"),
                            ("From", out["created_by"] or "?")])
        result = await send_email(
            subject=f"[AbuseSuite feedback] {out['kind']}: {out['title'][:80]}",
            html_body=body, recipients=settings.feedback_recipient_list)
        email_sent = result.get("status") == "sent"
    except Exception as exc:  # noqa: BLE001
        logger.error("feedback email failed: %s", exc)
    return {**out, "email_sent": email_sent}


@router.get("")
async def list_feedback(request: Request, status: Optional[str] = None, limit: int = 200):
    require_auth(request)
    async with async_session() as s:
        q = select(Feedback).order_by(desc(Feedback.created_at)).limit(min(limit, 1000))
        if status:
            q = q.where(Feedback.status == status)
        return {"items": [f.to_dict() for f in (await s.execute(q)).scalars()]}


@router.patch("/{feedback_id}")
async def set_status(feedback_id: int, data: FeedbackStatus, request: Request):
    require_admin(request)
    async with async_session() as s:
        row = await s.get(Feedback, feedback_id)
        if not row:
            raise HTTPException(404, "Not found")
        row.status = data.status
        await s.commit()
        return row.to_dict()


@router.get("/export")
async def export_feedback(request: Request):
    require_admin(request)
    from openpyxl import Workbook

    wb = Workbook()
    ws = wb.active
    ws.title = "Feedback"
    ws.append(["ID", "Created", "Kind", "Tool", "Title", "Description", "By", "Status"])
    async with async_session() as s:
        for f in (await s.execute(select(Feedback).order_by(desc(Feedback.created_at)))).scalars():
            ws.append([f.id, f.created_at, f.kind, f.tool, f.title, f.description, f.created_by_name, f.status])
    buf = BytesIO()
    wb.save(buf)
    buf.seek(0)
    return StreamingResponse(
        buf, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="abusesuite-feedback.xlsx"'})
