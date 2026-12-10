"""Alerts API routes – view alert history, logs, and case-close flow."""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from typing import Optional
from sqlalchemy import select, func, or_, update as sql_update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.routes_auth import require_auth
from app.database import get_db
from app.models.alert_log import AlertLog
from app.models.cve import CVE
from app.services.audit_service import audit, audit_actions
from app.services.webhook_service import dispatch_case_close

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


def _parse_period(period: Optional[str]) -> Optional[datetime]:
    """Parse period string to a cutoff datetime.

    Supports:
    - Wazuh-style: Nd (days), Nw (weeks), Nm (months), Ny (years)
    - Legacy names: today, week, month, year
    """
    if not period:
        return None
    now = datetime.utcnow()

    # Wazuh-style: Nd, Nw, Nm, Ny
    match = re.match(r'^(\d+)([dwmy])$', period)
    if match:
        n = int(match.group(1))
        unit = match.group(2)
        if unit == 'd':
            return now - timedelta(days=n)
        elif unit == 'w':
            return now - timedelta(weeks=n)
        elif unit == 'm':
            return now - timedelta(days=n * 30)
        elif unit == 'y':
            return now - timedelta(days=n * 365)

    # Legacy period names
    if period == "today":
        return now.replace(hour=0, minute=0, second=0, microsecond=0)
    elif period == "week":
        return now - timedelta(days=7)
    elif period == "month":
        return now - timedelta(days=30)
    elif period == "year":
        return now - timedelta(days=365)

    return None


def _apply_period(query, period: Optional[str], date_from: Optional[str] = None, date_to: Optional[str] = None):
    """Filter AlertLog query by time period or explicit date range."""
    if date_from or date_to:
        if date_from:
            try:
                dt = datetime.strptime(date_from, "%Y-%m-%d")
                query = query.where(AlertLog.sent_at >= dt)
            except ValueError:
                pass
        if date_to:
            try:
                dt = datetime.strptime(date_to, "%Y-%m-%d").replace(hour=23, minute=59, second=59)
                query = query.where(AlertLog.sent_at <= dt)
            except ValueError:
                pass
        return query
    cutoff = _parse_period(period)
    if cutoff:
        return query.where(AlertLog.sent_at >= cutoff)
    return query


def _filtered(query, status=None, period=None, date_from=None, date_to=None, pql=None, is_new=None):
    """Apply the Alerts page filters to an AlertLog query."""
    if status:
        query = query.where(AlertLog.status == status)
    if date_from or date_to or period:
        query = _apply_period(query, period, date_from, date_to)
    if pql:
        from app.api.routes_cves import like_pattern
        search = like_pattern(pql)
        query = query.where(or_(AlertLog.cve_id.ilike(search, escape="\\"),
                                AlertLog.rule_name.ilike(search, escape="\\")))
    if is_new is not None:
        query = query.where(AlertLog.is_new_cve == is_new)
    return query


@router.get("")
async def list_alerts(
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    status: Optional[str] = None,
    period: Optional[str] = Query(None, description="today|week|month|year"),
    date_from: Optional[str] = Query(None, description="Start date YYYY-MM-DD"),
    date_to: Optional[str] = Query(None, description="End date YYYY-MM-DD"),
    pql: Optional[str] = Query(None, description="Search CVE ID or rule name"),
    is_new: Optional[bool] = Query(None, description="Filter by new vs duplicate CVEs"),
    db: AsyncSession = Depends(get_db),
):
    query = _filtered(select(AlertLog).order_by(AlertLog.sent_at.desc()),
                      status, period, date_from, date_to, pql, is_new)

    count_query = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_query)).scalar() or 0

    offset = (page - 1) * per_page
    result = await db.execute(query.offset(offset).limit(per_page))
    alerts = result.scalars().all()

    # Attach CVE context so the list is triageable without a second request.
    ids = {a.cve_id for a in alerts}
    ctx = {}
    if ids:
        rows = await db.execute(select(
            CVE.cve_id, CVE.vendor, CVE.product, CVE.vendor_label, CVE.product_label,
            CVE.severity, CVE.cvss_score, CVE.kev_flag).where(CVE.cve_id.in_(ids)))
        for r in rows:
            ctx[r.cve_id] = {"vendor_display": r.vendor_label or r.vendor,
                             "product_display": r.product_label or r.product,
                             "severity": r.severity, "cvss_score": r.cvss_score, "kev_flag": r.kev_flag}

    return {
        "items": [{**a.to_dict(), "cve": ctx.get(a.cve_id)} for a in alerts],
        "total": total,
        "page": page,
        "per_page": per_page,
    }


@router.get("/stats")
async def alert_stats(
    period: Optional[str] = Query("1d", description="Time period: Nd, Nw, Nm, Ny or today/week/month/year"),
    date_from: Optional[str] = Query(None, description="Start date YYYY-MM-DD"),
    date_to: Optional[str] = Query(None, description="End date YYYY-MM-DD"),
    db: AsyncSession = Depends(get_db),
):
    """Get alert stats scoped to the selected period or date range.

    All counts are filtered by period/date range. Default is 1d (today).
    The 'sent_in_period' count tracks emails sent within the period.
    """
    # Build scoping function based on date range or period
    dt_from = None
    dt_to = None
    cutoff = None

    if date_from or date_to:
        if date_from:
            try:
                dt_from = datetime.strptime(date_from, "%Y-%m-%d")
            except ValueError:
                pass
        if date_to:
            try:
                dt_to = datetime.strptime(date_to, "%Y-%m-%d").replace(hour=23, minute=59, second=59)
            except ValueError:
                pass
    else:
        cutoff = _parse_period(period)

    def scoped(base_query):
        q = base_query
        if dt_from or dt_to:
            if dt_from:
                q = q.where(AlertLog.sent_at >= dt_from)
            if dt_to:
                q = q.where(AlertLog.sent_at <= dt_to)
        elif cutoff:
            q = q.where(AlertLog.sent_at >= cutoff)
        return q

    total = (await db.execute(
        scoped(select(func.count()).select_from(AlertLog))
    )).scalar() or 0

    sent = (await db.execute(
        scoped(select(func.count()).select_from(AlertLog).where(AlertLog.status == "sent"))
    )).scalar() or 0

    failed = (await db.execute(
        scoped(select(func.count()).select_from(AlertLog).where(AlertLog.status == "failed"))
    )).scalar() or 0

    stored = (await db.execute(
        scoped(select(func.count()).select_from(AlertLog).where(AlertLog.status == "stored"))
    )).scalar() or 0

    new_cve_alerts = (await db.execute(
        scoped(select(func.count()).select_from(AlertLog).where(AlertLog.is_new_cve == True))
    )).scalar() or 0

    # "Sent in period" — same as sent but explicitly named for clarity
    sent_in_period = sent

    return {
        "total": total,
        "sent": sent,
        "failed": failed,
        "stored": stored,
        "sent_in_period": sent_in_period,
        "new_cve_alerts": new_cve_alerts,
        "period": period or "all",
    }


# ══════════════════════════════════════════════════════
#  Case-close flow
# ══════════════════════════════════════════════════════
class CloseAlertRequest(BaseModel):
    notes: Optional[str] = Field(None, max_length=4000)


@router.post("/{alert_id}/close")
async def close_alert(
    alert_id: int,
    data: CloseAlertRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Close an alert and fire a CRM webhook stamped with the analyst's identity.

    The acting user's ``full_name`` (and ``username``/``id``) are written
    into the outbound webhook payload under ``user.*`` so the receiving
    CRM can attribute the case. The same identity is denormalized onto
    ``alert_logs.closed_by_name`` for historical attribution.
    """
    user = require_auth(request)

    result = await db.execute(select(AlertLog).where(AlertLog.id == alert_id))
    alert: Optional[AlertLog] = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    if alert.status == "closed":
        raise HTTPException(status_code=409, detail="Alert already closed")

    closed_at = datetime.utcnow()
    notes = (data.notes or "").strip() or None

    await db.execute(
        sql_update(AlertLog)
        .where(AlertLog.id == alert_id)
        .values(
            status="closed",
            closed_by_id   = user["id"],
            closed_by_name = user.get("full_name") or user["username"],
            closed_at      = closed_at,
            close_notes    = notes,
        )
    )
    await db.commit()

    # Refresh so the response carries the full closed state.
    result = await db.execute(select(AlertLog).where(AlertLog.id == alert_id))
    alert = result.scalar_one()

    # ── Fire the CRM webhook synchronously ──────────
    # Synchronous (vs background task) so the analyst sees an explicit
    # error if the CRM is down rather than discovering it via the
    # Integrations page later.
    cve_dict: dict = {}
    cve_row = (
        await db.execute(select(CVE).where(CVE.cve_id == alert.cve_id))
    ).scalar_one_or_none()
    if cve_row is not None:
        try:
            cve_dict = cve_row.to_dict()
        except Exception as e:  # noqa: BLE001
            logger.warning(f"close_alert: cve.to_dict failed for {alert.cve_id}: {e}")
            cve_dict = {"cve_id": alert.cve_id}
    else:
        cve_dict = {"cve_id": alert.cve_id}

    webhook_error: Optional[str] = None
    try:
        await dispatch_case_close(
            db,
            cve_dict,
            user={
                "id":        user["id"],
                "username":  user["username"],
                "full_name": user.get("full_name"),
            },
            case={
                "alert_id":  alert.id,
                "closed_at": closed_at.isoformat(),
                "notes":     notes,
            },
            rule_name=alert.rule_name or "",
        )
    except Exception as e:  # noqa: BLE001
        webhook_error = f"{type(e).__name__}: {str(e)[:300]}"
        logger.error(f"close_alert: webhook dispatch failed for alert {alert_id}: {e}")

    await audit(
        action=audit_actions.ALERT_CLOSE,
        actor=user,
        target_type="alert",
        target_id=alert_id,
        metadata={
            "cve_id":        alert.cve_id,
            "rule_name":     alert.rule_name,
            "notes_present": notes is not None,
            "webhook_error": webhook_error,
        },
        request=request,
    )

    return {
        "alert": alert.to_dict(),
        "webhook_error": webhook_error,
    }


BULK_CLOSE_MAX = 5000
# Each alert is one call to every enabled case integration, so stay smaller then.
BULK_CLOSE_MAX_WITH_INTEGRATIONS = 500


class AlertFilter(BaseModel):
    status: Optional[str] = None
    period: Optional[str] = None
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    pql: Optional[str] = None
    is_new: Optional[bool] = None


class BulkCloseRequest(BaseModel):
    ids: Optional[list[int]] = Field(None, max_length=BULK_CLOSE_MAX)
    filter: Optional[AlertFilter] = None
    notes: Optional[str] = Field(None, max_length=4000)


@router.post("/close-bulk")
async def close_alerts_bulk(data: BulkCloseRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """Close many alerts at once: the given ids, or every open alert matching a filter.

    Already-closed alerts are skipped. Case integrations get one case_closed
    event per alert, as with a single close.
    """
    from app.models.integration import Integration
    user = require_auth(request)
    if (data.ids is None) == (data.filter is None):
        raise HTTPException(400, "Give either ids or filter")
    has_integrations = bool((await db.execute(
        select(func.count()).select_from(Integration).where(Integration.enabled.is_(True)))).scalar())
    limit = BULK_CLOSE_MAX_WITH_INTEGRATIONS if has_integrations else BULK_CLOSE_MAX
    query = select(AlertLog).where(AlertLog.status != "closed").order_by(AlertLog.sent_at.desc())
    if data.ids is not None:
        query = query.where(AlertLog.id.in_(data.ids))
    else:
        f = data.filter
        query = _filtered(query, f.status, f.period, f.date_from, f.date_to, f.pql, f.is_new)
    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar() or 0
    if total > limit:
        why = " while a case integration is enabled" if has_integrations else ""
        raise HTTPException(400, f"{total} alerts match; at most {limit} can be closed at once{why}. Narrow the filters.")
    alerts = (await db.execute(query)).scalars().all()
    if not alerts:
        return {"closed": 0, "webhook_errors": 0}

    closed_at = datetime.utcnow()
    notes = (data.notes or "").strip() or None
    ids = [a.id for a in alerts]
    await db.execute(
        sql_update(AlertLog).where(AlertLog.id.in_(ids)).where(AlertLog.status != "closed").values(
            status="closed", closed_by_id=user["id"],
            closed_by_name=user.get("full_name") or user["username"],
            closed_at=closed_at, close_notes=notes,
        )
    )
    await db.commit()

    cves = {c.cve_id: c for c in (await db.execute(
        select(CVE).where(CVE.cve_id.in_({a.cve_id for a in alerts})))).scalars()}
    who = {"id": user["id"], "username": user["username"], "full_name": user.get("full_name")}
    webhook_errors = 0
    for a in (alerts if has_integrations else []):
        try:
            c = cves.get(a.cve_id)
            await dispatch_case_close(
                db, c.to_dict() if c is not None else {"cve_id": a.cve_id}, user=who,
                case={"alert_id": a.id, "closed_at": closed_at.isoformat(), "notes": notes},
                rule_name=a.rule_name or "",
            )
        except Exception as e:  # noqa: BLE001
            webhook_errors += 1
            logger.error(f"close_alerts_bulk: webhook dispatch failed for alert {a.id}: {e}")

    await audit(action=audit_actions.ALERT_CLOSE, actor=user, target_type="alert", target_id=f"bulk:{len(ids)}",
                metadata={"bulk": True, "count": len(ids), "alert_ids": ids[:100],
                          "notes_present": notes is not None, "webhook_errors": webhook_errors},
                request=request)
    return {"closed": len(ids), "webhook_errors": webhook_errors}
