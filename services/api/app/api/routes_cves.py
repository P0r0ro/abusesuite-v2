"""CVE Database API routes – search, list, detail."""

from __future__ import annotations

import logging
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from typing import Optional, Dict, Any
from sqlalchemy import select, func, desc, asc, or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer
from sqlalchemy import Text, cast

from app.database import get_db
from app.models.cve import CVE
from app.engine.query_engine import condition_to_sql_filter, parse_pql_to_conditions

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/cves", tags=["CVEs"])


_SORTABLE = {
    "published_date": CVE.published_date,
    "modified_date": CVE.modified_date,
    "first_seen": CVE.first_seen,
    "cvss_score": CVE.cvss_score,
    "cve_id": CVE.cve_id,
    "vendor": CVE.vendor,
    "product": CVE.product,
    "severity": CVE.severity,
    "kev_added": CVE.kev_added,
}


def like_pattern(term: str) -> str:
    """ILIKE pattern with user-supplied % and _ escaped (ESCAPE '\\')."""
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _vendor_or_product_filter(column, label_column, value: str):
    pat = like_pattern(value)
    return or_(
        column.ilike(pat, escape="\\"),
        label_column.ilike(pat, escape="\\"),
        cast(CVE.affected, Text).ilike(pat, escape="\\"),
    )


def build_cve_filters(
    *, severity: Optional[str] = None, vendor: Optional[str] = None, product: Optional[str] = None,
    search: Optional[str] = None, source: Optional[str] = None, kev_only: bool = False,
    pql: Optional[str] = None,
) -> list:
    """WHERE clauses shared by the list, export and any other CVE query."""
    where = []
    if severity:
        sev_list = [s.strip().upper() for s in severity.split(",") if s.strip()]
        where.append(CVE.severity.in_(sev_list))
    if vendor:
        where.append(_vendor_or_product_filter(CVE.vendor, CVE.vendor_label, vendor))
    if product:
        where.append(_vendor_or_product_filter(CVE.product, CVE.product_label, product))
    if source:
        # any contributing source, not only the first one that reported it
        where.append(or_(CVE.source == source, CVE.sources.contains([source])))
    if kev_only:
        where.append(CVE.kev_flag.is_(True))
    if search:
        pat = like_pattern(search.strip())
        where.append(or_(
            CVE.cve_id.ilike(pat, escape="\\"),
            CVE.vendor.ilike(pat, escape="\\"),
            CVE.vendor_label.ilike(pat, escape="\\"),
            CVE.product.ilike(pat, escape="\\"),
            CVE.product_label.ilike(pat, escape="\\"),
            CVE.description.ilike(pat, escape="\\"),
        ))
    if pql and pql.strip():
        try:
            clause = condition_to_sql_filter(CVE, parse_pql_to_conditions(pql))
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(400, f"Invalid PQL: {exc}")
        if clause is not None:
            where.append(clause)
    return where


def cve_order(sort_by: str, sort_order: str):
    if sort_by not in _SORTABLE:
        raise HTTPException(400, f"sort_by must be one of: {', '.join(sorted(_SORTABLE))}")
    column = _SORTABLE[sort_by]
    return (asc(column).nulls_last() if sort_order == "asc" else desc(column).nulls_last()), desc(CVE.id)


@router.get("")
async def list_cves(
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=500),
    sort_by: str = Query("published_date"),
    sort_order: str = Query("desc", pattern="^(asc|desc)$"),
    severity: Optional[str] = None,
    vendor: Optional[str] = None,
    product: Optional[str] = None,
    search: Optional[str] = None,
    source: Optional[str] = None,
    kev_only: bool = False,
    pql: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    """List CVEs with filtering and pagination.

    vendor/product match the primary pair, its display label, or any other
    affected product of the CVE.
    """
    order = cve_order(sort_by, sort_order)
    query = (select(CVE).options(defer(CVE.raw_json), defer(CVE.identity_candidates))
             .where(*build_cve_filters(severity=severity, vendor=vendor, product=product, search=search,
                                       source=source, kev_only=kev_only, pql=pql)))

    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar() or 0

    query = query.order_by(*order).offset((page - 1) * per_page).limit(per_page)

    cves = [c.to_dict() for c in (await db.execute(query)).scalars().all()]
    return {
        "cves": cves,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page if per_page else 0,
    }


@router.get("/identity/stats")
async def identity_stats(db: AsyncSession = Depends(get_db)):
    """How vendor/product was determined across the database."""
    rows = (await db.execute(
        select(CVE.extraction_method, func.count()).group_by(CVE.extraction_method)
    )).all()
    missing = (await db.execute(
        select(func.count()).select_from(CVE).where(or_(CVE.vendor.is_(None), CVE.product.is_(None)))
    )).scalar_one()
    total = (await db.execute(select(func.count(CVE.id)))).scalar_one()
    return {
        "total": total,
        "missing_vendor_or_product": missing,
        "by_method": {m or "none": n for m, n in rows},
    }


@router.post("/identity/recompute")
async def recompute_identity_endpoint(
    request: Request,
    only_weak: bool = False,
    use_llm: bool = False,
):
    """Re-resolve vendor/product for all stored CVEs (admin, background task)."""
    from app.api.routes_auth import require_admin
    from app.tasks.cve_tasks import recompute_identity
    require_admin(request)
    task = recompute_identity.delay(only_weak=only_weak, use_llm=use_llm)
    return {"task_id": task.id, "status": "queued"}


@router.get("/{cve_id}")
async def get_cve(cve_id: str, db: AsyncSession = Depends(get_db)):
    """Get detailed CVE information."""
    result = await db.execute(select(CVE).where(CVE.cve_id == cve_id))
    cve = result.scalar_one_or_none()
    if not cve:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail=f"CVE {cve_id} not found")
    return cve.to_dict()


class AdvancedSearchRequest(BaseModel):
    """Advanced search using the query engine."""
    query: Dict[str, Any]
    page: int = 1
    per_page: int = 50
    sort_by: str = "published_date"
    sort_order: str = "desc"


@router.post("/search")
async def advanced_search(
    data: AdvancedSearchRequest,
    db: AsyncSession = Depends(get_db),
):
    """Advanced CVE search using the query engine.

    Supports all operators: equal, not_equal, contains, not_contains,
    blank, not_blank, starts_with, ends_with, regex, wildcards, nested queries.
    """
    base_query = select(CVE)

    # Translate query conditions to SQL
    try:
        sql_filter = condition_to_sql_filter(CVE, data.query)
        if sql_filter is not None:
            base_query = base_query.where(sql_filter)
    except Exception as e:
        logger.error(f"Query translation failed: {e}")
        return {
            "error": f"Invalid query: {str(e)}",
            "cves": [],
            "total": 0,
        }

    # Count
    count_query = select(func.count()).select_from(base_query.subquery())
    total = (await db.execute(count_query)).scalar() or 0

    # Sort
    sort_column = getattr(CVE, data.sort_by, CVE.published_date)
    if data.sort_order == "asc":
        base_query = base_query.order_by(asc(sort_column))
    else:
        base_query = base_query.order_by(desc(sort_column))

    # Paginate
    base_query = base_query.offset((data.page - 1) * data.per_page).limit(data.per_page)

    result = await db.execute(base_query)
    cves = [c.to_dict() for c in result.scalars().all()]

    return {
        "cves": cves,
        "total": total,
        "page": data.page,
        "per_page": data.per_page,
        "pages": (total + data.per_page - 1) // data.per_page if data.per_page else 0,
    }


class PQLSearchRequest(BaseModel):
    """Search CVEs using PQL (Policy Query Language)."""
    pql: str
    page: int = 1
    per_page: int = 50
    sort_by: str = "published_date"
    sort_order: str = "desc"


@router.post("/search/pql")
async def pql_search(
    data: PQLSearchRequest,
    db: AsyncSession = Depends(get_db),
):
    """Search CVEs using PQL (Policy Query Language).

    Examples:
      vendor:fortinet AND severity:CRITICAL,HIGH
      (vendor:~"(?i)forti" OR description:~"(?i)fortinet") AND cvss:>=7.0
      kev:true AND NOT severity:LOW
    """
    if not data.pql.strip():
        return {"error": "PQL query cannot be empty", "cves": [], "total": 0}

    # Parse PQL to conditions dict
    try:
        conditions = parse_pql_to_conditions(data.pql)
        if not conditions:
            return {"error": "PQL query parsed to empty conditions", "cves": [], "total": 0}
    except Exception as e:
        logger.error(f"PQL parse failed: {e}")
        return {"error": f"Invalid PQL syntax: {str(e)}", "cves": [], "total": 0}

    # Translate to SQL
    base_query = select(CVE)
    try:
        sql_filter = condition_to_sql_filter(CVE, conditions)
        if sql_filter is not None:
            base_query = base_query.where(sql_filter)
    except Exception as e:
        logger.error(f"PQL to SQL translation failed: {e}")
        return {"error": f"Query translation error: {str(e)}", "cves": [], "total": 0}

    # Count
    count_query = select(func.count()).select_from(base_query.subquery())
    total = (await db.execute(count_query)).scalar() or 0

    # Sort
    sort_column = getattr(CVE, data.sort_by, CVE.published_date)
    if data.sort_order == "asc":
        base_query = base_query.order_by(asc(sort_column))
    else:
        base_query = base_query.order_by(desc(sort_column))

    # Paginate
    base_query = base_query.offset((data.page - 1) * data.per_page).limit(data.per_page)

    result = await db.execute(base_query)
    cves = [c.to_dict() for c in result.scalars().all()]

    return {
        "cves": cves,
        "total": total,
        "page": data.page,
        "per_page": data.per_page,
        "pages": (total + data.per_page - 1) // data.per_page if data.per_page else 0,
        "pql": data.pql,
        "parsed_conditions": conditions,
    }
