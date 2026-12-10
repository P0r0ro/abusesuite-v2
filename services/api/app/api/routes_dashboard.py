"""Dashboard API routes – overview stats and init controls."""

from __future__ import annotations

from fastapi import APIRouter, Depends, UploadFile, File
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import defer
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.cve import CVE
from app.models.alert_log import AlertLog
from app.engine.rule_loader import get_rules

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/overview")
async def dashboard_overview(db: AsyncSession = Depends(get_db)):
    """Get dashboard overview statistics."""
    from datetime import datetime
    today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)

    total_cves = (await db.execute(select(func.count()).select_from(CVE))).scalar() or 0
    today_alerts = (await db.execute(
        select(func.count()).select_from(AlertLog).where(AlertLog.sent_at >= today_start)
    )).scalar() or 0
    active_filters = sum(1 for r in get_rules() if r.get("enabled", True))
    kev_count = (await db.execute(
        select(func.count()).select_from(CVE).where(CVE.kev_flag == True)
    )).scalar() or 0

    # Severity distribution
    severity_result = await db.execute(
        select(CVE.severity, func.count()).group_by(CVE.severity)
    )
    severity_dist = {row[0] or "UNKNOWN": row[1] for row in severity_result.all()}

    # Source distribution
    source_result = await db.execute(
        select(CVE.source, func.count()).group_by(CVE.source)
    )
    source_dist = {row[0] or "UNKNOWN": row[1] for row in source_result.all()}

    # Recent CVEs
    recent_result = await db.execute(
        select(CVE).options(defer(CVE.raw_json), defer(CVE.identity_candidates))
        .order_by(CVE.first_seen.desc()).limit(10)
    )
    recent_cves = [c.to_dict() for c in recent_result.scalars().all()]

    # Recent alerts
    recent_alerts_result = await db.execute(
        select(AlertLog).order_by(AlertLog.sent_at.desc()).limit(10)
    )
    recent_alerts = [a.to_dict() for a in recent_alerts_result.scalars().all()]

    return {
        "total_cves": total_cves,
        "today_alerts": today_alerts,
        "active_filters": active_filters,
        "kev_count": kev_count,
        "severity_distribution": severity_dist,
        "source_distribution": source_dist,
        "recent_cves": recent_cves,
        "recent_alerts": recent_alerts,
    }


@router.post("/initialize-db")
async def initialize_database():
    """Trigger bulk import of CVEs from NVD, CISA KEV, and RedHat.

    NOTE: MITRE is excluded from API init (use the upload mechanism instead).
    """
    from app.tasks.init_tasks import initialize_database as init_db_task
    task = init_db_task.delay()
    return {
        "message": "Database initialization started (NVD + CISA KEV + RedHat). Use Upload for MITRE data.",
        "task_id": task.id,
    }


class LocalInitRequest(BaseModel):
    mitre_dir: Optional[str] = None
    nvd_dir: Optional[str] = None


def _inside_data_dir(path: str | None) -> str | None:
    """Local mirrors must live under DATA_DIR (shared by api and worker)."""
    import os
    from fastapi import HTTPException
    if not path:
        return None
    base = os.path.realpath(settings.data_dir)
    full = os.path.realpath(os.path.join(base, path))
    if not (full == base or full.startswith(base + os.sep)):
        raise HTTPException(400, f"Path must be inside {settings.data_dir}")
    if not os.path.isdir(full):
        raise HTTPException(400, "Directory not found")
    return full


@router.post("/initialize-db-local")
async def initialize_database_local(data: LocalInitRequest):
    """Import a cvelistV5 checkout placed under DATA_DIR (e.g. cvelistV5/cves)."""
    from app.tasks.init_tasks import initialize_database_local as init_local_task
    mitre_dir = _inside_data_dir(data.mitre_dir)
    nvd_dir = _inside_data_dir(data.nvd_dir)
    task = init_local_task.delay(mitre_dir=mitre_dir, nvd_dir=nvd_dir)
    return {"message": "Local database initialization started", "task_id": task.id, "mitre_dir": mitre_dir}


MAX_UPLOAD_BYTES = 3 * 1024**3


@router.post("/upload-mitre")
async def upload_mitre_data(file: UploadFile = File(...)):
    """Upload a cvelistV5 ZIP. Streamed to the shared data volume so the
    worker container can read it (the old /tmp location was per-container)."""
    import os
    import uuid
    from fastapi import HTTPException

    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(400, "Upload a .zip of the cvelistV5 cves/ directory")
    upload_dir = os.path.join(settings.data_dir, "uploads")
    os.makedirs(upload_dir, exist_ok=True)
    dest = os.path.join(upload_dir, f"mitre-{uuid.uuid4().hex}.zip")
    size = 0
    with open(dest, "wb") as out:
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                out.close()
                os.unlink(dest)
                raise HTTPException(413, "File too large")
            out.write(chunk)

    from app.tasks.init_tasks import initialize_database_upload as upload_task
    task = upload_task.delay(file_path=dest)
    return {"message": f"MITRE upload received ({size} bytes)", "task_id": task.id, "filename": file.filename}


@router.post("/trigger-scan")
async def trigger_scan():
    """Manually trigger a CVE scan cycle."""
    from app.tasks.cve_tasks import run_cve_scan
    task = run_cve_scan.delay()
    return {
        "message": "CVE scan triggered",
        "task_id": task.id,
    }


@router.get("/task-status/{task_id}")
async def get_task_status(task_id: str):
    """Check status of an async task (init, scan, etc.)."""
    from app.tasks.celery_app import celery_app
    result = celery_app.AsyncResult(task_id)
    return {
        "task_id": task_id,
        "status": result.status,
        "result": (result.result if not isinstance(result.result, BaseException) else str(result.result))
                  if result.ready() else (result.info if isinstance(result.info, dict) else None),
    }


class ClearDataRequest(BaseModel):
    clear_alerts: bool = True
    clear_health_reports: bool = True
    clear_cves: bool = False
    clear_knowledge_articles: bool = False


@router.post("/clear-data")
async def clear_old_data(data: ClearDataRequest, db: AsyncSession = Depends(get_db)):
    """Clear old data from the database while preserving filter rules and config.

    Use this for a clean start after updates without losing your filter rules.
    """
    from sqlalchemy import delete as sql_delete
    cleared = []

    if data.clear_alerts:
        await db.execute(sql_delete(AlertLog))
        cleared.append("alerts")

    if data.clear_health_reports:
        try:
            from app.models.health_report import HealthReport
            await db.execute(sql_delete(HealthReport))
            cleared.append("health_reports")
        except Exception:
            cleared.append("health_reports (skipped — table may not exist)")

    if data.clear_cves:
        await db.execute(sql_delete(CVE))
        cleared.append("cves")

    if data.clear_knowledge_articles:
        try:
            from app.models.knowledge_article import KnowledgeArticle
            await db.execute(sql_delete(KnowledgeArticle))
            cleared.append("knowledge_articles")
        except Exception:
            cleared.append("knowledge_articles (skipped)")

    await db.commit()

    return {
        "message": f"Cleared: {', '.join(cleared)}",
        "cleared": cleared,
    }

