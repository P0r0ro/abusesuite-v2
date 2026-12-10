"""DB initialization Celery tasks – bulk import ALL past CVEs."""

from __future__ import annotations

import asyncio
import logging

from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)


def _run_async(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


async def _locked_run(owner: str, work):
    """Run ``work(session)`` with a per-task engine while holding the pipeline lock."""
    from app.engine.pipeline import acquire_pipeline_lock, release_pipeline_lock
    from app.tasks.cve_tasks import _make_task_session

    if not await acquire_pipeline_lock(owner):
        raise RuntimeError("Another scan or initialization is running; try again later")
    engine, maker = _make_task_session()
    try:
        async with maker() as session:
            try:
                return await work(session)
            except Exception:
                await session.rollback()
                raise
    finally:
        await release_pipeline_lock(owner)
        await engine.dispose()


@celery_app.task(
    bind=True,
    name="app.tasks.init_tasks.initialize_database",
    max_retries=0,
    soft_time_limit=14400,   # 4 hour soft limit
    time_limit=28800,        # 8 hour hard limit
)
def initialize_database(self):
    """Bulk-import ALL past CVEs from all sources into the database.

    Downloads from NVD, MITRE CVEListV5, CISA KEV, and RedHat.
    This can take a long time, so has extended time limits.
    """
    logger.info("🗄️ Starting DB initialization (full mirror from all sources)")

    async def _init():
        from app.engine.pipeline import CVEPipeline
        return await _locked_run(f"init:{self.request.id}", CVEPipeline().initialize_db)

    try:
        result = _run_async(_init())
        logger.info(f"DB initialization complete: {result}")
        return result
    except Exception as exc:
        logger.error(f"DB initialization failed: {exc}")
        raise


@celery_app.task(
    bind=True,
    name="app.tasks.init_tasks.initialize_database_local",
    max_retries=1,
    soft_time_limit=7200,
    time_limit=14400,
)
def initialize_database_local(self, mitre_dir: str = None, nvd_dir: str = None):
    """Bulk-import CVEs from locally downloaded data directories.

    Steps:
    1. MITRE: git clone https://github.com/CVEProject/cvelistV5.git
       Pass the path to the `cves/` subdirectory.
    2. NVD: Download JSON feeds (optional)
    3. CISA KEV + RedHat: Always fetched from API (small/fast)
    """
    logger.info(f"Starting DB init from local dirs: mitre={mitre_dir}, nvd={nvd_dir}")

    async def _init():
        from app.engine.pipeline import CVEPipeline
        return await _locked_run(
            f"init-local:{self.request.id}",
            lambda session: CVEPipeline().initialize_db_from_directory(session, mitre_dir=mitre_dir, nvd_dir=nvd_dir),
        )

    try:
        result = _run_async(_init())
        logger.info(f"Local DB init complete: {result}")
        return result
    except Exception as exc:
        logger.error(f"Local DB init failed: {exc}")
        raise self.retry(exc=exc)


@celery_app.task(
    bind=True,
    name="app.tasks.init_tasks.initialize_database_upload",
    max_retries=1,
    acks_late=True,
)
def initialize_database_upload(self, file_path: str):
    """Process uploaded MITRE CVE data file (ZIP).

    Called after user uploads a MITRE cvelistV5 ZIP through the UI.
    """
    logger.info(f"Starting MITRE upload processing: {file_path}")

    async def _upload():
        import os
        from app.engine.pipeline import CVEPipeline
        try:
            return await _locked_run(
                f"upload:{self.request.id}",
                lambda session: CVEPipeline().initialize_db_from_upload(session, file_path),
            )
        finally:
            if os.path.exists(file_path):
                os.unlink(file_path)

    try:
        result = _run_async(_upload())
        logger.info(f"MITRE upload complete: {result}")
        return result
    except Exception as exc:
        logger.error(f"MITRE upload failed: {exc}")
        raise self.retry(exc=exc)
