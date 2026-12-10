"""CVE scanning and CPE dictionary sync Celery tasks."""

from __future__ import annotations

import asyncio
import gzip
import logging
import time
import traceback
import xml.etree.ElementTree as ET
from io import BytesIO

from app.tasks.celery_app import celery_app
from app.config import settings

logger = logging.getLogger(__name__)


def _run_async(coro):
    """Run an async coroutine from sync Celery task."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _alert_dict(row, cve_data) -> dict:
    """Alerts carry the merged, display-ready record from the DB."""
    return {
        "cve_id": cve_data.cve_id,
        "vendor": (row.vendor_label or row.vendor) if row else cve_data.vendor,
        "product": (row.product_label or row.product) if row else cve_data.product,
        "description": row.description if row else cve_data.description,
        "severity": row.severity if row else cve_data.severity,
        "cvss_score": row.cvss_score if row else cve_data.cvss_score,
        "source": row.source if row else cve_data.source,
        "sources": (row.sources if row else cve_data.sources) or [],
        "published_date": (row.published_date or cve_data.published_date).isoformat()
            if (row and row.published_date) or cve_data.published_date else None,
        "kev_flag": row.kev_flag if row else cve_data.kev_flag,
        "cvss_scores": (row.cvss_scores if row else cve_data.cvss_scores) or {},
    }


def _make_task_session():
    """Create a fresh async engine + session factory for Celery tasks.

    The global async_session from database.py is bound to the FastAPI event loop.
    Celery workers run _run_async() on a NEW event loop, so we need a fresh engine
    that isn't tied to any previous loop.
    """
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker

    task_engine = create_async_engine(
        settings.database_url,
        echo=False,
        pool_size=5,
        max_overflow=10,
        pool_pre_ping=True,
        pool_recycle=300,
    )
    task_session = async_sessionmaker(task_engine, class_=AsyncSession, expire_on_commit=False)
    return task_engine, task_session


@celery_app.task(
    bind=True,
    name="app.tasks.cve_tasks.run_cve_scan",
    max_retries=3,
    default_retry_delay=60,
    acks_late=True,
)
def run_cve_scan(self):
    """Scheduled task: Run the full CVE pipeline cycle.

    1. Fetch CVEs from all 4 sources (NVD, CISA KEV, MITRE, RedHat)
    2. Push to Redis pool
    3. Apply filter rules
    4. Dedup against database (merge multi-source data)
    5. Send alerts for new matching CVEs
    """
    logger.info("Starting CVE scan cycle")

    async def _scan():
        from app.engine.pipeline import CVEPipeline, acquire_pipeline_lock, release_pipeline_lock

        owner = f"scan:{self.request.id}"
        if not await acquire_pipeline_lock(owner):
            logger.info("Another scan/init is running; skipping this cycle")
            return {"skipped": "pipeline busy"}

        pipeline = CVEPipeline()
        task_engine, task_session = _make_task_session()

        async with task_session() as session:
            try:
                result = await pipeline.run_full_cycle(session)

                new_cves = result.get("new_cves", [])
                matches = result.get("matches", [])
                logger.info(f"Pipeline result: {len(new_cves)} new CVEs to alert")

                # Build rule name lookup from matches
                rule_names = {}
                for m in matches:
                    rule_names[m["cve_id"]] = m.get("rule_name", "")

                scan_summary = await notify_matches(
                    session, new_cves, result.get("modified_cves", []), rule_names,
                    all_new_cves=result.get("all_new_cves", []))
                scan_summary.update({
                    "total_fetched": result.get("total_fetched", 0),
                    "filtered": result.get("filtered_count", 0),
                    "existing": result.get("existing_count", 0),
                    "total_new_stored": result.get("total_new_stored", 0),
                })
                await send_summary_and_record(session, scan_summary)
                return {k: v for k, v in scan_summary.items() if not k.startswith("_")}

            except Exception as e:
                logger.error(
                    f"CVE scan failed: {type(e).__name__}: {e}\n"
                    f"Traceback: {traceback.format_exc()}"
                )
                await session.rollback()
                raise
            finally:
                await release_pipeline_lock(owner)
                await task_engine.dispose()

    try:
        result = _run_async(_scan())
        logger.info(f"CVE scan complete: {result}")
        return result
    except Exception as exc:
        logger.error(f"CVE scan failed, retrying: {type(exc).__name__}: {exc}")
        raise self.retry(exc=exc)


# ── CPE Dictionary Sync ─────────────────────────────────────────────────────

CPE_DICT_URL = "https://nvd.nist.gov/feeds/xml/cpe/dictionary/official-cpe-dictionary_v2.3.xml.gz"
CPE_API_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
CPE_NS = "{http://cpe.mitre.org/dictionary/2.0}"
CPE23_NS = "{http://scap.nist.gov/schema/cpe-extension/2.3}"


def _parse_cpe23_uri(cpe_uri: str):
    """Parse vendor and product from a CPE 2.3 URI string.

    Format: cpe:2.3:part:vendor:product:version:...
    Returns (vendor, product) or (None, None).
    """
    parts = cpe_uri.split(":")
    if len(parts) >= 5:
        vendor = parts[3] if parts[3] not in ("*", "-", "") else None
        product = parts[4] if parts[4] not in ("*", "-", "") else None
        return vendor, product
    return None, None


@celery_app.task(
    bind=True,
    name="app.tasks.cve_tasks.sync_cpe_dictionary",
    max_retries=2,
    default_retry_delay=300,
    acks_late=True,
)
def sync_cpe_dictionary(self, use_api: bool = False):
    """Download and sync the NVD CPE Dictionary into the local Vendor/Product tables.

    Two modes:
    - XML mode (default): Downloads official-cpe-dictionary_v2.3.xml.gz (~30MB)
      and parses it using streaming XML. Fast, complete, one-shot.
    - API mode (use_api=True): Uses NVD CPE API 2.0 with pagination.
      Slower but works if XML feed is unavailable.

    This task is idempotent — re-running it will only add new entries.
    """
    logger.info("Starting CPE Dictionary sync...")
    start = time.time()

    async def _fetch_cpe_via_xml():
        """Download and parse the XML CPE dictionary.

        NOTE: NVD deprecated the XML feed in 2024. This may return 403.
        If it fails, the caller falls back to _fetch_cpe_via_api() automatically.
        """
        import httpx

        logger.info(f"CPE sync: downloading XML dictionary from {CPE_DICT_URL}")
        async with httpx.AsyncClient(timeout=120.0, follow_redirects=True) as client:
            headers = {"User-Agent": "AbuseCVE/1.0"}
            if settings.nvd_api_key:
                headers["apiKey"] = settings.nvd_api_key
            resp = await client.get(CPE_DICT_URL, headers=headers)
            resp.raise_for_status()

        logger.info(f"CPE sync: downloaded {len(resp.content)} bytes, decompressing...")
        xml_data = gzip.decompress(resp.content)
        logger.info(f"CPE sync: decompressed to {len(xml_data)} bytes, parsing...")

        # Stream-parse the XML to avoid loading full tree into memory
        vendor_products = set()
        for event, elem in ET.iterparse(BytesIO(xml_data), events=("end",)):
            if elem.tag == f"{CPE23_NS}cpe23-item":
                cpe_name = elem.get("name", "")
                vendor, product = _parse_cpe23_uri(cpe_name)
                if vendor and product:
                    vendor_products.add((vendor.lower(), product.lower()))
                elem.clear()
            elif elem.tag == f"{CPE_NS}cpe-item":
                child = elem.find(f"{CPE23_NS}cpe23-item")
                if child is not None:
                    cpe_name = child.get("name", "")
                    vendor, product = _parse_cpe23_uri(cpe_name)
                    if vendor and product:
                        vendor_products.add((vendor.lower(), product.lower()))
                elem.clear()

        logger.info(f"CPE sync (XML): {len(vendor_products)} unique vendor:product pairs")
        return list(vendor_products)

    async def _fetch_cpe_via_api():
        """Fetch CPE entries via the NVD API 2.0 with pagination."""
        import httpx

        vendor_products = set()
        start_index = 0
        results_per_page = 5000
        total = None

        async with httpx.AsyncClient(timeout=120.0) as client:
            while True:
                params = {
                    "resultsPerPage": results_per_page,
                    "startIndex": start_index,
                }
                headers = {}
                if settings.nvd_api_key:
                    headers["apiKey"] = settings.nvd_api_key

                resp = await client.get(CPE_API_URL, params=params, headers=headers)
                resp.raise_for_status()
                data = resp.json()

                if total is None:
                    total = data.get("totalResults", 0)
                    logger.info(f"CPE sync (API): {total} total CPE entries")

                products = data.get("products", [])
                if not products:
                    break

                for item in products:
                    cpe = item.get("cpe", {})
                    cpe_name = cpe.get("cpeName", "")
                    vendor, product = _parse_cpe23_uri(cpe_name)
                    if vendor and product:
                        vendor_products.add((vendor.lower(), product.lower()))

                start_index += len(products)
                logger.info(f"CPE sync (API): {start_index}/{total} processed")

                if start_index >= total:
                    break

                # Rate limit: NVD allows 5 requests/30s without key, 50/30s with key
                await asyncio.sleep(0.6 if settings.nvd_api_key else 6.0)

        logger.info(f"CPE sync (API): {len(vendor_products)} unique vendor:product pairs")
        return list(vendor_products)

    async def _sync():
        from sqlalchemy import select
        from sqlalchemy.dialects.postgresql import insert as pg_insert
        from app.models.vendor_product import Vendor, Product, CPESyncStatus
        from datetime import datetime

        task_engine, task_session = _make_task_session()
        try:
            async with task_session() as session:
                # Mark sync as running
                sync_status = CPESyncStatus(
                    status="running",
                    last_sync_at=datetime.utcnow(),
                )
                session.add(sync_status)
                await session.commit()
                sync_id = sync_status.id

                try:
                    if use_api:
                        vendor_products = await _fetch_cpe_via_api()
                    else:
                        # Try XML first, fall back to API if XML feed is deprecated (403)
                        try:
                            vendor_products = await _fetch_cpe_via_xml()
                        except Exception as xml_err:
                            logger.warning(f"CPE XML feed failed ({xml_err}), falling back to API mode...")
                            vendor_products = await _fetch_cpe_via_api()

                    logger.info(f"CPE sync: parsed {len(vendor_products)} unique vendor:product pairs")

                    # Deduplicate and batch-insert vendors
                    unique_vendors = set()
                    for v, p in vendor_products:
                        if v:
                            unique_vendors.add(v)

                    # Insert vendors (ON CONFLICT DO NOTHING)
                    vendor_batch_size = 500
                    vendor_list = sorted(unique_vendors)
                    for i in range(0, len(vendor_list), vendor_batch_size):
                        chunk = vendor_list[i:i + vendor_batch_size]
                        values = [{"name": v, "is_cpe_source": True} for v in chunk]
                        stmt = pg_insert(Vendor).values(values).on_conflict_do_nothing(
                            index_elements=["name"]
                        )
                        await session.execute(stmt)
                    await session.commit()

                    # Build vendor name → id lookup
                    result = await session.execute(select(Vendor.name, Vendor.id))
                    vendor_id_map = {row[0]: row[1] for row in result.all()}

                    # Insert products (ON CONFLICT DO NOTHING on vendor_id + name)
                    product_batch_size = 500
                    product_entries = []
                    seen_product_keys = set()
                    for v, p in vendor_products:
                        if not v or not p:
                            continue
                        vid = vendor_id_map.get(v)
                        if not vid:
                            continue
                        key = (vid, p)
                        if key in seen_product_keys:
                            continue
                        seen_product_keys.add(key)
                        product_entries.append({
                            "name": p,
                            "vendor_id": vid,
                            "is_cpe_source": True,
                        })

                    for i in range(0, len(product_entries), product_batch_size):
                        chunk = product_entries[i:i + product_batch_size]
                        stmt = pg_insert(Product).values(chunk).on_conflict_do_nothing(
                            constraint="uq_product_vendor_name"
                        )
                        await session.execute(stmt)
                        if (i // product_batch_size) % 20 == 0:
                            await session.commit()
                            logger.info(f"CPE sync: inserted products batch {i}/{len(product_entries)}")

                    await session.commit()

                    duration = int(time.time() - start)

                    # Update sync status
                    sync_rec = (await session.execute(
                        select(CPESyncStatus).where(CPESyncStatus.id == sync_id)
                    )).scalar_one()
                    sync_rec.status = "completed"
                    sync_rec.total_vendors = len(unique_vendors)
                    sync_rec.total_products = len(product_entries)
                    sync_rec.duration_seconds = duration
                    await session.commit()

                    result_summary = {
                        "vendors": len(unique_vendors),
                        "products": len(product_entries),
                        "duration_seconds": duration,
                    }
                    logger.info(f"CPE Dictionary sync complete: {result_summary}")
                    return result_summary

                except Exception as e:
                    # Mark sync as failed
                    try:
                        sync_rec = (await session.execute(
                            select(CPESyncStatus).where(CPESyncStatus.id == sync_id)
                        )).scalar_one_or_none()
                        if sync_rec:
                            sync_rec.status = "failed"
                            sync_rec.error_message = f"{type(e).__name__}: {str(e)[:500]}"
                            sync_rec.duration_seconds = int(time.time() - start)
                            await session.commit()
                    except Exception:
                        pass
                    raise
        finally:
            await task_engine.dispose()

    try:
        result = _run_async(_sync())
        logger.info(f"CPE Dictionary sync complete: {result}")
        from app.engine.identity import catalog as identity_catalog
        identity_catalog.invalidate()  # next resolution reloads the fresh Golden List
        return result
    except Exception as exc:
        logger.error(f"CPE Dictionary sync failed: {type(exc).__name__}: {exc}\n{traceback.format_exc()}")
        raise self.retry(exc=exc)


# ── Identity recompute (vendor/product for every stored CVE) ─────────────────

@celery_app.task(
    bind=True,
    name="app.tasks.cve_tasks.recompute_identity",
    acks_late=True,
)
def recompute_identity(self, batch_size: int = 1000, only_weak: bool = False, use_llm: bool = False):
    """Re-resolve vendor/product for stored CVEs with the v2 identity engine.

    * Legacy rows are seeded from their stored raw_json, CPE list and
      'Vendor Product' strings (see dedup._seed_legacy_candidates).
    * only_weak: restrict to rows whose evidence rank is below 50 (heuristics).
    * use_llm: for rows still without structured evidence, ask the configured
      LLM and store its answer as a low-rank candidate.

    Progress is reported through the Celery task state (PROGRESS meta).
    """
    from sqlalchemy import func, or_, select

    from app.engine import identity
    from app.engine.dedup import _seed_legacy_candidates, apply_identity
    from app.models.cve import CVE

    async def _run():
        task_engine, task_session = _make_task_session()
        changed = processed = 0
        try:
            async with task_session() as session:
                await identity.catalog.load_async(session, force=True)
                where = []
                if only_weak:
                    where.append(or_(CVE.extraction_rank.is_(None), CVE.extraction_rank < 50))
                total = (await session.execute(select(func.count(CVE.id)).where(*where))).scalar_one()

            last_id = 0
            while True:
                async with task_session() as session:
                    rows = (await session.execute(
                        select(CVE).where(CVE.id > last_id, *where).order_by(CVE.id).limit(batch_size)
                    )).scalars().all()
                    if not rows:
                        break
                    for row in rows:
                        before = (row.vendor, row.product)
                        stored = _seed_legacy_candidates(row, row.identity_candidates or {})
                        if use_llm and not any(
                            c.rank >= 80 for c in identity.flatten_stored(stored)
                        ) and row.description:
                            from app.services.llm_extraction_service import extract_with_llm
                            res = await extract_with_llm(row.description)
                            if res.vendor or res.product:
                                stored = identity.merge_stored(stored, "LLM", [identity.Candidate(
                                    identity.candidates.vendor_key(res.vendor),
                                    identity.candidates.product_key(res.product),
                                    None, None, "llm", identity.candidates.RANK_LLM)])
                        apply_identity(row, stored)
                        if (row.vendor, row.product) != before:
                            changed += 1
                    processed += len(rows)
                    last_id = rows[-1].id
                    await session.commit()
                self.update_state(state="PROGRESS", meta={
                    "processed": processed, "total": total, "changed": changed})
                logger.info("recompute_identity: %d/%d processed, %d changed", processed, total, changed)
        finally:
            await task_engine.dispose()
        return {"processed": processed, "changed": changed}

    return _run_async(_run())


# ── MITRE backfill (vendor/product evidence for CVEs NVD has not analysed) ───

@celery_app.task(
    bind=True,
    name="app.tasks.cve_tasks.backfill_identity_from_mitre",
    acks_late=True,
)
def backfill_identity_from_mitre(self, zip_path: str = None, batch_size: int = 1000):
    """Stream the full cvelistV5 archive and merge its vendor/product evidence
    into stored CVEs (see app.engine.identity_backfill). Downloads the archive
    when no zip_path is given. Memory stays at one batch of records."""
    import os
    import tempfile

    import httpx

    from app.engine import identity
    from app.engine.identity_backfill import enrich_batch, iter_cvelist_zip
    from app.engine.sources.mitre_cvelistv5 import FULL_ZIP_URL

    async def _download() -> str:
        fd, path = tempfile.mkstemp(suffix=".zip")
        async with httpx.AsyncClient(timeout=3600.0, follow_redirects=True) as client:
            async with client.stream("GET", FULL_ZIP_URL) as resp:
                resp.raise_for_status()
                with os.fdopen(fd, "wb") as out:
                    async for chunk in resp.aiter_bytes(1 << 20):
                        out.write(chunk)
        logger.info("backfill_identity_from_mitre: archive downloaded (%d MB)", os.path.getsize(path) >> 20)
        return path

    async def _run():
        path = zip_path or await _download()
        task_engine, task_session = _make_task_session()
        seen = matched = changed = 0
        try:
            async with task_session() as session:
                await identity.catalog.load_async(session, force=True)

            async def flush(batch):
                nonlocal matched, changed
                async with task_session() as session:
                    m, c = await enrich_batch(session, batch)
                    await session.commit()
                matched += m
                changed += c

            batch: dict = {}
            for cve_id, record in iter_cvelist_zip(path):
                batch[cve_id] = record
                seen += 1
                if len(batch) >= batch_size:
                    await flush(batch)
                    batch = {}
                    if seen % 10000 == 0:
                        self.update_state(state="PROGRESS", meta={"seen": seen, "matched": matched, "changed": changed})
                        logger.info("backfill_identity_from_mitre: %d read, %d matched, %d changed", seen, matched, changed)
            if batch:
                await flush(batch)
        finally:
            await task_engine.dispose()
            if not zip_path and os.path.exists(path):
                os.unlink(path)
        logger.info("backfill_identity_from_mitre done: %d read, %d matched, %d changed", seen, matched, changed)
        return {"read": seen, "matched": matched, "changed": changed}

    return _run_async(_run())


# ── Telling people about matches ─────────────────────────────────────────────

async def notify_matches(session, new_cves, modified, rule_names, all_new_cves=()):
    """Handle the CVEs a scan matched: mark them alerted, e-mail one alert per
    CVE (MAIL_CVE_ALERTS) and dispatch integrations. With per-CVE e-mails off,
    the matches are kept for the scan summary, which then is the notification.
    Returns the counts for the summary plus private ``_`` keys used by
    send_summary_and_record. The caller commits."""
    from datetime import datetime

    from sqlalchemy import select
    from sqlalchemy import update as sql_update

    from app.engine.alert_changes import snapshot
    from app.models.alert_log import AlertLog
    from app.models.cve import CVE
    from app.services.smtp_service import send_cve_alert

    from app.services import mail_switches

    per_cve = (await mail_switches.current(session))["cve_alerts"]
    sent = failed = updated_sent = 0
    pending = []        # (cve_id, rule_name, is_new, note) waiting for the summary
    summary_new, summary_updated = [], []

    rows = {}
    if new_cves:
        rows = {r.cve_id: r for r in (await session.execute(
            select(CVE).where(CVE.cve_id.in_([c.cve_id for c in new_cves]))
        )).scalars()}
    for cve_data in new_cves:
        row = rows.get(cve_data.cve_id)
        cve_dict = _alert_dict(row, cve_data)
        rule_name = rule_names.get(cve_data.cve_id, "")
        summary_new.append({**cve_dict, "rule": rule_name})
        if per_cve:
            try:
                res = await send_cve_alert(cve_dict, rule_name=rule_name)
                status, err = res.get("status", "unknown"), res.get("error")
            except Exception as e:  # noqa: BLE001
                status, err = "failed", f"{type(e).__name__}: {str(e)[:500]}"
                logger.error(f"Alert exception for {cve_data.cve_id}: {err}\n{traceback.format_exc()}")
            if status == "sent":
                sent += 1
            else:
                failed += 1
                logger.error(f"Alert failed for {cve_data.cve_id}: {err or 'unknown error'}")
            session.add(AlertLog(cve_id=cve_data.cve_id, sent_at=datetime.utcnow(),
                                 recipient=settings.alert_recipients, status=status, error_message=err,
                                 rule_name=rule_name, is_new_cve=True))
        else:
            pending.append((cve_data.cve_id, rule_name, True, None))

        await session.execute(
            sql_update(CVE).where(CVE.cve_id == cve_data.cve_id)
            .values(alert_sent=True, alert_snapshot=snapshot(row) if row else None))
        try:
            from app.services.webhook_service import dispatch_to_all_integrations
            await dispatch_to_all_integrations(session, cve_dict, rule_name=rule_name)
        except Exception as ie:  # noqa: BLE001
            logger.warning(f"Integration dispatch failed for {cve_data.cve_id}: {ie}")

    # Alerted CVEs that changed materially, for rules with alert_on_modified.
    if modified:
        mrows = {r.cve_id: r for r in (await session.execute(
            select(CVE).where(CVE.cve_id.in_([m["cve"].cve_id for m in modified]))
        )).scalars()}
        for m in modified:
            row = mrows.get(m["cve"].cve_id)
            if row is None:
                continue
            cve_dict = _alert_dict(row, m["cve"])
            changes_txt = "; ".join(f"{c['field']}: {c['before']} -> {c['after']}" for c in m["changes"])
            summary_updated.append({**cve_dict, "rule": m["rule_name"], "changes": changes_txt})
            if per_cve:
                try:
                    res = await send_cve_alert(cve_dict, rule_name=m["rule_name"], changes=m["changes"])
                    status, err = res.get("status", "unknown"), res.get("error")
                except Exception as e:  # noqa: BLE001
                    status, err = "failed", f"{type(e).__name__}: {str(e)[:500]}"
                if status == "sent":
                    updated_sent += 1
                else:
                    failed += 1
                    logger.error(f"Update alert failed for {row.cve_id}: {err}")
                session.add(AlertLog(
                    cve_id=row.cve_id, sent_at=datetime.utcnow(), recipient=settings.alert_recipients,
                    status=status, error_message=err if status != "sent" else f"Updated: {changes_txt}",
                    rule_name=m["rule_name"], is_new_cve=False))
            else:
                pending.append((row.cve_id, m["rule_name"], False, f"Updated: {changes_txt}"))
            row.alert_snapshot = m["snapshot"]

    # New CVEs that matched no rule are logged as "stored" so the Alerts page
    # shows every incoming CVE.
    alerted_ids = {c.cve_id for c in new_cves}
    for cve_data in all_new_cves:
        if cve_data.cve_id not in alerted_ids:
            session.add(AlertLog(cve_id=cve_data.cve_id, sent_at=datetime.utcnow(), recipient=None,
                                 status="stored", error_message=None, rule_name=None, is_new_cve=True))
    await session.commit()

    return {
        "matched_new": len(summary_new),
        "matched_updated": len(summary_updated),
        "new_alerted": sent,
        "updated_alerted": updated_sent,
        "alerts_failed": failed,
        "_new": summary_new,
        "_updated": summary_updated,
        "_pending": pending,
    }


async def send_summary_and_record(session, scan_summary: dict) -> None:
    """Send the scan summary (MAIL_SCAN_SUMMARY). When per-CVE e-mails are off,
    record the matched CVEs as sent or failed according to the summary, and
    count them in the returned summary."""
    from datetime import datetime

    from app.models.alert_log import AlertLog
    from app.services.smtp_service import send_scan_summary

    try:
        from app.services import mail_switches
        res = await send_scan_summary(scan_summary, matched_cves=scan_summary["_new"],
                                      updated_cves=scan_summary["_updated"],
                                      switches=await mail_switches.current(session))
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Scan summary email failed: {e}")
        res = {"status": "failed", "error": f"{type(e).__name__}: {str(e)[:500]}"}

    pending = scan_summary["_pending"]
    if not pending:
        return
    status, err = res.get("status"), res.get("error")
    if status == "skipped":
        status, err = "stored", "Not e-mailed: CVE alerts and the scan summary are turned off"
    elif status != "sent":
        status, err = "failed", f"Scan summary not sent: {err or 'unknown error'}"
    for cve_id, rule_name, is_new, note in pending:
        session.add(AlertLog(cve_id=cve_id, sent_at=datetime.utcnow(),
                             recipient=settings.alert_recipients if status != "stored" else None,
                             status=status, error_message=err if status != "sent" else note,
                             rule_name=rule_name, is_new_cve=is_new))
        if status == "sent":
            scan_summary["new_alerted" if is_new else "updated_alerted"] += 1
        elif status == "failed":
            scan_summary["alerts_failed"] += 1
    await session.commit()
