"""CVE Pipeline – orchestrates the full fetch → pool → filter → dedup → alert flow.

Uses Redis as the log aggregation pool between stages:
1. FETCH: Pull CVEs from all 4 sources → push to Redis pool
2. FILTER: Pop from pool → apply filter rules
3. DEDUP: Check filtered CVEs against DB
4. DISPATCH: Queue new CVEs for SMTP alert
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import List, Optional, Dict, Any

import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.engine.sources.nvd import NVDSource
from app.engine.sources.cisa_kev import CISAKEVSource
from app.engine.sources.mitre_cvelistv5 import MITRECVEListSource
from app.engine.sources.redhat import RedHatSource
from app.engine.sources.base import NormalizedCVE
from app.engine.filter_engine import filter_cves
from app.engine.dedup import dedup_and_store, dedup_and_store_bulk
from app.engine.rule_loader import get_rules
from app.models.cve import CVE

logger = logging.getLogger(__name__)

POOL_KEY = "abs:pipeline:pool"
PROCESSING_KEY = "abs:pipeline:processing"
LAST_SYNC_KEY = "abs:pipeline:last_sync:{}"
LEGACY_LAST_SYNC = "abusecve:last_sync"
LOCK_KEY = "abs:pipeline:lock"
LOCK_TTL_SECONDS = 3 * 3600
PROCESS_BATCH = 500


async def acquire_pipeline_lock(owner: str) -> bool:
    """One scan/init at a time across all workers."""
    r = aioredis.from_url(settings.pool_url, decode_responses=True)
    try:
        return bool(await r.set(LOCK_KEY, owner, nx=True, ex=LOCK_TTL_SECONDS))
    finally:
        await r.aclose()


async def release_pipeline_lock(owner: str) -> None:
    r = aioredis.from_url(settings.pool_url, decode_responses=True)
    try:
        if await r.get(LOCK_KEY) == owner:
            await r.delete(LOCK_KEY)
    finally:
        await r.aclose()


class CVEPipeline:
    """Orchestrates the full CVE processing pipeline."""

    def __init__(self):
        self.nvd = NVDSource()
        self.kev = CISAKEVSource()
        self.mitre = MITRECVEListSource()
        self.redhat = RedHatSource()

    async def _get_redis(self) -> aioredis.Redis:
        return aioredis.from_url(settings.pool_url, decode_responses=True)

    def _serialize_cve(self, cve: NormalizedCVE) -> str:
        """Serialize a NormalizedCVE to JSON string for Redis."""
        return json.dumps({
            "cve_id": cve.cve_id,
            "vendor": cve.vendor,
            "product": cve.product,
            "description": cve.description,
            "severity": cve.severity,
            "cvss_score": cve.cvss_score,
            "cvss_vector": cve.cvss_vector,
            "source": cve.source,
            "sources": cve.sources,
            "published_date": cve.published_date.isoformat() if cve.published_date else None,
            "modified_date": cve.modified_date.isoformat() if cve.modified_date else None,
            "kev_flag": cve.kev_flag,
            "cpe_names": cve.cpe_names,
            "references": cve.references,
            "raw_json": cve.raw_json,
            "cvss_scores": cve.cvss_scores,
            "weaknesses": cve.weaknesses,
            "affected_products": cve.affected_products,
            "kev_added": cve.kev_added.isoformat() if cve.kev_added else None,
        })

    def _deserialize_cve(self, raw: str) -> Optional[NormalizedCVE]:
        """Deserialize a JSON string from Redis back to NormalizedCVE."""
        try:
            data = json.loads(raw)
            pub_date = None
            if data.get("published_date"):
                pub_date = datetime.fromisoformat(data["published_date"])
            mod_date = None
            if data.get("modified_date"):
                mod_date = datetime.fromisoformat(data["modified_date"])

            return NormalizedCVE(
                cve_id=data["cve_id"],
                vendor=data.get("vendor"),
                product=data.get("product"),
                description=data.get("description"),
                severity=data.get("severity"),
                cvss_score=data.get("cvss_score"),
                cvss_vector=data.get("cvss_vector"),
                source=data.get("source", "UNKNOWN"),
                sources=data.get("sources", []),
                published_date=pub_date,
                modified_date=mod_date,
                kev_flag=data.get("kev_flag", False),
                cpe_names=data.get("cpe_names", []),
                references=data.get("references", []),
                raw_json=data.get("raw_json"),
                cvss_scores=data.get("cvss_scores", {}),
                weaknesses=data.get("weaknesses", []),
                affected_products=data.get("affected_products", []),
                kev_added=datetime.fromisoformat(data["kev_added"]) if data.get("kev_added") else None,
            )
        except Exception as e:
            logger.warning(f"Failed to deserialize CVE from pool: {e}")
            return None

    # ── Stage 1: FETCH ────────────────────────────────────
    async def fetch_and_pool(self, since: Optional[datetime] = None) -> int:
        """Fetch from every source and push to the Redis pool.

        Each source keeps its own last-sync timestamp, advanced only when that
        source succeeded, to the time the fetch *started* (no gap for records
        modified during the fetch). A failing source is retried from the same
        point on the next run instead of silently skipping its window.
        """
        r = await self._get_redis()
        legacy = await r.get(LEGACY_LAST_SYNC)
        sources = [("NVD", self.nvd), ("CISA_KEV", self.kev), ("MITRE", self.mitre), ("REDHAT", self.redhat)]
        pooled = 0
        try:
            for name, source in sources:
                started = datetime.utcnow()
                src_since = since
                if src_since is None:
                    stamp = await r.get(LAST_SYNC_KEY.format(name)) or legacy
                    src_since = datetime.fromisoformat(stamp) if stamp else None
                try:
                    cves = await source.fetch_recent(since=src_since)
                except Exception as e:
                    logger.error(f"{name} fetch failed; will retry from {src_since}: {e}", exc_info=True)
                    continue
                if cves:
                    await r.rpush(POOL_KEY, *[self._serialize_cve(c) for c in cves])
                pooled += len(cves)
                await r.set(LAST_SYNC_KEY.format(name), started.isoformat())
                logger.info(f"Fetched {len(cves)} CVEs from {name}")
        finally:
            await r.aclose()
        logger.info(f"Pipeline FETCH: {pooled} CVEs pushed to pool")
        return pooled

    # ── Stage 2 & 3: DEDUP + FILTER ──────────────────────
    async def process_pool(self, session: AsyncSession) -> Dict[str, Any]:
        """Drain the pool into the database, then evaluate filter rules.

        Items are moved to a processing list (LMOVE) and removed only after the
        batch is committed, so a crash re-processes them instead of losing them
        (dedup is idempotent). Rules are evaluated on the merged identity, and
        alertability is decided by the row's alert_sent flag, so a retry after
        a partial failure still alerts.
        """
        r = await self._get_redis()
        all_new: List[NormalizedCVE] = []
        processed: Dict[str, NormalizedCVE] = {}
        existing_total = 0
        try:
            # Recover items left by a crashed run.
            while await r.lmove(PROCESSING_KEY, POOL_KEY, "LEFT", "RIGHT"):
                pass
            while True:
                raw_batch = []
                for _ in range(PROCESS_BATCH):
                    item = await r.lmove(POOL_KEY, PROCESSING_KEY, "LEFT", "RIGHT")
                    if item is None:
                        break
                    raw_batch.append(item)
                if not raw_batch:
                    break
                cves = [c for c in (self._deserialize_cve(x) for x in raw_batch) if c]
                new, existing = await dedup_and_store(session, cves)
                await session.commit()
                await r.delete(PROCESSING_KEY)
                all_new.extend(new)
                existing_total += existing
                for c in cves:
                    processed[c.cve_id] = c  # last version wins; identity is merged
        finally:
            await r.aclose()

        if not processed:
            logger.info("Pipeline PROCESS: pool is empty")
            return {"new_cves": [], "modified_cves": [], "all_new_cves": [], "existing_count": 0,
                    "filtered_count": 0, "total_pooled": 0, "matches": []}

        rules = [rule for rule in get_rules() if rule.get("enabled", True)]
        matches = filter_cves(list(processed.values()), rules) if rules else []
        logger.info(f"Pipeline FILTER: {len(matches)} CVEs matched {len(rules)} rules")

        alertable: List[NormalizedCVE] = []
        if matches:
            from sqlalchemy import select
            ids = list({m.cve.cve_id for m in matches})
            pending = set((await session.execute(
                select(CVE.cve_id).where(CVE.cve_id.in_(ids), CVE.alert_sent.is_(False))
            )).scalars())
            seen = set()
            for m in matches:
                if m.cve.cve_id in pending and m.cve.cve_id not in seen:
                    seen.add(m.cve.cve_id)
                    alertable.append(m.cve)

        modified = await self._modified_alerts(session, matches, rules, processed)

        return {
            "new_cves": alertable,
            "modified_cves": modified,
            "all_new_cves": all_new,
            "existing_count": existing_total,
            "filtered_count": len(matches),
            "total_pooled": len(processed),
            "total_new_stored": len(all_new),
            "matches": [
                {"cve_id": m.cve.cve_id, "rule_id": m.rule_id, "rule_name": m.rule_name}
                for m in matches
            ],
        }

    async def _modified_alerts(self, session: AsyncSession, matches, rules, processed) -> List[Dict[str, Any]]:
        """Already-alerted CVEs that changed materially and match a rule with
        alert_on_modified. Rows without a baseline get one, silently."""
        from sqlalchemy import select
        from sqlalchemy.orm import load_only
        from app.engine.alert_changes import material_changes, snapshot

        wants = {r.get("name") for r in rules if r.get("alert_on_modified")}
        rule_for: Dict[str, str] = {}
        for m in matches:
            if m.rule_name in wants:
                rule_for.setdefault(m.cve.cve_id, m.rule_name)
        if not rule_for:
            return []
        rows = (await session.execute(
            select(CVE).options(load_only(CVE.cve_id, CVE.severity, CVE.cvss_score, CVE.kev_flag, CVE.alert_snapshot))
            .where(CVE.cve_id.in_(list(rule_for)), CVE.alert_sent.is_(True))
        )).scalars().all()
        out: List[Dict[str, Any]] = []
        for row in rows:
            snap = snapshot(row)
            if row.alert_snapshot is None:
                row.alert_snapshot = snap
                continue
            changes = material_changes(row.alert_snapshot, snap)
            if changes:
                out.append({"cve": processed[row.cve_id], "rule_name": rule_for[row.cve_id],
                            "changes": changes, "snapshot": snap})
        await session.commit()
        if out:
            logger.info(f"Pipeline FILTER: {len(out)} alerted CVEs changed materially")
        return out

    # ── Full Run ──────────────────────────────────────────
    async def run_full_cycle(self, session: AsyncSession) -> Dict[str, Any]:
        """Run the complete pipeline: fetch → pool → filter → dedup."""
        pooled = await self.fetch_and_pool()
        result = await self.process_pool(session)
        result["total_fetched"] = pooled
        logger.info(
            f"Pipeline COMPLETE: fetched={pooled}, "
            f"filtered={result.get('filtered_count', 0)}, "
            f"new={len(result.get('new_cves', []))}, "
            f"existing={result.get('existing_count', 0)}"
        )
        return result

    # ── Initialize DB (bulk import from all sources) ─────
    async def initialize_db(
        self,
        session: AsyncSession,
    ) -> Dict[str, Any]:
        """Bulk-import past CVEs from NVD, CISA KEV, and RedHat into the database.

        NOTE: MITRE is excluded from API-based init (requires git clone which
        is unreliable). Use the file-upload mechanism for MITRE data instead.

        Uses streaming batch processing to avoid OOM:
        - NVD: streamed in pages of 2000, committed per page
        - KEV + RedHat: fetched then batch-committed in chunks of 5000
        """
        logger.info("DB Init: Starting bulk import from NVD + CISA KEV + RedHat (MITRE excluded)")

        total_new = 0
        total_existing = 0
        source_stats = {}

        # 1. CISA KEV first (small — ~1500 entries, always fits in memory)
        try:
            kev_cves = await self.kev.fetch_all()
            new, existing = await dedup_and_store_bulk(session, kev_cves)
            await session.commit()
            total_new += len(new)
            total_existing += existing
            source_stats["CISA_KEV"] = len(kev_cves)
            logger.info(f"DB Init: {len(kev_cves)} CVEs from CISA KEV → {len(new)} new")
        except Exception as e:
            logger.error(f"DB Init CISA failed: {e}", exc_info=True)

        # 2. NVD full mirror — STREAM in batches of 2000 to avoid OOM
        nvd_total = 0
        try:
            async for batch, fetched, total in self.nvd.fetch_all_batched():
                if batch:
                    new, existing = await dedup_and_store_bulk(session, batch)
                    await session.commit()
                    total_new += len(new)
                    total_existing += existing
                    nvd_total += len(batch)
                    logger.info(
                        f"DB Init NVD batch: {fetched}/{total} fetched, "
                        f"{len(new)} new this batch, {nvd_total} total NVD"
                    )
            source_stats["NVD"] = nvd_total
            logger.info(f"DB Init: {nvd_total} CVEs from NVD complete")
        except Exception as e:
            logger.error(f"DB Init NVD failed at {nvd_total} CVEs: {e}", exc_info=True)
            source_stats["NVD"] = f"{nvd_total} (partial, error: {e})"

        # 3. RedHat — fetch then batch-commit
        try:
            redhat_cves = await self.redhat.fetch_all()
            batch_size = 5000
            redhat_new = 0
            for i in range(0, len(redhat_cves), batch_size):
                chunk = redhat_cves[i:i + batch_size]
                new, existing = await dedup_and_store_bulk(session, chunk)
                await session.commit()
                redhat_new += len(new)
                total_new += len(new)
                total_existing += existing
            del redhat_cves
            source_stats["REDHAT"] = redhat_new
            logger.info(f"DB Init: RedHat complete → {redhat_new} new")
        except Exception as e:
            logger.error(f"DB Init RedHat failed: {e}", exc_info=True)

        logger.info(f"DB Init complete: {total_new} new, {total_existing} merged/existing")
        return {
            "total_new": total_new,
            "already_existed": total_existing,
            "sources": source_stats,
        }

    async def initialize_db_from_upload(
        self,
        session: AsyncSession,
        file_path: str,
    ) -> Dict[str, Any]:
        """Import MITRE CVE data from an uploaded file (ZIP or directory).

        The user downloads cvelistV5 manually, then uploads it through the UI.
        """
        import os
        import zipfile
        import tempfile

        logger.info(f"DB Init Upload: Processing uploaded file {file_path}")

        mitre_dir = file_path

        # If it's a ZIP file, extract it first
        if zipfile.is_zipfile(file_path):
            extract_dir = tempfile.mkdtemp(prefix="abusecve_mitre_")
            with zipfile.ZipFile(file_path, 'r') as zf:
                zf.extractall(extract_dir)
            logger.info(f"DB Init Upload: Extracted ZIP to {extract_dir}")
            # Look for cves/ directory
            for root, dirs, files in os.walk(extract_dir):
                if 'cves' in dirs:
                    mitre_dir = os.path.join(root, 'cves')
                    break
                # Check if JSON files directly in root
                if any(f.endswith('.json') for f in files):
                    mitre_dir = root
                    break
            else:
                mitre_dir = extract_dir

        if not os.path.isdir(mitre_dir):
            raise ValueError(f"Could not find CVE data directory in uploaded file: {file_path}")

        logger.info(f"DB Init Upload: Parsing MITRE CVEs from {mitre_dir}")
        mitre_cves = self.mitre.parse_from_directory(mitre_dir)
        logger.info(f"DB Init Upload: Parsed {len(mitre_cves)} CVEs from MITRE data")

        # Process in batches
        batch_size = 5000
        total_new = 0
        total_existing = 0
        for i in range(0, len(mitre_cves), batch_size):
            batch = mitre_cves[i:i + batch_size]
            new_cves, existing = await dedup_and_store_bulk(session, batch)
            total_new += len(new_cves)
            total_existing += existing
            await session.commit()
            logger.info(
                f"DB Init Upload batch {i // batch_size + 1}: "
                f"{len(new_cves)} new, {existing} existing"
            )

        return {
            "total_parsed": len(mitre_cves),
            "new_stored": total_new,
            "already_existed": total_existing,
        }

    async def initialize_db_from_directory(
        self,
        session: AsyncSession,
        mitre_dir: Optional[str] = None,
        nvd_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Bulk import from locally downloaded data directories.

        Steps for manual import:
        1. MITRE: git clone https://github.com/CVEProject/cvelistV5.git
           Then pass the /path/to/cvelistV5/cves directory
        2. NVD: Download NVD JSON feeds from https://nvd.nist.gov/feeds/json/cve/1.1/
           Then pass the extracted directory

        This is much faster than API-based download.
        """
        logger.info("DB Init: Starting bulk import from local directories")
        all_cves: List[NormalizedCVE] = []

        # Import from MITRE local directory
        if mitre_dir:
            logger.info(f"DB Init: Importing MITRE CVEs from {mitre_dir}")
            mitre_cves = self.mitre.parse_from_directory(mitre_dir)
            all_cves.extend(mitre_cves)
            logger.info(f"DB Init: {len(mitre_cves)} CVEs from MITRE local")

        # CISA KEV (always fetched from API — it's small)
        try:
            kev_cves = await self.kev.fetch_all()
            kev_ids = {c.cve_id for c in kev_cves}
            for cve in all_cves:
                if cve.cve_id in kev_ids:
                    cve.kev_flag = True
            all_cves.extend(kev_cves)
            logger.info(f"DB Init: {len(kev_cves)} from CISA KEV")
        except Exception as e:
            logger.error(f"DB Init CISA failed: {e}")

        # RedHat (API-based, but faster than NVD)
        try:
            redhat_cves = await self.redhat.fetch_all()
            all_cves.extend(redhat_cves)
            logger.info(f"DB Init: {len(redhat_cves)} from RedHat")
        except Exception as e:
            logger.error(f"DB Init RedHat failed: {e}")

        # Store all
        logger.info(f"DB Init local: Storing {len(all_cves)} total CVEs")

        # Process in batches to avoid memory issues
        batch_size = 5000
        total_new = 0
        total_existing = 0
        for i in range(0, len(all_cves), batch_size):
            batch = all_cves[i:i + batch_size]
            new_cves, existing = await dedup_and_store_bulk(session, batch)
            total_new += len(new_cves)
            total_existing += existing
            await session.commit()
            logger.info(
                f"DB Init batch {i // batch_size + 1}: "
                f"{len(new_cves)} new, {existing} existing"
            )

        return {
            "total_fetched": len(all_cves),
            "new_stored": total_new,
            "already_existed": total_existing,
        }
