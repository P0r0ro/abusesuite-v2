"""Add MITRE / CNA vendor-product evidence to CVEs that are already stored.

Many CVEs are still waiting for NVD analysis, so their NVD record has no CPEs.
The CNA's own record (cvelistV5, the MITRE source) usually names the vendor
and product. The old suite never stored it for most rows, so this reads the
full cvelistV5 archive one record at a time and merges that evidence in.

Only the identity columns change: no CVE is inserted and no alert flag is
touched, so nothing is alerted.
"""

from __future__ import annotations

import json
import zipfile
from typing import Dict, Iterator, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.engine import identity
from app.engine.dedup import _seed_legacy_candidates, apply_identity
from app.models.cve import CVE


def iter_cvelist_zip(path: str) -> Iterator[Tuple[str, dict]]:
    """Yield (cve_id, record) for every CVE JSON in a cvelistV5 archive."""
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            base = name.rsplit("/", 1)[-1]
            if not (base.startswith("CVE-") and base.endswith(".json")):
                continue
            try:
                record = json.loads(zf.read(name))
            except (ValueError, KeyError):
                continue
            cve_id = (record.get("cveMetadata") or {}).get("cveId")
            if cve_id:
                yield cve_id, record


async def enrich_batch(session: AsyncSession, records: Dict[str, dict]) -> Tuple[int, int]:
    """Merge the MITRE candidates of ``records`` into the matching stored CVEs.
    Returns (matched, changed). The caller commits."""
    rows = (await session.execute(
        select(CVE).where(CVE.cve_id.in_(list(records)))
    )).scalars().all()
    changed = 0
    for row in rows:
        record = records[row.cve_id]
        cands = [] if identity.cvelist_is_rejected(record) else identity.candidates_for_source("MITRE", record)
        before = (row.vendor, row.product)
        stored = _seed_legacy_candidates(row, row.identity_candidates or {})
        apply_identity(row, identity.merge_stored(stored, "MITRE", cands))
        if (row.vendor, row.product) != before:
            changed += 1
    return len(rows), changed
