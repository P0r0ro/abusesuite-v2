"""Deduplication logic – checks CVEs against the database.

Multi-source merge: when same CVE comes from different providers,
merge sources, CVSS scores, references, and other fields.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import List, Tuple, Dict

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.engine import identity
from app.engine.identity.candidates import RANK_CNA_CPE
from app.engine.identity.normalize import parse_cpe
from app.engine.sources.base import NormalizedCVE
from app.models.cve import CVE
from app.models import vendor_product as _vp_models  # noqa: F401 – register Vendor/Product tables for FK resolution

logger = logging.getLogger(__name__)


def _merge_sources(existing: list, new: list) -> list:
    """Merge source lists without duplicates."""
    merged = list(existing or [])
    for s in (new or []):
        if s not in merged:
            merged.append(s)
    return merged


def _merge_cvss_scores(existing: dict, new: dict) -> dict:
    """Merge CVSS score dicts from multiple providers."""
    merged = dict(existing or {})
    for provider, score_data in (new or {}).items():
        if provider not in merged:
            merged[provider] = score_data
        else:
            # Keep the newer/higher version score
            if _version_tuple(score_data.get("version")) >= _version_tuple(merged[provider].get("version")):
                merged[provider] = score_data
    return merged


def _version_tuple(v) -> tuple:
    """'3.1' -> (3, 1). String comparison got '10.0' < '4.0' wrong."""
    try:
        return tuple(int(x) for x in str(v or "0").split("."))
    except ValueError:
        return (0,)


def _merge_references(existing: list, new: list) -> list:
    """Merge reference URL lists without duplicates."""
    merged = list(existing or [])
    for ref in (new or []):
        if ref and ref not in merged:
            merged.append(ref)
    return merged


def _merge_weaknesses(existing: list, new: list) -> list:
    """Merge CWE lists without duplicates."""
    merged = list(existing or [])
    for w in (new or []):
        if w and w not in merged:
            merged.append(w)
    return merged


def _merge_affected_products(existing: list, new: list) -> list:
    """Merge affected product lists without duplicates."""
    merged = list(existing or [])
    for p in (new or []):
        if p and p not in merged:
            merged.append(p)
    return merged[:50]  # Cap at 50 entries


def _best_description(existing: str, new: str) -> str:
    """Return the longest/best description."""
    if not existing:
        return new or ""
    if not new:
        return existing
    return new if len(new) > len(existing) else existing


def _seed_legacy_candidates(record: CVE, stored: Dict[str, list]) -> Dict[str, list]:
    """Rows created before v2 have no identity_candidates. Seed them from what
    the row still holds: its stored raw_json (first source seen), its CPE list
    and the legacy 'Vendor Product' strings."""
    if stored:
        return stored
    cat = identity.catalog.current()
    stored = {}
    if record.raw_json and record.source:
        stored = identity.merge_stored(
            stored, record.source, identity.candidates_for_source(record.source, record.raw_json))
    # cpe_names may contain NVD platform CPEs (vulnerable:false) merged in by the
    # legacy code, so they are only trusted when NVD never contributed to the row.
    cpe_cands = []
    if "NVD" not in (record.sources or []) and record.source != "NVD":
        for cpe in record.cpe_names or []:
            _, v, p = parse_cpe(cpe)
            if v or p:
                cpe_cands.append(identity.Candidate(v, p, None, None, "cna_cpe", RANK_CNA_CPE))
    if cpe_cands:
        stored = identity.merge_stored(stored, "CPE", cpe_cands)
    legacy = identity.split_legacy_strings(record.affected_products or [], cat)
    if legacy:
        stored = identity.merge_stored(stored, "LEGACY", legacy)
    return stored


def apply_identity(record: CVE, stored: Dict[str, list]) -> None:
    """Resolve stored candidates and write the identity columns on ``record``."""
    stored = dict(stored or {})
    flat = identity.flatten_stored(stored)
    # Heuristics only matter while no structured evidence exists.
    if any(c.rank >= 80 for c in flat if c.source != "heuristic"):
        stored.pop(identity.HEURISTIC_KEY, None)
    elif identity.HEURISTIC_KEY not in stored:
        stored[identity.HEURISTIC_KEY] = [
            c.to_dict() for c in identity.heuristic_candidates(record.description, record.raw_json)]
    ident = identity.resolve(identity.flatten_stored(stored), identity.catalog.current())
    record.identity_candidates = stored
    record.vendor, record.product = ident.vendor, ident.product
    record.vendor_label, record.product_label = ident.vendor_label, ident.product_label
    record.vendor_id, record.product_id = ident.vendor_id, ident.product_id
    record.extraction_method, record.extraction_rank = ident.method, ident.rank or None
    record.affected = [e.to_dict() for e in ident.affected]


def _source_candidates(cve_data: NormalizedCVE) -> Dict[str, list]:
    stored = identity.merge_stored(None, cve_data.source, cve_data.candidates)
    if cve_data.heuristic_candidates:
        stored = identity.merge_stored(stored, identity.HEURISTIC_KEY, cve_data.heuristic_candidates)
    return stored


def _write_back(cve_data: NormalizedCVE, record: CVE) -> None:
    """Expose the merged identity to later pipeline stages (filters, alerts)."""
    cve_data.vendor, cve_data.product = record.vendor, record.product
    cve_data.vendor_label, cve_data.product_label = record.vendor_label, record.product_label


def _merge_into(existing: CVE, cve_data: NormalizedCVE) -> bool:
    """Merge one source record into an existing row. Returns True if modified upstream."""
    existing.seen_count = (existing.seen_count or 0) + 1
    existing.last_seen = datetime.utcnow()
    existing.sources = _merge_sources(existing.sources, cve_data.sources)

    if cve_data.kev_flag and not existing.kev_flag:
        existing.kev_flag = True
    if cve_data.kev_added and not existing.kev_added:
        existing.kev_added = cve_data.kev_added

    existing.cvss_scores = _merge_cvss_scores(existing.cvss_scores, cve_data.cvss_scores)
    if cve_data.cvss_score and not existing.cvss_score:
        existing.cvss_score = cve_data.cvss_score
        existing.severity = cve_data.severity
        existing.cvss_vector = cve_data.cvss_vector

    # Legacy KEV rows stored dateAdded as published_date; a real publish date wins.
    if cve_data.published_date and (not existing.published_date or existing.source == "CISA_KEV"):
        existing.published_date = cve_data.published_date

    existing.references = _merge_references(existing.references, cve_data.references)
    existing.weaknesses = _merge_weaknesses(existing.weaknesses, cve_data.weaknesses)
    existing.affected_products = _merge_affected_products(
        existing.affected_products, cve_data.affected_products)
    existing.description = _best_description(existing.description, cve_data.description)

    if cve_data.cpe_names:
        existing.cpe_names = _merge_references(existing.cpe_names, cve_data.cpe_names)

    # Identity: replace this source's candidates, then re-resolve over all sources.
    stored = _seed_legacy_candidates(existing, existing.identity_candidates or {})
    stored = identity.merge_stored(stored, cve_data.source, cve_data.candidates)
    apply_identity(existing, stored)
    _write_back(cve_data, existing)

    was_modified = False
    if cve_data.modified_date and (
        not existing.modified_date or cve_data.modified_date > existing.modified_date
    ):
        existing.modified_date = cve_data.modified_date
        was_modified = True
    return was_modified


def _new_record(cve_data: NormalizedCVE) -> CVE:
    now = datetime.utcnow()
    record = CVE(
        cve_id=cve_data.cve_id,
        description=cve_data.description,
        severity=cve_data.severity,
        cvss_score=cve_data.cvss_score,
        cvss_vector=cve_data.cvss_vector,
        source=cve_data.source,
        sources=cve_data.sources,
        published_date=cve_data.published_date,
        modified_date=cve_data.modified_date,
        kev_flag=cve_data.kev_flag,
        kev_added=cve_data.kev_added,
        seen_count=1,
        first_seen=now,
        last_seen=now,
        alert_sent=False,
        cpe_names=cve_data.cpe_names,
        references=cve_data.references,
        raw_json=cve_data.raw_json,
        cvss_scores=cve_data.cvss_scores,
        weaknesses=cve_data.weaknesses,
        affected_products=cve_data.affected_products,
    )
    apply_identity(record, _source_candidates(cve_data))
    _write_back(cve_data, record)
    return record


async def dedup_and_store(
    session: AsyncSession,
    cves: List[NormalizedCVE],
    modified_out: List[NormalizedCVE] | None = None,
) -> Tuple[List[NormalizedCVE], int]:
    """Store new CVEs and merge data into existing ones (one SELECT per chunk).

    Returns (new_cves, existing_count). If ``modified_out`` is given, CVEs whose
    upstream modified_date advanced are appended to it.
    """
    await identity.catalog.load_async(session)

    new_cves: List[NormalizedCVE] = []
    existing_count = 0
    modified = 0

    for i in range(0, len(cves), 500):
        chunk = cves[i:i + 500]
        ids = list({c.cve_id for c in chunk})
        rows = (await session.execute(select(CVE).where(CVE.cve_id.in_(ids)))).scalars().all()
        by_id: Dict[str, CVE] = {r.cve_id: r for r in rows}

        for cve_data in chunk:
            existing = by_id.get(cve_data.cve_id)
            if existing is not None:
                if _merge_into(existing, cve_data):
                    modified += 1
                    if modified_out is not None:
                        modified_out.append(cve_data)
                existing_count += 1
            else:
                record = _new_record(cve_data)
                session.add(record)
                by_id[cve_data.cve_id] = record  # same CVE twice in one batch → merge
                new_cves.append(cve_data)

    await session.flush()
    logger.info("Dedup: %d new, %d existing, %d modified", len(new_cves), existing_count, modified)
    return new_cves, existing_count


async def dedup_and_store_bulk(
    session: AsyncSession,
    cves: List[NormalizedCVE],
) -> Tuple[List[NormalizedCVE], int]:
    """Bulk variant for DB initialization.

    Uses the same merge logic as dedup_and_store (so identity is correct from
    the first load) but inserts new rows with a single multi-row INSERT per chunk.
    """
    if not cves:
        return [], 0
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    await identity.catalog.load_async(session)
    new_cves: List[NormalizedCVE] = []
    existing_count = 0

    for i in range(0, len(cves), 500):
        chunk = cves[i:i + 500]
        ids = list({c.cve_id for c in chunk})
        rows = (await session.execute(select(CVE).where(CVE.cve_id.in_(ids)))).scalars().all()
        by_id: Dict[str, CVE] = {r.cve_id: r for r in rows}
        pending: Dict[str, CVE] = {}

        for cve_data in chunk:
            existing = by_id.get(cve_data.cve_id)
            if existing is not None:
                _merge_into(existing, cve_data)
                existing_count += 1
            elif cve_data.cve_id in pending:
                _merge_into(pending[cve_data.cve_id], cve_data)
            else:
                pending[cve_data.cve_id] = _new_record(cve_data)
                new_cves.append(cve_data)

        if pending:
            cols = [c.name for c in CVE.__table__.columns if c.name != "id"]
            values = [{col: getattr(r, col) for col in cols} for r in pending.values()]
            await session.execute(
                pg_insert(CVE).values(values).on_conflict_do_nothing(index_elements=["cve_id"]))
        await session.flush()

    logger.info("Dedup (bulk): %d new, %d existing", len(new_cves), existing_count)
    return new_cves, existing_count
