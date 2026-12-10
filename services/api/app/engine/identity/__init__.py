"""Vendor/product identity resolution.

Public API:
    candidates_for_source(source, raw)  -> list[Candidate]
    heuristic_candidates(description, raw) -> list[Candidate]
    resolve(candidates, catalog)        -> Identity
    merge_stored / flatten_stored        -> per-source persistence on cves.identity_candidates
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.engine.identity import catalog
from app.engine.identity.candidates import (
    Candidate, cvelist_is_rejected, from_cvelist, from_heuristics, from_kev,
    from_nvd, from_raw, from_redhat, raw_description, raw_reference_urls,
)
from app.engine.identity.normalize import prettify
from app.engine.identity.resolve import (
    AffectedEntry, Identity, flatten_stored, merge_stored, resolve, split_legacy_strings,
)

HEURISTIC_KEY = "HEURISTIC"

_SOURCE_EXTRACTORS = {
    "NVD": from_nvd,
    "MITRE": from_cvelist,
    "CISA_KEV": from_kev,
    "REDHAT": from_redhat,
}


def candidates_for_source(source: str, raw: Optional[Dict[str, Any]]) -> List[Candidate]:
    fn = _SOURCE_EXTRACTORS.get(source)
    if fn is None or not isinstance(raw, dict):
        return from_raw(raw)
    return fn(raw)


def heuristic_candidates(description: Optional[str], raw: Optional[Dict[str, Any]]) -> List[Candidate]:
    src_id = raw.get("sourceIdentifier") if isinstance(raw, dict) else None
    return from_heuristics(description or raw_description(raw), raw_reference_urls(raw), src_id)


__all__ = [
    "AffectedEntry", "Candidate", "HEURISTIC_KEY", "Identity", "candidates_for_source",
    "catalog", "cvelist_is_rejected", "flatten_stored", "heuristic_candidates",
    "merge_stored", "prettify", "resolve", "split_legacy_strings",
]
