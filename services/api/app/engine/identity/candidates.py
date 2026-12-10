"""Per-source extraction of vendor/product *candidates*.

Each source contributes candidates tagged with a rank expressing how much we
trust it. Resolution (resolve.py) merges candidates from every source a CVE was
seen in and picks the primary pair from the highest-ranked evidence, so a later
authoritative source (e.g. NVD analysis) always corrects an earlier guess.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, List, Optional

from app.engine.identity.normalize import clean_label, parse_cpe, product_key, vendor_key

# ── Ranks ────────────────────────────────────────────────────────────────────
RANK_NVD_CPE = 100        # NVD analyst CPE, vulnerable:true
RANK_NVD_CPE_ONLY_FALSE = 60  # NVD CPE when the record marks none as vulnerable
RANK_CNA = 90             # CNA's own affected[] entry (vendor+product from same entry)
RANK_CNA_CPE = 88         # CPEs supplied by the CNA
RANK_ADP = 85             # CISA-ADP enrichment (affected / cpes)
RANK_KEV = 80             # CISA KEV vendorProject / product
RANK_HEURISTIC_KNOWN = 50 # heuristic guess that names a real catalog pair
RANK_REDHAT = 40          # Red Hat component (package) name
RANK_LEGACY = 35          # legacy "Vendor Product" strings split via the catalog
RANK_DESCRIPTION = 30     # regex over the description
RANK_LLM = 25
RANK_REFERENCE = 20       # GitHub/GitLab repo mined from references
RANK_CNA_DOMAIN = 10      # vendor from the CNA's e-mail domain (vendor only)


@dataclass(frozen=True)
class Candidate:
    vendor: Optional[str]          # canonical key
    product: Optional[str]         # canonical key
    vendor_label: Optional[str]    # original-case label when the source had one
    product_label: Optional[str]
    source: str                    # nvd_cpe, cna, cna_cpe, adp, kev, redhat, ...
    rank: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Candidate":
        return cls(
            vendor=d.get("vendor"), product=d.get("product"),
            vendor_label=d.get("vendor_label"), product_label=d.get("product_label"),
            source=d.get("source", "unknown"), rank=int(d.get("rank", 0)),
        )


def _from_labels(vendor: Optional[str], product: Optional[str], source: str, rank: int) -> Optional[Candidate]:
    v_label, p_label = clean_label(vendor), clean_label(product)
    v_key, p_key = vendor_key(v_label), product_key(p_label)
    if not v_key and not p_key:
        return None
    return Candidate(v_key, p_key, v_label, p_label, source, rank)


def _from_cpe(cpe: str, source: str, rank: int) -> Optional[Candidate]:
    _, v, p = parse_cpe(cpe)
    if not v and not p:
        return None
    return Candidate(v, p, None, None, source, rank)


# ── NVD ──────────────────────────────────────────────────────────────────────

def from_nvd(cve: Dict[str, Any]) -> List[Candidate]:
    """Only CPE matches marked vulnerable:true count.

    NVD expresses "X running on Y" as an AND configuration where Y (often an
    OS or hardware platform) has vulnerable:false. The legacy code took the
    first CPE regardless, which is why the table showed e.g. Windows for a
    third-party application CVE.
    """
    if cve.get("vulnStatus") == "Rejected":
        return []
    out: List[Candidate] = []
    for cpe in nvd_vulnerable_cpes(cve):
        cand = _from_cpe(cpe, "nvd_cpe", RANK_NVD_CPE)
        if cand:
            out.append(cand)
    if not out:
        # Some older records mark every CPE vulnerable:false. With no
        # vulnerable entry there is no "X running on Y" pairing to protect
        # against, so the CPEs still name the product (at a lower rank).
        for cpe in _all_cpes(cve):
            cand = _from_cpe(cpe, "nvd_cpe", RANK_NVD_CPE_ONLY_FALSE)
            if cand:
                out.append(cand)
    # The CNA's e-mail domain is a cheap tie-breaker when NVD lists many
    # downstream products (e.g. log4j: security@apache.org -> apache).
    src_id = cve.get("sourceIdentifier")
    if src_id:
        from app.engine.vendor_product_extractor import extract_from_source_identifier
        v, _ = extract_from_source_identifier(src_id)
        if v:
            out.append(Candidate(vendor_key(v), None, None, None, "cna_domain", RANK_CNA_DOMAIN))
    return out


def _all_cpes(cve: Dict[str, Any]) -> List[str]:
    return [
        match["criteria"]
        for config in cve.get("configurations") or []
        for node in config.get("nodes") or []
        for match in node.get("cpeMatch") or []
        if match.get("criteria")
    ]


def nvd_vulnerable_cpes(cve: Dict[str, Any]) -> List[str]:
    cpes: List[str] = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable") is not False and match.get("criteria"):
                    cpes.append(match["criteria"])
    return cpes


# ── CVE List v5 (MITRE / cve.org JSON 5.x) ──────────────────────────────────

def _affected_entries(container: Dict[str, Any], source: str, rank: int, cpe_source: str, cpe_rank: int) -> List[Candidate]:
    out: List[Candidate] = []
    for aff in container.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        product = aff.get("product") or aff.get("packageName")
        cand = _from_labels(aff.get("vendor"), product, source, rank)
        if cand:
            out.append(cand)
        for cpe in aff.get("cpes") or []:
            if isinstance(cpe, str):
                c = _from_cpe(cpe, cpe_source, cpe_rank)
                if c:
                    out.append(c)
    return out


def from_cvelist(record: Dict[str, Any]) -> List[Candidate]:
    containers = record.get("containers") or {}
    out = _affected_entries(containers.get("cna") or {}, "cna", RANK_CNA, "cna_cpe", RANK_CNA_CPE)
    for adp in containers.get("adp") or []:
        out.extend(_affected_entries(adp, "adp", RANK_ADP, "adp", RANK_ADP))
    return out


def cvelist_is_rejected(record: Dict[str, Any]) -> bool:
    return (record.get("cveMetadata") or {}).get("state", "").upper() == "REJECTED"


# ── CISA KEV ─────────────────────────────────────────────────────────────────

def from_kev(entry: Dict[str, Any]) -> List[Candidate]:
    cand = _from_labels(entry.get("vendorProject"), entry.get("product"), "kev", RANK_KEV)
    return [cand] if cand else []


# ── Red Hat ──────────────────────────────────────────────────────────────────

def _rh_package_name(pkg: str) -> Optional[str]:
    """'openssl-1:3.0.7-27.el9' → 'openssl'; 'java-1.8.0-openjdk-...' → 'java-1.8.0-openjdk'."""
    import re
    if not pkg:
        return None
    pkg = pkg.split("/")[-1]  # module streams: 'container-tools:rhel8/podman'
    m = re.match(r"^(.+?)-(?:\d+:)?\d[\w.~+]*-[\w.~+]+$", pkg)
    return (m.group(1) if m else pkg).strip() or None


def from_redhat(item: Dict[str, Any]) -> List[Candidate]:
    """Red Hat names the *component* (package); the vendor is the upstream
    project, which Red Hat doesn't state. We emit product-only candidates and let
    resolution find the vendor from other sources or the catalog."""
    names: List[str] = []
    for ps in item.get("package_state") or []:
        if isinstance(ps, dict) and ps.get("package_name"):
            names.append(ps["package_name"])
    for rel in item.get("affected_release") or []:
        if isinstance(rel, dict) and rel.get("package"):
            names.append(_rh_package_name(rel["package"]) or "")
    for pkg in item.get("affected_packages") or []:
        if isinstance(pkg, str):
            names.append(_rh_package_name(pkg) or "")
    out: List[Candidate] = []
    seen = set()
    for name in names:
        key = product_key(name)
        if key and key not in seen:
            seen.add(key)
            out.append(Candidate(None, key, None, name, "redhat", RANK_REDHAT))
    return out


# ── Heuristics (description / references / CNA domain) ─────────────────────

def _unlabeled(c: Optional[Candidate]) -> Optional[Candidate]:
    """Heuristics return lowercased text; drop it as a label so display falls
    back to the catalog name or a prettified key."""
    if c is None:
        return None
    return Candidate(c.vendor, c.product, None, None, c.source, c.rank)


def from_heuristics(
    description: Optional[str],
    reference_urls: Iterable[str] = (),
    source_identifier: Optional[str] = None,
) -> List[Candidate]:
    # The regex library from the legacy extractor is kept as-is; it is only
    # ever a low-rank fallback now.
    from app.engine.vendor_product_extractor import (
        extract_from_description, extract_from_references, extract_from_source_identifier,
    )
    out: List[Candidate] = []
    if description:
        v, p = extract_from_description(description)
        if v != "[rejected]":
            cand = _unlabeled(_from_labels(v, p, "description", RANK_DESCRIPTION))
            if cand:
                out.append(cand)
    refs = [{"url": u} for u in reference_urls if u]
    if refs:
        v, p = extract_from_references({"references": refs})
        cand = _unlabeled(_from_labels(v, p, "reference", RANK_REFERENCE))
        if cand:
            out.append(cand)
    if source_identifier:
        v, _ = extract_from_source_identifier(source_identifier)
        if v:
            out.append(Candidate(vendor_key(v), None, None, None, "cna_domain", RANK_CNA_DOMAIN))
    return out


# ── Raw-record dispatch (used by the backfill over stored raw_json) ──────────

def from_raw(raw: Optional[Dict[str, Any]]) -> List[Candidate]:
    """Detect the stored raw_json shape and extract candidates from it."""
    if not isinstance(raw, dict):
        return []
    if "containers" in raw:
        return from_cvelist(raw)
    if "configurations" in raw or "sourceIdentifier" in raw:
        return from_nvd(raw)
    if "vendorProject" in raw:
        return from_kev(raw)
    if "affected_release" in raw or "package_state" in raw or "bugzilla" in raw or "affected_packages" in raw:
        return from_redhat(raw)
    return []


def raw_description(raw: Optional[Dict[str, Any]]) -> Optional[str]:
    if not isinstance(raw, dict):
        return None
    for d in raw.get("descriptions") or []:
        if d.get("lang", "").startswith("en"):
            return d.get("value")
    cna = (raw.get("containers") or {}).get("cna") or {}
    for d in cna.get("descriptions") or []:
        if d.get("lang", "").startswith("en"):
            return d.get("value")
    return raw.get("shortDescription") or raw.get("bugzilla_description")


def raw_reference_urls(raw: Optional[Dict[str, Any]]) -> List[str]:
    if not isinstance(raw, dict):
        return []
    refs = raw.get("references")
    if refs is None:
        refs = ((raw.get("containers") or {}).get("cna") or {}).get("references")
    urls = []
    for r in refs or []:
        if isinstance(r, dict) and r.get("url"):
            urls.append(r["url"])
        elif isinstance(r, str):
            urls.append(r)
    return urls
