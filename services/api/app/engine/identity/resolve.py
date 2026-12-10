"""Merge candidates from all sources into one CVE identity.

Rules
-----
1. Canonicalize every candidate through the catalog (so "Palo Alto Networks"
   and CPE "paloaltonetworks" become the same key).
2. Group candidates that name the same (vendor, product) by *loose* key.
3. A product-only candidate borrows its vendor from another candidate naming
   the same product, or from the catalog when exactly one vendor ships it.
4. The primary pair is the group with the highest rank; ties go to the group
   more sources agree on. Vendor-only evidence (CNA domain) only fills an
   empty vendor, it never becomes the primary product.
5. Labels come from the highest-ranked candidate that carries one, then the
   catalog display name, then a prettified key.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence

from app.engine.identity.candidates import (
    RANK_HEURISTIC_KNOWN, RANK_LEGACY, Candidate,
)
from app.engine.identity.catalog import EMPTY_CATALOG, Catalog
from app.engine.identity.normalize import (
    VENDOR_ALIASES, loose, prettify, product_key, product_match, vendor_key, vendor_match,
)


def _known_vendors_loose() -> frozenset:
    from app.engine.vendor_product_extractor import CNA_VENDOR_MAP, _EXTRA_KNOWN_VENDORS
    names = set(CNA_VENDOR_MAP.values()) | set(_EXTRA_KNOWN_VENDORS) | set(VENDOR_ALIASES.values())
    return frozenset(filter(None, (loose(n) for n in names)))


_KNOWN_VENDORS_LOOSE = _known_vendors_loose()

_HEURISTIC_SOURCES = frozenset({"description", "reference", "llm", "legacy"})


@dataclass
class AffectedEntry:
    vendor: Optional[str]
    product: Optional[str]
    vendor_label: Optional[str]
    product_label: Optional[str]
    rank: int
    sources: List[str]
    vendor_id: Optional[int] = None
    product_id: Optional[int] = None

    def to_dict(self) -> Dict:
        return {
            "vendor": self.vendor, "product": self.product,
            "vendor_label": self.vendor_label, "product_label": self.product_label,
            "rank": self.rank, "sources": self.sources,
        }


@dataclass
class Identity:
    vendor: Optional[str] = None
    product: Optional[str] = None
    vendor_label: Optional[str] = None
    product_label: Optional[str] = None
    vendor_id: Optional[int] = None
    product_id: Optional[int] = None
    method: Optional[str] = None
    rank: int = 0
    affected: List[AffectedEntry] = field(default_factory=list)


def _canonical(c: Candidate, cat: Catalog) -> Candidate:
    v = cat.canonical_vendor(c.vendor) or c.vendor
    p = cat.canonical_product(v, c.product) or c.product
    rank = c.rank
    if c.source in _HEURISTIC_SOURCES and v and p and cat.product_id(v, p) is not None:
        rank = max(rank, RANK_HEURISTIC_KNOWN)
    if v == c.vendor and p == c.product and rank == c.rank:
        return c
    return Candidate(v, p, c.vendor_label, c.product_label, c.source, rank)


def split_legacy_strings(strings: Iterable[str], cat: Catalog) -> List[Candidate]:
    """Legacy rows stored affected products as 'Vendor Product' strings with no
    delimiter. Split on the longest leading word sequence that is a known vendor."""
    out: List[Candidate] = []
    if cat.empty:
        return out
    for s in strings or []:
        if not isinstance(s, str):
            continue
        words = s.split()
        for i in range(len(words) - 1, 0, -1):
            v_label = " ".join(words[:i])
            v = cat.canonical_vendor(vendor_key(v_label))
            if v:
                p_label = " ".join(words[i:])
                out.append(Candidate(v, product_key(p_label), v_label, p_label, "legacy", RANK_LEGACY))
                break
    return out


_ANCHOR_SOURCES = frozenset({"cna", "cna_cpe", "adp", "kev"})


@dataclass
class _Group:
    members: List[Candidate]

    @property
    def rank(self) -> int:
        return max(m.rank for m in self.members)

    @property
    def sources(self) -> List[str]:
        return sorted({m.source for m in self.members})

    def vendor(self) -> Optional[str]:
        return next((m.vendor for m in sorted(self.members, key=lambda m: -m.rank) if m.vendor), None)

    def product(self) -> Optional[str]:
        return next((m.product for m in sorted(self.members, key=lambda m: -m.rank) if m.product), None)

    def matches(self, c: Candidate) -> bool:
        rep_v, rep_p = self.vendor(), self.product()
        if not vendor_match(rep_v, c.vendor):
            return False
        if not rep_p or not c.product:
            return not rep_p and not c.product
        return product_match(rep_p, c.product, [rep_v, c.vendor] + [m.vendor for m in self.members])


def _split_vendor_from_product(c: Candidate, cat: Catalog) -> Candidate:
    """CNAs sometimes write vendor 'n/a' and fold the vendor into the product
    ('TP-Link Archer AX21'). Peel a known vendor off the front."""
    if c.vendor or not c.product_label:
        return c
    words = c.product_label.split()
    for i in range(min(3, len(words) - 1), 0, -1):
        v_label = " ".join(words[:i])
        vk = vendor_key(v_label)
        canon = cat.canonical_vendor(vk) or (vk if loose(vk) in _KNOWN_VENDORS_LOOSE else None)
        if canon:
            p_label = " ".join(words[i:])
            return Candidate(canon, product_key(p_label), v_label, p_label, c.source, c.rank)
    return c


def resolve(candidates: Sequence[Candidate], catalog: Optional[Catalog] = None) -> Identity:
    cat = catalog or EMPTY_CATALOG
    cands = [_canonical(_split_vendor_from_product(c, cat), cat)
             for c in candidates if c.vendor or c.product]
    if not cands:
        return Identity()

    # Group candidates naming the same entity (fuzzy: "Cisco IOS XE Software" ~ cisco:ios_xe).
    groups: List[_Group] = []
    for c in sorted(cands, key=lambda m: -m.rank):
        if not c.product:
            continue
        for g in groups:
            if g.matches(c):
                g.members.append(c)
                break
        else:
            groups.append(_Group([c]))
    vendor_only = [c for c in cands if c.vendor and not c.product]

    # Product-only groups borrow a vendor: from a vendor-only hint that some
    # other group corroborates, or the catalog when exactly one vendor ships it.
    for g in groups:
        if g.vendor():
            continue
        owners = cat.vendors_for_product(g.product())
        if len(owners) == 1:
            g.members.append(Candidate(owners[0], g.product(), None, None, "catalog", 0))

    hint_vendors = [c.vendor for c in vendor_only]  # e.g. CNA e-mail domain
    # CNAs list their main product first; remember each anchor's position.
    anchor_pos = {}
    for idx, c in enumerate(cands):
        if c.source in _ANCHOR_SOURCES:
            anchor_pos.setdefault(id(c), idx)
    has_anchor = any(c.source in _ANCHOR_SOURCES for c in cands)

    def priority(g: _Group):
        srcs = set(g.sources)
        anchored = bool(srcs & _ANCHOR_SOURCES)
        corroborated = anchored and "nvd_cpe" in srcs
        hinted = any(vendor_match(g.vendor(), h) and g.vendor() for h in hint_vendors)
        first_anchor = min((anchor_pos[id(m)] for m in g.members if id(m) in anchor_pos), default=10**6)
        return (
            corroborated,
            anchored if has_anchor else True,
            g.rank,
            hinted,
            -first_anchor,
            len(g.members),          # NVD lists many cpeMatch rows for the real product
            bool(g.vendor()),
        )

    groups.sort(key=priority, reverse=True)

    entries = [_entry(g, cat) for g in groups]
    if entries:
        primary = entries[0]
        ident = Identity(
            vendor=primary.vendor, product=primary.product,
            vendor_label=primary.vendor_label, product_label=primary.product_label,
            vendor_id=primary.vendor_id, product_id=primary.product_id,
            method=_method(primary.sources), rank=primary.rank,
            affected=entries[:50],
        )
        if not ident.vendor and vendor_only:
            v = max(vendor_only, key=lambda c: c.rank)
            ident.vendor = cat.canonical_vendor(v.vendor) or v.vendor
            ident.vendor_label = cat.vendor_display(ident.vendor) or v.vendor_label or prettify(ident.vendor)
            ident.vendor_id = cat.vendor_id(ident.vendor)
        return ident

    v = max(vendor_only, key=lambda c: c.rank)
    return Identity(vendor=v.vendor, vendor_label=cat.vendor_display(v.vendor) or v.vendor_label or prettify(v.vendor),
                    vendor_id=cat.vendor_id(v.vendor), method=_method([v.source]), rank=v.rank)


def _strip_vendor_prefix(product_label: Optional[str], vendor_label: Optional[str], vendor: Optional[str]) -> Optional[str]:
    """'Cisco IOS XE Software' with vendor Cisco -> 'IOS XE Software'."""
    if not product_label:
        return product_label
    for prefix in filter(None, [vendor_label, (vendor_label or "").split(" ")[0], prettify(vendor)]):
        if product_label.lower().startswith(prefix.lower() + " "):
            rest = product_label[len(prefix) + 1:].strip()
            if rest and not rest.startswith("("):
                return rest
    return product_label


def _tidy_label(label: Optional[str]) -> Optional[str]:
    """Drop long parenthetical platform lists: 'Zoom (for Android, iOS, ...)' -> 'Zoom'.
    Short ones carry meaning and stay: 'Archer AX21 (AX1800)'."""
    if not label:
        return label
    import re
    out = re.sub(r"\s*\(([^)]{20,})\)", "", label).strip()
    return out or label


def _tidy_vendor_label(label: Optional[str]) -> Optional[str]:
    """'Zoom Video Communications, Inc.' -> 'Zoom Video Communications'."""
    if not label:
        return label
    import re
    out = re.sub(r"[,\s]+(?:inc|incorporated|corp|corporation|co|ltd|limited|llc|plc|gmbh|ag|s\.a|pty)\.?$",
                 "", label, flags=re.IGNORECASE).strip()
    return out or label


def _entry(g: _Group, cat: Catalog) -> AffectedEntry:
    ranked = sorted(g.members, key=lambda m: -m.rank)
    v_key = next((m.vendor for m in ranked if m.vendor in cat.vendors), None) or g.vendor()
    p_key = next((m.product for m in ranked if (v_key, m.product) in cat.products), None) or g.product()
    v_label = (cat.vendor_display(v_key)
               or _tidy_vendor_label(next((m.vendor_label for m in ranked if m.vendor_label), None))
               or prettify(v_key))
    p_label = (cat.product_display(v_key, p_key)
               or next((m.product_label for m in ranked if m.product_label), None)
               or prettify(p_key))
    p_label = _strip_vendor_prefix(_tidy_label(p_label), v_label, v_key)
    return AffectedEntry(
        vendor=v_key, product=p_key, vendor_label=v_label, product_label=p_label,
        rank=g.rank, sources=[s for s in g.sources if s != "catalog"],
        vendor_id=cat.vendor_id(v_key), product_id=cat.product_id(v_key, p_key),
    )


_METHOD_ORDER = ["nvd_cpe", "cna", "cna_cpe", "adp", "kev", "redhat", "legacy",
                 "description", "llm", "reference", "cna_domain"]


def _method(sources: List[str]) -> str:
    for s in _METHOD_ORDER:
        if s in sources:
            return s
    return sources[0] if sources else "unknown"


# ── Persistence helpers ──────────────────────────────────────────────────────

def merge_stored(stored: Optional[Dict[str, List[Dict]]], source: str, new: Sequence[Candidate]) -> Dict[str, List[Dict]]:
    """Candidates are persisted per source (``{"NVD": [...], "MITRE": [...]}``).
    A new fetch from a source *replaces* that source's previous candidates, so
    corrections upstream (e.g. NVD re-analysis) propagate."""
    out = dict(stored or {})
    out[source] = [c.to_dict() for c in new]
    return out


def flatten_stored(stored: Optional[Dict[str, List[Dict]]]) -> List[Candidate]:
    out: List[Candidate] = []
    for items in (stored or {}).values():
        for d in items or []:
            out.append(Candidate.from_dict(d))
    return out
