"""In-memory view of the CPE "Golden List" (vendors/products tables).

Resolution uses it to:
* map any spelling of a vendor/product to its canonical CPE key (via loose keys),
* supply display names,
* infer a vendor when only a product is known and exactly one vendor ships it,
* boost heuristic guesses that name a real (vendor, product) pair.

The catalog is optional: every function in the identity package works with an
empty catalog, it just produces less canonical keys.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from app.engine.identity.normalize import loose

logger = logging.getLogger(__name__)

CATALOG_TTL_SECONDS = 6 * 3600


@dataclass
class Catalog:
    # canonical key -> (id, display_name)
    vendors: Dict[str, Tuple[int, Optional[str]]] = field(default_factory=dict)
    # (vendor_key, product_key) -> (id, display_name)
    products: Dict[Tuple[str, str], Tuple[int, Optional[str]]] = field(default_factory=dict)
    # loose indexes
    _vendor_by_loose: Dict[str, str] = field(default_factory=dict)
    _product_by_loose: Dict[Tuple[str, str], str] = field(default_factory=dict)
    _vendors_by_product_loose: Dict[str, Set[str]] = field(default_factory=dict)
    loaded_at: float = 0.0

    @classmethod
    def build(
        cls,
        vendor_rows: Iterable[Tuple[int, str, Optional[str]]],
        product_rows: Iterable[Tuple[int, str, Optional[str], str]],
        alias_rows: Iterable[Tuple[str, str]] = (),
    ) -> "Catalog":
        """vendor_rows: (id, name, display_name)
        product_rows: (id, name, display_name, vendor_name)
        alias_rows: (alias, vendor_name)"""
        cat = cls()
        for vid, name, display in vendor_rows:
            cat.vendors[name] = (vid, display)
            lv = loose(name)
            if lv:
                cat._vendor_by_loose.setdefault(lv, name)
        for alias, vname in alias_rows:
            la = loose(alias)
            if la and vname in cat.vendors:
                cat._vendor_by_loose[la] = vname
        for pid, name, display, vname in product_rows:
            cat.products[(vname, name)] = (pid, display)
            lp = loose(name)
            if lp:
                cat._product_by_loose.setdefault((vname, lp), name)
                cat._vendors_by_product_loose.setdefault(lp, set()).add(vname)
        cat.loaded_at = time.monotonic()
        return cat

    @property
    def empty(self) -> bool:
        return not self.vendors

    def canonical_vendor(self, key: Optional[str]) -> Optional[str]:
        if not key:
            return None
        if key in self.vendors:
            return key
        return self._vendor_by_loose.get(loose(key) or "")

    def canonical_product(self, vendor: Optional[str], product: Optional[str]) -> Optional[str]:
        if not vendor or not product:
            return None
        if (vendor, product) in self.products:
            return product
        return self._product_by_loose.get((vendor, loose(product) or ""))

    def vendors_for_product(self, product: Optional[str]) -> List[str]:
        return sorted(self._vendors_by_product_loose.get(loose(product) or "", ()))

    def vendor_id(self, vendor: Optional[str]) -> Optional[int]:
        entry = self.vendors.get(vendor or "")
        return entry[0] if entry else None

    def product_id(self, vendor: Optional[str], product: Optional[str]) -> Optional[int]:
        entry = self.products.get((vendor or "", product or ""))
        return entry[0] if entry else None

    def vendor_display(self, vendor: Optional[str]) -> Optional[str]:
        entry = self.vendors.get(vendor or "")
        return entry[1] if entry else None

    def product_display(self, vendor: Optional[str], product: Optional[str]) -> Optional[str]:
        entry = self.products.get((vendor or "", product or ""))
        return entry[1] if entry else None


EMPTY_CATALOG = Catalog()
_current: Catalog = EMPTY_CATALOG


def current() -> Catalog:
    return _current


def is_stale() -> bool:
    return _current.empty or (time.monotonic() - _current.loaded_at) > CATALOG_TTL_SECONDS


def invalidate() -> None:
    global _current
    _current = EMPTY_CATALOG


_VENDOR_SQL = "SELECT id, name, display_name FROM vendors"
_PRODUCT_SQL = (
    "SELECT p.id, p.name, p.display_name, v.name FROM products p "
    "JOIN vendors v ON v.id = p.vendor_id"
)
_ALIAS_SQL = (
    "SELECT a.alias, v.name FROM vendor_aliases a JOIN vendors v ON v.id = a.vendor_id"
)


async def load_async(session, force: bool = False) -> Catalog:
    """Load/refresh the catalog with an async SQLAlchemy session."""
    global _current
    if not force and not is_stale():
        return _current
    from sqlalchemy import text
    try:
        vendors = (await session.execute(text(_VENDOR_SQL))).all()
        products = (await session.execute(text(_PRODUCT_SQL))).all()
        aliases = (await session.execute(text(_ALIAS_SQL))).all()
        _current = Catalog.build(vendors, products, aliases)
        logger.info("Identity catalog loaded: %d vendors, %d products",
                    len(_current.vendors), len(_current.products))
    except Exception as exc:  # tables may not exist yet on a fresh DB
        logger.warning("Identity catalog unavailable: %s", exc)
    return _current
