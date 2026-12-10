"""What counts as a material change for "alert again when a matched CVE is updated".

NVD modifies records constantly (references, configurations, typo fixes), so
only changes an analyst acts on re-alert: severity, CVSS score, and being
added to CISA KEV. Vendor/product corrections from the identity resolver do
not, or a recompute would re-alert history.
"""

from __future__ import annotations

from typing import Any, Optional


def snapshot(row: Any) -> dict:
    score = getattr(row, "cvss_score", None)
    return {
        "severity": (getattr(row, "severity", None) or "").upper() or None,
        "cvss": round(float(score), 1) if score is not None else None,
        "kev": bool(getattr(row, "kev_flag", False)),
    }


def material_changes(old: Optional[dict], new: dict) -> list[dict]:
    """Changes from ``old`` to ``new`` as [{field, before, after}]. No baseline: none."""
    if not old:
        return []
    out = []
    if (old.get("severity") or None) != new["severity"]:
        out.append({"field": "Severity", "before": old.get("severity") or "none", "after": new["severity"] or "none"})
    if old.get("cvss") != new["cvss"]:
        fmt = lambda v: "none" if v is None else f"{v:.1f}"  # noqa: E731
        out.append({"field": "CVSS", "before": fmt(old.get("cvss")), "after": fmt(new["cvss"])})
    if new["kev"] and not old.get("kev"):
        out.append({"field": "Known exploited", "before": "no", "after": "yes (CISA KEV)"})
    return out
