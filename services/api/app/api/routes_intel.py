"""IP reputation (AbuseIPDB) and file-hash reputation (VirusTotal) lookups.

The web app calls these one indicator at a time; keys, pacing and caching
are handled server-side (app.services.intel).
"""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse

from app.services import intel

router = APIRouter(prefix="/api/intel", tags=["Intel"])


def _error(exc: intel.IntelError) -> JSONResponse:
    headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
    return JSONResponse({"detail": exc.detail}, status_code=exc.status, headers=headers)


@router.get("/ip/{ip}")
async def ip_reputation(ip: str, max_age_days: int = Query(90, ge=1, le=365), refresh: bool = False):
    try:
        return await intel.abuseipdb_check(ip, max_age_days, use_cache=not refresh)
    except intel.IntelError as exc:
        return _error(exc)


@router.get("/hash/{value}")
async def hash_reputation(value: str, refresh: bool = False):
    try:
        return await intel.vt_file(value, use_cache=not refresh)
    except intel.IntelError as exc:
        return _error(exc)


@router.get("/status")
async def intel_status():
    """Configured key count and quota state (masked) for the scanner screens."""
    return {
        "abuseipdb": [asdict(k) for k in await intel.key_status("abuseipdb")],
        "vt": [asdict(k) for k in await intel.key_status("vt")],
    }
