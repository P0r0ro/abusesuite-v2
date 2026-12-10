"""Which e-mails are sent: switches editable from the web app.

Defaults come from the environment (MAIL_CVE_ALERTS, MAIL_SCAN_SUMMARY,
MAIL_HEALTH_REPORT, MAIL_FEEDBACK, MAIL_CANARY). Values saved from the web app
are stored in app_settings and win over the defaults. Workers read them with a
short cache, so a change applies within CACHE_SECONDS without a restart.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings

SETTING_KEY = "mail_switches"
CACHE_SECONDS = 30
SUMMARY_MODES = ("always", "hits", "off")
BOOL_FIELDS = ("cve_alerts", "health_report", "feedback", "canary")
FIELDS = BOOL_FIELDS + ("scan_summary",)

_cache: Dict[str, Any] = {"at": 0.0, "value": None}


def defaults() -> Dict[str, Any]:
    return {
        "cve_alerts": settings.mail_cve_alerts,
        "scan_summary": settings.mail_scan_summary,
        "health_report": settings.mail_health_report,
        "feedback": settings.mail_feedback,
        "canary": settings.mail_canary,
    }


def validate(changes: Dict[str, Any]) -> Dict[str, Any]:
    """Return the cleaned changes, or raise ValueError."""
    out: Dict[str, Any] = {}
    for k, v in changes.items():
        if k in BOOL_FIELDS:
            if not isinstance(v, bool):
                raise ValueError(f"{k} must be true or false")
            out[k] = v
        elif k == "scan_summary":
            if v not in SUMMARY_MODES:
                raise ValueError(f"scan_summary must be one of {', '.join(SUMMARY_MODES)}")
            out[k] = v
        else:
            raise ValueError(f"unknown setting {k}")
    return out


def merge(stored: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    out = defaults()
    for k, v in (stored or {}).items():
        try:
            out.update(validate({k: v}))
        except ValueError:
            continue      # ignore stale or invalid stored values
    return out


async def _stored(session: AsyncSession) -> Dict[str, Any]:
    from app.models.app_setting import AppSetting
    row = (await session.execute(select(AppSetting).where(AppSetting.key == SETTING_KEY))).scalar_one_or_none()
    return dict(row.value or {}) if row is not None else {}


async def current(session: Optional[AsyncSession] = None, fresh: bool = False) -> Dict[str, Any]:
    """Effective switches. Pass the caller's session in worker tasks."""
    if not fresh and _cache["value"] is not None and time.monotonic() - _cache["at"] < CACHE_SECONDS:
        return dict(_cache["value"])
    try:
        if session is not None:
            stored = await _stored(session)
        else:
            from app.database import async_session
            async with async_session() as s:
                stored = await _stored(s)
    except Exception:  # noqa: BLE001  (database down: fall back to the defaults)
        stored = {}
    value = merge(stored)
    _cache.update(at=time.monotonic(), value=value)
    return dict(value)


async def save(session: AsyncSession, changes: Dict[str, Any], actor: str) -> Dict[str, Any]:
    """Store validated changes and return the effective switches. Commits."""
    from app.models.app_setting import AppSetting
    clean = validate(changes)
    row = (await session.execute(select(AppSetting).where(AppSetting.key == SETTING_KEY))).scalar_one_or_none()
    stored = {**(dict(row.value or {}) if row is not None else {}), **clean}
    if row is None:
        session.add(AppSetting(key=SETTING_KEY, value=stored, updated_by=actor))
    else:
        row.value, row.updated_by = stored, actor
    await session.commit()
    value = merge(stored)
    _cache.update(at=time.monotonic(), value=value)
    return value
