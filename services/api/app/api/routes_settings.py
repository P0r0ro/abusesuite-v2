"""Admin settings: intel API keys (stored encrypted, never returned in clear)."""

from __future__ import annotations

from dataclasses import asdict
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app.api.routes_auth import require_admin, require_auth
from app.services import intel, secret_box
from app.services.audit_service import audit

router = APIRouter(prefix="/api/settings", tags=["Settings"])


class MailSwitches(BaseModel):
    cve_alerts: Optional[bool] = None
    scan_summary: Optional[str] = None
    health_report: Optional[bool] = None
    feedback: Optional[bool] = None
    canary: Optional[bool] = None


def _mask(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}***{local[-1:]}@{domain}" if len(local) > 2 else f"***@{domain}"


async def _mail_view() -> dict:
    from app.config import settings
    from app.services import mail_switches
    canary_to = settings.mail_canary_recipient or next(iter(settings.health_recipient_list), "")
    return {
        "smtp_from": settings.smtp_from,
        "switches": await mail_switches.current(fresh=True),
        "defaults": mail_switches.defaults(),
        "recipients": {
            "cve_alerts": [_mask(e) for e in settings.recipient_list],
            "scan_summary_hits": [_mask(e) for e in settings.recipient_list],
            "scan_summary_empty": [_mask(e) for e in settings.scan_recipient_list],
            "health_report": [_mask(e) for e in settings.health_recipient_list],
            "feedback": [_mask(e) for e in settings.feedback_recipient_list],
            "canary": [_mask(canary_to)] if canary_to else [],
        },
    }


@router.get("/mail")
async def get_mail_settings(request: Request):
    """Mail switches and recipients. Access: admins, and SOC with soc_mail_settings."""
    require_auth(request)
    return await _mail_view()


@router.put("/mail")
async def put_mail_settings(data: MailSwitches, request: Request):
    from app.database import async_session
    from app.services import mail_switches
    user = require_auth(request)
    changes = data.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(400, "Nothing to change")
    before = await mail_switches.current(fresh=True)
    try:
        async with async_session() as s:
            await mail_switches.save(s, changes, user.get("username", "?"))
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    await audit(action="settings.mail", actor=user, target_type="setting", target_id="mail_switches",
                metadata={k: {"from": before.get(k), "to": v} for k, v in changes.items() if before.get(k) != v},
                request=request)
    return await _mail_view()


class KeyEntry(BaseModel):
    id: Optional[str] = Field(None, description="Fingerprint of an existing key to keep")
    value: Optional[str] = Field(None, description="New key in clear text")


class KeysUpdate(BaseModel):
    keys: List[KeyEntry]


@router.get("/intel-keys")
async def get_intel_keys(request: Request):
    require_admin(request)
    return {s: [asdict(k) for k in await intel.key_status(s)] for s in ("abuseipdb", "vt")}


@router.put("/intel-keys/{service}")
async def put_intel_keys(service: str, data: KeysUpdate, request: Request):
    admin = require_admin(request)
    if service not in intel.SETTING_KEYS:
        raise HTTPException(404, "Unknown service")
    existing = {secret_box.fingerprint(k): k for k in await intel.load_keys(service)}
    new_keys: List[str] = []
    for entry in data.keys:
        if entry.value and entry.value.strip():
            v = entry.value.strip()
            if len(v) < 20 or len(v) > 200 or any(c.isspace() for c in v):
                raise HTTPException(400, "That does not look like an API key")
            new_keys.append(v)
        elif entry.id and entry.id in existing:
            new_keys.append(existing[entry.id])
    new_keys = list(dict.fromkeys(new_keys))[:10]
    await intel.save_keys(service, new_keys, admin.get("username", "?"))
    await audit(action="settings.intel_keys", actor=admin, target_type="setting", target_id=service,
                metadata={"count": len(new_keys)}, request=request)
    return {service: [asdict(k) for k in await intel.key_status(service)]}
