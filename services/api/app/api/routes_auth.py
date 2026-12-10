"""Authentication: login/logout, current user, nginx auth_request check, SOC toggles.

Sessions are opaque tokens in Redis (see app.security.sessions), carried in an
HttpOnly cookie for the browser or the X-Auth-Token header for scripts.
Access rules for every route live in app.security.policy and are enforced by
the middleware in main.py; the helpers here are for handlers that need the user.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import select, update as sql_update

from app.config import settings
from app.database import async_session
from app.models.user import User
from app.security import sessions
from app.services.audit_service import audit, audit_actions
from app.services.password import verify_password

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auth", tags=["Auth"])

# Legacy marker for the old passwordless shared `soc` account. Such accounts can
# no longer sign in; an admin must set a password (Users page) first.
LEGACY_SOC_HASH_MARKER = "!"


class LoginRequest(BaseModel):
    username: str
    password: str = ""


class ToggleRequest(BaseModel):
    component: str
    enabled: bool


def current_user(request: Request) -> Optional[dict]:
    return getattr(request.state, "user", None)


def resolve_user(request: Request) -> Optional[dict]:  # backwards-compatible name
    return current_user(request)


def require_auth(request: Request) -> dict:
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user


def require_admin(request: Request) -> dict:
    user = require_auth(request)
    if user.get("role") != "ADMIN":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return user


def _client_ip(request: Request) -> str:
    # nginx sets X-Real-IP; the direct peer is the proxy.
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "?")


def _set_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        sessions.SESSION_COOKIE, token,
        max_age=sessions.SESSION_TTL_SECONDS,
        httponly=True, secure=settings.cookie_secure, samesite="strict", path="/",
    )


@router.post("/login")
async def login(data: LoginRequest, request: Request, response: Response):
    uname = (data.username or "").strip().lower()
    if not uname or not data.password:
        raise HTTPException(status_code=400, detail="Username and password required")
    ip = _client_ip(request)
    if await sessions.is_locked(uname, ip):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again in 15 minutes.")

    async with async_session() as session:
        user: Optional[User] = (
            await session.execute(select(User).where(User.username == uname))
        ).scalar_one_or_none()

        ok = (
            user is not None
            and user.is_active
            and user.password_hash != LEGACY_SOC_HASH_MARKER
            and verify_password(data.password, user.password_hash)
        )
        if not ok:
            await sessions.record_failure(uname, ip)
            reason = ("unknown_or_inactive" if not user or not user.is_active
                      else "no_password_set" if user.password_hash == LEGACY_SOC_HASH_MARKER
                      else "bad_password")
            logger.info("login failed for %r from %s (%s)", uname, ip, reason)
            await audit(action=audit_actions.LOGIN_FAILURE,
                        metadata={"username": uname, "reason": reason}, request=request)
            raise HTTPException(status_code=401, detail="Invalid username or password")

        await session.execute(
            sql_update(User).where(User.id == user.id).values(last_login_at=datetime.utcnow()))
        await session.commit()
        payload = {"id": user.id, "username": user.username,
                   "full_name": user.full_name, "role": user.role}

    await sessions.clear_failures(uname, ip)
    token = await sessions.create_session(payload)
    _set_cookie(response, token)
    await audit(action=audit_actions.LOGIN_SUCCESS, actor=payload, request=request)
    return {"user": payload}


@router.post("/logout")
async def logout(request: Request, response: Response):
    user = current_user(request) or await sessions.get_session(sessions.token_from_request(request))
    await sessions.delete_session(sessions.token_from_request(request))
    response.delete_cookie(sessions.SESSION_COOKIE, path="/")
    if user:
        await audit(action=audit_actions.LOGOUT, actor=user, request=request)
    return {"status": "ok"}


@router.get("/me")
async def me(request: Request):
    user = require_auth(request)
    extra = {"kuma_port": settings.kuma_port} if user.get("role") == "ADMIN" else {}
    return {**user, **extra, "toggles": await sessions.load_toggles()}


@router.get("/verify")
async def verify(request: Request, response: Response, role: Optional[str] = None):
    """nginx auth_request target: 204 when signed in (401 is returned by the
    middleware otherwise). ``?role=admin`` additionally requires an admin
    (used to gate Uptime Kuma). Exposes the user to upstreams via headers."""
    user = require_admin(request) if (role or "").lower() == "admin" else require_auth(request)
    response.status_code = 204
    response.headers["X-User"] = user.get("username", "")
    response.headers["X-Role"] = user.get("role", "")
    return None


@router.get("/toggles")
async def list_toggles(request: Request):
    require_auth(request)
    return {"toggles": await sessions.load_toggles()}


@router.post("/toggles")
async def set_toggle(data: ToggleRequest, request: Request):
    admin = require_admin(request)
    if data.component not in sessions.DEFAULT_TOGGLES:
        raise HTTPException(status_code=400, detail="Unknown toggle")
    await sessions.set_toggle(data.component, data.enabled)
    await audit(action=audit_actions.TOGGLE_CHANGE, actor=admin, target_type="toggle",
                target_id=data.component, metadata={"enabled": data.enabled}, request=request)
    return {"status": "ok", "toggles": await sessions.load_toggles()}
