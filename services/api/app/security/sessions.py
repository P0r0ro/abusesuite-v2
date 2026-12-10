"""Redis-backed sessions (async) and login throttling.

The session token travels in an HttpOnly cookie (browser) or the
``X-Auth-Token`` header (scripts). Both resolve to the same Redis record.
"""

from __future__ import annotations

import json
import logging
import secrets
from typing import Dict, Optional

import redis.asyncio as aioredis
from fastapi import Request

from app.config import settings

logger = logging.getLogger(__name__)

SESSION_COOKIE = "abs_session"
SESSION_TTL_SECONDS = 12 * 3600
SESSION_PREFIX = "abs:session:"
TOGGLES_KEY = "abs:toggles"
FAIL_PREFIX = "abs:loginfail:"
MAX_FAILURES = 5
LOCKOUT_SECONDS = 15 * 60

DEFAULT_TOGGLES: Dict[str, bool] = {
    # Page visibility for SOC
    "dashboard": True, "rules_manager": True, "alerts": True, "cve_database": True,
    "knowledge": True, "logs": True, "integrations": True, "test": True, "health": True,
    "ip_reputation": True, "hash_lookup": True,
    # Privileged SOC actions
    "soc_rule_create": False, "soc_rule_refine": False, "soc_rule_delete": False,
    "soc_rule_edit": False, "soc_ka_delete": False, "soc_mail_settings": False,
}

_redis: Optional[aioredis.Redis] = None


def redis_client() -> aioredis.Redis:
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(
            settings.sessions_url, decode_responses=True,
            socket_connect_timeout=5, socket_timeout=5,
        )
    return _redis


def token_from_request(request: Request) -> Optional[str]:
    return request.cookies.get(SESSION_COOKIE) or request.headers.get("x-auth-token")


async def create_session(payload: dict) -> str:
    token = secrets.token_urlsafe(32)
    await redis_client().setex(SESSION_PREFIX + token, SESSION_TTL_SECONDS, json.dumps(payload))
    return token


async def get_session(token: Optional[str]) -> Optional[dict]:
    if not token or len(token) > 128:
        return None
    try:
        raw = await redis_client().get(SESSION_PREFIX + token)
    except aioredis.RedisError as exc:
        logger.error("session lookup failed: %s", exc)
        return None
    try:
        return json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return None


async def delete_session(token: Optional[str]) -> None:
    if token:
        try:
            await redis_client().delete(SESSION_PREFIX + token)
        except aioredis.RedisError:
            pass


async def delete_user_sessions(user_id: int) -> int:
    """Revoke every session of a user (password change, deactivation)."""
    r = redis_client()
    removed = 0
    async for key in r.scan_iter(match=SESSION_PREFIX + "*", count=500):
        raw = await r.get(key)
        try:
            if raw and json.loads(raw).get("id") == user_id:
                removed += await r.delete(key)
        except json.JSONDecodeError:
            continue
    return removed


async def load_toggles() -> Dict[str, bool]:
    try:
        r = redis_client()
        raw = await r.hgetall(TOGGLES_KEY)
        if not raw:
            await r.hset(TOGGLES_KEY, mapping={k: "1" if v else "0" for k, v in DEFAULT_TOGGLES.items()})
            return dict(DEFAULT_TOGGLES)
        out = dict(DEFAULT_TOGGLES)
        out.update({k: v == "1" for k, v in raw.items()})
        return out
    except aioredis.RedisError as exc:
        logger.warning("toggles unavailable, using defaults: %s", exc)
        return dict(DEFAULT_TOGGLES)


async def set_toggle(key: str, enabled: bool) -> None:
    await redis_client().hset(TOGGLES_KEY, key, "1" if enabled else "0")


# ── login throttling ─────────────────────────────────────────────────────────

def _fail_key(username: str, ip: str) -> str:
    return f"{FAIL_PREFIX}{username}|{ip}"


async def is_locked(username: str, ip: str) -> bool:
    try:
        n = await redis_client().get(_fail_key(username, ip))
        return n is not None and int(n) >= MAX_FAILURES
    except aioredis.RedisError:
        return False


async def record_failure(username: str, ip: str) -> None:
    try:
        r = redis_client()
        key = _fail_key(username, ip)
        n = await r.incr(key)
        if n == 1:
            await r.expire(key, LOCKOUT_SECONDS)
    except aioredis.RedisError:
        pass


async def clear_failures(username: str, ip: str) -> None:
    try:
        await redis_client().delete(_fail_key(username, ip))
    except aioredis.RedisError:
        pass
