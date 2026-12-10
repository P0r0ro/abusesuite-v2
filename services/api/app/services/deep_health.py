"""Deep health probe used by Uptime Kuma and the Overview page."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from app.config import settings

BEAT_KEY = "abs:beat:last"
BEAT_MAX_AGE = 300          # heartbeat task runs every 90s
CRITICAL = ("postgres", "redis", "workers", "beat")


def _up(detail: str, **extra) -> dict:
    return {"status": "up", "detail": detail, **extra}


def _down(detail: str) -> dict:
    return {"status": "down", "detail": detail[:200]}


async def _postgres() -> dict:
    from sqlalchemy import text
    from app.database import engine
    t = time.monotonic()
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))
    return _up(f"{(time.monotonic() - t) * 1000:.0f} ms")


async def _redis_and_beat() -> tuple[dict, dict, dict]:
    import redis.asyncio as aioredis
    from app.engine.pipeline import LAST_SYNC_KEY, POOL_KEY, PROCESSING_KEY
    r = aioredis.from_url(settings.redis_url, socket_connect_timeout=5, decode_responses=True)
    p = aioredis.from_url(settings.pool_url, socket_connect_timeout=5, decode_responses=True)
    try:
        await r.ping()
        mem = (await r.info("memory")).get("used_memory", 0) / 1024 / 1024
        redis_c = _up(f"{mem:.1f} MB used")
        last = await r.get(BEAT_KEY)
        age = time.time() - float(last) if last else None
        beat_c = (_up(f"last tick {age:.0f}s ago") if age is not None and age < BEAT_MAX_AGE
                  else _down("no scheduler tick in the last 5 minutes" if last else "no scheduler tick yet"))
        sources = {s: await p.get(LAST_SYNC_KEY.format(s)) for s in ("NVD", "CISA_KEV", "MITRE", "REDHAT")}
        pool = await p.llen(POOL_KEY) + await p.llen(PROCESSING_KEY)
        pipe_c = {"status": "up", "detail": f"{pool} queued", "last_sync": sources}
        return redis_c, beat_c, pipe_c
    finally:
        await r.aclose()
        await p.aclose()


def _workers_sync() -> dict:
    from app.tasks.celery_app import celery_app
    pong = celery_app.control.inspect(timeout=3).ping() or {}
    return _up(f"{len(pong)} worker(s)") if pong else _down("no workers responded")


async def _smtp() -> dict:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(settings.smtp_host, settings.smtp_port), timeout=5)
    try:
        banner = (await asyncio.wait_for(reader.readline(), timeout=5)).decode(errors="replace").strip()
        writer.write(b"QUIT\r\n")
        await writer.drain()
    finally:
        writer.close()
    return _up(banner[:60]) if banner.startswith("220") else _down(f"unexpected banner {banner[:60]!r}")


async def probe(detailed: bool) -> tuple[int, dict]:
    async def guard(coro_or_fn):
        try:
            return await coro_or_fn
        except Exception as exc:  # noqa: BLE001
            return _down(f"{type(exc).__name__}: {exc}")

    async def redis_bundle():
        try:
            return await _redis_and_beat()
        except Exception as exc:  # noqa: BLE001
            d = _down(f"{type(exc).__name__}: {exc}")
            return d, _down("redis unavailable"), _down("redis unavailable")

    pg, (rd, beat, pipe), workers, smtp = await asyncio.gather(
        guard(_postgres()), redis_bundle(), guard(asyncio.to_thread(_workers_sync)), guard(_smtp()))
    components = {"postgres": pg, "redis": rd, "workers": workers, "beat": beat,
                  "mail_relay": smtp, "pipeline": pipe}
    healthy = all(components[c]["status"] == "up" for c in CRITICAL)
    if not detailed:
        components = {k: {"status": v["status"]} for k, v in components.items()}
    body = {
        "status": "healthy" if healthy else "degraded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "components": components,
    }
    return (200 if healthy else 503), body
