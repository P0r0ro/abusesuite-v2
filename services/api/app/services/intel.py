"""Threat-intel lookups (AbuseIPDB, VirusTotal) with server-held API keys.

* Keys are stored encrypted in app_settings and never sent to browsers.
* AbuseIPDB: pick the key with the most remaining daily quota (from the
  X-RateLimit-* headers of previous calls); a 429 parks the key until reset.
* VirusTotal public API: 4 requests/minute/key. Each key has a Redis slot
  (SET NX PX) so concurrent requests from any user are paced server-side.
* Results are cached in Redis to save quota (IP: 6h, hash: 24h).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx

from app.security.sessions import redis_client
from app.services import secret_box

logger = logging.getLogger(__name__)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VT_FILE_URL = "https://www.virustotal.com/api/v3/files/{}"

SETTING_KEYS = {"abuseipdb": "intel.abuseipdb.keys", "vt": "intel.vt.keys"}
VT_SLOT_MS = 15_500            # 4/min with margin
VT_MAX_WAIT_S = 45
IP_CACHE_TTL = 6 * 3600
HASH_CACHE_TTL = 24 * 3600
_HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")

_client = httpx.AsyncClient(
    timeout=httpx.Timeout(connect=10, read=25, write=10, pool=10),
    follow_redirects=False,
    headers={"User-Agent": "AbuseSuite/2"},
)


class IntelError(Exception):
    def __init__(self, status: int, detail: str, retry_after: Optional[int] = None):
        super().__init__(detail)
        self.status, self.detail, self.retry_after = status, detail, retry_after


# ── key storage ──────────────────────────────────────────────────────────────

async def load_keys(service: str) -> List[str]:
    from sqlalchemy import select

    from app.database import async_session
    from app.models.app_setting import AppSetting

    async with async_session() as s:
        row = (await s.execute(select(AppSetting).where(AppSetting.key == SETTING_KEYS[service]))).scalar_one_or_none()
    keys = secret_box.decrypt(row.secret if row else None, default=[])
    return [k for k in keys if isinstance(k, str) and k]


async def save_keys(service: str, keys: List[str], actor: str) -> None:
    from app.database import async_session
    from app.models.app_setting import AppSetting

    async with async_session() as s:
        row = await s.get(AppSetting, SETTING_KEYS[service])
        if row is None:
            row = AppSetting(key=SETTING_KEYS[service])
            s.add(row)
        row.secret = secret_box.encrypt(keys)
        row.updated_by = actor
        await s.commit()


# ── input validation ─────────────────────────────────────────────────────────

def normalize_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        raise IntelError(400, "Not a valid IPv4 or IPv6 address")
    if not ip.is_global:
        raise IntelError(400, "Private, reserved or special-purpose address; nothing to look up")
    return ip.compressed


def normalize_hash(value: str) -> str:
    value = value.strip().lower()
    if not _HASH_RE.match(value):
        raise IntelError(400, "Expected an MD5, SHA-1 or SHA-256 hash")
    return value


# ── cache ────────────────────────────────────────────────────────────────────

async def _cache_get(key: str) -> Optional[dict]:
    try:
        raw = await redis_client().get(key)
        return json.loads(raw) if raw else None
    except Exception:  # noqa: BLE001
        return None


async def _cache_set(key: str, value: dict, ttl: int) -> None:
    try:
        await redis_client().setex(key, ttl, json.dumps(value))
    except Exception:  # noqa: BLE001
        pass


# ── AbuseIPDB ────────────────────────────────────────────────────────────────

async def _abuseipdb_pick(keys: List[str]) -> str:
    r = redis_client()
    best, best_remaining = None, -1
    for k in keys:
        fp = secret_box.fingerprint(k)
        if await r.exists(f"abs:intel:abuseipdb:{fp}:parked"):
            continue
        remaining = await r.get(f"abs:intel:abuseipdb:{fp}:remaining")
        rem = int(remaining) if remaining is not None else 10**6  # unknown: try it
        if rem > best_remaining:
            best, best_remaining = k, rem
    if best is None or best_remaining == 0:
        raise IntelError(429, "All AbuseIPDB keys are out of quota for today", retry_after=3600)
    return best


async def abuseipdb_check(ip: str, max_age_days: int = 90, use_cache: bool = True) -> Dict[str, Any]:
    ip = normalize_ip(ip)
    cache_key = f"abs:intel:cache:abuseipdb:{ip}:{max_age_days}"
    if use_cache and (hit := await _cache_get(cache_key)):
        return {**hit, "cached": True}

    keys = await load_keys("abuseipdb")
    if not keys:
        raise IntelError(503, "No AbuseIPDB API key configured (Admin → API keys)")

    r = redis_client()
    for _ in range(len(keys)):
        key = await _abuseipdb_pick(keys)
        fp = secret_box.fingerprint(key)
        try:
            resp = await _client.get(
                ABUSEIPDB_URL,
                params={"ipAddress": ip, "maxAgeInDays": str(max_age_days), "verbose": ""},
                headers={"Key": key, "Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise IntelError(502, f"AbuseIPDB unreachable: {type(exc).__name__}")

        remaining = resp.headers.get("x-ratelimit-remaining")
        if remaining is not None and remaining.isdigit():
            await r.setex(f"abs:intel:abuseipdb:{fp}:remaining", 86400, remaining)
        if resp.status_code == 429:
            reset = resp.headers.get("x-ratelimit-reset") or resp.headers.get("retry-after")
            ttl = max(60, int(reset) - int(time.time())) if reset and reset.isdigit() and int(reset) > 10**9 else 3600
            await r.setex(f"abs:intel:abuseipdb:{fp}:parked", ttl, "1")
            continue  # try the next key
        if resp.status_code in (401, 403):
            await r.setex(f"abs:intel:abuseipdb:{fp}:parked", 3600, "invalid")
            logger.warning("AbuseIPDB key %s rejected (%s)", fp, resp.status_code)
            continue
        try:
            body = resp.json()
        except ValueError:
            raise IntelError(502, f"AbuseIPDB returned a non-JSON response ({resp.status_code})")
        if resp.status_code != 200:
            msg = ((body.get("errors") or [{}])[0].get("detail")) if isinstance(body, dict) else None
            raise IntelError(502, f"AbuseIPDB error {resp.status_code}: {msg or 'unknown'}")
        result = _abuseipdb_summary(body.get("data") or {})
        await _cache_set(cache_key, result, IP_CACHE_TTL)
        return {**result, "cached": False}

    raise IntelError(429, "All AbuseIPDB keys are rate limited or invalid", retry_after=3600)


def _abuseipdb_summary(d: Dict[str, Any]) -> Dict[str, Any]:
    reports = d.get("reports") or []
    categories: Dict[int, int] = {}
    comments: List[str] = []
    for rep in reports:  # newest first
        for c in rep.get("categories") or []:
            categories[c] = categories.get(c, 0) + 1
        text = " ".join(str(rep.get("comment") or "").split())[:160]
        if text and len(comments) < 3 and text not in comments:
            comments.append(text)
    return {
        "ip": d.get("ipAddress"),
        "is_public": d.get("isPublic"),
        "ip_version": d.get("ipVersion"),
        "is_whitelisted": d.get("isWhitelisted"),
        "abuse_score": d.get("abuseConfidenceScore"),
        "country_code": d.get("countryCode"),
        "country": d.get("countryName"),
        "usage_type": d.get("usageType"),
        "isp": d.get("isp"),
        "domain": d.get("domain"),
        "hostnames": d.get("hostnames") or [],
        "is_tor": d.get("isTor"),
        "total_reports": d.get("totalReports"),
        "distinct_users": d.get("numDistinctUsers"),
        "last_reported_at": d.get("lastReportedAt"),
        "top_categories": [c for c, _ in sorted(categories.items(), key=lambda kv: -kv[1])[:5]],
        # Reporter-written text: untrusted, rendered as plain text only.
        "comments": comments,
    }


# ── VirusTotal ───────────────────────────────────────────────────────────────

async def _vt_acquire(keys: List[str]) -> str:
    r = redis_client()
    deadline = time.monotonic() + VT_MAX_WAIT_S
    while True:
        for k in keys:
            fp = secret_box.fingerprint(k)
            if await r.exists(f"abs:intel:vt:{fp}:parked"):
                continue
            if await r.set(f"abs:intel:vt:{fp}:slot", "1", nx=True, px=VT_SLOT_MS):
                return k
        if all([await r.exists(f"abs:intel:vt:{secret_box.fingerprint(k)}:parked") for k in keys]):
            raise IntelError(429, "All VirusTotal keys are out of quota", retry_after=3600)
        if time.monotonic() > deadline:
            raise IntelError(429, "VirusTotal keys busy; retry shortly", retry_after=15)
        await asyncio.sleep(0.5)


async def vt_file(hash_value: str, use_cache: bool = True) -> Dict[str, Any]:
    h = normalize_hash(hash_value)
    cache_key = f"abs:intel:cache:vt:{h}"
    if use_cache and (hit := await _cache_get(cache_key)):
        return {**hit, "cached": True}

    keys = await load_keys("vt")
    if not keys:
        raise IntelError(503, "No VirusTotal API key configured (Admin → API keys)")

    r = redis_client()
    for _ in range(len(keys) + 1):
        key = await _vt_acquire(keys)
        fp = secret_box.fingerprint(key)
        try:
            resp = await _client.get(VT_FILE_URL.format(h), headers={"x-apikey": key, "Accept": "application/json"})
        except httpx.HTTPError as exc:
            raise IntelError(502, f"VirusTotal unreachable: {type(exc).__name__}")

        if resp.status_code == 404:
            result = {"hash": h, "found": False, "verdict": "unknown"}
            await _cache_set(cache_key, result, HASH_CACHE_TTL)
            return {**result, "cached": False}
        if resp.status_code == 429:
            await r.setex(f"abs:intel:vt:{fp}:parked", 3600, "quota")
            continue
        if resp.status_code in (401, 403):
            await r.setex(f"abs:intel:vt:{fp}:parked", 3600, "invalid")
            logger.warning("VirusTotal key %s rejected (%s)", fp, resp.status_code)
            continue
        try:
            body = resp.json()
        except ValueError:
            raise IntelError(502, f"VirusTotal returned a non-JSON response ({resp.status_code})")
        if resp.status_code != 200:
            raise IntelError(502, f"VirusTotal error {resp.status_code}: {(body.get('error') or {}).get('message', 'unknown')}")
        result = vt_summary(h, (body.get("data") or {}).get("attributes") or {})
        await _cache_set(cache_key, result, HASH_CACHE_TTL)
        return {**result, "cached": False}

    raise IntelError(429, "All VirusTotal keys are rate limited or invalid", retry_after=900)


_PRIORITY_ENGINES = ("Microsoft", "Kaspersky", "Symantec", "ESET-NOD32", "BitDefender", "Sophos", "CrowdStrike")


def vt_summary(h: str, attr: Dict[str, Any]) -> Dict[str, Any]:
    stats = attr.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    total = sum(int(stats.get(k) or 0) for k in ("malicious", "suspicious", "undetected", "harmless", "timeout", "failure"))
    results = attr.get("last_analysis_results") or {}

    detection = None
    if malicious:
        for name, res in results.items():
            if res.get("result") and any(p.lower() in name.lower() for p in _PRIORITY_ENGINES):
                detection = f"{name}: {res['result']}"
                break
        if detection is None:
            detection = next((f"{n}: {r['result']}" for n, r in results.items() if r.get("result")), None)

    # Up to 10 engine verdicts, well-known engines first.
    flagged = [(n, r["result"]) for n, r in results.items() if r.get("category") == "malicious" and r.get("result")]
    flagged.sort(key=lambda nr: (not any(p.lower() in nr[0].lower() for p in _PRIORITY_ENGINES), nr[0].lower()))
    detections = [{"engine": n, "result": res} for n, res in flagged[:10]]

    ptc = attr.get("popular_threat_classification") or {}
    if malicious >= 5:
        verdict = "malicious"
    elif malicious or suspicious:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return {
        "hash": h,
        "found": True,
        "verdict": verdict,
        "malicious": malicious,
        "suspicious": suspicious,
        "engines": total,
        "score": round((malicious + 0.5 * suspicious) / total * 100) if total else 0,
        "threat_label": ptc.get("suggested_threat_label"),
        "threat_categories": [c.get("value") for c in (ptc.get("popular_threat_category") or [])][:5],
        "threat_names": [c.get("value") for c in (ptc.get("popular_threat_name") or [])][:5],
        "top_detection": detection,
        "detections": detections,
        "file_type": attr.get("type_description") or attr.get("type_tag"),
        "size": attr.get("size"),
        "names": (attr.get("names") or [])[:5],
        "md5": attr.get("md5"), "sha1": attr.get("sha1"), "sha256": attr.get("sha256"),
        "first_seen": attr.get("first_submission_date"),
        "last_analysis": attr.get("last_analysis_date"),
        "tags": (attr.get("tags") or [])[:10],
        "signature": ((attr.get("signature_info") or {}).get("product")),
    }


# ── status ───────────────────────────────────────────────────────────────────

@dataclass
class KeyStatus:
    id: str
    masked: str
    state: str          # ok, parked, invalid
    remaining: Optional[int]


async def key_status(service: str) -> List[KeyStatus]:
    r = redis_client()
    out = []
    for k in await load_keys(service):
        fp = secret_box.fingerprint(k)
        parked = await r.get(f"abs:intel:{service}:{fp}:parked")
        remaining = await r.get(f"abs:intel:{service}:{fp}:remaining")
        out.append(KeyStatus(
            id=fp, masked=secret_box.mask(k),
            state="invalid" if parked == "invalid" else "parked" if parked else "ok",
            remaining=int(remaining) if remaining and remaining.isdigit() else None,
        ))
    return out
