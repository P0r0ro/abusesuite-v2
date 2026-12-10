"""Integration tests against a real Postgres.

Run with:  TEST_DATABASE_URL=postgresql+asyncpg://abuse:abuse@127.0.0.1:55432/abuse pytest
The database is wiped (schema dropped) by these tests: never point it at real data.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

import pytest

TEST_DB = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_DB, reason="TEST_DATABASE_URL not set")

FIX = Path(__file__).parent / "fixtures" / "identity"


@pytest.fixture(scope="module")
def fresh_schema():
    from sqlalchemy import create_engine, text

    from app.config import settings

    settings.database_url = TEST_DB
    sync = create_engine(settings.sync_database_url)
    with sync.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    sync.dispose()

    from app import db_bootstrap
    db_bootstrap.main()
    return settings


@pytest.fixture
async def session(fresh_schema):
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    engine = create_async_engine(TEST_DB)
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE cves RESTART IDENTITY CASCADE"))
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with maker() as s:
        yield s
    await engine.dispose()


def test_fresh_bootstrap_is_at_head(fresh_schema):
    from sqlalchemy import create_engine, inspect, text

    eng = create_engine(fresh_schema.sync_database_url)
    with eng.connect() as conn:
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        cols = {c["name"] for c in inspect(conn).get_columns("cves")}
        idx = {i["name"] for i in inspect(conn).get_indexes("cves")}
    eng.dispose()
    from alembic.script import ScriptDirectory

    from app.db_bootstrap import _alembic_config
    assert version == ScriptDirectory.from_config(_alembic_config()).get_current_head()
    assert {"identity_candidates", "affected", "vendor_label", "kev_added"} <= cols
    assert {"ix_cves_description_trgm", "ix_cves_affected_gin"} <= idx


def test_migration_0005_round_trip(fresh_schema):
    """0005 downgrades and re-applies cleanly on an existing database."""
    from alembic import command

    from app.db_bootstrap import _alembic_config

    cfg = _alembic_config()
    command.downgrade(cfg, "0004_alert_log_close_fields")
    command.upgrade(cfg, "head")


def _nvd(cve_id):
    from app.engine.sources.nvd import NVDSource
    return NVDSource()._parse_cve({"cve": json.loads((FIX / "nvd" / f"{cve_id}.json").read_text())})


def _kev(cve_id):
    from app.engine.sources.cisa_kev import CISAKEVSource
    entry = json.loads((FIX / "kev" / "entries.json").read_text())[cve_id]
    return CISAKEVSource()._parse_vuln(entry, None)


async def test_kev_then_nvd_merge_corrects_identity_and_dates(session):
    from sqlalchemy import select

    from app.engine.dedup import dedup_and_store
    from app.models.cve import CVE

    kev = _kev("CVE-2024-3400")
    new, existing = await dedup_and_store(session, [kev])
    await session.commit()
    assert len(new) == 1 and existing == 0

    row = (await session.execute(select(CVE).where(CVE.cve_id == "CVE-2024-3400"))).scalar_one()
    assert row.vendor_label == "Palo Alto Networks" and row.product == "pan-os"
    assert row.published_date is None and row.kev_added == datetime(2024, 4, 12)

    modified: list = []
    new, existing = await dedup_and_store(session, [_nvd("CVE-2024-3400")], modified_out=modified)
    await session.commit()
    assert existing == 1

    await session.refresh(row)
    assert (row.vendor, row.product) == ("paloaltonetworks", "pan-os")
    assert row.extraction_method == "nvd_cpe" and row.extraction_rank == 100
    assert row.published_date is not None and row.published_date.year == 2024
    assert set(row.identity_candidates) >= {"CISA_KEV", "NVD"}
    assert row.affected[0]["product"] == "pan-os"


async def test_bulk_insert_matches_incremental(session):
    from sqlalchemy import select

    from app.engine.dedup import dedup_and_store_bulk
    from app.models.cve import CVE

    batch = [_kev("CVE-2021-44228"), _nvd("CVE-2021-44228"), _nvd("CVE-2023-20198")]
    new, existing = await dedup_and_store_bulk(session, batch)
    await session.commit()
    assert len(new) == 2

    rows = {r.cve_id: r for r in (await session.execute(select(CVE))).scalars()}
    assert (rows["CVE-2021-44228"].vendor, rows["CVE-2021-44228"].product) == ("apache", "log4j")
    assert rows["CVE-2021-44228"].kev_flag is True
    assert (rows["CVE-2023-20198"].vendor, rows["CVE-2023-20198"].product) == ("cisco", "ios_xe")


async def test_legacy_row_is_reseeded(session):
    """A pre-v2 row (wrong product, no candidates) gets fixed on recompute."""
    from sqlalchemy import select

    from app.engine.dedup import _seed_legacy_candidates, apply_identity
    from app.models.cve import CVE

    nvd_raw = json.loads((FIX / "nvd" / "CVE-2023-20198.json").read_text())
    session.add(CVE(cve_id="CVE-2023-20198", vendor="rockwellautomation",
                    product="allen-bradley_stratix_5200_firmware", source="NVD",
                    sources=["NVD"], raw_json=nvd_raw, cpe_names=[]))
    await session.commit()

    row = (await session.execute(select(CVE))).scalar_one()
    apply_identity(row, _seed_legacy_candidates(row, row.identity_candidates or {}))
    await session.commit()
    assert (row.vendor, row.product) == ("cisco", "ios_xe")


async def test_pipeline_recovers_processing_items_and_alerts_once(session, monkeypatch):
    """A crash between LMOVE and commit must not lose CVEs; alertability is
    driven by alert_sent so a retried run still alerts, and only once."""
    import fakeredis.aioredis
    from sqlalchemy import update

    from app.engine import pipeline as pl
    from app.models.cve import CVE

    fake = fakeredis.aioredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(pl.aioredis, "from_url", lambda *a, **k: fake)
    monkeypatch.setattr(fake, "aclose", lambda: _noop())
    monkeypatch.setattr(pl, "get_rules", lambda: [{"id": 7, "name": "PAN", "enabled": True,
                                                    "pql": 'vendor:"palo alto"'}])
    p = pl.CVEPipeline()
    # Simulate a crashed run: the item sits in the processing list.
    await fake.rpush(pl.PROCESSING_KEY, p._serialize_cve(_kev("CVE-2024-3400")))

    result = await p.process_pool(session)
    assert [c.cve_id for c in result["new_cves"]] == ["CVE-2024-3400"]
    assert await fake.llen(pl.PROCESSING_KEY) == 0 and await fake.llen(pl.POOL_KEY) == 0

    # Not yet marked alerted (e.g. SMTP failed) -> still alertable next time.
    await fake.rpush(pl.POOL_KEY, p._serialize_cve(_nvd("CVE-2024-3400")))
    again = await p.process_pool(session)
    assert [c.cve_id for c in again["new_cves"]] == ["CVE-2024-3400"]

    await session.execute(update(CVE).values(alert_sent=True))
    await session.commit()
    await fake.rpush(pl.POOL_KEY, p._serialize_cve(_nvd("CVE-2024-3400")))
    third = await p.process_pool(session)
    assert third["new_cves"] == [] and third["filtered_count"] == 1


async def test_alert_on_modified(session, monkeypatch):
    """Alerted CVE + rule with alert_on_modified: silent baseline first, then
    one update alert per material change; nothing when the rule opts out."""
    import fakeredis.aioredis
    from sqlalchemy import select, update

    from app.engine import pipeline as pl
    from app.models.cve import CVE

    fake = fakeredis.aioredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(pl.aioredis, "from_url", lambda *a, **k: fake)
    monkeypatch.setattr(fake, "aclose", lambda: _noop())
    rule = {"id": 7, "name": "PAN", "enabled": True, "alert_on_modified": True, "pql": 'vendor:"palo alto"'}
    monkeypatch.setattr(pl, "get_rules", lambda: [rule])
    p = pl.CVEPipeline()

    async def run():
        await fake.rpush(pl.POOL_KEY, p._serialize_cve(_nvd("CVE-2024-3400")))
        return (await p.process_pool(session))["modified_cves"]

    await run()                                   # stored; alert pending
    await session.execute(update(CVE).values(alert_sent=True))  # alerted before snapshots existed
    await session.commit()

    assert await run() == []                      # baseline recorded silently
    row = (await session.execute(select(CVE))).scalar_one()
    await session.refresh(row)
    assert row.alert_snapshot and row.alert_snapshot["severity"] == "CRITICAL"

    # Pretend the last alert saw an older state.
    await session.execute(update(CVE).values(alert_snapshot={"severity": "HIGH", "cvss": 8.1, "kev": row.alert_snapshot["kev"]}))
    await session.commit()
    mods = await run()
    assert len(mods) == 1 and mods[0]["rule_name"] == "PAN"
    assert [c["field"] for c in mods[0]["changes"]] == ["Severity", "CVSS"]

    # The scan task stores the new snapshot after alerting -> quiet next time.
    await session.execute(update(CVE).values(alert_snapshot=mods[0]["snapshot"]))
    await session.commit()
    assert await run() == []

    # Rule opted out: a stale snapshot does not alert.
    await session.execute(update(CVE).values(alert_snapshot={"severity": "LOW", "cvss": 1.0, "kev": False}))
    await session.commit()
    rule["alert_on_modified"] = False
    assert await run() == []


async def _noop():
    return None


async def test_list_filters_and_streamed_export(session):
    import io
    from openpyxl import load_workbook
    from sqlalchemy import delete
    from app.api.routes_cves import list_cves
    from app.api.routes_export import export_cves
    from app.engine.dedup import dedup_and_store
    from app.models.cve import CVE

    await session.execute(delete(CVE))
    await session.commit()
    await dedup_and_store(session, [_kev("CVE-2024-3400"), _nvd("CVE-2024-3400"), _nvd("CVE-2021-44228")])
    await session.commit()

    async def ids(**kw):
        base = dict(page=1, per_page=50, sort_by="cve_id", sort_order="asc", severity=None, vendor=None,
                    product=None, search=None, source=None, kev_only=False, pql=None)
        res = await list_cves(**{**base, **kw}, db=session)
        return [c["cve_id"] for c in res["cves"]]

    assert await ids() == ["CVE-2021-44228", "CVE-2024-3400"]
    assert await ids(vendor="palo alto") == ["CVE-2024-3400"]          # display label
    assert await ids(source="CISA_KEV") == ["CVE-2024-3400"]           # any contributing source
    assert await ids(search="100%") == []                              # wildcard escaped
    assert await ids(pql='vendor:apache') == ["CVE-2021-44228"]

    resp = await export_cves(mode="filtered", severity=None, vendor="palo", product=None, search=None,
                             source=None, kev_only=False, sort_by="cve_id", sort_order="asc", pql=None, db=session)
    body = b"".join([c async for c in resp.body_iterator]) if hasattr(resp.body_iterator, "__aiter__") \
        else b"".join(resp.body_iterator)
    rows = list(load_workbook(io.BytesIO(body)).active.iter_rows(values_only=True))
    assert rows[0][0] == "CVE ID" and len(rows) == 2
    assert rows[1][0] == "CVE-2024-3400" and rows[1][1] == "Palo Alto Networks" and rows[1][6] == "Yes"


def test_ensure_admin_creates_and_replaces_default(fresh_schema, monkeypatch):
    from sqlalchemy import create_engine, text
    from app import db_bootstrap
    from app.config import settings
    from app.services.password import hash_password, verify_password

    eng = create_engine(TEST_DB.replace("+asyncpg", ""))
    with eng.begin() as c:
        c.execute(text("DELETE FROM users"))
    monkeypatch.setattr(settings, "admin_initial_password", "correct-horse-battery")
    db_bootstrap.ensure_admin(eng)
    with eng.begin() as c:
        row = c.execute(text("SELECT password_hash, role FROM users WHERE username='admin'")).one()
        assert row.role == "ADMIN" and verify_password("correct-horse-battery", row.password_hash)
        c.execute(text("UPDATE users SET password_hash=:h WHERE username='admin'"), {"h": hash_password("changeme")})

    monkeypatch.setattr(settings, "admin_initial_password", "")
    monkeypatch.setattr(settings, "app_env", "production")
    import pytest
    with pytest.raises(SystemExit):
        db_bootstrap.ensure_admin(eng)
    monkeypatch.setattr(settings, "admin_initial_password", "another-long-secret")
    db_bootstrap.ensure_admin(eng)
    with eng.begin() as c:
        h = c.execute(text("SELECT password_hash FROM users WHERE username='admin'")).scalar()
    assert verify_password("another-long-secret", h) and not verify_password("changeme", h)
    eng.dispose()


async def test_mitre_backfill_fills_unanalysed_cve_without_alerting(session, tmp_path):
    import zipfile

    from sqlalchemy import select

    from app.engine.identity_backfill import enrich_batch, iter_cvelist_zip
    from app.models.cve import CVE

    # NVD has not analysed it yet: no configurations, so no vendor/product.
    session.add(CVE(cve_id="CVE-2026-0001", source="NVD", sources=["NVD"], alert_sent=True,
                    raw_json={"id": "CVE-2026-0001", "vulnStatus": "Awaiting Analysis"}, cpe_names=[]))
    await session.commit()

    record = {"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"},
              "containers": {"cna": {"affected": [{"vendor": "Example Corp", "product": "Widget Server"}]}}}
    archive = tmp_path / "cvelist.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("cvelistV5-main/cves/2026/0xxx/CVE-2026-0001.json", json.dumps(record))
        zf.writestr("cvelistV5-main/cves/2026/0xxx/CVE-2026-9999.json", json.dumps(
            {"cveMetadata": {"cveId": "CVE-2026-9999"}, "containers": {}}))
        zf.writestr("cvelistV5-main/README.md", "not a CVE")

    records = dict(iter_cvelist_zip(str(archive)))
    assert set(records) == {"CVE-2026-0001", "CVE-2026-9999"}

    matched, changed = await enrich_batch(session, records)
    await session.commit()
    assert (matched, changed) == (1, 1)

    row = (await session.execute(select(CVE))).scalar_one()
    assert row.vendor and row.product
    assert "MITRE" in row.identity_candidates
    assert row.alert_sent is True
    assert (await session.execute(select(CVE).where(CVE.cve_id == "CVE-2026-9999"))).first() is None


async def test_alerts_off_summary_is_the_notification(session, monkeypatch):
    """MAIL_CVE_ALERTS=false: no per-CVE e-mail; the CVE is still marked
    alerted, listed in the summary, and logged as sent once the summary is."""
    from sqlalchemy import select

    from app.config import settings
    from app.models.alert_log import AlertLog
    from app.models.cve import CVE
    from app.services import smtp_service
    from app.tasks import cve_tasks

    from app.services import mail_switches
    monkeypatch.setattr(settings, "mail_cve_alerts", True)       # env default: on ...
    monkeypatch.setattr(mail_switches, "_cache", {"at": 0.0, "value": None})
    await mail_switches.save(session, {"cve_alerts": False, "scan_summary": "hits"}, "tester")  # ... dashboard: off
    assert (await mail_switches.current(session, fresh=True))["cve_alerts"] is False
    calls = {"alert": 0, "summary": []}

    async def no_alert(*a, **k):
        calls["alert"] += 1
        return {"status": "sent"}

    async def fake_send(subject, html_body, recipients=None, text_body=None):
        calls["summary"].append(subject)
        return {"status": "sent"}

    monkeypatch.setattr(smtp_service, "send_cve_alert", no_alert)
    monkeypatch.setattr(smtp_service, "send_email", fake_send)

    nvd = _nvd("CVE-2024-3400")
    session.add(CVE(cve_id=nvd.cve_id, source="NVD", sources=["NVD"], vendor="paloaltonetworks",
                    product="pan-os", severity="CRITICAL", cvss_score=10.0, kev_flag=True))
    await session.commit()

    summary = await cve_tasks.notify_matches(session, [nvd], [], {nvd.cve_id: "PAN"})
    summary.update(total_fetched=1, filtered=1, existing=0, total_new_stored=1)
    await cve_tasks.send_summary_and_record(session, summary)

    assert calls["alert"] == 0
    assert len(calls["summary"]) == 1 and "1 matched CVE" in calls["summary"][0]
    assert summary["new_alerted"] == 1 and summary["alerts_failed"] == 0
    row = (await session.execute(select(CVE))).scalar_one()
    assert row.alert_sent is True
    log = (await session.execute(select(AlertLog))).scalar_one()
    assert (log.status, log.rule_name, log.is_new_cve) == ("sent", "PAN", True)


async def test_bulk_close_by_ids_and_by_filter(session, monkeypatch):
    """Bulk close: by ids, then every open alert matching a filter; closed ones are skipped."""
    from types import SimpleNamespace

    from fastapi import HTTPException
    from sqlalchemy import select, text

    from app.api import routes_alerts as ra
    from app.models.alert_log import AlertLog

    await session.execute(text("TRUNCATE alert_logs RESTART IDENTITY"))
    uid = (await session.execute(text(
        "INSERT INTO users (username, full_name, password_hash, role, is_active, created_at) "
        "VALUES ('bulk_t', 'Bulk Tester', 'x', 'SOC', true, now()) "
        "ON CONFLICT (username) DO UPDATE SET full_name = EXCLUDED.full_name RETURNING id"))).scalar()
    for i, st in enumerate(["sent", "sent", "stored", "stored", "closed"]):
        session.add(AlertLog(cve_id=f"CVE-2026-{i:04d}", status=st, rule_name="R"))
    await session.commit()

    dispatched = []

    async def fake_dispatch(db, cve, **kw):
        dispatched.append(kw["case"]["alert_id"])

    async def no_audit(**kw):
        return None

    monkeypatch.setattr(ra, "dispatch_case_close", fake_dispatch)
    monkeypatch.setattr(ra, "audit", no_audit)
    req = SimpleNamespace(state=SimpleNamespace(user={"id": uid, "username": "bulk_t", "full_name": "Bulk Tester"}))

    with pytest.raises(HTTPException):
        await ra.close_alerts_bulk(ra.BulkCloseRequest(), req, session)

    r = await ra.close_alerts_bulk(ra.BulkCloseRequest(ids=[1, 5], notes="dup"), req, session)
    assert r["closed"] == 1 and dispatched == []           # 5 was already closed; no integration enabled

    await session.execute(text("INSERT INTO integrations (name, type, url, enabled, created_at) "
                               "VALUES ('crm', 'webhook', 'http://crm.invalid/', true, now())"))
    await session.commit()
    monkeypatch.setattr(ra, "BULK_CLOSE_MAX_WITH_INTEGRATIONS", 1)
    with pytest.raises(HTTPException):                     # 2 open stored alerts > limit of 1
        await ra.close_alerts_bulk(ra.BulkCloseRequest(filter=ra.AlertFilter(status="stored")), req, session)
    r = await ra.close_alerts_bulk(ra.BulkCloseRequest(ids=[2]), req, session)
    assert r["closed"] == 1 and dispatched == [2]
    await session.execute(text("DELETE FROM integrations"))
    await session.commit()

    r = await ra.close_alerts_bulk(ra.BulkCloseRequest(filter=ra.AlertFilter(status="stored")), req, session)
    assert r["closed"] == 2

    session.expire_all()
    rows = {a.id: a for a in (await session.execute(select(AlertLog))).scalars()}
    assert [rows[i].status for i in range(1, 6)] == ["closed"] * 5
    assert rows[1].close_notes == "dup" and rows[1].closed_by_name == "Bulk Tester"
