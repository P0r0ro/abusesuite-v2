"""Every /api route is covered by the access policy.

Walks the FastAPI route table; for each route asserts anonymous users are
rejected (unless PUBLIC) and SOC users are rejected on ADMIN routes. Handlers
are never reached for rejected requests, so no database is needed.
"""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from app.security import policy, sessions

ADMIN_EXPECTED = [
    ("GET", "/api/auth/users"), ("POST", "/api/auth/users"), ("GET", "/api/auth/audit-log"),
    ("POST", "/api/auth/toggles"), ("POST", "/api/dashboard/clear-data"),
    ("POST", "/api/dashboard/initialize-db"), ("POST", "/api/dashboard/initialize-db-local"),
    ("DELETE", "/api/logs/clear"), ("POST", "/api/integrations"), ("PUT", "/api/integrations/1"),
    ("POST", "/api/integrations/1/test"), ("POST", "/api/health-reports/send"),
    ("POST", "/api/vendor-product/sync-cpe"), ("POST", "/api/cves/identity/recompute"),
    ("GET", "/api/feedback/export"), ("POST", "/api/test/smtp"), ("POST", "/api/test/full-chain"),
]


@pytest.fixture(scope="module")
def app_routes():
    from app.main import app
    out = []
    for r in app.routes:
        path = getattr(r, "path", "")
        if not path.startswith("/api/"):
            continue
        concrete = re.sub(r"\{[^}]+\}", "1", path)
        for m in sorted(getattr(r, "methods", set()) - {"HEAD", "OPTIONS"}):
            out.append((m, concrete))
    return out


@pytest.fixture
def client(monkeypatch):
    from app.main import app
    current = {"user": None}

    async def fake_get_session(token):
        return current["user"]

    async def fake_toggles():
        return dict(sessions.DEFAULT_TOGGLES)

    monkeypatch.setattr(sessions, "get_session", fake_get_session)
    monkeypatch.setattr(sessions, "load_toggles", fake_toggles)
    c = TestClient(app)
    c.current = current
    return c


def test_policy_levels():
    for method, path in ADMIN_EXPECTED:
        assert policy.required_level(method, path) == policy.ADMIN, (method, path)
    assert policy.required_level("GET", "/api/health") == policy.PUBLIC
    assert policy.required_level("GET", "/api/health-reports") == policy.USER  # not a prefix match
    assert policy.required_level("GET", "/api/health-reports/scheduler") == policy.USER
    assert policy.required_level("POST", "/api/health-reports/send") == policy.ADMIN


def test_anonymous_rejected_everywhere_except_public(client, app_routes):
    for method, path in app_routes:
        level = policy.required_level(method, path)
        if level == policy.PUBLIC:
            continue
        r = client.request(method, path)
        assert r.status_code == 401, (method, path, r.status_code)


def test_soc_rejected_on_admin_routes(client, app_routes):
    client.current["user"] = {"id": 2, "username": "analyst", "role": "SOC"}
    for method, path in app_routes:
        level = policy.required_level(method, path)
        if level == policy.ADMIN or level.startswith("toggle:"):
            r = client.request(method, path)
            assert r.status_code == 403, (method, path, r.status_code)


def test_feedback_export_and_health_reports_not_public(client):
    assert client.get("/api/feedback/export").status_code == 401
    assert client.post("/api/health-reports/send").status_code == 401
    assert client.get("/api/health-reports/scheduler").status_code == 401


def test_mail_settings_need_the_toggle(client, monkeypatch):
    """Mail settings are hidden from SOC users unless an admin grants soc_mail_settings."""
    assert policy.required_level("GET", "/api/settings/mail") == "toggle:soc_mail_settings"
    assert policy.required_level("GET", "/api/settings/intel-keys") == policy.ADMIN
    client.current["user"] = {"id": 2, "username": "analyst", "role": "SOC"}
    assert client.get("/api/settings/mail").status_code == 403
    assert client.put("/api/settings/mail", json={"canary": False}).status_code == 403

    async def granted():
        return {**sessions.DEFAULT_TOGGLES, "soc_mail_settings": True}

    monkeypatch.setattr(sessions, "load_toggles", granted)
    from app.services import mail_switches

    async def no_db(*a, **k):
        return mail_switches.defaults()

    monkeypatch.setattr(mail_switches, "current", no_db)
    r = client.get("/api/settings/mail")
    assert r.status_code == 200 and set(r.json()["switches"]) == set(mail_switches.FIELDS)
    # Intel keys stay admin-only even with the mail toggle.
    assert client.get("/api/settings/intel-keys").status_code == 403


def test_mail_switch_validation():
    import pytest as _pytest

    from app.services import mail_switches as ms
    assert ms.validate({"cve_alerts": False, "scan_summary": "hits"}) == {"cve_alerts": False, "scan_summary": "hits"}
    for bad in ({"cve_alerts": "no"}, {"scan_summary": "sometimes"}, {"smtp_from": "x"}):
        with _pytest.raises(ValueError):
            ms.validate(bad)
    merged = ms.merge({"canary": False, "scan_summary": "bogus", "old_key": 1})
    assert merged["canary"] is False and merged["scan_summary"] == ms.defaults()["scan_summary"]
