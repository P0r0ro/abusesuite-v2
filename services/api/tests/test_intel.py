"""Intel service: validation, key rotation, VT verdicts, caching."""

from __future__ import annotations

import fakeredis.aioredis
import httpx
import pytest

from app.security import sessions
from app.services import intel


@pytest.fixture(autouse=True)
def fake_redis(monkeypatch):
    r = fakeredis.aioredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(sessions, "_redis", r)
    return r


def _keys(monkeypatch, service_keys):
    async def load_keys(service):
        return service_keys.get(service, [])
    monkeypatch.setattr(intel, "load_keys", load_keys)


class FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    async def get(self, url, params=None, headers=None):
        self.calls.append((url, headers))
        status, body, hdrs = self.responses.pop(0)
        return httpx.Response(status, json=body, headers=hdrs or {}, request=httpx.Request("GET", url))


@pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.1.1", "127.0.0.1", "100.64.0.1", "::1", "fe80::1", "not-an-ip"])
def test_non_global_or_invalid_ips_rejected(ip):
    with pytest.raises(intel.IntelError) as e:
        intel.normalize_ip(ip)
    assert e.value.status == 400


def test_hash_validation():
    assert intel.normalize_hash(" D41D8CD98F00B204E9800998ECF8427E ") == "d41d8cd98f00b204e9800998ecf8427e"
    with pytest.raises(intel.IntelError):
        intel.normalize_hash("xyz")


async def test_abuseipdb_rotates_to_next_key_on_429(monkeypatch):
    _keys(monkeypatch, {"abuseipdb": ["k" * 40, "j" * 40]})
    client = FakeClient([
        (429, {"errors": [{"detail": "quota"}]}, {"x-ratelimit-remaining": "0"}),
        (200, {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 12, "reports": [
            {"categories": [18, 22]}, {"categories": [18]}]}}, {"x-ratelimit-remaining": "999"}),
    ])
    monkeypatch.setattr(intel, "_client", client)
    out = await intel.abuseipdb_check("8.8.8.8")
    assert out["abuse_score"] == 12 and out["top_categories"][0] == 18 and out["cached"] is False
    assert client.calls[0][1]["Key"] != client.calls[1][1]["Key"]
    again = await intel.abuseipdb_check("8.8.8.8")
    assert again["cached"] is True and len(client.calls) == 2


async def test_no_keys_is_a_clear_error(monkeypatch):
    _keys(monkeypatch, {})
    with pytest.raises(intel.IntelError) as e:
        await intel.abuseipdb_check("8.8.8.8")
    assert e.value.status == 503


async def test_vt_not_found_and_verdicts(monkeypatch):
    _keys(monkeypatch, {"vt": ["v" * 64]})
    monkeypatch.setattr(intel, "_client", FakeClient([(404, {"error": {"code": "NotFoundError"}}, None)]))
    out = await intel.vt_file("d41d8cd98f00b204e9800998ecf8427e")
    assert out["found"] is False and out["verdict"] == "unknown"

    attr = {"last_analysis_stats": {"malicious": 6, "undetected": 60},
            "last_analysis_results": {"Kaspersky": {"result": "Trojan.Win32.X"}},
            "popular_threat_classification": {"suggested_threat_label": "trojan.x"}}
    s = intel.vt_summary("h", attr)
    assert s["verdict"] == "malicious" and s["top_detection"] == "Kaspersky: Trojan.Win32.X"
    assert intel.vt_summary("h", {"last_analysis_stats": {"suspicious": 1, "undetected": 5}})["verdict"] == "suspicious"
    assert intel.vt_summary("h", {"last_analysis_stats": {"undetected": 5}})["verdict"] == "clean"


async def test_vt_slot_paces_requests(monkeypatch, fake_redis):
    keys = ["a" * 64]
    k1 = await intel._vt_acquire(keys)
    assert k1 == keys[0]
    monkeypatch.setattr(intel, "VT_MAX_WAIT_S", 0.6)
    with pytest.raises(intel.IntelError) as e:
        await intel._vt_acquire(keys)  # slot still held
    assert e.value.status == 429 and e.value.retry_after


async def test_deep_health_hides_details_for_anonymous(monkeypatch):
    from app.services import deep_health as dh

    async def fake_pg():
        raise RuntimeError("password authentication failed for user secretuser")

    async def fake_bundle():
        up = dh._up("x")
        return up, up, {"status": "up", "detail": "0 queued", "last_sync": {}}

    async def fake_smtp():
        return dh._up("220 relay")

    monkeypatch.setattr(dh, "_postgres", fake_pg)
    monkeypatch.setattr(dh, "_redis_and_beat", fake_bundle)
    monkeypatch.setattr(dh, "_workers_sync", lambda: dh._up("1 worker(s)"))
    monkeypatch.setattr(dh, "_smtp", fake_smtp)
    code, body = await dh.probe(detailed=False)
    assert code == 503 and body["components"]["postgres"] == {"status": "down"}
    assert "secretuser" not in str(body)
    code, body = await dh.probe(detailed=True)
    assert "secretuser" in body["components"]["postgres"]["detail"]


def test_vt_detections_and_ip_comments():
    attr = {"last_analysis_stats": {"malicious": 3, "undetected": 60},
            "last_analysis_results": {
                "Zeta": {"category": "malicious", "result": "Gen.Z"},
                "Microsoft": {"category": "malicious", "result": "Trojan:Win32/X"},
                "Alpha": {"category": "malicious", "result": "Gen.A"},
                "Clean": {"category": "undetected", "result": None}}}
    d = intel.vt_summary("h", attr)["detections"]
    assert d[0] == {"engine": "Microsoft", "result": "Trojan:Win32/X"}
    assert [x["engine"] for x in d[1:]] == ["Alpha", "Zeta"]

    s = intel._abuseipdb_summary({"reports": [
        {"categories": [18], "comment": "  ssh  brute\nforce "}, {"categories": [18], "comment": "ssh brute force"},
        {"categories": [22], "comment": ""}, {"categories": [14], "comment": "x" * 400},
    ]})
    assert s["comments"][0] == "ssh brute force"
    assert len(s["comments"]) == 2 and len(s["comments"][1]) == 160
    assert s["top_categories"][0] == 18
