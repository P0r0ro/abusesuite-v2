"""Every e-mail renders, and CVE text is escaped."""

from app.services import smtp_service as m

EVIL = '<script>alert(1)</script>'
CVE = {"cve_id": "CVE-2024-3400", "vendor": "Palo Alto Networks", "product": "PAN-OS",
       "severity": "CRITICAL", "cvss_score": 10.0, "kev_flag": True, "affected_count": 3,
       "description": f"Command injection {EVIL}", "sources": ["NVD", "CISA_KEV"],
       "published_date": "2024-04-12T08:15:00", "cvss_scores": {"NVD": {"score": 10.0, "version": "3.1"}}}


def test_alert():
    html = m.render("alert", section="CVE alert", cve=CVE, rule_name=f"r{EVIL}", link="https://x/cve/1")
    assert "CVE-2024-3400" in html and "KNOWN EXPLOITED" in html and "+2 more" in html
    assert EVIL not in html and "&lt;script&gt;" in html


def test_others():
    rows = [m._cve_view(CVE)]
    s = dict(total_fetched=10, filtered=2, new_alerted=1, alerts_failed=0, existing=1, total_new_stored=3)
    assert "Scan summary" in m.render("scan_summary", section="Scan summary", s=s, status_text="ok", cves=rows)
    assert "Rule test" in m.render("filter_test", section="Rule test", rule_name="x", rule_id=1, pql="vendor:x",
                                   total_tested=1000, match_count=5, match_rate=0.5, elapsed=0.2, cves=rows)
    h = m.render("health", section="Health", report={"components_status": {"database": "ok", "redis": "error: x"},
                                                      "total_cves_in_db": 250000, "errors": [EVIL]})
    assert "250,000" in h and EVIL not in h
    assert EVIL not in m.render("message", section="F", heading=EVIL, paragraphs=[EVIL], rows=[("From", EVIL)])


def test_alert_subject_kev_without_severity(monkeypatch):
    import asyncio
    from app.services import smtp_service as m
    sent = {}

    async def fake_send(subject, html_body, recipients):
        sent["subject"], sent["html"] = subject, html_body
        return {"ok": True}

    monkeypatch.setattr(m, "send_email", fake_send)
    monkeypatch.setattr(m.settings, "public_base_url", "https://suite.example")
    asyncio.run(m.send_cve_alert({"cve_id": "CVE-2024-1", "kev_flag": True, "vendor": "Acme"}, "r"))
    assert sent["subject"] == "[KEV] CVE-2024-1 - Acme"
    assert "UNKNOWN" not in sent["html"] and "KNOWN EXPLOITED" in sent["html"]
    assert "https://suite.example/cves/CVE-2024-1" in sent["html"]
    asyncio.run(m.send_cve_alert({"cve_id": "CVE-2024-2", "severity": "high", "kev_flag": True}, "r"))
    assert sent["subject"] == "[HIGH] [KEV] CVE-2024-2"
    asyncio.run(m.send_cve_alert({"cve_id": "CVE-2024-3"}, "r"))
    assert sent["subject"] == "[UNKNOWN] CVE-2024-3"


def _capture(monkeypatch):
    sent = []

    async def fake_send(subject, html_body, recipients=None, text_body=None):
        sent.append({"subject": subject, "html": html_body, "to": recipients})
        return {"status": "sent"}

    monkeypatch.setattr(m, "send_email", fake_send)
    monkeypatch.setattr(m.settings, "alert_recipients", "soc@corp.example")
    monkeypatch.setattr(m.settings, "scan_recipients", "admin@corp.example")
    return sent


def _summary(mode, per_cve, matched, monkeypatch):
    import asyncio
    switches = {"scan_summary": mode, "cve_alerts": per_cve}
    s = dict(total_fetched=100, filtered=3, new_alerted=0, alerts_failed=0, existing=5, total_new_stored=7)
    return asyncio.run(m.send_scan_summary(s, matched_cves=matched, switches=switches))


def test_summary_hits_mode_skips_scans_without_matches(monkeypatch):
    sent = _capture(monkeypatch)
    assert _summary("hits", True, [], monkeypatch) == {"status": "skipped"}
    assert _summary("off", True, [{**CVE, "rule": "PAN"}], monkeypatch) == {"status": "skipped"}
    assert sent == []
    _summary("always", True, [], monkeypatch)
    assert sent[0]["to"] == ["admin@corp.example"]


def test_summary_lists_every_match_when_per_cve_alerts_are_off(monkeypatch):
    sent = _capture(monkeypatch)
    matched = [{**CVE, "cve_id": f"CVE-2026-{i:04d}", "rule": f"Rule {EVIL}"} for i in range(30)]
    _summary("hits", False, matched, monkeypatch)
    mail = sent[0]
    assert mail["to"] == ["soc@corp.example"]
    assert mail["subject"].startswith("[KEV] Scan: 30 matched CVEs")
    assert "CVE-2026-0029" in mail["html"] and "(first" not in mail["html"]
    assert "Rule &lt;script&gt;" in mail["html"]
    assert EVIL not in mail["html"]


def test_summary_caps_list_when_per_cve_alerts_are_on(monkeypatch):
    sent = _capture(monkeypatch)
    matched = [{**CVE, "cve_id": f"CVE-2026-{i:04d}"} for i in range(30)]
    _summary("always", True, matched, monkeypatch)
    assert "first 20 of 30" in sent[0]["html"]
