from types import SimpleNamespace as NS

from app.engine.alert_changes import material_changes, snapshot


def test_snapshot_normalises():
    assert snapshot(NS(severity="high", cvss_score=8.149, kev_flag=None)) == {"severity": "HIGH", "cvss": 8.1, "kev": False}
    assert snapshot(NS(severity=None, cvss_score=None, kev_flag=True)) == {"severity": None, "cvss": None, "kev": True}


def test_no_baseline_means_no_alert():
    assert material_changes(None, {"severity": "HIGH", "cvss": 8.1, "kev": True}) == []


def test_material_changes():
    old = {"severity": "HIGH", "cvss": 8.1, "kev": False}
    assert material_changes(old, dict(old)) == []
    ch = material_changes(old, {"severity": "CRITICAL", "cvss": 9.8, "kev": True})
    assert [c["field"] for c in ch] == ["Severity", "CVSS", "Known exploited"]
    assert ch[1] == {"field": "CVSS", "before": "8.1", "after": "9.8"}


def test_kev_removal_does_not_alert():
    assert material_changes({"severity": "HIGH", "cvss": 8.1, "kev": True}, {"severity": "HIGH", "cvss": 8.1, "kev": False}) == []
