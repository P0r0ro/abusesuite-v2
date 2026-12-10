"""Rules keep matching after the identity rework (keys vs display labels)."""

from __future__ import annotations

from app.engine.filter_engine import match_cve_against_rule
from app.engine.query_engine import evaluate_query, parse_pql_to_conditions
from app.engine.sources.base import NormalizedCVE


def _cve(vendor, product, vlabel=None, plabel=None, **kw):
    c = NormalizedCVE(cve_id="CVE-2099-1", **kw)
    c.vendor, c.product, c.vendor_label, c.product_label = vendor, product, vlabel, plabel
    return c


def rule(pql):
    return {"id": 1, "name": "t", "pql": pql}


def test_rules_match_key_or_label():
    c = _cve("paloaltonetworks", "pan-os", "Palo Alto Networks", "PAN-OS")
    assert match_cve_against_rule(c, rule('vendor:"palo alto"'))
    assert match_cve_against_rule(c, rule("vendor:=paloaltonetworks"))
    assert match_cve_against_rule(c, rule('product:~"(?i)pan-?os"'))
    assert not match_cve_against_rule(c, rule("vendor:!palo"))
    assert match_cve_against_rule(c, rule("vendor:!cisco"))


def test_negation_on_lists_means_no_item_matches():
    record = {"weaknesses": ["CWE-79", "CWE-89"]}
    assert not evaluate_query(record, parse_pql_to_conditions("weaknesses:!CWE-79"))
    assert evaluate_query(record, parse_pql_to_conditions("weaknesses:!CWE-22"))


def test_blank_vendor():
    assert match_cve_against_rule(_cve(None, None), rule("vendor:blank"))
    assert not match_cve_against_rule(_cve("acme", "x"), rule("vendor:blank"))
