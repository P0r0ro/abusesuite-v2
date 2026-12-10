"""Vendor/product identity resolution.

Real NVD / cve.org / CISA KEV records live in tests/fixtures/identity. The
expected values are what an analyst would write in the CVE table. Each case
also documents what the legacy extractor produced, i.e. the bug being fixed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.engine.identity import candidates as C
from app.engine.identity import resolve, split_legacy_strings
from app.engine.identity.catalog import Catalog
from app.engine.identity.normalize import (
    parse_cpe, prettify, product_key, product_match, vendor_key, vendor_match,
)

FIX = Path(__file__).parent / "fixtures" / "identity"
KEV = json.loads((FIX / "kev" / "entries.json").read_text())


def _load(kind: str, cve_id: str) -> dict:
    return json.loads((FIX / kind / f"{cve_id}.json").read_text())


def _all_sources(cve_id: str):
    cands = C.from_nvd(_load("nvd", cve_id)) + C.from_cvelist(_load("cvelist", cve_id))
    if cve_id in KEV:
        cands += C.from_kev(KEV[cve_id])
    return cands


# (cve, expected vendor key, expected product key, product label, legacy wrong value)
REAL_CASES = [
    ("CVE-2021-44228", "apache", "log4j", "Log4j2", "siemens/6bk1602-0aa12-0tp0_firmware"),
    ("CVE-2023-20198", "cisco", "ios_xe", "IOS XE Software", "rockwellautomation/allen-bradley_stratix_5200_firmware"),
    ("CVE-2023-28597", "zoom", "zoom", "Zoom", "zoom/rooms"),
    ("CVE-2024-21762", "fortinet", "fortios", "FortiOS", "fortinet/fortiproxy"),
    ("CVE-2024-3400", "paloaltonetworks", "pan-os", "PAN-OS", None),
    ("CVE-2023-46604", "apache", "activemq", "ActiveMQ", None),
    ("CVE-2024-4577", "php", "php", "PHP", None),
    ("CVE-2023-1389", "tp-link", "archer_ax21_firmware", "Archer AX21 (AX1800)", None),
]


@pytest.mark.parametrize("cve_id,vendor,product,label,_legacy", REAL_CASES)
def test_real_cves_all_sources(cve_id, vendor, product, label, _legacy):
    ident = resolve(_all_sources(cve_id))
    assert (ident.vendor, ident.product) == (vendor, product)
    assert ident.product_label == label
    assert ident.method == "nvd_cpe"
    assert ident.affected[0].product == product


@pytest.mark.parametrize("cve_id", [c[0] for c in REAL_CASES])
def test_real_cves_before_nvd_analysis_pick_cna_product(cve_id):
    """Fresh CVEs have no NVD CPEs yet; the CNA's own entry must be used."""
    cands = C.from_cvelist(_load("cvelist", cve_id))
    ident = resolve(cands)
    assert ident.method == "cna"
    assert ident.product and "n/a" not in ident.product
    assert ident.vendor and ident.vendor != "n/a"


def test_nvd_ignores_running_on_platform_cpes():
    record = {
        "configurations": [{"operator": "AND", "nodes": [
            {"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"}]},
            {"operator": "OR", "cpeMatch": [
                {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]},
        ]}],
    }
    cands = C.from_nvd(record)
    assert {(c.vendor, c.product) for c in cands} == {("acme", "widget")}


def test_nvd_record_with_no_vulnerable_cpe_still_names_the_product():
    # Older NVD records sometimes mark every CPE vulnerable:false.
    record = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": False, "criteria": "cpe:2.3:h:belkin:54g_router:f5d7130:*:*:*:*:*:*:*"}]}]}]}
    cands = C.from_nvd(record)
    assert [(c.vendor, c.product, c.rank) for c in cands] == [
        ("belkin", "54g_router", C.RANK_NVD_CPE_ONLY_FALSE)]
    assert (resolve(cands).vendor, resolve(cands).product) == ("belkin", "54g_router")


def test_rejected_nvd_record_gives_no_candidates():
    record = {"vulnStatus": "Rejected", "sourceIdentifier": "secalert@redhat.com"}
    assert C.from_nvd(record) == []


def test_later_authoritative_source_overrides_heuristic_guess():
    heuristic = C.from_heuristics("A vulnerability was found in Foo Barcms up to 1.2.")
    nvd = C.from_nvd({"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:foosoft:bar_cms:*:*:*:*:*:*:*:*"}]}]}]})
    first = resolve(heuristic)
    assert first.method == "description"
    final = resolve(heuristic + nvd)
    assert (final.vendor, final.product) == ("foosoft", "bar_cms")


@pytest.mark.parametrize("vendor,product", [("n/a", "n/a"), ("N/A", "*"), ("unknown", "-"), ("", "")])
def test_null_tokens_produce_no_candidate(vendor, product):
    rec = {"containers": {"cna": {"affected": [{"vendor": vendor, "product": product}]}}}
    assert C.from_cvelist(rec) == []


def test_cna_vendor_and_product_come_from_same_entry():
    rec = {"containers": {"cna": {"affected": [
        {"vendor": "n/a", "product": "Widget Pro"},
        {"vendor": "Acme", "product": "n/a"},
    ]}}}
    ident = resolve(C.from_cvelist(rec))
    # Legacy code paired the first vendor with the first product: acme/widget pro.
    assert ident.product == "widget_pro"
    assert ident.affected[0].vendor is None or ident.vendor == "acme"


def test_vendor_folded_into_product_is_split():
    rec = {"containers": {"cna": {"affected": [{"vendor": "n/a", "product": "TP-Link Archer C7"}]}}}
    ident = resolve(C.from_cvelist(rec))
    assert (ident.vendor, ident.product) == ("tp-link", "archer_c7")


def test_kev_multiword_vendor_not_split_on_space():
    ident = resolve(C.from_kev({"vendorProject": "Palo Alto Networks", "product": "PAN-OS"}))
    # Legacy: vendor "palo", product "alto networks pan-os"
    assert ident.vendor == "palo_alto_networks"
    assert ident.vendor_label == "Palo Alto Networks"
    assert ident.product == "pan-os"


def test_kev_multiple_products_is_null():
    ident = resolve(C.from_kev({"vendorProject": "Microsoft", "product": "Multiple Products"}))
    assert ident.vendor == "microsoft" and ident.product is None


def test_redhat_uses_component_not_distro():
    item = {"affected_release": [{"product_name": "Red Hat Enterprise Linux 9",
                                  "package": "openssl-1:3.0.7-27.el9"}],
            "package_state": [{"product_name": "Red Hat Enterprise Linux 8", "package_name": "openssl"}]}
    cands = C.from_redhat(item)
    assert [c.product for c in cands] == ["openssl"]
    assert all(c.vendor is None for c in cands)


def test_catalog_canonicalizes_and_infers_vendor():
    cat = Catalog.build(
        vendor_rows=[(1, "paloaltonetworks", "Palo Alto Networks"), (2, "openssl", "OpenSSL")],
        product_rows=[(10, "pan-os", "PAN-OS", "paloaltonetworks"), (11, "openssl", "OpenSSL", "openssl")],
    )
    ident = resolve(C.from_kev({"vendorProject": "Palo Alto Networks", "product": "PAN-OS"}), cat)
    assert (ident.vendor, ident.product, ident.vendor_id, ident.product_id) == ("paloaltonetworks", "pan-os", 1, 10)

    rh = resolve(C.from_redhat({"package_state": [{"package_name": "openssl"}]}), cat)
    assert (rh.vendor, rh.product) == ("openssl", "openssl")


def test_legacy_vendor_product_strings_split_with_catalog():
    cat = Catalog.build([(1, "paloaltonetworks", None)], [])
    cands = split_legacy_strings(["Palo Alto Networks PAN-OS"], cat)
    assert [(c.vendor, c.product) for c in cands] == [("paloaltonetworks", "pan-os")]


def test_unrelated_downstream_products_do_not_win_over_cna():
    rec_cna = {"containers": {"cna": {"affected": [{"vendor": "Example", "product": "Libfoo"}]}}}
    nvd = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:bigcorp:router_firmware:*:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:example:libfoo:*:*:*:*:*:*:*:*"},
    ]}]}]}
    ident = resolve(C.from_nvd(nvd) + C.from_cvelist(rec_cna))
    assert (ident.vendor, ident.product) == ("example", "libfoo")
    assert len(ident.affected) == 2


def test_rejected_cve_gets_no_identity():
    assert resolve(C.from_heuristics("Rejected reason: DO NOT USE THIS CANDIDATE NUMBER.")).vendor is None


# ── normalize ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw,expected", [
    ("Cisco Systems, Inc.", "cisco"),
    ("The Apache Software Foundation", "apache"),
    ("Fortinet, Inc.", "fortinet"),
    ("The PHP Group", "php"),
    ("n/a", None),
])
def test_vendor_key(raw, expected):
    assert vendor_key(raw) == expected


def test_parse_cpe_handles_escapes_and_wildcards():
    assert parse_cpe(r"cpe:2.3:a:foo\:bar:baz:*:*:*:*:*:*:*:*") == ("a", "foo:bar", "baz")
    assert parse_cpe("cpe:2.3:a:*:*:*:*:*:*:*:*:*:*") == ("a", None, None)
    assert parse_cpe("not-a-cpe") == (None, None, None)


def test_prettify():
    assert prettify("ios_xe") == "IOS XE"
    assert prettify("http_server") == "HTTP Server"
    assert prettify("pan-os") == "PAN-OS"
    assert prettify("linux_kernel") == "Linux Kernel"


def test_fuzzy_matching():
    assert product_match("cisco_ios_xe_software", "ios_xe", ["cisco"])
    assert product_match("apache_log4j2", "log4j", ["apache"])
    assert not product_match("rooms", "zoom", ["zoom"])
    assert vendor_match("zoom_video_communications", "zoom")
    assert not vendor_match("zoom", "cisco")
    assert product_key("Zoom (for Android, iOS)") == "zoom"
