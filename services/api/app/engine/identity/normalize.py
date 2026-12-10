"""Name normalization for vendor/product identity.

Three forms of every name are used:

* **label**  – what a human should read ("Palo Alto Networks", "PAN-OS").
* **key**    – the stored canonical form, CPE style: lowercase, spaces → "_",
               hyphens and dots kept ("palo_alto_networks", "pan-os").
* **loose**  – alphanumerics only ("paloaltonetworks", "panos"). Used to decide
               whether two spellings refer to the same thing, so the CNA's
               "Palo Alto Networks" and NVD's CPE vendor "paloaltonetworks"
               collapse into one entity.
"""

from __future__ import annotations

import re
from typing import Iterable, Optional, Tuple

# Values sources use to mean "no value". Compared after lowercasing/stripping.
NULL_TOKENS = frozenset({
    "", "n/a", "na", "n.a.", "none", "null", "nil", "unknown", "unspecified",
    "not applicable", "*", "-", "?", "tbd", "various", "multiple",
    "multiple vendors", "multiple products", "all", "all versions",
})

# Corporate suffixes stripped from vendor names before keying.
_VENDOR_SUFFIX_RE = re.compile(
    r"(?:[,\s]+(?:inc|incorporated|corp|corporation|co|company|ltd|limited|llc|"
    r"l\.l\.c|plc|gmbh|ag|s\.a|sa|s\.p\.a|b\.v|bv|oy|ab|as|kk|k\.k|pty|pvt|"
    r"technologies|technology|software|systems|group|foundation|networks?\s+inc)\.?)+$",
    re.IGNORECASE,
)

# Well-known vendor spellings whose CPE key cannot be derived mechanically.
# Keys are *loose* forms; values are the CPE vendor key.
VENDOR_ALIASES = {
    "theapachesoftwarefoundation": "apache",
    "apachesoftwarefoundation": "apache",
    "cisco": "cisco",
    "ciscosystems": "cisco",
    "hewlettpackardenterprise": "hpe",
    "hewlettpackard": "hp",
    "hpinc": "hp",
    "thelinuxfoundation": "linuxfoundation",
    "linuxkernel": "linux",
    "kernelorg": "linux",
    "googlellc": "google",
    "alphabet": "google",
    "microsoftcorporation": "microsoft",
    "oracleamerica": "oracle",
    "redhatinc": "redhat",
    "vmwarebybroadcom": "vmware",
    "broadcomvmware": "vmware",
    "trendmicroincorporated": "trendmicro",
    "dlink": "dlink",
    "tplink": "tp-link",
    "zyxelcorporation": "zyxel",
    "schneiderelectricse": "schneider-electric",
    "siemensag": "siemens",
    "samsungmobile": "samsung",
    "progresssoftware": "progress",
    "atlassianpty": "atlassian",
    "jetbrainssro": "jetbrains",
    "thewordpressfoundation": "wordpress",
    "pythonsoftwarefoundation": "python",
    "thephpgroup": "php",
    "nodejsfoundation": "nodejs",
    "openjsfoundation": "openjsf",
    "mozillafoundation": "mozilla",
    "mozillacorporation": "mozilla",
    "ibmcorporation": "ibm",
    "dellinc": "dell",
    "delltechnologies": "dell",
    "fortinetinc": "fortinet",
    "ivantiinc": "ivanti",
    "citrixsystems": "citrix",
    "sonicwallinc": "sonicwall",
    "qnapsystems": "qnap",
    "synologyinc": "synology",
}

# Words rendered in upper case when prettifying a key that has no label.
_UPPER_WORDS = frozenset({
    "os", "xe", "xr", "nx", "ios", "api", "sdk", "http", "https", "ftp", "ssh",
    "ssl", "tls", "vpn", "sql", "db", "ui", "cli", "cms", "crm", "erp", "iot",
    "ip", "dns", "smb", "nas", "san", "rdp", "vm", "esxi", "asa", "ftd", "fmc",
    "ise", "pan", "sd", "wan", "lan", "wlan", "ap", "ad", "ldap", "saml", "jwt",
    "xml", "json", "yaml", "php", "pdf", "rce", "usb", "bios", "uefi", "plc",
    "hmi", "scada", "ics", "cpu", "gpu", "ssd", "hp", "hpe", "ibm", "sap", "lg",
    "abb", "ptc", "nec", "nvr", "dvr", "ipc", "ups", "kvm", "cpe", "xss", "acs",
})
_KEEP_CASE = {"iphone": "iPhone", "ipad": "iPad", "macos": "macOS", "ios_xe": "IOS XE",
              "github": "GitHub", "gitlab": "GitLab", "wordpress": "WordPress",
              "javascript": "JavaScript", "typescript": "TypeScript",
              "mysql": "MySQL", "postgresql": "PostgreSQL", "mongodb": "MongoDB",
              "openssl": "OpenSSL", "openssh": "OpenSSH", "vmware": "VMware",
              "fortios": "FortiOS", "fortigate": "FortiGate", "pan-os": "PAN-OS",
              "nodejs": "Node.js", "node.js": "Node.js", "jquery": "jQuery",
              "phpmyadmin": "phpMyAdmin", "paloaltonetworks": "Palo Alto Networks",
              "redhat": "Red Hat", "tp-link": "TP-Link", "dlink": "D-Link",
              "d-link": "D-Link", "netgear": "NETGEAR", "sonicwall": "SonicWall",
              "linux": "Linux", "qnap": "QNAP", "zyxel": "Zyxel"}


def is_null(value: Optional[str]) -> bool:
    return value is None or value.strip().lower() in NULL_TOKENS


def clean_label(value: Optional[str]) -> Optional[str]:
    """Trim whitespace/quotes; return None for null-ish values or absurd lengths."""
    if value is None:
        return None
    value = re.sub(r"\s+", " ", str(value)).strip().strip("\"'`").strip()
    if is_null(value) or len(value) > 120:
        return None
    return value


def loose(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    out = re.sub(r"[^a-z0-9]", "", value.lower())
    return out or None


def product_key(value: Optional[str]) -> Optional[str]:
    label = clean_label(value)
    if label is None:
        return None
    # "Zoom (for Android, iOS, ...)" -> "Zoom"; "Archer AX21 (AX1800)" -> "Archer AX21"
    label = re.sub(r"\s*\([^)]*\)", "", label).strip() or label
    key = re.sub(r"\s+", "_", label.lower())
    return key or None


def vendor_key(value: Optional[str]) -> Optional[str]:
    label = clean_label(value)
    if label is None:
        return None
    stripped = re.sub(r"^the\s+", "", label, flags=re.IGNORECASE)
    stripped = _VENDOR_SUFFIX_RE.sub("", stripped).strip(" ,.") or stripped
    alias = VENDOR_ALIASES.get(loose(label) or "") or VENDOR_ALIASES.get(loose(stripped) or "")
    if alias:
        return alias
    key = re.sub(r"\s+", "_", stripped.lower())
    return key or None


# ── CPE 2.3 ──────────────────────────────────────────────────────────────────

_CPE_SPLIT_RE = re.compile(r"(?<!\\):")


def parse_cpe(cpe: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Return (part, vendor_key, product_key) from a CPE 2.3 formatted string.

    Handles escaped colons (``\\:``) and other CPE escapes. Wildcards and NA
    values come back as None.
    """
    if not cpe or not cpe.startswith("cpe:2.3:"):
        return None, None, None
    parts = _CPE_SPLIT_RE.split(cpe)
    if len(parts) < 5:
        return None, None, None

    def unescape(tok: str) -> Optional[str]:
        tok = re.sub(r"\\(.)", r"\1", tok)
        return None if is_null(tok) else tok.lower()

    return parts[2] or None, unescape(parts[3]), unescape(parts[4])


# ── Display ──────────────────────────────────────────────────────────────────

def prettify(key: Optional[str]) -> Optional[str]:
    """Best-effort human label for a CPE-style key with no known label."""
    if not key:
        return None
    if key in _KEEP_CASE:
        return _KEEP_CASE[key]
    words = []
    for word in key.split("_"):
        if not word:
            continue
        if word in _KEEP_CASE:
            words.append(_KEEP_CASE[word])
            continue
        # keep hyphenated tokens together but case each half
        halves = []
        for half in word.split("-"):
            if half.lower() in _UPPER_WORDS:
                halves.append(half.upper())
            elif any(ch.isdigit() for ch in half) and len(half) <= 4:
                halves.append(half.upper())
            else:
                halves.append(half[:1].upper() + half[1:])
        words.append("-".join(halves))
    return " ".join(words)


# Generic trailing words ignored when deciding if two product names are the same thing.
_GENERIC_PRODUCT_WORDS = ("software", "firmware", "server", "client", "application", "app",
                          "platform", "plugin", "for_windows", "for_linux", "for_macos")


def product_core(product: Optional[str], vendors: Iterable[Optional[str]] = ()) -> str:
    """Loose product form with vendor prefix and generic suffixes removed:
    ('cisco_ios_xe_software', ['cisco']) -> 'iosxe'."""
    if not product:
        return ""
    p = product.lower()
    for v in vendors:
        lv = loose(v)
        if not lv:
            continue
        lp = loose(p) or ""
        if lp.startswith(lv) and len(lp) > len(lv):
            # drop leading tokens that together spell the vendor
            tokens = re.split(r"[_\s\-]+", p)
            acc = ""
            for i, t in enumerate(tokens):
                acc += re.sub(r"[^a-z0-9]", "", t)
                if acc == lv:
                    p = "_".join(tokens[i + 1:])
                    break
                if not lv.startswith(acc):
                    break
    changed = True
    while changed:
        changed = False
        for w in _GENERIC_PRODUCT_WORDS:
            if p.endswith("_" + w) or p.endswith(" " + w):
                p = p[: -(len(w) + 1)]
                changed = True
    return loose(p) or loose(product) or ""


def vendor_match(a: Optional[str], b: Optional[str]) -> bool:
    la, lb = loose(a), loose(b)
    if not la or not lb:
        return True  # unknown vendor does not contradict
    if la == lb:
        return True
    short, long_ = sorted((la, lb), key=len)
    return len(short) >= 3 and long_.startswith(short)


def product_match(pa: Optional[str], pb: Optional[str], vendors: Iterable[Optional[str]] = ()) -> bool:
    vendors = list(vendors)
    ca, cb = product_core(pa, vendors), product_core(pb, vendors)
    if not ca or not cb:
        return False
    if ca == cb:
        return True
    short, long_ = sorted((ca, cb), key=len)
    return len(short) >= 4 and short in long_
