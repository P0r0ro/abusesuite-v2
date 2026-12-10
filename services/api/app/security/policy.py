"""Central access policy for every /api route.

One table, evaluated by the auth middleware, so the rules can be reviewed in
one place and tested exhaustively (tests/test_policy.py walks every route).

Levels:
    PUBLIC  – no session needed
    USER    – any signed-in user (ADMIN or SOC)
    ADMIN   – ADMIN only
    toggle:<key> – SOC allowed only when the admin enabled <key>; ADMIN always
"""

from __future__ import annotations

import re
from typing import Iterable, Optional, Tuple

PUBLIC = "PUBLIC"
USER = "USER"
ADMIN = "ADMIN"

_ANY = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_WRITE = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# (methods, path regex, level). First match wins; default is USER.
RULES: Tuple[Tuple[Iterable[str], str, str], ...] = (
    # ── public ──
    ({"POST"}, r"/api/auth/(login|logout)", PUBLIC),
    ({"GET", "HEAD"}, r"/api/health(/deep)?", PUBLIC),

    # ── account & access control ──
    (_ANY, r"/api/auth/users(/.*)?", ADMIN),
    (_ANY, r"/api/auth/audit-log", ADMIN),
    (_WRITE, r"/api/auth/toggles", ADMIN),
    (_ANY, r"/api/settings/mail", "toggle:soc_mail_settings"),
    (_ANY, r"/api/settings(/.*)?", ADMIN),

    # ── data lifecycle (destructive / expensive) ──
    ({"POST"}, r"/api/dashboard/(initialize-db|initialize-db-local|upload-mitre|clear-data)", ADMIN),
    (_WRITE, r"/api/logs(/.*)?", ADMIN),
    ({"GET"}, r"/api/logs/redis", ADMIN),
    (_WRITE, r"/api/vendor-product(/.*)?", ADMIN),
    ({"POST"}, r"/api/cves/identity/recompute", ADMIN),
    ({"POST"}, r"/api/filters/reload", ADMIN),

    # ── outbound side effects ──
    (_WRITE, r"/api/integrations(/.*)?", ADMIN),
    ({"POST"}, r"/api/health-reports/(generate|send)", ADMIN),
    ({"POST"}, r"/api/test/(smtp|fetch|pipeline|full-chain)", ADMIN),
    ({"GET"}, r"/api/feedback/export", ADMIN),
    ({"PATCH"}, r"/api/feedback/\d+", ADMIN),

    # ── SOC permissions granted by toggles ──
    ({"POST"}, r"/api/filters/create", "toggle:soc_rule_create"),
    ({"POST"}, r"/api/filters/refine", "toggle:soc_rule_refine"),
    ({"PUT", "PATCH"}, r"/api/filters/\d+", "toggle:soc_rule_edit"),
    ({"DELETE"}, r"/api/filters/\d+", "toggle:soc_rule_delete"),
    ({"DELETE"}, r"/api/knowledge-articles/\d+", "toggle:soc_ka_delete"),
)

_COMPILED = tuple((frozenset(m), re.compile(rf"^{p}/?$"), lvl) for m, p, lvl in RULES)


def required_level(method: str, path: str) -> str:
    method = method.upper()
    for methods, pattern, level in _COMPILED:
        if method in methods and pattern.match(path):
            return level
    return USER


def check(level: str, user: Optional[dict], toggles: dict) -> Tuple[bool, int, str]:
    """Return (allowed, status_code, reason)."""
    if level == PUBLIC:
        return True, 200, ""
    if not user:
        return False, 401, "Not authenticated"
    role = user.get("role")
    if level == USER or role == "ADMIN":
        return True, 200, ""
    if level == ADMIN:
        return False, 403, "Admin privileges required"
    if level.startswith("toggle:"):
        if toggles.get(level.split(":", 1)[1]) is True:
            return True, 200, ""
        return False, 403, "This action is not enabled for your role"
    return False, 403, "Forbidden"
