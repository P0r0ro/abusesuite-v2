"""Rule Loader – reads filter rules from a YAML config file (Wazuh-style).

Rules live exclusively in a YAML file edited on the server.
The engine loads them into memory at startup and can hot-reload on demand.
No database involvement — the file is the single source of truth.
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# ── Module-level cache ────────────────────────────────────
_rules: List[Dict[str, Any]] = []
_rules_loaded: bool = False
_rules_file_path: Optional[Path] = None
_rules_lock = threading.Lock()
_loaded_path: Optional[Path] = None
_loaded_mtime: Optional[float] = None

# Default path inside Docker container (overridable via config)
DEFAULT_RULES_PATH = Path("/app/abusecve_filters.yaml")


def _resolve_path() -> Path:
    """Return the configured rules file path, falling back to defaults."""
    if _rules_file_path:
        return _rules_file_path

    # Check working directory first (dev mode)
    local = Path("abusecve_filters.yaml")
    if local.exists():
        return local

    return DEFAULT_RULES_PATH


def get_rules_path() -> Path:
    """Return the resolved rules file path (for external callers)."""
    return _resolve_path()


def load_rules(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Load and parse rules from the YAML file.

    Each rule dict in the returned list contains:
        id, name, enabled, alert_on_modified, description, pql,
        _parsed_conditions (pre-compiled from PQL)
    """
    global _rules, _rules_loaded

    import yaml
    from app.engine.query_engine import parse_pql_to_conditions

    global _loaded_path, _loaded_mtime
    rules_file = path or _resolve_path()

    with _rules_lock:
        _loaded_path = rules_file
        try:
            _loaded_mtime = rules_file.stat().st_mtime
        except OSError:
            _loaded_mtime = None
        if not rules_file.exists():
            logger.warning(f"Rules file not found: {rules_file}")
            _rules = []
            _rules_loaded = True
            return _rules

        logger.info(f"Loading rules from {rules_file}")

        with open(rules_file, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)

        # Support both top-level keys: 'rules' (new) and 'filter_rules' (legacy)
        raw_rules = data.get("rules") or data.get("filter_rules") or []

        parsed: List[Dict[str, Any]] = []
        seen_ids: set = set()

        for idx, r in enumerate(raw_rules):
            rule_id = r.get("id", 9000 + idx)

            if rule_id in seen_ids:
                logger.error(f"Duplicate rule ID {rule_id} — skipping")
                continue
            seen_ids.add(rule_id)

            pql = (r.get("pql") or r.get("pql_query") or "").strip()

            rule: Dict[str, Any] = {
                "id": rule_id,
                "name": r.get("name", f"Rule {rule_id}"),
                "enabled": r.get("enabled", True),
                "alert_on_modified": r.get("alert_on_modified", False),
                "description": (r.get("description") or "").strip(),
                "pql": pql,
                # Fallback: raw conditions dict (for migration period)
                "conditions": r.get("conditions"),
                "_parsed_conditions": None,
            }

            # Pre-parse PQL into conditions tree
            if pql:
                try:
                    rule["_parsed_conditions"] = parse_pql_to_conditions(pql)
                    logger.debug(f"Rule {rule_id}: PQL parsed OK")
                except Exception as exc:
                    logger.error(f"Rule {rule_id} ({rule['name']}): PQL parse error: {exc}")
                    rule["enabled"] = False  # disable broken rules
            elif rule["conditions"]:
                # Legacy conditions format — use directly
                rule["_parsed_conditions"] = rule["conditions"]
                logger.debug(f"Rule {rule_id}: using legacy conditions block")

            parsed.append(rule)

        _rules = parsed
        _rules_loaded = True
        enabled = sum(1 for r in parsed if r["enabled"])
        logger.info(f"Loaded {len(parsed)} rules ({enabled} enabled) from {rules_file}")
        return _rules


def _current_mtime() -> Optional[float]:
    try:
        return (_loaded_path or _resolve_path()).stat().st_mtime
    except OSError:
        return None


def get_rules() -> List[Dict[str, Any]]:
    """Return the rule list, reloading when the file changed on disk.

    Workers are separate processes from the API: checking the mtime here is
    what makes edits saved through the UI take effect in the next scan.
    """
    if not _rules_loaded or _current_mtime() != _loaded_mtime:
        load_rules(_loaded_path)
    return _rules


def write_rules_document(dump_fn) -> None:
    """Atomically rewrite the rules file.

    ``dump_fn(fh)`` writes the new document. The file is written next to the
    original and swapped in with os.replace under an exclusive lock, so a crash
    or concurrent edit can never leave a truncated rules file. The rules file
    must live in a mounted *directory* (not a single-file bind mount), or the
    container would keep seeing the old inode.
    """
    import fcntl
    import os
    import tempfile

    path = _loaded_path or _resolve_path()
    lock_path = path.with_suffix(path.suffix + ".lock")
    with open(lock_path, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".rules-", suffix=".yaml")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                dump_fn(fh)
                fh.flush()
                os.fsync(fh.fileno())
            if path.exists():
                os.chmod(tmp, path.stat().st_mode & 0o777)
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


def get_rule_by_id(rule_id: int) -> Optional[Dict[str, Any]]:
    """Look up a single rule by its numeric ID."""
    for r in get_rules():
        if r["id"] == rule_id:
            return r
    return None


def reload_rules(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Force a reload from disk (hot-reload)."""
    global _rules_loaded
    _rules_loaded = False
    return load_rules(path)


def set_rules_path(path: str | Path) -> None:
    """Override the default rules file path (called at app startup)."""
    global _rules_file_path
    _rules_file_path = Path(path)
