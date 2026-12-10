"""Bring the database schema to the current version. Run before the API starts.

* Fresh database (no ``cves`` table): create the full schema from the models
  and stamp Alembic at head. Replaying the legacy migrations on an empty DB
  does not work, because 0001_baseline assumed tables created by the old
  init_db.
* Existing database (legacy or v2): ``alembic upgrade head``.
"""

from __future__ import annotations

import logging
import os

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

from app.config import settings
from app.database import Base, import_all_models

logger = logging.getLogger("db_bootstrap")


def _alembic_config() -> Config:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg = Config(os.path.join(here, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(here, "migrations"))
    return cfg


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="[db_bootstrap] %(message)s")
    engine = create_engine(settings.sync_database_url)
    with engine.begin() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
        fresh = not inspect(conn).has_table("cves")

    cfg = _alembic_config()
    if fresh:
        logger.info("empty database: creating schema from models and stamping head")
        import_all_models()
        Base.metadata.create_all(engine)
        command.stamp(cfg, "head")
    else:
        logger.info("existing database: alembic upgrade head")
        command.upgrade(cfg, "head")
    ensure_admin(engine)
    engine.dispose()


LEGACY_DEFAULT_PASSWORDS = ("changeme", "admin")


def ensure_admin(engine) -> None:
    """Guarantee a usable administrator and no default password.

    * No active admin (fresh install): create ``admin`` with
      ADMIN_INITIAL_PASSWORD, or a random password printed once to the log.
    * An admin still on a legacy default password: replace it with
      ADMIN_INITIAL_PASSWORD; in production without one, refuse to start.
    """
    import secrets
    from datetime import datetime

    from app.services.password import hash_password, verify_password

    env_pw = settings.admin_initial_password
    if env_pw and len(env_pw) < 12:
        raise SystemExit("ADMIN_INITIAL_PASSWORD must be at least 12 characters")

    with engine.begin() as conn:
        admins = conn.execute(text(
            "SELECT id, username, password_hash FROM users WHERE role = 'ADMIN' AND is_active")).all()
        if not admins:
            pw = env_pw or secrets.token_urlsafe(18)
            exists = conn.execute(text("SELECT id FROM users WHERE username = 'admin'")).first()
            if exists:
                conn.execute(text("UPDATE users SET role='ADMIN', is_active=true, password_hash=:h WHERE id=:i"),
                             {"h": hash_password(pw), "i": exists.id})
            else:
                conn.execute(text(
                    "INSERT INTO users (username, full_name, password_hash, role, is_active, created_at) "
                    "VALUES ('admin', 'Administrator', :h, 'ADMIN', true, :now)"),
                    {"h": hash_password(pw), "now": datetime.utcnow()})
            if env_pw:
                logger.info("created administrator 'admin' with ADMIN_INITIAL_PASSWORD")
            else:
                logger.warning("created administrator 'admin' with generated password: %s "
                               "(shown once; change it after signing in)", pw)
            return

        for a in admins:
            on_default = any(_safe_verify(verify_password, p, a.password_hash) for p in LEGACY_DEFAULT_PASSWORDS)
            if not on_default:
                continue
            if env_pw:
                conn.execute(text("UPDATE users SET password_hash=:h WHERE id=:i"),
                             {"h": hash_password(env_pw), "i": a.id})
                logger.info("replaced default password of %r with ADMIN_INITIAL_PASSWORD", a.username)
            elif settings.is_production:
                raise SystemExit(
                    f"Administrator {a.username!r} still uses a default password. "
                    "Set ADMIN_INITIAL_PASSWORD (12+ chars) in .env and restart.")
            else:
                logger.warning("administrator %r uses a default password", a.username)


def _safe_verify(fn, plain, hashed) -> bool:
    try:
        return bool(hashed) and fn(plain, hashed)
    except Exception:  # noqa: BLE001  (legacy markers like "!" are not hashes)
        return False


if __name__ == "__main__":
    main()
