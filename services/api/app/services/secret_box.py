"""Symmetric encryption for secrets stored in the database (API keys).

The key is derived from SECRET_KEY, so rotating SECRET_KEY makes stored
secrets unreadable: re-enter the API keys after rotating it.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from app.config import settings


def _fernet() -> Fernet:
    digest = hashlib.sha256(("abusesuite:secret_box:" + settings.secret_key).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt(value: Any) -> str:
    return _fernet().encrypt(json.dumps(value).encode()).decode()


def decrypt(token: str | None, default: Any = None) -> Any:
    if not token:
        return default
    try:
        return json.loads(_fernet().decrypt(token.encode()))
    except (InvalidToken, ValueError):
        return default


def fingerprint(secret: str) -> str:
    """Stable, non-reversible short id for a secret (used in UI and Redis keys)."""
    return hashlib.sha256(secret.encode()).hexdigest()[:10]


def mask(secret: str) -> str:
    return f"{secret[:4]}…{secret[-4:]}" if len(secret) > 10 else "••••"
