"""Key/value application settings managed from the admin UI.

Secret values (API keys) are stored encrypted (app.services.secret_box).
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Column, DateTime, String, Text
from sqlalchemy.dialects.postgresql import JSONB

from app.database import Base


class AppSetting(Base):
    __tablename__ = "app_settings"

    key = Column(String(100), primary_key=True)
    value = Column(JSONB, nullable=True)           # non-secret data
    secret = Column(Text, nullable=True)           # Fernet ciphertext
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    updated_by = Column(String(120), nullable=True)
