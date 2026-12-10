"""Analyst feedback (bug reports / feature requests) from the web app."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text

from app.database import Base


class Feedback(Base):
    __tablename__ = "feedback"

    id = Column(Integer, primary_key=True, autoincrement=True)
    kind = Column(String(30), nullable=False, default="other")   # bug, feature, data, other
    tool = Column(String(40), nullable=True)                     # cve, ip, hash, general
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_by_name = Column(String(120), nullable=True)
    status = Column(String(20), nullable=False, default="open")  # open, done, wontfix
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def to_dict(self):
        return {
            "id": self.id, "kind": self.kind, "tool": self.tool, "title": self.title,
            "description": self.description, "created_by": self.created_by_name,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
