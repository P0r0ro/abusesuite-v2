"""Snapshot of alert-relevant fields at the last alert (alert on modified CVEs).

Revision ID: 0007_alert_snapshot
Revises: 0006_settings_feedback
Create Date: 2026-12-08
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0007_alert_snapshot"
down_revision: Union[str, None] = "0006_settings_feedback"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # NULL for rows alerted before this revision: the first later match records
    # a snapshot without alerting, so the upgrade does not re-alert history.
    op.add_column("cves", sa.Column("alert_snapshot", JSONB, nullable=True))


def downgrade() -> None:
    op.drop_column("cves", "alert_snapshot")
