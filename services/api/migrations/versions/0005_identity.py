"""Vendor/product identity rework, KEV date, search indexes, JSONB normalization.

Revision ID: 0005_identity
Revises: 0004_alert_log_close_fields
Create Date: 2026-12-08

* New columns on cves: extraction_rank, vendor_label, product_label,
  identity_candidates, affected, kev_added.
* JSON columns are normalized to JSONB (legacy installs had a mix of JSON
  from create_all and JSONB from ad-hoc DDL).
* pg_trgm + GIN indexes for ILIKE search; GIN on affected for "any product" filters.
* KEV rows had dateAdded stored in published_date; copy it to kev_added. The
  real publish date is restored by the identity backfill / next NVD sync.
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0005_identity"
down_revision: Union[str, None] = "0004_alert_log_close_fields"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_JSON_COLUMNS = ["sources", "cpe_names", "references", "raw_json", "cvss_scores",
                 "weaknesses", "affected_products"]


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")

    for col in _JSON_COLUMNS:
        op.execute(f'ALTER TABLE cves ALTER COLUMN "{col}" TYPE JSONB USING "{col}"::jsonb')

    op.add_column("cves", sa.Column("extraction_rank", sa.Integer, nullable=True))
    op.add_column("cves", sa.Column("vendor_label", sa.String(255), nullable=True))
    op.add_column("cves", sa.Column("product_label", sa.String(255), nullable=True))
    op.add_column("cves", sa.Column("identity_candidates", JSONB, nullable=True))
    op.add_column("cves", sa.Column("affected", JSONB, nullable=True))
    op.add_column("cves", sa.Column("kev_added", sa.DateTime, nullable=True))

    op.execute("UPDATE cves SET kev_added = published_date WHERE source = 'CISA_KEV'")

    op.create_index("ix_cves_kev_flag", "cves", ["kev_flag"], if_not_exists=True)
    op.create_index("ix_cves_first_seen", "cves", ["first_seen"], if_not_exists=True)
    op.create_index("ix_cves_source", "cves", ["source"], if_not_exists=True)
    op.create_index("ix_cves_affected_gin", "cves", ["affected"], postgresql_using="gin",
                    postgresql_ops={"affected": "jsonb_path_ops"}, if_not_exists=True)
    for col in ("description", "vendor", "product"):
        op.create_index(f"ix_cves_{col}_trgm", "cves", [col], postgresql_using="gin",
                        postgresql_ops={col: "gin_trgm_ops"}, if_not_exists=True)


def downgrade() -> None:
    for col in ("description", "vendor", "product"):
        op.drop_index(f"ix_cves_{col}_trgm", table_name="cves")
    op.drop_index("ix_cves_affected_gin", table_name="cves")
    op.drop_index("ix_cves_source", table_name="cves")
    op.drop_index("ix_cves_first_seen", table_name="cves")
    op.drop_index("ix_cves_kev_flag", table_name="cves")
    for col in ("kev_added", "affected", "identity_candidates", "product_label",
                "vendor_label", "extraction_rank"):
        op.drop_column("cves", col)
