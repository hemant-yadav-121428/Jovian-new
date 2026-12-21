"""allow the 'logic' engine value

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-12-21 10:30:00.000000
"""
from collections.abc import Sequence

from alembic import op


revision: str = 'b2c3d4e5f6a7'
down_revision: str | None = 'a1b2c3d4e5f6'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ENGINES = ("sast", "sca", "dast", "threat_model", "logic", "demo")
_OLD = ("sast", "sca", "dast", "threat_model", "demo")


def _set_check(values: tuple[str, ...]) -> None:
    # The metadata's naming convention renders "engine" -> "ck_<table>_engine".
    allowed = ", ".join(f"'{v}'" for v in values)
    for table in ("scans", "findings"):
        op.drop_constraint("engine", table, type_="check")
        op.create_check_constraint("engine", table, f"engine IN ({allowed})")


def upgrade() -> None:
    _set_check(_ENGINES)


def downgrade() -> None:
    _set_check(_OLD)
