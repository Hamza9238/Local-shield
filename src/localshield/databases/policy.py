"""Effective, role-merged database access policy.

Semantics for users holding several roles (after inheritance expansion):
* A table is accessible iff at least one role grants it.
* Rows: union of the granting roles' row filters (OR). If any grant is unrestricted, no filter.
* Columns: *per row*, a column takes the most permissive treatment (visible > masked > blocked)
  among the grants whose row filter admits that row. This prevents "privilege blending" where
  role A's wide rows and role B's wide columns would combine into more than either role allows.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from localshield.config.schemas import DatabaseConfig, RolesConfig

Predicate = str | dict[str, Any] | None


@dataclass(frozen=True)
class Grant:
    role: str
    predicate: Predicate  # None => all rows
    blocked: frozenset[str]
    masked: frozenset[str]

    def status(self, column: str) -> str:
        c = column.lower()
        if c in self.blocked:
            return "blocked"
        if c in self.masked:
            return "masked"
        return "visible"


_RANK = {"visible": 0, "masked": 1, "blocked": 2}


@dataclass
class TablePolicy:
    table: str
    grants: list[Grant] = field(default_factory=list)

    @property
    def unrestricted_rows(self) -> bool:
        return any(g.predicate is None for g in self.grants)

    def best_status(self, column: str) -> str:
        """Most permissive status of ``column`` across all grants."""
        return min((g.status(column) for g in self.grants), key=_RANK.__getitem__, default="blocked")

    def blocked_everywhere(self, column: str) -> bool:
        return self.best_status(column) == "blocked"

    def worst_status(self, column: str) -> str:
        """Most restrictive status across grants (used for document stores)."""
        return max((g.status(column) for g in self.grants), key=_RANK.__getitem__, default="blocked")

    @property
    def has_column_rules(self) -> bool:
        return any(g.blocked or g.masked for g in self.grants)


@dataclass
class DBPolicy:
    db: DatabaseConfig
    tables: dict[str, TablePolicy]
    roles: list[str]

    @property
    def allowed_tables(self) -> set[str]:
        return set(self.tables)

    def table(self, name: str) -> TablePolicy | None:
        return self.tables.get(name.lower())


def resolve_db_policy(db: DatabaseConfig, roles_cfg: RolesConfig, user_roles: list[str] | tuple[str, ...]) -> DBPolicy:
    expanded = roles_cfg.expand(list(user_roles))
    allowed = set(db.allowed_tables)
    tables: dict[str, TablePolicy] = {}
    for role in expanded:
        ra = db.role_access.get(role)
        if ra is None:
            continue
        for t in ra.allowed_tables:
            t_l = t.lower()
            if t_l not in allowed:
                continue  # defence in depth (schema validation already rejects this)
            pred: Predicate = None
            for key, val in ra.row_filter_policy.items():
                if key.lower() == t_l:
                    pred = val
            blocked = frozenset(c.split(".", 1)[1].lower() for c in ra.blocked_columns if c.split(".", 1)[0].lower() == t_l)
            masked = frozenset(c.split(".", 1)[1].lower() for c in ra.masked_columns if c.split(".", 1)[0].lower() == t_l)
            tables.setdefault(t_l, TablePolicy(t_l)).grants.append(Grant(role, pred, blocked, masked))
    return DBPolicy(db=db, tables=tables, roles=expanded)
