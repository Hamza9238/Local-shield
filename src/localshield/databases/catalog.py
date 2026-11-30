"""Schema catalog: introspected metadata for ``allowed_tables`` only, cached locally.

The catalog (a) feeds Text-to-SQL prompts with ONLY role-authorised tables / non-blocked columns,
and (b) supplies column lists the AST rewriter needs to build secure per-table views.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from pydantic import BaseModel

from localshield.config.schemas import DatabaseConfig
from localshield.databases.policy import DBPolicy


class ColumnInfo(BaseModel):
    name: str
    type: str = ""
    nullable: bool = True


class TableInfo(BaseModel):
    name: str
    columns: list[ColumnInfo]


class DatabaseCatalog(BaseModel):
    database: str
    introspected_at: float
    tables: dict[str, TableInfo]

    def columns(self, table: str) -> list[str] | None:
        t = self.tables.get(table.lower())
        return [c.name for c in t.columns] if t else None


class SchemaCatalog:
    """File-backed cache: ``<data_dir>/schema_cache/<db>.json``."""

    def __init__(self, data_dir: str | Path) -> None:
        self.dir = Path(data_dir) / "schema_cache"

    def _path(self, db: str) -> Path:
        return self.dir / f"{db}.json"

    def save(self, db: str, tables: dict[str, list[ColumnInfo]]) -> DatabaseCatalog:
        cat = DatabaseCatalog(
            database=db,
            introspected_at=time.time(),
            tables={t.lower(): TableInfo(name=t.lower(), columns=cols) for t, cols in tables.items()},
        )
        self.dir.mkdir(parents=True, exist_ok=True)
        self._path(db).write_text(cat.model_dump_json(indent=2), encoding="utf-8")
        return cat

    def load(self, db: str) -> DatabaseCatalog | None:
        p = self._path(db)
        if not p.exists():
            return None
        return DatabaseCatalog.model_validate(json.loads(p.read_text(encoding="utf-8")))

    @staticmethod
    def render_for_prompt(db: DatabaseConfig, policy: DBPolicy, catalog: DatabaseCatalog | None) -> str:
        """Human-readable schema containing ONLY authorised tables and non-blocked columns."""
        lines: list[str] = [f"Database '{db.name}' ({db.dialect}): {db.description.strip()}"]
        for tname, tpol in sorted(policy.tables.items()):
            meta = db.table_metadata.get(tname)
            lines.append(f"\nTABLE {tname}" + (f" -- {meta.description}" if meta and meta.description else ""))
            cols = catalog.columns(tname) if catalog else None
            if cols is None and meta and meta.columns:
                cols = list(meta.columns)
            for col in cols or []:
                if tpol.blocked_everywhere(col):
                    continue
                note = " (masked: values are redacted)" if tpol.best_status(col) == "masked" else ""
                desc = meta.columns.get(col, "") if meta else ""
                ctype = ""
                if catalog:
                    ti = catalog.tables.get(tname)
                    ctype = next((c.type for c in ti.columns if c.name == col), "") if ti else ""
                lines.append(f"  - {col} {ctype}{note}" + (f" -- {desc}" if desc else ""))
            if meta and meta.join_hints:
                lines.append("  joins: " + "; ".join(meta.join_hints))
        return "\n".join(lines)
