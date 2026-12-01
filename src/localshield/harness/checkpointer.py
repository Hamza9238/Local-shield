"""LangGraph checkpointer factory (AsyncPostgresSaver in prod, AsyncSqliteSaver locally)
plus thread ownership enforcement and TTL cleanup.
"""

from __future__ import annotations

import logging
import re
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from localshield.audit.repository import AuditRepository
from localshield.config.loader import AppSettings

log = logging.getLogger("localshield.checkpointer")

_SESSION_OK = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")


def canonical_thread_id(user_id: str, session_id: str, tenant_id: str = "default") -> str:
    """Bind every LangGraph thread strictly to its owning tenant and user."""
    if not _SESSION_OK.match(session_id):
        raise ValueError("session_id must be 1-128 chars of [A-Za-z0-9._-]")
    safe_tenant = re.sub(r"[^A-Za-z0-9._\-]", "_", tenant_id)
    safe_user = re.sub(r"[^A-Za-z0-9._\-@]", "_", user_id)
    return f"tenant:{safe_tenant}:user:{safe_user}:thread:{session_id}"


def verify_thread_owner(thread_id: str, user_id: str, tenant_id: str = "default") -> None:
    """Fast prefix check before any checkpoint lookup."""
    safe_tenant = re.sub(r"[^A-Za-z0-9._\-]", "_", tenant_id)
    safe_user = re.sub(r"[^A-Za-z0-9._\-@]", "_", user_id)
    expected = f"tenant:{safe_tenant}:user:{safe_user}:thread:"
    if not thread_id.startswith(expected):
        raise PermissionError("access denied: thread does not belong to this tenant/user")


class CheckpointerManager:
    """Opens and manages an async LangGraph checkpointer lifecycle."""

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        self._stack = AsyncExitStack()
        self.saver: Any = None
        self._backend: str = settings.localshield_checkpoint_backend.lower()

    async def start(self) -> Any:
        if self._backend == "postgres":
            url = self.settings.localshield_checkpoint_postgres_url
            if not url:
                raise RuntimeError("LOCALSHIELD_CHECKPOINT_POSTGRES_URL is required when backend=postgres")
            try:
                from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
            except ImportError as e:
                raise RuntimeError("install localshield[postgres] for AsyncPostgresSaver") from e
            saver = await self._stack.enter_async_context(AsyncPostgresSaver.from_conn_string(url))
            await saver.setup()
            self.saver = saver
            log.info("checkpointer started (postgres)")
            return saver

        if self._backend == "memory":
            from langgraph.checkpoint.memory import MemorySaver

            self.saver = MemorySaver()
            log.info("checkpointer started (memory)")
            return self.saver

        # Default: AsyncSqliteSaver
        path = self.settings.localshield_checkpoint_sqlite_path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

        saver = await self._stack.enter_async_context(AsyncSqliteSaver.from_conn_string(path))
        await saver.setup()
        self.saver = saver
        log.info("checkpointer started (sqlite: %s)", path)
        return saver

    async def purge_expired(self, audit: AuditRepository) -> int:
        """Delete expired thread records and their LangGraph checkpoints (nightly TTL cleanup)."""
        expired = await audit.purge_expired_threads()
        if not expired or self.saver is None:
            return 0
        deleted = 0
        for tid in expired:
            try:
                if hasattr(self.saver, "adelete_thread"):
                    await self.saver.adelete_thread(tid)
                deleted += 1
            except Exception as e:  # noqa: BLE001
                log.warning("failed to purge checkpoint for %s: %s", tid, e)
        return deleted

    async def close(self) -> None:
        await self._stack.aclose()
        self.saver = None
