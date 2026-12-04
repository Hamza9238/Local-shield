"""Zero-GPU / no-Ollama local demo model factory for ``shield serve --demo`` and ``shield quickstart``."""

from __future__ import annotations

import json
import re
from typing import Any, Literal, TypeVar

from pydantic import BaseModel

from localshield.config.schemas import ModelsConfig
from localshield.models.client import LLMResult
from localshield.models.embeddings import Embedder, HashingEmbedder
from localshield.models.factory import ModelFactory

T = TypeVar("T", bound=BaseModel)


class DemoLLMClient:
    """Deterministic local LLM stub that exercises real RAG, sqlglot AST rewriting, PII vaulting, and HITL."""

    def __init__(self, name: str = "demo_local") -> None:
        self.name = name

    async def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int | None = None,
        temperature: float | None = None,
        extra: dict[str, Any] | None = None,
    ) -> LLMResult:
        user_msg = str(messages[-1].get("content", "")) if messages else ""
        # Extract RAG chunks or SQL rows from the synthesis prompt so the answer is 100% grounded
        if "=== DATABASE RESULTS" in user_msg:
            cite_m = re.search(r"cite as (\[[^\]]+\])", user_msg)
            cite = cite_m.group(1) if cite_m else "[company_demo]"
            rows_m = re.search(r"(\[\{.*?\}\])", user_msg, re.S)
            if rows_m:
                try:
                    rows = json.loads(rows_m.group(1))
                    summary_lines = []
                    for r in rows[:5]:
                        pairs = ", ".join(f"{k}={v}" for k, v in r.items())
                        summary_lines.append(f"- {pairs}")
                    text = f"Database results ({len(rows)} row(s)) {cite}:\n" + "\n".join(summary_lines)
                    return LLMResult(text=text, prompt_tokens=60, completion_tokens=40)
                except ValueError:
                    return LLMResult(text=f"Database query returned results {cite}.", prompt_tokens=40, completion_tokens=20)
            return LLMResult(text=f"Database query returned results {cite}.", prompt_tokens=40, completion_tokens=20)

        if "=== RETRIEVED DOCUMENTS" in user_msg or "[1]" in user_msg:
            # Pull the first retrieved excerpt verbatim so groundedness passes cleanly
            chunks = re.findall(r"\[([^\]]+)\]\s*(.+?)(?=\n\[|\n===|\nUser question:|\Z)", user_msg, re.S)
            if chunks:
                label, snippet = chunks[0]
                clean = " ".join(snippet.strip().split())[:420]
                return LLMResult(text=f"{clean} [{label}]", prompt_tokens=80, completion_tokens=50)

        return LLMResult(
            text="[Demo Mode] LocalShield security harness is active. Ask about PTO policy, employees, support tickets, or compensation reviews (triggers HITL approval).",
            prompt_tokens=30,
            completion_tokens=25,
        )

    async def structured(
        self,
        messages: list[dict[str, Any]],
        schema: type[T],
        *,
        max_tokens: int | None = None,
        retries: int = 1,
    ) -> tuple[T, LLMResult]:
        user_msg = " ".join(str(m.get("content", "")) for m in messages).lower()
        name = schema.__name__

        if name == "RouteDecision":
            db_words = ("employee", "staff", "department", "salary", "compensation", "ticket", "sales", "order", "headcount", "table")
            if any(w in user_msg for w in db_words):
                payload: dict[str, Any] = {"route": "database", "selected_db": "company_demo"}
            else:
                payload = {"route": "rag"}
            return schema.model_validate(payload), LLMResult(text=json.dumps(payload), prompt_tokens=30, completion_tokens=15)

        if name == "QueryProposal":
            if "compensation" in user_msg or "bonus" in user_msg or "review" in user_msg:
                sql = "SELECT employee_id, review_cycle, rating, bonus_usd FROM compensation_reviews LIMIT 10"
            elif "ticket" in user_msg or "support" in user_msg:
                sql = "SELECT id, title, priority, status, owner_department FROM support_tickets LIMIT 10"
            elif "sales" in user_msg or "order" in user_msg or "revenue" in user_msg:
                sql = "SELECT id, customer_name, amount_usd, status FROM sales_orders LIMIT 10"
            elif "department" in user_msg and "employee" not in user_msg:
                sql = "SELECT id, name, budget_usd FROM departments LIMIT 10"
            else:
                sql = "SELECT full_name, title, department, phone FROM employees LIMIT 10"
            payload = {"query": sql}
            return schema.model_validate(payload), LLMResult(text=json.dumps(payload), prompt_tokens=35, completion_tokens=20)

        if name == "PolicyUpdateProposal":
            from localshield.security.policy_updater import _heuristic_extract

            raw_doc = str(messages[-1].get("content", ""))
            marker = "=== COMPANY POLICY DOCUMENT ==="
            doc_text = raw_doc.split(marker, 1)[-1] if marker in raw_doc else raw_doc
            prop = _heuristic_extract(doc_text)
            return schema.model_validate(prop.model_dump()), LLMResult(text=prop.model_dump_json(), prompt_tokens=40, completion_tokens=40)

        # Fallback empty/default schema
        return schema.model_validate({}), LLMResult(text="{}", prompt_tokens=10, completion_tokens=5)

    async def aclose(self) -> None:
        return None


class DemoModelFactory(ModelFactory):
    """Offline zero-dependency ModelFactory for ``shield serve --demo``."""

    def __init__(self, cfg: ModelsConfig) -> None:
        super().__init__(cfg)
        self._demo_client = DemoLLMClient()
        self._demo_embedder = HashingEmbedder(dimensions=256)

    def chat(self, role: str = "chat_default") -> Any:
        return self._demo_client

    def embedder(self) -> Embedder:
        return self._demo_embedder

    async def digest(
        self, alias: Literal["chat_default", "sql_specialist", "fast_grader", "embedding", "reranker"] = "chat_default"
    ) -> str:
        return f"demo-local:{alias}"

    async def aclose(self) -> None:
        return None
