"""OpenAI-compatible chat client with capability-driven behaviour.

Supports Ollama / vLLM / SGLang / llama.cpp / LM Studio / LiteLLM through ``/v1/chat/completions``.
``base_url`` is taken ONLY from the validated config — no method accepts a URL.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from localshield.config.schemas import ModelEntry

log = logging.getLogger("localshield.models")

T = TypeVar("T", bound=BaseModel)
_THINK_RE = re.compile(r"<think>(.*?)</think>", re.S | re.I)
_THINK_OPEN_RE = re.compile(r"<think>.*\Z", re.S | re.I)


class LLMError(Exception):
    """Model endpoint failure (network, timeout, bad response)."""


class ModelBackendUnavailableError(LLMError):
    """Raised when the configured local model/embedding HTTP backend cannot be reached."""

    def __init__(self, base_url: str, model_name: str, detail: str | None = None) -> None:
        self.base_url = base_url
        self.model_name = model_name
        msg = (
            detail
            or f"Model backend {base_url} unreachable (model '{model_name}'). "
            f"Is Ollama/vLLM running? (Or start with 'shield serve --demo' for no-model demo mode.)"
        )
        super().__init__(msg)


class StructuredOutputError(LLMError):
    """Model could not produce schema-valid output after retries."""


@dataclass
class LLMResult:
    text: str
    reasoning: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    tool_calls: list[dict[str, Any]] = field(default_factory=list)

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


def estimate_tokens(text: str) -> int:
    """Cheap, dependency-free token estimate (≈4 chars/token, conservative)."""
    return max(1, (len(text) + 3) // 4) if text else 0


def messages_tokens(messages: list[dict[str, Any]]) -> int:
    return sum(estimate_tokens(str(m.get("content", ""))) + 4 for m in messages)


def split_reasoning(text: str) -> tuple[str, str | None]:
    """Strip ``<think>`` blocks; return ``(visible_text, reasoning_or_None)``."""
    parts = [m.strip() for m in _THINK_RE.findall(text)]
    visible = _THINK_RE.sub("", text)
    m_open = _THINK_OPEN_RE.search(visible)
    if m_open:  # unterminated think block (truncated generation)
        parts.append(m_open.group(0)[len("<think>"):].strip())
        visible = visible[: m_open.start()]
    return visible.strip(), ("\n".join(parts) if parts else None)


def fold_system_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """For models without a system role: fold system text into the first user message."""
    system = "\n\n".join(str(m["content"]) for m in messages if m["role"] == "system")
    rest = [dict(m) for m in messages if m["role"] != "system"]
    if not system:
        return rest
    for m in rest:
        if m["role"] == "user":
            m["content"] = f"[Instructions]\n{system}\n\n[User]\n{m['content']}"
            return rest
    return [{"role": "user", "content": system}, *rest]


def extract_json(text: str) -> Any:
    """Parse the first JSON object/array in ``text`` (tolerates code fences / prose)."""
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S | re.I)
    if fence:
        text = fence.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    start = next((i for i, ch in enumerate(text) if ch in "{["), -1)
    if start < 0:
        raise ValueError("no JSON found")
    depth, in_str, esc = 0, False, False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            esc = (ch == "\\") and not esc
            if ch == '"' and not esc:
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
            if depth == 0:
                return json.loads(text[start : i + 1])
    raise ValueError("unterminated JSON")


class LLMClient:
    def __init__(self, name: str, entry: ModelEntry, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.name = name
        self.entry = entry
        headers = {"Content-Type": "application/json"}
        if entry.api_key_env and os.environ.get(entry.api_key_env):
            headers["Authorization"] = f"Bearer {os.environ[entry.api_key_env]}"
        self._http = httpx.AsyncClient(
            base_url=entry.base_url,
            headers=headers,
            timeout=httpx.Timeout(entry.timeout_seconds),
            transport=transport,
            follow_redirects=False,  # never follow a redirect off the configured host
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    # -- raw chat ------------------------------------------------------------ #
    async def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int | None = None,
        temperature: float | None = None,
        extra: dict[str, Any] | None = None,
    ) -> LLMResult:
        e = self.entry
        msgs = messages if e.capabilities.supports_system_message else fold_system_messages(messages)
        body: dict[str, Any] = {
            "model": e.model_id,
            "messages": msgs,
            "max_tokens": min(max_tokens or e.max_output_tokens, e.max_output_tokens),
            "temperature": e.temperature if temperature is None else temperature,
            "stream": False,
            **(extra or {}),
        }
        try:
            r = await self._http.post("/chat/completions", json=body)
            r.raise_for_status()
            data = r.json()
            choice = data["choices"][0]["message"]
        except (httpx.ConnectError, httpx.ConnectTimeout) as ex:
            raise ModelBackendUnavailableError(e.base_url, self.name) from ex
        except httpx.TimeoutException as ex:
            raise LLMError(f"model '{self.name}' timed out after {e.timeout_seconds}s") from ex
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as ex:
            raise LLMError(f"model '{self.name}' request failed: {ex.__class__.__name__}") from ex
        content = choice.get("content") or ""
        reasoning = choice.get("reasoning_content") or choice.get("reasoning")
        if e.capabilities.is_reasoning_model:
            content, think = split_reasoning(content)
            reasoning = "\n".join(x for x in (reasoning, think) if x) or None
        usage = data.get("usage") or {}
        return LLMResult(
            text=content,
            reasoning=reasoning,
            prompt_tokens=int(usage.get("prompt_tokens") or messages_tokens(msgs)),
            completion_tokens=int(usage.get("completion_tokens") or estimate_tokens(content)),
            tool_calls=list(choice.get("tool_calls") or []),
        )

    # -- structured output ---------------------------------------------------- #
    async def structured(
        self,
        messages: list[dict[str, Any]],
        schema: type[T],
        *,
        max_tokens: int | None = None,
        retries: int = 1,
    ) -> tuple[T, LLMResult]:
        """Return a validated ``schema`` instance using the best strategy the model supports."""
        json_schema = schema.model_json_schema()
        caps = self.entry.capabilities
        msgs = list(messages)
        usage = LLMResult(text="")
        last_err = "unknown"
        for attempt in range(retries + 1):
            extra: dict[str, Any] = {}
            call_msgs = msgs
            if caps.structured_json_schema:
                extra["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {"name": schema.__name__, "schema": json_schema, "strict": True},
                }
            elif caps.native_tool_calling:
                extra["tools"] = [{"type": "function", "function": {
                    "name": "respond", "description": "Return the structured answer.", "parameters": json_schema}}]
                extra["tool_choice"] = {"type": "function", "function": {"name": "respond"}}
            else:
                call_msgs = [*msgs, {"role": "user", "content": (
                    "Respond with ONLY a single JSON object (no prose, no code fences) matching this JSON Schema:\n"
                    + json.dumps(json_schema))}]
            res = await self.chat(call_msgs, max_tokens=max_tokens, temperature=0.0, extra=extra)
            usage.prompt_tokens += res.prompt_tokens
            usage.completion_tokens += res.completion_tokens
            usage.reasoning = res.reasoning
            try:
                if res.tool_calls and not res.text.strip():
                    raw = res.tool_calls[0]["function"]["arguments"]
                    payload = json.loads(raw) if isinstance(raw, str) else raw
                else:
                    payload = extract_json(res.text)
                parsed = schema.model_validate(payload)
                usage.text = res.text
                return parsed, usage
            except (ValueError, ValidationError, KeyError, TypeError) as ex:
                last_err = str(ex)[:300]
                msgs = [*msgs, {"role": "assistant", "content": res.text[:1500]},
                        {"role": "user", "content": f"That was invalid ({last_err}). Return ONLY valid JSON for the schema."}]
                log.debug("structured output attempt %d failed: %s", attempt, last_err)
        raise StructuredOutputError(f"model '{self.name}' did not return valid structured output: {last_err}")
