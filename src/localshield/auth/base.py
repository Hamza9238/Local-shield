"""Authentication primitives: identity types and the provider interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AuthError(Exception):
    """Authentication failed (maps to HTTP 401)."""


class ForbiddenError(Exception):
    """Authenticated but not permitted (maps to HTTP 403)."""


class RawIdentity(BaseModel):
    """Identity as asserted by a provider, before role normalisation."""

    model_config = ConfigDict(extra="forbid")

    user_id: str
    email: str | None = None
    roles: list[str] = Field(default_factory=list)
    department: str | None = None
    tenant_id: str = "default"
    attributes: dict[str, str] = Field(default_factory=dict)
    provider: str = ""


class UserContext(BaseModel):
    """Verified, immutable identity propagated via ``config["configurable"]["user_context"]``.

    Created ONLY by :class:`localshield.auth.gateway.AuthGateway`. It never enters
    prompts, graph state, or tool arguments chosen by the model.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: str
    email: str | None = None
    roles: tuple[str, ...]
    department: str | None = None
    clearance_level: int
    tenant_id: str = "default"
    attributes: dict[str, str] = Field(default_factory=dict)
    provider: str = ""

    def sql_params(self) -> dict[str, Any]:
        """Bind parameters for row-filter placeholders (``:user_id`` etc.)."""
        params: dict[str, Any] = {
            "user_id": self.user_id,
            "user_email": self.email,
            "user_department": self.department,
            "user_tenant": self.tenant_id,
            "user_clearance": self.clearance_level,
        }
        for k, v in self.attributes.items():
            params[f"attr_{k}"] = v
        return params

    def has_any_role(self, roles: list[str] | set[str] | frozenset[str]) -> bool:
        return "*" in roles or bool(set(self.roles) & set(roles))


Headers = Mapping[str, str]


def normalize_headers(headers: Headers) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


class BaseAuthProvider(ABC):
    """Pluggable authentication provider."""

    name: str = "provider"

    @abstractmethod
    def matches(self, headers: dict[str, str]) -> bool:
        """Cheap check: does the request carry a credential this provider handles?"""

    @abstractmethod
    async def authenticate(self, headers: dict[str, str]) -> RawIdentity:
        """Verify the credential. Raise :class:`AuthError` on any failure."""


def bearer_token(headers: dict[str, str]) -> str | None:
    auth = headers.get("authorization", "")
    if auth[:7].lower() == "bearer " and len(auth) > 7:
        return auth[7:].strip()
    return None


def claim_path(claims: Mapping[str, Any], path: str | None) -> Any:
    """Read a (possibly dotted) claim path. A literal key containing dots wins."""
    if not path:
        return None
    if path in claims:
        return claims[path]
    cur: Any = claims
    for part in path.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur
