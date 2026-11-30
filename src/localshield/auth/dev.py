"""Dev mock JWT issuer (HS256). Refused when APP_ENV=production."""

from __future__ import annotations

import os
import time
from typing import Any

import jwt

from localshield.auth.base import AuthError, BaseAuthProvider, RawIdentity, bearer_token
from localshield.config.schemas import DevLocalProviderConfig


def _is_production() -> bool:
    return os.environ.get("APP_ENV", "development").lower() in {"production", "prod"}


class DevLocalProvider(BaseAuthProvider):
    """Local mock issuer/validator for development and automated tests."""

    def __init__(self, cfg: DevLocalProviderConfig, secret: str | None = None) -> None:
        if _is_production():
            raise RuntimeError("dev_local auth provider is forbidden when APP_ENV=production")
        self.cfg = cfg
        self.name = cfg.name
        self.secret = secret or os.environ.get(cfg.secret_env, "")
        if len(self.secret) < 16:
            raise RuntimeError(
                f"dev_local requires env var {cfg.secret_env} with >= 16 chars (run `shield init`)"
            )

    def matches(self, headers: dict[str, str]) -> bool:
        tok = bearer_token(headers)
        if not tok:
            return False
        try:
            return jwt.get_unverified_header(tok).get("alg") == "HS256"
        except jwt.PyJWTError:
            return False

    async def authenticate(self, headers: dict[str, str]) -> RawIdentity:
        if _is_production():
            raise AuthError("dev_local disabled in production")
        token = bearer_token(headers)
        if not token:
            raise AuthError("missing bearer token")
        try:
            claims = jwt.decode(
                token,
                self.secret,
                algorithms=["HS256"],
                audience=self.cfg.audience,
                issuer=self.cfg.issuer,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as e:
            raise AuthError(f"invalid dev token: {e.__class__.__name__}") from e
        return RawIdentity(
            user_id=claims["sub"],
            email=claims.get("email"),
            roles=list(claims.get("roles", [])),
            department=claims.get("department"),
            tenant_id=claims.get("tenant_id", "default"),
            attributes={str(k): str(v) for k, v in (claims.get("attributes") or {}).items()},
            provider=self.name,
        )


def issue_dev_token(
    cfg: DevLocalProviderConfig,
    secret: str,
    *,
    user_id: str,
    roles: list[str],
    email: str | None = None,
    department: str | None = None,
    tenant_id: str = "default",
    attributes: dict[str, str] | None = None,
    ttl_seconds: int = 3600,
) -> str:
    """Mint a development JWT. Raises in production."""
    if _is_production():
        raise RuntimeError("cannot issue dev tokens when APP_ENV=production")
    now = int(time.time())
    claims: dict[str, Any] = {
        "sub": user_id,
        "email": email or f"{user_id}@example.test",
        "roles": roles,
        "department": department,
        "tenant_id": tenant_id,
        "attributes": attributes or {},
        "iss": cfg.issuer,
        "aud": cfg.audience,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    return jwt.encode(claims, secret, algorithm="HS256")
