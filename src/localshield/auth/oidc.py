"""OIDC / JWT provider (Keycloak, Okta, Auth0, Microsoft Entra ID) with JWKS validation."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import jwt

from localshield.auth.base import (
    AuthError,
    BaseAuthProvider,
    RawIdentity,
    bearer_token,
    claim_path,
)
from localshield.config.schemas import OIDCProviderConfig

KeyResolver = Callable[[str], Any]


def claims_to_identity(claims: dict[str, Any], cfg: OIDCProviderConfig, provider: str) -> RawIdentity:
    uid = claim_path(claims, cfg.user_id_claim)
    if not uid or not isinstance(uid, str):
        raise AuthError(f"token is missing the '{cfg.user_id_claim}' claim")
    roles_raw = claim_path(claims, cfg.roles_claim) or []
    if isinstance(roles_raw, str):
        roles_raw = [r for r in roles_raw.replace(",", " ").split() if r]
    if not isinstance(roles_raw, list):
        roles_raw = []
    dept = claim_path(claims, cfg.department_claim)
    tenant = claim_path(claims, cfg.tenant_claim) if cfg.tenant_claim else None
    attrs: dict[str, str] = {}
    for attr, path in cfg.attribute_claims.items():
        v = claim_path(claims, path)
        if v is not None and not isinstance(v, (dict, list)):
            attrs[attr] = str(v)
    email = claim_path(claims, cfg.email_claim)
    return RawIdentity(
        user_id=uid,
        email=email if isinstance(email, str) else None,
        roles=[str(r) for r in roles_raw],
        department=str(dept) if dept else None,
        tenant_id=str(tenant) if tenant else cfg.default_tenant,
        attributes=attrs,
        provider=provider,
    )


class OIDCJWTProvider(BaseAuthProvider):
    """Validates signed JWTs against a JWKS endpoint. Only asymmetric algorithms allowed."""

    def __init__(self, cfg: OIDCProviderConfig, key_resolver: KeyResolver | None = None) -> None:
        self.cfg = cfg
        self.name = cfg.name
        if key_resolver is None:
            client = jwt.PyJWKClient(cfg.jwks_url, cache_keys=True, lifespan=cfg.jwks_cache_seconds)
            key_resolver = lambda token: client.get_signing_key_from_jwt(token).key  # noqa: E731
        self._resolve_key = key_resolver

    def matches(self, headers: dict[str, str]) -> bool:
        tok = bearer_token(headers)
        return bool(tok) and tok.count(".") == 2  # type: ignore[union-attr]

    async def authenticate(self, headers: dict[str, str]) -> RawIdentity:
        token = bearer_token(headers)
        if not token:
            raise AuthError("missing bearer token")
        try:
            unverified = jwt.get_unverified_header(token)
            if unverified.get("alg") not in self.cfg.algorithms:
                raise AuthError("token algorithm not permitted")
            key = await asyncio.to_thread(self._resolve_key, token)
            claims = jwt.decode(
                token,
                key,
                algorithms=self.cfg.algorithms,
                audience=self.cfg.audience,
                issuer=self.cfg.issuer,
                leeway=self.cfg.leeway_seconds,
                options={"require": ["exp", "iss", "aud"]},
            )
        except AuthError:
            raise
        except jwt.PyJWTError as e:
            raise AuthError(f"invalid token: {e.__class__.__name__}") from e
        except Exception as e:  # JWKS fetch problems etc. — fail closed
            raise AuthError("token verification failed") from e
        return claims_to_identity(claims, self.cfg, self.name)
