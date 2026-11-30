"""Auth gateway: runs providers and produces the verified :class:`UserContext`."""

from __future__ import annotations

import logging

from localshield.auth.apikey import APIKeyProvider
from localshield.auth.base import (
    AuthError,
    BaseAuthProvider,
    Headers,
    RawIdentity,
    UserContext,
    normalize_headers,
)
from localshield.auth.dev import DevLocalProvider
from localshield.auth.ldap import LDAPProvider
from localshield.auth.oidc import OIDCJWTProvider
from localshield.config.schemas import (
    APIKeyProviderConfig,
    AppConfig,
    DevLocalProviderConfig,
    LDAPProviderConfig,
    OIDCProviderConfig,
    RolesConfig,
)

log = logging.getLogger("localshield.auth")


def build_providers(cfg: AppConfig) -> list[BaseAuthProvider]:
    out: list[BaseAuthProvider] = []
    for p in cfg.auth.providers:
        if isinstance(p, OIDCProviderConfig):
            out.append(OIDCJWTProvider(p))
        elif isinstance(p, LDAPProviderConfig):
            out.append(LDAPProvider(p))
        elif isinstance(p, APIKeyProviderConfig):
            out.append(APIKeyProvider(p))
        elif isinstance(p, DevLocalProviderConfig):
            out.append(DevLocalProvider(p))
    return out


class AuthGateway:
    """The ONLY place a :class:`UserContext` is created."""

    def __init__(self, providers: list[BaseAuthProvider], roles: RolesConfig) -> None:
        self.providers = providers
        self.roles = roles

    def finalize(self, raw: RawIdentity) -> UserContext:
        """Normalise roles against roles.yaml (unknown roles dropped) and compute clearance."""
        known = [r for r in raw.roles if r in self.roles.roles]
        if len(known) != len(raw.roles):
            log.warning("dropped unknown roles for %s: %s", raw.user_id, sorted(set(raw.roles) - set(known)))
        if not known:
            raise AuthError("identity has no recognised role")
        eff = self.roles.resolve(known)
        return UserContext(
            user_id=raw.user_id,
            email=raw.email,
            roles=tuple(known),
            department=raw.department,
            clearance_level=eff.clearance_level,
            tenant_id=raw.tenant_id,
            attributes=raw.attributes,
            provider=raw.provider,
        )

    async def authenticate(self, headers: Headers) -> UserContext:
        h = normalize_headers(headers)
        candidates = [p for p in self.providers if p.matches(h)]
        if not candidates:
            raise AuthError("missing or unsupported credentials")
        last: AuthError | None = None
        for provider in candidates:
            try:
                return self.finalize(await provider.authenticate(h))
            except AuthError as e:
                last = e
        raise AuthError(str(last) if last else "authentication failed")
