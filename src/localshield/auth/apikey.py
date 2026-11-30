"""Hashed service-to-service API-key provider."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from localshield.auth.base import AuthError, BaseAuthProvider, RawIdentity
from localshield.config.schemas import APIKeyProviderConfig


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def generate_api_key() -> tuple[str, str]:
    """Return ``(plaintext_key, sha256_hash)``. Store ONLY the hash in auth.yaml."""
    key = "lsk_" + secrets.token_urlsafe(32)
    return key, hash_api_key(key)


class APIKeyProvider(BaseAuthProvider):
    def __init__(self, cfg: APIKeyProviderConfig) -> None:
        self.cfg = cfg
        self.name = cfg.name
        self._header = cfg.header.lower()

    def matches(self, headers: dict[str, str]) -> bool:
        return self._header in headers

    async def authenticate(self, headers: dict[str, str]) -> RawIdentity:
        presented = hash_api_key(headers.get(self._header, ""))
        found = None
        for entry in self.cfg.keys:  # compare against every key: no early exit
            if hmac.compare_digest(presented, entry.key_sha256):
                found = entry
        if found is None:
            raise AuthError("invalid API key")
        p = found.profile
        return RawIdentity(
            user_id=p.user_id,
            email=p.email,
            roles=list(p.roles),
            department=p.department,
            tenant_id=p.tenant_id,
            attributes=dict(p.attributes),
            provider=f"{self.name}:{found.name}",
        )
