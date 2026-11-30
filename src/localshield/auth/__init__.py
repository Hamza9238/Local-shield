"""Pluggable authentication & identity propagation."""

from localshield.auth.base import AuthError, BaseAuthProvider, ForbiddenError, RawIdentity, UserContext
from localshield.auth.gateway import AuthGateway, build_providers

__all__ = [
    "AuthError", "AuthGateway", "BaseAuthProvider", "ForbiddenError", "RawIdentity",
    "UserContext", "build_providers",
]
