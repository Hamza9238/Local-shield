"""LDAP / Active Directory provider (HTTP Basic -> bind -> group lookup -> roles).

Enforces TLS certificate validation (``ssl.CERT_REQUIRED``) by default when ``use_ssl=True``.
"""

from __future__ import annotations

import asyncio
import base64
import re
import ssl
from collections.abc import Callable
from typing import Any

from localshield.auth.base import AuthError, BaseAuthProvider, RawIdentity
from localshield.config.loader import resolve_secret
from localshield.config.schemas import LDAPProviderConfig

#: ``(server_uri, bind_dn, password, use_ssl, tls_validate, ca_certs_file) -> connection``.
ConnectionFactory = Callable[[str, str, str, bool, bool, str | None], Any]

_USERNAME_OK = re.compile(r"^[A-Za-z0-9._@\-]{1,128}$")


def _escape_filter(value: str) -> str:
    out = []
    for ch in value:
        if ch in "\\*()\x00":
            out.append(f"\\{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out)


def _default_factory(
    uri: str,
    dn: str,
    password: str,
    use_ssl: bool,
    tls_validate: bool = True,
    ca_certs_file: str | None = None,
) -> Any:
    try:
        import ldap3
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("install localshield[ldap] to use the ldap_ad provider") from e
    tls = None
    if use_ssl:
        tls = ldap3.Tls(
            validate=ssl.CERT_REQUIRED if tls_validate else ssl.CERT_NONE,
            ca_certs_file=ca_certs_file,
        )
    server = ldap3.Server(uri, use_ssl=use_ssl, tls=tls, get_info=ldap3.NONE)
    return ldap3.Connection(server, user=dn, password=password, auto_bind=True, read_only=True)


class LDAPProvider(BaseAuthProvider):
    def __init__(self, cfg: LDAPProviderConfig, factory: ConnectionFactory | None = None) -> None:
        self.cfg = cfg
        self.name = cfg.name
        self._factory = factory or _default_factory

    def matches(self, headers: dict[str, str]) -> bool:
        return headers.get("authorization", "")[:6].lower() == "basic "

    def _lookup(self, username: str, password: str) -> RawIdentity:
        c = self.cfg
        svc = self._factory(
            c.server_uri,
            resolve_secret(c.bind_dn_env) or "",
            resolve_secret(c.bind_password_env) or "",
            c.use_ssl,
            c.tls_validate,
            c.ca_certs_file,
        )
        try:
            svc.search(
                c.user_search_base,
                c.user_filter.format(username=_escape_filter(username)),
                attributes=[c.group_attribute, c.email_attribute, c.department_attribute],
            )
            if len(svc.entries) != 1:
                raise AuthError("invalid credentials")
            entry = svc.entries[0]
            user_dn = entry.entry_dn
            groups = [str(g) for g in (entry[c.group_attribute].values if c.group_attribute in entry else [])]
            email = str(entry[c.email_attribute]) if c.email_attribute in entry else None
            dept = str(entry[c.department_attribute]) if c.department_attribute in entry else None
        finally:
            svc.unbind()
        user = self._factory(c.server_uri, user_dn, password, c.use_ssl, c.tls_validate, c.ca_certs_file)
        user.unbind()
        roles: list[str] = []
        for g in groups:
            cn = re.match(r"(?i)cn=([^,]+)", g)
            for key in (g, cn.group(1) if cn else None):
                if key and key in c.group_role_map and c.group_role_map[key] not in roles:
                    roles.append(c.group_role_map[key])
        return RawIdentity(
            user_id=username, email=email, roles=roles, department=dept,
            tenant_id=c.tenant_id, provider=self.name,
        )

    async def authenticate(self, headers: dict[str, str]) -> RawIdentity:
        try:
            raw = base64.b64decode(headers["authorization"][6:].strip()).decode()
            username, _, password = raw.partition(":")
        except Exception as e:
            raise AuthError("malformed basic credentials") from e
        if not _USERNAME_OK.match(username) or not password:
            raise AuthError("invalid credentials")
        try:
            return await asyncio.to_thread(self._lookup, username, password)
        except AuthError:
            raise
        except Exception as e:
            raise AuthError("invalid credentials") from e
