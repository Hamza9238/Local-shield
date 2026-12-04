"""Config loading, secret resolution, environment settings and hot-reload validation."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from localshield.config.schemas import AppConfig

log = logging.getLogger("localshield.config")

CONFIG_FILES = {
    "models": "models.yaml",
    "databases": "databases.yaml",
    "auth": "auth.yaml",
    "roles": "roles.yaml",
    "policies": "policies.yaml",
    "rag": "rag.yaml",
    "tools": "tools.yaml",
}

_SECRET_KEY = re.compile(r"(password|secret|token|api_key|apikey|private_key)$", re.I)
_ENV_REF = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)(?::-([^}]*))?\}")


class ConfigError(RuntimeError):
    """Raised for any invalid / unsafe configuration."""


class AppSettings(BaseSettings):
    """Process-level settings sourced from the environment (never from YAML)."""

    model_config = SettingsConfigDict(env_prefix="", extra="ignore", env_file=".env", env_file_encoding="utf-8")

    app_env: str = "development"
    localshield_config_dir: str = "config"
    localshield_data_dir: str = ".localshield"
    #: SQLAlchemy URL of the INTERNAL database (audit logs, approvals, thread registry).
    localshield_internal_db_url: str = "sqlite:///.localshield/internal.db"
    #: sqlite | postgres
    localshield_checkpoint_backend: str = "sqlite"
    localshield_checkpoint_sqlite_path: str = ".localshield/checkpoints.db"
    localshield_checkpoint_postgres_url: str | None = None
    localshield_hot_reload: bool = False
    localshield_cors_origins: str = ""

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() in {"production", "prod"}


def load_dotenv_file(path: str | Path = ".env") -> bool:
    """Load key=value pairs from a ``.env`` file into ``os.environ`` (without overriding existing vars)."""
    env_path = Path(path)
    if not env_path.is_file():
        return False
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            os.environ.setdefault(key, val)
    return True


def resolve_secret(env_name: str, *, required: bool = True) -> str | None:
    """Resolve a secret from the environment. Hook point for Vault/KMS-backed env injection."""
    val = os.environ.get(env_name)
    if val is None and required:
        raise ConfigError(f"required secret environment variable '{env_name}' is not set")
    return val


def _expand_env(node: Any) -> Any:
    """Expand ``${VAR}`` / ``${VAR:-default}`` in non-secret string values."""
    if isinstance(node, dict):
        return {k: _expand_env(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_expand_env(v) for v in node]
    if isinstance(node, str):
        return _ENV_REF.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), node)
    return node


def _scan_inline_secrets(node: Any, path: str, out: list[str]) -> None:
    """Reject plaintext secrets: keys like ``password``/``api_key`` must use the ``*_env`` form."""
    if isinstance(node, dict):
        for k, v in node.items():
            key = str(k)
            if _SECRET_KEY.search(key) and not key.endswith("_env") and isinstance(v, str) and v:
                out.append(f"{path}.{key}: plaintext secret in YAML — use '{key}_env' with an env var name")
            _scan_inline_secrets(v, f"{path}.{key}", out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _scan_inline_secrets(v, f"{path}[{i}]", out)


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ConfigError(f"missing config file: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"{path.name}: invalid YAML: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"{path.name}: top level must be a mapping")
    return data


def load_config(config_dir: str | Path, *, app_env: str | None = None) -> AppConfig:
    """Load, interpolate and strictly validate every config file. Fails closed."""
    base = Path(config_dir)
    raw: dict[str, Any] = {}
    problems: list[str] = []
    for key, fname in CONFIG_FILES.items():
        data = _expand_env(_read_yaml(base / fname))
        _scan_inline_secrets(data, fname, problems)
        raw[key] = data
    if problems:
        raise ConfigError("unsafe configuration:\n  - " + "\n  - ".join(problems))
    try:
        cfg = AppConfig.model_validate(raw)
    except ValidationError as e:
        raise ConfigError(_format_validation_error(e)) from e
    env = (app_env or os.environ.get("APP_ENV", "development")).lower()
    if env in {"production", "prod"}:
        for p in cfg.auth.providers:
            if p.type == "dev_local":
                raise ConfigError("auth provider 'dev_local' is forbidden when APP_ENV=production")
        for secret_env in ("LOCALSHIELD_HITL_HMAC_SECRET", cfg.policies.pii.hash_salt_env):
            val = os.environ.get(secret_env, "").strip()
            low = val.lower()
            if (
                not val
                or len(val) < 32
                or any(m in low for m in ("replace-with", "change_me", "changeme", "example-secret"))
            ):
                raise ConfigError(
                    f"'{secret_env}' must be set to a random secret (>=32 chars, not a template placeholder) "
                    f"when APP_ENV=production"
                )
    return cfg


def _format_validation_error(e: ValidationError) -> str:
    lines = ["configuration validation failed:"]
    for err in e.errors():
        loc = ".".join(str(x) for x in err["loc"])
        lines.append(f"  - {loc}: {err['msg']}")
    return "\n".join(lines)


class ConfigManager:
    """Holds the active config and supports atomic, validated hot-reload.

    A reload that fails validation is REJECTED and the previous good config stays active.
    """

    def __init__(self, config_dir: str | Path, *, app_env: str | None = None) -> None:
        self.config_dir = Path(config_dir)
        self.app_env = app_env
        self.config: AppConfig = load_config(self.config_dir, app_env=app_env)
        self._mtimes = self._snapshot()
        self._callbacks: list[Callable[[AppConfig], None]] = []
        self.last_error: str | None = None

    def _snapshot(self) -> dict[str, float]:
        return {f: (self.config_dir / f).stat().st_mtime for f in CONFIG_FILES.values() if (self.config_dir / f).exists()}

    def on_reload(self, cb: Callable[[AppConfig], None]) -> None:
        self._callbacks.append(cb)

    def reload(self) -> bool:
        try:
            new = load_config(self.config_dir, app_env=self.app_env)
        except ConfigError as e:
            self.last_error = str(e)
            log.error("config reload rejected (keeping previous config): %s", e)
            return False
        self.config = new
        self._mtimes = self._snapshot()
        self.last_error = None
        for cb in self._callbacks:
            cb(new)
        log.info("config reloaded")
        return True

    async def watch(self, interval: float = 5.0) -> None:
        """Poll config files and hot-reload on change (call as a background task)."""
        while True:
            await asyncio.sleep(interval)
            if self._snapshot() != self._mtimes:
                self.reload()
