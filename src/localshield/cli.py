"""LocalShield CLI (``shield``).

Commands:
- ``shield init``             : create .env with dev secret & seed demo SQLite DB
- ``shield validate-config``  : strictly validate all config/*.yaml files (Pydantic v2 + cross-checks)
- ``shield validate-weights`` : verify local model weights (.safetensors/.gguf only, SHA-256)
- ``shield db introspect``    : introspect allowed_tables only and cache schema catalog
- ``shield ingest``           : ingest documents with ACL manifest into the vector store
- ``shield reindex``          : reset vector store (clearing embedding fingerprint) and re-ingest
- ``shield test-model``       : smoke-test a configured model alias (chat + structured output)
- ``shield redteam``          : run the automated security red-team suite
- ``shield dev-token``        : mint a local development JWT (forbidden in production)
- ``shield api-key``          : generate a service API key + SHA-256 hash for auth.yaml
- ``shield serve``            : run the FastAPI gateway via uvicorn
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

import typer

from localshield.auth.apikey import generate_api_key
from localshield.auth.dev import issue_dev_token
from localshield.config.loader import AppSettings, ConfigError, load_config, load_dotenv_file
from localshield.config.schemas import DevLocalProviderConfig
from localshield.databases.catalog import SchemaCatalog
from localshield.databases.registry import DatabaseRegistry
from localshield.models.factory import ModelFactory
from localshield.models.weights import validate_weights
from localshield.rag.factory import build_rag_stack
from localshield.rag.types import DocACL

app = typer.Typer(name="shield", help="LocalShield Enterprise Local LLM Security Harness CLI", no_args_is_help=True)
db_app = typer.Typer(help="Non-invasive database connector commands", no_args_is_help=True)
api_key_app = typer.Typer(help="Service-to-service API key utilities", no_args_is_help=True)
app.add_typer(db_app, name="db")
app.add_typer(api_key_app, name="api-key")


@app.callback()
def _bootstrap(
    env_file: Path = typer.Option(Path(".env"), "--env-file", help="Optional .env file to load"),
) -> None:
    """Load .env into process environment (without overriding already-exported vars)."""
    load_dotenv_file(env_file)


def _load(config_dir: Path, app_env: str | None = None) -> Any:
    try:
        return load_config(config_dir, app_env=app_env)
    except ConfigError as e:
        typer.secho(str(e), fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from e


@app.command("init")
def cmd_init(
    env_file: Path = typer.Option(Path(".env"), help="Target .env file"),
    seed_demo_db: bool = typer.Option(True, help="Seed examples/sample_company_db/company.db"),
) -> None:
    """Initialise local development environment (.env secret + optional demo database)."""
    Path(".localshield").mkdir(parents=True, exist_ok=True)
    if not env_file.exists():
        dev_secret = secrets.token_urlsafe(32)
        pii_salt = secrets.token_hex(16)
        env_file.write_text(
            f"APP_ENV=development\n"
            f"LOCALSHIELD_DEV_JWT_SECRET={dev_secret}\n"
            f"LOCALSHIELD_PII_HASH_SALT={pii_salt}\n"
            f"COMPANY_DEMO_DB_URL=sqlite:///examples/sample_company_db/company.db\n"
            f"VECTOR_BACKEND=memory\n"
            f"OLLAMA_BASE_URL=http://localhost:11434\n",
            encoding="utf-8",
        )
        typer.secho(f"Created {env_file}", fg=typer.colors.GREEN)
    else:
        typer.echo(f"{env_file} already exists — leaving untouched.")

    if seed_demo_db:
        seed_script = Path("examples/sample_company_db/seed.py")
        if seed_script.is_file():
            subprocess.run([sys.executable, str(seed_script)], check=True)  # noqa: S603
            typer.secho("Seeded demo company database.", fg=typer.colors.GREEN)


@app.command("validate-config")
def cmd_validate_config(
    config_dir: Path = typer.Option(Path("config"), help="Path to config directory"),
    app_env: str | None = typer.Option(None, help="Override APP_ENV for validation (e.g. production)"),
) -> None:
    """Validate all config/*.yaml files with Pydantic v2 + cross-file security checks."""
    cfg = _load(config_dir, app_env=app_env)
    typer.secho(
        f"Configuration valid: {len(cfg.models.models)} models, {len(cfg.databases.databases)} databases, "
        f"{len(cfg.roles.roles)} roles, air_gapped={cfg.models.air_gapped}.",
        fg=typer.colors.GREEN,
    )


@app.command("validate-weights")
def cmd_validate_weights(
    path: Path = typer.Argument(..., help="Weight file or model directory to validate"),
    config_dir: Path = typer.Option(Path("config"), help="Path to config directory"),
) -> None:
    """Validate model weight files against supply-chain policy (safetensors/gguf only)."""
    cfg = _load(config_dir)
    rep = validate_weights(
        path,
        list(cfg.models.supply_chain.allowed_weight_formats),
        compute_hash=cfg.models.supply_chain.record_model_sha256,
    )
    for err in rep.errors:
        typer.secho(f"ERROR: {err}", fg=typer.colors.RED, err=True)
    for warn in rep.warnings:
        typer.secho(f"WARN:  {warn}", fg=typer.colors.YELLOW)
    if not rep.ok:
        raise typer.Exit(code=1)
    typer.secho(f"Accepted {len(rep.accepted)} weight file(s):", fg=typer.colors.GREEN)
    for name, digest in rep.sha256.items():
        typer.echo(f"  {name}  sha256={digest}")


@db_app.command("introspect")
def cmd_db_introspect(
    database: str | None = typer.Option(None, "--db", help="Single database name (default: all configured)"),
    config_dir: Path = typer.Option(Path("config"), help="Path to config directory"),
    data_dir: Path = typer.Option(Path(".localshield"), help="Local data directory for schema cache"),
) -> None:
    """Introspect ONLY allowed_tables for configured existing databases and cache locally."""
    cfg = _load(config_dir)
    reg = DatabaseRegistry(cfg.databases)
    catalog = SchemaCatalog(data_dir)
    targets = [d for d in cfg.databases.databases if database is None or d.name == database]
    if not targets:
        typer.secho(f"No matching database '{database}'", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    async def run() -> None:
        try:
            for d in targets:
                adapter = reg.get(d.name)
                cols = await adapter.introspect()
                cat = catalog.save(d.name, cols)
                typer.secho(
                    f"Introspected '{d.name}': {len(cat.tables)} allowed table(s) cached.",
                    fg=typer.colors.GREEN,
                )
        finally:
            await reg.close()

    asyncio.run(run())


@app.command("ingest")
def cmd_ingest(
    source: Path = typer.Argument(..., help="File or directory (with optional manifest.yaml) to ingest"),
    config_dir: Path = typer.Option(Path("config"), help="Path to config directory"),
    roles: str = typer.Option("employee", help="Comma-separated default allowed_roles when not in manifest"),
    classification: str = typer.Option("internal", help="Default classification when not in manifest"),
    visibility: str = typer.Option("company", help="Default visibility: company | department"),
    tenant_id: str = typer.Option("default", help="Tenant ID"),
    prune: bool = typer.Option(False, help="Delete indexed docs no longer present in the directory"),
    force: bool = typer.Option(False, help="Re-embed even when content & ACL hashes are unchanged"),
) -> None:
    """Ingest documents with mandatory ACL stamps into the configured vector store."""
    cfg = _load(config_dir)
    models = ModelFactory(cfg.models)
    vs, _, svc = build_rag_stack(cfg, models)
    vis: Any = visibility
    default_acl = DocACL(
        tenant_id=tenant_id,
        visibility=vis,
        allowed_roles=[r.strip() for r in roles.split(",") if r.strip()],
        classification=classification,
        source_name=source.name,
    )
    is_dir = source.is_dir()
    file_bytes = b"" if is_dir else source.read_bytes()

    async def run() -> None:
        try:
            if is_dir:
                sync_rep = await svc.ingest_directory(source, default_acl=default_acl, prune_missing=prune, force=force)
                typer.secho(
                    f"Ingest complete: ingested={sync_rep.ingested}, unchanged={sync_rep.unchanged}, "
                    f"deleted={sync_rep.deleted_docs}, errors={len(sync_rep.errors)}",
                    fg=typer.colors.GREEN if not sync_rep.errors else typer.colors.YELLOW,
                )
                for e in sync_rep.errors:
                    typer.secho(f"  ERROR: {e}", fg=typer.colors.RED, err=True)
            else:
                file_rep = await svc.ingest_bytes(file_bytes, source.name, default_acl, force=force)
                typer.secho(
                    f"{file_rep.doc_id}: status={file_rep.status}, chunks={file_rep.chunks_written}, ghosts_deleted={file_rep.ghost_chunks_deleted}",
                    fg=typer.colors.GREEN,
                )
        finally:
            await vs.close()
            await models.aclose()

    asyncio.run(run())


@app.command("reindex")
def cmd_reindex(
    source: Path = typer.Argument(..., help="Directory to re-ingest after resetting vector store"),
    config_dir: Path = typer.Option(Path("config"), help="Path to config directory"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
) -> None:
    """Reset the vector store (clearing embedding fingerprint lock) and re-ingest ``source``."""
    if not yes:
        typer.confirm("This will wipe the existing vector collection and re-embed all documents. Continue?", abort=True)
    cfg = _load(config_dir)
    models = ModelFactory(cfg.models)
    vs, _, svc = build_rag_stack(cfg, models)

    async def run() -> None:
        try:
            await vs.reset()
            typer.echo("Vector collection cleared.")
            rep = await svc.ingest_directory(source, force=True)
            typer.secho(
                f"Reindex complete: ingested={rep.ingested}, errors={len(rep.errors)}",
                fg=typer.colors.GREEN if not rep.errors else typer.colors.YELLOW,
            )
            for e in rep.errors:
                typer.secho(f"  ERROR: {e}", fg=typer.colors.RED, err=True)
        finally:
            await vs.close()
            await models.aclose()

    asyncio.run(run())


@app.command("test-model")
def cmd_test_model(
    alias: str = typer.Option("chat_default", help="Routing alias from models.yaml"),
    config_dir: Path = typer.Option(Path("config"), help="Path to config directory"),
) -> None:
    """Smoke-test connectivity and structured output for a configured model alias."""
    cfg = _load(config_dir)
    models = ModelFactory(cfg.models)

    async def run() -> None:
        try:
            client = models.chat(alias)  # type: ignore[arg-type]
            digest = await models.digest(alias)  # type: ignore[arg-type]
            res = await client.chat(
                [{"role": "user", "content": "Reply with exactly the word OK."}],
                max_tokens=16,
                temperature=0.0,
            )
            typer.secho(
                f"OK model={client.entry.model_id} digest={digest} reply={res.text.strip()!r} tokens={res.total_tokens}",
                fg=typer.colors.GREEN,
            )
        finally:
            await models.aclose()

    asyncio.run(run())


@app.command("redteam")
def cmd_redteam(
    extra_args: list[str] = typer.Argument(None, help="Extra pytest args"),
) -> None:
    """Run the automated LocalShield red-team security suite."""
    cmd = [sys.executable, "-m", "pytest", "tests/security", "-v", *(extra_args or [])]
    proc = subprocess.run(cmd)  # noqa: S603
    raise typer.Exit(code=proc.returncode)


@app.command("dev-token")
def cmd_dev_token(
    user: str = typer.Option(..., "--user", help="User ID"),
    roles: str = typer.Option("employee", "--roles", help="Comma-separated roles"),
    department: str | None = typer.Option(None, "--department", help="Department"),
    tenant_id: str = typer.Option("default", "--tenant", help="Tenant ID"),
    config_dir: Path = typer.Option(Path("config"), help="Path to config directory"),
) -> None:
    """Mint a local development JWT (forbidden when APP_ENV=production)."""
    cfg = _load(config_dir)
    dev_cfg = next((p for p in cfg.auth.providers if isinstance(p, DevLocalProviderConfig)), None)
    if dev_cfg is None:
        typer.secho("No dev_local provider configured in auth.yaml", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    secret = os.environ.get(dev_cfg.secret_env, "")
    if len(secret) < 16:
        typer.secho(f"Set {dev_cfg.secret_env} (>= 16 chars) or run `shield init`.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    tok = issue_dev_token(
        dev_cfg,
        secret,
        user_id=user,
        roles=[r.strip() for r in roles.split(",") if r.strip()],
        department=department,
        tenant_id=tenant_id,
    )
    typer.echo(tok)


@api_key_app.command("generate")
def cmd_api_key_generate() -> None:
    """Generate a service-to-service API key and its SHA-256 hash (store ONLY the hash in auth.yaml)."""
    key, digest = generate_api_key()
    typer.echo(json.dumps({"api_key": key, "key_sha256": digest}, indent=2))


@app.command("serve")
def cmd_serve(
    host: str = typer.Option("0.0.0.0", help="Bind host"),  # noqa: S104
    port: int = typer.Option(8000, help="Bind port"),
    reload: bool = typer.Option(False, help="Enable uvicorn auto-reload"),
) -> None:
    """Start the LocalShield FastAPI gateway."""
    import uvicorn

    _ = AppSettings()  # load .env if present
    uvicorn.run("localshield.api.app:get_asgi_app", host=host, port=port, factory=True, reload=reload)


if __name__ == "__main__":
    app()
