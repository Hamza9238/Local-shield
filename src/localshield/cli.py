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
import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import typer

from localshield.auth.apikey import generate_api_key
from localshield.auth.dev import issue_dev_token
from localshield.config.loader import AppSettings, ConfigError, load_config, load_dotenv_file
from localshield.config.schemas import DevLocalProviderConfig
from localshield.databases.catalog import SchemaCatalog
from localshield.databases.registry import DatabaseRegistry
from localshield.harness.hitl import is_weak_or_placeholder_secret
from localshield.models.factory import ModelFactory
from localshield.models.weights import validate_weights
from localshield.rag.factory import build_rag_stack
from localshield.rag.types import DocACL
from localshield.security.policy_updater import (
    extract_policy_updates,
    extract_text_from_upload,
    merge_policies,
    write_policies_yaml,
)

app = typer.Typer(name="shield", help="LocalShield Enterprise Local LLM Security Harness CLI", no_args_is_help=True)
db_app = typer.Typer(help="Non-invasive database connector commands", no_args_is_help=True)
api_key_app = typer.Typer(help="Service-to-service API key utilities", no_args_is_help=True)
policy_app = typer.Typer(help="Policy-as-code management & document auto-updater", no_args_is_help=True)
app.add_typer(db_app, name="db")
app.add_typer(api_key_app, name="api-key")
app.add_typer(policy_app, name="policy")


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


def _find_starter_root() -> Path | None:
    """Locate bundled starter config/examples inside installed wheel or editable repo root."""
    pkg_dir = Path(__file__).resolve().parent
    for candidate in (pkg_dir / "_starter", pkg_dir.parent.parent):
        if (candidate / "config" / "models.yaml").is_file():
            return candidate
    return None


@app.command("init")
def cmd_init(
    env_file: Path = typer.Option(Path(".env"), help="Target .env file"),
    seed_demo_db: bool = typer.Option(True, help="Seed examples/sample_company_db/company.db"),
    copy_starter: bool = typer.Option(True, help="Copy starter config/ and examples/ if missing"),
) -> None:
    """Initialise local development environment (.env secrets, starter config, and demo DB)."""
    Path(".localshield").mkdir(parents=True, exist_ok=True)

    # Copy bundled starter config/, examples/, and plugins/ when running outside the repo (e.g. pipx/wheel install)
    if copy_starter:
        starter = _find_starter_root()
        if starter is not None:
            for folder in ("config", "examples", "plugins"):
                src_dir = starter / folder
                dst_dir = Path(folder)
                if src_dir.is_dir() and not dst_dir.exists():
                    shutil.copytree(src_dir, dst_dir)
                    typer.secho(f"Copied starter {folder}/", fg=typer.colors.GREEN)

    if not env_file.exists():
        dev_secret = secrets.token_urlsafe(32)
        pii_salt = secrets.token_hex(32)
        hitl_secret = secrets.token_hex(32)
        env_file.write_text(
            f"APP_ENV=development\n"
            f"LOCALSHIELD_DEV_JWT_SECRET={dev_secret}\n"
            f"LOCALSHIELD_PII_HASH_SALT={pii_salt}\n"
            f"LOCALSHIELD_HITL_HMAC_SECRET={hitl_secret}\n"
            f"COMPANY_DEMO_DB_URL=sqlite:///examples/sample_company_db/company.db\n"
            f"VECTOR_BACKEND=memory\n"
            f"OLLAMA_BASE_URL=http://localhost:11434\n",
            encoding="utf-8",
        )
        typer.secho(f"Created {env_file} (VECTOR_BACKEND=memory, unique dev/PII/HITL secrets)", fg=typer.colors.GREEN)
    else:
        typer.echo(f"{env_file} already exists — leaving untouched.")

    if seed_demo_db:
        seed_script = Path("examples/sample_company_db/seed.py")
        if seed_script.is_file():
            subprocess.run([sys.executable, str(seed_script)], check=True)  # noqa: S603
            typer.secho("Seeded demo company database.", fg=typer.colors.GREEN)

    typer.echo("")
    typer.secho("Next steps:", fg=typer.colors.CYAN, bold=True)
    typer.echo("  1. Instant no-GPU demo:  shield serve --demo   (then open http://localhost:8000)")
    typer.echo("  2. Or with local Ollama: shield serve          (run `shield doctor` to verify models)")
    typer.echo("  3. Mint a dev JWT:       shield dev-token --user eng_alice --roles engineer --department Engineering")


@app.command("doctor")
def cmd_doctor(
    config_dir: Path = typer.Option(Path("config"), help="Path to config directory"),
    env_file: Path = typer.Option(Path(".env"), help="Path to .env file"),
) -> None:
    """Diagnose Python, .env secrets, config, vector backend extras, and local model reachability."""
    issues = 0

    def ok(msg: str) -> None:
        typer.secho(f"[OK]   {msg}", fg=typer.colors.GREEN)

    def warn(msg: str, fix: str) -> None:
        nonlocal issues
        issues += 1
        typer.secho(f"[WARN] {msg}", fg=typer.colors.YELLOW)
        typer.echo(f"       Fix: {fix}")

    # 1. Python version
    ok(f"Python {sys.version.split()[0]}")

    # 2. .env and secrets
    if env_file.is_file():
        ok(f"{env_file} found")
    else:
        warn(f"{env_file} missing", "Run `shield init` to generate .env with secure random secrets.")

    for sec_name in ("LOCALSHIELD_HITL_HMAC_SECRET", "LOCALSHIELD_PII_HASH_SALT"):
        val = os.environ.get(sec_name, "")
        if is_weak_or_placeholder_secret(val):
            warn(f"{sec_name} is missing, short (<32 chars), or a placeholder", f"Set a 64-char random hex value for {sec_name} in .env (or run `shield init`).")
        else:
            ok(f"{sec_name} configured")

    # 3. Config validation
    cfg = None
    try:
        cfg = load_config(config_dir)
        ok(f"config/{config_dir.name} valid ({len(cfg.models.models)} models, {len(cfg.databases.databases)} DBs, {len(cfg.roles.roles)} roles)")
    except ConfigError as e:
        warn(f"Config validation failed: {e}", "Fix the YAML error above or run `shield init` to copy starter configs.")

    # 4. Vector backend + optional extra
    backend = (cfg.rag.vector_store.backend if cfg else os.environ.get("VECTOR_BACKEND", "memory")).lower()
    pkg_map = {"qdrant": ("qdrant_client", "qdrant"), "chroma": ("chromadb", "chroma"), "pgvector": ("psycopg", "postgres")}
    if backend == "memory":
        ok("VECTOR_BACKEND=memory (zero extra dependencies)")
    elif backend in pkg_map:
        mod, extra = pkg_map[backend]
        if importlib.util.find_spec(mod) is not None:
            ok(f"VECTOR_BACKEND={backend} (package '{mod}' installed)")
        else:
            warn(
                f"VECTOR_BACKEND={backend} but '{mod}' is not installed",
                f"Run `pip install 'localshield[{extra}]'` or set `VECTOR_BACKEND=memory` in .env.",
            )

    # 5. Optional Presidio check
    if importlib.util.find_spec("presidio_analyzer") is not None:
        ok("Microsoft Presidio installed (NER PII detection active)")
    else:
        typer.secho("[INFO] Presidio not installed — using built-in regex PII fallback. For production: pip install 'localshield[presidio]' && python -m spacy download en_core_web_sm", fg=typer.colors.CYAN)

    # 6. Local Ollama reachability & pulled models
    ollama_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    try:
        resp = httpx.get(f"{ollama_url}/api/tags", timeout=2.0)
        if resp.status_code == 200:
            pulled = {m.get("name", "") for m in resp.json().get("models", [])}
            ok(f"Ollama reachable at {ollama_url} ({len(pulled)} model(s) pulled)")
            if cfg:
                missing = [
                    m.model_id for m in cfg.models.models.values()
                    if m.engine == "ollama" and m.model_id not in pulled and f"{m.model_id}:latest" not in pulled
                ]
                if missing:
                    warn(
                        f"Configured Ollama model(s) not pulled: {', '.join(missing)}",
                        f"Run `ollama pull {' '.join(missing)}` (or use `config/models.small.yaml` / `shield serve --demo`).",
                    )
        else:
            warn(f"Ollama returned HTTP {resp.status_code} at {ollama_url}", "Check Ollama status or run `shield serve --demo`.")
    except Exception:  # noqa: BLE001
        warn(f"Ollama not reachable at {ollama_url}", "Start Ollama (`ollama serve`), or run `shield serve --demo` for instant no-model demo mode.")

    if issues:
        typer.echo(f"\nDoctor finished with {issues} warning(s).")
        raise typer.Exit(code=1)
    typer.secho("\nAll checks passed!", fg=typer.colors.GREEN)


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


@policy_app.command("update-from-doc")
def cmd_policy_update_from_doc(
    document: Path = typer.Argument(..., help="Company policy document (PDF, DOCX, MD, TXT, YAML)"),
    config_dir: Path = typer.Option(Path("config"), help="Path to config directory"),
    apply: bool = typer.Option(False, "--apply", help="Write validated updates to config/policies.yaml (default: dry-run preview)"),
    offline: bool = typer.Option(False, "--offline", help="Skip LLM call and use deterministic parser only"),
) -> None:
    """Read a company policy document and propose (or --apply) updates to config/policies.yaml."""
    if not document.is_file():
        typer.secho(f"File not found: {document}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    cfg = _load(config_dir)
    text_content = extract_text_from_upload(document.read_bytes(), document.name)
    models = None if offline else ModelFactory(cfg.models)

    async def run() -> None:
        try:
            llm = models.chat("chat_default") if models is not None else None
            proposal, mode = await extract_policy_updates(text_content, cfg.policies, llm=llm)
            merged, changes = merge_policies(cfg.policies, proposal)
        finally:
            if models is not None:
                await models.aclose()

        typer.secho(f"[{mode}] {proposal.summary}", fg=typer.colors.CYAN)
        if not changes:
            typer.echo("No policy changes detected.")
            return
        for ch in changes:
            typer.echo(f"  - {ch}")
        if apply:
            backup = write_policies_yaml(config_dir / "policies.yaml", merged)
            typer.secho(f"Applied {len(changes)} change(s) to {config_dir / 'policies.yaml'} (backup: {backup})", fg=typer.colors.GREEN)
        else:
            typer.secho("Dry-run preview only. Re-run with --apply to write changes.", fg=typer.colors.YELLOW)

    asyncio.run(run())


@app.command("serve")
def cmd_serve(
    host: str = typer.Option("0.0.0.0", help="Bind host"),  # noqa: S104
    port: int = typer.Option(8000, help="Bind port"),
    reload: bool = typer.Option(False, help="Enable uvicorn auto-reload"),
    demo: bool = typer.Option(False, "--demo", help="Run in no-GPU demo mode (mock LLM + hashing embedder + memory store)"),
) -> None:
    """Start the LocalShield FastAPI gateway and air-gapped Web UI."""
    import uvicorn

    if demo:
        os.environ["LOCALSHIELD_DEMO_MODE"] = "true"
        os.environ["VECTOR_BACKEND"] = "memory"
    settings = AppSettings()  # load .env if present
    # Preflight check vector store extras so missing optional packages print a clean message instead of a traceback
    if not demo:
        try:
            cfg = load_config(settings.localshield_config_dir, app_env=settings.app_env)
            from localshield.rag.factory import build_vector_store

            _vs = build_vector_store(cfg, data_dir=settings.localshield_data_dir)
            del _vs
        except (ConfigError, RuntimeError) as e:
            typer.secho(f"Startup check failed: {e}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from e

    typer.secho(
        f"Starting LocalShield {'(DEMO MODE — no Ollama required) ' if demo else ''}at http://{host}:{port}/",
        fg=typer.colors.GREEN,
    )
    uvicorn.run("localshield.api.app:get_asgi_app", host=host, port=port, factory=True, reload=reload)


@app.command("quickstart")
def cmd_quickstart(
    demo: bool = typer.Option(True, "--demo/--live", help="Use instant no-model demo mode (default) or live Ollama"),
    port: int = typer.Option(8000, help="Bind port"),
) -> None:
    """One-command setup: init -> validate -> introspect -> print dev token -> serve."""
    cmd_init(env_file=Path(".env"), seed_demo_db=True, copy_starter=True)
    load_dotenv_file(Path(".env"))
    if demo:
        os.environ["LOCALSHIELD_DEMO_MODE"] = "true"
        os.environ["VECTOR_BACKEND"] = "memory"
    cfg = _load(Path("config"))
    dev_cfg = next((p for p in cfg.auth.providers if isinstance(p, DevLocalProviderConfig)), None)
    if dev_cfg and os.environ.get(dev_cfg.secret_env):
        tok = issue_dev_token(
            dev_cfg,
            os.environ[dev_cfg.secret_env],
            user_id="eng_alice",
            roles=["engineer"],
            department="Engineering",
            tenant_id="default",
        )
        typer.secho(f"\nSample Engineer JWT (or use the Web UI Demo User picker):\n{tok}\n", fg=typer.colors.CYAN)
    cmd_serve(host="127.0.0.1", port=port, reload=False, demo=demo)


if __name__ == "__main__":
    app()
