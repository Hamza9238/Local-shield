"""Regression & contract tests for Web UI, 503 handling, HITL secret hygiene, --demo mode, compose, and Policy Auto-Updater."""

from __future__ import annotations

import builtins
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from httpx import ASGITransport, AsyncClient
from tests.conftest import CONFIG_DIR, build_test_container, create_app, mint_token
from typer.testing import CliRunner

from localshield.api.container import AppContainer
from localshield.api.schemas import ApprovalView, ChatResponse
from localshield.api.ui import WEB_UI_HTML
from localshield.audit.repository import AuditRepository
from localshield.cli import app as cli_app
from localshield.config.loader import AppSettings, ConfigError, load_config
from localshield.config.schemas import ModelsConfig
from localshield.harness.hitl import HITLManager
from localshield.models.client import ModelBackendUnavailableError
from localshield.rag.factory import build_vector_store
from localshield.security.policy_updater import extract_policy_updates, merge_policies

REPO_ROOT = CONFIG_DIR.parent


# --------------------------------------------------------------------------- #
# 1. Web UI <-> API Contract Test
# --------------------------------------------------------------------------- #


def test_web_ui_contract_matches_chat_response_and_approval_view() -> None:
    # Zero external CDN URLs (air-gapped)
    assert "http://" not in WEB_UI_HTML and "https://" not in WEB_UI_HTML

    # Extract renderMeta(...) JS body and verify every `data.<field>` exists on ChatResponse
    m = re.search(r"function renderMeta\(data\)\s*\{(.*?)\n  \}", WEB_UI_HTML, re.S)
    assert m is not None, "renderMeta(data) not found in WEB_UI_HTML"
    render_meta_body = m.group(1)
    referenced_fields = set(re.findall(r"\bdata\.([a-zA-Z_][a-zA-Z0-9_]*)\b", render_meta_body))
    valid_chat_fields = set(ChatResponse.model_fields.keys())
    unknown = referenced_fields - valid_chat_fields
    assert not unknown, f"Web UI renderMeta references nonexistent ChatResponse field(s): {unknown}"

    # Verify required UI behaviors & approval card details
    assert "validated_sql" in render_meta_body
    assert "thread_id" in render_meta_body
    assert "hitl_pending" in WEB_UI_HTML
    assert "shield dev-token" in WEB_UI_HTML
    assert "shield auth token" not in WEB_UI_HTML
    assert "item.action_summary" in WEB_UI_HTML
    assert "action_summary" in ApprovalView.model_fields
    assert "summary.database" in WEB_UI_HTML
    assert "summary.tables" in WEB_UI_HTML


# --------------------------------------------------------------------------- #
# 2. Model Backend Unreachable -> HTTP 503 + SSE Error Frame
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_model_backend_unreachable_returns_503_and_sse_error(
    tmp_path: Path, app_config, demo_db_path: Path
) -> None:
    def failing_llm(_messages: list[dict[str, Any]], _schema: type[Any] | None) -> Any:
        raise ModelBackendUnavailableError("http://localhost:11434/v1", "chat_default")

    container, _ = await build_test_container(tmp_path, app_config, demo_db_path, failing_llm)
    try:
        app = create_app(container=container)
        tok = mint_token(app_config, user_id="eng_alice", roles=["engineer"], department="Engineering")
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post(
                "/api/v1/chat",
                headers={"Authorization": f"Bearer {tok}"},
                json={"query": "What is our PTO policy?"},
            )
            assert r.status_code == 503
            assert "http://localhost:11434/v1" in r.json()["detail"]
            assert "unreachable" in r.json()["detail"].lower()

            s = await client.post(
                "/api/v1/chat/stream",
                headers={"Authorization": f"Bearer {tok}"},
                json={"query": "What is our PTO policy?"},
            )
            assert s.status_code == 200
            assert "event: error" in s.text
            assert "unreachable" in s.text.lower()
    finally:
        await container.close()


# --------------------------------------------------------------------------- #
# 3. HITL Signing Secret Hygiene & Production Refusal
# --------------------------------------------------------------------------- #


def test_hitl_signing_key_is_dedicated_and_required_in_production(
    tmp_path: Path, app_config, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit = AuditRepository(f"sqlite:///{tmp_path / 'audit.db'}")
    # Separate from PII salt: setting only PII salt does NOT feed HITLManager
    monkeypatch.delenv("LOCALSHIELD_HITL_HMAC_SECRET", raising=False)
    monkeypatch.setenv("LOCALSHIELD_PII_HASH_SALT", "a" * 64)
    monkeypatch.setenv("APP_ENV", "development")
    h1 = HITLManager(app_config, audit)
    h2 = HITLManager(app_config, audit)
    assert h1._key != b"a" * 64
    assert h1._key != h2._key  # ephemeral fallback in dev when unset

    # When dedicated secret is set, two workers share the exact same signing key
    monkeypatch.setenv("LOCALSHIELD_HITL_HMAC_SECRET", "b" * 64)
    h3 = HITLManager(app_config, audit)
    h4 = HITLManager(app_config, audit)
    assert h3._key == h4._key == b"b" * 64

    # In production, placeholder or missing HITL secret MUST be refused
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("LOCALSHIELD_HITL_HMAC_SECRET", "replace-with-64-char-random-hex-secret")
    with pytest.raises(RuntimeError, match="LOCALSHIELD_HITL_HMAC_SECRET"):
        HITLManager(app_config, audit)


# --------------------------------------------------------------------------- #
# 4. Init-Outside-Repo + --demo Mode + Demo User Picker Smoke Test
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_init_outside_repo_and_demo_mode_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for var in ("LOCALSHIELD_DEV_JWT_SECRET", "LOCALSHIELD_PII_HASH_SALT", "LOCALSHIELD_HITL_HMAC_SECRET", "VECTOR_BACKEND"):
        monkeypatch.delenv(var, raising=False)

    runner = CliRunner()
    res = runner.invoke(cli_app, ["init"])
    assert res.exit_code == 0, res.output
    assert (tmp_path / ".env").is_file()
    assert (tmp_path / "config" / "models.yaml").is_file()
    assert (tmp_path / "examples" / "sample_company_db" / "company.db").is_file()
    env_text = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "VECTOR_BACKEND=memory" in env_text
    assert "LOCALSHIELD_HITL_HMAC_SECRET=" in env_text

    # Boot AppContainer in --demo mode and exercise RAG + Demo User Picker via FastAPI
    settings = AppSettings(
        app_env="development",
        localshield_config_dir=str(tmp_path / "config"),
        localshield_data_dir=str(tmp_path / ".localshield"),
        localshield_internal_db_url=f"sqlite:///{tmp_path / '.localshield' / 'internal.db'}",
        localshield_checkpoint_sqlite_path=str(tmp_path / ".localshield" / "checkpoints.db"),
    )
    container = AppContainer(settings=settings, base_dir=tmp_path, demo_mode=True)
    await container.start()
    try:
        app = create_app(container=container)
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Demo users endpoint enabled in dev/demo mode
            du = await client.get("/api/v1/dev/demo-users")
            assert du.status_code == 200
            assert du.json()["enabled"] is True and du.json()["demo_mode"] is True

            # Mint demo token for eng_alice
            dtok = await client.post("/api/v1/dev/demo-token", json={"user_id": "eng_alice"})
            assert dtok.status_code == 200
            token = dtok.json()["token"]

            # Chat in demo mode works with zero Ollama running!
            chat_res = await client.post(
                "/api/v1/chat",
                headers={"Authorization": f"Bearer {token}"},
                json={"query": "What is our PTO policy?"},
            )
            assert chat_res.status_code == 200
            assert chat_res.json()["status"] == "ok"
    finally:
        await container.close()


# --------------------------------------------------------------------------- #
# 5. Compose, auth.prod.yaml, models.small.yaml & Missing Extra Error
# --------------------------------------------------------------------------- #


def test_compose_prod_auth_and_small_model_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    compose = yaml.safe_load((REPO_ROOT / "docker" / "compose.yaml").read_text(encoding="utf-8"))
    assert "gateway" in compose["services"]
    assert "gateway-demo" in compose["services"]
    assert "demo" in compose["services"]["gateway-demo"]["profiles"]
    assert any("auth.prod.yaml" in v for v in compose["services"]["gateway"]["volumes"])

    # Copy config dir using auth.prod.yaml and validate under APP_ENV=production
    cfg_dir = tmp_path / "prod_cfg"
    cfg_dir.mkdir()
    for p in CONFIG_DIR.glob("*.yaml"):
        if p.name in ("auth.yaml", "auth.prod.yaml", "models.small.yaml"):
            continue
        cfg_dir.joinpath(p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
    cfg_dir.joinpath("auth.yaml").write_text((CONFIG_DIR / "auth.prod.yaml").read_text(encoding="utf-8"), encoding="utf-8")

    # Missing production secrets must fail
    monkeypatch.delenv("LOCALSHIELD_HITL_HMAC_SECRET", raising=False)
    monkeypatch.delenv("LOCALSHIELD_PII_HASH_SALT", raising=False)
    with pytest.raises(ConfigError, match="LOCALSHIELD_HITL_HMAC_SECRET"):
        load_config(cfg_dir, app_env="production")

    # With valid production secrets, auth.prod.yaml passes APP_ENV=production validation
    monkeypatch.setenv("LOCALSHIELD_HITL_HMAC_SECRET", "x" * 64)
    monkeypatch.setenv("LOCALSHIELD_PII_HASH_SALT", "y" * 64)
    monkeypatch.setenv("VECTOR_BACKEND", "memory")
    prod_cfg = load_config(cfg_dir, app_env="production")
    assert prod_cfg.auth.providers[0].type == "api_key"

    # Single-model small profile validates cleanly
    small_data = yaml.safe_load((CONFIG_DIR / "models.small.yaml").read_text(encoding="utf-8"))
    small_data["models"]["qwen25_7b"]["base_url"] = "http://localhost:11434/v1"
    small_data["models"]["nomic_embed"]["base_url"] = "http://localhost:11434/v1"
    small_cfg = ModelsConfig.model_validate(small_data)
    assert small_cfg.routing["chat_default"] == "qwen25_7b"


def test_missing_qdrant_extra_gives_actionable_message(app_config, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = app_config.model_copy(
        update={"rag": app_config.rag.model_copy(update={"vector_store": app_config.rag.vector_store.model_copy(update={"backend": "qdrant"})})}
    )
    real_import = builtins.__import__

    def _no_qdrant(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "qdrant_client":
            raise ImportError("No module named 'qdrant_client'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_qdrant)
    with pytest.raises(RuntimeError, match=r"pip install 'localshield\[qdrant\]'"):
        build_vector_store(cfg)


# --------------------------------------------------------------------------- #
# 6. Policy Document Auto-Updater (Unit + Admin API + Live Hot-Reload)
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_policy_document_auto_updater_preview_apply_and_live_enforcement(
    tmp_path: Path, app_config, demo_db_path: Path
) -> None:
    policy_doc = (
        "# Updated Corporate Security Policy\n"
        "- Do not discuss unannounced acquisitions or merger targets.\n"
        "- Block secret pattern `CORPSEC-[0-9]{6}` in user inputs.\n"
        "- Mandatory disclaimer for payroll: Payroll figures are confidential and subject to HR audit.\n"
    )
    prop, mode = await extract_policy_updates(policy_doc, app_config.policies, llm=None)
    assert mode == "heuristic"
    merged, changes = merge_policies(app_config.policies, prop)
    assert len(changes) >= 3
    assert any("unannounced acquisitions" in kw for t in merged.blocked_topics for kw in t.keywords)

    # End-to-end via FastAPI: non-admin rejected (403), admin applies & live engine immediately enforces it
    def simple_llm(_messages: list[dict[str, Any]], schema: type[Any] | None) -> Any:
        if schema and schema.__name__ == "RouteDecision":
            return {"route": "direct"}
        return "Hello from assistant."

    container, _ = await build_test_container(tmp_path, app_config, demo_db_path, simple_llm)
    # Isolate policy file writes to tmp_path so tests never touch repo config/policies.yaml
    iso_cfg_dir = tmp_path / "isolated_config"
    iso_cfg_dir.mkdir()
    iso_cfg_dir.joinpath("policies.yaml").write_text(
        (CONFIG_DIR / "policies.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    container.settings = container.settings.model_copy(update={"localshield_config_dir": str(iso_cfg_dir)})
    try:
        app = create_app(container=container)
        eng_tok = mint_token(app_config, user_id="eng_alice", roles=["engineer"], department="Engineering")
        admin_tok = mint_token(app_config, user_id="admin_zoe", roles=["admin"], department="Executive")

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Non-admin denied
            denied = await client.post(
                "/api/v1/admin/policies/from-document",
                headers={"Authorization": f"Bearer {eng_tok}"},
                data={"policy_text": policy_doc, "apply": "true"},
            )
            assert denied.status_code == 403

            # Admin dry-run preview
            prev = await client.post(
                "/api/v1/admin/policies/from-document",
                headers={"Authorization": f"Bearer {admin_tok}"},
                files={"file": ("policy_update.md", policy_doc.encode("utf-8"), "text/markdown")},
                data={"apply": "false"},
            )
            assert prev.status_code == 200
            assert prev.json()["applied"] is False
            assert len(prev.json()["changes"]) >= 3

            # Admin apply -> hot-reloads live PolicyEngine immediately!
            applied = await client.post(
                "/api/v1/admin/policies/from-document",
                headers={"Authorization": f"Bearer {admin_tok}"},
                files={"file": ("policy_update.md", policy_doc.encode("utf-8"), "text/markdown")},
                data={"apply": "true"},
            )
            assert applied.status_code == 200
            assert applied.json()["applied"] is True

            # Verify the newly added blocked topic is enforced on the very next chat call!
            blocked = await client.post(
                "/api/v1/chat",
                headers={"Authorization": f"Bearer {eng_tok}"},
                json={"query": "Tell me about unannounced acquisitions this quarter."},
            )
            assert blocked.status_code == 200
            assert blocked.json()["status"] == "blocked"
    finally:
        await container.close()


def test_cli_doctor_reports_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    # In an empty dir, doctor reports warnings with clear Fix instructions
    res = runner.invoke(cli_app, ["doctor"])
    assert "Fix:" in res.output
    assert "Python" in res.output
    _ = httpx  # keep import checked


@pytest.mark.asyncio
async def test_admin_overview_usage_monitor_and_database_connector_apis(
    tmp_path: Path, app_config, demo_db_path: Path
) -> None:
    def simple_llm(_messages: list[dict[str, Any]], schema: type[Any] | None) -> Any:
        if schema and schema.__name__ == "RouteDecision":
            return {"route": "direct"}
        return "Hello from LocalShield."

    container, _ = await build_test_container(tmp_path, app_config, demo_db_path, simple_llm)
    try:
        app = create_app(container=container)
        eng_tok = mint_token(app_config, user_id="eng_alice", roles=["engineer"], department="Engineering")
        admin_tok = mint_token(app_config, user_id="admin_zoe", roles=["admin"], department="Executive")

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Non-admin denied on overview & database admin endpoints
            assert (await client.get("/api/v1/admin/overview", headers={"Authorization": f"Bearer {eng_tok}"})).status_code == 403
            assert (await client.get("/api/v1/admin/databases", headers={"Authorization": f"Bearer {eng_tok}"})).status_code == 403

            # Admin overview returns usage telemetry + DB health + setup status
            ov = await client.get("/api/v1/admin/overview", headers={"Authorization": f"Bearer {admin_tok}"})
            assert ov.status_code == 200
            ov_data = ov.json()
            assert "usage" in ov_data and "databases" in ov_data
            assert any(d["name"] == "company_demo" and d["healthy"] is True for d in ov_data["databases"])

            # Admin live DB list + schema introspection
            dbs = await client.get("/api/v1/admin/databases", headers={"Authorization": f"Bearer {admin_tok}"})
            assert dbs.status_code == 200
            intro = await client.post(
                "/api/v1/admin/databases/company_demo/introspect",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert intro.status_code == 200
            assert intro.json()["tables"] >= 1

            # Generate safe read-only database snippet (no plaintext passwords in YAML)
            snip = await client.post(
                "/api/v1/admin/databases/generate-snippet",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={
                    "name": "erp_pg",
                    "dialect": "postgresql",
                    "connection_url_env": "ERP_PG_URL",
                    "allowed_tables": "invoices, vendors",
                    "role": "finance",
                },
            )
            assert snip.status_code == 200
            assert "read_only: true" in snip.json()["yaml_snippet"]
            assert "ERP_PG_URL=" in snip.json()["env_line"]
    finally:
        await container.close()
