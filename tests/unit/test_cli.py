"""Unit & workflow tests for the LocalShield CLI (`shield`), including `.env` auto-loading."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from tests.conftest import CONFIG_DIR, REPO_ROOT
from typer.testing import CliRunner

from localshield.cli import app

runner = CliRunner()


def test_cli_init_validate_introspect_and_dev_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fresh-clone quickstart flow: `shield init` -> `validate-config` -> `db introspect` -> `dev-token`
    must work WITHOUT manually exporting environment variables from `.env`."""
    shutil.copytree(CONFIG_DIR, tmp_path / "config")
    (tmp_path / "examples" / "sample_company_db").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "examples" / "sample_company_db" / "seed.py", tmp_path / "examples" / "sample_company_db" / "seed.py")

    # Clear any inherited env vars so `.env` loading is genuinely tested
    for key in ("COMPANY_DEMO_DB_URL", "LOCALSHIELD_DEV_JWT_SECRET", "VECTOR_BACKEND", "APP_ENV"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.chdir(tmp_path)

    # 1. shield init creates .env and seeds SQLite demo DB
    r_init = runner.invoke(app, ["init"])
    assert r_init.exit_code == 0, r_init.output
    assert (tmp_path / ".env").is_file()
    assert (tmp_path / "examples" / "sample_company_db" / "company.db").is_file()

    # 2. shield validate-config passes in development, fails in production (dev_local present)
    r_val = runner.invoke(app, ["validate-config"])
    assert r_val.exit_code == 0, r_val.output
    r_prod = runner.invoke(app, ["validate-config", "--app-env", "production"])
    assert r_prod.exit_code == 1

    # 3. shield db introspect reads COMPANY_DEMO_DB_URL from .env automatically
    r_db = runner.invoke(app, ["db", "introspect", "--data-dir", str(tmp_path / ".localshield")])
    assert r_db.exit_code == 0, r_db.output
    cache_file = tmp_path / ".localshield" / "schema_cache" / "company_demo.json"
    assert cache_file.is_file()
    cached = json.loads(cache_file.read_text(encoding="utf-8"))
    assert "employees" in cached["tables"]
    assert "secret_audit_vault" not in cached["tables"]

    # 4. shield dev-token reads LOCALSHIELD_DEV_JWT_SECRET from .env automatically
    r_tok = runner.invoke(app, ["dev-token", "--user", "alice", "--roles", "engineer"])
    assert r_tok.exit_code == 0, r_tok.output
    assert r_tok.stdout.strip().count(".") == 2


def test_cli_api_key_and_validate_weights(tmp_path: Path) -> None:
    r_key = runner.invoke(app, ["api-key", "generate"])
    assert r_key.exit_code == 0
    payload = json.loads(r_key.stdout)
    assert payload["api_key"].startswith("lsk_")
    assert len(payload["key_sha256"]) == 64

    good = tmp_path / "model.gguf"
    good.write_bytes(b"GGUF\x03\x00\x00\x00data")
    r_ok = runner.invoke(app, ["validate-weights", str(good), "--config-dir", str(CONFIG_DIR)])
    assert r_ok.exit_code == 0, r_ok.output

    bad = tmp_path / "weights.bin"
    bad.write_bytes(b"pickle")
    r_bad = runner.invoke(app, ["validate-weights", str(bad), "--config-dir", str(CONFIG_DIR)])
    assert r_bad.exit_code == 1
