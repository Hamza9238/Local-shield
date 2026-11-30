"""Unit tests for Pydantic v2 config validation, security invariants, and weight validator."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest
import yaml
from tests.conftest import CONFIG_DIR

from localshield.config.loader import ConfigError, load_config
from localshield.models.weights import validate_weights


def _copy_config(tmp_path: Path) -> Path:
    dst = tmp_path / "config"
    dst.mkdir()
    for p in CONFIG_DIR.glob("*.yaml"):
        dst.joinpath(p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
    return dst


def test_starter_config_loads_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VECTOR_BACKEND", "memory")
    cfg = load_config(CONFIG_DIR, app_env="development")
    assert cfg.models.air_gapped is True
    assert "chat_default" in cfg.models.routing
    assert cfg.databases.get("company_demo") is not None
    eff_admin = cfg.roles.resolve(["admin"])
    assert eff_admin.can_view_unmasked_pii is True
    assert eff_admin.database_allowed("anything") is True


def test_dev_local_forbidden_in_production() -> None:
    with pytest.raises(ConfigError, match="dev_local.*production"):
        load_config(CONFIG_DIR, app_env="production")


def test_air_gapped_rejects_public_model_host(tmp_path: Path) -> None:
    cfg_dir = _copy_config(tmp_path)
    p = cfg_dir / "models.yaml"
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    data["models"]["llama31_8b"]["base_url"] = "https://api.openai.com/v1"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="air_gapped=true"):
        load_config(cfg_dir, app_env="development")


def test_inline_plaintext_secret_rejected(tmp_path: Path) -> None:
    cfg_dir = _copy_config(tmp_path)
    p = cfg_dir / "models.yaml"
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    data["models"]["llama31_8b"]["api_key"] = "sk-plaintext-bad"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="plaintext secret"):
        load_config(cfg_dir, app_env="development")


def test_unknown_role_in_databases_rejected(tmp_path: Path) -> None:
    cfg_dir = _copy_config(tmp_path)
    p = cfg_dir / "databases.yaml"
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    data["databases"][0]["role_access"]["ghost_role"] = {"allowed_tables": ["departments"]}
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown role 'ghost_role'"):
        load_config(cfg_dir, app_env="development")


def test_read_only_false_rejected(tmp_path: Path) -> None:
    cfg_dir = _copy_config(tmp_path)
    p = cfg_dir / "databases.yaml"
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    data["databases"][0]["read_only"] = False
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(cfg_dir, app_env="development")


def test_weight_supply_chain_validation(tmp_path: Path) -> None:
    # Valid safetensors
    st = tmp_path / "model.safetensors"
    hdr = json.dumps({"w": {"dtype": "F16", "shape": [1], "data_offsets": [0, 2]}}).encode()
    st.write_bytes(struct.pack("<Q", len(hdr)) + hdr + b"\x00\x00")
    rep = validate_weights(st, ["safetensors", "gguf"])
    assert rep.ok and "model.safetensors" in rep.sha256

    # Valid GGUF
    gguf = tmp_path / "model.gguf"
    gguf.write_bytes(b"GGUF\x03\x00\x00\x00payload")
    assert validate_weights(gguf, ["safetensors", "gguf"]).ok

    # Reject unsafe pickle/bin weights
    bad = tmp_path / "pytorch_model.bin"
    bad.write_bytes(b"pickle-bytes")
    bad_rep = validate_weights(bad, ["safetensors", "gguf"])
    assert not bad_rep.ok
    assert any("pickle" in e.lower() for e in bad_rep.errors)
