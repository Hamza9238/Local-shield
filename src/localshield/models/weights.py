"""Weight supply-chain validator: reject unsafe serialisation formats, verify headers, hash files."""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path

UNSAFE_SUFFIXES = {
    ".bin": "PyTorch pickle (arbitrary code execution on load)",
    ".pkl": "pickle (arbitrary code execution on load)",
    ".pickle": "pickle (arbitrary code execution on load)",
    ".pt": "PyTorch pickle (arbitrary code execution on load)",
    ".pth": "PyTorch pickle (arbitrary code execution on load)",
    ".ckpt": "checkpoint pickle (arbitrary code execution on load)",
    ".joblib": "joblib pickle (arbitrary code execution on load)",
    ".npy": "NumPy file (may embed pickled objects)",
    ".npz": "NumPy archive (may embed pickled objects)",
}
FORMAT_SUFFIX = {"safetensors": ".safetensors", "gguf": ".gguf"}
MAX_SAFETENSORS_HEADER = 100 * 1024 * 1024


@dataclass
class WeightReport:
    path: str
    ok: bool = True
    accepted: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    sha256: dict[str, str] = field(default_factory=dict)


def sha256_file(path: Path, chunk: int = 8 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def _check_safetensors(path: Path) -> str | None:
    try:
        with path.open("rb") as f:
            raw = f.read(8)
            if len(raw) < 8:
                return "truncated header"
            (n,) = struct.unpack("<Q", raw)
            if n <= 0 or n > MAX_SAFETENSORS_HEADER or n + 8 > path.stat().st_size:
                return "implausible header length"
            json.loads(f.read(n))
    except (OSError, ValueError) as e:
        return f"invalid header ({e.__class__.__name__})"
    return None


def _check_gguf(path: Path) -> str | None:
    try:
        with path.open("rb") as f:
            if f.read(4) != b"GGUF":
                return "missing GGUF magic"
    except OSError as e:
        return f"unreadable ({e.__class__.__name__})"
    return None


def validate_weights(path: str | Path, allowed_formats: list[str], *, compute_hash: bool = True) -> WeightReport:
    """Validate a model file or directory of weights."""
    root = Path(path)
    rep = WeightReport(path=str(root))
    if not root.exists():
        rep.ok = False
        rep.errors.append("path does not exist")
        return rep
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    allowed_suffixes = {FORMAT_SUFFIX[f] for f in allowed_formats}
    found_weight = False
    for p in files:
        suf = p.suffix.lower()
        rel = str(p.relative_to(root.parent if root.is_file() else root))
        if suf in UNSAFE_SUFFIXES:
            rep.errors.append(f"{rel}: rejected — {UNSAFE_SUFFIXES[suf]}")
        elif suf in FORMAT_SUFFIX.values():
            found_weight = True
            if suf not in allowed_suffixes:
                rep.errors.append(f"{rel}: format {suf} not in allowed_weight_formats")
                continue
            err = _check_safetensors(p) if suf == ".safetensors" else _check_gguf(p)
            if err:
                rep.errors.append(f"{rel}: {err}")
                continue
            rep.accepted.append(rel)
            if compute_hash:
                rep.sha256[rel] = sha256_file(p)
        elif suf == ".py":
            rep.errors.append(f"{rel}: bundled Python code (trust_remote_code) is not allowed")
        elif p.name == "config.json":
            try:
                cfg = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(cfg, dict) and "auto_map" in cfg:
                    rep.errors.append(f"{rel}: 'auto_map' requires trust_remote_code (custom code execution)")
            except (OSError, ValueError):
                rep.warnings.append(f"{rel}: unreadable config.json")
    if not found_weight and not rep.errors:
        rep.warnings.append("no .safetensors/.gguf weight files found")
    rep.ok = not rep.errors and bool(rep.accepted)
    return rep
