# Changelog

All notable changes to **LocalShield** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-04

### Added
- **No-GPU `--demo` Mode, `shield quickstart`, `shield doctor`, `Makefile`, & `config/models.small.yaml`**:
  - `shield serve --demo` and `shield quickstart --demo` let anyone try RBAC RAG, `sqlglot` AST rewriting, PII vaulting, HITL approvals, and Policy Auto-Updating in under 2 minutes with zero Ollama downloads.
  - `shield doctor` diagnoses Python version, `.env` secrets/placeholders, YAML config, vector backend extras, Presidio, and Ollama reachability with exact fix commands.
  - Bundled starter `config/` and `examples/` inside the wheel (`pyproject.toml` force-include) so `shield init` works from any directory outside the repo.
  - Shipped `config/auth.prod.yaml` and a `demo` Docker Compose profile (`docker compose --env-file .env -f docker/compose.yaml --profile demo up --build`).
- **Policy Document Auto-Updater** (`src/localshield/security/policy_updater.py`):
  - Admin-only API (`POST /api/v1/admin/policies/from-document`), CLI (`shield policy update-from-doc`), and Web UI **Policy Updater** tab.
  - Reads any policy document (PDF, DOCX, MD, TXT, YAML, or pasted text), extracts structured rule updates via the local LLM (with offline deterministic fallback), validates via Pydantic v2, creates `policies.yaml.bak`, and hot-reloads live in memory.
- **Deterministic LangGraph Security Harness** (`src/localshield/harness/`):
  - Ephemeral in-memory `VaultRegistry` for PII placeholders and raw user queries (raw user queries and PII never reach LangGraph checkpoints).
  - Read-only `sqlglot` AST SQL guard with table/column ACLs, row-level tenant/department predicate injection, and SQL DoS mitigations (`randomblob`, `zeroblob`, `generate_series`, `repeat`, `lpad`/`rpad`/`pad`, `WITH RECURSIVE` rejection, and `max_joins` limit).
  - Polarity-, scope-, number-, and synonym-aware deterministic grounding verifier (`src/localshield/harness/grounding.py`) catching negation inversions, restrictive qualifier/antonym contradictions, and hallucinated numbers while supporting faithful paraphrases.
  - Human-in-the-Loop (HITL) approval workflow with HMAC-signed fail-closed requester context, role re-validation on resume, terminal-state locking, and PostgreSQL/SQLite persistence.
- **Enterprise Auth & Tenant Isolation** (`src/localshield/auth/`):
  - `OIDCJWTProvider` (asymmetric JWKS/RS256 verification), `LDAPProvider` (LDAPS `ssl.CERT_REQUIRED` + custom CA support), `APIKeyProvider`, and `DevJWTProvider`.
  - Strict tenant isolation across threads, rate limits, token budgets, HITL approvals, audit logs, and document uploads.
- **PII & Prompt-Injection Defenses** (`src/localshield/security/`):
  - Microsoft Presidio + spaCy NER integration (bundled in the default Docker image) plus NFKC/zero-width-normalized fallback regex engine covering SSNs (dashed/undashed), regional CNICs, international/PK phone numbers, street addresses, spoken/obfuscated emails, and international names.
  - Multilingual, de-obfuscated, base64-aware prompt-injection tripwire (default `action: warn`) with optional local ONNX neural classifier support.
- **Modular Hybrid RAG** (`src/localshield/rag/`):
  - ACL-filtered dense + BM25 hybrid retrieval with Reciprocal Rank Fusion (RRF), embedding fingerprint lock, and adapters for in-memory, Qdrant, pgvector, and ChromaDB.
- **Air-Gapped Built-In Web UI & FastAPI Gateway** (`src/localshield/api/`):
  - Zero-CDN single-page console served at `/` and `/ui` supporting streaming SSE chat, citations, validated SQL disclosure, HITL approval queue, and private document uploads.
  - Bounded 64 KiB streaming uploads (`HTTP 413`), minimal public `/api/v1/health`, admin `/api/v1/admin/health`, and hash-chained append-only audit logs.
- **CI & Verification**:
  - Pinned `ruff==0.17.6` and `mypy==2.4.1` gates, full unit/integration/security test suite, live PostgreSQL 16 + `pgvector` integration job, and Docker build verification.
  - Official verbatim Apache License 2.0 (`LICENSE`).
