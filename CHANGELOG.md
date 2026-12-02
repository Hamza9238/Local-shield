# Changelog

All notable changes to **LocalShield** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-02

### Added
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
