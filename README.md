# LocalShield

**Enterprise Local LLM Security Harness & Modular RAG Platform**

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](#prerequisites)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green.svg)](LICENSE)
[![Air-Gapped by Default](https://img.shields.io/badge/deployment-air--gapped-0f766e.svg)](#5-complete-company-setup-guide-a-z-production-rollout)
[![Policy-as-Code](https://img.shields.io/badge/config-YAML%20%2B%20Pydantic%20v2-6366f1.svg)](#6-customization--how-to-make-changes)

**LocalShield** is an open-source, self-hosted, air-gapped-by-default security harness and modular RAG gateway for deploying **open-source LLMs** (Ollama, vLLM, SGLang, llama.cpp, LM Studio, LiteLLM Proxy) over company databases and internal documents. Security controls—authentication/RBAC, non-invasive SQL/NoSQL AST row & column filtering, PII vaulting, prompt-injection defense, HITL approvals, and append-only audit logging—are enforced deterministically in Python code and configured declaratively via `./config/*.yaml`.

> **Project Status & Scope:** LocalShield ships with an **HTTP API** (`/api/v1/chat`, `/api/v1/chat/stream`), a **CLI** (`shield`), and a **100% air-gapped built-in Web UI** (served at `/` and `/ui` with zero external CDN requests—supporting streaming chat, citations, validated SQL disclosure, HITL approvals, and private document uploads). See [CHANGELOG.md](CHANGELOG.md) and the [Support & Verification Matrix](#support--verification-matrix) below for exactly which adapters are exercised in CI versus require verification against your live services.

### Support & Verification Matrix

| Layer | Tested in CI | Live-Service Verification Notes |
|---|---|---|
| **Runtime & Harness** | FastAPI gateway, air-gapped Web UI (`/` & `/ui`), SSE stream, LangGraph `StateGraph`, SQLite checkpoint zero-PII verification, HMAC-signed HITL `interrupt()`/resume, tenant-scoped threads/quotas/approvals, doom-loop halt, Typer CLI (`shield`), hash-chained append-only audit triggers (SQLite + live PostgreSQL 16 CI service) | Verify `AsyncPostgresSaver` checkpoints & OTLP/Langfuse export against your live infrastructure |
| **Databases** | Live SQLite queries, live PostgreSQL 16 integration job, `sqlglot` AST rewriting + DoS guards (`WITH RECURSIVE`, `randomblob`/`repeat`/`pad`, join cap) across 6 SQL dialects, `MongoDBAdapter` unit tests (`find`/`count`/`aggregate` + field masking) & NoSQL guard | Verify live drivers for MySQL/MariaDB, MSSQL*, Oracle, Snowflake*, DuckDB, and live MongoDB *(MSSQL & Snowflake lack session-level `SET TRANSACTION READ ONLY`; enforce read-only via AST + dedicated read-only DB credentials)* |
| **Vector Stores** | `MemoryVectorStore` (end-to-end ACL pre-filter, hybrid Dense+BM25 RRF, fingerprint lock, ghost-chunk cleanup), plus `QdrantVectorStore` and `ChromaVectorStore` unit tests (filter & in-process ACL defense) | Verify live Qdrant, PostgreSQL `pgvector`, or ChromaDB services in staging before production rollout |
| **Auth** | `dev_local` JWT, hashed `api_key`, `OIDCJWTProvider` (real RS256 cryptographic verification, expiry/audience/alg-downgrade tests), `LDAPProvider` (Basic auth, LDAPS `ssl.CERT_REQUIRED` + CA config, filter escaping), role inheritance & cross-tenant denial | Verify live OIDC/JWKS (`oidc_jwt`) and live LDAP/AD directory (`ldap_ad`) against your corporate IdP |
| **Security Engines** | NFKC + zero-width-normalized PII shield (SSNs, CNICs, international/PK phones, addresses, spoken emails, international names) + reversible vault, labeled prompt-injection eval suite (default `action: warn` tripwire), polarity/scope/number/synonym-aware grounding verifier, policy hooks | Install `localshield[presidio]` + `en_core_web_sm` (bundled in default Docker image) for full NER and `localshield[onnx]` for neural Prompt-Guard blocking; verify live LLM `fast_grader` & MCP servers |

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Architectural Approach & Rationale (Why We Built It This Way)](#2-architectural-approach--rationale-why-we-built-it-this-way)
3. [Alternative Approaches & Trade-Offs](#3-alternative-approaches--trade-offs)
4. [Quickstart (5-Minute Local Demo)](#4-quickstart-5-minute-local-demo)
5. [Complete Company Setup Guide (A–Z Production Rollout)](#5-complete-company-setup-guide-a-z-production-rollout)
6. [Customization — How to Make Changes](#6-customization--how-to-make-changes)
7. [Troubleshooting & Issue Resolution Runbook](#7-troubleshooting--issue-resolution-runbook)
8. [API & CLI Reference](#8-api--cli-reference)
9. [Repository Structure](#9-repository-structure)

---

## 1. Quickstart (2-Minute No-GPU Demo or Full Local Ollama)

### Option A — Instant No-GPU Demo (Zero Model Downloads)

Try RBAC document isolation, `sqlglot` AST row/column rewriting, PII vaulting, HITL approvals, and the **Policy Document Auto-Updater** in under 2 minutes with nothing else installed:

```bash
pip install -e ".[dev,docs]"
shield quickstart --demo          # runs init, seeds demo DB, prints a token & starts http://127.0.0.1:8000/
# Or step-by-step:
# shield init && shield serve --demo
```

Open **http://127.0.0.1:8000/** in your browser and pick a user from the **Demo User** dropdown (`Alice · Engineer`, `Carol · HR`, or `Zoe · Admin`).

### Option B — Full Local Ollama Setup

```bash
pip install -e ".[dev,docs]"
# Production PII NER & neural prompt-injection classifier (recommended default for production):
# pip install -e ".[dev,docs,presidio,onnx]" && python -m spacy download en_core_web_sm

shield init                       # creates .env (VECTOR_BACKEND=memory + unique JWT/PII/HITL secrets) & seeds company.db
shield doctor                     # verifies Python, secrets, config, vector extras, and Ollama models
shield validate-config
shield db introspect

# Pull models (or copy config/models.small.yaml -> config/models.yaml for a single 7B model ~5 GB)
ollama pull llama3.1:8b qwen2.5-coder:7b llama3.2:3b nomic-embed-text
shield ingest examples/sample_docs
shield serve --port 8000
```

### Option C — Docker Compose (Demo or Production)

Always pass `--env-file .env` from the repository root so root `.env` variables (including `INTERNAL_DB_PASSWORD`, `LOCALSHIELD_PII_HASH_SALT`, and `LOCALSHIELD_HITL_HMAC_SECRET`) are loaded into Compose:

```bash
# Instant no-GPU Docker demo (dev_local + Demo User picker):
docker compose --env-file .env -f docker/compose.yaml --profile demo up --build

# Production air-gapped stack (mounts config/auth.prod.yaml with api_key/OIDC — set real secrets in .env first!):
docker compose --env-file .env -f docker/compose.yaml --profile ollama --profile qdrant up -d
```

### Auto-Updating Company Policies from Any Document

Admins can update or add company policies simply by providing a policy document (PDF, DOCX, Markdown, TXT, YAML, or pasted text). LocalShield reads the document with the local model (or deterministic parser offline), extracts blocked topics, regex secret rules, mandatory disclaimers, and PII entities, validates the merged `policies.yaml` with Pydantic v2, backs up the previous file (`policies.yaml.bak`), and hot-reloads policies live with zero restart:

- **Web UI**: Open the **Policy Updater (Admin)** tab at `http://localhost:8000/`, upload a file or paste policy text, click **Preview Policy Changes**, then **Apply to Live Policies**.
- **CLI**: `shield policy update-from-doc path/to/new_policy.pdf` (dry-run preview) or `shield policy update-from-doc path/to/new_policy.pdf --apply`.
- **HTTP API**: `POST /api/v1/admin/policies/from-document` (admin role required; multipart `file` or form `policy_text`, `apply=true|false`).

> **Operational Notes for Production:**
> - **PII Engine**: Install `localshield[presidio]` + `python -m spacy download en_core_web_sm` (bundled in `docker/Dockerfile.gateway`) for full open-domain NER; the built-in regex engine is a zero-dependency fallback.
> - **Prompt-Injection Classifier**: Default `action` is `block`. For neural classification, install `localshield[onnx]`, export a local Prompt-Guard / DeBERTa-injection ONNX model + `tokenizer.json`, and set `injection.classifier: onnx` in `config/policies.yaml`.
> - **Multi-Worker Rate Limits**: The built-in sliding-window rate limiter (`requests_per_minute`) is **per-process**. Running *N* Uvicorn workers multiplies the effective per-minute quota by *N*; enforce global multi-worker rate limits at your reverse proxy / API gateway (Nginx, Envoy, Kong) or Redis.
> - **Dedicated Secrets**: `APP_ENV=production` refuses to boot if `LOCALSHIELD_HITL_HMAC_SECRET` or `LOCALSHIELD_PII_HASH_SALT` is missing, shorter than 32 characters, or still a template placeholder (`replace-with…` / `change_me`).

---

## 2. Architecture Overview

```mermaid
flowchart TD
    User["Authenticated Client<br/>(OIDC/JWT · LDAP/AD · Hashed API Key)"] --> GW["FastAPI AuthGateway<br/>Extracts verified UserContext"]
    GW -->|"RunnableConfig['configurable']['user_context']"| IG["1. input_guard_node<br/>Rate Limit · Daily Token Budget · Injection Guard · Topics/Regex · PII Vault"]
    IG -->|blocked| AUD["8. audit_and_respond_node<br/>Immutable audit_logs · OTLP / Langfuse"]
    IG -->|ok| CB["2. context_budget_node<br/>Dynamic token budgeting & sanitized compaction"]
    CB --> RT["3. router_node<br/>Capability-aware structured routing (only authorised DBs & tools visible)"]

    RT -->|rag / hybrid| RAG["4. rbac_rag_node<br/>Pushed-down ACL Pre-Filter · Dense+BM25 RRF · Reranker · CRAG Retry · Indirect Injection Scan"]
    RT -->|database| DB["5. database_agent_subgraph<br/>Role Schema -> SQL Gen -> sqlglot AST Secure-View Rewrite · Doom-Loop -> HITL interrupt() -> Read-Only Exec + PII Scrub"]
    RAG -->|hybrid| DB
    RT -->|custom_tool| TOOL["Custom / MCP Tool Node<br/>Dual RBAC Gate · Pydantic I/O · Timeout · HITL"]
    RT -->|direct| SYN

    RAG -->|rag| SYN["6. synthesis_node<br/>Grounded answer with inline citations"]
    DB --> SYN
    TOOL --> SYN

    SYN --> VER["7. verification_sensor_node<br/>Output PII Leak Check · Regex/Hooks · Strict Groundedness · Mandatory Disclaimers"]
    VER -->|regenerate| SYN
    VER --> AUD
    AUD -->|"Restore authorised PII ONLY in final HTTP payload, then destroy ephemeral vault"| Resp["HTTP / SSE Response"]
```

---

## 2. Architectural Approach & Rationale (Why We Built It This Way)

Enterprise LLM deployments fail when security is delegated to the model itself. LocalShield is engineered around seven deliberate design choices:

| Design Choice | What LocalShield Does | Why We Chose This Approach |
|---|---|---|
| **Deterministic Python Harness (Untrusted LLM)** | Every access check, SQL rewrite, PII scrub, rate limit, topic block, and HITL pause runs in deterministic Python nodes *before* and *after* LLM inference. | System prompts are probabilistic and bypassable via prompt injection. Even if an attacker completely hijacks the LLM's output, the harness prevents unauthorized tables, rows, documents, tools, or PII from ever crossing a boundary. |
| **Zero-Trust Identity via `RunnableConfig`** | `AuthGateway` verifies the caller's JWT/LDAP/API key and injects a frozen `UserContext` strictly into LangGraph's `RunnableConfig["configurable"]["user_context"]`. | Keeping identity out of prompts and mutable graph state makes it structurally impossible for the LLM—or a poisoned document—to spoof a user ID, escalate roles, or switch tenants. |
| **Universal `sqlglot` AST Secure-View Rewriting** | Every LLM-generated SQL query is parsed into an AST, verified to be a single read-only `SELECT`, stripped of dangerous functions/CTEs, and rewritten so every table is replaced by an inline secure subquery `(SELECT <allowed/masked cols> FROM tbl WHERE <role row filter>)`. | Companies run heterogeneous databases (PostgreSQL, MySQL, MSSQL, Oracle, SQLite, DuckDB, Snowflake) and cannot alter legacy production schemas. AST rewriting enforces identical row/column RBAC across **every** SQL dialect with **zero schema modifications**, while optionally layering PostgreSQL native RLS (`set_config`) for defence in depth. Multi-role grants emit per-row `CASE` expressions so roles never blend into wider privileges. |
| **Pushed-Down Vector ACL Pre-Filtering + Hybrid RRF + CRAG** | Every vector query carries a mandatory `ACLFilter` pushed into Qdrant / pgvector / Chroma *before* top-k ranking, followed by an in-process ACL re-check, Dense+BM25 Reciprocal Rank Fusion (`k=60`), cross-encoder reranking, indirect-injection scanning, and a bounded Corrective RAG retry. | Post-retrieval filtering leaks existence/scores and wastes top-k slots on unauthorized documents. Pre-filtering guarantees zero cross-role, cross-tenant, or private-document exposure, while hybrid search + reranking preserves high recall for exact identifiers (ticket IDs, policy codes) alongside semantic queries. |
| **Ephemeral In-Memory Reversible PII Vault** | Presidio (or built-in checksum-validated regex fallback + custom recognizers) replaces PII with request-scoped placeholders (`<US_SSN_1>`) before the prompt reaches any LLM, checkpointer, or audit log. For roles with `can_view_unmasked_pii: true`, authorized entities are restored *only* in the final HTTP response payload and the vault is immediately destroyed. | Prevents PII from entering model KV caches, LangGraph persistent checkpoints, OTLP traces, or audit tables, while still allowing authorized HR/Admin workflows to receive complete answers. |
| **LangGraph `StateGraph` + Native `interrupt()` HITL** | Orchestration uses an async LangGraph state machine with durable checkpointing (`AsyncPostgresSaver` / `AsyncSqliteSaver`), thread ownership binding (`user:<id>:thread:<session>`), deterministic doom-loop detection, and native `interrupt()` / `Command(resume=...)` human approvals. | Sensitive queries (e.g., restricted compensation tables or write/webhook tools) can pause cleanly across process restarts, persist pending approvals for manager/admin review, and resume under the original requester's verified identity without ever escalating privileges. |
| **Policy-as-Code (`config/*.yaml` + Pydantic v2)** | All models, databases, auth providers, role hierarchies, guardrails, RAG tuning, and tools live in strictly validated YAML files (`extra="forbid"`), with secrets referenced strictly by `*_env` names. | Security teams and platform engineers can audit, Git-version, code-review, and hot-reload policies without touching Python source code. Invalid configs fail closed at startup. |

---

## 3. Alternative Approaches & Trade-Offs

There is no single architecture for every organization. Below is an objective comparison between LocalShield's approach and common alternatives so you can decide where each fits best.

### A. Guardrails & Access Control

| Approach | How It Works | Pros | Cons / Risks | When to Choose |
|---|---|---|---|---|
| **LocalShield (Deterministic Code Harness)** | Python AST rewriter, vector ACL pre-filters, Presidio vault, and policy engine wrap the LLM. | Model-agnostic; provable security boundaries; resistant to jailbreaks & indirect injection. | Slightly higher engineering complexity and latency (~5–30 ms harness overhead). | **Regulated enterprises, multi-department rollouts, mixed/smaller local models.** |
| **Prompt-Engineered Guardrails Only** | Instruct the LLM in the system prompt ("Only show Engineering rows; don't reveal SSNs"). | Trivial to build; zero infrastructure overhead. | Easily defeated by prompt injection or model mistakes; fails security & compliance audits. | Internal single-user prototypes with public data only. |
| **Fine-Tuning / LoRA on Company Data** | Train internal documents and policies directly into model weights. | Low retrieval latency; captures domain writing style well. | **Cannot enforce per-user RBAC** (weights cannot selectively forget HR data for an intern); stale immediately when docs change; expensive to retrain. | Teaching domain jargon or output formatting—never for access-controlled facts. |

### B. Connecting Existing Databases

| Approach | How It Works | Pros | Cons / Risks | When to Choose |
|---|---|---|---|---|
| **LocalShield (`sqlglot` AST Rewriter + Optional Native RLS)** | Rewrites SQL AST in-flight + read-only sessions + optional Postgres `SET LOCAL`. | Zero changes to existing DBs; works identically across Postgres, MySQL, MSSQL, Oracle, SQLite, DuckDB, Snowflake, MongoDB. | Complex dialect-specific extensions/stored procs are intentionally blocked (read-only SELECT only). | **Existing heterogeneous enterprise DBs where DBA schema changes are slow or impossible.** |
| **Database-Native RLS & Per-Role Views Only** | DBAs create dedicated views/RLS policies inside each database for every role. | Enforced directly inside the DB engine; works for non-AI BI tools too. | Requires invasive schema work on every DB; MySQL/SQLite/older engines lack native RLS; view sprawl grows quickly. | Single-engine PostgreSQL/Snowflake shops with dedicated DBA teams. (LocalShield supports combining both via `use_native_rls: true`.) |
| **Pre-Built Parameterized API / Stored Queries Only** | LLM only picks from a fixed catalog of hand-coded SQL templates (`get_my_tickets`, `get_dept_headcount`). | Zero risk of arbitrary SQL errors; predictable query plans. | Rigid—cannot answer ad-hoc analytical or cross-table questions without writing new code. | High-volume customer-facing bots with a small, fixed set of questions. |

### C. RAG Security & Vector Storage

| Approach | How It Works | Pros | Cons / Risks | When to Choose |
|---|---|---|---|---|
| **LocalShield (Single Index + Pushed-Down ACL Metadata Pre-Filter)** | One collection with indexed `tenant_id`, `classification`, `allowed_roles`, and `owner_id` fields filtered inside Qdrant / pgvector / Chroma. | Scales cleanly to thousands of users & private uploads; instant ACL updates; no index duplication. | Relies on vector DB filter indexing (mitigated by LocalShield's mandatory in-process ACL post-check). | **Organizations with dynamic roles, multi-tenancy, and user-uploaded private docs.** |
| **Separate Physical Vector Index per Role / Department** | Create `hr_index`, `eng_index`, `sales_index`, etc. | Strong physical isolation at the storage layer. | Combinatorial explosion for multi-role users and private user files; cross-department search becomes painful. | Strictly air-gapped security enclaves (e.g., classified compartments). |
| **Post-Retrieval Filtering** | Retrieve top-k globally, then discard unauthorized chunks in Python. | Works with bare-bones vector libraries that lack metadata filtering. | Severe security/UX flaw: if top-10 matches are all confidential, regular employees get 0 results even when authorized docs exist. | Avoid in multi-role systems. |

### D. Inference Hosting

| Approach | Pros | Cons |
|---|---|---|
| **Self-Hosted Open-Source (LocalShield Default: Ollama / vLLM / SGLang / llama.cpp)** | 100% air-gapped; zero per-token cloud cost; full data sovereignty; pinned weight SHA-256. | Requires internal GPU/CPU capacity and model operations. |
| **Cloud SaaS LLM APIs (OpenAI / Anthropic / Bedrock / Vertex) behind a Proxy** | Frontier reasoning quality without managing GPUs. | Data leaves the corporate perimeter (requires DPA/BAA, VPC peering, and egress approval). |

---

## 4. Quickstart (5-Minute Local Demo)

Test the entire security harness locally using the bundled SQLite company database, sample ACL documents, and automated red-team suite:

```bash
# 1. Clone and enter the repository
cd localshield

# 2. Create a Python 3.12+ virtual environment and install dependencies
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows (PowerShell): .\.venv\Scripts\Activate.ps1
pip install -e ".[dev,docs]"

# Optional (recommended for production PII NER & neural prompt-injection blocking):
# pip install -e ".[dev,docs,presidio,onnx]"
# python -m spacy download en_core_web_sm

# 3. Generate a local .env (with random dev JWT secret) and seed the demo company DB
shield init

# 4. Validate all config/*.yaml files (Pydantic v2 + cross-file security checks)
shield validate-config

# 5. Introspect ONLY allowed_tables from the demo database (zero schema changes)
shield db introspect

# 6. Run the automated red-team security suite & all unit/integration tests
shield redteam
pytest -v

# 7. (Optional) Start a local Ollama model, ingest sample docs, and run the gateway + Web UI
ollama pull llama3.1:8b qwen2.5-coder:7b llama3.2:3b nomic-embed-text
shield ingest examples/sample_docs
shield serve --port 8000
# Open http://localhost:8000/ in your browser for the air-gapped Web UI console

# 8. Mint a dev JWT and query the gateway (or paste the token into the Web UI)
TOKEN=$(shield dev-token --user eng_alice --roles engineer --department Engineering)
curl -s -X POST http://localhost:8000/api/v1/chat \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query": "How many days of PTO do full-time employees get?"}'
```

---

## 5. Complete Company Setup Guide (A–Z Production Rollout)

Follow this end-to-end checklist to deploy LocalShield safely in a corporate environment.

### Phase A — Prerequisites & Hardware Sizing

1. **Runtime hosts**: Linux servers with Docker Engine 24+ and Docker Compose v2 (or Kubernetes translating `docker/compose.yaml`).
2. **GPU/CPU sizing (guidelines)**:
   - *Small team (10–50 users)*: 1× 24 GB VRAM GPU (e.g., L4 / RTX 4090) running an 8B–14B quantized model via Ollama/llama.cpp + local embedding model.
   - *Mid/Large enterprise (50–1,000+ users)*: 1–2× 80 GB GPUs (A100/H100) running **vLLM** or **SGLang** with continuous batching for `chat_default` & `sql_specialist`, plus a dedicated CPU/small-GPU container for embeddings & reranker.
3. **Internal storage**: Dedicated volume for `internal-postgres` (immutable `audit_logs`, LangGraph checkpoints, optional `pgvector`) and `qdrant` (vector storage).
4. **Network topology**: Place inference engines, vector DB, and internal Postgres on an air-gapped network (`internal: true`) with **zero outbound internet egress**. Only the `gateway` sits behind your corporate TLS reverse proxy (Nginx / Envoy / Traefik / F5).

### Phase B — Model Acquisition & Weight Supply-Chain Verification

1. Download approved open-source weights (`.safetensors` or `.gguf` **only**) on a staging/quarantine machine.
2. Verify weights with LocalShield before transferring them into the air-gapped zone:
   ```bash
   shield validate-weights /staging/models/Qwen2.5-14B-Instruct
   ```
   - Rejects unsafe pickle formats (`.bin`, `.pkl`, `.pt`, `.pth`, `.ckpt`), bundled `.py` files, and `auto_map` (`trust_remote_code`).
   - Outputs SHA-256 digests you can pin as `model_sha256` inside `config/models.yaml`.
3. Configure `config/models.yaml`:
   - Set `air_gapped: true`.
   - Point `chat_default`, `sql_specialist`, `fast_grader`, `embedding`, and `reranker` to your internal engine URLs (`http://vllm:8000/v1`, `http://ollama:11434/v1`, `http://llamacpp:8080/v1`, etc.).
   - Accurately set `capabilities` (`native_tool_calling`, `structured_json_schema`, `supports_system_message`, `is_reasoning_model`) and `embedding_dimensions`.

### Phase C — Secrets & Environment Configuration (`.env`)

1. Copy `.env.example` to `.env` (or inject via HashiCorp Vault / Kubernetes Secrets / AWS Secrets Manager):
   ```bash
   cp .env.example .env
   chmod 600 .env
   ```
2. Set production values:
   ```dotenv
   APP_ENV=production
   LOCALSHIELD_INTERNAL_DB_URL=postgresql+psycopg2://localshield:<STRONG_PW>@internal-postgres:5432/localshield
   LOCALSHIELD_CHECKPOINT_BACKEND=postgres
   LOCALSHIELD_CHECKPOINT_POSTGRES_URL=postgresql://localshield:<STRONG_PW>@internal-postgres:5432/localshield
   INTERNAL_DB_PASSWORD=<STRONG_PW>
   LOCALSHIELD_PII_HASH_SALT=<64-CHAR-RANDOM-HEX>
   VECTOR_BACKEND=qdrant
   QDRANT_URL=http://qdrant:6333
   ```
3. **Never** write passwords, tokens, or connection URLs into `config/*.yaml`. LocalShield's config loader actively scans YAML files and refuses to boot if inline secrets are found.

### Phase D — Enterprise Authentication & RBAC (`auth.yaml` & `roles.yaml`)

1. **Remove `dev_local`** from `config/auth.yaml` (LocalShield refuses to start with `dev_local` when `APP_ENV=production`).
2. **Configure your Identity Provider** in `config/auth.yaml`:
   - **OIDC / JWT (Keycloak, Okta, Auth0, Microsoft Entra ID)**:
     ```yaml
     providers:
       - type: oidc_jwt
         name: corp_sso
         issuer: "https://sso.corp.internal/realms/company"
         jwks_url: "https://sso.corp.internal/realms/company/protocol/openid-connect/certs"
         audience: localshield
         algorithms: [RS256]
         user_id_claim: sub
         email_claim: email
         roles_claim: realm_access.roles      # Okta: groups | Entra ID: roles
         department_claim: department
         tenant_claim: tenant_id
         attribute_claims:
           cost_center: cost_center           # usable as :attr_cost_center in SQL row filters
     ```
   - **LDAP / Active Directory**: Enable `type: ldap_ad`, set `LDAP_BIND_DN` and `LDAP_BIND_PASSWORD` in env, and map AD group DNs/CNs to LocalShield roles in `group_role_map`.
   - **Service-to-service API keys**: Generate keys with `shield api-key generate` and paste only the `key_sha256` into `config/auth.yaml`.
3. **Define your role hierarchy** in `config/roles.yaml`:
   - Configure `classification_levels` (e.g., `[public, internal, confidential, restricted]`).
   - Map each role's `inherits`, `requests_per_minute`, `max_tokens_per_day`, `max_agent_steps`, `allowed_tools`, `allowed_databases`, `allowed_doc_classifications`, and `can_view_unmasked_pii`.
   - Principle of least privilege: keep `can_view_unmasked_pii: false` except for specifically authorized roles (e.g., `hr`, `admin`).

### Phase E — Non-Invasive Existing Database Onboarding (`databases.yaml`)

1. **Create a dedicated read-only account** on each existing company database (zero schema changes required). Example for PostgreSQL:
   ```sql
   CREATE ROLE localshield_ro LOGIN PASSWORD '<STRONG_PW>';
   GRANT CONNECT ON DATABASE erp TO localshield_ro;
   GRANT USAGE ON SCHEMA public TO localshield_ro;
   GRANT SELECT ON TABLE public.invoices, public.vendors TO localshield_ro;
   ```
2. Add the connection string to `.env` (e.g., `ERP_PG_URL=postgresql+psycopg2://localshield_ro:...@erp-db.internal:5432/erp`).
3. Register the database in `config/databases.yaml` with:
   - `read_only: true` (enforced by schema)
   - Explicit `allowed_tables` allowlist (default-deny everything else)
   - Business `table_metadata` (`description`, `columns`, `join_hints`, optional `sensitivity` & `require_hitl: true`)
   - Per-role `role_access` (`allowed_tables`, `blocked_columns`, `masked_columns`, `row_filter_policy`)
   - Optional `use_native_rls: true` for PostgreSQL databases that also enforce native RLS policies.
4. Cache the allowlisted schema metadata:
   ```bash
   shield db introspect
   ```

### Phase F — Company Guardrails, PII & HITL (`policies.yaml`)

1. **PII Protection**: Install the Presidio extra (`localshield[presidio]`) and a local spaCy model (`en_core_web_lg`) inside your Docker image for full NER (`PERSON`, `LOCATION`, etc.) alongside regex/checksum detectors. Add organization-specific patterns under `pii.custom_recognizers` (employee IDs, patient MRNs, project codenames, customer account numbers).
2. **Prompt Injection Guard**: Keep `injection.enabled: true` and `scan_retrieved_chunks: true`. Optionally point `classifier: onnx` to a locally stored Prompt-Guard / DeBERTa ONNX model for neural + heuristic scoring.
3. **Company Rules**: Configure `blocked_topics` (with optional `exempt_roles`), `input_regex_rules`, `output_regex_rules`, `mandatory_disclaimers`, and `grounding_policy.mode: strict`.
4. **Human-in-the-Loop (HITL)**: Define rules under `hitl.rules` for restricted tables, large result sets (`min_rows`), or side-effecting tools.
5. **Custom Logic**: Drop proprietary Python validators into `plugins/policies/` and list their module stems in `policies.yaml -> hooks.enabled`.

### Phase G — Document Knowledge Base Ingestion (`rag.yaml`)

1. Choose your vector backend in `config/rag.yaml` (`qdrant` recommended for production, or `pgvector` to consolidate onto `internal-postgres`).
2. Prepare a `manifest.yaml` alongside each document directory specifying `visibility` (`company` | `department`), `allowed_roles`, `classification`, and `tenant_id`.
3. Ingest documents idempotently:
   ```bash
   shield ingest /data/company_docs --prune
   ```
   - Re-running `shield ingest` skips unchanged files via `content_sha256` + `acl_sha256` and deletes ghost chunks automatically when documents shrink or are removed.
   - Authenticated employees can upload personal files via `POST /api/v1/documents/private` (automatically stamped `visibility: "private"` and `owner_id: user.user_id`).

### Phase H — Air-Gapped Deployment, TLS & Production Verification

1. **Validate production config before starting**:
   ```bash
   shield validate-config --config-dir config --app-env production
   ```
2. **Launch the air-gapped Docker Compose stack** with your chosen profiles:
   ```bash
   # Example 1: vLLM + Qdrant + self-hosted Langfuse
   docker compose -f docker/compose.yaml --profile vllm --profile qdrant --profile langfuse up -d

   # Example 2: Ollama + pgvector (consolidated internal Postgres)
   docker compose -f docker/compose.yaml --profile ollama --profile pgvector up -d

   # Example 3: llama.cpp (GGUF) + Qdrant
   docker compose -f docker/compose.yaml --profile llamacpp --profile qdrant up -d
   ```
3. **Terminate TLS at your corporate reverse proxy** (Nginx/Envoy/Traefik) forwarding HTTPS `:443` -> `gateway:8000`. Disable proxy buffering on `/api/v1/chat/stream` so SSE events stream cleanly (`proxy_buffering off;`).
4. **Run pre-go-live verification**:
   ```bash
   curl -fsS https://ai.corp.internal/api/v1/health
   shield test-model --alias chat_default
   shield test-model --alias sql_specialist
   shield redteam
   ```

### Phase I — Day-2 Operations & Compliance

- **Audit log governance**: `audit_logs` is protected by PostgreSQL triggers (`trg_audit_no_update`, `trg_audit_no_delete` in `docker/init-internal-db.sql`). Schedule encrypted pg_dump backups and stream read-only queries to your SIEM via `GET /api/v1/admin/audit` or a read-only audit replica.
- **Checkpoint TTL cleanup**: The gateway runs automatic background cleanup every 12 hours using `policies.audit.thread_ttl_days` (default `30` days).
- **Schema drift**: Run `shield db introspect` in CI/CD whenever upstream company DB schemas change.
- **Model upgrades**: Always run `shield validate-weights` before promoting new weights, and run `shield reindex` if the embedding model changes.

---

## 6. Customization — How to Make Changes

LocalShield separates **declarative changes** (zero Python edits) from **code extensions** (clean plugin and adapter interfaces).

### A. Declarative Changes (Edit `config/*.yaml` Only)

| What You Want to Change | File to Edit | Notes |
|---|---|---|
| Swap or add an LLM (Ollama, vLLM, SGLang, llama.cpp, LM Studio, LiteLLM) | `config/models.yaml` | Add entry under `models:` and point `routing.chat_default` / `sql_specialist` / `fast_grader` to it. Set `capabilities` accurately. |
| Attach another existing company database | `config/databases.yaml` + `.env` | Add new item under `databases:`, put URL in `.env`, grant `allowed_databases` in `config/roles.yaml`, run `shield db introspect`. |
| Add a new role or adjust quotas/classifications | `config/roles.yaml` | Add role under `roles:`, optionally `inherits: [employee]`, then reference it in `databases.yaml` / `tools.yaml` / document manifests. |
| Add custom PII patterns or company codenames | `config/policies.yaml` | Append to `pii.custom_recognizers` (`patterns` regex and/or `deny_list`). |
| Block a new topic, regex secret, or add a compliance disclaimer | `config/policies.yaml` | Edit `blocked_topics`, `input_regex_rules`, `output_regex_rules`, or `mandatory_disclaimers`. |
| Require manager/admin approval (HITL) on a table or tool | `config/policies.yaml` / `config/databases.yaml` | Set `require_hitl: true` in `table_metadata` or add a trigger under `policies.yaml -> hitl.rules`. |
| Switch vector store (Qdrant ↔ pgvector ↔ Chroma) or chunking strategy | `config/rag.yaml` | Change `vector_store.backend` or `chunking.chunking_strategy` (`recursive` \| `markdown_header` \| `semantic`), then run `shield reindex`. |
| Enable hot-reload of YAML changes without restarts | `.env` | Set `LOCALSHIELD_HOT_RELOAD=true`. Invalid edits are automatically rejected while keeping the last valid config active. |

Always verify edits before deploying:
```bash
shield validate-config --config-dir config
```

### B. Code-Level Extensions (Drop-In Plugins & Adapters)

#### 1. Add a Custom Python Policy Hook (`plugins/policies/`)
Create `plugins/policies/my_rule.py` implementing `BasePolicyHook` (override any of `check_input`, `check_query`, `check_tool_call`, `check_output`):

```python
from localshield.security.hooks import BasePolicyHook, HookContext
from localshield.types import PolicyViolation

class ExportControlHook(BasePolicyHook):
    name = "export_control_hook"

    async def check_query(self, ctx: HookContext) -> list[PolicyViolation]:
        if "defense_contracts" in ctx.tables and ctx.user.attributes.get("region") != "US":
            return [{
                "stage": "hook",
                "rule": self.name,
                "severity": "block",
                "message": "ITAR/export-controlled tables require US-region clearance.",
            }]
        return []
```
Enable it in `config/policies.yaml`:
```yaml
hooks:
  plugin_dir: plugins/policies
  enabled: [example_hook, my_rule]
  fail_closed: true
```

#### 2. Add a Custom Drop-In Tool (`plugins/tools/`)
Create `plugins/tools/jira_lookup.py` implementing `BaseTool` with strict Pydantic v2 input/output schemas and expose `TOOLS = [...]`:

```python
from pydantic import BaseModel, ConfigDict
from localshield.auth.base import UserContext
from localshield.tools.base import BaseTool

class TicketIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket_id: str

class TicketOut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket_id: str
    status: str

class TicketStatusTool(BaseTool):
    name = "ticket_status"
    description = "Look up the status of an internal Jira ticket."
    input_schema = TicketIn
    output_schema = TicketOut

    async def execute(self, args: BaseModel, user: UserContext) -> TicketOut:
        assert isinstance(args, TicketIn)
        return TicketOut(ticket_id=args.ticket_id, status="In Progress")

TOOLS = [TicketStatusTool()]
```
Register it in `config/tools.yaml` (`plugins: [{ module: jira_lookup, allowed_roles: [engineer], timeout_seconds: 15 }]`) and grant `"ticket_status"` in `config/roles.yaml -> roles.<role>.allowed_tools`.

#### 3. Attach an Internal MCP Server
Declare `mcp_servers` in `config/tools.yaml` (supports `stdio` and internal-host `sse` transports). Every exposed MCP tool must declare explicit `allowed_roles`, `timeout_seconds`, and strict `input_schema`.

#### 4. Extend Core Adapters or LangGraph Workflow
- **New Auth Provider**: Subclass `BaseAuthProvider` in `src/localshield/auth/`, add its Pydantic schema to `AuthProviderConfig` in `src/localshield/config/schemas.py`, and wire it in `build_providers()` (`src/localshield/auth/gateway.py`).
- **New Database / Vector Store Backend**: Subclass `BaseDatabaseAdapter` (`src/localshield/databases/base.py`) or `BaseVectorStoreAdapter` (`src/localshield/rag/vectorstore.py`).
- **Modify Graph Control Flow**: Edit node logic in `src/localshield/harness/nodes.py` and edges in `compile_harness()` (`src/localshield/harness/graph.py`), then verify all invariants with:
  ```bash
  ruff check src tests plugins
  mypy src/localshield
  pytest -v
  ```

---

## 7. Troubleshooting & Issue Resolution Runbook

| Symptom / Error Message | Root Cause | Resolution |
|---|---|---|
| `ConfigError: auth provider 'dev_local' is forbidden when APP_ENV=production` | `dev_local` is still listed in `config/auth.yaml` while `APP_ENV=production`. | Remove the `dev_local` block from `config/auth.yaml` and configure `oidc_jwt`, `ldap_ad`, or `api_key`. |
| `ConfigError: air_gapped=true but model '...' points to non-local host` | A model's `base_url` resolves to a public/external domain while `air_gapped: true`. | Point `base_url` to a loopback, private RFC-1918 IP, Docker service name, or `.internal`/`.local` host—or explicitly whitelist an internal FQDN in `models.yaml -> allowed_hosts`. |
| `ConfigError: plaintext secret in YAML — use '..._env'` | A secret key (`password`, `api_key`, `token`, `secret`) was placed directly in a YAML file. | Move the secret value to `.env` or your secrets manager and reference only the env var **name** via the `*_env` field. |
| `EmbeddingMismatchError: Embedding model mismatch ... Run shield reindex` | The configured `embedding` model or `embedding_dimensions` in `models.yaml` differs from the fingerprint stored in the vector collection. | Run `shield reindex <docs_dir> --yes` to wipe the old vectors and re-embed consistently with the new model. |
| `SQLValidationError: schema_unavailable: Column policy for '...' requires the schema catalog` | A role has `blocked_columns` or `masked_columns` configured, but the database schema cache has not been populated yet. | Run `shield db introspect` (and ensure `.localshield/schema_cache` is writable or mounted in Docker). |
| `SQLValidationError: table_not_allowed` / `blocked_column` / `doom_loop` | The LLM attempted to query a table/column not granted to the user's role or repeated a failing SQL query. | Check `databases.yaml -> allowed_tables` and `role_access` for that role. Enrich `table_metadata` (`columns` and `join_hints`) or route `sql_specialist` to a stronger coding model (e.g., `qwen2.5-coder`). |
| `WARNING: Presidio unavailable — using built-in regex PII engine` | Optional `presidio-analyzer` / spaCy model is not installed. Built-in regex handles emails, SSNs, credit cards, IBANs, IPs, phones, and custom recognizers, but `PERSON` NER is heuristic. | Install `pip install "localshield[presidio]"` and download a local spaCy model (`python -m spacy download en_core_web_lg`) into your container image, then set `pii.engine: presidio`. |
| `WARNING: reranker unavailable; using lexical fallback` | The local cross-encoder reranker endpoint (`RERANKER_BASE_URL`) is down or not deployed. | LocalShield automatically degrades to lexical reranking with a 2 s connect timeout. Deploy a local TEI / vLLM reranker container or set `rag.retrieval.reranker_enabled: false` if not needed. |
| `Strict grounding` refuses valid answers (`I cannot verify that all claims...`) | The model phrased facts using synonyms/paraphrases that scored below `grounding_policy.min_support` under `checker: lexical`. | Tune `policies.yaml -> grounding_policy`: lower `min_support` (e.g., `0.45`), switch `checker: llm` (uses `fast_grader`) or `both`, or set `mode: balanced` for warning-only mode. |
| `POST /api/v1/approvals/{thread_id}` returns `403 Forbidden` | The caller either does not hold one of the rule's `approver_roles` or is attempting self-approval (`allow_self_approval: false`). | Have a different user with an authorized approver role (e.g., `manager` or `admin`) submit the approval decision. |
| `409 Conflict` on `/api/v1/approvals/{thread_id}` | The pending approval has already been decided or exceeded `hitl.approval_ttl_hours`. | Ask the requester to re-submit the query to create a fresh approval request. |
| `Rate limit exceeded` or `Daily token budget has been reached` | The user hit their role's `requests_per_minute` or `max_tokens_per_day` in `config/roles.yaml`. | Wait for the window/UTC day rollover, or adjust quotas for that role in `config/roles.yaml`. |
| `shield validate-weights` fails on `.bin` / `.pt` / `auto_map` | The model directory contains unsafe pickle files or `trust_remote_code` Python files. | Obtain the `.safetensors` or `.gguf` conversion of the model and remove all `.bin`/`.pkl`/`.pt`/`.py` artifacts. |
| `sqlite3.OperationalError: database is locked` under concurrent load | SQLite internal DB or checkpointer is being used in a multi-worker deployment. | SQLite is for single-process local development only. Switch to PostgreSQL (`LOCALSHIELD_INTERNAL_DB_URL` + `LOCALSHIELD_CHECKPOINT_BACKEND=postgres`) for multi-worker/production deployments. |
| Docker inference container cannot download models | `internal_net` has `internal: true` (air-gapped by design), blocking outbound internet traffic. | Pre-pull/download models on a staging machine, run `shield validate-weights`, and bind-mount them read-only into `/models` or the `ollama_models` volume. |

---

## 8. API & CLI Reference

### HTTP Endpoints

| Method | Path | Required Auth / Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/health` | Public | Minimal liveness probe (`{"status": "ok"}` only; hides internal topology) |
| `GET` | `/api/v1/admin/health` | `admin` | Detailed readiness probe (version, air-gap flag, models, DB pings, vector backend) |
| `POST` | `/api/v1/chat` | Authenticated | Execute query through the LangGraph security harness |
| `POST` | `/api/v1/chat/stream` | Authenticated | Server-Sent Events (SSE) progress & final response stream |
| `POST` | `/api/v1/documents/private` | Authenticated | Upload private document (`visibility=private`, `owner_id=user.user_id`) |
| `POST` | `/api/v1/documents/company` | `admin` / `knowledge_admin` | Upload company/department document with ACL roles & classification |
| `GET` | `/api/v1/approvals` | Approver role / `admin` | List pending HITL approval requests |
| `POST` | `/api/v1/approvals/{thread_id}` | Approver role / `admin` | Approve or reject a paused HITL thread and resume execution |
| `GET` | `/api/v1/admin/audit` | `admin` | Query immutable append-only audit logs (`user_id`, `status`, pagination) |

### CLI Commands (`shield`)

| Command | Purpose |
|---|---|
| `shield init` | Create local `.env` with random secrets and seed the demo SQLite company DB |
| `shield validate-config [--app-env production]` | Strictly validate all `config/*.yaml` files and cross-file references |
| `shield validate-weights <path>` | Verify `.safetensors`/`.gguf` supply-chain integrity and compute SHA-256 hashes |
| `shield db introspect [--db <name>]` | Introspect `allowed_tables` only and cache local schema catalog |
| `shield ingest <path> [--prune] [--force]` | Idempotently ingest documents with ACL manifest and remove ghost chunks |
| `shield reindex <dir> --yes` | Reset vector collection (clearing embedding fingerprint lock) and re-ingest |
| `shield test-model [--alias chat_default]` | Smoke-test connectivity, digest lookup, and inference for a model alias |
| `shield redteam` | Run the automated security red-team test suite (`tests/security`) |
| `shield dev-token --user <id> --roles <csv>` | Mint a local dev JWT (disabled when `APP_ENV=production`) |
| `shield api-key generate` | Generate a service API key and its SHA-256 digest for `config/auth.yaml` |
| `shield serve [--host 0.0.0.0] [--port 8000]` | Start the FastAPI gateway via Uvicorn |

---

## 9. Repository Structure

```text
localshield/
├── config/                    # Declarative YAML policy-as-code (models, databases, auth, roles, policies, rag, tools)
├── docker/                    # Multi-stage non-root Dockerfile, air-gapped Compose profiles, internal Postgres init SQL
├── plugins/
│   ├── policies/              # Drop-in custom Python policy hooks (example_hook.py)
│   └── tools/                 # Drop-in custom Python tools (example_tool.py)
├── src/localshield/
│   ├── config/                # Pydantic v2 schemas, secret scanner, atomic hot-reload ConfigManager
│   ├── auth/                  # AuthGateway + OIDC/JWT, LDAP/AD, APIKey, DevLocal providers
│   ├── models/                # ModelFactory, capability-aware client, embeddings, weight validator
│   ├── databases/             # SQLAlchemy & MongoDB adapters, sqlglot AST rewriter, NoSQL guard, schema catalog
│   ├── security/              # Presidio/regex PII shield + ephemeral vault, injection guard, policy engine, rate limiter
│   ├── rag/                   # Qdrant, pgvector, Chroma, memory stores; hybrid BM25+RRF; reranker; ACL ingestion
│   ├── tools/                 # ToolRegistry, BaseTool, MCP adapter with strict Pydantic I/O
│   ├── harness/               # LangGraph StateGraph, nodes, db_subgraph, grounding, doom-loop, checkpointer, HITL manager
│   ├── audit/                 # Append-only audit repository + OTLP/Langfuse telemetry emitter
│   ├── api/                   # FastAPI app, AppContainer, SSE streaming, upload & approval routes
│   └── cli.py                 # Typer CLI (`shield`)
├── examples/
│   ├── sample_company_db/     # Demo SQLite + PostgreSQL seed scripts (HR, Engineering, Sales, Restricted tables)
│   └── sample_docs/           # Sample Engineering, HR, and Executive documents with ACL manifest.yaml
├── tests/
│   ├── unit/                  # Config validation, CLI workflow, sqlglot AST rewriting, PII vault, grounding, policy tests
│   ├── security/              # Automated red-team suite (RBAC, cross-tenant, HITL, SQLi, injection, PII exfil, audit)
│   └── integration/           # End-to-end LangGraph, HITL interrupt/resume, and FastAPI tests
├── .github/workflows/         # CI pipeline: pinned ruff & mypy, config validation, unit/integration/red-team tests, Docker check
├── .env.example
├── LICENSE                    # Apache-2.0
└── pyproject.toml
```
