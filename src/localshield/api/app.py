"""FastAPI HTTP gateway for LocalShield.

Endpoints:
- GET  /api/v1/health              : minimal public liveness probe (status only; no internal topology)
- GET  /api/v1/admin/health        : detailed readiness & dependency probe (admin only)
- POST /api/v1/chat                : synchronous chat through the LangGraph security harness
- POST /api/v1/chat/stream         : Server-Sent Events (SSE) streaming chat with structured error frames
- POST /api/v1/documents/private   : user private knowledge upload (stream-bounded, owner_id-scoped)
- POST /api/v1/documents/company   : admin/knowledge_admin company document upload (tenant-scoped)
- GET  /api/v1/approvals           : list HITL approvals (tenant-scoped, manager/admin)
- POST /api/v1/approvals/{thread_id}: approve or reject a paused HITL thread
- GET  /api/v1/admin/audit         : query append-only audit logs (tenant-scoped, admin only)
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse

from localshield import __version__
from localshield.api.container import AppContainer
from localshield.api.schemas import (
    ApprovalDecisionRequest,
    ApprovalView,
    ChatRequest,
    ChatResponse,
    DocumentUploadResponse,
    HealthResponse,
    PolicyUpdateResponse,
)
from localshield.api.ui import WEB_UI_HTML
from localshield.auth.base import AuthError, ForbiddenError, UserContext
from localshield.auth.dev import issue_dev_token
from localshield.config.loader import AppSettings
from localshield.config.schemas import DevLocalProviderConfig
from localshield.models.client import ModelBackendUnavailableError
from localshield.rag.loaders import LoaderError
from localshield.rag.types import DocACL
from localshield.security.policy_updater import (
    extract_policy_updates,
    extract_text_from_upload,
    merge_policies,
    write_policies_yaml,
)

log = logging.getLogger("localshield.api")

_UPLOAD_CHUNK_BYTES = 64 * 1024  # 64 KiB


async def _read_upload_bounded(file: UploadFile, max_mb: int) -> bytes:
    """Stream an upload in fixed chunks and abort immediately with HTTP 413 if it exceeds ``max_mb``."""
    max_bytes = max_mb * 1024 * 1024
    buf = bytearray()
    while True:
        chunk = await file.read(_UPLOAD_CHUNK_BYTES)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Upload exceeds maximum allowed size ({max_mb} MB).",
            )
        buf.extend(chunk)
    return bytes(buf)


def create_app(
    container: AppContainer | None = None,
    *,
    settings: AppSettings | None = None,
) -> FastAPI:
    """Create a configured FastAPI instance."""
    owned = container is None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        c = container or AppContainer(settings=settings)
        app.state.container = c
        if c.runtime is None:
            await c.start()
        try:
            yield
        finally:
            if owned:
                await c.close()

    app = FastAPI(
        title="LocalShield Enterprise LLM Security Harness",
        version=__version__,
        lifespan=lifespan,
    )
    if container is not None:
        app.state.container = container

    cfg_settings = settings or (container.settings if container else AppSettings())
    if cfg_settings.localshield_cors_origins:
        origins = [o.strip() for o in cfg_settings.localshield_cors_origins.split(",") if o.strip()]
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type", "X-API-Key"],
        )

    def get_container(request: Request) -> AppContainer:
        return request.app.state.container

    async def get_current_user(
        request: Request,
        c: AppContainer = Depends(get_container),
    ) -> UserContext:
        try:
            return await c.auth.authenticate(request.headers)
        except AuthError as e:
            raise HTTPException(status_code=401, detail=str(e)) from e

    # ---- Air-Gapped Built-In Web UI ----------------------------------------
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    @app.get("/ui", response_class=HTMLResponse, include_in_schema=False)
    async def web_ui() -> HTMLResponse:
        """Serve the self-contained air-gapped LocalShield console (zero external CDN requests)."""
        return HTMLResponse(content=WEB_UI_HTML)

    # ---- Health ------------------------------------------------------------
    @app.get("/api/v1/health")
    async def public_health() -> dict[str, str]:
        """Minimal public liveness probe (reveals no model/DB/backend internals)."""
        return {"status": "ok"}

    @app.get("/api/v1/admin/health", response_model=HealthResponse)
    async def admin_health(
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> HealthResponse:
        eff = c.cfg.roles.resolve(list(user.roles))
        if "admin" not in eff.roles:
            raise HTTPException(status_code=403, detail="Admin role required for detailed health diagnostics.")
        db_status: dict[str, bool] = {}
        for db in c.cfg.databases.databases:
            try:
                db_status[db.name] = await c.databases.get(db.name).ping()
            except Exception:  # noqa: BLE001
                db_status[db.name] = False
        return HealthResponse(
            status="ok",
            version=__version__,
            air_gapped=c.cfg.models.air_gapped,
            models=sorted(c.cfg.models.models),
            databases=db_status,
            vector_backend=c.cfg.rag.vector_store.backend,
        )

    # ---- Chat --------------------------------------------------------------
    @app.post("/api/v1/chat", response_model=ChatResponse)
    async def chat(
        body: ChatRequest,
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> ChatResponse:
        assert c.runtime is not None
        try:
            res = await c.runtime.chat(body.query, user, session_id=body.session_id)
        except ModelBackendUnavailableError as e:
            raise HTTPException(status_code=503, detail=str(e)) from e
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        except PermissionError as e:
            raise HTTPException(status_code=403, detail=str(e)) from e
        return ChatResponse(**res.__dict__)

    @app.post("/api/v1/chat/stream")
    async def chat_stream(
        body: ChatRequest,
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> StreamingResponse:
        assert c.runtime is not None

        async def event_gen() -> AsyncIterator[str]:
            try:
                async for evt in c.runtime.astream_chat(body.query, user, session_id=body.session_id):  # type: ignore[union-attr]
                    yield f"event: {evt['event']}\ndata: {json.dumps(evt['data'], default=str)}\n\n"
            except ModelBackendUnavailableError as e:
                yield f"event: error\ndata: {json.dumps({'error': str(e), 'status': 503})}\n\n"
            except (ValueError, PermissionError) as e:
                yield f"event: error\ndata: {json.dumps({'error': str(e)})}\n\n"
            except Exception:  # noqa: BLE001
                log.exception("unhandled error in chat_stream")
                yield f"event: error\ndata: {json.dumps({'error': 'Internal error while streaming response.'})}\n\n"

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    # ---- Document ingestion ------------------------------------------------
    @app.post("/api/v1/documents/private", response_model=DocumentUploadResponse)
    async def upload_private_document(
        file: UploadFile = File(...),
        classification: str = Form("internal"),
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> DocumentUploadResponse:
        if not c.cfg.rag.ingestion.private_uploads_enabled:
            raise HTTPException(status_code=403, detail="Private uploads are disabled by policy.")
        eff = c.cfg.roles.resolve(list(user.roles))
        if classification not in eff.allowed_doc_classifications:
            raise HTTPException(
                status_code=403,
                detail=f"Classification '{classification}' exceeds your permitted levels.",
            )
        data = await _read_upload_bounded(file, c.cfg.rag.ingestion.max_upload_mb)
        acl = DocACL(
            tenant_id=user.tenant_id,
            visibility="private",
            allowed_roles=[],
            owner_id=user.user_id,
            classification=classification,
            source_name=file.filename or "private_upload.txt",
        )
        try:
            rep = await c.ingestion.ingest_bytes(data, file.filename or "upload.txt", acl)
        except (LoaderError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        return DocumentUploadResponse(
            doc_id=rep.doc_id,
            status=rep.status,
            chunks_written=rep.chunks_written,
            ghost_chunks_deleted=rep.ghost_chunks_deleted,
            visibility="private",
            classification=classification,
        )

    @app.post("/api/v1/documents/company", response_model=DocumentUploadResponse)
    async def upload_company_document(
        file: UploadFile = File(...),
        allowed_roles: str = Form(...),
        classification: str = Form("internal"),
        visibility: str = Form("company"),
        tenant_id: str | None = Form(None),
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> DocumentUploadResponse:
        eff = c.cfg.roles.resolve(list(user.roles))
        if not (set(eff.roles) & set(c.cfg.rag.ingestion.admin_roles)):
            raise HTTPException(status_code=403, detail="Only admin/knowledge_admin may upload company documents.")
        if tenant_id is not None and tenant_id != user.tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant document upload is forbidden.")
        if visibility not in ("company", "department"):
            raise HTTPException(status_code=400, detail="visibility must be 'company' or 'department'")
        vis: Any = visibility
        roles_list = [r.strip() for r in allowed_roles.split(",") if r.strip()]
        data = await _read_upload_bounded(file, c.cfg.rag.ingestion.max_upload_mb)
        try:
            acl = DocACL(
                tenant_id=user.tenant_id,
                visibility=vis,
                allowed_roles=roles_list,
                owner_id=None,
                classification=classification,
                source_name=file.filename or "company_upload.txt",
            )
            rep = await c.ingestion.ingest_bytes(data, file.filename or "upload.txt", acl)
        except (LoaderError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        return DocumentUploadResponse(
            doc_id=rep.doc_id,
            status=rep.status,
            chunks_written=rep.chunks_written,
            ghost_chunks_deleted=rep.ghost_chunks_deleted,
            visibility=visibility,
            classification=classification,
        )

    # ---- HITL Approvals ----------------------------------------------------
    @app.get("/api/v1/approvals", response_model=list[ApprovalView])
    async def list_approvals(
        status: str | None = Query("pending"),
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> list[ApprovalView]:
        eff = c.cfg.roles.resolve(list(user.roles))
        recs = await c.audit.list_approvals(status=status, tenant_id=user.tenant_id)
        return [
            ApprovalView(
                thread_id=r.thread_id,
                request_id=r.request_id,
                requester_user_id=r.requester_user_id,
                approver_roles=r.approver_roles,
                reason=r.reason,
                action_summary={k: v for k, v in r.action_summary.items() if not k.startswith("_")},
                status=r.status,
                decided_by=r.decided_by,
                decision_note=r.decision_note,
                created_at=r.created_at,
                decided_at=r.decided_at,
                expires_at=r.expires_at,
            )
            for r in recs
            if r.tenant_id == user.tenant_id and ((set(eff.roles) & set(r.approver_roles)) or "admin" in eff.roles)
        ]

    @app.post("/api/v1/approvals/{thread_id}", response_model=ChatResponse)
    async def decide_approval(
        thread_id: str,
        body: ApprovalDecisionRequest,
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> ChatResponse:
        assert c.runtime is not None
        try:
            res = await c.runtime.resume_approval(thread_id, user, approved=body.approved, note=body.note)
        except LookupError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e
        except ForbiddenError as e:
            raise HTTPException(status_code=403, detail=str(e)) from e
        except ValueError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
        return ChatResponse(**res.__dict__)

    # ---- Dev-only Demo User Picker (strictly disabled in production) -------
    _DEMO_USERS: list[dict[str, Any]] = [
        {"user_id": "eng_alice", "label": "Alice (Engineer · Engineering)", "roles": ["engineer"], "department": "Engineering"},
        {"user_id": "hr_carol", "label": "Carol (HR · Human Resources)", "roles": ["hr"], "department": "HR"},
        {"user_id": "admin_zoe", "label": "Zoe (Admin · Executive)", "roles": ["admin"], "department": "Executive"},
    ]

    def _dev_provider(c: AppContainer) -> DevLocalProviderConfig | None:
        if c.settings.is_production:
            return None
        return next((p for p in c.cfg.auth.providers if isinstance(p, DevLocalProviderConfig)), None)

    @app.get("/api/v1/dev/demo-users", include_in_schema=False)
    async def list_demo_users(c: AppContainer = Depends(get_container)) -> dict[str, Any]:
        if _dev_provider(c) is None:
            return {"enabled": False, "demo_mode": False, "users": []}
        return {"enabled": True, "demo_mode": c.demo_mode, "users": _DEMO_USERS}

    @app.post("/api/v1/dev/demo-token", include_in_schema=False)
    async def mint_demo_user_token(
        payload: dict[str, str],
        c: AppContainer = Depends(get_container),
    ) -> dict[str, str]:
        dev_cfg = _dev_provider(c)
        if dev_cfg is None:
            raise HTTPException(status_code=403, detail="Demo user tokens are disabled in production.")
        uid = payload.get("user_id", "")
        profile = next((u for u in _DEMO_USERS if u["user_id"] == uid), None)
        if profile is None:
            raise HTTPException(status_code=404, detail=f"Unknown demo user '{uid}'.")
        secret = os.environ.get(dev_cfg.secret_env, "")
        if len(secret) < 16:
            raise HTTPException(status_code=500, detail=f"{dev_cfg.secret_env} is not configured.")
        tok = issue_dev_token(
            dev_cfg,
            secret,
            user_id=profile["user_id"],
            roles=profile["roles"],
            department=profile["department"],
            tenant_id="default",
            ttl_seconds=14400,
        )
        return {"token": tok, "user_id": profile["user_id"], "label": profile["label"]}

    # ---- Admin Policy Document Auto-Updater --------------------------------
    @app.post("/api/v1/admin/policies/from-document", response_model=PolicyUpdateResponse)
    async def update_policies_from_document(
        file: UploadFile | None = File(None),
        policy_text: str | None = Form(None),
        apply: bool = Form(False),
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> PolicyUpdateResponse:
        eff = c.cfg.roles.resolve(list(user.roles))
        if "admin" not in eff.roles:
            raise HTTPException(status_code=403, detail="Admin role required to update company policies.")

        text_content = ""
        if file is not None and file.filename:
            data = await _read_upload_bounded(file, c.cfg.rag.ingestion.max_upload_mb)
            try:
                text_content = extract_text_from_upload(data, file.filename)
            except (LoaderError, ValueError) as e:
                raise HTTPException(status_code=400, detail=str(e)) from e
        elif policy_text and policy_text.strip():
            text_content = policy_text.strip()
        else:
            raise HTTPException(status_code=400, detail="Provide either a policy document file or policy_text.")

        try:
            llm = c.models.chat("chat_default")
        except Exception:  # noqa: BLE001
            llm = None

        try:
            proposal, extractor = await extract_policy_updates(text_content, c.cfg.policies, llm=llm)
            merged, changes = merge_policies(c.cfg.policies, proposal)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=f"Invalid policy update: {e}") from e

        backup_path: str | None = None
        if apply and changes:
            if c.cfg_manager:
                cfg_dir = c.cfg_manager.config_dir
            else:
                cfg_dir = Path(c.settings.localshield_config_dir)
                if not cfg_dir.is_absolute():
                    cfg_dir = c.base_dir / cfg_dir
            policies_path = cfg_dir / "policies.yaml"
            if policies_path.parent.is_dir():
                backup_path = str(write_policies_yaml(policies_path, merged))
            c.reload_policies(merged)

        return PolicyUpdateResponse(
            applied=bool(apply and changes),
            extractor=extractor,
            summary=proposal.summary,
            changes=changes,
            proposal=proposal.model_dump(mode="json"),
            backup_path=backup_path,
        )

    # ---- Admin Overview, Usage Monitor & Database Connector ----------------
    @app.get("/api/v1/admin/overview")
    async def admin_overview(
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> dict[str, Any]:
        eff = c.cfg.roles.resolve(list(user.roles))
        if "admin" not in eff.roles:
            raise HTTPException(status_code=403, detail="Admin role required for usage monitor & system overview.")
        logs = await c.audit.list_logs(tenant_id=user.tenant_id, limit=250)
        pending = await c.audit.list_approvals(status="pending", tenant_id=user.tenant_id)
        try:
            docs = await c.vector_store.list_docs(user.tenant_id)
            docs_count = len(docs)
        except Exception:  # noqa: BLE001
            docs_count = 0

        total_reqs = len(logs)
        ok_reqs = sum(1 for r in logs if r.get("status") == "ok")
        blocked_reqs = sum(1 for r in logs if r.get("status") == "blocked")
        pending_reqs = sum(1 for r in logs if r.get("status") == "awaiting_approval")
        total_tokens = sum(int(r.get("tokens_used") or 0) for r in logs)
        avg_latency = int(sum(int(r.get("latency_ms") or 0) for r in logs) / total_reqs) if total_reqs else 0
        routes: dict[str, int] = {}
        for r in logs:
            rt = str(r.get("route") or "direct")
            routes[rt] = routes.get(rt, 0) + 1

        db_cards: list[dict[str, Any]] = []
        for db in c.cfg.databases.databases:
            try:
                healthy = await c.databases.get(db.name).ping()
            except Exception:  # noqa: BLE001
                healthy = False
            cached = c.catalog.load(db.name)
            db_cards.append(
                {
                    "name": db.name,
                    "description": db.description,
                    "dialect": db.dialect,
                    "read_only": db.read_only,
                    "connection_url_env": db.connection_url_env,
                    "allowed_tables": list(db.allowed_tables),
                    "healthy": healthy,
                    "introspected_tables": len(cached.tables) if cached else 0,
                }
            )

        return {
            "version": __version__,
            "air_gapped": c.cfg.models.air_gapped,
            "demo_mode": c.demo_mode,
            "vector_backend": c.cfg.rag.vector_store.backend,
            "models": sorted(c.cfg.models.models),
            "indexed_docs_count": docs_count,
            "pending_approvals_count": len(pending),
            "policy_rules_count": (
                len(c.cfg.policies.blocked_topics)
                + len(c.cfg.policies.input_regex_rules)
                + len(c.cfg.policies.output_regex_rules)
                + len(c.cfg.policies.mandatory_disclaimers)
            ),
            "usage": {
                "total_requests": total_reqs,
                "ok_requests": ok_reqs,
                "blocked_requests": blocked_reqs,
                "awaiting_approval": pending_reqs,
                "total_tokens": total_tokens,
                "avg_latency_ms": avg_latency,
                "routes": routes,
            },
            "recent": [
                {
                    "ts": r.get("ts"),
                    "user_id": r.get("user_id"),
                    "route": r.get("route"),
                    "status": r.get("status"),
                    "tokens_used": int(r.get("tokens_used") or 0),
                    "latency_ms": int(r.get("latency_ms") or 0),
                }
                for r in logs[:25]
            ],
            "databases": db_cards,
        }

    @app.get("/api/v1/admin/databases")
    async def list_admin_databases(
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> dict[str, Any]:
        eff = c.cfg.roles.resolve(list(user.roles))
        if "admin" not in eff.roles:
            raise HTTPException(status_code=403, detail="Admin role required to inspect database connections.")
        items: list[dict[str, Any]] = []
        for db in c.cfg.databases.databases:
            try:
                healthy = await c.databases.get(db.name).ping()
            except Exception:  # noqa: BLE001
                healthy = False
            cached = c.catalog.load(db.name)
            items.append(
                {
                    "name": db.name,
                    "description": db.description,
                    "dialect": db.dialect,
                    "read_only": db.read_only,
                    "connection_url_env": db.connection_url_env,
                    "allowed_tables": list(db.allowed_tables),
                    "healthy": healthy,
                    "schema": (
                        {
                            t: [{"name": col.name, "type": col.type} for col in tbl.columns]
                            for t, tbl in cached.tables.items()
                        }
                        if cached
                        else {}
                    ),
                }
            )
        return {"databases": items}

    @app.post("/api/v1/admin/databases/{db_name}/introspect")
    async def introspect_admin_database(
        db_name: str,
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> dict[str, Any]:
        eff = c.cfg.roles.resolve(list(user.roles))
        if "admin" not in eff.roles:
            raise HTTPException(status_code=403, detail="Admin role required to introspect databases.")
        if c.cfg.databases.get(db_name) is None:
            raise HTTPException(status_code=404, detail=f"Database '{db_name}' is not configured.")
        try:
            cols = await c.databases.get(db_name).introspect()
            cat = c.catalog.save(db_name, cols)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=f"Introspection failed: {e}") from e
        return {
            "database": db_name,
            "tables": len(cat.tables),
            "schema": {
                t: [{"name": col.name, "type": col.type} for col in tbl.columns]
                for t, tbl in cat.tables.items()
            },
        }

    @app.post("/api/v1/admin/databases/generate-snippet")
    async def generate_database_snippet(
        payload: dict[str, Any],
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> dict[str, str]:
        eff = c.cfg.roles.resolve(list(user.roles))
        if "admin" not in eff.roles:
            raise HTTPException(status_code=403, detail="Admin role required to generate database configs.")
        name = str(payload.get("name", "")).strip().lower()
        dialect = str(payload.get("dialect", "postgresql")).strip().lower()
        env_var = str(payload.get("connection_url_env", "")).strip().upper() or f"{name.upper()}_DB_URL"
        desc = str(payload.get("description", "")).strip() or f"Read-only {dialect} database"
        tables = [t.strip() for t in str(payload.get("allowed_tables", "")).split(",") if t.strip()]
        role = str(payload.get("role", "engineer")).strip() or "engineer"
        if not name or not tables:
            raise HTTPException(status_code=400, detail="Provide 'name' (snake_case) and at least one table in 'allowed_tables'.")
        if not env_var.isidentifier():
            raise HTTPException(status_code=400, detail="connection_url_env must be a valid uppercase env var name.")
        yaml_snippet = (
            f"  - name: {name}\n"
            f"    description: \"{desc}\"\n"
            f"    dialect: {dialect}\n"
            f"    connection_url_env: {env_var}\n"
            f"    read_only: true\n"
            f"    allowed_tables: [{', '.join(tables)}]\n"
            f"    role_access:\n"
            f"      {role}:\n"
            f"        allowed_tables: [{', '.join(tables)}]\n"
        )
        sample_urls = {
            "postgresql": f"postgresql+psycopg2://readonly_user:<PASSWORD>@db.internal:5432/{name}",
            "mysql": f"mysql+pymysql://readonly_user:<PASSWORD>@db.internal:3306/{name}",
            "sqlite": f"sqlite:///path/to/{name}.db",
            "mssql": f"mssql+pyodbc://readonly_user:<PASSWORD>@db.internal:1433/{name}?driver=ODBC+Driver+18+for+SQL+Server",
            "mongodb": f"mongodb://readonly_user:<PASSWORD>@mongo.internal:27017/{name}",
            "duckdb": f"duckdb:///path/to/{name}.duckdb",
        }
        env_line = f"{env_var}={sample_urls.get(dialect, f'{dialect}://readonly_user:<PASSWORD>@host/{name}')}"
        return {"yaml_snippet": yaml_snippet, "env_line": env_line}

    # ---- Admin Audit Log ---------------------------------------------------
    @app.get("/api/v1/admin/audit")
    async def list_audit_logs(
        user_id: str | None = Query(None),
        status: str | None = Query(None),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        user: UserContext = Depends(get_current_user),
        c: AppContainer = Depends(get_container),
    ) -> dict[str, Any]:
        eff = c.cfg.roles.resolve(list(user.roles))
        if "admin" not in eff.roles:
            raise HTTPException(status_code=403, detail="Admin role required to read audit logs.")
        items = await c.audit.list_logs(
            tenant_id=user.tenant_id, user_id=user_id, status=status, limit=limit, offset=offset
        )
        return {"count": len(items), "items": items}

    return app


def get_asgi_app() -> FastAPI:
    """Factory entry point for ``uvicorn localshield.api.app:get_asgi_app --factory``."""
    return create_app()
