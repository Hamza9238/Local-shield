"""Human-in-the-Loop (HITL) approval coordinator backed by AuditRepository + LangGraph interrupt().

Security properties:
- Stored requester context is HMAC-SHA256 signed (never trusted unsigned).
- Resume FAILS CLOSED if the requester context or signature is missing or invalid
  (never falls back to the approver's identity).
- Requester's roles are re-validated against the active ``roles.yaml`` at resume time.
- Cross-tenant approvals are rejected with :class:`ForbiddenError`.
- Decisions use atomic compare-and-swap (a pending request can be decided at most once).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import secrets
from typing import Any

from localshield.audit.repository import ApprovalRecord, AuditRepository
from localshield.auth.base import ForbiddenError, UserContext
from localshield.config.schemas import AppConfig
from localshield.security.policy_engine import HITLRequirement

log = logging.getLogger("localshield.hitl")

_PLACEHOLDER_MARKERS = ("replace-with", "change_me", "changeme", "example-secret")


def is_weak_or_placeholder_secret(value: str | None) -> bool:
    """Return True if a secret is missing, shorter than 32 chars, or still a template placeholder."""
    if not value or len(value.strip()) < 32:
        return True
    low = value.strip().lower()
    return any(m in low for m in _PLACEHOLDER_MARKERS)


class HITLManager:
    """Persists pending interrupts and validates approver authorization before resuming."""

    def __init__(self, cfg: AppConfig, audit: AuditRepository, signing_key: bytes | None = None) -> None:
        self.cfg = cfg
        self.audit = audit
        if signing_key is not None:
            self._key = signing_key
        else:
            env_key = os.environ.get("LOCALSHIELD_HITL_HMAC_SECRET", "").strip()
            app_env = os.environ.get("APP_ENV", "development").lower()
            if app_env in {"production", "prod"} and is_weak_or_placeholder_secret(env_key):
                raise RuntimeError(
                    "LOCALSHIELD_HITL_HMAC_SECRET must be set to a random secret (>=32 chars, not a placeholder) "
                    "when APP_ENV=production."
                )
            if env_key and not is_weak_or_placeholder_secret(env_key):
                self._key = env_key.encode("utf-8")
            else:
                if env_key:
                    log.warning(
                        "LOCALSHIELD_HITL_HMAC_SECRET looks like a placeholder or is <32 chars; "
                        "generating an ephemeral key for this process (pending approvals will not survive restart)."
                    )
                else:
                    log.warning(
                        "LOCALSHIELD_HITL_HMAC_SECRET is not set; using an ephemeral per-process signing key "
                        "(pending approvals will not survive restarts or multi-worker setups). Run `shield init`."
                    )
                self._key = secrets.token_bytes(32)

    def _sign_context(self, thread_id: str, request_id: str, ctx_dict: dict[str, Any]) -> str:
        payload = json.dumps(
            {"thread_id": thread_id, "request_id": request_id, "ctx": ctx_dict},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._key, payload, hashlib.sha256).hexdigest()

    def verify_requester_context(self, rec: ApprovalRecord) -> UserContext:
        """Verify HMAC-signed requester identity and re-check live role validity. Fails closed."""
        raw_ctx = rec.action_summary.get("_requester_context")
        sig = rec.action_summary.get("_requester_sig")
        if not isinstance(raw_ctx, dict) or not isinstance(sig, str):
            raise ForbiddenError("missing or unsigned requester context in approval record (failing closed)")
        expected = self._sign_context(rec.thread_id, rec.request_id, raw_ctx)
        if not hmac.compare_digest(sig, expected):
            raise ForbiddenError("requester context signature verification failed (possible tampering)")
        ctx = UserContext.model_validate(raw_ctx)
        if ctx.user_id != rec.requester_user_id or ctx.tenant_id != rec.tenant_id:
            raise ForbiddenError("requester context does not match approval record owner/tenant")
        # Live re-check of requester's roles against current roles.yaml
        valid_roles = tuple(r for r in ctx.roles if r in self.cfg.roles.roles)
        if not valid_roles:
            raise ForbiddenError("requester no longer holds any valid configured role")
        eff = self.cfg.roles.resolve(list(valid_roles))
        # Re-check database/tool access if present in action_summary
        db_name = rec.action_summary.get("database")
        if isinstance(db_name, str) and not eff.database_allowed(db_name):
            raise ForbiddenError(f"requester is no longer authorised for database '{db_name}'")
        tool_name = rec.action_summary.get("tool")
        if isinstance(tool_name, str) and not eff.tool_allowed(tool_name):
            raise ForbiddenError(f"requester is no longer authorised for tool '{tool_name}'")
        return ctx.model_copy(update={"roles": valid_roles, "clearance_level": eff.clearance_level})

    async def record_pending(
        self,
        *,
        thread_id: str,
        request_id: str,
        requester: UserContext,
        requirements: list[HITLRequirement],
        action_summary: dict[str, Any],
    ) -> ApprovalRecord:
        approver_roles = sorted({r for req in requirements for r in req.approver_roles})
        allow_self = all(req.allow_self_approval for req in requirements)
        reason = "; ".join(dict.fromkeys(req.reason for req in requirements))
        exp = dt.datetime.now(dt.UTC) + dt.timedelta(hours=self.cfg.policies.hitl.approval_ttl_hours)
        ctx_dict = requester.model_dump()
        sig = self._sign_context(thread_id, request_id, ctx_dict)
        summary = {**action_summary, "_requester_context": ctx_dict, "_requester_sig": sig}
        rec = ApprovalRecord(
            thread_id=thread_id,
            request_id=request_id,
            tenant_id=requester.tenant_id,
            requester_user_id=requester.user_id,
            approver_roles=approver_roles,
            allow_self_approval=allow_self,
            reason=reason,
            action_summary=summary,
            status="pending",
            expires_at=exp.isoformat(),
        )
        await self.audit.save_approval(rec)
        return rec

    async def authorize_decision(
        self,
        thread_id: str,
        approver: UserContext,
        *,
        approved: bool,
        note: str | None = None,
    ) -> tuple[ApprovalRecord, UserContext]:
        rec = await self.audit.get_approval(thread_id)
        if rec is None:
            raise LookupError(f"no pending approval found for thread '{thread_id}'")
        if approver.tenant_id != rec.tenant_id:
            raise ForbiddenError("cross-tenant approval is forbidden")
        if rec.status != "pending":
            raise ValueError(f"approval for thread '{thread_id}' is already '{rec.status}'")
        if rec.expires_at and dt.datetime.fromisoformat(rec.expires_at) < dt.datetime.now(dt.UTC):
            await self.audit.decide_approval(thread_id, "expired", "system", "approval expired")
            raise ValueError(f"approval for thread '{thread_id}' has expired")

        eff = self.cfg.roles.resolve(list(approver.roles))
        if not (set(eff.roles) & set(rec.approver_roles)):
            raise ForbiddenError(
                f"approver must hold one of {rec.approver_roles} (caller roles: {eff.roles})"
            )
        if not rec.allow_self_approval and approver.user_id == rec.requester_user_id:
            raise ForbiddenError("self-approval is not allowed for this action")

        # Fail-closed verification BEFORE recording decision
        requester_ctx = self.verify_requester_context(rec)

        status = "approved" if approved else "rejected"
        changed = await self.audit.decide_approval(thread_id, status, approver.user_id, note)
        if not changed:
            raise ValueError(f"approval for thread '{thread_id}' is no longer pending")
        rec.status = status
        rec.decided_by = approver.user_id
        rec.decision_note = note
        return rec, requester_ctx
