"""Human-in-the-Loop (HITL) approval coordinator backed by AuditRepository + LangGraph interrupt()."""

from __future__ import annotations

import datetime as dt
from typing import Any

from localshield.audit.repository import ApprovalRecord, AuditRepository
from localshield.auth.base import ForbiddenError, UserContext
from localshield.config.schemas import AppConfig
from localshield.security.policy_engine import HITLRequirement


class HITLManager:
    """Persists pending interrupts and validates approver authorization before resuming."""

    def __init__(self, cfg: AppConfig, audit: AuditRepository) -> None:
        self.cfg = cfg
        self.audit = audit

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
        summary = {**action_summary, "_requester_context": requester.model_dump()}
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
    ) -> ApprovalRecord:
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

        status = "approved" if approved else "rejected"
        changed = await self.audit.decide_approval(thread_id, status, approver.user_id, note)
        if not changed:
            raise ValueError(f"approval for thread '{thread_id}' is no longer pending")
        rec.status = status
        rec.decided_by = approver.user_id
        rec.decision_note = note
        return rec
