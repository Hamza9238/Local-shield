"""Immutable audit logging and OTLP / Langfuse telemetry."""

from localshield.audit.repository import ApprovalRecord, AuditRecord, AuditRepository, hash_query
from localshield.audit.telemetry import TelemetryEmitter

__all__ = ["ApprovalRecord", "AuditRecord", "AuditRepository", "TelemetryEmitter", "hash_query"]
