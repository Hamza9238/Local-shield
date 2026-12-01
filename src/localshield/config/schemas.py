"""Pydantic v2 schemas for every ``config/*.yaml`` file.

All models forbid unknown keys (typos fail loudly at startup) and are validated
once at boot (and again on hot-reload). Secrets are NEVER stored in YAML: fields
ending in ``_env`` name an environment variable that is resolved at runtime.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Annotated, Any, Literal

import sqlglot
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlglot import exp

# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #


class StrictModel(BaseModel):
    """Base model: unknown keys are errors."""

    model_config = ConfigDict(extra="forbid")


#: Placeholders that row-filter predicates may reference. They are always bound
#: from the *verified* ``UserContext`` — never from LLM output.
ALLOWED_PLACEHOLDERS = frozenset(
    {"user_id", "user_email", "user_department", "user_tenant", "user_clearance"}
)
ATTR_PLACEHOLDER_PREFIX = "attr_"

_LOCAL_SUFFIXES = (".local", ".internal", ".lan", ".svc", ".cluster.local", ".localdomain")


def is_local_host(host: str, allowed_hosts: list[str] | None = None) -> bool:
    """True if ``host`` is loopback / private / a bare docker-service name / allowlisted."""
    host = host.strip().lower().strip("[]")
    if allowed_hosts and host in {h.lower() for h in allowed_hosts}:
        return True
    if host in {"localhost", "host.docker.internal"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        pass
    if "." not in host:  # e.g. "ollama", "vllm" (docker-compose service names)
        return True
    return host.endswith(_LOCAL_SUFFIXES)


def placeholder_allowed(name: str) -> bool:
    return name in ALLOWED_PLACEHOLDERS or (
        name.startswith(ATTR_PLACEHOLDER_PREFIX) and re.fullmatch(r"attr_[a-z][a-z0-9_]*", name) is not None
    )


# --------------------------------------------------------------------------- #
# models.yaml
# --------------------------------------------------------------------------- #

Engine = Literal["ollama", "vllm", "sglang", "llamacpp", "litellm", "openai_compatible"]
ModelKind = Literal["chat", "embedding", "reranker"]
RoutingAlias = Literal["chat_default", "sql_specialist", "fast_grader", "embedding", "reranker"]


class ModelCapabilities(StrictModel):
    """Explicit capability metadata. The harness adapts behaviour to these flags."""

    native_tool_calling: bool = False
    structured_json_schema: bool = False
    #: If False the system prompt is folded into the first user message.
    supports_system_message: bool = True
    #: If True ``<think>...</think>`` blocks are stripped and audited separately.
    is_reasoning_model: bool = False


class ModelEntry(StrictModel):
    kind: ModelKind = "chat"
    engine: Engine
    model_id: str = Field(min_length=1)
    #: Locked to config. There is deliberately NO runtime override anywhere in the code base.
    base_url: str
    api_key_env: str | None = None
    context_window: int = Field(default=8192, gt=0)
    max_output_tokens: int = Field(default=1024, gt=0)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    timeout_seconds: int = Field(default=60, gt=0)
    capabilities: ModelCapabilities = Field(default_factory=ModelCapabilities)
    #: Embedding models only.
    embedding_dimensions: int | None = Field(default=None, gt=0)
    #: Optional pinned digest recorded in audit logs (else resolved from the engine if possible).
    model_sha256: str | None = None
    rerank_path: str = "/v1/rerank"

    @field_validator("base_url")
    @classmethod
    def _url(cls, v: str) -> str:
        if not re.match(r"^https?://[^/\s]+", v):
            raise ValueError("base_url must be an http(s) URL")
        return v.rstrip("/")

    @field_validator("api_key_env")
    @classmethod
    def _env_name(cls, v: str | None) -> str | None:
        if v is not None and not re.fullmatch(r"[A-Z_][A-Z0-9_]*", v):
            raise ValueError("api_key_env must be an environment-variable NAME, not a secret value")
        return v

    @model_validator(mode="after")
    def _check(self) -> ModelEntry:
        if self.kind == "embedding" and self.embedding_dimensions is None:
            raise ValueError("embedding models must declare embedding_dimensions")
        if self.max_output_tokens >= self.context_window:
            raise ValueError("max_output_tokens must be smaller than context_window")
        return self


class SupplyChainConfig(StrictModel):
    allowed_weight_formats: list[Literal["safetensors", "gguf"]] = ["safetensors", "gguf"]
    record_model_sha256: bool = True


class ContextBudgetConfig(StrictModel):
    #: Fraction of the context window that conversation history may occupy.
    history_ratio: float = Field(default=0.35, gt=0, lt=1)
    #: Tokens reserved for system prompt + instructions.
    overhead_tokens: int = Field(default=600, ge=0)
    summarizer: Literal["extractive", "llm"] = "extractive"


class ModelsConfig(StrictModel):
    air_gapped: bool = True
    allowed_hosts: list[str] = []
    models: dict[str, ModelEntry]
    routing: dict[RoutingAlias, str]
    supply_chain: SupplyChainConfig = Field(default_factory=SupplyChainConfig)
    context_budget: ContextBudgetConfig = Field(default_factory=ContextBudgetConfig)

    @model_validator(mode="after")
    def _check(self) -> ModelsConfig:
        if "chat_default" not in self.routing:
            raise ValueError("routing must define chat_default")
        want = {"embedding": "embedding", "reranker": "reranker"}
        for alias, target in self.routing.items():
            if target not in self.models:
                raise ValueError(f"routing.{alias} -> unknown model '{target}'")
            kind = self.models[target].kind
            expected = want.get(alias, "chat")
            if kind != expected:
                raise ValueError(f"routing.{alias} must point to a '{expected}' model (got '{kind}')")
        if self.air_gapped:
            for name, m in self.models.items():
                host = re.sub(r"^https?://", "", m.base_url).split("/")[0].rsplit("@", 1)[-1]
                host = host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0]
                if not is_local_host(host, self.allowed_hosts):
                    raise ValueError(
                        f"air_gapped=true but model '{name}' points to non-local host '{host}'. "
                        "Add it to allowed_hosts if this is an intentional internal endpoint."
                    )
        return self

    def resolve(self, alias: RoutingAlias) -> ModelEntry:
        """Resolve a task alias with sensible fallbacks to ``chat_default``."""
        target = self.routing.get(alias)
        if target is None:
            if alias in ("embedding", "reranker"):
                raise KeyError(f"no model routed for '{alias}'")
            target = self.routing["chat_default"]
        return self.models[target]

    def resolve_name(self, alias: RoutingAlias) -> str:
        return self.routing.get(alias) or self.routing["chat_default"]


# --------------------------------------------------------------------------- #
# databases.yaml
# --------------------------------------------------------------------------- #

Dialect = Literal[
    "postgresql", "mysql", "mariadb", "mssql", "oracle", "sqlite", "snowflake", "duckdb", "mongodb"
]
SQL_DIALECTS: frozenset[str] = frozenset(
    {"postgresql", "mysql", "mariadb", "mssql", "oracle", "sqlite", "snowflake", "duckdb"}
)
#: Mapping of our dialect names to sqlglot dialect names.
SQLGLOT_DIALECT = {
    "postgresql": "postgres",
    "mysql": "mysql",
    "mariadb": "mysql",
    "mssql": "tsql",
    "oracle": "oracle",
    "sqlite": "sqlite",
    "snowflake": "snowflake",
    "duckdb": "duckdb",
}


class TableMetadata(StrictModel):
    description: str = ""
    columns: dict[str, str] = {}
    join_hints: list[str] = []
    #: If True, any query touching this table pauses for human approval.
    require_hitl: bool = False
    #: Free-form sensitivity label usable by disclaimers/HITL rules.
    sensitivity: str | None = None


class RoleAccess(StrictModel):
    allowed_tables: list[str] = []
    blocked_columns: list[str] = []  # "table.column"
    masked_columns: list[str] = []  # "table.column"
    #: table -> predicate. SQL: string with :placeholders. MongoDB: filter document.
    row_filter_policy: dict[str, str | dict[str, Any]] = {}


MaskStrategy = Literal["literal", "null"]


class DatabaseConfig(StrictModel):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    description: str
    dialect: Dialect
    connection_url_env: str
    #: Non-negotiable. The only accepted value is ``true``.
    read_only: Literal[True] = True
    query_timeout_seconds: int = Field(default=10, gt=0, le=300)
    max_rows: int = Field(default=100, gt=0, le=100_000)
    max_joins: int = Field(default=6, ge=0, le=32)
    allow_recursive_cte: bool = False
    pool_size: int = Field(default=5, gt=0, le=100)
    schema_name: str | None = None
    mongo_database: str | None = None
    allowed_tables: list[str] = []
    table_metadata: dict[str, TableMetadata] = {}
    role_access: dict[str, RoleAccess] = {}
    use_native_rls: bool = False
    mask_strategy: MaskStrategy = "literal"
    mask_literal: str = "***MASKED***"

    @field_validator("connection_url_env")
    @classmethod
    def _no_plain_url(cls, v: str) -> str:
        if "://" in v or "@" in v:
            raise ValueError("connection_url_env must be an environment variable NAME, never the URL itself")
        return v

    @field_validator("allowed_tables")
    @classmethod
    def _lower_tables(cls, v: list[str]) -> list[str]:
        return [t.lower() for t in v]

    @property
    def is_sql(self) -> bool:
        return self.dialect in SQL_DIALECTS

    @property
    def sqlglot_dialect(self) -> str:
        return SQLGLOT_DIALECT[self.dialect]

    @model_validator(mode="after")
    def _check(self) -> DatabaseConfig:
        allowed = set(self.allowed_tables)
        if not allowed:
            raise ValueError(f"database '{self.name}': allowed_tables is empty (default-deny)")
        if self.use_native_rls and self.dialect != "postgresql":
            raise ValueError("use_native_rls is only supported for postgresql")
        for t in self.table_metadata:
            if t.lower() not in allowed:
                raise ValueError(f"table_metadata references non-allowed table '{t}'")
        for role, ra in self.role_access.items():
            ra_tables = {t.lower() for t in ra.allowed_tables}
            if not ra_tables <= allowed:
                raise ValueError(
                    f"role '{role}' allows tables outside the database allowlist: {sorted(ra_tables - allowed)}"
                )
            for col in [*ra.blocked_columns, *ra.masked_columns]:
                if "." not in col:
                    raise ValueError(f"column rule '{col}' must be 'table.column'")
                if col.split(".")[0].lower() not in ra_tables:
                    raise ValueError(f"column rule '{col}' references a table not allowed for role '{role}'")
            for table, pred in ra.row_filter_policy.items():
                if table.lower() not in ra_tables:
                    raise ValueError(f"row_filter_policy for '{table}' but role '{role}' cannot access it")
                for ph in _placeholders_in_predicate(pred, self):
                    if not placeholder_allowed(ph):
                        raise ValueError(f"unknown placeholder ':{ph}' in row filter for {role}.{table}")
        return self


def _placeholders_in_predicate(pred: str | dict[str, Any], db: DatabaseConfig) -> set[str]:
    """Extract and syntax-check ``:placeholder`` names in a row-filter predicate."""
    found: set[str] = set()
    if isinstance(pred, dict):
        if db.dialect != "mongodb":
            raise ValueError("document-style row filters are only valid for mongodb")

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
            elif isinstance(node, str) and node.startswith(":"):
                found.add(node[1:])

        walk(pred)
        return found
    if db.dialect == "mongodb":
        raise ValueError("mongodb row filters must be mapping documents")
    try:
        tree = sqlglot.parse_one(pred, read=db.sqlglot_dialect)
    except sqlglot.errors.SqlglotError as e:
        raise ValueError(f"unparseable row-filter predicate '{pred}': {e}") from e
    for _node in tree.find_all(exp.Subquery, exp.Select):
        raise ValueError("row-filter predicates must not contain subqueries")
    for p in tree.find_all(exp.Placeholder):
        found.add(str(p.name))
    return found


class DatabasesConfig(StrictModel):
    databases: list[DatabaseConfig] = []

    @model_validator(mode="after")
    def _unique(self) -> DatabasesConfig:
        names = [d.name for d in self.databases]
        if len(names) != len(set(names)):
            raise ValueError("duplicate database names")
        return self

    def get(self, name: str) -> DatabaseConfig | None:
        return next((d for d in self.databases if d.name == name), None)


# --------------------------------------------------------------------------- #
# roles.yaml
# --------------------------------------------------------------------------- #


class RoleConfig(StrictModel):
    description: str = ""
    inherits: list[str] = []
    requests_per_minute: int | None = Field(default=None, gt=0)
    max_tokens_per_day: int | None = Field(default=None, gt=0)
    max_agent_steps: int | None = Field(default=None, gt=0)
    allowed_tools: list[str] = []
    allowed_databases: list[str] = []
    allowed_doc_classifications: list[str] = []
    can_view_unmasked_pii: bool | None = None


class EffectiveRole(StrictModel):
    """Result of merging all roles a user holds (most-permissive union, max quotas)."""

    roles: list[str]
    requests_per_minute: int
    max_tokens_per_day: int
    max_agent_steps: int
    allowed_tools: frozenset[str]
    allowed_databases: frozenset[str]
    allowed_doc_classifications: frozenset[str]
    can_view_unmasked_pii: bool
    clearance_level: int

    def tool_allowed(self, name: str) -> bool:
        return "*" in self.allowed_tools or name in self.allowed_tools

    def database_allowed(self, name: str) -> bool:
        return "*" in self.allowed_databases or name in self.allowed_databases


class RolesConfig(StrictModel):
    #: Ordered lowest → highest sensitivity.
    classification_levels: list[str] = ["public", "internal", "confidential", "restricted"]
    #: Applied to any role that does not set a value (fail-closed defaults).
    defaults: RoleConfig = Field(
        default_factory=lambda: RoleConfig(
            requests_per_minute=20,
            max_tokens_per_day=50_000,
            max_agent_steps=8,
            allowed_tools=[],
            allowed_databases=[],
            allowed_doc_classifications=["public"],
            can_view_unmasked_pii=False,
        )
    )
    roles: dict[str, RoleConfig]

    @model_validator(mode="after")
    def _check(self) -> RolesConfig:
        levels = set(self.classification_levels)
        for name, r in self.roles.items():
            for parent in r.inherits:
                if parent not in self.roles:
                    raise ValueError(f"role '{name}' inherits unknown role '{parent}'")
            bad = set(r.allowed_doc_classifications) - levels
            if bad:
                raise ValueError(f"role '{name}': unknown classifications {sorted(bad)}")
        for name in self.roles:
            self._closure(name, ())  # raises on cycles
        return self

    def _closure(self, name: str, seen: tuple[str, ...]) -> list[str]:
        if name in seen:
            raise ValueError(f"role inheritance cycle: {' -> '.join([*seen, name])}")
        out = [name]
        for parent in self.roles[name].inherits:
            for p in self._closure(parent, (*seen, name)):
                if p not in out:
                    out.append(p)
        return out

    def expand(self, role_names: list[str]) -> list[str]:
        """Expand direct roles into the full inheritance closure (unknown roles dropped)."""
        out: list[str] = []
        for r in role_names:
            if r in self.roles:
                for p in self._closure(r, ()):
                    if p not in out:
                        out.append(p)
        return out

    def classification_index(self, level: str) -> int:
        return self.classification_levels.index(level)

    def resolve(self, role_names: list[str]) -> EffectiveRole:
        """Merge roles. Unknown roles contribute nothing (fail-closed)."""
        expanded = self.expand(role_names)
        d = self.defaults
        rpm, tpd, steps = [], [], []
        tools: set[str] = set()
        dbs: set[str] = set()
        classes: set[str] = set()
        pii = False
        for name in expanded:
            r = self.roles[name]
            rpm.append(r.requests_per_minute or d.requests_per_minute or 20)
            tpd.append(r.max_tokens_per_day or d.max_tokens_per_day or 50_000)
            steps.append(r.max_agent_steps or d.max_agent_steps or 8)
            tools |= set(r.allowed_tools)
            dbs |= set(r.allowed_databases)
            classes |= set(r.allowed_doc_classifications)
            pii = pii or bool(r.can_view_unmasked_pii)
        if not expanded:
            rpm, tpd, steps = [1], [0], [1]
        clearance = max((self.classification_index(c) for c in classes), default=-1)
        return EffectiveRole(
            roles=expanded,
            requests_per_minute=max(rpm),
            max_tokens_per_day=max(tpd),
            max_agent_steps=max(steps),
            allowed_tools=frozenset(tools),
            allowed_databases=frozenset(dbs),
            allowed_doc_classifications=frozenset(classes),
            can_view_unmasked_pii=pii,
            clearance_level=clearance,
        )


# --------------------------------------------------------------------------- #
# auth.yaml
# --------------------------------------------------------------------------- #


class ServiceProfile(StrictModel):
    user_id: str
    email: str | None = None
    roles: list[str]
    department: str | None = None
    tenant_id: str = "default"
    attributes: dict[str, str] = {}


class OIDCProviderConfig(StrictModel):
    type: Literal["oidc_jwt"]
    name: str = "oidc"
    issuer: str
    jwks_url: str
    audience: str
    algorithms: list[str] = ["RS256"]
    user_id_claim: str = "sub"
    email_claim: str = "email"
    roles_claim: str = "roles"  # dotted path supported, e.g. realm_access.roles
    department_claim: str | None = "department"
    tenant_claim: str | None = None
    default_tenant: str = "default"
    attribute_claims: dict[str, str] = {}  # attribute name -> claim path
    leeway_seconds: int = 30
    jwks_cache_seconds: int = 600

    @field_validator("algorithms")
    @classmethod
    def _no_weak_algs(cls, v: list[str]) -> list[str]:
        bad = [a for a in v if a.lower() == "none" or a.upper().startswith("HS")]
        if bad:
            raise ValueError(f"symmetric/none algorithms are not allowed for OIDC: {bad}")
        return v


class LDAPProviderConfig(StrictModel):
    type: Literal["ldap_ad"]
    name: str = "ldap"
    server_uri: str
    use_ssl: bool = True
    tls_validate: bool = True
    ca_certs_file: str | None = None
    bind_dn_env: str = "LDAP_BIND_DN"
    bind_password_env: str = "LDAP_BIND_PASSWORD"  # noqa: S105
    user_search_base: str
    user_filter: str = "(sAMAccountName={username})"
    group_attribute: str = "memberOf"
    group_role_map: dict[str, str] = {}  # group DN or CN -> role
    email_attribute: str = "mail"
    department_attribute: str = "department"
    tenant_id: str = "default"


class APIKeyEntry(StrictModel):
    name: str
    key_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    profile: ServiceProfile


class APIKeyProviderConfig(StrictModel):
    type: Literal["api_key"]
    name: str = "api_key"
    header: str = "X-API-Key"
    keys: list[APIKeyEntry] = []


class DevLocalProviderConfig(StrictModel):
    type: Literal["dev_local"]
    name: str = "dev_local"
    secret_env: str = "LOCALSHIELD_DEV_JWT_SECRET"  # noqa: S105
    issuer: str = "localshield-dev"
    audience: str = "localshield"


AuthProviderConfig = Annotated[
    OIDCProviderConfig | LDAPProviderConfig | APIKeyProviderConfig | DevLocalProviderConfig,
    Field(discriminator="type"),
]


class AuthConfig(StrictModel):
    providers: list[AuthProviderConfig]

    @model_validator(mode="after")
    def _check(self) -> AuthConfig:
        if not self.providers:
            raise ValueError("at least one auth provider is required")
        names = [p.name for p in self.providers]
        if len(names) != len(set(names)):
            raise ValueError("duplicate auth provider names")
        return self


# --------------------------------------------------------------------------- #
# policies.yaml
# --------------------------------------------------------------------------- #

PIIMode = Literal["mask", "redact", "hash", "reversible_vault"]
PIIApplyTo = Literal["user_input", "rag_chunks", "sql_results", "llm_output", "audit_logs", "tool_results"]


def _check_regex(p: str) -> str:
    if len(p) > 500:
        raise ValueError("regex too long (max 500 chars)")
    if re.search(r"\((?:[^()]*[+*])\)[+*{]", p):
        raise ValueError(f"regex '{p}' looks vulnerable to catastrophic backtracking (nested quantifier)")
    try:
        re.compile(p)
    except re.error as e:
        raise ValueError(f"invalid regex '{p}': {e}") from e
    return p


class CustomRecognizer(StrictModel):
    name: str  # entity name e.g. EMPLOYEE_ID
    patterns: list[str] = []
    deny_list: list[str] = []
    score: float = Field(default=0.85, ge=0, le=1)

    @field_validator("name")
    @classmethod
    def _upper(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", v):
            raise ValueError("custom recognizer names must be UPPER_SNAKE_CASE")
        return v

    @field_validator("patterns")
    @classmethod
    def _pats(cls, v: list[str]) -> list[str]:
        return [_check_regex(p) for p in v]

    @model_validator(mode="after")
    def _nonempty(self) -> CustomRecognizer:
        if not self.patterns and not self.deny_list:
            raise ValueError("custom recognizer needs patterns or deny_list")
        return self


class PIIConfig(StrictModel):
    enabled: bool = True
    mode: PIIMode = "reversible_vault"
    engine: Literal["auto", "presidio", "regex"] = "auto"
    language: str = "en"
    entities: list[str] = [
        "PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN",
        "NATIONAL_ID", "STREET_ADDRESS", "IBAN_CODE", "IP_ADDRESS",
    ]
    score_threshold: float = Field(default=0.5, ge=0, le=1)
    custom_recognizers: list[CustomRecognizer] = []
    apply_to: list[PIIApplyTo] = ["user_input", "rag_chunks", "sql_results", "llm_output", "audit_logs"]
    vault_ttl_seconds: int = Field(default=900, gt=0)
    hash_salt_env: str = "LOCALSHIELD_PII_HASH_SALT"


class InjectionConfig(StrictModel):
    enabled: bool = True
    classifier: Literal["heuristic", "onnx"] = "heuristic"
    onnx_model_path: str | None = None
    onnx_tokenizer_path: str | None = None
    threshold: float = Field(default=0.8, ge=0, le=1)
    action: Literal["block", "warn", "hitl"] = "warn"
    scan_retrieved_chunks: bool = True
    max_input_chars: int = Field(default=8000, gt=0)


class BlockedTopic(StrictModel):
    name: str
    description: str = ""
    keywords: list[str] = []
    regex: list[str] = []
    refusal_template: str = "I can't help with that topic ({topic})."
    exempt_roles: list[str] = []

    @field_validator("regex")
    @classmethod
    def _rx(cls, v: list[str]) -> list[str]:
        return [_check_regex(p) for p in v]

    @model_validator(mode="after")
    def _nonempty(self) -> BlockedTopic:
        if not self.keywords and not self.regex:
            raise ValueError(f"blocked topic '{self.name}' needs keywords or regex")
        return self


class RegexRule(StrictModel):
    name: str
    pattern: str
    action: Literal["block", "mask", "flag"] = "flag"
    replacement: str = "[REDACTED]"
    message: str = "Content violates company policy."
    ignore_case: bool = True

    @field_validator("pattern")
    @classmethod
    def _rx(cls, v: str) -> str:
        return _check_regex(v)


class DisclaimerTrigger(StrictModel):
    topics: list[str] = []  # keyword/regex tags matched in query or response
    keywords: list[str] = []
    tables: list[str] = []
    doc_classifications: list[str] = []
    routes: list[str] = []


class Disclaimer(StrictModel):
    name: str
    text: str
    when: DisclaimerTrigger


class GroundingPolicy(StrictModel):
    mode: Literal["strict", "balanced"] = "balanced"
    checker: Literal["lexical", "llm", "both"] = "lexical"
    min_support: float = Field(default=0.55, ge=0, le=1)
    max_regenerations: int = Field(default=1, ge=0, le=3)
    max_retries: int = Field(default=3, ge=1, le=10)  # SQL generation retries
    min_relevance_score: float | None = None  # overrides rag.yaml if set


class HITLTrigger(StrictModel):
    tables: list[str] = []
    classifications: list[str] = []
    tools: list[str] = []
    min_rows: int | None = None
    routes: list[str] = []
    injection_flagged: bool = False


class HITLRule(StrictModel):
    name: str
    when: HITLTrigger
    approver_roles: list[str] = ["manager", "admin"]
    reason: str = "Human approval required"
    allow_self_approval: bool = False


class HITLConfig(StrictModel):
    enabled: bool = True
    approval_ttl_hours: int = Field(default=24, gt=0)
    rules: list[HITLRule] = []


class HooksConfig(StrictModel):
    plugin_dir: str = "plugins/policies"
    #: Module file stems (without .py) to load from ``plugin_dir``.
    enabled: list[str] = []
    #: If True, a hook that raises an exception blocks the request (fail-closed).
    fail_closed: bool = True


class TelemetryConfig(StrictModel):
    enabled: bool = False
    otlp_endpoint: str | None = None  # e.g. http://langfuse:3000/api/public/otel
    service_name: str = "localshield"
    capture_content: bool = False


class AuditConfig(StrictModel):
    record_reasoning: bool = False
    thread_ttl_days: int = Field(default=30, gt=0)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)


class PoliciesConfig(StrictModel):
    injection: InjectionConfig = Field(default_factory=InjectionConfig)
    pii: PIIConfig = Field(default_factory=PIIConfig)
    blocked_topics: list[BlockedTopic] = []
    input_regex_rules: list[RegexRule] = []
    output_regex_rules: list[RegexRule] = []
    mandatory_disclaimers: list[Disclaimer] = []
    grounding_policy: GroundingPolicy = Field(default_factory=GroundingPolicy)
    hitl: HITLConfig = Field(default_factory=HITLConfig)
    hooks: HooksConfig = Field(default_factory=HooksConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    default_refusal: str = "I'm sorry, but I can't help with that request."


# --------------------------------------------------------------------------- #
# rag.yaml
# --------------------------------------------------------------------------- #


class VectorStoreConfig(StrictModel):
    backend: Literal["qdrant", "pgvector", "chroma", "memory"] = "qdrant"
    collection: str = "localshield_chunks"
    url_env: str | None = "QDRANT_URL"  # qdrant URL / pgvector SQLAlchemy URL env name
    path: str | None = None  # chroma persistent dir / memory persistence file
    api_key_env: str | None = None


class ChunkingConfig(StrictModel):
    chunk_size: int = Field(default=900, gt=50)
    chunk_overlap: int = Field(default=120, ge=0)
    chunking_strategy: Literal["recursive", "markdown_header", "semantic"] = "recursive"
    semantic_breakpoint_percentile: int = Field(default=85, ge=50, le=99)

    @model_validator(mode="after")
    def _overlap(self) -> ChunkingConfig:
        if self.chunk_overlap >= self.chunk_size:
            raise ValueError("chunk_overlap must be < chunk_size")
        return self


class RetrievalConfig(StrictModel):
    hybrid_search_enabled: bool = True
    rrf_k: int = 60
    initial_top_k: int = Field(default=25, gt=0)
    reranker_enabled: bool = True
    rerank_top_n: int = Field(default=5, gt=0)
    min_relevance_score: float = 0.2
    max_retries: int = Field(default=1, ge=0, le=3)  # CRAG rewrite attempts
    lexical_scan_limit: int = 5000


class IngestionConfig(StrictModel):
    admin_roles: list[str] = ["admin", "knowledge_admin"]
    allowed_extensions: list[str] = [".pdf", ".docx", ".md", ".markdown", ".txt", ".csv", ".html", ".htm"]
    max_upload_mb: int = Field(default=25, gt=0)
    private_uploads_enabled: bool = True
    default_tenant: str = "default"


class RAGConfig(StrictModel):
    vector_store: VectorStoreConfig = Field(default_factory=VectorStoreConfig)
    chunking: ChunkingConfig = Field(default_factory=ChunkingConfig)
    retrieval: RetrievalConfig = Field(default_factory=RetrievalConfig)
    ingestion: IngestionConfig = Field(default_factory=IngestionConfig)
    embedding_fingerprint_lock: bool = True
    pdf_parser: Literal["pymupdf", "docling"] = "pymupdf"


# --------------------------------------------------------------------------- #
# tools.yaml
# --------------------------------------------------------------------------- #


class ToolGate(StrictModel):
    enabled: bool = True
    allowed_roles: list[str] = ["*"]
    timeout_seconds: int = Field(default=30, gt=0)
    require_hitl: bool = False


class PluginToolConfig(ToolGate):
    #: Module stem inside plugins/tools (e.g. ``example_tool``).
    module: str


class FieldSpec(StrictModel):
    type: Literal["string", "integer", "number", "boolean"] = "string"
    required: bool = True
    description: str = ""
    max_length: int | None = None
    pattern: str | None = None
    enum: list[str] | None = None


class MCPToolConfig(ToolGate):
    name: str
    description: str = ""
    input_schema: dict[str, FieldSpec] = {}
    output_schema: dict[str, FieldSpec] | None = None


class MCPServerConfig(StrictModel):
    name: str
    transport: Literal["stdio", "sse", "streamable_http"] = "stdio"
    command: str | None = None
    args: list[str] = []
    url: str | None = None
    env_passthrough: list[str] = []
    tools: list[MCPToolConfig] = []

    @model_validator(mode="after")
    def _check(self) -> MCPServerConfig:
        if self.transport == "stdio" and not self.command:
            raise ValueError("stdio MCP server needs command")
        if self.transport != "stdio":
            if not self.url:
                raise ValueError("remote MCP server needs url")
            host = re.sub(r"^https?://", "", self.url).split("/")[0].rsplit(":", 1)[0]
            if not is_local_host(host):
                raise ValueError(f"MCP server '{self.name}' must be on an internal host (got {host})")
        return self


class ToolsConfig(StrictModel):
    builtin: dict[Literal["rag_search", "sql_query", "nosql_query", "schema_inspector"], ToolGate] = {}
    plugin_dir: str = "plugins/tools"
    plugins: list[PluginToolConfig] = []
    mcp_servers: list[MCPServerConfig] = []


# --------------------------------------------------------------------------- #
# Aggregate
# --------------------------------------------------------------------------- #


class AppConfig(StrictModel):
    """The complete, cross-validated configuration bundle."""

    models: ModelsConfig
    databases: DatabasesConfig
    auth: AuthConfig
    roles: RolesConfig
    policies: PoliciesConfig
    rag: RAGConfig
    tools: ToolsConfig

    @model_validator(mode="after")
    def _cross(self) -> AppConfig:
        roles = set(self.roles.roles)
        db_names = {d.name for d in self.databases.databases}
        problems: list[str] = []
        for d in self.databases.databases:
            for r_name in d.role_access:
                if r_name not in roles:
                    problems.append(f"databases.{d.name}.role_access: unknown role '{r_name}'")
        for rn, role_cfg in self.roles.roles.items():
            for dbn in role_cfg.allowed_databases:
                if dbn != "*" and dbn not in db_names:
                    problems.append(f"roles.{rn}.allowed_databases: unknown database '{dbn}'")
        for hrule in self.policies.hitl.rules:
            for ar in hrule.approver_roles:
                if ar not in roles:
                    problems.append(f"policies.hitl.{hrule.name}: unknown approver role '{ar}'")
        for ar in self.rag.ingestion.admin_roles:
            if ar not in roles:
                problems.append(f"rag.ingestion.admin_roles: unknown role '{ar}'")
        for t in self.policies.blocked_topics:
            for er in t.exempt_roles:
                if er not in roles:
                    problems.append(f"policies.blocked_topics.{t.name}: unknown role '{er}'")
        for p in self.auth.providers:
            if isinstance(p, APIKeyProviderConfig):
                for k in p.keys:
                    for rr in k.profile.roles:
                        if rr not in roles:
                            problems.append(f"auth.api_key.{k.name}: unknown role '{rr}'")
        gates: list[tuple[str, ToolGate]] = [(f"builtin.{n}", g) for n, g in self.tools.builtin.items()]
        gates += [(f"plugin.{p.module}", p) for p in self.tools.plugins]
        gates += [(f"mcp.{s.name}.{t.name}", t) for s in self.tools.mcp_servers for t in s.tools]
        for label, g in gates:
            for ar in g.allowed_roles:
                if ar != "*" and ar not in roles:
                    problems.append(f"tools.{label}: unknown role '{ar}'")
        levels = set(self.roles.classification_levels)
        for dsc in self.policies.mandatory_disclaimers:
            bad = set(dsc.when.doc_classifications) - levels
            if bad:
                problems.append(f"policies.disclaimer.{dsc.name}: unknown classifications {sorted(bad)}")
        if problems:
            raise ValueError("cross-file configuration errors:\n  - " + "\n  - ".join(problems))
        return self
