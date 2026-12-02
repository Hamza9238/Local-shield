"""Unit tests covering OIDCJWTProvider, LDAPProvider, QdrantVectorStore, ChromaVectorStore, and MongoDBAdapter."""

from __future__ import annotations

import base64
import sys
import time
import types
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from tests.conftest import make_user

from localshield.auth.base import AuthError
from localshield.auth.ldap import LDAPProvider, _escape_filter
from localshield.auth.oidc import OIDCJWTProvider, claims_to_identity
from localshield.config.schemas import DatabaseConfig, LDAPProviderConfig, OIDCProviderConfig
from localshield.databases.mongodb_adapter import MongoDBAdapter
from localshield.rag.store_chroma import ChromaVectorStore
from localshield.rag.store_chroma import _where as chroma_where
from localshield.rag.store_qdrant import QdrantVectorStore
from localshield.rag.types import ACLFilter, ChunkRecord, EmbeddingFingerprint


def _chunk(
    chunk_id: str,
    doc_id: str = "doc1",
    *,
    tenant_id: str = "default",
    classification: str = "internal",
    allowed_roles: list[str] | None = None,
    owner_id: str | None = None,
    text: str = "sample chunk text",
) -> ChunkRecord:
    return ChunkRecord(
        chunk_id=chunk_id,
        doc_id=doc_id,
        chunk_index=0,
        text=text,
        source_name="policy.md",
        content_sha256="abc123",
        acl_sha256="acl123",
        tenant_id=tenant_id,
        visibility="company" if not owner_id else "private",
        allowed_roles=allowed_roles if allowed_roles is not None else ["engineer"],
        owner_id=owner_id,
        classification=classification,
        ingested_at="2026-01-01T00:00:00Z",
    )


# --------------------------------------------------------------------------- #
# 1. OIDC / JWT Provider (real RS256 cryptographic verification)
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_oidc_jwt_provider_valid_expired_wrong_aud_and_alg_rejection() -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()

    cfg = OIDCProviderConfig(
        name="keycloak",
        type="oidc_jwt",
        issuer="https://idp.corp.internal/realms/main",
        audience="localshield-api",
        jwks_url="https://idp.corp.internal/realms/main/protocol/openid-connect/certs",
        algorithms=["RS256"],
        user_id_claim="sub",
        roles_claim="realm_access.roles",
        department_claim="department",
        tenant_claim="tenant_id",
        attribute_claims={"region": "geo.region"},
    )
    provider = OIDCJWTProvider(cfg, key_resolver=lambda _tok: pub)

    now = int(time.time())
    valid_token = jwt.encode(
        {
            "sub": "alice_oidc",
            "email": "alice@corp.internal",
            "realm_access": {"roles": ["engineer", "employee"]},
            "department": "Engineering",
            "tenant_id": "acme",
            "geo": {"region": "us-east"},
            "iss": cfg.issuer,
            "aud": cfg.audience,
            "exp": now + 300,
        },
        priv,
        algorithm="RS256",
    )
    headers = {"authorization": f"Bearer {valid_token}"}
    assert provider.matches(headers) is True
    ident = await provider.authenticate(headers)
    assert ident.user_id == "alice_oidc"
    assert ident.email == "alice@corp.internal"
    assert ident.roles == ["engineer", "employee"]
    assert ident.department == "Engineering"
    assert ident.tenant_id == "acme"
    assert ident.attributes == {"region": "us-east"}

    # Expired token rejected
    expired = jwt.encode(
        {"sub": "alice", "iss": cfg.issuer, "aud": cfg.audience, "exp": now - 600},
        priv,
        algorithm="RS256",
    )
    with pytest.raises(AuthError, match="ExpiredSignatureError"):
        await provider.authenticate({"authorization": f"Bearer {expired}"})

    # Wrong audience rejected
    wrong_aud = jwt.encode(
        {"sub": "alice", "iss": cfg.issuer, "aud": "other-client", "exp": now + 300},
        priv,
        algorithm="RS256",
    )
    with pytest.raises(AuthError, match="InvalidAudienceError"):
        await provider.authenticate({"authorization": f"Bearer {wrong_aud}"})

    # Symmetric HS256 downgrade attack rejected before key resolution
    hs256_tok = jwt.encode(
        {"sub": "admin", "iss": cfg.issuer, "aud": cfg.audience, "exp": now + 300},
        "secret",
        algorithm="HS256",
    )
    with pytest.raises(AuthError, match="algorithm not permitted"):
        await provider.authenticate({"authorization": f"Bearer {hs256_tok}"})

    # String-delimited roles & missing sub error
    ident_str_roles = claims_to_identity({"sub": "bob", "realm_access": {"roles": "hr, employee"}}, cfg, "keycloak")
    assert ident_str_roles.roles == ["hr", "employee"]
    with pytest.raises(AuthError, match="missing"):
        claims_to_identity({}, cfg, "keycloak")


# --------------------------------------------------------------------------- #
# 2. LDAP / Active Directory Provider (Basic auth flow + filter escaping)
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_ldap_provider_basic_auth_and_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _escape_filter("a*b(c)d\\e\x00") == r"a\2ab\28c\29d\5ce\00"

    cfg = LDAPProviderConfig(
        name="corp_ad",
        type="ldap_ad",
        server_uri="ldaps://ad.corp.internal",
        use_ssl=True,
        user_search_base="OU=Users,DC=corp,DC=internal",
        group_role_map={"Engineering": "engineer", "CN=Admins,OU=Groups,DC=corp,DC=internal": "admin"},
        tenant_id="corp",
    )

    class _FakeEntry:
        entry_dn = "CN=alice,OU=Users,DC=corp,DC=internal"
        _data = {
            "memberOf": SimpleNamespace(
                values=[
                    "CN=Engineering,OU=Groups,DC=corp,DC=internal",
                    "CN=Admins,OU=Groups,DC=corp,DC=internal",
                ]
            ),
            "mail": "alice@corp.internal",
            "department": "Engineering",
        }

        def __contains__(self, k: str) -> bool:
            return k in self._data

        def __getitem__(self, k: str) -> Any:
            return self._data[k]

    class _FakeConn:
        def __init__(self, entries: list[Any]) -> None:
            self.entries = entries
            self.unbound = False

        def search(self, *_a: Any, **_kw: Any) -> None:
            return None

        def unbind(self) -> None:
            self.unbound = True

    def factory(_uri: str, dn: str, pw: str, *_rest: Any) -> Any:
        if dn == "CN=svc,DC=corp,DC=internal":
            return _FakeConn([_FakeEntry()])
        if dn == "CN=alice,OU=Users,DC=corp,DC=internal" and pw == "good-pw":
            return _FakeConn([])
        raise RuntimeError("invalidCredentials")

    monkeypatch.setenv("LDAP_BIND_DN", "CN=svc,DC=corp,DC=internal")
    monkeypatch.setenv("LDAP_BIND_PASSWORD", "svc-secret")
    provider = LDAPProvider(cfg, factory=factory)

    good_hdr = {"authorization": "Basic " + base64.b64encode(b"alice:good-pw").decode()}
    assert provider.matches(good_hdr) is True
    ident = await provider.authenticate(good_hdr)
    assert ident.user_id == "alice"
    assert ident.roles == ["engineer", "admin"]
    assert ident.tenant_id == "corp"

    # Bad password fails closed
    bad_pw_hdr = {"authorization": "Basic " + base64.b64encode(b"alice:wrong-pw").decode()}
    with pytest.raises(AuthError, match="invalid credentials"):
        await provider.authenticate(bad_pw_hdr)

    # Disallowed username characters rejected before LDAP bind
    bad_user_hdr = {"authorization": "Basic " + base64.b64encode(b"alice)(uid=*:pw").decode()}
    with pytest.raises(AuthError, match="invalid credentials"):
        await provider.authenticate(bad_user_hdr)

    # Malformed base64 header rejected
    with pytest.raises(AuthError, match="malformed"):
        await provider.authenticate({"authorization": "Basic !!!not-base64!!!"})


# --------------------------------------------------------------------------- #
# 3. QdrantVectorStore (mocked qdrant_client module)
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_qdrant_vector_store_lifecycle_and_acl_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    store_data: dict[str, dict[str, Any]] = {}

    class _FakeModels:
        class Distance:
            COSINE = "Cosine"

        class PayloadSchemaType:
            KEYWORD = "keyword"

        @staticmethod
        def VectorParams(**kw: Any) -> dict[str, Any]:
            return kw

        @staticmethod
        def FieldCondition(**kw: Any) -> dict[str, Any]:
            return {"field": kw}

        @staticmethod
        def MatchValue(**kw: Any) -> dict[str, Any]:
            return {"match_value": kw}

        @staticmethod
        def MatchAny(**kw: Any) -> dict[str, Any]:
            return {"match_any": kw}

        @staticmethod
        def HasIdCondition(**kw: Any) -> dict[str, Any]:
            return {"has_id": kw}

        @staticmethod
        def Filter(**kw: Any) -> dict[str, Any]:
            return {"filter": kw}

        @staticmethod
        def FilterSelector(**kw: Any) -> dict[str, Any]:
            return {"selector": kw}

        @staticmethod
        def PointStruct(id: str, vector: list[float], payload: dict[str, Any]) -> Any:
            return SimpleNamespace(id=id, vector=vector, payload=payload)

    class _FakeAsyncQdrantClient:
        def __init__(self, url: str, api_key: str | None = None) -> None:
            self.url = url
            self.api_key = api_key
            self.closed = False

        async def collection_exists(self, name: str) -> bool:
            return name in store_data

        async def create_collection(self, name: str, **_kw: Any) -> None:
            store_data[name] = {}

        async def create_payload_index(self, *_a: Any, **_kw: Any) -> None:
            return None

        async def delete_collection(self, name: str) -> None:
            store_data.pop(name, None)

        async def upsert(self, name: str, points: list[Any]) -> None:
            col = store_data.setdefault(name, {})
            for p in points:
                col[p.id] = p

        async def retrieve(self, name: str, ids: list[str], **_kw: Any) -> list[Any]:
            col = store_data.get(name, {})
            return [col[i] for i in ids if i in col]

        async def query_points(self, name: str, **_kw: Any) -> Any:
            pts = [SimpleNamespace(payload=p.payload, score=0.92) for p in store_data.get(name, {}).values()]
            return SimpleNamespace(points=pts)

        async def scroll(self, name: str, **_kw: Any) -> tuple[list[Any], None]:
            return list(store_data.get(name, {}).values()), None

        async def count(self, name: str, **_kw: Any) -> Any:
            return SimpleNamespace(count=len(store_data.get(name, {})))

        async def delete(self, name: str, **_kw: Any) -> None:
            store_data[name] = {}

        async def close(self) -> None:
            self.closed = True

    fake_qdrant = types.ModuleType("qdrant_client")
    fake_qdrant.AsyncQdrantClient = _FakeAsyncQdrantClient  # type: ignore[attr-defined]
    fake_qdrant.models = _FakeModels  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "qdrant_client", fake_qdrant)

    vs = QdrantVectorStore("http://localhost:6333", "test_col")
    fp = EmbeddingFingerprint(embedding_model_id="bge-m3", dimensions=4)
    assert await vs.get_fingerprint() is None
    await vs.ensure_collection(fp)
    assert await vs.get_fingerprint() == fp

    c_ok = _chunk("c1", "d1", allowed_roles=["engineer"], classification="internal")
    c_secret = _chunk("c2", "d2", allowed_roles=["executive"], classification="restricted")
    await vs.upsert([c_ok, c_secret], [[0.1, 0.2, 0.3, 0.4], [0.4, 0.3, 0.2, 0.1]])

    acl = ACLFilter(tenant_id="default", user_id="eng_alice", roles=["engineer"], allowed_classifications=["internal"])
    # In-process matches_acl defense filters out c_secret even if the backend returns all points
    hits = await vs.dense_search([0.1, 0.2, 0.3, 0.4], acl, k=5)
    assert [h.record.chunk_id for h in hits] == ["c1"]
    scrolled = await vs.scroll(acl, limit=10)
    assert [r.chunk_id for r in scrolled] == ["c1"]
    assert await vs.doc_state("d1") == ("abc123", "acl123")
    assert "d1" in await vs.list_docs("default", source_name="policy.md")
    assert await vs.delete_doc("d1") == 2
    await vs.reset()
    assert await vs.get_fingerprint() is None
    await vs.close()


# --------------------------------------------------------------------------- #
# 4. ChromaVectorStore (mocked chromadb module)
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_chroma_vector_store_lifecycle_and_acl_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    acl = ACLFilter(tenant_id="default", user_id="eng_alice", roles=["engineer"], allowed_classifications=["internal"])
    where = chroma_where(acl)
    assert "$and" in where

    class _FakeCol:
        def __init__(self, metadata: dict[str, Any] | None = None) -> None:
            self.metadata = metadata or {}
            self.rows: dict[str, tuple[str, dict[str, Any]]] = {}

        def upsert(self, ids: list[str], embeddings: Any, documents: list[str], metadatas: list[dict[str, Any]]) -> None:
            for i, d, m in zip(ids, documents, metadatas, strict=True):
                self.rows[i] = (d, m)

        def query(self, **_kw: Any) -> dict[str, Any]:
            ids = list(self.rows.keys())
            docs = [self.rows[i][0] for i in ids]
            metas = [self.rows[i][1] for i in ids]
            dists = [0.1 for _ in ids]
            return {"ids": [ids], "documents": [docs], "metadatas": [metas], "distances": [dists]}

        def get(self, **_kw: Any) -> dict[str, Any]:
            ids = list(self.rows.keys())
            return {"ids": ids, "documents": [self.rows[i][0] for i in ids], "metadatas": [self.rows[i][1] for i in ids]}

        def delete(self, ids: list[str]) -> None:
            for i in ids:
                self.rows.pop(i, None)

    class _FakePersistentClient:
        def __init__(self, path: str) -> None:
            self.path = path
            self.cols: dict[str, _FakeCol] = {}

        def get_or_create_collection(self, name: str, metadata: dict[str, Any] | None = None) -> _FakeCol:
            return self.cols.setdefault(name, _FakeCol(metadata))

        def create_collection(self, name: str, metadata: dict[str, Any] | None = None) -> _FakeCol:
            self.cols[name] = _FakeCol(metadata)
            return self.cols[name]

        def delete_collection(self, name: str) -> None:
            self.cols.pop(name, None)

    fake_chroma = types.ModuleType("chromadb")
    fake_chroma.PersistentClient = _FakePersistentClient  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "chromadb", fake_chroma)

    vs = ChromaVectorStore("/tmp/chroma-test", "test_col")
    fp = EmbeddingFingerprint(embedding_model_id="bge-m3", dimensions=4)
    await vs.ensure_collection(fp)
    assert await vs.get_fingerprint() == fp

    c_ok = _chunk("c1", "d1", allowed_roles=["engineer"], classification="internal")
    c_secret = _chunk("c2", "d2", allowed_roles=["executive"], classification="restricted")
    await vs.upsert([c_ok, c_secret], [[0.1, 0.2, 0.3, 0.4], [0.4, 0.3, 0.2, 0.1]])

    hits = await vs.dense_search([0.1, 0.2, 0.3, 0.4], acl, k=5)
    assert [h.record.chunk_id for h in hits] == ["c1"]
    assert [r.chunk_id for r in await vs.scroll(acl, limit=10)] == ["c1"]
    assert await vs.doc_state("d1") == ("abc123", "acl123")
    assert "d1" in await vs.list_docs("default")
    assert await vs.delete_doc("d1", keep_chunk_ids={"c2"}) == 1
    await vs.reset()


# --------------------------------------------------------------------------- #
# 5. MongoDBAdapter (mocked pymongo module)
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_mongodb_adapter_find_count_aggregate_field_masking_and_introspect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    docs = [
        {"_id": "1", "full_name": "Alice", "department": "Engineering", "ssn": "123-45-6789", "phone": "415-555-0101"},
        {"_id": "2", "full_name": "Bob", "department": "Engineering", "ssn": "987-65-4321", "phone": "415-555-0102"},
    ]

    class _FakeCursor(list[dict[str, Any]]):
        def sort(self, _spec: Any) -> _FakeCursor:
            return self

    class _FakeCollection:
        def __init__(self, rows: list[dict[str, Any]]) -> None:
            self._rows = rows
            self.last_filter: Any = None

        def count_documents(self, flt: dict[str, Any], **_kw: Any) -> int:
            self.last_filter = flt
            return len(self._rows)

        def find(self, flt: dict[str, Any], *_a: Any, **_kw: Any) -> _FakeCursor:
            self.last_filter = flt
            return _FakeCursor(self._rows)

        def aggregate(self, pipeline: list[dict[str, Any]], **_kw: Any) -> list[dict[str, Any]]:
            self.last_filter = pipeline
            return [{"department": "Engineering", "total": len(self._rows)}]

    fake_coll = _FakeCollection(docs)

    class _FakeClient:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.closed = False
            self.admin = SimpleNamespace(command=lambda _cmd: {"ok": 1})

        def __getitem__(self, _db: str) -> dict[str, _FakeCollection]:
            return {"employees": fake_coll}

        def close(self) -> None:
            self.closed = True

    fake_pymongo = types.ModuleType("pymongo")
    fake_pymongo.MongoClient = _FakeClient  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "pymongo", fake_pymongo)

    cfg = DatabaseConfig(
        name="corp_mongo",
        description="Test MongoDB",
        dialect="mongodb",
        mongo_database="corp",
        connection_url_env="MONGO_URL",
        allowed_tables=["employees"],
        mask_literal="***MASKED***",
    )
    adapter = MongoDBAdapter(cfg, "mongodb://localhost:27017/corp")
    user = make_user("eng_alice", ["engineer"], department="Engineering")

    # find with bound placeholder, blocked `ssn`, masked `phone`
    find_spec = {"operation": "find", "collection": "employees", "filter": {"department": ":user_department"}, "limit": 10}
    res = await adapter.execute((find_spec, {"ssn"}, {"phone"}), {"user_department": "Engineering"}, user, ["engineer"])
    assert fake_coll.last_filter == {"department": "Engineering"}
    assert len(res.rows) == 2
    assert all("ssn" not in r for r in res.rows)
    assert all(r["phone"] == "***MASKED***" for r in res.rows)

    # count
    count_spec = {"operation": "count", "collection": "employees", "filter": {"department": ":user_department"}, "limit": 100}
    c_res = await adapter.execute((count_spec, set(), set()), {"user_department": "Engineering"}, user, ["engineer"])
    assert c_res.rows == [{"count": 2}]

    # aggregate
    agg_spec = {"operation": "aggregate", "collection": "employees", "pipeline": [{"$match": {"department": ":user_department"}}], "limit": 10}
    a_res = await adapter.execute((agg_spec, set(), set()), {"user_department": "Engineering"}, user, ["engineer"])
    assert a_res.rows == [{"department": "Engineering", "total": 2}]

    # introspect & ping & close
    schema = await adapter.introspect()
    assert "employees" in schema and any(c.name == "full_name" for c in schema["employees"])
    assert await adapter.ping() is True
    await adapter.close()
