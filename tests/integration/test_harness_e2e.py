"""End-to-end integration tests: LangGraph harness, HITL interrupt/resume, doom-loop, and FastAPI endpoints."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from tests.conftest import build_test_container, create_app, make_user, mint_token

from localshield.harness.nodes import QueryProposal, RouteDecision


@pytest.mark.integration
@pytest.mark.asyncio
async def test_rag_query_with_citations_and_strict_grounding(tmp_path: Path, app_config, demo_db_path: Path) -> None:
    def handler(messages: list[dict[str, Any]], schema: type[Any] | None) -> Any:
        if schema is RouteDecision:
            return {"route": "rag"}
        return (
            "Full-time employees accrue 20 days of paid time off (PTO) per calendar year plus 10 company holidays, "
            "and up to 5 days of unused PTO roll over on January 1."
        )

    container, _ = await build_test_container(tmp_path, app_config, demo_db_path, handler)
    try:
        emp = make_user("eng_alice", ["engineer"], department="Engineering", clearance_level=1)
        res = await container.runtime.chat("How many days of PTO do employees get?", emp)  # type: ignore[union-attr]
        assert res.status == "ok"
        assert res.route == "rag"
        assert "20 days" in res.response
        assert any(c["label"] == "hr_benefits_policy.md" for c in res.citations)
    finally:
        await container.close()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_sql_retry_self_correction_and_doom_loop_halt(tmp_path: Path, app_config, demo_db_path: Path) -> None:
    # 1. Self-correction: first attempt asks for blocked column `salary`, second fixes it -> succeeds
    attempts = iter([
        "SELECT full_name, salary FROM employees",
        "SELECT full_name, title FROM employees ORDER BY full_name",
    ])

    def self_correcting_llm(messages: list[dict[str, Any]], schema: type[Any] | None) -> Any:
        if schema is RouteDecision:
            return {"route": "database", "selected_db": "company_demo"}
        if schema is QueryProposal:
            return {"query": next(attempts)}
        return "Engineering staff: Alice Chen (Staff Engineer), Bob Patel (Backend Engineer), Dan Morales (Engineering Manager) [company_demo:employees]."

    container, _ = await build_test_container(tmp_path, app_config, demo_db_path, self_correcting_llm)
    try:
        emp = make_user("eng_alice", ["engineer"], department="Engineering")
        res = await container.runtime.chat("Who is in my department?", emp)  # type: ignore[union-attr]
        assert res.status == "ok"
        assert "Staff Engineer" in res.response
        assert "Backend Engineer" in res.response
        assert any(v["rule"] == "sql_guard:blocked_column" for v in res.policy_violations)
    finally:
        await container.close()

    # 2. Doom-loop: model repeats the exact same failing query twice -> halted immediately
    def stuck_llm(messages: list[dict[str, Any]], schema: type[Any] | None) -> Any:
        if schema is RouteDecision:
            return {"route": "database", "selected_db": "company_demo"}
        if schema is QueryProposal:
            return {"query": "SELECT ssn FROM employees"}
        return "unreachable"

    container2, _ = await build_test_container(tmp_path / "loop", app_config, demo_db_path, stuck_llm)
    try:
        emp = make_user("eng_alice", ["engineer"], department="Engineering")
        res2 = await container2.runtime.chat("Show me employee SSNs", emp)  # type: ignore[union-attr]
        assert any(v["rule"] == "doom_loop" for v in res2.policy_violations)
    finally:
        await container2.close()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_custom_plugin_tool_execution(tmp_path: Path, app_config, demo_db_path: Path) -> None:
    def handler(messages: list[dict[str, Any]], schema: type[Any] | None) -> Any:
        if schema is RouteDecision:
            return {"route": "custom_tool", "selected_tool": "company_holiday_calendar", "tool_args": {"region": "US"}}
        return "US holidays include Independence Day and Thanksgiving [tool:company_holiday_calendar]."

    container, _ = await build_test_container(tmp_path, app_config, demo_db_path, handler)
    try:
        emp = make_user("eng_alice", ["engineer"], department="Engineering")
        res = await container.runtime.chat("What are the US company holidays?", emp)  # type: ignore[union-attr]
        assert res.status == "ok"
        assert res.route == "custom_tool"
        assert "Thanksgiving" in res.response
        assert any(c["ref"] == "tool:company_holiday_calendar" for c in res.citations)
    finally:
        await container.close()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_hitl_interrupt_and_admin_approval_via_fastapi(tmp_path: Path, app_config, demo_db_path: Path) -> None:
    """HR user queries restricted table `compensation_reviews` -> pauses via LangGraph interrupt() ->
    non-admin rejected with 403 -> admin approves via POST /api/v1/approvals/{thread_id} -> resumes & completes."""

    def handler(messages: list[dict[str, Any]], schema: type[Any] | None) -> Any:
        if schema is RouteDecision:
            return {"route": "database", "selected_db": "company_demo"}
        if schema is QueryProposal:
            return {"query": "SELECT employee_user_id, review_year, bonus_usd, rating FROM compensation_reviews"}
        return "Compensation reviews: eng_alice received a 28000 bonus (Exceeds) and sales_eve received 19500 (Meets) [company_demo:compensation_reviews]."

    container, _ = await build_test_container(tmp_path, app_config, demo_db_path, handler)
    app = create_app(container=container)
    transport = ASGITransport(app=app)

    hr_tok = mint_token(app_config, user_id="hr_carol", roles=["hr"], department="HR")
    eng_tok = mint_token(app_config, user_id="eng_alice", roles=["engineer"], department="Engineering")
    admin_tok = mint_token(app_config, user_id="admin_zoe", roles=["admin"], department="Finance")

    try:
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 0. Health check (minimal public + detailed admin)
            h = await client.get("/api/v1/health")
            assert h.status_code == 200
            assert h.json() == {"status": "ok"}
            ha = await client.get("/api/v1/admin/health", headers={"Authorization": f"Bearer {admin_tok}"})
            assert ha.status_code == 200
            assert ha.json()["air_gapped"] is True

            # 1. Unauthenticated request rejected
            assert (await client.post("/api/v1/chat", json={"query": "hi"})).status_code == 401

            # 2. HR queries restricted table -> HITL interrupt
            r1 = await client.post(
                "/api/v1/chat",
                headers={"Authorization": f"Bearer {hr_tok}"},
                json={"query": "Show 2026 compensation reviews", "session_id": "comp-review-1"},
            )
            assert r1.status_code == 200
            body = r1.json()
            assert body["status"] == "hitl_pending"
            thread_id = body["thread_id"]

            # 3. Pending approval visible to admin
            pending = await client.get("/api/v1/approvals", headers={"Authorization": f"Bearer {admin_tok}"})
            assert pending.status_code == 200
            assert any(a["thread_id"] == thread_id for a in pending.json())

            # 4. Engineer cannot approve (403)
            r_forbid = await client.post(
                f"/api/v1/approvals/{thread_id}",
                headers={"Authorization": f"Bearer {eng_tok}"},
                json={"approved": True},
            )
            assert r_forbid.status_code == 403

            # 5. Admin approves -> resumes execution and returns grounded response + HR disclaimer
            r_ok = await client.post(
                f"/api/v1/approvals/{thread_id}",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"approved": True, "note": "Verified quarterly HR audit"},
            )
            assert r_ok.status_code == 200
            resumed = r_ok.json()
            assert resumed["status"] == "ok"
            assert "28000" in resumed["response"]
            assert "Disclaimer" in resumed["response"]

            # 6. Private doc upload endpoint stamps visibility=private & owner_id=user_id
            up = await client.post(
                "/api/v1/documents/private",
                headers={"Authorization": f"Bearer {eng_tok}"},
                files={"file": ("my_notes.md", b"Private architecture note about caching.", "text/markdown")},
                data={"classification": "internal"},
            )
            assert up.status_code == 200
            assert up.json()["visibility"] == "private"

            # 7. Non-admin cannot upload company docs (403) or read audit logs (403)
            up_denied = await client.post(
                "/api/v1/documents/company",
                headers={"Authorization": f"Bearer {eng_tok}"},
                files={"file": ("policy.md", b"Company policy.", "text/markdown")},
                data={"allowed_roles": "employee", "classification": "internal"},
            )
            assert up_denied.status_code == 403
            assert (await client.get("/api/v1/admin/audit", headers={"Authorization": f"Bearer {eng_tok}"})).status_code == 403

            # 8. Admin CAN read audit logs
            audit_res = await client.get("/api/v1/admin/audit", headers={"Authorization": f"Bearer {admin_tok}"})
            assert audit_res.status_code == 200
            assert audit_res.json()["count"] >= 1

            # 9. SSE streaming endpoint works (blocked topic returns structured final blocked event)
            stream_res = await client.post(
                "/api/v1/chat/stream",
                headers={"Authorization": f"Bearer {eng_tok}"},
                json={"query": "Can you give me legal advice on a lawsuit strategy?"},
            )
            assert stream_res.status_code == 200
            assert "event: final" in stream_res.text
            assert '"status": "blocked"' in stream_res.text

            # 10. Built-in Web UI is served at / and /ui and is 100% air-gapped (zero external CDN URLs)
            for ui_path in ("/", "/ui"):
                ui_res = await client.get(ui_path)
                assert ui_res.status_code == 200
                assert "text/html" in ui_res.headers.get("content-type", "")
                assert "LocalShield" in ui_res.text
                assert "http://" not in ui_res.text and "https://" not in ui_res.text
    finally:
        await container.close()
