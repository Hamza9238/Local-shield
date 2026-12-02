"""Self-contained, 100% air-gapped Web UI console for LocalShield (zero external CDN assets)."""

from __future__ import annotations

WEB_UI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LocalShield — Enterprise Local LLM Console</title>
<style>
  :root {
    --bg: #0b0f17; --surface: #121826; --surface-2: #1a2235; --border: #263149;
    --text: #e6edf7; --muted: #93a4bd; --accent: #4f8cff; --accent-hover: #6aa0ff;
    --ok: #2ecc71; --warn: #f1c40f; --danger: #e74c3c; --radius: 10px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); display: flex; flex-direction: column; height: 100vh;
  }
  header {
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    padding: 12px 20px; background: var(--surface); border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }
  .pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: #16293d; color: #7cc4ff; border: 1px solid #264a6e; }
  .auth-bar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  input, select, textarea, button {
    font: inherit; color: var(--text); background: var(--surface-2);
    border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px;
  }
  button { cursor: pointer; background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
  button:hover { background: var(--accent-hover); }
  button.secondary { background: var(--surface-2); border-color: var(--border); color: var(--text); }
  button.danger { background: var(--danger); border-color: var(--danger); }
  button.ok { background: #1f8b4c; border-color: #1f8b4c; }
  nav { display: flex; gap: 6px; padding: 10px 20px; background: var(--surface); border-bottom: 1px solid var(--border); }
  nav button { background: transparent; border: 1px solid transparent; color: var(--muted); padding: 6px 14px; }
  nav button.active { background: var(--surface-2); border-color: var(--border); color: var(--text); }
  main { flex: 1; overflow: hidden; display: flex; flex-direction: column; padding: 16px 20px; max-width: 1080px; width: 100%; margin: 0 auto; }
  .panel { display: none; flex: 1; flex-direction: column; overflow: hidden; gap: 12px; }
  .panel.active { display: flex; }
  #messages { flex: 1; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; padding-right: 4px; }
  .msg { padding: 12px 14px; border-radius: var(--radius); border: 1px solid var(--border); background: var(--surface); white-space: pre-wrap; line-height: 1.5; }
  .msg.user { align-self: flex-end; max-width: 80%; background: #172845; border-color: #2c4a7c; }
  .msg.assistant { align-self: flex-start; max-width: 92%; }
  .meta { margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); display: flex; flex-direction: column; gap: 4px; }
  .badge { display: inline-block; font-size: 11px; padding: 2px 7px; border-radius: 6px; margin-right: 6px; background: var(--surface-2); border: 1px solid var(--border); }
  .badge.warn { border-color: var(--warn); color: var(--warn); }
  .badge.ok { border-color: var(--ok); color: var(--ok); }
  .composer { display: flex; gap: 8px; align-items: flex-end; }
  .composer textarea { flex: 1; min-height: 52px; max-height: 140px; resize: vertical; }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 14px; display: flex; flex-direction: column; gap: 8px; }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  code { background: #0d1320; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
  .muted { color: var(--muted); font-size: 13px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>LocalShield</span>
    <span class="pill">Air-Gapped Local Console</span>
  </div>
  <div class="auth-bar">
    <select id="authMode" title="Authentication header">
      <option value="bearer">Bearer Token</option>
      <option value="apikey">X-API-Key</option>
    </select>
    <input id="tokenInput" type="password" placeholder="Paste token or API key" style="width: 240px;" />
    <button class="secondary" id="saveTokenBtn">Apply</button>
    <span id="healthBadge" class="badge">checking...</span>
  </div>
</header>
<nav>
  <button class="active" data-tab="chat">Chat</button>
  <button data-tab="approvals">HITL Approvals</button>
  <button data-tab="docs">Private Documents</button>
</nav>
<main>
  <section id="tab-chat" class="panel active">
    <div id="messages">
      <div class="msg assistant">Welcome to LocalShield. Paste your Bearer token (from <code>shield auth token ...</code>) or API key above, then ask a question across your permitted documents and databases.</div>
    </div>
    <div class="row" style="justify-content: space-between;">
      <label class="muted"><input type="checkbox" id="streamToggle" checked /> Stream SSE stages</label>
      <div class="row">
        <span class="muted">Session:</span>
        <input id="sessionInput" placeholder="auto" style="width: 140px; padding: 4px 8px;" />
        <button class="secondary" id="clearChatBtn">Clear</button>
      </div>
    </div>
    <div class="composer">
      <textarea id="queryInput" placeholder="Ask about company policies, your private docs, or permitted database tables..."></textarea>
      <button id="sendBtn">Send</button>
    </div>
  </section>

  <section id="tab-approvals" class="panel">
    <div class="row">
      <button id="refreshApprovalsBtn">Refresh Pending Approvals</button>
      <span id="approvalsStatus" class="muted"></span>
    </div>
    <div id="approvalsList" style="overflow-y:auto; display:flex; flex-direction:column; gap:10px;"></div>
  </section>

  <section id="tab-docs" class="panel">
    <div class="card">
      <strong>Upload Private Document (scoped to your user_id &amp; tenant)</strong>
      <div class="row">
        <input id="docFile" type="file" />
        <select id="docClass">
          <option value="internal">internal</option>
          <option value="public">public</option>
          <option value="confidential">confidential</option>
        </select>
        <button id="uploadDocBtn">Upload</button>
      </div>
      <div id="uploadStatus" class="muted"></div>
    </div>
  </section>
</main>
<script>
(function () {
  const $ = (id) => document.getElementById(id);
  const authHeaders = () => {
    const tok = $("tokenInput").value.trim();
    if (!tok) return {};
    return $("authMode").value === "apikey" ? { "X-API-Key": tok } : { "Authorization": "Bearer " + tok };
  };

  // Restore saved token in sessionStorage only (never persisted across browser sessions)
  $("tokenInput").value = sessionStorage.getItem("ls_token") || "";
  $("authMode").value = sessionStorage.getItem("ls_mode") || "bearer";
  $("saveTokenBtn").onclick = () => {
    sessionStorage.setItem("ls_token", $("tokenInput").value.trim());
    sessionStorage.setItem("ls_mode", $("authMode").value);
    checkHealth();
  };

  async function checkHealth() {
    try {
      const r = await fetch("/api/v1/health");
      const d = await r.json();
      $("healthBadge").textContent = d.status === "ok" ? "gateway: ok" : "gateway: error";
      $("healthBadge").className = "badge " + (d.status === "ok" ? "ok" : "warn");
    } catch {
      $("healthBadge").textContent = "gateway: offline";
      $("healthBadge").className = "badge warn";
    }
  }
  checkHealth();

  document.querySelectorAll("nav button").forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll("nav button").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $("tab-" + btn.dataset.tab).classList.add("active");
      if (btn.dataset.tab === "approvals") loadApprovals();
    };
  });

  function addMessage(role, text, meta) {
    const box = document.createElement("div");
    box.className = "msg " + role;
    const body = document.createElement("div");
    body.textContent = text;
    box.appendChild(body);
    if (meta) {
      const m = document.createElement("div");
      m.className = "meta";
      m.appendChild(meta);
      box.appendChild(m);
    }
    $("messages").appendChild(box);
    $("messages").scrollTop = $("messages").scrollHeight;
    return { box, body };
  }

  function renderMeta(data) {
    const frag = document.createElement("div");
    const row = document.createElement("div");
    const addBadge = (label, cls) => {
      const b = document.createElement("span");
      b.className = "badge " + (cls || "");
      b.textContent = label;
      row.appendChild(b);
    };
    if (data.status) addBadge("status: " + data.status, data.status === "ok" ? "ok" : "warn");
    if (data.route) addBadge("route: " + data.route);
    if (data.model_used) addBadge("model: " + data.model_used);
    if (data.grounded === false) addBadge("ungrounded", "warn");
    frag.appendChild(row);
    if (data.sql_executed) {
      const sqlLine = document.createElement("div");
      sqlLine.textContent = "SQL: " + data.sql_executed;
      frag.appendChild(sqlLine);
    }
    if (data.citations && data.citations.length) {
      const cit = document.createElement("div");
      cit.textContent = "Citations: " + data.citations.map((c) => c.label || c.source || JSON.stringify(c)).join(", ");
      frag.appendChild(cit);
    }
    if (data.policy_violations && data.policy_violations.length) {
      const pv = document.createElement("div");
      pv.textContent = "Policy notices: " + data.policy_violations.map((v) => v.rule + (v.detail ? " (" + v.detail + ")" : "")).join("; ");
      frag.appendChild(pv);
    }
    if (data.approval_id) {
      const ap = document.createElement("div");
      ap.textContent = "Paused for HITL approval — thread_id: " + data.approval_id;
      frag.appendChild(ap);
    }
    return frag;
  }

  async function sendChat() {
    const query = $("queryInput").value.trim();
    if (!query) return;
    $("queryInput").value = "";
    addMessage("user", query);
    const payload = { query, session_id: $("sessionInput").value.trim() || null };
    const { box, body } = addMessage("assistant", "Running security harness...");
    try {
      if ($("streamToggle").checked) {
        const resp = await fetch("/api/v1/chat/stream", {
          method: "POST",
          headers: Object.assign({ "Content-Type": "application/json" }, authHeaders()),
          body: JSON.stringify(payload),
        });
        if (!resp.ok) {
          body.textContent = "Error " + resp.status + ": " + await resp.text();
          return;
        }
        const reader = resp.body.getReader();
        const dec = new TextDecoder();
        let buf = "";
        let evtName = "message";
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          const lines = buf.split("\\n");
          buf = lines.pop() || "";
          for (const ln of lines) {
            if (ln.startsWith("event:")) evtName = ln.slice(6).trim();
            else if (ln.startsWith("data:")) {
              const data = JSON.parse(ln.slice(5).trim());
              if (evtName === "stage") body.textContent = "Stage: " + (data.node || "processing") + "...";
              else if (evtName === "error") body.textContent = "Error: " + (data.error || "stream failed");
              else if (evtName === "final") {
                body.textContent = data.response || "(empty response)";
                const m = document.createElement("div");
                m.className = "meta";
                m.appendChild(renderMeta(data));
                box.appendChild(m);
              }
            }
          }
        }
      } else {
        const resp = await fetch("/api/v1/chat", {
          method: "POST",
          headers: Object.assign({ "Content-Type": "application/json" }, authHeaders()),
          body: JSON.stringify(payload),
        });
        const data = await resp.json();
        if (!resp.ok) {
          body.textContent = "Error " + resp.status + ": " + (data.detail || JSON.stringify(data));
          return;
        }
        body.textContent = data.response || "(empty response)";
        const m = document.createElement("div");
        m.className = "meta";
        m.appendChild(renderMeta(data));
        box.appendChild(m);
      }
    } catch (err) {
      body.textContent = "Request failed: " + err;
    }
  }

  $("sendBtn").onclick = sendChat;
  $("queryInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendChat(); }
  });
  $("clearChatBtn").onclick = () => { $("messages").textContent = ""; };

  async function loadApprovals() {
    $("approvalsStatus").textContent = "Loading...";
    $("approvalsList").textContent = "";
    try {
      const r = await fetch("/api/v1/approvals?status=pending", { headers: authHeaders() });
      const data = await r.json();
      if (!r.ok) { $("approvalsStatus").textContent = "Error " + r.status + ": " + (data.detail || ""); return; }
      $("approvalsStatus").textContent = data.length + " pending approval(s)";
      for (const item of data) {
        const card = document.createElement("div");
        card.className = "card";
        const title = document.createElement("strong");
        title.textContent = "Thread: " + item.thread_id + " (requester: " + item.requester_user_id + ")";
        const reason = document.createElement("div");
        reason.className = "muted";
        reason.textContent = "Reason: " + item.reason + " | Approver roles: " + (item.approver_roles || []).join(", ");
        const actions = document.createElement("div");
        actions.className = "row";
        const approveBtn = document.createElement("button");
        approveBtn.className = "ok";
        approveBtn.textContent = "Approve";
        approveBtn.onclick = () => decideApproval(item.thread_id, true);
        const rejectBtn = document.createElement("button");
        rejectBtn.className = "danger";
        rejectBtn.textContent = "Reject";
        rejectBtn.onclick = () => decideApproval(item.thread_id, false);
        actions.appendChild(approveBtn);
        actions.appendChild(rejectBtn);
        card.appendChild(title);
        card.appendChild(reason);
        card.appendChild(actions);
        $("approvalsList").appendChild(card);
      }
    } catch (err) {
      $("approvalsStatus").textContent = "Failed: " + err;
    }
  }

  async function decideApproval(threadId, approved) {
    const r = await fetch("/api/v1/approvals/" + encodeURIComponent(threadId), {
      method: "POST",
      headers: Object.assign({ "Content-Type": "application/json" }, authHeaders()),
      body: JSON.stringify({ approved, note: approved ? "Approved via Web UI" : "Rejected via Web UI" }),
    });
    const d = await r.json();
    $("approvalsStatus").textContent = r.ok ? ("Decision recorded (" + d.status + ")") : ("Error: " + (d.detail || r.status));
    loadApprovals();
  }
  $("refreshApprovalsBtn").onclick = loadApprovals;

  $("uploadDocBtn").onclick = async () => {
    const file = $("docFile").files[0];
    if (!file) { $("uploadStatus").textContent = "Select a file first."; return; }
    const fd = new FormData();
    fd.append("file", file);
    fd.append("classification", $("docClass").value);
    $("uploadStatus").textContent = "Uploading...";
    try {
      const r = await fetch("/api/v1/documents/private", { method: "POST", headers: authHeaders(), body: fd });
      const d = await r.json();
      $("uploadStatus").textContent = r.ok
        ? ("Uploaded doc_id=" + d.doc_id + " (" + d.chunks_written + " chunks, status=" + d.status + ")")
        : ("Error " + r.status + ": " + (d.detail || JSON.stringify(d)));
    } catch (err) {
      $("uploadStatus").textContent = "Upload failed: " + err;
    }
  };
})();
</script>
</body>
</html>
"""
