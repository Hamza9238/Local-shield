"""Self-contained, 100% air-gapped Apple-inspired Web UI console for LocalShield (zero external CDN assets)."""

from __future__ import annotations

WEB_UI_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LocalShield — Enterprise Local LLM Console</title>
<style>
  :root {
    color-scheme: dark;
    --ease-spring: cubic-bezier(0.22, 1, 0.36, 1);
    --ease-smooth: cubic-bezier(0.4, 0, 0.2, 1);
    --bg: #05070d;
    --bg-mesh-1: rgba(56, 132, 255, 0.16);
    --bg-mesh-2: rgba(139, 92, 246, 0.13);
    --bg-mesh-3: rgba(16, 185, 129, 0.08);
    --glass: rgba(18, 22, 33, 0.82);
    --glass-strong: rgba(24, 30, 44, 0.94);
    --surface: rgba(255, 255, 255, 0.055);
    --surface-hover: rgba(255, 255, 255, 0.10);
    --input-bg: #111623;
    --code-bg: #0c101b;
    --border: rgba(255, 255, 255, 0.11);
    --border-strong: rgba(255, 255, 255, 0.20);
    --text: #f5f7fb;
    --muted: #b8c2d4;
    --accent: #0a84ff;
    --accent-text: #64b5ff;
    --accent-soft: rgba(10, 132, 255, 0.18);
    --ok: #1f9d4c;
    --ok-text: #4ade80;
    --ok-soft: rgba(48, 209, 88, 0.16);
    --warn: #d97706;
    --warn-text: #fde047;
    --warn-soft: rgba(255, 214, 10, 0.16);
    --danger: #e03131;
    --danger-text: #ff7b72;
    --danger-soft: rgba(255, 69, 58, 0.16);
    --shadow-lg: 0 24px 60px rgba(0, 0, 0, 0.45), 0 1px 0 rgba(255, 255, 255, 0.06) inset;
    --shadow-sm: 0 8px 24px rgba(0, 0, 0, 0.25);
    --radius-xl: 20px;
    --radius-lg: 14px;
    --radius-md: 10px;
    --liquid-highlight: rgba(255, 255, 255, 0.22);
    --liquid-sheen: rgba(255, 255, 255, 0.09);
    --liquid-edge: rgba(255, 255, 255, 0.24);
  }
  [data-theme="light"] {
    color-scheme: light;
    --liquid-highlight: rgba(255, 255, 255, 0.85);
    --liquid-sheen: rgba(255, 255, 255, 0.55);
    --liquid-edge: rgba(255, 255, 255, 0.92);
    --bg: #f5f5f7;
    --bg-mesh-1: rgba(0, 113, 227, 0.10);
    --bg-mesh-2: rgba(124, 58, 237, 0.08);
    --bg-mesh-3: rgba(16, 185, 129, 0.06);
    --glass: rgba(255, 255, 255, 0.84);
    --glass-strong: rgba(255, 255, 255, 0.96);
    --surface: rgba(0, 0, 0, 0.04);
    --surface-hover: rgba(0, 0, 0, 0.075);
    --input-bg: #ffffff;
    --code-bg: #e9edf4;
    --border: rgba(0, 0, 0, 0.10);
    --border-strong: rgba(0, 0, 0, 0.18);
    --text: #141416;
    --muted: #4b5563;
    --accent: #0071e3;
    --accent-text: #005bb5;
    --accent-soft: rgba(0, 113, 227, 0.12);
    --ok: #1b7f3b;
    --ok-text: #166534;
    --ok-soft: rgba(36, 138, 61, 0.13);
    --warn: #b45309;
    --warn-text: #92400e;
    --warn-soft: rgba(255, 159, 10, 0.16);
    --danger: #c92a2a;
    --danger-text: #b91c1c;
    --danger-soft: rgba(215, 0, 21, 0.12);
    --shadow-lg: 0 20px 50px rgba(0, 0, 0, 0.08), 0 1px 0 rgba(255, 255, 255, 0.9) inset;
    --shadow-sm: 0 4px 16px rgba(0, 0, 0, 0.05);
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    background:
      radial-gradient(900px 520px at 12% -10%, var(--bg-mesh-1), transparent 60%),
      radial-gradient(760px 480px at 88% 0%, var(--bg-mesh-2), transparent 60%),
      radial-gradient(640px 440px at 50% 110%, var(--bg-mesh-3), transparent 60%),
      var(--bg);
    color: var(--text);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    position: relative;
  }

  /* ---- Left-to-Right Theme Wipe (View Transition + Fallback Sweep) ---- */
  ::view-transition-old(root),
  ::view-transition-new(root) {
    animation: none;
    mix-blend-mode: normal;
  }
  ::view-transition-new(root) {
    animation: themeSweepLR 0.68s cubic-bezier(0.22, 1, 0.36, 1) both;
  }
  @keyframes themeSweepLR {
    from { clip-path: inset(0 100% 0 0); }
    to   { clip-path: inset(0 0 0 0); }
  }
  .theme-wipe-edge {
    position: fixed; inset: 0; pointer-events: none; z-index: 9999; opacity: 0;
    background: linear-gradient(90deg, transparent 0%, rgba(10, 132, 255, 0.22) 48%, rgba(255, 255, 255, 0.55) 50%, transparent 56%);
    transform: translateX(-100%);
  }
  .theme-wipe-edge.sweeping {
    opacity: 1;
    animation: edgeGlintLR 0.68s cubic-bezier(0.22, 1, 0.36, 1) forwards;
  }
  @keyframes edgeGlintLR {
    0%   { transform: translateX(-60%); opacity: 0.9; }
    85%  { opacity: 0.75; }
    100% { transform: translateX(110%); opacity: 0; }
  }

  /* ---- Ambient Liquid Orbs behind Frosted Glass ---- */
  .liquid-orbs { position: fixed; inset: 0; pointer-events: none; z-index: 0; overflow: hidden; }
  .orb {
    position: absolute; border-radius: 50%; filter: blur(70px); opacity: 0.45;
    animation: orbFloat 18s ease-in-out infinite alternate;
  }
  .orb-1 { width: 420px; height: 420px; top: -120px; left: -80px; background: radial-gradient(circle, rgba(10, 132, 255, 0.42), transparent 70%); }
  .orb-2 { width: 380px; height: 380px; top: 10%; right: -100px; background: radial-gradient(circle, rgba(139, 92, 246, 0.38), transparent 70%); animation-delay: -6s; }
  .orb-3 { width: 340px; height: 340px; bottom: -110px; left: 38%; background: radial-gradient(circle, rgba(48, 209, 88, 0.28), transparent 70%); animation-delay: -11s; }
  @keyframes orbFloat {
    0%   { transform: translate(0, 0) scale(1); }
    50%  { transform: translate(32px, 22px) scale(1.08); }
    100% { transform: translate(-24px, 36px) scale(0.95); }
  }
  header, .nav-wrap, main { position: relative; z-index: 2; }

  /* ---- Frosted Header ---- */
  header {
    display: flex; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap;
    padding: 12px 24px;
    background: var(--glass);
    backdrop-filter: saturate(180%) blur(24px);
    -webkit-backdrop-filter: saturate(180%) blur(24px);
    border-bottom: 1px solid var(--border);
    z-index: 20;
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand-mark {
    width: 30px; height: 30px; border-radius: 9px;
    background: linear-gradient(135deg, #0a84ff, #5e5ce6);
    display: grid; place-items: center;
    box-shadow: 0 6px 18px rgba(10, 132, 255, 0.35);
    color: #fff; font-weight: 700; font-size: 14px;
  }
  .brand-title { font-weight: 650; font-size: 16px; letter-spacing: -0.02em; }
  .pill {
    font-size: 11px; font-weight: 600; letter-spacing: 0.01em;
    padding: 3px 9px; border-radius: 999px;
    background: var(--accent-soft); color: var(--accent-text);
    border: 1px solid rgba(10, 132, 255, 0.26);
  }
  .pill.ok { background: var(--ok-soft); color: var(--ok-text); border-color: rgba(48, 209, 88, 0.30); }
  .pill.warn { background: var(--warn-soft); color: var(--warn-text); border-color: rgba(255, 214, 10, 0.30); }
  .pill.danger { background: var(--danger-soft); color: var(--danger-text); border-color: rgba(255, 69, 58, 0.30); }
  .auth-bar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }

  /* ---- Inputs & Buttons with Spring Micro-Interaction ---- */
  input, select, textarea, button {
    font: inherit; color: var(--text);
    border-radius: var(--radius-md);
    transition: transform 0.22s var(--ease-spring), background 0.22s var(--ease-smooth),
                border-color 0.22s var(--ease-smooth), box-shadow 0.22s var(--ease-smooth);
  }
  input, select, textarea {
    background: var(--input-bg); color: var(--text); border: 1px solid var(--border-strong); padding: 8px 12px; outline: none;
  }
  option { background-color: var(--input-bg); color: var(--text); }
  input::placeholder, textarea::placeholder { color: var(--muted); opacity: 0.85; }
  input:focus, select:focus, textarea:focus {
    border-color: var(--accent);
    box-shadow: 0 0 0 3.5px var(--accent-soft);
  }
  button {
    cursor: pointer; padding: 8px 14px; font-weight: 550; font-size: 13px;
    background: var(--accent); border: 1px solid transparent; color: #fff;
    box-shadow: 0 4px 14px rgba(10, 132, 255, 0.26);
  }
  button:hover { transform: translateY(-1px); filter: brightness(1.06); }
  button:active { transform: scale(0.97); }
  button.secondary {
    background: var(--surface); border: 1px solid var(--border); color: var(--text); box-shadow: none;
  }
  button.secondary:hover { background: var(--surface-hover); border-color: var(--border-strong); }
  button.ok { background: var(--ok); color: #fff; box-shadow: 0 4px 14px rgba(48, 209, 88, 0.24); }
  button.danger { background: var(--danger); color: #fff; box-shadow: 0 4px 14px rgba(255, 69, 58, 0.24); }
  button.ghost { background: transparent; border: none; color: var(--muted); box-shadow: none; padding: 6px 10px; }
  button.ghost:hover { color: var(--text); background: var(--surface); }

  /* ---- Apple Sliding Segmented Control Nav ---- */
  .nav-wrap {
    display: flex; justify-content: center; padding: 12px 20px 6px; z-index: 15;
  }
  .segmented {
    position: relative; display: inline-flex; gap: 2px; padding: 4px;
    background: var(--glass); border: 1px solid var(--border); border-radius: 14px;
    backdrop-filter: saturate(180%) blur(20px); box-shadow: var(--shadow-sm);
    max-width: 100%; overflow-x: auto;
  }
  .seg-indicator {
    position: absolute; top: 4px; left: 4px; height: calc(100% - 8px);
    background: var(--glass-strong); border: 1px solid var(--border-strong);
    border-radius: 10px; box-shadow: 0 4px 12px rgba(0, 0, 0, 0.2);
    transition: transform 0.38s var(--ease-spring), width 0.38s var(--ease-spring);
    pointer-events: none; z-index: 0;
  }
  .segmented button {
    position: relative; z-index: 1; background: transparent; border: none; box-shadow: none;
    color: var(--muted); padding: 7px 14px; font-size: 13px; font-weight: 550; white-space: nowrap;
  }
  .segmented button:hover { transform: none; color: var(--text); filter: none; }
  .segmented button.active { color: var(--text); }

  /* ---- Main Container & Staggered Panel Animations ---- */
  main {
    flex: 1; overflow: hidden; display: flex; flex-direction: column;
    padding: 12px 24px 20px; max-width: 1180px; width: 100%; margin: 0 auto;
  }
  .panel { display: none; flex: 1; flex-direction: column; overflow-y: auto; gap: 16px; padding: 4px 2px 16px; }
  .panel.active { display: flex; animation: panelIn 0.42s var(--ease-spring) both; }
  @keyframes panelIn {
    from { opacity: 0; transform: translateY(12px) scale(0.992); }
    to { opacity: 1; transform: translateY(0) scale(1); }
  }
  .card {
    position: relative;
    overflow: hidden;
    background: linear-gradient(155deg, var(--liquid-sheen), var(--glass) 48%, var(--glass));
    backdrop-filter: saturate(200%) blur(28px);
    -webkit-backdrop-filter: saturate(200%) blur(28px);
    border: 1px solid var(--border);
    border-top-color: var(--liquid-edge);
    border-radius: var(--radius-xl);
    padding: 18px 20px;
    box-shadow: var(--shadow-sm), 0 1px 0 var(--liquid-highlight) inset;
    display: flex; flex-direction: column; gap: 10px;
    transition: transform 0.34s var(--ease-spring), border-color 0.25s var(--ease-smooth), box-shadow 0.34s var(--ease-spring);
  }
  .card::before {
    content: "";
    position: absolute; inset: 0; pointer-events: none; opacity: 0;
    background: radial-gradient(320px circle at var(--mx, 50%) var(--my, 50%), var(--liquid-highlight), transparent 65%);
    transition: opacity 0.35s var(--ease-smooth);
  }
  .card:hover::before { opacity: 0.7; }
  .card:hover { border-color: var(--border-strong); transform: translateY(-2px); box-shadow: var(--shadow-lg), 0 1px 0 var(--liquid-highlight) inset; }
  .card > * { position: relative; z-index: 1; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 16px; }
  .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; }
  .hero {
    position: relative; overflow: hidden;
    display: flex; align-items: center; justify-content: space-between; gap: 20px; flex-wrap: wrap;
    padding: 22px 24px;
    background: linear-gradient(135deg, var(--liquid-sheen), var(--glass-strong) 45%, var(--glass));
    backdrop-filter: saturate(210%) blur(32px);
    -webkit-backdrop-filter: saturate(210%) blur(32px);
    border: 1px solid var(--border-strong); border-top-color: var(--liquid-edge);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-lg), 0 1px 0 var(--liquid-highlight) inset;
  }
  h2 { margin: 0; font-size: 21px; font-weight: 650; letter-spacing: -0.028em; }
  h3 { margin: 0; font-size: 15px; font-weight: 620; letter-spacing: -0.015em; }
  .muted { color: var(--muted); font-size: 13px; line-height: 1.5; }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .between { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  .kpi-val { font-size: 30px; font-weight: 700; letter-spacing: -0.03em; line-height: 1.1; }
  .kpi-label { font-size: 12px; color: var(--muted); font-weight: 550; text-transform: uppercase; letter-spacing: 0.04em; }

  /* ---- SVG Ring & Interactive Chart Animations ---- */
  .ring-wrap { position: relative; width: 92px; height: 92px; flex-shrink: 0; cursor: pointer; transition: transform 0.38s var(--ease-spring); }
  .ring-wrap:hover { transform: scale(1.06); }
  .ring-wrap:active { transform: scale(0.95); }
  .ring-wrap.pulse { animation: ringPop 0.65s var(--ease-spring); }
  @keyframes ringPop {
    0% { transform: scale(1); }
    40% { transform: scale(1.12); filter: drop-shadow(0 0 18px rgba(10, 132, 255, 0.55)); }
    100% { transform: scale(1); }
  }
  .ring-wrap svg { transform: rotate(-90deg); width: 92px; height: 92px; }
  .ring-bg { fill: none; stroke: var(--border-strong); stroke-width: 7; }
  .ring-fg {
    fill: none; stroke: var(--accent); stroke-width: 7; stroke-linecap: round;
    transition: stroke-dashoffset 0.9s var(--ease-spring);
  }
  .ring-label {
    position: absolute; inset: 0; display: grid; place-items: center;
    font-size: 17px; font-weight: 700; letter-spacing: -0.02em;
  }
  .bar-chart { display: flex; align-items: flex-end; gap: 6px; height: 122px; padding: 10px 4px 4px; }
  .bar {
    position: relative; flex: 1; min-width: 10px; border-radius: 8px 8px 3px 3px; cursor: pointer;
    background: linear-gradient(180deg, #38a0ff, rgba(10, 132, 255, 0.35));
    box-shadow: 0 1px 0 rgba(255, 255, 255, 0.35) inset;
    transform-origin: bottom;
    animation: barGrow 0.65s var(--ease-spring) both;
    transition: transform 0.34s var(--ease-spring), filter 0.25s, opacity 0.25s, box-shadow 0.3s;
  }
  .bar.blocked { background: linear-gradient(180deg, #ff5c52, rgba(255, 69, 58, 0.35)); }
  .bar.pending { background: linear-gradient(180deg, #ffd60a, rgba(255, 214, 10, 0.35)); }
  .bar:hover { filter: brightness(1.18); transform: scaleY(1.06) translateY(-2px); }
  .bar-chart.has-selection .bar:not(.selected) { opacity: 0.42; }
  .bar.selected {
    transform: scaleY(1.09) scaleX(1.08) translateY(-4px);
    box-shadow: 0 0 0 2px var(--liquid-edge), 0 10px 24px rgba(10, 132, 255, 0.45);
    animation: barSelectPop 0.45s var(--ease-spring);
  }
  @keyframes barSelectPop {
    0%   { transform: scaleY(0.92) scaleX(0.96); }
    50%  { transform: scaleY(1.14) scaleX(1.12) translateY(-6px); }
    100% { transform: scaleY(1.09) scaleX(1.08) translateY(-4px); }
  }
  @keyframes barGrow { from { transform: scaleY(0.05); opacity: 0.3; } to { transform: scaleY(1); opacity: 1; } }
  .chart-detail {
    margin-top: 8px; padding: 12px 14px; border-radius: var(--radius-lg);
    background: linear-gradient(135deg, var(--liquid-sheen), var(--surface));
    border: 1px solid var(--border-strong); border-top-color: var(--liquid-edge);
    backdrop-filter: blur(18px);
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    animation: detailSlide 0.38s var(--ease-spring) both;
  }
  @keyframes detailSlide {
    from { opacity: 0; transform: translateY(8px) scale(0.98); }
    to   { opacity: 1; transform: translateY(0) scale(1); }
  }
  .route-pill { cursor: pointer; transition: transform 0.25s var(--ease-spring), box-shadow 0.25s; }
  .route-pill:hover { transform: translateY(-2px) scale(1.04); }
  .route-pill:active { transform: scale(0.95); }
  .route-pill.active { background: var(--accent); color: #fff; border-color: transparent; box-shadow: 0 6px 18px rgba(10, 132, 255, 0.35); }
  tr.row-highlight td { background: var(--accent-soft); transition: background 0.35s var(--ease-smooth); }

  /* ---- Checklist & Status Dots ---- */
  .step-item {
    display: flex; align-items: flex-start; gap: 12px; padding: 12px 14px;
    border-radius: var(--radius-lg); background: var(--surface); border: 1px solid var(--border);
  }
  .dot { width: 10px; height: 10px; border-radius: 50%; margin-top: 5px; flex-shrink: 0; background: var(--muted); }
  .dot.ok { background: var(--ok); box-shadow: 0 0 10px var(--ok); }
  .dot.warn { background: var(--warn); box-shadow: 0 0 10px var(--warn); }
  .dot.danger { background: var(--danger); box-shadow: 0 0 10px var(--danger); }

  /* ---- Drag-and-Drop Glass Zone ---- */
  .dropzone {
    border: 1.5px dashed var(--border-strong); border-radius: var(--radius-xl);
    padding: 34px 20px; text-align: center; cursor: pointer;
    background: var(--surface);
    transition: transform 0.28s var(--ease-spring), border-color 0.25s, background 0.25s, box-shadow 0.28s;
  }
  .dropzone:hover, .dropzone.dragover {
    border-color: var(--accent); background: var(--accent-soft);
    transform: scale(1.008); box-shadow: 0 12px 32px rgba(10, 132, 255, 0.16);
  }

  /* ---- Chat ---- */
  #tab-chat { overflow: hidden; }
  #messages { flex: 1; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; padding: 4px 4px 8px; }
  .msg {
    padding: 13px 16px; border-radius: 16px; border: 1px solid var(--border);
    background: var(--glass); backdrop-filter: blur(16px);
    white-space: pre-wrap; line-height: 1.55; font-size: 14px;
    animation: msgIn 0.34s var(--ease-spring) both;
  }
  @keyframes msgIn { from { opacity: 0; transform: translateY(8px) scale(0.985); } to { opacity: 1; transform: none; } }
  .msg.user {
    align-self: flex-end; max-width: 78%;
    background: linear-gradient(135deg, #0a84ff, #3b6ef8); color: #fff; border-color: transparent;
    box-shadow: 0 10px 26px rgba(10, 132, 255, 0.28);
  }
  .msg.assistant { align-self: flex-start; max-width: 90%; }
  .meta {
    margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--border);
    font-size: 12px; color: var(--muted); display: flex; flex-direction: column; gap: 5px;
  }
  .badge {
    display: inline-flex; align-items: center; font-size: 11px; font-weight: 550;
    padding: 2px 8px; border-radius: 999px; margin-right: 6px;
    background: var(--surface); border: 1px solid var(--border); color: var(--text);
  }
  .badge.ok { border-color: rgba(48, 209, 88, 0.38); color: var(--ok-text); background: var(--ok-soft); }
  .badge.warn { border-color: rgba(255, 214, 10, 0.38); color: var(--warn-text); background: var(--warn-soft); }
  .composer {
    display: flex; gap: 10px; align-items: flex-end; padding: 10px;
    background: var(--glass); border: 1px solid var(--border-strong); border-radius: 16px;
    backdrop-filter: blur(20px);
  }
  .composer textarea {
    flex: 1; min-height: 44px; max-height: 140px; resize: vertical;
    background: transparent; color: var(--text); border: none; box-shadow: none; padding: 6px 8px;
  }
  code, pre {
    font-family: "SF Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    background: var(--code-bg); color: var(--text); padding: 2px 6px; border-radius: 6px; font-size: 12px;
  }
  pre { padding: 12px; overflow-x: auto; margin: 4px 0; border: 1px solid var(--border); white-space: pre-wrap; }

  /* ---- Table & Toast ---- */
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
  .toast {
    position: fixed; top: 72px; right: 24px; z-index: 99;
    padding: 11px 16px; border-radius: 12px;
    background: var(--glass-strong); border: 1px solid var(--border-strong);
    backdrop-filter: blur(20px); box-shadow: var(--shadow-lg);
    font-size: 13px; font-weight: 550;
    transform: translateY(-12px); opacity: 0; pointer-events: none;
    transition: transform 0.35s var(--ease-spring), opacity 0.3s;
  }
  .toast.show { transform: translateY(0); opacity: 1; }
  .hidden { display: none !important; }
</style>
</head>
<body>
<div id="themeWipeEdge" class="theme-wipe-edge"></div>
<div class="liquid-orbs" aria-hidden="true">
  <div class="orb orb-1"></div>
  <div class="orb orb-2"></div>
  <div class="orb orb-3"></div>
</div>
<div id="toast" class="toast"></div>

<header>
  <div class="brand">
    <div class="brand-mark">LS</div>
    <span class="brand-title">LocalShield</span>
    <span class="pill">Air-Gapped</span>
    <span id="demoPill" class="pill ok hidden">Demo Mode</span>
  </div>
  <div class="auth-bar">
    <select id="demoUserSelect" class="hidden" title="Switch demo identity (dev mode only)">
      <option value="">Pick Demo User...</option>
    </select>
    <select id="authMode" title="Authentication header">
      <option value="bearer">Bearer</option>
      <option value="apikey">X-API-Key</option>
    </select>
    <input id="tokenInput" type="password" placeholder="Token (shield dev-token ...)" style="width: 200px;" />
    <button class="secondary" id="saveTokenBtn">Apply</button>
    <span id="healthBadge" class="badge">checking...</span>
    <button class="ghost" id="themeBtn" title="Toggle light/dark theme">Theme</button>
  </div>
</header>

<div class="nav-wrap">
  <nav class="segmented" id="mainNav">
    <div class="seg-indicator" id="segIndicator"></div>
    <button class="active" data-tab="setup">Quick Setup</button>
    <button data-tab="chat">Chat</button>
    <button data-tab="monitor">Usage Monitor</button>
    <button data-tab="docs">Upload Docs</button>
    <button data-tab="databases">Databases</button>
    <button data-tab="approvals">Approvals</button>
    <button data-tab="policies">Policies</button>
  </nav>
</div>

<main>
  <!-- 1. QUICK SETUP -->
  <section id="tab-setup" class="panel active">
    <div class="hero">
      <div style="display:flex; flex-direction:column; gap:6px; max-width:660px;">
        <span class="pill" style="width:fit-content;">Zero-Trust Local LLM Platform</span>
        <h2>Quick Setup &amp; Live Readiness</h2>
        <div class="muted">Configure identity, connect read-only databases, upload ACL-tagged documents, and verify your air-gapped security harness in minutes.</div>
        <div class="row" style="margin-top:6px;">
          <button id="refreshSetupBtn">Refresh Live Status</button>
          <button class="secondary" data-jump="chat">Open Chat</button>
          <button class="secondary" data-jump="databases">Connect Database</button>
          <button class="secondary" data-jump="docs">Upload Documents</button>
        </div>
      </div>
      <div class="ring-wrap" title="Setup readiness">
        <svg viewBox="0 0 88 88">
          <circle class="ring-bg" cx="44" cy="44" r="36"></circle>
          <circle id="setupRing" class="ring-fg" cx="44" cy="44" r="36" stroke-dasharray="226.2" stroke-dashoffset="170"></circle>
        </svg>
        <div id="setupPct" class="ring-label">25%</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <h3>Readiness Checklist</h3>
        <div id="setupChecklist" style="display:flex; flex-direction:column; gap:8px;">
          <div class="step-item"><div class="dot ok" id="chkGateway"></div><div><strong>1. Gateway Online</strong><div class="muted">Air-gapped FastAPI security harness reachable locally.</div></div></div>
          <div class="step-item"><div class="dot warn" id="chkAuth"></div><div><strong>2. Identity Authenticated</strong><div class="muted">Pick a Demo User above (or run <code>shield dev-token --user admin_zoe --roles admin</code>).</div></div></div>
          <div class="step-item"><div class="dot warn" id="chkDb"></div><div><strong>3. Read-Only Database Ready</strong><div class="muted" id="chkDbText">Inspect and introspect allowlisted tables in the Databases tab.</div></div></div>
          <div class="step-item"><div class="dot warn" id="chkDocs"></div><div><strong>4. Knowledge Base &amp; Policies Active</strong><div class="muted" id="chkDocsText">Upload docs or auto-update policies from any company policy document.</div></div></div>
        </div>
      </div>

      <div class="card">
        <h3>Quick CLI Commands</h3>
        <div class="muted">Everything runs locally with zero outbound internet calls.</div>
        <div><strong>Instant no-GPU demo</strong><pre>shield quickstart --demo</pre></div>
        <div><strong>Diagnose local setup &amp; Ollama models</strong><pre>shield doctor</pre></div>
        <div><strong>Mint a development JWT</strong><pre>shield dev-token --user eng_alice --roles engineer --department Engineering</pre></div>
        <div><strong>Auto-update policies from a company doc</strong><pre>shield policy update-from-doc policy.pdf --apply</pre></div>
      </div>
    </div>
  </section>

  <!-- 2. CHAT -->
  <section id="tab-chat" class="panel">
    <div id="messages">
      <div class="msg assistant">Welcome to LocalShield. Pick a Demo User above (in dev mode) or paste a Bearer token from <code>shield dev-token --user eng_alice --roles engineer --department Engineering</code>, then ask about company policies, private documents, or permitted database tables.</div>
    </div>
    <div class="between">
      <label class="muted"><input type="checkbox" id="streamToggle" checked /> Stream live SSE stages</label>
      <div class="row">
        <span class="muted">Session:</span>
        <input id="sessionInput" placeholder="auto" style="width: 140px; padding: 5px 10px;" />
        <button class="secondary" id="clearChatBtn">Clear</button>
      </div>
    </div>
    <div class="composer">
      <textarea id="queryInput" placeholder="Ask about PTO policy, Engineering employees, or compensation reviews (triggers HITL approval)..."></textarea>
      <button id="sendBtn">Send</button>
    </div>
  </section>

  <!-- 3. USAGE MONITOR -->
  <section id="tab-monitor" class="panel">
    <div class="between">
      <div><h2>Usage &amp; Security Monitor</h2><div class="muted">Live tenant-scoped telemetry from the append-only audit log (Admin role required).</div></div>
      <div class="row">
        <span id="monitorStatus" class="muted"></span>
        <button id="refreshMonitorBtn">Refresh Metrics</button>
      </div>
    </div>
    <div class="grid-4">
      <div class="card"><div class="kpi-label">Total Requests</div><div class="kpi-val" id="kpiReqs">0</div></div>
      <div class="card"><div class="kpi-label">Total Tokens</div><div class="kpi-val" id="kpiTokens">0</div></div>
      <div class="card"><div class="kpi-label">Avg Latency</div><div class="kpi-val" id="kpiLatency">0 ms</div></div>
      <div class="card"><div class="kpi-label">Blocked / HITL</div><div class="kpi-val" id="kpiBlocked">0</div></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="between"><h3>Recent Request Latency (click any bar)</h3><span class="muted">Blue = OK · Red = Blocked · Amber = HITL</span></div>
        <div id="latencyBars" class="bar-chart"></div>
        <div id="chartDetail" class="chart-detail hidden"></div>
      </div>
      <div class="card">
        <h3>Route Breakdown (click to filter)</h3>
        <div id="routeBreakdown" class="row muted">Sign in as Admin and click Refresh Metrics to load live breakdown.</div>
      </div>
    </div>
    <div class="card">
      <div class="between">
        <h3>Recent Audit Events</h3>
        <input id="auditFilter" placeholder="Filter by user, route, or status..." style="width: 240px; padding: 6px 10px;" />
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>Time</th><th>User</th><th>Route</th><th>Status</th><th>Tokens</th><th>Latency</th></tr></thead>
          <tbody id="auditTableBody"><tr><td colspan="6" class="muted">No events loaded yet.</td></tr></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- 4. UPLOAD DOCS -->
  <section id="tab-docs" class="panel">
    <div class="between">
      <div><h2>Upload Knowledge Documents</h2><div class="muted">PDF, DOCX, Markdown, TXT, CSV, or JSON — chunked, embedded locally, and stamped with mandatory ACL metadata.</div></div>
    </div>
    <div class="card">
      <div class="row">
        <label class="muted"><input type="radio" name="docScope" value="private" checked /> Private (only you)</label>
        <label class="muted"><input type="radio" name="docScope" value="company" /> Company / Department (Admin / Knowledge Admin)</label>
      </div>
      <div id="dropzone" class="dropzone">
        <div style="font-size:15px; font-weight:600; margin-bottom:4px;">Drop a document here or click to browse</div>
        <div id="dropFileName" class="muted">Supports PDF, DOCX, Markdown, TXT, JSON, CSV (stream-bounded upload)</div>
        <input id="docFile" type="file" class="hidden" />
      </div>
      <div class="row">
        <label class="muted">Classification:
          <select id="docClass">
            <option value="internal">internal</option>
            <option value="public">public</option>
            <option value="confidential">confidential</option>
            <option value="restricted">restricted</option>
          </select>
        </label>
        <label id="companyRolesWrap" class="muted hidden">Allowed roles:
          <input id="docRoles" value="employee,engineer" style="width: 190px;" />
        </label>
        <label id="companyVisWrap" class="muted hidden">Visibility:
          <select id="docVis"><option value="company">company</option><option value="department">department</option></select>
        </label>
        <button id="uploadDocBtn">Upload &amp; Index</button>
      </div>
      <div id="uploadStatus" class="muted"></div>
    </div>
  </section>

  <!-- 5. DATABASES -->
  <section id="tab-databases" class="panel">
    <div class="between">
      <div><h2>Database Connections (Zero Schema Changes)</h2><div class="muted">Every SQL query is AST-rewritten with per-role row filters, column masking, and read-only session enforcement.</div></div>
      <button id="refreshDbBtn">Refresh Databases</button>
    </div>
    <div id="dbStatus" class="muted"></div>
    <div id="dbList" class="grid-2"></div>

    <div class="card">
      <h3>Connect a New Read-Only Database</h3>
      <div class="muted">Generate a validated <code>config/databases.yaml</code> block + <code>.env</code> entry (plaintext passwords are never stored in YAML).</div>
      <div class="row">
        <input id="newDbName" placeholder="name (e.g. erp_pg)" style="width:160px;" />
        <select id="newDbDialect">
          <option value="postgresql">postgresql</option>
          <option value="mysql">mysql</option>
          <option value="sqlite">sqlite</option>
          <option value="mssql">mssql</option>
          <option value="oracle">oracle</option>
          <option value="duckdb">duckdb</option>
          <option value="mongodb">mongodb</option>
        </select>
        <input id="newDbEnv" placeholder="ENV var (e.g. ERP_PG_URL)" style="width:190px;" />
        <input id="newDbTables" placeholder="allowed_tables (comma-sep)" style="width:220px;" />
        <input id="newDbRole" value="engineer" placeholder="role" style="width:120px;" />
        <button id="genDbSnippetBtn">Generate Config</button>
      </div>
      <pre id="dbSnippetOut" class="hidden"></pre>
    </div>
  </section>

  <!-- 6. HITL APPROVALS -->
  <section id="tab-approvals" class="panel">
    <div class="between">
      <div><h2>Human-in-the-Loop Approvals</h2><div class="muted">Inspect the exact database, tables, and validated SQL before approving or rejecting.</div></div>
      <div class="row">
        <span id="approvalsStatus" class="muted"></span>
        <button id="refreshApprovalsBtn">Refresh Queue</button>
      </div>
    </div>
    <div id="approvalsList" style="display:flex; flex-direction:column; gap:12px;"></div>
  </section>

  <!-- 7. POLICY UPDATER -->
  <section id="tab-policies" class="panel">
    <div class="card">
      <h2>Auto-Update Company Policies from Any Document</h2>
      <div class="muted">Upload a policy document (PDF, DOCX, Markdown, TXT, YAML) or paste text. LocalShield extracts blocked topics, secret regex rules, mandatory disclaimers, and PII entities, validates them with Pydantic v2, backs up <code>policies.yaml.bak</code>, and hot-reloads live.</div>
      <div class="row"><input id="policyFile" type="file" /></div>
      <textarea id="policyText" rows="5" placeholder="Or paste new/updated company policy text (e.g. 'Do not discuss unannounced acquisitions. Block secret pattern `CORPSEC-[0-9]{6}`. Mandatory disclaimer for payroll: Confidential HR data.')"></textarea>
      <div class="row">
        <button class="secondary" id="previewPolicyBtn">Preview Policy Changes</button>
        <button class="ok" id="applyPolicyBtn">Apply to Live Policies</button>
        <span id="policyStatus" class="muted"></span>
      </div>
      <pre id="policyPreview" class="hidden"></pre>
    </div>
  </section>
</main>

<script>
(function () {
  const $ = (id) => document.getElementById(id);
  let lastAuditRows = [];

  function showToast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.remove("show"), 2600);
  }

  function animateValue(el, target, suffix) {
    const start = 0;
    const dur = 520;
    const t0 = performance.now();
    function step(now) {
      const p = Math.min(1, (now - t0) / dur);
      const ease = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(start + (target - start) * ease).toLocaleString() + (suffix || "");
      if (p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }

  const authHeaders = () => {
    const tok = $("tokenInput").value.trim();
    if (!tok) return {};
    return $("authMode").value === "apikey" ? { "X-API-Key": tok } : { "Authorization": "Bearer " + tok };
  };

  // Theme toggle with left-to-right View Transition wipe + liquid glint sweep
  const savedTheme = localStorage.getItem("ls_theme") || "dark";
  document.documentElement.setAttribute("data-theme", savedTheme);
  $("themeBtn").onclick = () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    const applyTheme = () => {
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("ls_theme", next);
    };
    const edge = $("themeWipeEdge");
    edge.classList.remove("sweeping");
    void edge.offsetWidth;
    edge.classList.add("sweeping");
    if (typeof document.startViewTransition === "function") {
      document.startViewTransition(applyTheme);
    } else {
      applyTheme();
    }
  };

  // Liquid Glass pointer-tracking specular sheen across cards
  document.addEventListener("pointermove", (e) => {
    const card = e.target && e.target.closest ? e.target.closest(".card, .hero") : null;
    if (!card) return;
    const rect = card.getBoundingClientRect();
    card.style.setProperty("--mx", (e.clientX - rect.left) + "px");
    card.style.setProperty("--my", (e.clientY - rect.top) + "px");
  }, { passive: true });

  // Interactive Setup Readiness Ring click animation
  let lastSetupPct = 25;
  const ringWrap = document.querySelector(".ring-wrap");
  if (ringWrap) {
    ringWrap.onclick = () => {
      ringWrap.classList.remove("pulse");
      void ringWrap.offsetWidth;
      ringWrap.classList.add("pulse");
      $("setupRing").style.strokeDashoffset = "226.2";
      requestAnimationFrame(() => requestAnimationFrame(() => updateRing(lastSetupPct)));
      showToast("Readiness: " + lastSetupPct + "%");
    };
  }

  // Sliding segmented control pill
  const navBtns = Array.from(document.querySelectorAll("#mainNav button"));
  function moveIndicator(btn) {
    const ind = $("segIndicator");
    ind.style.width = btn.offsetWidth + "px";
    ind.style.transform = "translateX(" + (btn.offsetLeft - 4) + "px)";
  }
  function activateTab(tabName) {
    const btn = navBtns.find((b) => b.dataset.tab === tabName);
    if (!btn) return;
    navBtns.forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $("tab-" + tabName).classList.add("active");
    moveIndicator(btn);
    if (tabName === "setup") loadOverview();
    if (tabName === "monitor") loadOverview();
    if (tabName === "databases") loadDatabases();
    if (tabName === "approvals") loadApprovals();
  }
  navBtns.forEach((b) => { b.onclick = () => activateTab(b.dataset.tab); });
  document.querySelectorAll("[data-jump]").forEach((b) => { b.onclick = () => activateTab(b.dataset.jump); });
  window.addEventListener("resize", () => {
    const active = navBtns.find((b) => b.classList.contains("active"));
    if (active) moveIndicator(active);
  });
  requestAnimationFrame(() => moveIndicator(navBtns[0]));

  // Restore token in sessionStorage only
  $("tokenInput").value = sessionStorage.getItem("ls_token") || "";
  $("authMode").value = sessionStorage.getItem("ls_mode") || "bearer";
  $("saveTokenBtn").onclick = () => {
    sessionStorage.setItem("ls_token", $("tokenInput").value.trim());
    sessionStorage.setItem("ls_mode", $("authMode").value);
    showToast("Credentials applied");
    checkHealth();
    loadOverview();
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

  // Dev-only Demo User picker (disabled in production)
  async function loadDemoUsers() {
    try {
      const r = await fetch("/api/v1/dev/demo-users");
      if (!r.ok) return;
      const d = await r.json();
      if (!d.enabled || !d.users || !d.users.length) return;
      if (d.demo_mode) $("demoPill").classList.remove("hidden");
      const sel = $("demoUserSelect");
      for (const u of d.users) {
        const opt = document.createElement("option");
        opt.value = u.user_id;
        opt.textContent = u.label;
        sel.appendChild(opt);
      }
      sel.classList.remove("hidden");
      sel.onchange = async () => {
        if (!sel.value) return;
        const tr = await fetch("/api/v1/dev/demo-token", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ user_id: sel.value }),
        });
        if (tr.ok) {
          const td = await tr.json();
          $("authMode").value = "bearer";
          $("tokenInput").value = td.token;
          sessionStorage.setItem("ls_token", td.token);
          sessionStorage.setItem("ls_mode", "bearer");
          showToast("Signed in as " + td.label);
          loadOverview();
        }
      };
    } catch { /* disabled in production */ }
  }
  loadDemoUsers();

  // ---- Overview + Usage Monitor ----
  async function loadOverview() {
    const hasTok = Boolean($("tokenInput").value.trim());
    $("chkAuth").className = "dot " + (hasTok ? "ok" : "warn");
    let score = 25 + (hasTok ? 25 : 0);
    if (!hasTok) {
      updateRing(score);
      $("monitorStatus").textContent = "Sign in as Admin to load live telemetry.";
      return;
    }
    try {
      const r = await fetch("/api/v1/admin/overview", { headers: authHeaders() });
      if (!r.ok) {
        updateRing(score);
        $("monitorStatus").textContent = r.status === 403 ? "Admin role required for Usage Monitor (pick Zoe · Admin in dev mode)." : ("Status " + r.status);
        return;
      }
      const d = await r.json();
      const healthyDbs = (d.databases || []).filter((x) => x.healthy).length;
      if (healthyDbs > 0) {
        score += 25;
        $("chkDb").className = "dot ok";
        $("chkDbText").textContent = healthyDbs + " healthy read-only database(s) connected.";
      }
      if ((d.indexed_docs_count || 0) > 0 || (d.policy_rules_count || 0) > 0) {
        score += 25;
        $("chkDocs").className = "dot ok";
        $("chkDocsText").textContent = d.indexed_docs_count + " indexed doc(s) · " + d.policy_rules_count + " active policy rule(s) · vector=" + d.vector_backend;
      }
      updateRing(score);

      const u = d.usage || {};
      $("monitorStatus").textContent = "Live · " + (d.air_gapped ? "Air-Gapped" : "Standard") + " · v" + d.version;
      animateValue($("kpiReqs"), u.total_requests || 0);
      animateValue($("kpiTokens"), u.total_tokens || 0);
      animateValue($("kpiLatency"), u.avg_latency_ms || 0, " ms");
      animateValue($("kpiBlocked"), (u.blocked_requests || 0) + (u.awaiting_approval || 0));

      // Route breakdown (clickable filter pills with spring animation)
      const rb = $("routeBreakdown");
      rb.textContent = "";
      const entries = Object.entries(u.routes || {});
      if (!entries.length) {
        rb.textContent = "No requests recorded yet. Send a chat message to see route telemetry.";
      } else {
        for (const [route, cnt] of entries) {
          const pill = document.createElement("span");
          pill.className = "badge route-pill";
          pill.textContent = route + ": " + cnt;
          pill.onclick = () => {
            const already = pill.classList.contains("active");
            rb.querySelectorAll(".route-pill").forEach((p) => p.classList.remove("active"));
            if (already) {
              $("auditFilter").value = "";
            } else {
              pill.classList.add("active");
              $("auditFilter").value = route;
            }
            renderAuditTable(lastAuditRows);
          };
          rb.appendChild(pill);
        }
      }

      // Interactive Latency bar chart (click any bar for spring pop + detail drawer + table highlight)
      const bars = $("latencyBars");
      const detail = $("chartDetail");
      bars.textContent = "";
      bars.classList.remove("has-selection");
      detail.classList.add("hidden");
      const recent = (d.recent || []).slice().reverse();
      const maxLat = Math.max(50, ...recent.map((x) => x.latency_ms || 0));
      if (!recent.length) {
        bars.textContent = "No recent requests yet.";
      } else {
        recent.forEach((row, idx) => {
          const b = document.createElement("div");
          b.className = "bar" + (row.status === "blocked" ? " blocked" : (row.status === "awaiting_approval" ? " pending" : ""));
          b.style.height = Math.max(12, Math.round(((row.latency_ms || 10) / maxLat) * 100)) + "%";
          b.style.animationDelay = (idx * 24) + "ms";
          b.title = (row.user_id || "") + " · " + (row.route || "") + " · " + (row.latency_ms || 0) + " ms (" + row.status + ")";
          b.onclick = () => {
            const wasSelected = b.classList.contains("selected");
            bars.querySelectorAll(".bar").forEach((el) => el.classList.remove("selected"));
            if (wasSelected) {
              bars.classList.remove("has-selection");
              detail.classList.add("hidden");
              renderAuditTable(lastAuditRows, null);
              return;
            }
            b.classList.add("selected");
            bars.classList.add("has-selection");
            detail.textContent = "";
            const info = document.createElement("div");
            info.textContent = (row.user_id || "unknown") + " · route: " + (row.route || "direct") + " · " + (row.latency_ms || 0) + " ms · " + (row.tokens_used || 0) + " tokens";
            const st = document.createElement("span");
            st.className = "badge " + (row.status === "ok" ? "ok" : "warn");
            st.textContent = (row.status || "ok") + " · " + (row.ts || "");
            detail.appendChild(info);
            detail.appendChild(st);
            detail.classList.remove("hidden");
            renderAuditTable(lastAuditRows, row.ts || null);
          };
          bars.appendChild(b);
        });
      }

      lastAuditRows = d.recent || [];
      renderAuditTable(lastAuditRows, null);
    } catch (err) {
      $("monitorStatus").textContent = "Failed: " + err;
    }
  }

  function updateRing(pct) {
    lastSetupPct = pct;
    const circ = 226.2;
    $("setupRing").style.strokeDashoffset = String(circ - (circ * Math.min(100, pct)) / 100);
    $("setupPct").textContent = pct + "%";
  }

  function renderAuditTable(rows, highlightTs) {
    const tbody = $("auditTableBody");
    tbody.textContent = "";
    const q = ($("auditFilter").value || "").trim().toLowerCase();
    const filtered = q ? rows.filter((r) => JSON.stringify(r).toLowerCase().includes(q)) : rows;
    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6; td.className = "muted"; td.textContent = "No matching audit events.";
      tr.appendChild(td); tbody.appendChild(tr); return;
    }
    for (const r of filtered) {
      const tr = document.createElement("tr");
      if (highlightTs && r.ts === highlightTs) tr.className = "row-highlight";
      [r.ts || "", r.user_id || "", r.route || "", r.status || "", String(r.tokens_used || 0), (r.latency_ms || 0) + " ms"].forEach((val) => {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
  }
  $("auditFilter").oninput = () => renderAuditTable(lastAuditRows, null);
  $("refreshSetupBtn").onclick = loadOverview;
  $("refreshMonitorBtn").onclick = loadOverview;

  // ---- Chat (strictly matches ChatResponse contract) ----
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
    if (typeof data.latency_ms === "number" && data.latency_ms > 0) addBadge(data.latency_ms + " ms");
    if (typeof data.tokens_used === "number" && data.tokens_used > 0) addBadge(data.tokens_used + " tok");
    frag.appendChild(row);
    if (data.validated_sql) {
      const sqlLine = document.createElement("div");
      sqlLine.textContent = "Validated SQL: " + data.validated_sql;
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
    if (data.status === "awaiting_approval" && data.thread_id) {
      const ap = document.createElement("div");
      ap.textContent = "Paused for HITL approval — thread_id: " + data.thread_id;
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
        if (!resp.ok) { body.textContent = "Error " + resp.status + ": " + await resp.text(); return; }
        const reader = resp.body.getReader();
        const dec = new TextDecoder();
        let buf = "", evtName = "message";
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
              else if (evtName === "hitl_pending") {
                body.textContent = "Action paused for Human-in-the-Loop approval (thread_id: " + (data.thread_id || "") + "). Open the Approvals tab as an approver.";
                const m = document.createElement("div");
                m.className = "meta";
                m.appendChild(renderMeta(Object.assign({ status: "awaiting_approval" }, data)));
                box.appendChild(m);
              } else if (evtName === "final") {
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
        if (!resp.ok) { body.textContent = "Error " + resp.status + ": " + (data.detail || JSON.stringify(data)); return; }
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
  $("queryInput").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendChat(); } });
  $("clearChatBtn").onclick = () => { $("messages").textContent = ""; };

  // ---- Drag-and-Drop Document Upload (Private & Company) ----
  const dz = $("dropzone");
  dz.onclick = () => $("docFile").click();
  dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("dragover"); };
  dz.ondragleave = () => dz.classList.remove("dragover");
  dz.ondrop = (e) => {
    e.preventDefault(); dz.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files.length) {
      $("docFile").files = e.dataTransfer.files;
      $("dropFileName").textContent = "Selected: " + e.dataTransfer.files[0].name;
    }
  };
  $("docFile").onchange = () => {
    if ($("docFile").files.length) $("dropFileName").textContent = "Selected: " + $("docFile").files[0].name;
  };
  document.querySelectorAll('input[name="docScope"]').forEach((r) => {
    r.onchange = () => {
      const isCo = document.querySelector('input[name="docScope"]:checked').value === "company";
      $("companyRolesWrap").classList.toggle("hidden", !isCo);
      $("companyVisWrap").classList.toggle("hidden", !isCo);
    };
  });
  $("uploadDocBtn").onclick = async () => {
    const file = $("docFile").files[0];
    if (!file) { $("uploadStatus").textContent = "Select or drop a file first."; return; }
    const isCo = document.querySelector('input[name="docScope"]:checked').value === "company";
    const fd = new FormData();
    fd.append("file", file);
    fd.append("classification", $("docClass").value);
    if (isCo) {
      fd.append("allowed_roles", $("docRoles").value);
      fd.append("visibility", $("docVis").value);
    }
    $("uploadStatus").textContent = "Chunking & indexing locally...";
    try {
      const endpoint = isCo ? "/api/v1/documents/company" : "/api/v1/documents/private";
      const r = await fetch(endpoint, { method: "POST", headers: authHeaders(), body: fd });
      const d = await r.json();
      if (r.ok) {
        $("uploadStatus").textContent = "Indexed doc_id=" + d.doc_id + " (" + d.chunks_written + " chunks, visibility=" + d.visibility + ")";
        showToast("Document indexed (" + d.chunks_written + " chunks)");
      } else {
        $("uploadStatus").textContent = "Error " + r.status + ": " + (d.detail || JSON.stringify(d));
      }
    } catch (err) {
      $("uploadStatus").textContent = "Upload failed: " + err;
    }
  };

  // ---- Database Connections & Live Introspection ----
  async function loadDatabases() {
    $("dbStatus").textContent = "Checking database connections...";
    $("dbList").textContent = "";
    try {
      const r = await fetch("/api/v1/admin/databases", { headers: authHeaders() });
      const d = await r.json();
      if (!r.ok) { $("dbStatus").textContent = r.status === 403 ? "Admin role required to inspect databases." : ("Error " + r.status + ": " + (d.detail || "")); return; }
      const dbs = d.databases || [];
      $("dbStatus").textContent = dbs.length + " configured read-only database(s)";
      for (const db of dbs) {
        const card = document.createElement("div");
        card.className = "card";
        const top = document.createElement("div");
        top.className = "between";
        const left = document.createElement("div");
        left.className = "row";
        const dot = document.createElement("div");
        dot.className = "dot " + (db.healthy ? "ok" : "danger");
        dot.style.marginTop = "0";
        const nameEl = document.createElement("strong");
        nameEl.textContent = db.name;
        const dial = document.createElement("span");
        dial.className = "pill";
        dial.textContent = db.dialect + " · read-only";
        left.appendChild(dot); left.appendChild(nameEl); left.appendChild(dial);
        const introBtn = document.createElement("button");
        introBtn.className = "secondary";
        introBtn.textContent = "Introspect Schema";
        introBtn.onclick = async () => {
          const ir = await fetch("/api/v1/admin/databases/" + encodeURIComponent(db.name) + "/introspect", { method: "POST", headers: authHeaders() });
          const idata = await ir.json();
          showToast(ir.ok ? ("Introspected " + idata.tables + " table(s)") : ("Failed: " + (idata.detail || ir.status)));
          loadDatabases();
        };
        top.appendChild(left); top.appendChild(introBtn);
        card.appendChild(top);
        const desc = document.createElement("div");
        desc.className = "muted";
        desc.textContent = db.description + " (env: " + db.connection_url_env + ")";
        card.appendChild(desc);
        const tbls = document.createElement("div");
        tbls.className = "muted";
        tbls.textContent = "Allowed tables: " + (db.allowed_tables || []).join(", ");
        card.appendChild(tbls);
        const schemaKeys = Object.keys(db.schema || {});
        if (schemaKeys.length) {
          const pre = document.createElement("pre");
          pre.textContent = schemaKeys.map((t) => t + ": " + db.schema[t].map((c) => c.name).join(", ")).join("\\n");
          card.appendChild(pre);
        }
        $("dbList").appendChild(card);
      }
    } catch (err) {
      $("dbStatus").textContent = "Failed: " + err;
    }
  }
  $("refreshDbBtn").onclick = loadDatabases;

  $("genDbSnippetBtn").onclick = async () => {
    const body = {
      name: $("newDbName").value,
      dialect: $("newDbDialect").value,
      connection_url_env: $("newDbEnv").value,
      allowed_tables: $("newDbTables").value,
      role: $("newDbRole").value,
    };
    const r = await fetch("/api/v1/admin/databases/generate-snippet", {
      method: "POST",
      headers: Object.assign({ "Content-Type": "application/json" }, authHeaders()),
      body: JSON.stringify(body),
    });
    const d = await r.json();
    const out = $("dbSnippetOut");
    out.classList.remove("hidden");
    out.textContent = r.ok
      ? ("# 1. Add to .env:\\n" + d.env_line + "\\n\\n# 2. Add under databases: in config/databases.yaml:\\n" + d.yaml_snippet)
      : ("Error " + r.status + ": " + (d.detail || JSON.stringify(d)));
  };

  // ---- HITL Approvals ----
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
        card.appendChild(title); card.appendChild(reason);

        const summary = item.action_summary || {};
        const detailParts = [];
        if (summary.database) detailParts.push("Database: " + summary.database);
        if (summary.tables && summary.tables.length) detailParts.push("Tables: " + summary.tables.join(", "));
        if (summary.tool) detailParts.push("Tool: " + summary.tool);
        if (detailParts.length) {
          const metaLine = document.createElement("div");
          metaLine.className = "muted";
          metaLine.textContent = detailParts.join(" | ");
          card.appendChild(metaLine);
        }
        const sqlText = summary.sql || summary.validated_sql || summary.query;
        if (sqlText) {
          const pre = document.createElement("pre");
          pre.textContent = typeof sqlText === "string" ? sqlText : JSON.stringify(sqlText, null, 2);
          card.appendChild(pre);
        }
        const actions = document.createElement("div");
        actions.className = "row";
        const approveBtn = document.createElement("button");
        approveBtn.className = "ok"; approveBtn.textContent = "Approve";
        approveBtn.onclick = () => decideApproval(item.thread_id, true);
        const rejectBtn = document.createElement("button");
        rejectBtn.className = "danger"; rejectBtn.textContent = "Reject";
        rejectBtn.onclick = () => decideApproval(item.thread_id, false);
        actions.appendChild(approveBtn); actions.appendChild(rejectBtn);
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
    showToast(r.ok ? ("Decision recorded (" + d.status + ")") : ("Error: " + (d.detail || r.status)));
    loadApprovals();
  }
  $("refreshApprovalsBtn").onclick = loadApprovals;

  // ---- Policy Document Auto-Updater ----
  async function submitPolicyUpdate(apply) {
    const file = $("policyFile").files[0];
    const text = $("policyText").value.trim();
    if (!file && !text) { $("policyStatus").textContent = "Upload a policy file or paste policy text first."; return; }
    const fd = new FormData();
    if (file) fd.append("file", file);
    if (text) fd.append("policy_text", text);
    fd.append("apply", apply ? "true" : "false");
    $("policyStatus").textContent = apply ? "Applying policy update..." : "Analyzing policy document...";
    try {
      const r = await fetch("/api/v1/admin/policies/from-document", { method: "POST", headers: authHeaders(), body: fd });
      const d = await r.json();
      if (!r.ok) { $("policyStatus").textContent = "Error " + r.status + ": " + (d.detail || JSON.stringify(d)); return; }
      $("policyStatus").textContent = (d.applied ? "APPLIED" : "PREVIEW") + " (" + d.extractor + "): " + d.summary;
      $("policyPreview").textContent = JSON.stringify({ changes: d.changes, proposal: d.proposal, backup_path: d.backup_path }, null, 2);
      $("policyPreview").classList.remove("hidden");
      if (d.applied) showToast("Live policies updated!");
    } catch (err) {
      $("policyStatus").textContent = "Policy update failed: " + err;
    }
  }
  $("previewPolicyBtn").onclick = () => submitPolicyUpdate(false);
  $("applyPolicyBtn").onclick = () => submitPolicyUpdate(true);

  loadOverview();
})();
</script>
</body>
</html>
"""
