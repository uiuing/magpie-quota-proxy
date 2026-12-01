// Embedded single-page control UI served by the local Quota Proxy HTTP server.
// Progressive, decluttered layout matching Magpie's native visual tokens:
// - CA card stays open when untrusted and auto-collapses into a compact green status bar once trusted.
// - First screen highlights Proxy/PAC one-click copy and per-domain toggles with WYSIWYG pooled bars.
// - Activity audit and Advanced Settings tuck neatly into collapsible cards at the bottom.

import { UI_MESSAGES } from "./uitext.mjs";

function jsonForScript(value) {
  return JSON.stringify(value).replace(/</g, "\\u003c").replace(/\u2028|\u2029/g, " ");
}

const CSS = `
  :root {
    color-scheme: light dark;
    --bg: #f4f4f6; --card: #ffffff; --card-2: #f9f9fb;
    --pill: #f1f1f4; --pill-hover: #e9e9ee;
    --seg-track: #e6e6eb; --seg-thumb: var(--card);
    --seg-edge: 0 1px 2px rgba(0, 0, 0, .14), 0 0 0 .5px rgba(0, 0, 0, .08);
    --line: #e3e3e8; --line-2: #ececf0;
    --fg: #1c1c21; --fg-2: #4b4b53; --muted: #85858d; --faint: #b9b9c2; --ctl-fg: #63636b;
    --accent: #4f46e5; --accent-soft: #eeedfd; --accent-fg: #ffffff;
    --green: #189a58; --green-soft: #e4f6ec;
    --amber: #b45309; --amber-soft: #fbf0df;
    --red: #d64545; --red-soft: #fbe9e9;
    --shadow: 0 10px 28px rgba(20, 22, 30, .14), 0 1px 4px rgba(20, 22, 30, .06), 0 0 0 .5px rgba(20, 22, 30, .08);
    --font: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
    --code: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
    --ease: cubic-bezier(.22, 1, .36, 1);
  }
  :root[data-theme="light"] { color-scheme: light only; }
  :root[data-theme="dark"] {
    color-scheme: dark;
    --bg: #1a1a1e; --card: #232327; --card-2: #1f1f23;
    --pill: #2d2d33; --pill-hover: #36363d;
    --seg-track: rgba(255, 255, 255, .055); --seg-thumb: rgba(255, 255, 255, .15);
    --seg-edge: inset 0 .5px 0 rgba(255, 255, 255, .08), 0 1px 2px rgba(0, 0, 0, .3);
    --line: #333339; --line-2: #2c2c32;
    --fg: #ededf1; --fg-2: #b9b9c1; --muted: #9c9ca6; --faint: #90909a; --ctl-fg: #a1a1aa;
    --accent: #a5b4fc; --accent-soft: #2b2c47; --accent-fg: #14142a;
    --green: #6fd99b; --green-soft: #1e3a2b;
    --amber: #f2b544; --amber-soft: #3f3220;
    --red: #f28b82; --red-soft: #45272a;
    --shadow: 0 12px 32px rgba(0, 0, 0, .48), 0 2px 6px rgba(0, 0, 0, .28), 0 0 0 .5px rgba(255, 255, 255, .1);
  }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body {
    margin: 0; padding: 18px 22px 56px;
    background: var(--bg); color: var(--fg);
    font: 13px/1.45 var(--font);
    -webkit-font-smoothing: antialiased;
    user-select: none; -webkit-user-select: none;
  }
  :where(code, pre, input, textarea, .err-text, .hint, td) { user-select: text; -webkit-user-select: text; }
  .wrap { max-width: 880px; margin: 0 auto; display: grid; gap: 12px; }
  .head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; padding: 0 2px; }
  h1 { margin: 0; font-size: 16px; font-weight: 600; letter-spacing: -.01em; }
  h2 { margin: 0; font-size: 13.5px; font-weight: 600; letter-spacing: -.005em; }
  .muted { color: var(--muted); }
  .small { font-size: 12px; }
  .card {
    background: var(--card); border: 1px solid var(--line);
    border-radius: 12px; padding: 12px 14px;
  }
  .row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; }
  .between { justify-content: space-between; }

  .status-pill {
    display: inline-flex; align-items: center; gap: 6px;
    height: 26px; padding: 0 10px; border-radius: 999px;
    font-size: 12px; color: var(--fg-2);
    background: var(--card); border: 1px solid var(--line);
    font-variant-numeric: tabular-nums;
  }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--faint); display: inline-block; flex: none; }
  .dot.ok { background: var(--green); }
  .dot.warn { background: var(--amber); }
  .dot.err { background: var(--red); }
  .tag {
    display: inline-flex; align-items: center; padding: 1px 6px;
    border-radius: 5px; font-size: 10.5px; line-height: 16px; font-weight: 600;
    letter-spacing: .01em; white-space: nowrap;
    background: var(--pill); color: var(--muted);
  }
  .tag.ok { background: var(--green-soft); color: var(--green); }
  .tag.warn { background: var(--amber-soft); color: var(--amber); }
  .tag.accent { background: var(--accent-soft); color: var(--accent); }
  .tag.err { background: var(--red-soft); color: var(--red); }

  button, input, select { font: inherit; color: inherit; }
  button, a.btn {
    appearance: none; -webkit-appearance: none; text-decoration: none;
    background: var(--card); border: 1px solid var(--line); border-radius: 7px;
    height: 27px; padding: 0 10px; font-size: 12px; color: var(--fg-2);
    display: inline-flex; align-items: center; justify-content: center; gap: 5px;
    box-shadow: 0 1px 1px rgba(0, 0, 0, .04);
    cursor: pointer; white-space: nowrap;
    transition: background .12s, border-color .12s, color .12s, filter .12s, transform .08s;
  }
  button:hover:not(:disabled), a.btn:hover { border-color: var(--muted); background: var(--card-2); color: var(--fg); }
  button:active:not(:disabled) { transform: scale(.98); }
  button:focus-visible, input:focus-visible, select:focus-visible, a.btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  button:disabled { opacity: .45; cursor: default; box-shadow: none; }
  button.quiet {
    height: 24px; padding: 0 9px; border: 0; border-radius: 6px;
    background: var(--pill); color: var(--fg-2); box-shadow: none;
  }
  button.quiet:hover:not(:disabled) { background: var(--pill-hover); color: var(--fg); }
  button.primary {
    border-color: transparent; background: var(--accent); color: var(--accent-fg);
    font-weight: 500; box-shadow: none;
  }
  button.primary:hover:not(:disabled) { background: var(--accent); color: var(--accent-fg); filter: brightness(1.08); }
  button.danger {
    border-color: transparent; background: var(--red-soft); color: var(--red); box-shadow: none;
  }

  .segs {
    display: inline-flex; align-items: center; gap: 1px;
    padding: 2px; border-radius: 8px; background: var(--seg-track);
  }
  .segs button {
    height: 24px; padding: 0 10px; border: 0; border-radius: 6px;
    background: transparent; color: var(--ctl-fg); box-shadow: none;
    font-size: 12px; font-weight: 400;
  }
  .segs button:hover:not(:disabled):not(.active) { background: transparent; color: var(--fg); }
  .segs button.active {
    background: var(--seg-thumb); color: var(--fg); font-weight: 500;
    box-shadow: var(--seg-edge);
  }

  input[type="checkbox"].sw {
    appearance: none; -webkit-appearance: none;
    position: relative; flex: none; margin: 0;
    width: 34px; height: 19px; border-radius: 999px; border: 0;
    background: var(--line); cursor: pointer;
    transition: background .18s var(--ease);
  }
  input[type="checkbox"].sw::after {
    content: ""; position: absolute; top: 2px; left: 2px;
    width: 15px; height: 15px; border-radius: 50%;
    background: #ffffff; box-shadow: 0 1px 2px rgba(0, 0, 0, .24);
    transition: transform .18s var(--ease);
  }
  input[type="checkbox"].sw:checked { background: var(--accent); }
  input[type="checkbox"].sw:checked::after { transform: translateX(15px); }
  input[type="checkbox"].sw.sm { width: 30px; height: 17px; }
  input[type="checkbox"].sw.sm::after { width: 13px; height: 13px; }
  input[type="checkbox"].sw.sm:checked::after { transform: translateX(13px); }
  input[type="checkbox"]:not(.sw) {
    accent-color: var(--accent); width: 14px; height: 14px; margin: 0; cursor: pointer; flex: none;
  }
  input[type="text"], input[type="password"], input[type="number"], select {
    width: 100%; min-width: 0; height: 28px; padding: 0 9px;
    border: 1px solid var(--line); border-radius: 7px;
    background: var(--card); color: var(--fg); font-size: 12.5px;
  }
  .inline-input { display: flex; gap: 6px; align-items: center; min-width: 0; }
  .inline-input input { flex: 1 1 auto; }
  .inline-input select { width: 78px; flex: 0 0 auto; }

  .kv { display: grid; grid-template-columns: 112px minmax(0, 1fr) auto; gap: 8px 10px; align-items: center; margin-top: 8px; }
  .upstream-quick {
    margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--line-2);
    display: grid; gap: 6px;
  }
  .upstream-quick-row {
    display: grid; grid-template-columns: 112px minmax(0, 1fr) auto;
    gap: 8px 10px; align-items: center;
  }
  .kv code, .cmd-box code {
    font: 12px/1.45 var(--code); background: var(--pill);
    box-shadow: inset 0 0 0 1px var(--line-2); border-radius: 7px;
    padding: 5px 9px; overflow-x: auto; white-space: nowrap; display: block;
  }
  .cmd-box { display: grid; gap: 7px; margin-top: 10px; }
  .cmd-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px; align-items: center; }
  .hint { font-size: 12px; color: var(--muted); margin-top: 7px; line-height: 1.5; }
  .err-box {
    margin-top: 8px; padding: 8px 10px; border-radius: 8px; font-size: 12px;
    background: var(--red-soft); color: var(--red);
  }
  .warn-box {
    margin-top: 4px; padding: 7px 10px; border-radius: 8px; font-size: 12px;
    background: var(--amber-soft); color: var(--fg);
  }

  /* Domain rule card with WYSIWYG bars */
  .prov-card {
    border: 1px solid var(--line); border-radius: 10px;
    background: var(--card-2); margin-top: 10px; overflow: hidden;
  }
  .prov-card.off { opacity: .66; }
  .prov-head {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 8px; padding: 10px 12px; background: var(--card); border-bottom: 1px solid var(--line-2);
  }
  .domain-title { font: 600 13.5px/1.3 var(--code); color: var(--fg); }
  .path-sub { font: 11.5px/1.3 var(--code); color: var(--muted); }
  .prov-body { padding: 10px 12px; display: grid; gap: 8px; }

  .bar-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px 12px; }
  .qbar {
    background: var(--card); border: 1px solid var(--line-2); border-radius: 8px;
    padding: 7px 10px; display: grid; gap: 5px;
  }
  .qbar-top { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; font-size: 12px; font-variant-numeric: tabular-nums; }
  .qbar-track { height: 6px; border-radius: 999px; background: var(--pill); overflow: hidden; }
  .qbar-fill { height: 100%; border-radius: 999px; background: var(--green); transition: width .2s var(--ease); }
  .qbar-fill.mid { background: var(--amber); }
  .qbar-fill.low { background: var(--red); }

  .win-chip {
    display: inline-block; margin: 2px 5px 2px 0; padding: 2px 7px;
    border-radius: 6px; font: 11.5px/1.45 var(--code);
    font-variant-numeric: tabular-nums;
    background: var(--pill); color: var(--fg-2);
  }
  .win-chip.held { opacity: .55; }
  .acct-row.dim .win-chip.held { opacity: .82; }
  .acct-list { border-top: 1px solid var(--line-2); margin-top: 4px; padding-top: 4px; }
  .acct-row {
    display: grid; grid-template-columns: 20px minmax(140px, 1fr) 1.4fr auto;
    gap: 8px; align-items: center; padding: 6px 2px;
    border-bottom: 1px solid var(--line-2);
  }
  .acct-row:last-child { border-bottom: none; }
  .acct-row.dim { opacity: .52; }

  .grid2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px 16px; margin-top: 12px; }
  .field { display: grid; gap: 5px; min-width: 0; align-content: start; }
  .field > label { font-size: 12px; color: var(--muted); }
  .check { display: inline-flex; align-items: center; gap: 8px; cursor: pointer; font-size: 12.5px; }
  .sub-box {
    margin-top: 10px; padding: 10px 12px; border-radius: 9px;
    background: var(--card-2); border: 1px solid var(--line-2); display: grid; gap: 8px;
  }

  details.card > summary, details.sub-details > summary {
    cursor: pointer; list-style: none; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap;
  }
  details.card > summary::-webkit-details-marker,
  details.sub-details > summary::-webkit-details-marker { display: none; }
  details.card > summary .sum-left::before,
  details.sub-details > summary::before {
    content: "▸"; display: inline-block; margin-right: 6px; font-size: 11px; color: var(--muted);
    transition: transform .14s var(--ease);
  }
  details.card[open] > summary .sum-left::before,
  details.sub-details[open] > summary::before { transform: rotate(90deg); }
  .sum-left { display: inline-flex; align-items: center; gap: 8px; }

  table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
  th { text-align: left; font-size: 11.5px; font-weight: 500; color: var(--muted); }
  th, td { padding: 6px 8px; border-bottom: 1px solid var(--line-2); vertical-align: middle; }
  tr:last-child td { border-bottom: none; }
  td.mono { font-family: var(--code); font-size: 11.5px; }

  .toast-pop {
    position: fixed; left: 50%; bottom: 18px; z-index: 50;
    transform: translate(-50%, 10px); opacity: 0; pointer-events: none;
    padding: 6px 14px; border-radius: 999px; font-size: 12px; font-weight: 500;
    background: var(--card); color: var(--fg);
    border: 1px solid var(--line); box-shadow: var(--shadow);
    transition: opacity .16s var(--ease), transform .16s var(--ease);
    max-width: calc(100vw - 32px); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .toast-pop.show { opacity: 1; transform: translate(-50%, 0); }
  .toast-pop.err { color: var(--red); }
  .toast-pop.warn { color: var(--amber); }

  @media (max-width: 720px) {
    .kv, .upstream-quick-row, .grid2 { grid-template-columns: 1fr; }
    .acct-row { grid-template-columns: 20px 1fr; }
  }
`;

const BODY = `
<div class="wrap">
  <div class="head">
    <h1 data-t="title"></h1>
    <div class="row">
      <span class="status-pill"><span class="dot" id="statusDot"></span><span id="statusText" data-t="loading"></span></span>
      <button type="button" id="refreshBtn" data-t="refresh"></button>
    </div>
  </div>

  <!-- 1. Local CA Certificate -->
  <details class="card" id="caCard">
    <summary>
      <span class="sum-left">
        <h2 data-t="caTitle"></h2>
        <span class="tag" id="caTrustBadge">-</span>
        <span class="muted small" id="caSummaryShort"></span>
      </span>
      <span class="row" id="caQuickBtns">
        <a class="btn" id="downloadCaBtn" href="magpie-quota-proxy-ca.crt" download="magpie-quota-proxy-ca.crt" data-t="caDownload"></a>
        <button type="button" id="recheckTrustBtn" data-t="caRecheck"></button>
      </span>
    </summary>
    <div style="margin-top:10px">
      <div class="kv">
        <span class="muted" data-t="caFingerprint"></span>
        <code id="caSha256">-</code>
        <button type="button" class="quiet" id="copyShaBtn" data-t="copy"></button>
        <span class="muted" data-t="caPath"></span>
        <code id="caPathCode">-</code>
        <button type="button" class="quiet" id="copyCaPathBtn" data-t="copy"></button>
      </div>

      <div class="row between" style="margin-top:11px">
        <div class="segs" id="caPlatformTabs">
          <button type="button" data-plat="macos">macOS</button>
          <button type="button" data-plat="windows">Windows</button>
          <button type="button" data-plat="linux">Linux</button>
          <button type="button" data-plat="node">Node.js</button>
        </div>
      </div>
      <div class="cmd-box">
        <div class="muted small" data-t="caInstallLabel"></div>
        <div class="cmd-row">
          <code id="caInstallCmd">-</code>
          <button type="button" class="quiet" id="copyInstallBtn" data-t="copy"></button>
        </div>
        <div class="muted small" data-t="caUninstallLabel"></div>
        <div class="cmd-row">
          <code id="caUninstallCmd">-</code>
          <button type="button" class="quiet" id="copyUninstallBtn" data-t="copy"></button>
        </div>
      </div>

      <details class="sub-details" style="margin-top:10px;padding-top:8px;border-top:1px solid var(--line-2)">
        <summary class="muted small" data-t="caRotateSummary"></summary>
        <div class="row" style="margin-top:8px">
          <button type="button" class="danger" id="rotateCaBtn" data-t="caRotateBtn"></button>
        </div>
      </details>
    </div>
  </details>

  <!-- 2. Proxy & PAC Endpoint + Optional Upstream Proxy -->
  <div class="card">
    <div class="row between">
      <div class="row">
        <h2 data-t="proxyTitle"></h2>
        <span class="tag ok" id="egressBadge"></span>
        <span class="tag" id="upstreamAuthBadge" data-t="upstreamAuthBadge" hidden></span>
      </div>
      <div class="row" id="statsBadges"></div>
    </div>
    <div class="kv">
      <span class="muted" data-t="proxyUrlLabel"></span>
      <code id="proxyUrlCode">-</code>
      <button type="button" class="quiet" id="copyProxyBtn" data-t="copy"></button>
      <span class="muted" data-t="pacUrlLabel"></span>
      <code id="pacUrlCode">-</code>
      <button type="button" class="quiet" id="copyPacBtn" data-t="copy"></button>
    </div>
    <div class="upstream-quick">
      <div class="upstream-quick-row">
        <label class="muted" for="quickUpstreamInput" data-t="quickUpstreamLabel"></label>
        <input id="quickUpstreamInput" type="text" data-t-ph="quickUpstreamPh">
        <div class="row">
          <button type="button" class="quiet" id="clearUpstreamAuthBtn" data-t="clearUpstreamAuth" hidden></button>
          <button type="button" class="primary" id="saveQuickUpstreamBtn" data-t="save"></button>
        </div>
      </div>
    </div>
    <details class="sub-details" style="margin-top:9px;padding-top:8px;border-top:1px solid var(--line-2)">
      <summary class="muted small" data-t="directSummary"></summary>
      <div class="kv" id="directList"></div>
    </details>
  </div>

  <!-- 3. Per-Domain Toggles & WYSIWYG Pooled Preview -->
  <div class="card">
    <div class="row between">
      <h2 data-t="rulesTitle"></h2>
    </div>
    <div id="magpieErrBox" class="err-box" hidden></div>
    <div id="providersWrap"></div>
  </div>

  <!-- 4. Recent Proxy Activity -->
  <details class="card" id="activityCard">
    <summary>
      <span class="sum-left">
        <h2 data-t="activityTitle"></h2>
        <span class="muted small" id="activitySummaryText"></span>
      </span>
      <button type="button" class="quiet" id="clearActivityBtn" data-t="clear"></button>
    </summary>
    <div id="activityWrap"></div>
  </details>

  <!-- 5. Advanced Settings -->
  <details class="card" id="advancedCard">
    <summary>
      <span class="sum-left"><h2 data-t="advTitle"></h2></span>
      <span class="muted small" id="advSummary"></span>
    </summary>
    <div style="margin-top:12px">
      <div class="row">
        <span class="muted small" data-t="refreshModeLabel"></span>
        <div class="segs" id="refreshModeGrid">
          <button type="button" data-rmode="kept"><span data-t="refreshKept"></span></button>
          <button type="button" data-rmode="live"><span data-t="refreshLive"></span></button>
        </div>
      </div>

      <div style="margin-top:10px;display:grid;gap:8px">
        <label class="check">
          <input type="checkbox" class="sw sm" id="fallbackEmptyToggle">
          <span data-t="fallbackEmptyLabel"></span>
        </label>
        <label class="check">
          <input type="checkbox" class="sw sm" id="stripAnthropicToggle">
          <span data-t="stripAnthropicLabel"></span>
        </label>
      </div>

      <div class="sub-box">
        <div class="row">
          <label class="check">
            <input type="checkbox" class="sw sm" id="resetToggle">
            <span data-t="resetToggle"></span>
          </label>
          <div class="segs" id="resetPicks">
            <button type="button" data-pick="latest"><span data-t="resetPickLatest"></span></button>
            <button type="button" data-pick="earliest"><span data-t="resetPickEarliest"></span></button>
            <button type="button" data-pick="average"><span data-t="resetPickAverage"></span></button>
          </div>
        </div>
      </div>

      <div class="grid2">
        <div class="field">
          <label for="resetWindowInput" data-t="windowLabel"></label>
          <div class="inline-input">
            <input id="resetWindowInput" type="number" min="0" max="86400" step="1">
            <select id="resetWindowUnit">
              <option value="sec" data-t="unitSec"></option>
              <option value="min" data-t="unitMin"></option>
            </select>
          </div>
        </div>
        <div class="field">
          <label for="languageSelect" data-t="langLabel"></label>
          <select id="languageSelect">
            <option value="auto" id="langAutoOpt"></option>
            <option value="zh-CN">简体中文</option>
            <option value="zh-TW">繁體中文</option>
            <option value="en">English</option>
          </select>
        </div>
        <div class="field">
          <label for="upstreamProxyInput" data-t="upstreamProxyLabel"></label>
          <input id="upstreamProxyInput" type="text" data-t-ph="upstreamProxyPh">
        </div>
        <div class="field">
          <label for="noProxyInput" data-t="noProxyLabel"></label>
          <input id="noProxyInput" type="text" data-t-ph="noProxyPh">
        </div>
        <div class="field">
          <label for="magpieUrlInput" data-t="magpieUrlLabel"></label>
          <input id="magpieUrlInput" type="text" data-t-ph="magpieUrlPh">
        </div>
        <div class="field">
          <label for="magpieKeyInput" data-t="magpieKeyLabel"></label>
          <div class="inline-input">
            <input id="magpieKeyInput" type="password">
            <button type="button" class="quiet" id="clearMagpieKeyBtn" data-t="clearKey" hidden></button>
          </div>
        </div>
      </div>

      <div class="row" style="margin-top:10px">
        <button type="button" class="primary" id="saveNetBtn" data-t="saveNet"></button>
      </div>

      <div class="grid2" style="margin-top:14px;padding-top:12px;border-top:1px solid var(--line-2)">
        <div class="field">
          <label for="portInput" data-t="portLabel"></label>
          <div class="inline-input">
            <input id="portInput" type="number" min="1" max="65535" step="1">
            <button type="button" id="switchPortBtn" data-t="switchPort"></button>
          </div>
        </div>
      </div>
    </div>
  </details>
</div>
<div class="toast-pop" id="saveToast" role="status" aria-live="polite"></div>
`;

function clientMain(UI_TOKEN, MESSAGES) {
  const $ = (id) => document.getElementById(id);
  const query = new URLSearchParams(location.search);

  function normLang(raw) {
    const s = String(raw || "").trim().replace(/_/g, "-").toLowerCase();
    if (!s) return "";
    if (s.startsWith("zh")) return /(?:-tw|-hk|-mo|-hant)/.test(s) ? "zh-TW" : "zh-CN";
    return "en";
  }

  let liveMagpieLang = normLang(query.get("lang"));
  let lang = liveMagpieLang || normLang(navigator.language) || "en";
  let state = null;
  let draftConfig = null;
  let pendingPatch = null;
  let pendingSilent = true;
  let inFlightSave = false;
  let mutationSeq = 0;
  let activePlat = "macos";
  let platInitialized = false;
  let lastTrustedState = null;
  let rotateArmed = false;
  let rotateTimer = null;
  let toastTimer = null;
  const openAccounts = new Set();

  function cloneConfig(cfg) {
    if (!cfg || typeof cfg !== "object") return null;
    return {
      ...cfg,
      enabledProviders: { ...(cfg.enabledProviders || {}) },
      selectedAccounts: Array.isArray(cfg.selectedAccounts) ? [...cfg.selectedAccounts] : [],
      excludedAccounts: Array.isArray(cfg.excludedAccounts) ? [...cfg.excludedAccounts] : [],
    };
  }

  function getWorkingConfig() {
    return draftConfig || state?.config || null;
  }

  function mergeConfigPatch(base, next) {
    const out = { ...(base || {}), ...(next || {}) };
    if (base?.enabledProviders || next?.enabledProviders) {
      out.enabledProviders = {
        ...(base?.enabledProviders || {}),
        ...(next?.enabledProviders || {}),
      };
    }
    return out;
  }

  function applyPatchToDraft(patch) {
    const base = cloneConfig(getWorkingConfig() || {});
    if (!base || !patch || typeof patch !== "object") return;
    for (const [k, v] of Object.entries(patch)) {
      if (k === "enabledProviders" && v && typeof v === "object") {
        base.enabledProviders = { ...(base.enabledProviders || {}), ...v };
      } else if (k === "selectedAccounts" && Array.isArray(v)) {
        base.selectedAccounts = [...v];
      } else if (k === "excludedAccounts" && Array.isArray(v)) {
        base.excludedAccounts = [...v];
      } else {
        base[k] = v;
      }
    }
    draftConfig = base;
  }

  function t(key, vars) {
    const table = MESSAGES[lang] || MESSAGES.en;
    const raw = table[key] ?? MESSAGES.en[key] ?? key;
    return vars ? raw.replace(/\{(\w+)\}/g, (_, k) => (vars[k] ?? "")) : raw;
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function applyStatic() {
    document.documentElement.lang = lang;
    document.title = t("title") + " · Magpie";
    document.querySelectorAll("[data-t]").forEach((el) => { el.textContent = t(el.dataset.t); });
    document.querySelectorAll("[data-t-title]").forEach((el) => { el.title = t(el.dataset.tTitle); });
    document.querySelectorAll("[data-t-ph]").forEach((el) => { el.placeholder = t(el.dataset.tPh); });
  }

  const THEME_KEYS = ["bg", "card", "fg", "fg-2", "muted", "faint", "line", "accent", "accent-soft", "accent-fg", "green", "red", "amber", "font", "code"];
  function applyThemeData(data) {
    const root = document.documentElement;
    if (typeof data?.dark === "boolean") {
      root.dataset.theme = data.dark ? "dark" : "light";
      root.style.colorScheme = data.dark ? "dark" : "light only";
    }
    if (data?.tokens && typeof data.tokens === "object") {
      for (const k of THEME_KEYS) {
        if (data.tokens[k]) root.style.setProperty("--" + k, data.tokens[k]);
      }
    }
  }

  (function initTheme() {
    const theme = query.get("theme");
    const dark = theme === "dark" ? true : theme === "light" ? false : matchMedia("(prefers-color-scheme: dark)").matches;
    let tokens = null;
    const rawTokens = query.get("tokens");
    if (rawTokens) {
      try { tokens = JSON.parse(decodeURIComponent(escape(atob(rawTokens)))); } catch {}
    }
    applyThemeData({ dark, tokens });
  })();

  window.addEventListener("message", (e) => {
    if (e.source !== parent) return;
    const m = e.data;
    if (!m || m.magpie !== 1 || m.event !== "theme" || !m.data) return;
    applyThemeData(m.data);
    const nextLang = normLang(m.data.lang);
    if (nextLang && nextLang !== liveMagpieLang) {
      liveMagpieLang = nextLang;
      if (state) {
        render();
        if (state.config?.magpieLang !== liveMagpieLang) {
          saveConfig({ magpieLang: liveMagpieLang }, { silent: true });
        }
      } else {
        lang = nextLang;
        applyStatic();
      }
    }
  });

  function showToast(text, level) {
    const el = $("saveToast");
    clearTimeout(toastTimer);
    if (!text) { el.className = "toast-pop"; return; }
    el.textContent = text;
    el.className = "toast-pop show" + (level === "err" ? " err" : level === "warn" ? " warn" : "");
    toastTimer = setTimeout(() => { el.classList.remove("show"); }, 2600);
  }

  async function apiFetch(path, opts = {}) {
    const headers = { "X-UI-Token": UI_TOKEN, ...(opts.headers || {}) };
    const res = await fetch(path, { cache: "no-store", ...opts, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  const postJson = (path, body) => apiFetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });

  function copyByCommand(text) {
    const was = document.activeElement;
    const box = document.createElement("textarea");
    box.value = text;
    box.setAttribute("readonly", "");
    box.style.cssText = "position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;pointer-events:none";
    document.body.appendChild(box);
    let ok = false;
    try {
      box.focus({ preventScroll: true });
      box.select();
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    box.remove();
    if (was && typeof was.focus === "function") {
      try { was.focus({ preventScroll: true }); } catch {}
    }
    return ok;
  }

  async function copyText(text, btn) {
    const val = String(text ?? "");
    if (!val) return;
    let ok = false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(val);
        ok = true;
      } catch {}
    }
    if (!ok) {
      ok = copyByCommand(val);
    }
    if (!ok) {
      try {
        const res = await postJson("api/copy", { text: val });
        ok = Boolean(res && res.ok);
      } catch {}
    }
    if (ok) {
      if (btn) {
        btn.textContent = t("copied");
        setTimeout(() => { btn.textContent = t("copy"); }, 1200);
      }
    } else {
      showToast(t("copyFail"), "err");
    }
  }

  function dur(ms) {
    if (!Number.isFinite(ms) || ms <= 0) return "";
    if (ms < 60000) return t("secs", { n: Math.max(1, Math.round(ms / 1000)) });
    const mins = Math.round(ms / 60000);
    if (mins < 60) return t("mins", { n: Math.max(1, mins) });
    const hrs = mins / 60;
    if (hrs < 48) return t("hours", { n: hrs < 10 ? hrs.toFixed(1).replace(/\.0$/, "") : Math.round(hrs) });
    return t("days", { n: (hrs / 24).toFixed(1).replace(/\.0$/, "") });
  }
  const untilMs = (ms) => dur(ms - Date.now());
  const untilIso = (iso) => (iso ? untilMs(Date.parse(iso)) : "");

  function mergeWindowText(secs) {
    const s = Math.max(0, Math.round(Number(secs) || 0));
    if (s === 0) return t("windowOff");
    if (s < 60) return t("secs", { n: s });
    if (s % 60 === 0) return t("mins", { n: s / 60 });
    return t("mins", { n: Math.floor(s / 60) }) + " " + t("secs", { n: s % 60 });
  }

  function waveTooltip(summaryWin, mergeSecs) {
    const waves = Array.isArray(summaryWin?.resetWaves) ? summaryWin.resetWaves : [];
    if (waves.length === 0) return "";
    const lines = [t("waveHead", { w: mergeWindowText(mergeSecs) })];
    waves.forEach((wave, i) => {
      lines.push(t("waveLine", {
        i: i + 1,
        d: untilIso(wave.at) || t("soon"),
        c: wave.count,
        n: summaryWin.accounts || wave.count,
        r: wave.restorePercent > 0 ? " +" + wave.restorePercent + "%" : "",
      }));
    });
    return lines.join("\n");
  }

  /**
   * Build WYSIWYG bars directly from the exact `payload` returned to clients,
   * guaranteeing Magpie preview === client received JSON 100%.
   */
  function extractWysiwygBars(providerId, payload, summaryWindows, mergeSecs) {
    if (!payload) return [];
    const wins = Array.isArray(summaryWindows) ? summaryWindows : [];
    const bars = [];
    const pushBar = (label, usedPct, resetMs, matchRe) => {
      const clampedUsed = Math.max(0, Math.min(100, Number(usedPct) || 0));
      const rem = Math.round((100 - clampedUsed) * 10) / 10;
      const summaryWin = matchRe ? wins.find((w) => matchRe.test(String(w.name || ""))) : wins[0];
      const resetText = Number.isFinite(resetMs) && resetMs > Date.now() ? t("resetIn", { d: untilMs(resetMs) }) : "";
      bars.push({
        label,
        rem,
        resetText,
        tip: waveTooltip(summaryWin, mergeSecs),
      });
    };

    if (providerId === "claude") {
      if (payload.five_hour) {
        pushBar(t("win5h"), payload.five_hour.utilization, payload.five_hour.resets_at ? Date.parse(payload.five_hour.resets_at) : NaN, /5\s*h|five.?hour|session/i);
      }
      if (payload.seven_day) {
        pushBar(t("win7d"), payload.seven_day.utilization, payload.seven_day.resets_at ? Date.parse(payload.seven_day.resets_at) : NaN, /^(?:7\s*d|weekly|week)/i);
      }
      if (Array.isArray(payload.limits)) {
        payload.limits.forEach((lim) => {
          const name = lim?.scope?.model?.display_name || "7d";
          pushBar("7d · " + name, lim.percent, lim.resets_at ? Date.parse(lim.resets_at) : NaN, null);
        });
      }
      if (payload.extra_usage && typeof payload.extra_usage.utilization === "number") {
        pushBar(t("winExtra"), payload.extra_usage.utilization, NaN, /extra|credit/i);
      }
    } else if (providerId === "codex") {
      const p = payload.rate_limit?.primary_window;
      const s = payload.rate_limit?.secondary_window;
      const formatCodexWinLabel = (win, fallback) => {
        const secs = Number(win?.limit_window_seconds);
        if (!Number.isFinite(secs) || secs <= 0) return fallback;
        if (secs >= 25 * 86400) return Math.round(secs / 86400) + "d";
        if (secs >= 86400 && secs % 86400 === 0) return secs / 86400 + "d";
        if (secs >= 3600 && secs % 3600 === 0) return secs / 3600 + "h";
        if (secs >= 60 && secs % 60 === 0) return secs / 60 + "m";
        return fallback;
      };
      if (p) {
        pushBar(
          formatCodexWinLabel(p, t("win5h")),
          p.used_percent,
          p.reset_at ? p.reset_at * 1000 : NaN,
          /5[\s-]*h|five.?hour|session|month|30[\s-]*d/i,
        );
      }
      if (s) {
        pushBar(
          formatCodexWinLabel(s, t("win7d")),
          s.used_percent,
          s.reset_at ? s.reset_at * 1000 : NaN,
          /7[\s-]*d|week/i,
        );
      }
    } else if (providerId === "gemini") {
      const buckets = Array.isArray(payload.buckets) ? payload.buckets : [];
      buckets.forEach((b, idx) => {
        const frac = Math.max(0, Math.min(1, Number(b?.remainingFraction) || 0));
        const usedPct = (1 - frac) * 100;
        const resetMs = b?.resetTime ? Date.parse(b.resetTime) : NaN;
        const label = String(b?.modelId || "Gemini").trim();
        const summaryWin =
          wins.find((w) => String(w.model || w.name || "") === label) || wins[idx];
        const clampedUsed = Math.max(0, Math.min(100, usedPct));
        const rem = Math.round((100 - clampedUsed) * 10) / 10;
        const resetText =
          Number.isFinite(resetMs) && resetMs > Date.now() ? t("resetIn", { d: untilMs(resetMs) }) : "";
        bars.push({
          label,
          rem,
          resetText,
          tip: waveTooltip(summaryWin, mergeSecs),
        });
      });
    } else if (providerId === "antigravity") {
      const buckets = Array.isArray(payload.buckets) ? payload.buckets : [];
      buckets.forEach((b, idx) => {
        const frac = Math.max(0, Math.min(1, Number(b?.remainingFraction) || 0));
        const usedPct = (1 - frac) * 100;
        const resetMs = b?.resetTime ? Date.parse(b.resetTime) : NaN;
        const baseName = String(b?.displayName || b?.bucketId || t("quota")).trim();
        const winTag = b?.window === "5h" ? t("win5h") : b?.window === "weekly" ? t("win7d") : String(b?.window || "");
        const alreadyHasWin =
          (b?.window === "5h" && /5[\s-]*h|five.?hour/i.test(baseName)) ||
          (b?.window === "weekly" && /7[\s-]*d|week/i.test(baseName));
        const label = winTag && !alreadyHasWin ? baseName + " · " + winTag : baseName;
        const summaryWin = wins[idx] || wins[0];
        const clampedUsed = Math.max(0, Math.min(100, usedPct));
        const rem = Math.round((100 - clampedUsed) * 10) / 10;
        const resetText =
          Number.isFinite(resetMs) && resetMs > Date.now() ? t("resetIn", { d: untilMs(resetMs) }) : "";
        bars.push({
          label,
          rem,
          resetText,
          tip: waveTooltip(summaryWin, mergeSecs),
        });
      });
    } else if (providerId === "grok") {
      if (typeof payload.config?.creditUsagePercent === "number") {
        const endIso = payload.config?.currentPeriod?.end;
        pushBar(t("winCredits"), payload.config.creditUsagePercent, endIso ? Date.parse(endIso) : NaN, /.*/);
      }
    }
    return bars;
  }

  function renderWysiwygBars(p, mergeSecs) {
    const bars = extractWysiwygBars(p.provider, p.payload, p.summary?.windows, mergeSecs);
    if (bars.length === 0) return "";
    return '<div class="bar-grid">' + bars.map((b) => {
      const cls = b.rem <= 15 ? " low" : b.rem <= 40 ? " mid" : "";
      const remLabel = Number.isInteger(b.rem) ? b.rem + "%" : b.rem.toFixed(1) + "%";
      return '<div class="qbar"' + (b.tip ? ' title="' + esc(b.tip) + '"' : "") + ">" +
        '<div class="qbar-top"><strong>' + esc(b.label) + " · " + esc(t("left", { p: remLabel })) + "</strong>" +
        '<span class="muted small">' + esc(b.resetText) + "</span></div>" +
        '<div class="qbar-track"><div class="qbar-fill' + cls + '" style="width:' + Math.max(0, Math.min(100, b.rem)) + '%"></div></div></div>';
    }).join("") + "</div>";
  }

  function renderAccountChips(windows) {
    if (!Array.isArray(windows) || windows.length === 0) return '<span class="muted small">' + esc(t("noData")) + "</span>";
    return windows.map((w) => {
      const isHeld = Boolean(w.held);
      const resetSource = isHeld && "displayResetsAt" in w ? w.displayResetsAt : w.resetsAt;
      const reset = resetSource ? untilIso(resetSource) : "";
      const rem = isHeld && typeof w.effectiveRemaining === "number"
        ? Math.round(w.effectiveRemaining)
        : (typeof w.remaining === "number" ? Math.round(w.remaining) : (w.used != null ? Math.round(100 - Number(w.used)) : null));
      const tipAttr = isHeld && w.blockedBy ? ' title="' + esc(t("heldBy", { w: w.blockedBy })) + '"' : "";
      return '<span class="win-chip' + (isHeld ? " held" : "") + '"' + tipAttr + ">" + esc(w.name || t("quota")) + " " + esc(rem != null ? t("left", { p: rem + "%" }) : "-") +
        (reset ? " · " + esc(t("resetIn", { d: reset })) : "") + "</span>";
    }).join("");
  }

  function updateCaCommands() {
    const cmds = state?.ca?.commands?.[activePlat];
    $("caInstallCmd").textContent = cmds?.install || "-";
    $("caUninstallCmd").textContent = cmds?.uninstall || "-";
    document.querySelectorAll("#caPlatformTabs button").forEach((b) => {
      b.classList.toggle("active", b.dataset.plat === activePlat);
    });
  }

  function renderCa() {
    const ca = state?.ca;
    if (!ca) return;
    if (!platInitialized) {
      platInitialized = true;
      activePlat = ca.platform === "win32" ? "windows" : ca.platform === "linux" ? "linux" : "macos";
    }
    const trusted = Boolean(ca.trust?.trusted);
    const badge = $("caTrustBadge");
    if (trusted) {
      badge.className = "tag ok";
      badge.textContent = t("caTrusted");
    } else if (ca.trust?.status === "untrusted") {
      badge.className = "tag warn";
      badge.textContent = t("caUntrusted");
    } else {
      badge.className = "tag";
      badge.textContent = t("caUnknown");
    }
    $("caSummaryShort").textContent = ca.sha256 ? ca.sha256.slice(0, 17) + "…" : "";
    $("caSha256").textContent = ca.sha256 || "-";
    $("caPathCode").textContent = ca.caCertPath || "-";

    // Auto-collapse CA card once trusted; auto-open when untrusted.
    if (lastTrustedState !== trusted) {
      lastTrustedState = trusted;
      $("caCard").open = !trusted;
    }
    updateCaCommands();
  }

  function renderProviders() {
    const wrap = $("providersWrap");
    const cfg = state.config;
    const errBox = $("magpieErrBox");
    if (state.magpieError) {
      errBox.hidden = false;
      errBox.textContent = t("magpieErrBox", { url: state.resolvedMagpieUrl || "", err: state.magpieError });
    } else {
      errBox.hidden = true;
    }

    const order = ["claude", "codex", "gemini", "antigravity", "grok"];

    const html = order.map((id) => {
      const p = state.providers?.[id];
      if (!p) return "";
      const countText = t("acctCount", { sel: p.selectedAccounts, en: p.enabledAccounts }) +
        (p.disabledAccounts > 0 ? t("acctTotalNote", { dis: p.disabledAccounts }) : "");
      const barsHtml = p.enabled && p.hasQuotaData ? renderWysiwygBars(p, cfg.resetMergeWindowSecs) : "";

      const isOpen = openAccounts.has(id);
      let acctsHtml = "";
      if (p.accounts.length === 0) {
        acctsHtml = '<div class="muted small">' + esc(t("noAccounts")) + "</div>";
      } else {
        const rows = p.accounts.map((a) => {
          const dim = a.disabledInMagpie || !a.checked || !p.enabled;
          const badge = a.disabledInMagpie
            ? '<span class="tag">' + esc(t("disabledInMagpie")) + "</span>"
            : a.checked
              ? '<span class="tag ok">' + esc(t("included")) + "</span>"
              : '<span class="tag">' + esc(t("excluded")) + "</span>";
          return '<div class="acct-row' + (dim ? " dim" : "") + '">' +
            '<input type="checkbox" data-acct="' + esc(a.key) + '"' + (a.legacyKey ? ' data-legacy-acct="' + esc(a.legacyKey) + '"' : "") + (a.checked ? " checked" : "") + (a.disabledInMagpie ? " disabled" : "") + ">" +
            '<div><div>' + esc(a.displayLabel) + (a.plan ? ' <span class="tag">' + esc(a.plan) + "</span>" : "") + "</div>" +
            (a.error ? '<div class="small" style="color:var(--red)">' + esc(a.error) + "</div>" : "") + "</div>" +
            '<div>' + renderAccountChips(a.windows) + "</div>" +
            '<div>' + badge + "</div></div>";
        }).join("");
        acctsHtml = '<details class="sub-details" data-prov-details="' + esc(id) + '"' + (isOpen ? " open" : "") + '>' +
          '<summary class="muted small">' + esc(t("accountsToggle", { n: p.accounts.length })) + "</summary>" +
          '<div class="acct-list">' + rows + "</div></details>";
      }

      const emptyTagKey = cfg.fallbackUpstreamOnEmpty ? "emptyPoolBadge" : "emptyPoolStrictBadge";
      const statusBadge = !p.enabled
        ? '<span class="tag">' + esc(t("disabled")) + "</span>"
        : p.selectedAccounts === 0
          ? '<span class="tag warn">' + esc(t(emptyTagKey)) + "</span>"
          : '<span class="tag ok">' + esc(t("enabled")) + "</span>";

      const extraHosts = Array.isArray(p.hosts) && p.hosts.length > 1 ? p.hosts.length - 1 : 0;
      const sharedHostBadge = extraHosts > 0
        ? ' <span class="tag" title="' + esc(p.hosts.join(", ")) + '">+' + extraHosts + "</span>"
        : "";

      return '<div class="prov-card' + (p.enabled ? "" : " off") + '">' +
        '<div class="prov-head">' +
          '<div class="row">' +
            '<input type="checkbox" class="sw" data-prov-toggle="' + esc(id) + '"' + (p.enabled ? " checked" : "") + ">" +
            '<div><div class="domain-title">' + esc(p.host) + sharedHostBadge + '</div>' +
            '<div class="path-sub">' + esc(p.displayName) + " · " + esc(p.method || "GET") + " " + esc(p.path) + "</div></div>" +
            statusBadge +
          "</div>" +
          '<span class="muted small">' + esc(countText) + "</span>" +
        "</div>" +
        '<div class="prov-body">' + barsHtml + acctsHtml + "</div></div>";
    }).join("");

    wrap.innerHTML = html;

    wrap.querySelectorAll("[data-prov-details]").forEach((el) => {
      el.addEventListener("toggle", () => {
        if (el.open) openAccounts.add(el.dataset.provDetails);
        else openAccounts.delete(el.dataset.provDetails);
      });
    });

    wrap.querySelectorAll("[data-prov-toggle]").forEach((el) => {
      el.addEventListener("change", () => {
        const prov = el.dataset.provToggle;
        saveConfig({ enabledProviders: { [prov]: el.checked } });
      });
    });

    wrap.querySelectorAll("[data-acct]").forEach((el) => {
      el.addEventListener("change", () => {
        const key = el.dataset.acct;
        const legacyKey = el.dataset.legacyAcct || "";
        const working = getWorkingConfig() || {};
        const excluded = new Set(working.excludedAccounts || []);
        const selected = new Set(working.selectedAccounts || []);
        if (legacyKey && legacyKey !== key) {
          excluded.delete(legacyKey);
          selected.delete(legacyKey);
        }
        if (working.selectionMode === "only-selected") {
          if (el.checked) { selected.add(key); excluded.delete(key); }
          else { selected.delete(key); }
        } else {
          if (el.checked) excluded.delete(key);
          else excluded.add(key);
        }
        saveConfig({
          selectedAccounts: [...selected],
          excludedAccounts: [...excluded],
        });
      });
    });
  }

  function renderActivity() {
    const wrap = $("activityWrap");
    const list = Array.isArray(state?.activity) ? state.activity : [];
    const hit = state?.stats?.interceptedCount || 0;
    $("activitySummaryText").textContent = t("activitySummaryCount", { n: list.length, hit });
    if (list.length === 0) {
      wrap.innerHTML = '<div class="hint">' + esc(t("activityEmpty")) + "</div>";
      return;
    }
    const actionLabel = (act) => {
      if (act === "intercepted") return '<span class="tag ok">' + esc(t("actIntercepted")) + "</span>";
      if (act === "passthrough-empty") return '<span class="tag warn">' + esc(t("actPassthroughEmpty")) + "</span>";
      if (act === "direct") return '<span class="tag accent">' + esc(t("actDirect")) + "</span>";
      return '<span class="tag">' + esc(t("actFallback")) + "</span>";
    };
    const rows = list.map((item) => {
      const timeStr = new Date(item.timestamp).toLocaleTimeString([], { hour12: false });
      return "<tr>" +
        '<td class="mono">' + esc(timeStr) + "</td>" +
        "<td>" + esc(item.provider) + "</td>" +
        '<td class="mono">' + esc(item.path) + "</td>" +
        "<td>" + actionLabel(item.action) + " " + esc(item.statusCode || "") + "</td>" +
        '<td class="mono">' + esc(item.latencyMs + " ms") + "</td>" +
        '<td class="mono">' + esc(item.summaryText || "-") + "</td></tr>";
    }).join("");
    wrap.innerHTML = "<table><thead><tr><th>" + esc(t("colTime")) + "</th><th>" + esc(t("colProvider")) +
      "</th><th>" + esc(t("colPath")) + "</th><th>" + esc(t("colAction")) + "</th><th>" + esc(t("colLatency")) +
      "</th><th>" + esc(t("colSummary")) + "</th></tr></thead><tbody>" + rows + "</tbody></table>";
  }

  function renderAdvanced() {
    const cfg = state.config;
    document.querySelectorAll("#refreshModeGrid [data-rmode]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.rmode === cfg.refreshMode);
    });
    $("fallbackEmptyToggle").checked = cfg.fallbackUpstreamOnEmpty !== false;
    $("stripAnthropicToggle").checked = cfg.stripAnthropicRateLimitHeaders !== false;

    const resetOn = ["latest", "earliest", "average"].includes(cfg.pooledResetStrategy);
    $("resetToggle").checked = resetOn;
    const pick = resetOn ? cfg.pooledResetStrategy : (cfg.pooledResetPick || "latest");
    document.querySelectorAll("#resetPicks [data-pick]").forEach((btn) => {
      btn.classList.toggle("active", resetOn && btn.dataset.pick === pick);
      btn.disabled = !resetOn;
    });

    const secs = Number(cfg.resetMergeWindowSecs) || 0;
    const useMins = secs > 0 && secs % 60 === 0;
    $("resetWindowUnit").value = useMins ? "min" : "sec";
    $("resetWindowInput").value = String(useMins ? secs / 60 : secs);

    const autoLangKey = state.autoLang === "zh-CN" ? "langName_zhCN" : state.autoLang === "zh-TW" ? "langName_zhTW" : "langName_en";
    $("langAutoOpt").textContent = t("langAuto", { l: t(autoLangKey) });
    $("languageSelect").value = cfg.language || "auto";

    $("upstreamProxyInput").value = cfg.upstreamProxy || "";
    $("upstreamProxyInput").dataset.initial = cfg.upstreamProxy || "";
    $("noProxyInput").value = cfg.noProxy || "";
    $("magpieUrlInput").value = cfg.magpieUrl || "";
    $("magpieKeyInput").value = "";
    $("magpieKeyInput").placeholder = cfg.hasMagpieApiKey ? t("magpieKeySetPh") : t("magpieKeyEmptyPh");
    $("clearMagpieKeyBtn").hidden = !cfg.hasMagpieApiKey;
    $("portInput").value = String(state.port || cfg.port || 3479);

    const upstreamShort = cfg.upstreamProxyHostPort || cfg.upstreamProxy || "";
    $("advSummary").textContent =
      (cfg.refreshMode === "live" ? "live" : "kept") +
      (upstreamShort ? " · " + upstreamShort : " · direct") +
      " · :" + state.port;
  }

  function render() {
    if (!state) return;
    const cfg = state.config;
    lang = (cfg.language && cfg.language !== "auto") ? cfg.language : (liveMagpieLang || state.lang || "en");
    applyStatic();

    const dot = $("statusDot");
    if (state.magpieError) {
      dot.className = "dot warn";
      $("statusText").textContent = t("statusMagpieErr");
    } else {
      dot.className = "dot ok";
      $("statusText").textContent = t("statusReady", { p: state.port });
    }

    $("proxyUrlCode").textContent = state.proxyUrl || "-";
    $("pacUrlCode").textContent = state.pacUrl || (state.proxyUrl ? state.proxyUrl + "/proxy.pac" : "-");

    $("quickUpstreamInput").value = cfg.upstreamProxy || "";
    $("quickUpstreamInput").dataset.initial = cfg.upstreamProxy || "";

    const egressBadge = $("egressBadge");
    if (cfg.upstreamProxy) {
      const hostPort = cfg.upstreamProxyHostPort || cfg.upstreamProxy;
      egressBadge.className = "tag accent";
      egressBadge.textContent = t("egressUpstream", { u: hostPort });
    } else {
      egressBadge.className = "tag ok";
      egressBadge.textContent = t("egressDirect");
    }
    const hasUpAuth = Boolean(cfg.hasUpstreamAuth);
    $("upstreamAuthBadge").hidden = !hasUpAuth;
    $("clearUpstreamAuthBtn").hidden = !hasUpAuth;

    const st = state.stats || {};
    $("statsBadges").innerHTML =
      '<span class="tag ok">' + esc(t("statIntercepted", { n: st.interceptedCount || 0 })) + "</span>" +
      '<span class="tag">' + esc(t("statEmptyPass", { n: st.passthroughEmptyCount || 0 })) + "</span>" +
      '<span class="tag accent">' + esc(t("statDirect", { n: st.directCount || 0 })) + "</span>";

    const directItems = [
      ["Claude", state.proxyUrl + "/direct/claude/api/oauth/usage"],
      ["Codex", state.proxyUrl + "/direct/codex/backend-api/wham/usage"],
      ["Gemini CLI", state.proxyUrl + "/direct/gemini/v1internal:retrieveUserQuota"],
      ["Antigravity", state.proxyUrl + "/direct/antigravity/v1internal:retrieveUserQuotaSummary"],
      ["Grok", state.proxyUrl + "/direct/grok/v1/billing"],
    ];
    $("directList").innerHTML = directItems.map(([name, u]) =>
      '<span class="muted">' + esc(name) + '</span><code>' + esc(u) +
      '</code><button type="button" class="quiet" data-copy-val="' + esc(u) + '">' + esc(t("copy")) + "</button>"
    ).join("");
    $("directList").querySelectorAll("[data-copy-val]").forEach((btn) => {
      btn.addEventListener("click", () => copyText(btn.dataset.copyVal, btn));
    });

    renderCa();
    renderProviders();
    renderActivity();
    renderAdvanced();
  }

  async function loadStatus(opts = {}) {
    const startSeq = mutationSeq;
    const qs = new URLSearchParams();
    if (opts.refresh) qs.set("refresh", "1");
    if (opts.checkTrust) qs.set("checkTrust", "1");
    const suffix = qs.toString() ? "?" + qs.toString() : "";
    const fresh = await apiFetch("api/status" + suffix);
    if (mutationSeq !== startSeq) return;
    state = fresh;
    draftConfig = cloneConfig(state?.config);
    render();
    if (liveMagpieLang && state?.config?.magpieLang !== liveMagpieLang) {
      saveConfig({ magpieLang: liveMagpieLang }, { silent: true });
    }
  }

  async function flushSaveQueue() {
    if (inFlightSave) return;
    inFlightSave = true;
    try {
      while (pendingPatch !== null) {
        const batch = pendingPatch;
        const batchSeq = mutationSeq;
        const batchSilent = pendingSilent;
        pendingPatch = null;
        pendingSilent = true;

        const res = await postJson("api/config", batch);
        if (mutationSeq !== batchSeq) continue;

        if (res.status) {
          state = res.status;
          draftConfig = cloneConfig(state?.config);
          render();
        } else {
          await loadStatus();
        }
        if (!batchSilent) showToast(t("saved"));
      }
    } catch (err) {
      pendingPatch = null;
      pendingSilent = true;
      showToast(t("saveFail", { e: String(err?.message || err) }), "err");
      await loadStatus().catch(() => {});
    } finally {
      inFlightSave = false;
      if (pendingPatch !== null) {
        flushSaveQueue();
      }
    }
  }

  function saveConfig(patch, { silent = false } = {}) {
    mutationSeq += 1;
    applyPatchToDraft(patch);
    pendingPatch = pendingPatch
      ? mergeConfigPatch(pendingPatch, patch)
      : mergeConfigPatch({}, patch);
    pendingSilent = pendingSilent && silent;
    return flushSaveQueue();
  }

  // Prevent clicking buttons inside <summary> from toggling <details>.
  $("caQuickBtns").addEventListener("click", (e) => e.stopPropagation());
  $("clearActivityBtn").addEventListener("click", async (e) => {
    e.stopPropagation();
    try {
      const res = await postJson("api/activity/clear", {});
      if (state) {
        state.activity = res.activity || [];
        state.stats = res.stats || state.stats;
        render();
      }
    } catch (err) {
      showToast(String(err?.message || err), "err");
    }
  });

  $("refreshBtn").addEventListener("click", () => loadStatus({ refresh: true, checkTrust: true }).catch((e) => showToast(String(e?.message || e), "err")));
  $("copyProxyBtn").addEventListener("click", () => copyText(state?.proxyUrl || "", $("copyProxyBtn")));
  $("copyPacBtn").addEventListener("click", () => copyText(state?.pacUrl || "", $("copyPacBtn")));
  $("copyShaBtn").addEventListener("click", () => copyText(state?.ca?.sha256 || "", $("copyShaBtn")));
  $("copyCaPathBtn").addEventListener("click", () => copyText(state?.ca?.caCertPath || "", $("copyCaPathBtn")));
  $("copyInstallBtn").addEventListener("click", () => copyText($("caInstallCmd").textContent || "", $("copyInstallBtn")));
  $("copyUninstallBtn").addEventListener("click", () => copyText($("caUninstallCmd").textContent || "", $("copyUninstallBtn")));

  document.querySelectorAll("#caPlatformTabs button").forEach((btn) => {
    btn.addEventListener("click", () => {
      activePlat = btn.dataset.plat;
      updateCaCommands();
    });
  });

  $("recheckTrustBtn").addEventListener("click", async () => {
    const btn = $("recheckTrustBtn");
    btn.disabled = true;
    $("caTrustBadge").textContent = t("caChecking");
    try {
      const res = await postJson("api/ca/check-trust", {});
      if (state) state.ca = res.ca;
      renderCa();
      showToast(res.ca?.trust?.trusted ? t("caTrustOkToast") : t("caTrustNoToast"), res.ca?.trust?.trusted ? "" : "warn");
    } catch (err) {
      showToast(String(err?.message || err), "err");
    } finally {
      btn.disabled = false;
    }
  });

  $("rotateCaBtn").addEventListener("click", async () => {
    const btn = $("rotateCaBtn");
    if (!rotateArmed) {
      rotateArmed = true;
      btn.textContent = t("caRotateConfirm");
      clearTimeout(rotateTimer);
      rotateTimer = setTimeout(() => {
        rotateArmed = false;
        btn.textContent = t("caRotateBtn");
      }, 4000);
      return;
    }
    rotateArmed = false;
    clearTimeout(rotateTimer);
    btn.disabled = true;
    try {
      const res = await postJson("api/ca/rotate", {});
      if (state) state.ca = res.ca;
      renderCa();
      showToast(t("caRotatedToast"), "warn");
    } catch (err) {
      showToast(String(err?.message || err), "err");
    } finally {
      btn.disabled = false;
      btn.textContent = t("caRotateBtn");
    }
  });

  document.querySelectorAll("#refreshModeGrid [data-rmode]").forEach((btn) => {
    btn.addEventListener("click", () => saveConfig({ refreshMode: btn.dataset.rmode }));
  });

  $("fallbackEmptyToggle").addEventListener("change", () => {
    saveConfig({ fallbackUpstreamOnEmpty: $("fallbackEmptyToggle").checked });
  });

  $("stripAnthropicToggle").addEventListener("change", () => {
    saveConfig({ stripAnthropicRateLimitHeaders: $("stripAnthropicToggle").checked });
  });

  $("resetToggle").addEventListener("change", () => {
    const on = $("resetToggle").checked;
    const pick = state?.config?.pooledResetPick || "latest";
    saveConfig({ pooledResetStrategy: on ? pick : "when-aligned" });
  });

  document.querySelectorAll("#resetPicks [data-pick]").forEach((btn) => {
    btn.addEventListener("click", () => {
      saveConfig({ pooledResetStrategy: btn.dataset.pick, pooledResetPick: btn.dataset.pick });
    });
  });

  const saveWindow = () => {
    const val = Math.max(0, Math.round(Number($("resetWindowInput").value) || 0));
    const secs = $("resetWindowUnit").value === "min" ? val * 60 : val;
    saveConfig({ resetMergeWindowSecs: Math.min(86400, secs) });
  };
  $("resetWindowInput").addEventListener("change", saveWindow);
  $("resetWindowUnit").addEventListener("change", saveWindow);

  $("languageSelect").addEventListener("change", () => {
    saveConfig({ language: $("languageSelect").value });
  });

  const saveQuickUpstream = () => {
    const input = $("quickUpstreamInput");
    const val = input.value.trim();
    if (state?.config?.hasUpstreamAuth && val === (input.dataset.initial || "")) {
      showToast(t("saved"));
      return;
    }
    saveConfig({ upstreamProxy: val });
  };
  $("saveQuickUpstreamBtn").addEventListener("click", saveQuickUpstream);
  $("clearUpstreamAuthBtn").addEventListener("click", () => {
    saveConfig({ clearUpstreamAuth: true });
  });
  $("quickUpstreamInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      saveQuickUpstream();
    }
  });

  $("saveNetBtn").addEventListener("click", () => {
    const upInput = $("upstreamProxyInput");
    const upVal = upInput.value.trim();
    const patch = {
      noProxy: $("noProxyInput").value.trim(),
      magpieUrl: $("magpieUrlInput").value.trim(),
    };
    if (!state?.config?.hasUpstreamAuth || upVal !== (upInput.dataset.initial || "")) {
      patch.upstreamProxy = upVal;
    }
    const keyVal = $("magpieKeyInput").value.trim();
    if (keyVal) patch.magpieApiKey = keyVal;
    saveConfig(patch);
  });

  $("clearMagpieKeyBtn").addEventListener("click", () => {
    saveConfig({ clearMagpieApiKey: true });
  });

  function isDirectLoopbackPortMatch(oldPort) {
    if (query.get("via") === "service") return false;
    const host = String(location.hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
    const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
    if (!isLoopback) return false;
    const currentPort = location.port
      ? Number(location.port)
      : location.protocol === "https:"
        ? 443
        : 80;
    return Number(oldPort) > 0 && currentPort === Number(oldPort);
  }

  function resolveSameOriginBootUrl() {
    const raw = query.get("boot");
    if (!raw) return "";
    try {
      const u = new URL(raw, location.href);
      if ((u.protocol === "http:" || u.protocol === "https:") && u.origin === location.origin) {
        return u.toString();
      }
    } catch {}
    return "";
  }

  $("switchPortBtn").addEventListener("click", async () => {
    const nextPort = Number($("portInput").value);
    if (!Number.isInteger(nextPort) || nextPort < 1 || nextPort > 65535) {
      showToast(t("badPort"), "err");
      return;
    }
    const oldPort = Number(state?.port || state?.config?.port || 0);
    const btn = $("switchPortBtn");
    btn.disabled = true;
    showToast(t("switchingPort", { p: nextPort }));
    try {
      const res = await postJson("api/port", { port: nextPort });
      if (res.changed && res.port) {
        const syncFailed =
          res.magpieSync &&
          (res.magpieSync.status === "error" || res.magpieSync.reason === "entry-not-found");
        if (syncFailed) {
          showToast(t("portSyncWarn", { p: res.port }), "warn");
        } else {
          showToast(t("portSwitched", { p: res.port }));
        }
        const navDelay = syncFailed ? 1600 : isDirectLoopbackPortMatch(oldPort) ? 350 : 450;
        if (isDirectLoopbackPortMatch(oldPort)) {
          const nextUrl = new URL(location.href);
          nextUrl.port = String(res.port);
          setTimeout(() => location.replace(nextUrl.toString()), navDelay);
        } else {
          const bootUrl = resolveSameOriginBootUrl();
          setTimeout(() => {
            if (bootUrl) location.replace(bootUrl);
            else location.reload();
          }, navDelay);
        }
      } else {
        showToast(t("saved"));
      }
    } catch (err) {
      showToast(String(err?.message || err), "err");
    } finally {
      btn.disabled = false;
    }
  });

  applyStatic();
  loadStatus().catch((err) => {
    showToast(String(err?.message || err), "err");
  });
}

export function renderUiHtml({ uiToken }) {
  return (
    "<!doctype html>\n" +
    '<html lang="en">\n<head>\n<meta charset="utf-8">\n' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
    "<title>Quota Proxy · Magpie</title>\n" +
    "<style>" + CSS + "</style>\n" +
    "</head>\n<body>\n" +
    BODY +
    "\n<script>\n(" +
    clientMain.toString() +
    ")(" +
    jsonForScript(uiToken) +
    "," +
    jsonForScript(UI_MESSAGES) +
    ");\n</script>\n</body>\n</html>\n"
  );
}
