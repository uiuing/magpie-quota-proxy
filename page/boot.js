// Bootstrap page inside Magpie's sandboxed iframe (connect-src 'none', frame-src 'none').
// Navigates the frame to the plugin's own local HTTP service (or magpie.service
// when viewed remotely through `magpie web`), forwarding Magpie's theme tokens,
// language, and any `_o` browser-origin parameter used by reverse-proxy CSP.

(async () => {
  const DEFAULT_PORT = 3479;
  const BRIDGE_TIMEOUT_MS = 2500;
  let port = DEFAULT_PORT;
  let savedOptions = {};
  let theme = "";
  let tokens = null;
  let service = "";
  let lang = "";

  const applyWords = (rawLang) => {
    const say = words(rawLang || navigator.language);
    const said0 = document.getElementById("said");
    if (said0 && !document.getElementById("boot-fallback")) said0.textContent = say.connecting;
    const title0 = document.getElementById("bootTitle");
    if (title0) title0.textContent = say.title;
    return say;
  };

  let say = applyWords("");

  const withTimeout = (promise, ms) =>
    Promise.race([
      Promise.resolve(promise),
      new Promise((_, reject) => setTimeout(() => reject(new Error("bridge-timeout")), ms)),
    ]);

  try {
    if (window.magpie?.ready) {
      const t = await withTimeout(window.magpie.ready, BRIDGE_TIMEOUT_MS);
      if (t) {
        if (typeof t.dark === "boolean") theme = t.dark ? "dark" : "light";
        if (t.tokens && typeof t.tokens === "object") tokens = t.tokens;
        if (typeof t.lang === "string" && t.lang.trim()) lang = t.lang.trim();
      }
    }
  } catch { /* fallback to browser defaults */ }

  say = applyWords(lang);

  try {
    const s = window.magpie?.service;
    if (typeof s === "string" && /^https?:\/\//.test(s)) service = s;
  } catch { /* desktop or older magpie */ }

  try {
    if (window.magpie?.options?.get) {
      const o = await withTimeout(window.magpie.options.get(), BRIDGE_TIMEOUT_MS);
      if (o && typeof o === "object") {
        savedOptions = { ...o };
        if (Number.isFinite(Number(o.port)) && Number(o.port) > 0) {
          port = Number(o.port);
        }
      }
    }
  } catch { /* default port */ }

  const pageParams = new URLSearchParams(location.search);
  const ownOrigin = pageParams.get("_o");

  const applyParams = (u) => {
    if (theme) u.searchParams.set("theme", theme);
    if (lang) u.searchParams.set("lang", lang);
    if (ownOrigin && !u.searchParams.has("_o")) u.searchParams.set("_o", ownOrigin);
    const slim = {};
    for (const [k, v] of Object.entries(tokens || {})) {
      const s = String(v ?? "").trim();
      if (s) slim[k] = s;
    }
    if (Object.keys(slim).length > 0) {
      try {
        u.searchParams.set("tokens", btoa(unescape(encodeURIComponent(JSON.stringify(slim)))));
      } catch { /* skip tokens if encoding fails */ }
    }
    return u.toString();
  };

  const AUTO_RETRY_INTERVAL_MS = 2500;
  const FALLBACK_SHOW_MS = 5000;

  function armRecovery(p, targetUrl) {
    let manualPortPanel = null;
    let switching = false;

    const retryTimer = setInterval(() => {
      if (switching) return;
      if (manualPortPanel && manualPortPanel.open) return;
      location.replace(targetUrl);
    }, AUTO_RETRY_INTERVAL_MS);

    setTimeout(() => {
      const said = document.getElementById("said");
      if (!said || document.getElementById("boot-fallback")) return;
      said.textContent = "";
      const box = document.createElement("div");
      box.id = "boot-fallback";

      const msg = document.createElement("p");
      msg.textContent = say.waiting.replace("{p}", String(p));
      box.appendChild(msg);

      const actions = document.createElement("div");
      actions.style.cssText =
        "display:flex;gap:8px;justify-content:center;align-items:center;margin-top:10px;flex-wrap:wrap;";

      const retryBtn = document.createElement("button");
      retryBtn.type = "button";
      retryBtn.textContent = say.retry;
      retryBtn.onclick = () => {
        if (switching) return;
        location.replace(targetUrl);
      };
      actions.appendChild(retryBtn);
      box.appendChild(actions);

      if (window.magpie?.options?.set) {
        const details = document.createElement("details");
        details.id = "boot-port-details";
        details.style.cssText = "margin-top:14px;text-align:center;";
        manualPortPanel = details;

        const summary = document.createElement("summary");
        summary.textContent = say.portSwitchSummary;
        summary.style.cssText = "cursor:pointer;font-size:12px;opacity:.85;";
        details.appendChild(summary);

        const warn = document.createElement("p");
        warn.textContent = say.portSwitchWarn;
        warn.style.cssText = "font-size:12px;opacity:.8;margin:8px 0;";
        details.appendChild(warn);

        const controls = document.createElement("div");
        controls.style.cssText =
          "display:flex;gap:8px;justify-content:center;align-items:center;margin-top:8px;flex-wrap:wrap;";

        const input = document.createElement("input");
        input.id = "boot-port-input";
        input.type = "number";
        input.min = "1";
        input.max = "65535";
        input.value = "";
        input.placeholder = say.portPh;
        input.style.cssText = "width:112px;padding:4px 8px;border-radius:6px;";

        const switchBtn = document.createElement("button");
        switchBtn.type = "button";
        switchBtn.textContent = say.switchPort;
        switchBtn.onclick = async () => {
          if (switching) return;
          const raw = String(input.value || "").trim();
          const nextPort = Number(raw);
          if (!raw || !Number.isInteger(nextPort) || nextPort < 1 || nextPort > 65535) {
            msg.textContent = say.badPort;
            return;
          }
          switching = true;
          switchBtn.disabled = true;
          retryBtn.disabled = true;
          msg.textContent = say.switching.replace("{p}", String(nextPort));
          try {
            await window.magpie.options.set({ ...savedOptions, port: nextPort });
            clearInterval(retryTimer);
            setTimeout(() => location.reload(), 1200);
          } catch (err) {
            msg.textContent = say.switchFail + String(err?.message || err);
            switching = false;
            switchBtn.disabled = false;
            retryBtn.disabled = false;
          }
        };
        controls.append(input, switchBtn);
        details.appendChild(controls);
        box.appendChild(details);
      }

      said.appendChild(box);
    }, FALLBACK_SHOW_MS);
  }

  if (service) {
    let targetService = service;
    try {
      const u = new URL(service, location.href);
      u.searchParams.set("via", "service");
      if (u.origin === location.origin) {
        u.searchParams.set("boot", location.href);
      }
      targetService = applyParams(u);
    } catch { /* fallback */ }
    armRecovery(port, targetService);
    location.replace(targetService);
    return;
  }

  const target = applyParams(new URL("http://127.0.0.1:" + port + "/"));
  if (!isLoopback(location.hostname)) {
    showRemote(port, target, say);
    return;
  }
  armRecovery(port, target);
  location.replace(target);
})();

function words(raw) {
  const s = String(raw || "").toLowerCase();
  const tw = s.startsWith("zh") && /(?:-tw|-hk|-mo|-hant)/.test(s);
  if (s.startsWith("zh") && !tw) {
    return {
      title: "额度代理",
      connecting: "正在连接本地额度代理…",
      waiting: "正在等待本地服务（127.0.0.1:{p}）恢复… 若刚更新或重启 Magpie，正等待旧实例释放端口，页面会自动重连。",
      retry: "立即重试",
      portSwitchSummary: "确认端口被其他软件占用？手动更换端口",
      portSwitchWarn: "注意：更换端口后，Orca 等已配置该代理地址的客户端也需要同步修改。",
      portPh: "输入新端口",
      switchPort: "切换端口",
      badPort: "端口需为 1–65535。",
      switching: "正在切换到端口 {p}…",
      switchFail: "切换失败：",
      remote1: "服务在 Magpie 所在机器的 127.0.0.1:{p}，当前浏览器无法直连。",
      remote2: "建立 SSH 端口转发后点「继续」：",
      go: "继续",
    };
  }
  if (tw) {
    return {
      title: "額度代理",
      connecting: "正在連線本機額度代理…",
      waiting: "正在等待本機服務（127.0.0.1:{p}）恢復… 若剛更新或重啟 Magpie，正等待舊執行個體釋放連接埠，頁面會自動重連。",
      retry: "立即重試",
      portSwitchSummary: "確認連接埠被其他軟體占用？手動更換連接埠",
      portSwitchWarn: "注意：更換連接埠後，Orca 等已設定該代理位址的用戶端也需要同步修改。",
      portPh: "輸入新連接埠",
      switchPort: "切換連接埠",
      badPort: "連接埠需為 1–65535。",
      switching: "正在切換到連接埠 {p}…",
      switchFail: "切換失敗：",
      remote1: "服務在 Magpie 所在機器的 127.0.0.1:{p}，目前瀏覽器無法直連。",
      remote2: "建立 SSH 連接埠轉發後按「繼續」：",
      go: "繼續",
    };
  }
  return {
    title: "Quota Proxy",
    connecting: "Connecting to local Quota Proxy…",
    waiting:
      "Waiting for local service (127.0.0.1:{p}) to come online… After a Magpie update or restart, this page retries automatically once the previous instance releases the port.",
    retry: "Retry now",
    portSwitchSummary: "Port occupied by another app? Change port manually",
    portSwitchWarn:
      "Note: changing the port requires updating the proxy address in Orca and any other configured clients.",
    portPh: "New port",
    switchPort: "Switch port",
    badPort: "Port must be 1–65535.",
    switching: "Switching to port {p}…",
    switchFail: "Switch failed: ",
    remote1:
      "The service runs on 127.0.0.1:{p} of the Magpie machine; this browser can't reach it directly.",
    remote2: "Set up an SSH port forward, then press Continue:",
    go: "Continue",
  };
}

function isLoopback(host) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
  return h === "" || h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127\./.test(h);
}

function showRemote(port, target, say) {
  const said = document.getElementById("said");
  if (!said) return;
  const host = location.hostname.replace(/^\[|\]$/g, "");
  said.textContent = "";
  const p = (text) => {
    const el = document.createElement("p");
    el.textContent = text;
    said.appendChild(el);
    return el;
  };
  p(say.remote1.replace("{p}", String(port)));
  p(say.remote2);
  const code = p("ssh -N -L " + port + ":127.0.0.1:" + port + " <user>@" + host);
  code.style.fontFamily = "ui-monospace, Menlo, Consolas, monospace";
  code.style.userSelect = "all";
  const go = document.createElement("button");
  go.type = "button";
  go.textContent = say.go;
  go.addEventListener("click", () => location.replace(target));
  said.appendChild(go);
}
