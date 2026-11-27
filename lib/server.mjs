import { spawn } from "node:child_process";
import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import { buildProviderPoolSnapshots, classifyMagpieQuotas } from "./adapter.mjs";
import { createCaManager } from "./ca.mjs";
import {
  createConfigStore,
  DEFAULT_PORT,
  parsePort,
  resolveMagpieBaseUrl,
  syncPluginPortInMagpie,
  toPublicConfig,
  validateUpstreamProxy,
} from "./config.mjs";
import { createMagpieFetcher } from "./fetcher.mjs";
import { resolveLang } from "./i18n.mjs";
import { createQuotaProxy } from "./proxy.mjs";
import { getEnabledMitmHosts, matchDirectRequest } from "./rules.mjs";
import { renderUiHtml } from "./ui.mjs";

const MAX_BODY_BYTES = 256 * 1024;
const MAX_CLIPBOARD_BYTES = 16 * 1024;
const RETRY_DELAY_MS = 250;
const MAX_BIND_ATTEMPTS = 60;

function runClipboardTool(bin, args, text, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve();
    };
    const child = spawn(bin, args, { stdio: ["pipe", "ignore", "ignore"] });
    const timer = setTimeout(() => {
      try { child.kill("SIGTERM"); } catch {}
      done(new Error("Clipboard helper timed out"));
    }, timeoutMs);
    child.once("error", done);
    child.once("close", (code) => {
      if (code === 0) done(null);
      else done(new Error(`${bin} exited with code ${code}`));
    });
    try {
      child.stdin.on("error", () => {});
      child.stdin.end(text, "utf8");
    } catch (err) {
      done(err);
    }
  });
}

async function copyTextToSystemClipboard(text, platform = process.platform) {
  const value = String(text ?? "");
  if (!value) throw Object.assign(new Error("Nothing to copy"), { statusCode: 400 });
  if (Buffer.byteLength(value, "utf8") > MAX_CLIPBOARD_BYTES) {
    throw Object.assign(new Error("Clipboard text too large"), { statusCode: 413 });
  }
  if (platform === "darwin") {
    await runClipboardTool("pbcopy", [], value);
    return;
  }
  if (platform === "win32") {
    await runClipboardTool("clip", [], value);
    return;
  }
  const linuxTools = [
    ["wl-copy", []],
    ["xclip", ["-selection", "clipboard"]],
    ["xsel", ["--clipboard", "--input"]],
  ];
  let lastErr = new Error("No system clipboard tool available");
  for (const [bin, args] of linuxTools) {
    try {
      await runClipboardTool(bin, args, value);
      return;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

function createSerialQueue() {
  let tail = Promise.resolve();
  return function runSerial(fn) {
    const next = tail.then(fn, fn);
    tail = next.catch(() => {});
    return next;
  };
}

function timingSafeEqualString(a, b) {
  const bufA = Buffer.from(String(a ?? ""), "utf8");
  const bufB = Buffer.from(String(b ?? ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Strict Host header validation to prevent DNS rebinding attacks.
 * Allows only loopback hosts (127.0.0.1, localhost, [::1]) matching the active port.
 */
export function isAllowedHostHeader(hostHeader, activePort) {
  const raw = String(hostHeader || "").trim().toLowerCase();
  if (!raw) return false;
  const allowedHosts = new Set([
    `127.0.0.1:${activePort}`,
    `localhost:${activePort}`,
    `[::1]:${activePort}`,
  ]);
  if (activePort === 80) {
    allowedHosts.add("127.0.0.1");
    allowedHosts.add("localhost");
    allowedHosts.add("[::1]");
  }
  return allowedHosts.has(raw);
}

function isLoopbackOrSandboxOrigin(origin, activePort) {
  if (!origin) return true;
  if (origin === "null") return true; // Magpie desktop WKWebView sandbox="allow-scripts" iframe
  try {
    const u = new URL(origin);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    const hostOk =
      u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
    if (!hostOk) return false;
    const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
    return port === activePort;
  } catch {
    return false;
  }
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Request body too large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
      }
    });
    req.on("error", (err) => reject(err));
  });
}

export function generatePacScript({ port, enabledProviders = {} }) {
  const hosts = getEnabledMitmHosts(enabledProviders);
  const hostChecks = hosts.map((h) => `    h === ${JSON.stringify(h)}`).join(" ||\n");
  return [
    "// Dynamic PAC generated by magpie-quota-proxy",
    "// Routes ONLY enabled quota hosts to local Quota Proxy; all other traffic goes DIRECT.",
    "// When an upstream proxy (HTTP/HTTPS/SOCKS5) is configured, non-quota traffic sent through this proxy is chained automatically.",
    "function FindProxyForURL(url, host) {",
    '  var h = String(host || "").toLowerCase().replace(/\\.$/, "");',
    hosts.length > 0
      ? `  if (\n${hostChecks}\n  ) {\n    return "PROXY 127.0.0.1:${port}; DIRECT";\n  }`
      : "  // All quota interception hosts are currently disabled.",
    '  return "DIRECT";',
    "}",
    "",
  ].join("\n");
}

function isAbsoluteProxyRequestUrl(rawUrl) {
  return /^https?:\/\//i.test(String(rawUrl || ""));
}

export function createRequestHandler({
  configStore,
  caManager,
  fetcher,
  proxy,
  getListeningPort,
  rebindPort,
  withMutationLock = createSerialQueue(),
  uiToken = crypto.randomBytes(24).toString("hex"),
  copyToClipboard = copyTextToSystemClipboard,
  env = process.env,
  now = () => Date.now(),
} = {}) {
  const uiHtml = renderUiHtml({ uiToken });

  async function resolveProviderSnapshot(provider, cfg, opts = {}) {
    const lang = resolveLang(cfg, env);
    let fetched;
    if (opts.fastCheckOnly) {
      const cacheMaxAgeMs = opts.cacheMaxAgeMs ?? 300_000;
      fetched = fetcher.getCachedSnapshot(cfg, cacheMaxAgeMs);
      if (!fetched) {
        try {
          fetched = await fetcher.fetchKept(cfg, {
            bypassCache: false,
            timeoutMs: opts.timeoutMs ?? 250,
          });
        } catch {
          return {
            hasQuotaData: false,
            payload: null,
            fellBackToKept: false,
            source: "fast-miss",
          };
        }
      }
    } else {
      fetched = await fetcher.fetchSnapshot(cfg, { preferFastFallback: true });
    }
    const { proxyAccounts } = classifyMagpieQuotas(fetched.quotas, fetched.accounts, { lang });
    const snapshots = buildProviderPoolSnapshots(proxyAccounts, cfg, now());
    const entry = snapshots[provider];
    return {
      ...entry,
      fellBackToKept: Boolean(fetched.fellBackToKept),
      source: fetched.source || "kept-cache",
    };
  }

  async function buildStatusPayload({
    cfg,
    activePort,
    quotas = null,
    accounts = null,
    magpieError = "",
    resolvedMagpieUrl,
    refreshTrust = false,
    nowMs = now(),
  }) {
    const lang = resolveLang(cfg, env);
    const autoLang = resolveLang({ ...cfg, language: "auto" }, env);
    const classified = Array.isArray(quotas)
      ? classifyMagpieQuotas(quotas, accounts, { lang })
      : { proxyAccounts: [], otherAccounts: [] };
    const providers = buildProviderPoolSnapshots(classified.proxyAccounts, cfg, nowMs);

    let ca = null;
    let caError = "";
    try {
      ca = await caManager.getPublicInfo({ refreshTrust });
    } catch (err) {
      caError = String(err?.message || err);
    }

    return {
      proxyUrl: `http://127.0.0.1:${activePort}`,
      pacUrl: `http://127.0.0.1:${activePort}/proxy.pac`,
      port: activePort,
      lang,
      autoLang,
      resolvedMagpieUrl,
      config: toPublicConfig(cfg),
      magpieError,
      ca,
      caError,
      providers,
      activity: proxy.getActivity(),
      stats: proxy.getStats(),
    };
  }

  async function handleRequest(req, res) {
    // 0. Plain HTTP absolute-URI proxy requests (`GET http://...`) bypass local Host check.
    if (isAbsoluteProxyRequestUrl(req.url)) {
      await proxy.handleHttpProxy(req, res);
      return;
    }

    const cfg = configStore.get();
    const activePort = getListeningPort ? getListeningPort() : cfg.port;

    // Anti-DNS-rebinding: reject local control/direct requests with non-loopback Host headers.
    if (!isAllowedHostHeader(req.headers.host, activePort)) {
      sendJson(res, 403, { error: "Forbidden Host header" });
      return;
    }

    let url;
    try {
      url = new URL(req.url || "/", `http://127.0.0.1:${activePort}`);
    } catch {
      sendJson(res, 400, { error: "Bad Request" });
      return;
    }
    const pathname = url.pathname;
    const method = (req.method || "GET").toUpperCase();
    const origin = req.headers.origin;
    const originAllowed = isLoopbackOrSandboxOrigin(origin, activePort);
    const uiCorsHeaders =
      origin && originAllowed
        ? {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, X-UI-Token",
          }
        : {};

    if (method === "OPTIONS" && pathname.startsWith("/api/")) {
      if (!originAllowed) {
        sendJson(res, 403, { error: "Forbidden origin" });
        return;
      }
      res.writeHead(204, uiCorsHeaders);
      res.end();
      return;
    }

    // 1. Health check (loopback-only, no secrets)
    if (method === "GET" && pathname === "/health") {
      sendJson(res, 200, { ok: true, port: activePort });
      return;
    }

    // 2. Dynamic PAC file: routes only enabled quota hosts to 127.0.0.1:<port>, all else DIRECT
    if (method === "GET" && pathname === "/proxy.pac") {
      const pac = generatePacScript({
        port: activePort,
        enabledProviders: cfg.enabledProviders,
      });
      res.writeHead(200, {
        "Content-Type": "application/x-ns-proxy-autoconfig; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(pac);
      return;
    }

    // 3. Public Root CA certificate download (strictly public cert only, NEVER ca.key)
    if (method === "GET" && (pathname === "/ca.crt" || pathname === "/magpie-quota-proxy-ca.crt")) {
      try {
        const pem = await caManager.getCaCertPem();
        res.writeHead(200, {
          "Content-Type": "application/x-x509-ca-cert",
          "Content-Disposition": 'attachment; filename="magpie-quota-proxy-ca.crt"',
          "Cache-Control": "no-store",
        });
        res.end(pem);
      } catch (err) {
        sendJson(res, 500, { error: String(err?.message || err) });
      }
      return;
    }

    // 3. CA-free direct HTTP quota endpoints (/direct/claude/..., /direct/codex/..., /direct/gemini/..., /direct/antigravity/..., /direct/grok/...)
    const directRule = matchDirectRequest(method, pathname);
    if (directRule) {
      req.resume();
      const startedAt = now();
      try {
        const result = await resolveProviderSnapshot(directRule.provider, cfg);
        if (!result?.hasQuotaData || !result?.payload) {
          proxy.recordDirectHit({
            provider: directRule.provider,
            path: directRule.directPath,
            statusCode: 503,
            latencyMs: now() - startedAt,
            summaryText: "0 accounts",
          });
          sendJson(
            res,
            503,
            { error: `No pooled quota available in Magpie for ${directRule.provider}` },
            { "X-Magpie-Quota-Proxy": "1" },
          );
          return;
        }
        proxy.recordDirectHit({
          provider: directRule.provider,
          path: directRule.directPath,
          statusCode: 200,
          latencyMs: now() - startedAt,
          summaryText: result.summaryText || "",
        });
        sendJson(res, 200, result.payload, { "X-Magpie-Quota-Proxy": "1" });
      } catch (err) {
        sendJson(
          res,
          502,
          { error: String(err?.message || err) },
          { "X-Magpie-Quota-Proxy": "1" },
        );
      }
      return;
    }

    // 4. Control UI HTML (no Access-Control-Allow-Origin so foreign origins cannot read UI_TOKEN)
    if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": `default-src 'self' 'unsafe-inline'; connect-src 'self' http://127.0.0.1:${activePort}; img-src 'self' data:`,
      });
      res.end(uiHtml);
      return;
    }

    // 5. Control UI APIs — require valid Origin + per-launch X-UI-Token
    if (pathname.startsWith("/api/")) {
      if (!originAllowed) {
        sendJson(res, 403, { error: "Forbidden origin" });
        return;
      }
      const presentedToken = String(req.headers["x-ui-token"] || "");
      if (!timingSafeEqualString(presentedToken, uiToken)) {
        sendJson(res, 403, { error: "Missing or invalid UI token" }, uiCorsHeaders);
        return;
      }

      if (method === "GET" && pathname === "/api/status") {
        const refresh = url.searchParams.get("refresh") === "1";
        const forceLive = url.searchParams.get("live") === "1";
        const checkTrust = url.searchParams.get("checkTrust") === "1";
        const resolvedMagpieUrl = resolveMagpieBaseUrl(cfg.magpieUrl, env);
        const nowMs = now();
        let quotas = null;
        let accounts = null;
        let magpieError = "";

        try {
          const fetched = await fetcher.fetchSnapshot(cfg, {
            bypassCache: refresh || forceLive,
            forceLive,
            preferFastFallback: true,
          });
          quotas = fetched.quotas;
          accounts = fetched.accounts;
        } catch (err) {
          magpieError = String(err?.message || err);
        }

        const payload = await buildStatusPayload({
          cfg,
          activePort,
          quotas,
          accounts,
          magpieError,
          resolvedMagpieUrl,
          refreshTrust: checkTrust,
          nowMs,
        });
        sendJson(res, 200, payload, uiCorsHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/config") {
        try {
          const body = await readJsonBody(req);
          const result = await withMutationLock(async () => {
            const prevCfg = configStore.get();
            const livePort = getListeningPort ? getListeningPort() : prevCfg.port;

            if (typeof body?.upstreamProxy === "string") {
              const check = validateUpstreamProxy(body.upstreamProxy, livePort);
              if (!check.ok) {
                throw Object.assign(new Error(check.error), { statusCode: 400 });
              }
            }

            const updated = configStore.update(body, { activePort: livePort });
            const fetchSourceChanged =
              updated.magpieUrl !== prevCfg.magpieUrl ||
              updated.magpieApiKey !== prevCfg.magpieApiKey ||
              updated.refreshMode !== prevCfg.refreshMode;

            if (fetchSourceChanged) {
              fetcher.invalidate();
            }

            const finalCfg = configStore.get();
            const cached = !fetchSourceChanged ? fetcher.getCachedSnapshot(finalCfg) : null;
            const status = cached
              ? await buildStatusPayload({
                  cfg: finalCfg,
                  activePort: livePort,
                  quotas: cached.quotas,
                  accounts: cached.accounts,
                  magpieError: "",
                  resolvedMagpieUrl: cached.baseUrl,
                  refreshTrust: false,
                  nowMs: now(),
                })
              : null;

            return {
              ok: true,
              config: toPublicConfig(finalCfg),
              ...(status ? { status } : {}),
            };
          });

          sendJson(res, 200, result, uiCorsHeaders);
        } catch (err) {
          sendJson(
            res,
            err?.statusCode || 400,
            { error: String(err?.message || err) },
            uiCorsHeaders,
          );
        }
        return;
      }

      if (method === "POST" && pathname === "/api/port") {
        try {
          const body = await readJsonBody(req);
          const nextPort = parsePort(body?.port);
          if (!nextPort) {
            sendJson(res, 400, { error: "Port must be an integer between 1 and 65535" }, uiCorsHeaders);
            return;
          }

          const switched = await withMutationLock(async () => {
            const currentCfg = configStore.get();
            if (currentCfg.upstreamProxy) {
              const check = validateUpstreamProxy(currentCfg.upstreamProxy, nextPort);
              if (!check.ok) {
                throw Object.assign(new Error(check.error), { statusCode: 400 });
              }
            }
            const livePort = getListeningPort ? getListeningPort() : currentCfg.port;
            if (nextPort === livePort) {
              return {
                ok: true,
                changed: false,
                port: livePort,
                url: `http://127.0.0.1:${livePort}/`,
              };
            }
            if (!rebindPort) {
              throw Object.assign(
                new Error("Live port switching is not available in this runtime"),
                { statusCode: 501 },
              );
            }
            return rebindPort(nextPort);
          });
          sendJson(res, 200, switched, uiCorsHeaders);
        } catch (err) {
          const status = err?.code === "EADDRINUSE" ? 409 : err?.statusCode || 500;
          const msg =
            err?.code === "EADDRINUSE"
              ? "Port is already in use by another process"
              : String(err?.message || err);
          sendJson(res, status, { error: msg }, uiCorsHeaders);
        }
        return;
      }

      if (method === "POST" && pathname === "/api/copy") {
        try {
          const body = await readJsonBody(req);
          const text = typeof body?.text === "string" ? body.text : "";
          if (!text) {
            sendJson(res, 400, { error: "text is required" }, uiCorsHeaders);
            return;
          }
          if (Buffer.byteLength(text, "utf8") > MAX_CLIPBOARD_BYTES) {
            sendJson(res, 413, { error: "Clipboard text too large" }, uiCorsHeaders);
            return;
          }
          await copyToClipboard(text);
          sendJson(res, 200, { ok: true }, uiCorsHeaders);
        } catch (err) {
          sendJson(
            res,
            err?.statusCode || 500,
            { error: String(err?.message || err) },
            uiCorsHeaders,
          );
        }
        return;
      }

      if (method === "POST" && pathname === "/api/ca/check-trust") {
        try {
          const ca = await caManager.getPublicInfo({ refreshTrust: true });
          sendJson(res, 200, { ok: true, ca }, uiCorsHeaders);
        } catch (err) {
          sendJson(res, 500, { error: String(err?.message || err) }, uiCorsHeaders);
        }
        return;
      }

      if (method === "POST" && pathname === "/api/ca/rotate") {
        try {
          const ca = await withMutationLock(() => caManager.rotateRootCa());
          sendJson(res, 200, { ok: true, ca }, uiCorsHeaders);
        } catch (err) {
          sendJson(res, 500, { error: String(err?.message || err) }, uiCorsHeaders);
        }
        return;
      }

      if (method === "POST" && pathname === "/api/activity/clear") {
        proxy.clearActivity();
        sendJson(res, 200, { ok: true, activity: [], stats: proxy.getStats() }, uiCorsHeaders);
        return;
      }
    }

    sendJson(res, 404, { error: "Not Found" });
  }

  return {
    handleRequest,
    resolveProviderSnapshot,
  };
}

function tryListen(server, port, host = "127.0.0.1") {
  return new Promise((resolve, reject) => {
    const onError = (err) => {
      server.removeListener("listening", onListening);
      reject(err);
    };
    const onListening = () => {
      server.removeListener("error", onError);
      const addr = server.address();
      resolve(typeof addr === "object" && addr ? addr.port : port);
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, host);
  });
}

/**
 * Start the single-port unified proxy + control UI server on 127.0.0.1:<port>.
 * Supports live port rebinding (`POST /api/port`) and background EADDRINUSE
 * handoff during Magpie plugin host restarts.
 */
export async function startServer({
  configDir,
  caDir,
  hostOptions = {},
  uiToken = crypto.randomBytes(24).toString("hex"),
  fetchImpl = globalThis.fetch,
  env = process.env,
  now = () => Date.now(),
  portOverride,
  fetcherOptions = {},
  upstreamResolver = null,
  upstreamTlsOptions = null,
  dnsLookup = null,
  copyToClipboard = copyTextToSystemClipboard,
} = {}) {
  const configStore = createConfigStore({ configDir, hostOptions });
  const targetPort = portOverride !== undefined ? portOverride : configStore.get().port;
  let boundPort = targetPort;

  const resolvedCaDir =
    caDir || (configStore.storageDir ? path.join(configStore.storageDir, "ca") : undefined);
  const caManager = createCaManager({ caDir: resolvedCaDir, now });
  // Generate/load the local unique Root CA eagerly so /ca.crt and trust checks are ready immediately.
  await caManager.ensureRootCa();

  const fetcher = createMagpieFetcher({
    fetchImpl,
    env,
    now,
    ...fetcherOptions,
  });

  const withMutationLock = createSerialQueue();
  let activeServer = null;
  let handlerObj = null;

  const proxy = createQuotaProxy({
    getConfig: () => configStore.get(),
    caManager,
    resolveQuotaForProvider: (provider, cfg, opts) =>
      handlerObj.resolveProviderSnapshot(provider, cfg, opts),
    upstreamResolver,
    upstreamTlsOptions,
    dnsLookup,
    now,
  });

  const makeHttpServer = () => {
    const srv = http.createServer((req, res) => {
      Promise.resolve(handlerObj.handleRequest(req, res)).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 500, { error: String(err?.message || err) });
        }
      });
    });
    srv.on("connect", (req, clientSocket, head) => {
      Promise.resolve(proxy.handleConnect(req, clientSocket, head)).catch(() => {
        try {
          if (!clientSocket.destroyed) clientSocket.destroy();
        } catch {}
      });
    });
    return srv;
  };

  const rebindPort = async (nextPort) => {
    const candidate = makeHttpServer();
    const newBoundPort = await tryListen(candidate, nextPort, "127.0.0.1");
    const oldServer = activeServer;
    activeServer = candidate;
    boundPort = newBoundPort;

    configStore.update({ port: newBoundPort }, { allowPortChange: true });
    const magpieSync = syncPluginPortInMagpie({ configDir, port: newBoundPort });

    if (oldServer && oldServer.listening) {
      setTimeout(() => {
        try {
          oldServer.close();
          oldServer.closeIdleConnections?.();
        } catch {}
      }, 400);
    }

    return {
      ok: true,
      changed: true,
      port: newBoundPort,
      url: `http://127.0.0.1:${newBoundPort}/`,
      magpiePluginsUpdated: magpieSync.updated,
    };
  };

  handlerObj = createRequestHandler({
    configStore,
    caManager,
    fetcher,
    proxy,
    getListeningPort: () => boundPort,
    rebindPort,
    withMutationLock,
    uiToken,
    copyToClipboard,
    env,
    now,
  });

  activeServer = makeHttpServer();

  const close = () =>
    new Promise((resolve) => {
      if (!activeServer || !activeServer.listening) return resolve();
      activeServer.close(() => resolve());
      if (typeof activeServer.closeAllConnections === "function") {
        activeServer.closeAllConnections();
      }
    });

  try {
    boundPort = await tryListen(activeServer, targetPort, "127.0.0.1");
    return {
      listening: true,
      get port() {
        return boundPort;
      },
      uiToken,
      caManager,
      fetcher,
      proxy,
      get server() {
        return activeServer;
      },
      configStore,
      ready: Promise.resolve(boundPort),
      close,
    };
  } catch (err) {
    if (err?.code !== "EADDRINUSE" || targetPort === 0) {
      throw err;
    }

    let cancelled = false;
    const ready = (async () => {
      for (let attempt = 1; attempt <= MAX_BIND_ATTEMPTS && !cancelled; attempt += 1) {
        await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
        if (cancelled) return null;
        try {
          boundPort = await tryListen(activeServer, targetPort, "127.0.0.1");
          return boundPort;
        } catch (retryErr) {
          if (retryErr?.code !== "EADDRINUSE") throw retryErr;
        }
      }
      throw new Error(`Port 127.0.0.1:${targetPort} remained busy; please choose another port`);
    })();

    return {
      listening: false,
      get port() {
        return boundPort;
      },
      uiToken,
      caManager,
      fetcher,
      proxy,
      get server() {
        return activeServer;
      },
      configStore,
      ready,
      close: async () => {
        cancelled = true;
        await close();
      },
    };
  }
}

export { DEFAULT_PORT };
