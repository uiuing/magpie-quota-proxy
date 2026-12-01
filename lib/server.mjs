import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {
  buildProviderPoolSnapshots,
  buildProviderSnapshotForProvider,
  classifyMagpieQuotas,
} from "./adapter.mjs";
import { createCaManager } from "./ca.mjs";
import {
  CONFIG_VERSION_SYM,
  createConfigStore,
  DEFAULT_PORT,
  parsePort,
  readJsonSafe,
  resolveMagpieBaseUrl,
  syncPluginPortInMagpie,
  toPublicConfig,
  validateUpstreamProxy,
  writeJsonAtomic,
} from "./config.mjs";
import { createMagpieFetcher } from "./fetcher.mjs";
import { resolveLang } from "./i18n.mjs";
import { createQuotaProxy } from "./proxy.mjs";
import { getEnabledMitmHosts, matchDirectRequest } from "./rules.mjs";
import { renderUiHtml } from "./ui.mjs";

const MAX_BODY_BYTES = 256 * 1024;
const MAX_CLIPBOARD_BYTES = 16 * 1024;
const FAST_RETRY_DELAY_MS = 250;
const SLOW_RETRY_DELAY_MS = 1500;
const FAST_RETRY_WINDOW_MS = 15_000;
const DEFAULT_MAX_BIND_ATTEMPTS = 60;
const BUSY_LOG_INTERVAL_MS = 30_000;
const DEFAULT_HANDOFF_TIMEOUT_MS = 1500;
const HANDOFF_RETRY_COOLDOWN_MS = 5000;
const MAX_HANDOFF_NETWORK_FAILURES = 3;
const MAX_HANDOFF_RESPONSE_BYTES = 4096;
const HANDOFF_TOKEN_RE = /^[\x21-\x7e]{16,256}$/;
const INSTANCE_FILE_NAME = "quota-proxy.instance.json";
const CLOSE_DRAIN_GRACE_MS = 50;
const REBIND_DRAIN_DELAY_MS = 400;
const REBIND_DRAIN_GRACE_MS = 1000;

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
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(data);
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    ...(status === 413 ? { Connection: "close" } : {}),
    ...extraHeaders,
  };
  res.writeHead(status, headers);
  res.end(body);
  if (status === 413 && res.socket && !res.socket.destroyed) {
    const sock = res.socket;
    const timer = setTimeout(() => {
      try {
        if (!sock.destroyed) sock.destroy();
      } catch {}
    }, 250);
    if (typeof timer.unref === "function") timer.unref();
    res.once("finish", () => {
      try {
        if (!sock.destroyed && !sock.writableEnded) sock.end();
      } catch {}
    });
    sock.once("close", () => clearTimeout(timer));
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    let settled = false;
    let overflow = false;
    const chunks = [];

    const declaredLength = Number(req.headers["content-length"]);
    if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) {
      overflow = true;
      settled = true;
      // Stop accumulating and discard remaining incoming bytes without destroying the socket,
      // so the HTTP 413 response is reliably delivered to the client.
      req.on("data", () => {});
      req.resume();
      reject(Object.assign(new Error("Request body too large"), { statusCode: 413 }));
      return;
    }

    req.on("data", (chunk) => {
      if (overflow) return;
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        overflow = true;
        chunks.length = 0;
        if (!settled) {
          settled = true;
          reject(Object.assign(new Error("Request body too large"), { statusCode: 413 }));
        }
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled || overflow) return;
      settled = true;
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
    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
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

function findNextResetExpiryMs(quotas, nowMs) {
  let earliest = Infinity;
  for (const q of quotas || []) {
    for (const w of q?.windows || []) {
      if (!w?.resetsAt) continue;
      const ms = Date.parse(w.resetsAt);
      if (Number.isFinite(ms) && ms > nowMs && ms < earliest) {
        earliest = ms;
      }
    }
  }
  return earliest;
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
  instanceId = "",
  handoffToken = "",
  onHandoff = null,
  copyToClipboard = copyTextToSystemClipboard,
  env = process.env,
  now = () => Date.now(),
} = {}) {
  const uiHtml = renderUiHtml({ uiToken });
  const derivedProviderCache = new Map();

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

    const nowMs = now();
    const cfgVersion = cfg?.[CONFIG_VERSION_SYM];
    const accountsStatus = fetched.accountsStatus || "";

    if (typeof cfgVersion === "number") {
      const cached = derivedProviderCache.get(provider);
      if (
        cached &&
        cached.quotasRef === fetched.quotas &&
        cached.accountsRef === fetched.accounts &&
        cached.accountsStatus === accountsStatus &&
        cached.cfgVersion === cfgVersion &&
        cached.lang === lang &&
        nowMs < cached.validUntilMs
      ) {
        return {
          ...cached.entry,
          fellBackToKept: Boolean(fetched.fellBackToKept),
          source: fetched.source || "kept-cache",
        };
      }
    }

    const entry = buildProviderSnapshotForProvider(
      fetched.quotas,
      fetched.accounts,
      provider,
      cfg,
      nowMs,
      {
        lang,
        accountsStatus,
        includeAccountDetails: false,
      },
    );

    if (typeof cfgVersion === "number" && entry) {
      const nextResetMs = findNextResetExpiryMs(fetched.quotas, nowMs);
      // Codex includes integer `reset_after_seconds`, so bound its memo cache to the current second.
      const validUntilMs =
        provider === "codex"
          ? Math.min(nextResetMs, Math.floor(nowMs / 1000) * 1000 + 1000)
          : nextResetMs;
      derivedProviderCache.set(provider, {
        quotasRef: fetched.quotas,
        accountsRef: fetched.accounts,
        accountsStatus,
        cfgVersion,
        lang,
        validUntilMs,
        entry,
      });
    }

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
    accountsStatus = "",
    accountsError = "",
    magpieError = "",
    resolvedMagpieUrl,
    refreshTrust = false,
    nowMs = now(),
  }) {
    const lang = resolveLang(cfg, env);
    const autoLang = resolveLang({ ...cfg, language: "auto" }, env);
    const classified = Array.isArray(quotas)
      ? classifyMagpieQuotas(quotas, accounts, { lang, accountsStatus })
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
      ...(accountsStatus ? { accountsStatus } : {}),
      ...(accountsError ? { accountsError } : {}),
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

    // 0b. Internal loopback-only listener handoff between same-storageDir instances during rolling restarts.
    if (pathname === "/_internal/handoff") {
      if (method !== "POST") {
        sendJson(res, 405, { error: "Method Not Allowed" });
        return;
      }
      if (
        req.headers.origin !== undefined ||
        req.headers["access-control-request-method"] !== undefined ||
        req.headers["sec-fetch-site"] !== undefined
      ) {
        sendJson(res, 403, { error: "Forbidden handoff origin" });
        return;
      }
      const presentedHandoffToken = String(req.headers["x-handoff-token"] || "");
      if (
        !handoffToken ||
        !presentedHandoffToken ||
        !timingSafeEqualString(presentedHandoffToken, handoffToken)
      ) {
        sendJson(res, 403, { error: "Missing or invalid handoff token" });
        return;
      }
      try {
        const body = await readJsonBody(req);
        const requesterId = String(body?.instanceId || "").trim();
        if (requesterId && instanceId && requesterId === instanceId) {
          sendJson(res, 200, { ok: true, handedOff: false, reason: "same-instance" }, { Connection: "close" });
          return;
        }
        if (typeof onHandoff !== "function") {
          sendJson(res, 501, { error: "Handoff not supported" }, { Connection: "close" });
          return;
        }
        sendJson(res, 200, { ok: true, handedOff: true }, { Connection: "close" });
        onHandoff({
          requesterId,
          requesterPid: Number(body?.pid) || null,
        });
      } catch (err) {
        sendJson(res, err?.statusCode || 500, { error: String(err?.message || err) }, { Connection: "close" });
      }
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
        let accountsStatus = "";
        let accountsError = "";
        let magpieError = "";

        try {
          const fetched = await fetcher.fetchSnapshot(cfg, {
            bypassCache: refresh || forceLive,
            forceLive,
            preferFastFallback: true,
          });
          quotas = fetched.quotas;
          accounts = fetched.accounts;
          accountsStatus = fetched.accountsStatus || "";
          accountsError = fetched.accountsError || "";
        } catch (err) {
          magpieError = String(err?.message || err);
        }

        const payload = await buildStatusPayload({
          cfg,
          activePort,
          quotas,
          accounts,
          accountsStatus,
          accountsError,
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
            derivedProviderCache.clear();

            const finalCfg = configStore.get();
            const cached = !fetchSourceChanged ? fetcher.getCachedSnapshot(finalCfg) : null;
            const status = cached
              ? await buildStatusPayload({
                  cfg: finalCfg,
                  activePort: livePort,
                  quotas: cached.quotas,
                  accounts: cached.accounts,
                  accountsStatus: cached.accountsStatus || "",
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
            err?.statusCode || 500,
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

function closeServerRecord(rec, { graceMs = CLOSE_DRAIN_GRACE_MS } = {}) {
  if (!rec || !rec.server) return Promise.resolve();
  if (rec.drainDelayTimer) {
    clearTimeout(rec.drainDelayTimer);
    rec.drainDelayTimer = null;
  }

  const destroyTracked = () => {
    for (const sock of [...rec.sockets]) {
      try {
        if (!sock.destroyed) sock.destroy();
      } catch {}
    }
    rec.sockets.clear();
    try {
      rec.server.closeAllConnections?.();
    } catch {}
  };

  if (!rec.server.listening) {
    destroyTracked();
    return Promise.resolve();
  }

  return new Promise((resolve) => {
    let settled = false;
    let serverClosed = false;
    let graceTimer = null;

    const finish = () => {
      if (settled) return;
      settled = true;
      if (graceTimer) clearTimeout(graceTimer);
      resolve();
    };

    const checkAllDone = () => {
      if (serverClosed && rec.sockets.size === 0) {
        finish();
      }
    };

    for (const sock of rec.sockets) {
      sock.once("close", checkAllDone);
    }

    try {
      rec.server.close(() => {
        serverClosed = true;
        checkAllDone();
      });
    } catch {
      destroyTracked();
      finish();
      return;
    }

    try {
      rec.server.closeIdleConnections?.();
    } catch {}

    if (graceMs <= 0) {
      destroyTracked();
      const fallback = setTimeout(finish, 100);
      if (typeof fallback.unref === "function") fallback.unref();
      return;
    }

    graceTimer = setTimeout(() => {
      destroyTracked();
      const fallback = setTimeout(finish, 100);
      if (typeof fallback.unref === "function") fallback.unref();
    }, graceMs);
    if (typeof graceTimer.unref === "function") graceTimer.unref();
  });
}

function requestInstanceHandoff({
  port,
  handoffToken,
  requesterInstanceId,
  requesterPid = process.pid,
  timeoutMs = DEFAULT_HANDOFF_TIMEOUT_MS,
}) {
  let req = null;
  let timer = null;
  let settled = false;
  let finish = () => {};

  const abort = () => {
    try {
      if (req && !req.destroyed) req.destroy();
    } catch {}
    finish({ attempted: true, statusCode: 0, handedOff: false, aborted: true });
  };

  const promise = new Promise((resolve) => {
    const payload = JSON.stringify({
      instanceId: requesterInstanceId,
      pid: requesterPid,
    });
    finish = (result) => {
      if (settled) return;
      settled = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      resolve(result);
    };

    try {
      req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/_internal/handoff",
          method: "POST",
          agent: false,
          headers: {
            Host: `127.0.0.1:${port}`,
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(payload),
            "X-Handoff-Token": handoffToken,
            Connection: "close",
          },
        },
        (res) => {
          const chunks = [];
          let bytes = 0;
          let ended = false;
          res.on("data", (chunk) => {
            if (settled) return;
            bytes += chunk.length;
            if (bytes > MAX_HANDOFF_RESPONSE_BYTES) {
              try {
                res.destroy();
              } catch {}
              try {
                if (req && !req.destroyed) req.destroy();
              } catch {}
              finish({
                attempted: true,
                statusCode: res.statusCode || 0,
                handedOff: false,
              });
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () => {
            ended = true;
            const raw = Buffer.concat(chunks).toString("utf8");
            let parsed = null;
            try {
              parsed = raw ? JSON.parse(raw) : null;
            } catch {}
            finish({
              attempted: true,
              statusCode: res.statusCode || 0,
              handedOff: res.statusCode === 200 && Boolean(parsed?.handedOff),
            });
          });
          res.on("close", () => {
            if (!ended) {
              finish({
                attempted: true,
                statusCode: res.statusCode || 0,
                handedOff: false,
              });
            }
          });
          res.on("error", () => finish({ attempted: true, statusCode: 0, handedOff: false }));
        },
      );

      timer = setTimeout(() => {
        try {
          if (req && !req.destroyed) req.destroy();
        } catch {}
        finish({ attempted: true, statusCode: 0, handedOff: false, timedOut: true });
      }, timeoutMs);
      if (typeof timer.unref === "function") timer.unref();

      req.on("error", () => finish({ attempted: true, statusCode: 0, handedOff: false }));
      req.on("close", () => {
        if (!settled) {
          finish({ attempted: true, statusCode: 0, handedOff: false });
        }
      });
      req.end(payload);
    } catch {
      finish({ attempted: false, statusCode: 0, handedOff: false });
    }
  });

  return { promise, abort };
}

/**
 * Start the single-port unified proxy + control UI server on 127.0.0.1:<port>.
 * Supports atomic live port rebinding (`POST /api/port`), tracked socket draining on close,
 * authenticated graceful listener handoff between same-storageDir instances, and configurable
 * background EADDRINUSE retry during rolling restarts.
 */
export async function startServer({
  configDir,
  caDir,
  hostOptions = {},
  hostPortExplicit,
  uiToken = crypto.randomBytes(24).toString("hex"),
  instanceId = crypto.randomBytes(16).toString("hex"),
  handoffToken = crypto.randomBytes(24).toString("hex"),
  fetchImpl = globalThis.fetch,
  env = process.env,
  now = () => Date.now(),
  portOverride,
  maxBindAttempts = DEFAULT_MAX_BIND_ATTEMPTS,
  fastRetryDelayMs = FAST_RETRY_DELAY_MS,
  slowRetryDelayMs = SLOW_RETRY_DELAY_MS,
  fastRetryWindowMs = FAST_RETRY_WINDOW_MS,
  busyLogIntervalMs = BUSY_LOG_INTERVAL_MS,
  handoffTimeoutMs = DEFAULT_HANDOFF_TIMEOUT_MS,
  onBindStatus = null,
  fetcherOptions = {},
  upstreamResolver = null,
  upstreamTlsOptions = null,
  dnsLookup = null,
  tlsHandshakeTimeoutMs,
  copyToClipboard = copyTextToSystemClipboard,
} = {}) {
  const configStore = createConfigStore({ configDir, hostOptions, hostPortExplicit });
  const targetPort = portOverride !== undefined ? portOverride : configStore.get().port;
  let boundPort = targetPort;

  const instanceFilePath = configStore.storageDir
    ? path.join(configStore.storageDir, INSTANCE_FILE_NAME)
    : null;

  const writeInstanceFile = (port) => {
    if (!instanceFilePath || !parsePort(port)) return;
    try {
      writeJsonAtomic(instanceFilePath, {
        instanceId,
        pid: process.pid,
        port,
        handoffToken,
        startedAt: now(),
      });
    } catch {}
  };

  const cleanupInstanceFile = () => {
    if (!instanceFilePath) return;
    try {
      const existing = readJsonSafe(instanceFilePath);
      if (existing && existing.instanceId === instanceId) {
        fs.unlinkSync(instanceFilePath);
      }
    } catch {}
  };

  const onBound = (port) => {
    writeInstanceFile(port);
    if (portOverride === undefined) {
      try {
        configStore.syncPersistedPort(port);
      } catch (err) {
        console.warn("[magpie-quota-proxy] failed to sync port to quota-proxy.json:", err?.message || err);
      }
    }
  };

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
  let activeRecord = null;
  const drainingRecords = new Set();
  let handlerObj = null;
  let cancelled = false;
  let closed = false;
  let listenerReleased = false;
  let retryTimer = null;
  let wakeRetry = null;
  let abortActiveHandoff = null;

  const cancelRetry = () => {
    cancelled = true;
    if (abortActiveHandoff) {
      const abort = abortActiveHandoff;
      abortActiveHandoff = null;
      abort();
    }
    if (wakeRetry) {
      const wake = wakeRetry;
      wakeRetry = null;
      wake();
    }
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
  };

  const releaseListener = () => {
    cancelRetry();
    cleanupInstanceFile();
    if (listenerReleased) return;
    listenerReleased = true;
    const rec = activeRecord;
    if (!rec || !rec.server) return;
    if (rec.server.listening) {
      drainingRecords.add(rec);
      try {
        rec.server.close(() => {
          drainingRecords.delete(rec);
        });
      } catch {
        drainingRecords.delete(rec);
      }
      try {
        rec.server.closeIdleConnections?.();
      } catch {}
    }
  };

  const proxy = createQuotaProxy({
    getConfig: () => configStore.get(),
    getListeningPort: () => boundPort,
    caManager,
    resolveQuotaForProvider: (provider, cfg, opts) =>
      handlerObj.resolveProviderSnapshot(provider, cfg, opts),
    env,
    upstreamResolver,
    upstreamTlsOptions,
    dnsLookup,
    ...(tlsHandshakeTimeoutMs !== undefined ? { tlsHandshakeTimeoutMs } : {}),
    now,
  });

  const makeHttpServerRecord = () => {
    const sockets = new Set();
    const trackSocket = (sock) => {
      if (!sock || sock.destroyed) return;
      sockets.add(sock);
      sock.once("close", () => sockets.delete(sock));
    };

    const srv = http.createServer((req, res) => {
      Promise.resolve(handlerObj.handleRequest(req, res)).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 500, { error: String(err?.message || err) });
        }
      });
    });

    srv.on("connection", (sock) => {
      trackSocket(sock);
    });

    srv.on("connect", (req, clientSocket, head) => {
      Promise.resolve(proxy.handleConnect(req, clientSocket, head, { trackSocket })).catch(() => {
        try {
          if (!clientSocket.destroyed) clientSocket.destroy();
        } catch {}
      });
    });

    srv.on("upgrade", (req, clientSocket, head) => {
      Promise.resolve(proxy.handleUpgrade(req, clientSocket, head, { trackSocket })).catch(() => {
        try {
          if (!clientSocket.destroyed) clientSocket.destroy();
        } catch {}
      });
    });

    return { server: srv, sockets, trackSocket, drainDelayTimer: null };
  };

  const rebindPort = async (nextPort) => {
    if (closed || listenerReleased) {
      throw Object.assign(new Error("Server is shutting down"), { statusCode: 503 });
    }

    const candidate = makeHttpServerRecord();
    const newBoundPort = await tryListen(candidate.server, nextPort, "127.0.0.1");

    if (closed || listenerReleased) {
      await closeServerRecord(candidate, { graceMs: 0 });
      throw Object.assign(new Error("Server is shutting down"), { statusCode: 503 });
    }

    // Atomically persist BEFORE publishing activeRecord/boundPort; close candidate if write fails.
    try {
      configStore.update(
        { port: newBoundPort },
        { allowPortChange: true, activePort: newBoundPort },
      );
    } catch (err) {
      await closeServerRecord(candidate, { graceMs: 0 });
      throw err;
    }

    if (closed || listenerReleased) {
      await closeServerRecord(candidate, { graceMs: 0 });
      throw Object.assign(new Error("Server is shutting down"), { statusCode: 503 });
    }

    const oldRecord = activeRecord;
    activeRecord = candidate;
    boundPort = newBoundPort;
    writeInstanceFile(newBoundPort);

    const magpieSync = syncPluginPortInMagpie({ configDir, port: newBoundPort });

    if (oldRecord && oldRecord.server.listening) {
      drainingRecords.add(oldRecord);
      oldRecord.drainDelayTimer = setTimeout(() => {
        oldRecord.drainDelayTimer = null;
        closeServerRecord(oldRecord, { graceMs: REBIND_DRAIN_GRACE_MS }).finally(() => {
          drainingRecords.delete(oldRecord);
        });
      }, REBIND_DRAIN_DELAY_MS);
      if (typeof oldRecord.drainDelayTimer.unref === "function") {
        oldRecord.drainDelayTimer.unref();
      }
    }

    return {
      ok: true,
      changed: true,
      port: newBoundPort,
      url: `http://127.0.0.1:${newBoundPort}/`,
      magpiePluginsUpdated: magpieSync.updated,
      magpieSync,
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
    instanceId,
    handoffToken,
    onHandoff: () => {
      releaseListener();
    },
    copyToClipboard,
    env,
    now,
  });

  activeRecord = makeHttpServerRecord();

  const close = async () => {
    closed = true;
    listenerReleased = true;
    cancelRetry();
    cleanupInstanceFile();
    const targets = new Set();
    if (activeRecord) targets.add(activeRecord);
    for (const rec of drainingRecords) targets.add(rec);
    drainingRecords.clear();
    await Promise.all(
      [...targets].map((rec) => closeServerRecord(rec, { graceMs: CLOSE_DRAIN_GRACE_MS })),
    );
    proxy.destroyActiveConnections();
  };

  const makePublicHandle = (ready) => ({
    get listening() {
      return Boolean(activeRecord?.server?.listening);
    },
    get port() {
      return boundPort;
    },
    instanceId,
    handoffToken,
    uiToken,
    caManager,
    fetcher,
    proxy,
    get server() {
      return activeRecord.server;
    },
    configStore,
    ready,
    releaseListener,
    close,
  });

  try {
    boundPort = await tryListen(activeRecord.server, targetPort, "127.0.0.1");
    onBound(boundPort);
    return makePublicHandle(Promise.resolve(boundPort));
  } catch (err) {
    if (err?.code !== "EADDRINUSE" || targetPort === 0) {
      throw err;
    }

    const sleepRetry = (ms) =>
      new Promise((resolve) => {
        if (cancelled) {
          resolve();
          return;
        }
        wakeRetry = () => {
          if (retryTimer) {
            clearTimeout(retryTimer);
            retryTimer = null;
          }
          wakeRetry = null;
          resolve();
        };
        retryTimer = setTimeout(() => {
          retryTimer = null;
          wakeRetry = null;
          resolve();
        }, ms);
        if (typeof retryTimer.unref === "function") {
          retryTimer.unref();
        }
      });

    const attemptedHandoffs = new Map();
    const tryHandoffFromExistingInstance = async () => {
      if (!instanceFilePath || cancelled || closed || listenerReleased) {
        return { attempted: false, handedOff: false };
      }
      const existing = readJsonSafe(instanceFilePath);
      if (
        !existing ||
        parsePort(existing.port) !== targetPort ||
        typeof existing.handoffToken !== "string" ||
        !HANDOFF_TOKEN_RE.test(existing.handoffToken) ||
        typeof existing.instanceId !== "string" ||
        !existing.instanceId ||
        existing.instanceId === instanceId
      ) {
        return { attempted: false, handedOff: false };
      }

      const prev = attemptedHandoffs.get(existing.instanceId);
      const currentMs = now();
      if (prev) {
        if (prev.unsupported || currentMs - prev.at < prev.cooldownMs) {
          return { attempted: false, handedOff: false };
        }
      }

      const handoffCall = requestInstanceHandoff({
        port: targetPort,
        handoffToken: existing.handoffToken,
        requesterInstanceId: instanceId,
        requesterPid: process.pid,
        timeoutMs: handoffTimeoutMs,
      });
      abortActiveHandoff = handoffCall.abort;
      if (cancelled || closed || listenerReleased) {
        handoffCall.abort();
      }
      let res;
      try {
        res = await handoffCall.promise;
      } finally {
        if (abortActiveHandoff === handoffCall.abort) {
          abortActiveHandoff = null;
        }
      }
      if (res.aborted) {
        return res;
      }
      if (res.handedOff) {
        attemptedHandoffs.set(existing.instanceId, {
          at: now(),
          unsupported: false,
          failures: 0,
          cooldownMs: HANDOFF_RETRY_COOLDOWN_MS,
        });
      } else if (res.statusCode > 0) {
        attemptedHandoffs.set(existing.instanceId, {
          at: now(),
          unsupported: true,
          failures: (prev?.failures || 0) + 1,
          cooldownMs: Infinity,
        });
      } else {
        const failures = (prev?.failures || 0) + 1;
        const exhausted = failures >= MAX_HANDOFF_NETWORK_FAILURES;
        attemptedHandoffs.set(existing.instanceId, {
          at: now(),
          unsupported: exhausted,
          failures,
          cooldownMs: exhausted
            ? Infinity
            : HANDOFF_RETRY_COOLDOWN_MS * (2 ** (failures - 1)),
        });
      }
      return res;
    };

    const emitBusyStatus = (attempt, elapsedMs) => {
      if (typeof onBindStatus === "function") {
        onBindStatus({
          status: "waiting",
          port: targetPort,
          attempt,
          elapsedMs,
        });
      } else if (maxBindAttempts === Infinity) {
        console.warn(
          `[magpie-quota-proxy] port 127.0.0.1:${targetPort} is busy, waiting for release (${Math.round(elapsedMs / 1000)}s)...`,
        );
      }
    };

    const ready = (async () => {
      const waitStartedAt = now();
      let lastLogAt = -Infinity;

      // First attempt immediate graceful listener handoff if another instance from the same storageDir holds the port.
      const initialHandoff = await tryHandoffFromExistingInstance();
      if (cancelled || closed || listenerReleased) return null;
      if (initialHandoff.handedOff) {
        try {
          boundPort = await tryListen(activeRecord.server, targetPort, "127.0.0.1");
          if (cancelled || closed || listenerReleased) {
            await closeServerRecord(activeRecord, { graceMs: 0 });
            return null;
          }
          onBound(boundPort);
          return boundPort;
        } catch (afterErr) {
          if (afterErr?.code !== "EADDRINUSE") throw afterErr;
        }
      }

      let attempt = 0;
      while (!cancelled && !closed && !listenerReleased && attempt < maxBindAttempts) {
        attempt += 1;
        const elapsedMs = Math.max(0, now() - waitStartedAt);
        const delayMs = elapsedMs < fastRetryWindowMs ? fastRetryDelayMs : slowRetryDelayMs;

        await sleepRetry(delayMs);
        if (cancelled || closed || listenerReleased) return null;

        const currentMs = now();
        const afterSleepElapsed = Math.max(0, currentMs - waitStartedAt);
        if (attempt === 1 || currentMs - lastLogAt >= busyLogIntervalMs) {
          lastLogAt = currentMs;
          emitBusyStatus(attempt, afterSleepElapsed);
        }

        await tryHandoffFromExistingInstance();
        if (cancelled || closed || listenerReleased) return null;

        try {
          boundPort = await tryListen(activeRecord.server, targetPort, "127.0.0.1");
          if (cancelled || closed || listenerReleased) {
            await closeServerRecord(activeRecord, { graceMs: 0 });
            return null;
          }
          onBound(boundPort);
          return boundPort;
        } catch (retryErr) {
          if (retryErr?.code !== "EADDRINUSE") throw retryErr;
        }
      }

      if (cancelled || closed || listenerReleased) return null;
      throw new Error(`Port 127.0.0.1:${targetPort} remained busy; please choose another port`);
    })();

    return makePublicHandle(ready);
  }
}

export { DEFAULT_PORT };
