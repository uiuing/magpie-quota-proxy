// Scoped HTTP/HTTPS chaining proxy engine.
// Security & privacy guarantees:
// - Blocks CONNECT / HTTP proxy requests to loopback addresses (anti-SSRF / anti-loop).
// - Only terminates TLS for hosts in ALLOWED_MITM_HOSTS whose provider toggle is enabled.
// - Non-allowlisted hosts (and disabled providers) are pure TCP tunnels — leaf cert signing
//   is never invoked for them.
// - On allowlisted hosts, ONLY exact quota query paths are intercepted; incoming Authorization,
//   Cookie, and other sensitive headers are discarded and never logged or forwarded.
// - All other paths on allowlisted hosts are streamed transparently to the real upstream
//   (preserving SSE / Content-Encoding / Transfer-Encoding) without logging headers or bodies.
// - Activity audit log records ONLY { timestamp, provider, host, path, action, statusCode, latencyMs, summaryText }.

import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import {
  isLoopbackHost,
  matchQuotaRequest,
  normalizeHostname,
  parseConnectTarget,
  shouldInterceptHost,
} from "./rules.mjs";

const MAX_ACTIVITY_ENTRIES = 20;
const CONNECT_TIMEOUT_MS = 15_000;
const PLAIN_HTTP_PROXY_TIMEOUT_MS = 60_000;
const ANTHROPIC_STRIP_CACHE_MAX_AGE_MS = 300_000;
const ANTHROPIC_STRIP_COLD_TIMEOUT_MS = 250;

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "proxy-connection",
  "proxy-authenticate",
  "proxy-authorization",
  "keep-alive",
  "te",
  "trailer",
  "upgrade",
]);

export function shouldBypassUpstream(hostname, noProxy = "") {
  const host = normalizeHostname(hostname);
  if (!host || isLoopbackHost(host)) return true;
  const raw = String(noProxy || "").trim();
  if (!raw) return false;

  const entries = raw
    .split(/[,\s]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  for (const entry of entries) {
    if (entry === "*") return true;
    // Strip optional :port suffix on non-IPv6 tokens
    const clean = entry.startsWith("[")
      ? normalizeHostname(entry.replace(/\]:\d+$/, "]"))
      : normalizeHostname(entry.replace(/:\d+$/, ""));
    if (!clean) continue;
    if (clean.startsWith(".")) {
      const suffix = clean.slice(1);
      if (host === suffix || host.endsWith(`.${suffix}`)) return true;
    } else if (host === clean || host.endsWith(`.${clean}`)) {
      return true;
    }
  }
  return false;
}

function stripHopByHopHeaders(headers, { stripHost = false } = {}) {
  const out = {};
  const connTokens = new Set(
    String(headers?.connection || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
  for (const [k, v] of Object.entries(headers || {})) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || connTokens.has(lower)) continue;
    if (stripHost && lower === "host") continue;
    out[k] = v;
  }
  return out;
}

function buildProxyAuthHeader(upstreamUrl) {
  if (!upstreamUrl.username && !upstreamUrl.password) return "";
  const user = decodeURIComponent(upstreamUrl.username || "");
  const pass = decodeURIComponent(upstreamUrl.password || "");
  return `Basic ${Buffer.from(`${user}:${pass}`, "utf8").toString("base64")}`;
}

function isSocks5Protocol(protocol) {
  return protocol === "socks5:" || protocol === "socks5h:";
}

const SOCKS5_REP_MESSAGES = {
  0x01: "general SOCKS server failure",
  0x02: "connection not allowed by ruleset",
  0x03: "network unreachable",
  0x04: "host unreachable",
  0x05: "connection refused",
  0x06: "TTL expired",
  0x07: "command not supported",
  0x08: "address type not supported",
};

function encodeIpv6Bytes(raw) {
  let s = String(raw || "").trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1);
  }
  const zoneIdx = s.indexOf("%");
  if (zoneIdx >= 0) s = s.slice(0, zoneIdx);
  if (!s || !s.includes(":")) return null;

  const lastColon = s.lastIndexOf(":");
  const tail = s.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = tail.split(".");
    if (octets.length !== 4) return null;
    const nums = [];
    for (const part of octets) {
      if (!/^\d{1,3}$/.test(part)) return null;
      const n = Number(part);
      if (n < 0 || n > 255) return null;
      nums.push(n);
    }
    const hi = ((nums[0] << 8) | nums[1]).toString(16);
    const lo = ((nums[2] << 8) | nums[3]).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  let parts;
  const dblIdx = s.indexOf("::");
  if (dblIdx >= 0) {
    if (s.indexOf("::", dblIdx + 2) >= 0) return null;
    const leftRaw = s.slice(0, dblIdx);
    const rightRaw = s.slice(dblIdx + 2);
    const left = leftRaw ? leftRaw.split(":") : [];
    const right = rightRaw ? rightRaw.split(":") : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    parts = [...left, ...Array(missing).fill("0"), ...right];
  } else {
    parts = s.split(":");
  }

  if (parts.length !== 8 || !parts.every((p) => /^[0-9a-f]{1,4}$/.test(p))) return null;
  const out = Buffer.allocUnsafe(16);
  for (let i = 0; i < 8; i += 1) {
    out.writeUInt16BE(parseInt(parts[i], 16), i * 2);
  }
  return out;
}

function encodeSocks5TargetAddress(rawTargetHost) {
  const cleanHost = normalizeHostname(rawTargetHost);
  if (!cleanHost) return null;

  if (net.isIPv4(cleanHost)) {
    const octets = cleanHost.split(".").map((x) => Number(x));
    return { atyp: 0x01, addrPayload: Buffer.from(octets) };
  }

  const ipv6NoZone = cleanHost.includes("%") ? cleanHost.slice(0, cleanHost.indexOf("%")) : cleanHost;
  if (net.isIPv6(ipv6NoZone)) {
    const v6 = encodeIpv6Bytes(ipv6NoZone);
    if (!v6) return null;
    return { atyp: 0x04, addrPayload: v6 };
  }

  const hostBuf = Buffer.from(cleanHost, "utf8");
  if (hostBuf.length < 1 || hostBuf.length > 255) return null;
  const addrPayload = Buffer.allocUnsafe(1 + hostBuf.length);
  addrPayload[0] = hostBuf.length;
  hostBuf.copy(addrPayload, 1);
  return { atyp: 0x03, addrPayload };
}

/**
 * Zero-dependency RFC 1928 / RFC 1929 SOCKS5 client handshake.
 * Encodes IPv4 literals as ATYP=0x01, IPv6 literals as ATYP=0x04, and hostnames
 * as ATYP=0x03 (DOMAINNAME) so DNS is resolved remotely by the upstream proxy.
 */
export function connectViaSocks5Proxy(upstreamUrl, targetHost, targetPort, timeoutMs = CONNECT_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    let u;
    try {
      u = upstreamUrl instanceof URL ? upstreamUrl : new URL(String(upstreamUrl));
    } catch {
      reject(new Error("Invalid upstream SOCKS5 proxy URL"));
      return;
    }

    if (!isSocks5Protocol(u.protocol)) {
      reject(new Error(`Unsupported SOCKS5 protocol: ${u.protocol}`));
      return;
    }

    const proxyHost = normalizeHostname(u.hostname);
    const proxyPort = u.port ? Number(u.port) : 1080;
    if (!proxyHost || !Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65535) {
      reject(new Error("Invalid upstream SOCKS5 proxy host or port"));
      return;
    }

    const encodedTarget = encodeSocks5TargetAddress(targetHost);
    if (!encodedTarget) {
      reject(new Error("Invalid target hostname length for SOCKS5"));
      return;
    }

    const portNum = Number(targetPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      reject(new Error("Invalid target port for SOCKS5"));
      return;
    }

    const hasAuth = Boolean(u.username || u.password);
    let userBuf = null;
    let passBuf = null;
    if (hasAuth) {
      try {
        userBuf = Buffer.from(decodeURIComponent(u.username || ""), "utf8");
        passBuf = Buffer.from(decodeURIComponent(u.password || ""), "utf8");
      } catch {
        reject(new Error("Invalid percent-encoding in SOCKS5 credentials"));
        return;
      }
      if (userBuf.length > 255 || passBuf.length > 255) {
        reject(new Error("SOCKS5 username/password exceeds 255 bytes"));
        return;
      }
    }

    const socket = net.connect({ host: proxyHost, port: proxyPort });
    let settled = false;
    let phase = "greeting"; // "greeting" -> ("auth" ->) "connect" -> "done"
    let rxBuf = Buffer.alloc(0);

    const timer = setTimeout(() => {
      fail(new Error("Upstream SOCKS5 proxy handshake timed out"));
    }, timeoutMs);

    const cleanup = () => {
      clearTimeout(timer);
      socket.removeListener("data", onData);
      socket.removeListener("error", onError);
      socket.removeListener("close", onClose);
      socket.removeListener("end", onClose);
      socket.removeListener("connect", onConnect);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      safeDestroy(socket);
      reject(err);
    };

    const sendConnectRequest = () => {
      const { atyp, addrPayload } = encodedTarget;
      const reqBuf = Buffer.allocUnsafe(4 + addrPayload.length + 2);
      reqBuf[0] = 0x05; // VER
      reqBuf[1] = 0x01; // CMD = CONNECT
      reqBuf[2] = 0x00; // RSV
      reqBuf[3] = atyp; // ATYP = 0x01 (IPv4) | 0x03 (DOMAINNAME) | 0x04 (IPv6)
      addrPayload.copy(reqBuf, 4);
      reqBuf.writeUInt16BE(portNum, 4 + addrPayload.length);
      phase = "connect";
      socket.write(reqBuf);
    };

    const sendAuthRequest = () => {
      const authBuf = Buffer.allocUnsafe(3 + userBuf.length + passBuf.length);
      authBuf[0] = 0x01; // RFC 1929 subnegotiation version
      authBuf[1] = userBuf.length;
      userBuf.copy(authBuf, 2);
      authBuf[2 + userBuf.length] = passBuf.length;
      passBuf.copy(authBuf, 3 + userBuf.length);
      phase = "auth";
      socket.write(authBuf);
    };

    const onError = (err) => fail(err);
    const onClose = () => fail(new Error("Upstream SOCKS5 proxy closed during handshake"));

    const onConnect = () => {
      if (settled) return;
      const greeting = hasAuth
        ? Buffer.from([0x05, 0x02, 0x00, 0x02])
        : Buffer.from([0x05, 0x01, 0x00]);
      socket.write(greeting);
    };

    const onData = (chunk) => {
      if (settled) return;
      rxBuf = rxBuf.length === 0 ? chunk : Buffer.concat([rxBuf, chunk]);

      while (!settled) {
        if (phase === "greeting") {
          if (rxBuf.length < 2) break;
          const ver = rxBuf[0];
          const method = rxBuf[1];
          rxBuf = rxBuf.subarray(2);
          if (ver !== 0x05) {
            fail(new Error(`Invalid SOCKS5 greeting version: 0x${ver.toString(16)}`));
            return;
          }
          if (method === 0x00) {
            sendConnectRequest();
            continue;
          }
          if (method === 0x02 && hasAuth) {
            sendAuthRequest();
            continue;
          }
          fail(
            new Error(
              method === 0xff
                ? "SOCKS5 proxy rejected authentication methods"
                : `SOCKS5 proxy selected unsupported auth method: 0x${method.toString(16)}`,
            ),
          );
          return;
        }

        if (phase === "auth") {
          if (rxBuf.length < 2) break;
          const authVer = rxBuf[0];
          const status = rxBuf[1];
          rxBuf = rxBuf.subarray(2);
          if (authVer !== 0x01) {
            fail(new Error(`Invalid SOCKS5 auth version: 0x${authVer.toString(16)}`));
            return;
          }
          if (status !== 0x00) {
            fail(new Error(`SOCKS5 username/password authentication failed (0x${status.toString(16)})`));
            return;
          }
          sendConnectRequest();
          continue;
        }

        if (phase === "connect") {
          if (rxBuf.length < 4) break;
          const ver = rxBuf[0];
          const rep = rxBuf[1];
          const atyp = rxBuf[3];
          if (ver !== 0x05) {
            fail(new Error(`Invalid SOCKS5 reply version: 0x${ver.toString(16)}`));
            return;
          }
          if (rep !== 0x00) {
            const desc = SOCKS5_REP_MESSAGES[rep] || `error code 0x${rep.toString(16)}`;
            fail(new Error(`SOCKS5 CONNECT failed: ${desc}`));
            return;
          }

          let replyLen = 0;
          if (atyp === 0x01) {
            replyLen = 4 + 4 + 2; // IPv4
          } else if (atyp === 0x04) {
            replyLen = 4 + 16 + 2; // IPv6
          } else if (atyp === 0x03) {
            if (rxBuf.length < 5) break;
            replyLen = 4 + 1 + rxBuf[4] + 2; // DOMAINNAME
          } else {
            fail(new Error(`Unsupported SOCKS5 reply address type: 0x${atyp.toString(16)}`));
            return;
          }

          if (rxBuf.length < replyLen) break;
          const remainder = rxBuf.subarray(replyLen);
          phase = "done";
          settled = true;
          socket.pause();
          cleanup();
          if (remainder.length > 0) {
            socket.unshift(remainder);
          }
          resolve(socket);
          return;
        }
      }

      if (!settled && phase !== "done" && rxBuf.length > 4096) {
        fail(new Error("Upstream SOCKS5 handshake reply too large"));
      }
    };

    socket.on("error", onError);
    socket.on("close", onClose);
    socket.on("end", onClose);
    socket.on("data", onData);
    socket.once("connect", onConnect);
  });
}

/**
 * Establish a TCP tunnel through an upstream HTTP/HTTPS proxy via CONNECT.
 */
function connectViaUpstreamProxy(upstreamProxyStr, targetHost, targetPort, timeoutMs) {
  return new Promise((resolve, reject) => {
    let u;
    try {
      u = new URL(upstreamProxyStr);
    } catch {
      reject(new Error("Invalid upstream proxy URL"));
      return;
    }

    let auth = "";
    try {
      auth = buildProxyAuthHeader(u);
    } catch {
      reject(new Error("Invalid percent-encoding in upstream proxy credentials"));
      return;
    }

    const proxyHost = normalizeHostname(u.hostname);
    const proxyPort = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
    const authority = targetHost.includes(":")
      ? `[${targetHost}]:${targetPort}`
      : `${targetHost}:${targetPort}`;

    const socket =
      u.protocol === "https:"
        ? tls.connect({ host: proxyHost, port: proxyPort, servername: proxyHost })
        : net.connect({ host: proxyHost, port: proxyPort });

    let settled = false;
    let headerBuf = Buffer.alloc(0);
    const connectEvent = u.protocol === "https:" ? "secureConnect" : "connect";

    const timer = setTimeout(() => {
      fail(new Error("Upstream proxy CONNECT timed out"));
    }, timeoutMs);

    const cleanup = () => {
      clearTimeout(timer);
      socket.removeListener("data", onData);
      socket.removeListener("error", onError);
      socket.removeListener("close", onClose);
      socket.removeListener("end", onClose);
      socket.removeListener(connectEvent, onConnect);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.destroy();
      reject(err);
    };

    const onError = (err) => fail(err);
    const onClose = () => fail(new Error("Upstream proxy closed before CONNECT completed"));

    const onConnect = () => {
      if (settled) return;
      const lines = [
        `CONNECT ${authority} HTTP/1.1`,
        `Host: ${authority}`,
        ...(auth ? [`Proxy-Authorization: ${auth}`] : []),
        "Proxy-Connection: keep-alive",
        "",
        "",
      ];
      socket.write(lines.join("\r\n"));
    };

    const onData = (chunk) => {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      const sepIdx = headerBuf.indexOf("\r\n\r\n");
      if (sepIdx < 0) {
        if (headerBuf.length > 32 * 1024) {
          fail(new Error("Upstream proxy CONNECT response header too large"));
        }
        return;
      }
      if (sepIdx > 32 * 1024) {
        fail(new Error("Upstream proxy CONNECT response header too large"));
        return;
      }

      const headText = headerBuf.subarray(0, sepIdx).toString("latin1");
      const remainder = headerBuf.subarray(sepIdx + 4);
      const statusLine = headText.split("\r\n")[0] || "";
      const statusMatch = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/i);
      const code = statusMatch ? Number(statusMatch[1]) : 0;

      if (code !== 200) {
        fail(new Error(`Upstream proxy CONNECT rejected with HTTP ${code || "unknown"}`));
        return;
      }

      settled = true;
      socket.pause();
      cleanup();
      if (remainder.length > 0) {
        socket.unshift(remainder);
      }
      resolve(socket);
    };

    socket.on("error", onError);
    socket.on("close", onClose);
    socket.on("end", onClose);
    socket.on("data", onData);
    socket.once(connectEvent, onConnect);
  });
}

function createLoopbackError(host, detail = "") {
  return Object.assign(
    new Error(detail || `Blocked loopback target: ${host}`),
    { code: "ELOOPBACK" },
  );
}

/**
 * Wrap dns.lookup so any hostname resolving to a loopback/unspecified IP
 * (e.g. DNS rebinding or 127.0.0.1.nip.io) is rejected before TCP connect.
 */
export function createSafeDnsLookup(lookupImpl = dns.lookup) {
  return function safeDnsLookup(hostname, options, callback) {
    let opts = options;
    let cb = callback;
    if (typeof opts === "function") {
      cb = opts;
      opts = {};
    }
    lookupImpl(hostname, opts, (err, addressOrList, family) => {
      if (err) {
        cb(err);
        return;
      }
      if (Array.isArray(addressOrList)) {
        for (const entry of addressOrList) {
          const addr = entry?.address;
          if (!addr || isLoopbackHost(addr)) {
            cb(
              createLoopbackError(
                hostname,
                `Blocked loopback DNS resolution (${addr || "empty"}) for ${hostname}`,
              ),
            );
            return;
          }
        }
        cb(null, addressOrList);
        return;
      }
      if (!addressOrList || isLoopbackHost(addressOrList)) {
        cb(
          createLoopbackError(
            hostname,
            `Blocked loopback DNS resolution (${addressOrList || "empty"}) for ${hostname}`,
          ),
        );
        return;
      }
      cb(null, addressOrList, family);
    });
  };
}

function connectDirectTcp(host, port, timeoutMs, { allowLoopback = false, lookup = null } = {}) {
  return new Promise((resolve, reject) => {
    if (!allowLoopback && isLoopbackHost(host)) {
      reject(createLoopbackError(host));
      return;
    }

    const connectOpts = { host, port };
    if (!allowLoopback) {
      connectOpts.lookup = lookup || createSafeDnsLookup();
    }

    const socket = net.connect(connectOpts);
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error(`Direct TCP connect to ${host}:${port} timed out`));
    }, timeoutMs);

    socket.once("connect", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(socket);
    });
    socket.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(err);
    });
  });
}

function safeDestroy(socket) {
  try {
    if (socket && !socket.destroyed) socket.destroy();
  } catch {}
}

function wireBidirectionalTunnel(a, b) {
  const teardown = () => {
    safeDestroy(a);
    safeDestroy(b);
  };
  a.on("error", teardown);
  b.on("error", teardown);
  a.on("close", () => safeDestroy(b));
  b.on("close", () => safeDestroy(a));
  a.pipe(b);
  b.pipe(a);
}

function writeRawHttpError(socket, statusCode, statusText) {
  try {
    if (!socket.destroyed && socket.writable) {
      socket.end(
        `HTTP/1.1 ${statusCode} ${statusText}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`,
      );
    }
  } catch {}
}

export function createQuotaProxy({
  getConfig,
  caManager,
  resolveQuotaForProvider,
  // Optional hooks strictly for deterministic offline unit/E2E testing:
  upstreamResolver = null,
  upstreamTlsOptions = null,
  dnsLookup = null,
  now = () => Date.now(),
} = {}) {
  const safeLookup = createSafeDnsLookup(dnsLookup || dns.lookup);
  const activity = [];
  let activitySeq = 0;
  const stats = {
    interceptedCount: 0,
    passthroughEmptyCount: 0,
    fallbackCount: 0,
    passthroughTunnelCount: 0,
    passthroughPathCount: 0,
    directCount: 0,
    blockedCount: 0,
  };

  function recordActivity({ provider, host, path, action, statusCode, latencyMs, summaryText = "" }) {
    activitySeq += 1;
    activity.unshift({
      id: activitySeq,
      timestamp: new Date(now()).toISOString(),
      provider: String(provider || ""),
      host: String(host || ""),
      path: String(path || ""),
      action: String(action || ""),
      statusCode: Number(statusCode) || 0,
      latencyMs: Math.max(0, Math.round(Number(latencyMs) || 0)),
      summaryText: String(summaryText || ""),
    });
    if (activity.length > MAX_ACTIVITY_ENTRIES) {
      activity.length = MAX_ACTIVITY_ENTRIES;
    }
  }

  async function openUpstreamSocket(targetHost, targetPort, cfg) {
    if (typeof upstreamResolver === "function") {
      const resolved = await upstreamResolver(targetHost, targetPort);
      return connectDirectTcp(resolved.host, resolved.port, CONNECT_TIMEOUT_MS, {
        allowLoopback: true,
      });
    }
    if (cfg?.upstreamProxy && !shouldBypassUpstream(targetHost, cfg?.noProxy)) {
      let u;
      try {
        u = new URL(cfg.upstreamProxy);
      } catch {
        throw new Error("Invalid upstream proxy URL");
      }
      if (isSocks5Protocol(u.protocol)) {
        return connectViaSocks5Proxy(u, targetHost, targetPort, CONNECT_TIMEOUT_MS);
      }
      return connectViaUpstreamProxy(cfg.upstreamProxy, targetHost, targetPort, CONNECT_TIMEOUT_MS);
    }
    return connectDirectTcp(targetHost, targetPort, CONNECT_TIMEOUT_MS, {
      allowLoopback: false,
      lookup: safeLookup,
    });
  }

  /**
   * Transparently forward a decrypted HTTPS request to the real upstream server.
   * Preserves streaming (SSE), headers, status codes, and never logs headers or bodies.
   * Optionally strips single-account `anthropic-ratelimit-unified-*` response headers
   * to prevent clients from overwriting the pooled quota with one account's limits.
   * Note: no short idle request timeout is applied so long Extended Thinking / SSE streams
   * waiting >60s for the first token are never severed prematurely.
   */
  async function forwardHttpsToUpstream(
    req,
    res,
    { host, port, cfg, stripAnthropicRateLimit = false },
  ) {
    let rawSock;
    try {
      rawSock = await openUpstreamSocket(host, port, cfg);
    } catch (err) {
      if (!res.headersSent) {
        const status = err?.code === "ELOOPBACK" ? 403 : 502;
        if (status === 403) stats.blockedCount += 1;
        res.writeHead(status, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(JSON.stringify({ error: `Upstream connect failed: ${err?.message || err}` }));
      }
      return err?.code === "ELOOPBACK" ? 403 : 502;
    }

    if (req.destroyed || res.destroyed) {
      safeDestroy(rawSock);
      return 499;
    }

    const tlsOpts = {
      socket: rawSock,
      servername: net.isIP(host) ? undefined : host,
      ...(upstreamTlsOptions || {}),
    };

    const upHeaders = stripHopByHopHeaders(req.headers);
    if (!upHeaders.host && !upHeaders.Host) {
      upHeaders.host = port === 443 ? host : `${host}:${port}`;
    }

    return new Promise((resolve) => {
      let finished = false;
      let tlsSock = null;
      const done = (code) => {
        if (finished) return;
        finished = true;
        resolve(code);
      };

      const failUpstream = (label, err) => {
        safeDestroy(tlsSock);
        safeDestroy(rawSock);
        if (!res.headersSent) {
          res.writeHead(502, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          });
          res.end(JSON.stringify({ error: `${label}: ${err?.message || err}` }));
        } else {
          safeDestroy(res.socket);
        }
        done(502);
      };

      // Guard rawSock before & after tls.connect so underlying TCP resets cannot crash the process.
      rawSock.on("error", (err) => failUpstream("Upstream socket failed", err));

      tlsSock = tls.connect(tlsOpts);
      const singleUseAgent = new http.Agent({ keepAlive: false });
      singleUseAgent.createConnection = () => tlsSock;
      tlsSock.on("error", (err) => failUpstream("Upstream TLS failed", err));

      const upReq = http.request(
        {
          hostname: host,
          port,
          method: req.method,
          path: req.url || "/",
          headers: upHeaders,
          agent: singleUseAgent,
        },
        (upRes) => {
          const outHeaders = stripHopByHopHeaders(upRes.headers);
          if (stripAnthropicRateLimit) {
            for (const key of Object.keys(outHeaders)) {
              if (key.toLowerCase().startsWith("anthropic-ratelimit-unified-")) {
                delete outHeaders[key];
              }
            }
          }
          const statusCode = upRes.statusCode || 502;
          res.writeHead(statusCode, outHeaders);
          if (typeof res.flushHeaders === "function") {
            res.flushHeaders();
          }
          upRes.pipe(res);
          upRes.on("end", () => done(statusCode));
          upRes.on("error", () => {
            safeDestroy(res.socket);
            done(statusCode);
          });
        },
      );

      upReq.on("error", (err) => failUpstream("Upstream request failed", err));

      const abortUpstream = () => {
        upReq.destroy();
        safeDestroy(tlsSock);
        safeDestroy(rawSock);
        done(499);
      };
      req.on("aborted", abortUpstream);
      res.on("close", () => {
        if (!res.writableEnded) abortUpstream();
      });

      req.pipe(upReq);
    });
  }

  // Internal non-listening HTTP/1.1 parser for decrypted TLS sockets on allowlisted hosts.
  const mitmHttpServer = http.createServer(async (req, res) => {
    const startedAt = now();
    const target = req.socket?.__magpieTarget;
    const host = target?.host || normalizeHostname(String(req.headers.host || "").split(":")[0]);
    const port = target?.port || 443;
    const cfg = getConfig();

    const matchedRule = matchQuotaRequest(host, req.method, req.url, cfg.enabledProviders);

    if (!matchedRule) {
      stats.passthroughPathCount += 1;
      let stripAnthropicRateLimit = false;
      if (
        normalizeHostname(host) === "api.anthropic.com" &&
        cfg.enabledProviders?.claude === true &&
        cfg.stripAnthropicRateLimitHeaders !== false
      ) {
        try {
          // Never trigger live refresh or wait long on non-usage chat paths:
          // synchronously reuse 5m cache or do a <=250ms ?kept=1 cold probe only.
          const claudeSnap = await resolveQuotaForProvider("claude", cfg, {
            fastCheckOnly: true,
            cacheMaxAgeMs: ANTHROPIC_STRIP_CACHE_MAX_AGE_MS,
            timeoutMs: ANTHROPIC_STRIP_COLD_TIMEOUT_MS,
          });
          stripAnthropicRateLimit = Boolean(claudeSnap?.hasQuotaData);
        } catch {
          stripAnthropicRateLimit = false;
        }
        if (req.destroyed || res.destroyed || res.writableEnded) return;
      }
      await forwardHttpsToUpstream(req, res, { host, port, cfg, stripAnthropicRateLimit });
      return;
    }

    // Exact quota path matched: check Magpie pool first.
    let result = null;
    let magpieError = "";
    try {
      result = await resolveQuotaForProvider(matchedRule.provider, cfg);
    } catch (err) {
      magpieError = String(err?.message || err);
    }

    if (result?.hasQuotaData && result?.payload) {
      // Discard any incoming request body/headers cleanly without inspecting or logging them.
      req.resume();
      const body = JSON.stringify(result.payload);
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": Buffer.byteLength(body),
        "Cache-Control": "no-store",
        "X-Magpie-Quota-Proxy": "1",
      });
      res.end(body);
      stats.interceptedCount += 1;
      recordActivity({
        provider: matchedRule.provider,
        host: host || matchedRule.host,
        path: matchedRule.path,
        action: result.fellBackToKept ? "fallback" : "intercepted",
        statusCode: 200,
        latencyMs: now() - startedAt,
        summaryText: result.summaryText || "",
      });
      return;
    }

    // Empty pool (or Magpie offline): fall back transparently to real upstream if enabled.
    const shouldFallbackUpstream = cfg.fallbackUpstreamOnEmpty !== false;
    if (shouldFallbackUpstream) {
      const action = magpieError ? "fallback" : "passthrough-empty";
      const statusCode = await forwardHttpsToUpstream(req, res, { host, port, cfg });
      if (action === "passthrough-empty") stats.passthroughEmptyCount += 1;
      else stats.fallbackCount += 1;
      recordActivity({
        provider: matchedRule.provider,
        host: host || matchedRule.host,
        path: matchedRule.path,
        action,
        statusCode,
        latencyMs: now() - startedAt,
        summaryText: magpieError ? "Magpie offline -> upstream" : "0 accounts -> upstream",
      });
      return;
    }

    req.resume();
    const errBody = JSON.stringify({
      error: magpieError || `No pooled quota available in Magpie for ${matchedRule.provider}`,
    });
    res.writeHead(502, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": Buffer.byteLength(errBody),
      "Cache-Control": "no-store",
      "X-Magpie-Quota-Proxy": "1",
    });
    res.end(errBody);
    recordActivity({
      provider: matchedRule.provider,
      host: host || matchedRule.host,
      path: matchedRule.path,
      action: "fallback",
      statusCode: 502,
      latencyMs: now() - startedAt,
      summaryText: "502 (upstream fallback disabled)",
    });
  });

  mitmHttpServer.on("clientError", (err, socket) => {
    safeDestroy(socket);
  });

  /**
   * Handle HTTP `CONNECT host:port` events on the main listening server.
   */
  async function handleConnect(req, clientSocket, head) {
    clientSocket.on("error", () => safeDestroy(clientSocket));

    const parsed = parseConnectTarget(req.url);
    if (!parsed) {
      writeRawHttpError(clientSocket, 400, "Bad Request");
      return;
    }

    const { host, port } = parsed;

    // Security guard: block loopback/local-interface CONNECT targets (anti-SSRF / anti-self-loop).
    if (isLoopbackHost(host)) {
      stats.blockedCount += 1;
      writeRawHttpError(clientSocket, 403, "Forbidden");
      return;
    }

    const cfg = getConfig();

    // Non-allowlisted hosts OR providers toggled off: pure TCP tunnel, NEVER decrypt or sign certs.
    if (!shouldInterceptHost(host, cfg.enabledProviders)) {
      stats.passthroughTunnelCount += 1;
      let upstreamSocket;
      try {
        upstreamSocket = await openUpstreamSocket(host, port, cfg);
      } catch (err) {
        if (err?.code === "ELOOPBACK") {
          stats.blockedCount += 1;
          writeRawHttpError(clientSocket, 403, "Forbidden");
          return;
        }
        writeRawHttpError(clientSocket, 502, "Bad Gateway");
        return;
      }

      if (clientSocket.destroyed) {
        safeDestroy(upstreamSocket);
        return;
      }

      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length > 0) {
        upstreamSocket.write(head);
      }
      wireBidirectionalTunnel(clientSocket, upstreamSocket);
      return;
    }

    // Allowlisted + enabled host: obtain memory-cached leaf cert and terminate TLS locally.
    let leaf;
    try {
      leaf = await caManager.getLeafCert(host);
    } catch {
      writeRawHttpError(clientSocket, 502, "Bad Gateway");
      return;
    }

    if (clientSocket.destroyed) return;

    // Upgrade to TLSSocket inside the 200 write callback to avoid pipelining races in Bun 1.4.5.
    clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n", (writeErr) => {
      if (writeErr || clientSocket.destroyed) {
        safeDestroy(clientSocket);
        return;
      }
      if (head && head.length > 0) {
        clientSocket.unshift(head);
      }

      const tlsSocket = new tls.TLSSocket(clientSocket, {
        isServer: true,
        key: leaf.key,
        cert: leaf.cert,
        ALPNProtocols: ["http/1.1"],
      });
      tlsSocket.__magpieTarget = { host, port };
      tlsSocket.on("error", () => {
        safeDestroy(tlsSocket);
        safeDestroy(clientSocket);
      });

      mitmHttpServer.emit("connection", tlsSocket);
    });
  }

  function forwardPlainHttp(req, res, transport, reqOpts, errPrefix) {
    return new Promise((resolve) => {
      let finished = false;
      const done = () => {
        if (finished) return;
        finished = true;
        resolve();
      };

      if (req.destroyed || res.destroyed) {
        done();
        return;
      }

      const upReq = transport.request(reqOpts, (upRes) => {
        res.writeHead(upRes.statusCode || 502, stripHopByHopHeaders(upRes.headers));
        if (typeof res.flushHeaders === "function") {
          res.flushHeaders();
        }
        upRes.pipe(res);
        upRes.on("end", done);
        upRes.on("error", () => {
          safeDestroy(res.socket);
          done();
        });
      });

      // Pre-connected sockets (e.g. after SOCKS5 handshake) arrive paused once their
      // handshake data listener is removed; resume once http.ClientRequest attaches.
      upReq.once("socket", (sock) => {
        if (sock && !sock.destroyed && typeof sock.resume === "function") {
          sock.resume();
        }
      });

      upReq.on("timeout", () => {
        upReq.destroy(new Error("Upstream request timed out"));
      });

      upReq.on("error", (err) => {
        if (!res.headersSent) {
          const status = err?.code === "ELOOPBACK" ? 403 : 502;
          if (status === 403) stats.blockedCount += 1;
          res.writeHead(status, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          });
          res.end(JSON.stringify({ error: `${errPrefix}: ${err?.message || err}` }));
        } else {
          safeDestroy(res.socket);
        }
        done();
      });

      const abortUpstream = () => {
        upReq.destroy();
        done();
      };
      req.on("aborted", abortUpstream);
      res.on("close", () => {
        if (!res.writableEnded) abortUpstream();
      });

      req.pipe(upReq);
    });
  }

  /**
   * Handle plain HTTP absolute-URI proxy requests (`GET http://example.com/...`).
   * Rejects loopback targets; forwards everything else transparently.
   */
  async function handleHttpProxy(req, res) {
    let targetUrl;
    try {
      targetUrl = new URL(req.url);
    } catch {
      res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Invalid proxy request URL" }));
      return;
    }

    if (targetUrl.protocol !== "http:" && targetUrl.protocol !== "https:") {
      res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Unsupported proxy protocol" }));
      return;
    }

    if (isLoopbackHost(targetUrl.hostname)) {
      stats.blockedCount += 1;
      res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Forbidden loopback proxy target" }));
      return;
    }

    const cfg = getConfig();
    const targetHost = normalizeHostname(targetUrl.hostname);
    const targetPort = targetUrl.port
      ? Number(targetUrl.port)
      : targetUrl.protocol === "https:"
        ? 443
        : 80;

    // Chain via upstream HTTP/HTTPS/SOCKS5 proxy if configured and not bypassed.
    if (cfg?.upstreamProxy && !shouldBypassUpstream(targetHost, cfg?.noProxy) && !upstreamResolver) {
      let up;
      try {
        up = new URL(cfg.upstreamProxy);
      } catch {
        res.writeHead(502, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "Invalid upstream proxy URL" }));
        return;
      }

      if (isSocks5Protocol(up.protocol)) {
        let rawSock;
        try {
          rawSock = await connectViaSocks5Proxy(up, targetHost, targetPort, CONNECT_TIMEOUT_MS);
        } catch (err) {
          if (!res.headersSent) {
            res.writeHead(502, {
              "Content-Type": "application/json; charset=utf-8",
              "Cache-Control": "no-store",
            });
            res.end(JSON.stringify({ error: `Upstream SOCKS5 proxy failed: ${err?.message || err}` }));
          }
          return;
        }
        if (req.destroyed || res.destroyed) {
          safeDestroy(rawSock);
          return;
        }

        let connSock = rawSock;
        if (targetUrl.protocol === "https:") {
          rawSock.on("error", () => safeDestroy(connSock));
          connSock = tls.connect({
            socket: rawSock,
            servername: net.isIP(targetHost) ? undefined : targetHost,
            ...(upstreamTlsOptions || {}),
          });
        }
        connSock.on("error", () => {
          safeDestroy(connSock);
          safeDestroy(rawSock);
        });

        const singleUseAgent = new http.Agent({ keepAlive: false });
        singleUseAgent.createConnection = () => connSock;
        const upHeaders = stripHopByHopHeaders(req.headers);
        upHeaders.host = targetUrl.host;
        try {
          await forwardPlainHttp(
            req,
            res,
            http,
            {
              hostname: targetHost,
              port: targetPort,
              method: req.method,
              path: `${targetUrl.pathname}${targetUrl.search}`,
              headers: upHeaders,
              agent: singleUseAgent,
              timeout: PLAIN_HTTP_PROXY_TIMEOUT_MS,
            },
            "Upstream SOCKS5 proxy failed",
          );
        } finally {
          safeDestroy(connSock);
          safeDestroy(rawSock);
        }
        return;
      }

      const upHeaders = stripHopByHopHeaders(req.headers);
      let auth = "";
      try {
        auth = buildProxyAuthHeader(up);
      } catch {
        res.writeHead(502, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "Invalid percent-encoding in upstream proxy credentials" }));
        return;
      }
      if (auth) upHeaders["proxy-authorization"] = auth;
      const transport = up.protocol === "https:" ? https : http;
      await forwardPlainHttp(
        req,
        res,
        transport,
        {
          hostname: normalizeHostname(up.hostname),
          port: up.port ? Number(up.port) : up.protocol === "https:" ? 443 : 80,
          method: req.method,
          path: targetUrl.toString(),
          headers: upHeaders,
          timeout: PLAIN_HTTP_PROXY_TIMEOUT_MS,
        },
        "Upstream proxy failed",
      );
      return;
    }

    // Direct HTTP/HTTPS forward
    let connectHost = targetHost;
    let connectPort = targetPort;
    const useResolver = typeof upstreamResolver === "function";
    if (useResolver) {
      try {
        const resolved = await upstreamResolver(targetHost, targetPort);
        connectHost = resolved.host;
        connectPort = resolved.port;
      } catch (err) {
        if (!res.headersSent) {
          res.writeHead(502, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: `Upstream resolve failed: ${err?.message || err}` }));
        }
        return;
      }
      if (req.destroyed || res.destroyed) return;
    }

    const transport = targetUrl.protocol === "https:" ? https : http;
    const upHeaders = stripHopByHopHeaders(req.headers);
    upHeaders.host = targetUrl.host;
    await forwardPlainHttp(
      req,
      res,
      transport,
      {
        hostname: connectHost,
        port: connectPort,
        method: req.method,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        headers: upHeaders,
        ...(!useResolver ? { lookup: safeLookup } : {}),
        ...(targetUrl.protocol === "https:" ? upstreamTlsOptions || {} : {}),
        timeout: PLAIN_HTTP_PROXY_TIMEOUT_MS,
      },
      "Upstream request failed",
    );
  }

  function recordDirectHit({ provider, path, statusCode, latencyMs, summaryText = "" }) {
    stats.directCount += 1;
    recordActivity({
      provider,
      host: "127.0.0.1",
      path,
      action: "direct",
      statusCode,
      latencyMs,
      summaryText,
    });
  }

  function getActivity() {
    return activity.map((x) => ({ ...x }));
  }

  function clearActivity() {
    activity.length = 0;
  }

  function getStats() {
    return { ...stats };
  }

  return {
    handleConnect,
    handleHttpProxy,
    recordDirectHit,
    getActivity,
    clearActivity,
    getStats,
  };
}
