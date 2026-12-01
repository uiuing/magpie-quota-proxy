import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { after, before, describe, it } from "node:test";
import pluginDefault from "../index.mjs";
import { startServer } from "../lib/server.mjs";

function generateSelfSignedCert(tmpDir, cn, extraDns = []) {
  const keyPath = path.join(tmpDir, `${cn}.key`);
  const certPath = path.join(tmpDir, `${cn}.crt`);
  const cfgPath = path.join(tmpDir, `${cn}.cnf`);
  const dnsSans = [...new Set([cn, ...extraDns])].map((d) => `DNS:${d}`).join(",");
  fs.writeFileSync(
    cfgPath,
    [
      "[req]",
      "distinguished_name = dn",
      "x509_extensions = v3",
      "prompt = no",
      "[dn]",
      `CN = ${cn}`,
      "[v3]",
      "basicConstraints = CA:FALSE",
      "keyUsage = digitalSignature, keyEncipherment",
      "extendedKeyUsage = serverAuth",
      `subjectAltName = ${dnsSans},IP:127.0.0.1`,
    ].join("\n"),
  );
  execFileSync("openssl", [
    "ecparam",
    "-name",
    "prime256v1",
    "-genkey",
    "-noout",
    "-out",
    keyPath,
  ]);
  execFileSync("openssl", [
    "req",
    "-new",
    "-x509",
    "-key",
    keyPath,
    "-out",
    certPath,
    "-days",
    "7",
    "-sha256",
    "-config",
    cfgPath,
    "-extensions",
    "v3",
  ]);
  return {
    key: fs.readFileSync(keyPath, "utf8"),
    cert: fs.readFileSync(certPath, "utf8"),
  };
}

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

function closeServer(server, trackedSockets = null) {
  return new Promise((resolve) => {
    if (trackedSockets) {
      for (const s of trackedSockets) {
        try {
          if (!s.destroyed) s.destroy();
        } catch {}
      }
      trackedSockets.clear();
    }
    if (!server || !server.listening) return resolve();
    server.close(() => resolve());
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
  });
}

/**
 * Create a lightweight local RFC 1928 / RFC 1929 SOCKS5 mock server for E2E tests.
 * Tracks every open client and upstream socket so cleanup never hangs.
 */
function createMockSocks5Server({ auth = null, routeTarget }) {
  const sockets = new Set();
  const requests = [];

  const track = (sock) => {
    sockets.add(sock);
    sock.on("close", () => sockets.delete(sock));
    sock.on("error", () => {
      try {
        if (!sock.destroyed) sock.destroy();
      } catch {}
    });
    return sock;
  };

  const server = net.createServer((client) => {
    track(client);
    let phase = "greeting";
    let buf = Buffer.alloc(0);
    let authSeen = null;

    const onData = (chunk) => {
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
      while (true) {
        if (phase === "greeting") {
          if (buf.length < 2) return;
          const ver = buf[0];
          const nmethods = buf[1];
          if (buf.length < 2 + nmethods) return;
          const methods = [...buf.subarray(2, 2 + nmethods)];
          buf = buf.subarray(2 + nmethods);
          if (ver !== 0x05) {
            client.destroy();
            return;
          }
          if (auth) {
            if (!methods.includes(0x02)) {
              client.end(Buffer.from([0x05, 0xff]));
              return;
            }
            phase = "auth";
            client.write(Buffer.from([0x05, 0x02]));
            continue;
          }
          if (!methods.includes(0x00)) {
            client.end(Buffer.from([0x05, 0xff]));
            return;
          }
          phase = "request";
          client.write(Buffer.from([0x05, 0x00]));
          continue;
        }

        if (phase === "auth") {
          if (buf.length < 2) return;
          const ulen = buf[1];
          if (buf.length < 2 + ulen + 1) return;
          const plen = buf[2 + ulen];
          if (buf.length < 3 + ulen + plen) return;
          const user = buf.subarray(2, 2 + ulen).toString("utf8");
          const pass = buf.subarray(3 + ulen, 3 + ulen + plen).toString("utf8");
          buf = buf.subarray(3 + ulen + plen);
          authSeen = { user, pass };
          const ok = user === auth.user && pass === auth.pass;
          client.write(Buffer.from([0x01, ok ? 0x00 : 0x01]));
          if (!ok) {
            client.end();
            return;
          }
          phase = "request";
          continue;
        }

        if (phase === "request") {
          if (buf.length < 4) return;
          const cmd = buf[1];
          const atyp = buf[3];
          let host = "";
          let headerLen = 0;
          if (atyp === 0x03) {
            if (buf.length < 5) return;
            const len = buf[4];
            headerLen = 4 + 1 + len + 2;
            if (buf.length < headerLen) return;
            host = buf.subarray(5, 5 + len).toString("utf8");
          } else if (atyp === 0x01) {
            headerLen = 4 + 4 + 2;
            if (buf.length < headerLen) return;
            host = [...buf.subarray(4, 8)].join(".");
          } else {
            client.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
          }
          const port = buf.readUInt16BE(headerLen - 2);
          const remainder = buf.subarray(headerLen);
          buf = Buffer.alloc(0);

          requests.push({ cmd, atyp, host, port, auth: authSeen });
          if (cmd !== 0x01) {
            client.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
          }

          let routed;
          try {
            routed = routeTarget(host, port);
          } catch {
            client.end(Buffer.from([0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
          }

          client.removeListener("data", onData);
          const upstream = track(net.connect(routed.port, routed.host));
          upstream.once("connect", () => {
            client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            if (remainder.length > 0) upstream.write(remainder);
            client.pipe(upstream);
            upstream.pipe(client);
          });
          upstream.once("error", () => {
            try {
              if (!client.destroyed) client.destroy();
            } catch {}
          });
          client.on("close", () => {
            try {
              if (!upstream.destroyed) upstream.destroy();
            } catch {}
          });
          return;
        }
      }
    };

    client.on("data", onData);
  });

  return {
    server,
    requests,
    close: () => closeServer(server, sockets),
  };
}

/**
 * Send raw `CONNECT authority HTTP/1.1` to the local proxy and return `{ statusCode, socket }`.
 */
function openProxyConnect(proxyPort, authority) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: "127.0.0.1",
      port: proxyPort,
      method: "CONNECT",
      path: authority,
      headers: { Host: authority },
      agent: false,
    });
    req.on("connect", (res, socket, head) => {
      if (head && head.length > 0) socket.unshift(head);
      resolve({ statusCode: res.statusCode, socket });
    });
    req.on("error", reject);
    req.end();
  });
}

/**
 * Make a real HTTPS request over an HTTP `CONNECT` tunnel through the local proxy,
 * verifying TLS against the provided CA cert (rejectUnauthorized: true).
 */
async function httpsViaProxy({
  proxyPort,
  host,
  port = 443,
  method = "GET",
  reqPath = "/",
  headers = {},
  body = null,
  caCert,
}) {
  const { statusCode: connectStatus, socket } = await openProxyConnect(
    proxyPort,
    `${host}:${port}`,
  );
  if (connectStatus !== 200) {
    socket.destroy();
    return { connectStatus, statusCode: 0, headers: {}, body: "" };
  }

  return new Promise((resolve, reject) => {
    const tlsSocket = tls.connect({
      socket,
      servername: host,
      ca: caCert,
      rejectUnauthorized: true,
    });

    tlsSocket.once("error", (err) => {
      socket.destroy();
      reject(err);
    });

    const singleUseAgent = new http.Agent({ keepAlive: false });
    singleUseAgent.createConnection = () => tlsSocket;

    const req = http.request(
      {
        hostname: host,
        port,
        method,
        path: reqPath,
        headers: { Host: host, Connection: "close", ...headers },
        agent: singleUseAgent,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          tlsSocket.destroy();
          resolve({
            connectStatus,
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function localHttpRequest({ port, method = "GET", reqPath = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path: reqPath,
        headers: { Connection: "close", ...headers },
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

describe("Real local TLS proxy E2E suite", () => {
  let tmpDir;
  let mockMagpieServer;
  let mockMagpiePort;
  let mockAnthropicServer;
  let mockAnthropicPort;
  let mockChatgptServer;
  let mockChatgptPort;
  let mockGoogleServer;
  let mockGooglePort;
  let mockExampleServer;
  let mockExamplePort;
  let anthropicCert;
  let chatgptCert;
  let googleCert;
  let exampleCert;
  let proxyInstance;
  let proxyCaPem;

  const upstreamHits = [];
  const copiedTexts = [];
  let clipboardShouldFail = false;
  let magpieQuotas = [];
  let magpieAccounts = [];

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "magpie-qp-e2e-"));
    const nowMs = Date.now();
    const t5h = new Date(nowMs + 3 * 3_600_000).toISOString();
    const t7d = new Date(nowMs + 4 * 86_400_000).toISOString();
    const t24h = new Date(nowMs + 20 * 3_600_000).toISOString();

    // Magpie has 2 Claude + 1 disabled Claude, 0 Codex (for empty-pool fallback), 2 Gemini, 2 Antigravity (+1 disabled), 1 Grok
    magpieQuotas = [
      {
        provider: "claude",
        user: "c1@example.com",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 20, resetsAt: t5h },
          { name: "7 days", used: 10, resetsAt: t7d },
        ],
      },
      {
        provider: "claude",
        user: "c2@example.com",
        plan: "max",
        windows: [
          { name: "5 hours", used: 60, resetsAt: t5h },
          { name: "7 days", used: 50, resetsAt: t7d },
        ],
      },
      {
        provider: "claude",
        user: "disabled@example.com",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 100, resetsAt: t5h },
          { name: "7 days", used: 100, resetsAt: t7d },
        ],
      },
      {
        provider: "gemini",
        user: "gem1@example.com",
        plan: "Gemini Code Assist",
        windows: [
          { name: "gemini-2.5-pro", model: "gemini-2.5-pro", used: 20, resetsAt: t24h },
          { name: "gemini-2.5-flash", model: "gemini-2.5-flash", used: 10, resetsAt: t24h },
        ],
      },
      {
        provider: "gemini",
        user: "gem2@example.com",
        plan: "Gemini Code Assist",
        windows: [
          { name: "gemini-2.5-pro", model: "gemini-2.5-pro", used: 60, resetsAt: t24h },
          { name: "gemini-2.5-flash", model: "gemini-2.5-flash", used: 30, resetsAt: t24h },
        ],
      },
      {
        provider: "antigravity",
        user: "ag1@example.com",
        plan: "Google AI Pro",
        windows: [
          { name: "Gemini · 5 hours", pool: "Gemini", used: 20, resetsAt: t5h },
          { name: "Claude & GPT · 5 hours", pool: "Claude & GPT", used: 50, resetsAt: t5h },
        ],
      },
      {
        provider: "agy-cli",
        user: "ag2@example.com",
        plan: "Google AI Pro",
        windows: [
          { name: "Gemini · 5 hours", pool: "Gemini", used: 40, resetsAt: t5h },
          { name: "Claude & GPT · 5 hours", pool: "Claude & GPT", used: 10, resetsAt: t5h },
        ],
      },
      {
        provider: "agy",
        user: "ag-disabled@example.com",
        windows: [{ name: "Gemini · 5 hours", pool: "Gemini", used: 100, resetsAt: t5h }],
      },
      {
        provider: "grok",
        user: "g1@example.com",
        windows: [{ name: "7 days", used: 35, resetsAt: t7d }],
      },
    ];
    magpieAccounts = [
      { provider: "claude", user: "c1@example.com", on: true },
      { provider: "claude", user: "c2@example.com", on: true },
      { provider: "claude", user: "disabled@example.com", on: false },
      { provider: "gemini", user: "gem1@example.com", on: true },
      { provider: "gemini", user: "gem2@example.com", on: true },
      { provider: "antigravity", user: "ag1@example.com", on: true },
      { provider: "agy-cli", user: "ag2@example.com", on: true },
      { provider: "agy", user: "ag-disabled@example.com", on: false },
      { provider: "grok", user: "g1@example.com", on: true },
    ];

    // 1. Mock Magpie Gateway
    mockMagpieServer = http.createServer((req, res) => {
      if (req.url?.startsWith("/v1/magpie/quotas")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: magpieQuotas }));
        return;
      }
      if (req.url?.startsWith("/v1/magpie/accounts")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: magpieAccounts }));
        return;
      }
      res.writeHead(404);
      res.end("{}");
    });
    mockMagpiePort = await listenServer(mockMagpieServer);

    // 2. Mock real upstream HTTPS servers for api.anthropic.com, chatgpt.com, Google Code Assist, example.com
    anthropicCert = generateSelfSignedCert(tmpDir, "api.anthropic.com");
    chatgptCert = generateSelfSignedCert(tmpDir, "chatgpt.com");
    googleCert = generateSelfSignedCert(tmpDir, "cloudcode-pa.googleapis.com", [
      "daily-cloudcode-pa.googleapis.com",
      "daily-cloudcode-pa.sandbox.googleapis.com",
    ]);
    exampleCert = generateSelfSignedCert(tmpDir, "example.com");

    mockAnthropicServer = https.createServer(anthropicCert, (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        upstreamHits.push({ host: "api.anthropic.com", method: req.method, url: req.url, body });
        if (req.url === "/v1/messages") {
          res.writeHead(200, {
            "Content-Type": "text/event-stream",
            "X-Request-Id": "req_keep_me",
            "anthropic-ratelimit-unified-5h-utilization": "0.91",
            "anthropic-ratelimit-unified-7d-utilization": "0.88",
            "anthropic-ratelimit-unified-status": "allowed_warning",
          });
          res.write('data: {"chunk":1}\n\n');
          res.end(`data: {"echo":${JSON.stringify(body)}}\n\n`);
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ upstream: "real-anthropic", url: req.url }));
      });
    });
    mockAnthropicPort = await listenServer(mockAnthropicServer);

    mockChatgptServer = https.createServer(chatgptCert, (req, res) => {
      upstreamHits.push({ host: "chatgpt.com", method: req.method, url: req.url });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          upstream: "real-chatgpt",
          plan_type: "plus",
          rate_limit: { primary_window: { used_percent: 7, reset_at: 1999999999 } },
        }),
      );
    });
    mockChatgptPort = await listenServer(mockChatgptServer);

    mockGoogleServer = https.createServer(googleCert, (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        upstreamHits.push({
          host: String(req.headers.host || "cloudcode-pa.googleapis.com"),
          method: req.method,
          url: req.url,
          body,
        });
        if (req.url?.includes("streamGenerateContent")) {
          res.writeHead(200, { "Content-Type": "text/event-stream" });
          res.write('data: {"candidates":[{"content":"hello"}]}\n\n');
          res.end(`data: {"echo":${JSON.stringify(body)}}\n\n`);
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ upstream: "real-google", url: req.url, echo: body }));
      });
    });
    mockGooglePort = await listenServer(mockGoogleServer);

    mockExampleServer = https.createServer(exampleCert, (req, res) => {
      upstreamHits.push({ host: "example.com", method: req.method, url: req.url });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ upstream: "real-example", ok: true }));
    });
    mockExamplePort = await listenServer(mockExampleServer);

    // 3. Start real Quota Proxy server with offline test upstream resolver
    // Interception rules default to OFF; explicitly enable all 5 here for interception/forwarding E2E tests.
    const configDir = path.join(tmpDir, "config");
    proxyInstance = await startServer({
      configDir,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${mockMagpiePort}`,
        refreshMode: "kept",
        enabledProviders: {
          claude: true,
          codex: true,
          gemini: true,
          antigravity: true,
          grok: true,
        },
      },
      upstreamResolver: (host) => {
        if (host === "api.anthropic.com") return { host: "127.0.0.1", port: mockAnthropicPort };
        if (host === "chatgpt.com") return { host: "127.0.0.1", port: mockChatgptPort };
        if (
          host === "cloudcode-pa.googleapis.com" ||
          host === "daily-cloudcode-pa.googleapis.com" ||
          host === "daily-cloudcode-pa.sandbox.googleapis.com"
        ) {
          return { host: "127.0.0.1", port: mockGooglePort };
        }
        if (host === "example.com") return { host: "127.0.0.1", port: mockExamplePort };
        throw new Error(`Unexpected test host: ${host}`);
      },
      // Trust mock self-signed upstream certs in offline test environment
      upstreamTlsOptions: { rejectUnauthorized: false },
      copyToClipboard: async (text) => {
        if (clipboardShouldFail) throw new Error("mock clipboard failure");
        copiedTexts.push(text);
      },
    });

    proxyCaPem = await proxyInstance.caManager.getCaCertPem();
  });

  after(async () => {
    await proxyInstance?.close();
    await closeServer(mockMagpieServer);
    await closeServer(mockAnthropicServer);
    await closeServer(mockChatgptServer);
    await closeServer(mockGoogleServer);
    await closeServer(mockExampleServer);
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("intercepts GET api.anthropic.com/api/oauth/usage over real TLS and never leaks Authorization/Cookie", async () => {
    const beforeHits = upstreamHits.length;
    const res = await httpsViaProxy({
      proxyPort: proxyInstance.port,
      host: "api.anthropic.com",
      method: "GET",
      reqPath: "/api/oauth/usage",
      headers: {
        Authorization: "Bearer sk-ant-super-secret-token",
        Cookie: "sessionKey=top-secret-cookie",
      },
      caCert: proxyCaPem,
    });

    assert.equal(res.connectStatus, 200);
    assert.equal(res.statusCode, 200);
    assert.equal(res.headers["x-magpie-quota-proxy"], "1");
    // Real upstream Anthropic was NEVER contacted
    assert.equal(upstreamHits.length, beforeHits);

    const payload = JSON.parse(res.body);
    // Average of c1 (20%) & c2 (60%) = 40% (disabled 100% excluded!)
    assert.equal(payload.five_hour.utilization, 40);
    assert.equal(payload.seven_day.utilization, 30);

    // Verify activity audit log recorded the hit and contains ZERO secret material
    const activityJson = JSON.stringify(proxyInstance.proxy.getActivity());
    assert.equal(activityJson.includes("sk-ant-super-secret-token"), false);
    assert.equal(activityJson.includes("top-secret-cookie"), false);
    assert.equal(proxyInstance.proxy.getActivity()[0].action, "intercepted");
    assert.equal(proxyInstance.proxy.getActivity()[0].provider, "claude");
  });

  it("transparently forwards POST api.anthropic.com/v1/messages (streaming SSE intact) and strips single-account anthropic-ratelimit-unified-* headers by default", async () => {
    const reqBody = JSON.stringify({ model: "claude-sonnet", messages: [{ role: "user", content: "hi" }] });
    const res = await httpsViaProxy({
      proxyPort: proxyInstance.port,
      host: "api.anthropic.com",
      method: "POST",
      reqPath: "/v1/messages",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(reqBody),
      },
      body: reqBody,
      caCert: proxyCaPem,
    });

    assert.equal(res.statusCode, 200);
    assert.equal(res.headers["content-type"], "text/event-stream");
    assert.equal(res.headers["x-request-id"], "req_keep_me");
    // Single-account unified ratelimit headers MUST be stripped by default to avoid client jitter
    assert.equal(res.headers["anthropic-ratelimit-unified-5h-utilization"], undefined);
    assert.equal(res.headers["anthropic-ratelimit-unified-7d-utilization"], undefined);
    assert.equal(res.headers["anthropic-ratelimit-unified-status"], undefined);
    assert.ok(res.body.includes('data: {"chunk":1}'));
    assert.ok(res.body.includes("claude-sonnet"));

    // Turning off stripAnthropicRateLimitHeaders preserves them intact
    proxyInstance.configStore.update({ stripAnthropicRateLimitHeaders: false });
    try {
      const resKept = await httpsViaProxy({
        proxyPort: proxyInstance.port,
        host: "api.anthropic.com",
        method: "POST",
        reqPath: "/v1/messages",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(reqBody),
        },
        body: reqBody,
        caCert: proxyCaPem,
      });
      assert.equal(resKept.statusCode, 200);
      assert.equal(resKept.headers["anthropic-ratelimit-unified-5h-utilization"], "0.91");
    } finally {
      proxyInstance.configStore.update({ stripAnthropicRateLimitHeaders: true });
    }
  });

  it("non-allowlisted domain (example.com) is pure TCP tunnel and NEVER signs leaf cert", async () => {
    // Notice we pass `exampleCert.cert` (the upstream's own cert), NOT `proxyCaPem`!
    // If the proxy tried to MITM example.com with our local CA, TLS verification would FAIL.
    const res = await httpsViaProxy({
      proxyPort: proxyInstance.port,
      host: "example.com",
      method: "GET",
      reqPath: "/hello",
      caCert: exampleCert.cert,
    });

    assert.equal(res.statusCode, 200);
    assert.equal(JSON.parse(res.body).upstream, "real-example");
    assert.equal(proxyInstance.caManager.getLeafCacheHosts().includes("example.com"), false);
  });

  it("empty provider pool (0 Codex accounts) transparently falls back to real upstream", async () => {
    const res = await httpsViaProxy({
      proxyPort: proxyInstance.port,
      host: "chatgpt.com",
      method: "GET",
      reqPath: "/backend-api/wham/usage",
      caCert: proxyCaPem,
    });

    assert.equal(res.statusCode, 200);
    const data = JSON.parse(res.body);
    assert.equal(data.upstream, "real-chatgpt");
    assert.equal(data.rate_limit.primary_window.used_percent, 7);
    assert.equal(proxyInstance.proxy.getActivity()[0].action, "passthrough-empty");
    assert.equal(proxyInstance.proxy.getActivity()[0].provider, "codex");
  });

  it("security guards block loopback CONNECT, spoofed Host, missing X-UI-Token, self-loop upstreamProxy, and private key leak", async () => {
    // 1. CONNECT loopback targets blocked with 403
    for (const target of [
      `127.0.0.1:${proxyInstance.port}`,
      `localhost:${proxyInstance.port}`,
      `[::1]:${proxyInstance.port}`,
    ]) {
      const conn = await openProxyConnect(proxyInstance.port, target);
      conn.socket.destroy();
      assert.equal(conn.statusCode, 403, `expected 403 for CONNECT ${target}`);
    }

    // 2. Spoofed Host header blocked with 403 (anti-DNS-rebinding)
    const spoofed = await localHttpRequest({
      port: proxyInstance.port,
      reqPath: "/health",
      headers: { Host: `evil.example:${proxyInstance.port}` },
    });
    assert.equal(spoofed.statusCode, 403);

    // 3. Control API without X-UI-Token blocked with 403
    const noToken = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/api/config",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ refreshMode: "live" }),
    });
    assert.equal(noToken.statusCode, 403);

    // 4. /ca.crt returns public cert only, NEVER private key
    const caRes = await localHttpRequest({
      port: proxyInstance.port,
      reqPath: "/ca.crt",
      headers: { Host: `127.0.0.1:${proxyInstance.port}` },
    });
    assert.equal(caRes.statusCode, 200);
    assert.ok(caRes.body.includes("BEGIN CERTIFICATE"));
    assert.equal(caRes.body.includes("PRIVATE KEY"), false);

    // 5. Self-loop upstreamProxy rejected with 400
    const selfLoop = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/api/config",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        "Content-Type": "application/json",
        "X-UI-Token": proxyInstance.uiToken,
      },
      body: JSON.stringify({ upstreamProxy: `http://127.0.0.1:${proxyInstance.port}` }),
    });
    assert.equal(selfLoop.statusCode, 400);
  });

  it("serves dynamic /proxy.pac and degrades disabled domain to pure TCP passthrough without TLS decryption", async () => {
    // 1. Initially all 3 domains are enabled in /proxy.pac
    const pac1 = await localHttpRequest({
      port: proxyInstance.port,
      reqPath: "/proxy.pac",
      headers: { Host: `127.0.0.1:${proxyInstance.port}` },
    });
    assert.equal(pac1.statusCode, 200);
    assert.ok(pac1.headers["content-type"]?.includes("application/x-ns-proxy-autoconfig"));
    assert.ok(pac1.body.includes('"api.anthropic.com"'));
    assert.ok(pac1.body.includes(`PROXY 127.0.0.1:${proxyInstance.port}; DIRECT`));

    // 2. Toggle Claude OFF via /api/config -> PAC drops api.anthropic.com immediately
    const offRes = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/api/config",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        "Content-Type": "application/json",
        "X-UI-Token": proxyInstance.uiToken,
      },
      body: JSON.stringify({ enabledProviders: { claude: false } }),
    });
    assert.equal(offRes.statusCode, 200);

    try {
      const pac2 = await localHttpRequest({
        port: proxyInstance.port,
        reqPath: "/proxy.pac",
        headers: { Host: `127.0.0.1:${proxyInstance.port}` },
      });
      assert.equal(pac2.statusCode, 200);
      assert.equal(pac2.body.includes('"api.anthropic.com"'), false);
      assert.ok(pac2.body.includes('"chatgpt.com"'));

      // 3. With Claude disabled, CONNECT api.anthropic.com:443 is a PURE TCP tunnel:
      //    verify using upstream's own `anthropicCert.cert` (NOT `proxyCaPem`)!
      const rawRes = await httpsViaProxy({
        proxyPort: proxyInstance.port,
        host: "api.anthropic.com",
        method: "GET",
        reqPath: "/api/oauth/usage",
        caCert: anthropicCert.cert,
      });
      assert.equal(rawRes.statusCode, 200);
      assert.equal(JSON.parse(rawRes.body).upstream, "real-anthropic");
    } finally {
      proxyInstance.configStore.update({ enabledProviders: { claude: true } });
    }
  });

  it("serves CA-free direct HTTP endpoints and Control UI APIs", async () => {
    const directClaude = await localHttpRequest({
      port: proxyInstance.port,
      reqPath: "/direct/claude/api/oauth/usage",
      headers: { Host: `127.0.0.1:${proxyInstance.port}` },
    });
    assert.equal(directClaude.statusCode, 200);
    assert.equal(directClaude.headers["x-magpie-quota-proxy"], "1");
    assert.equal(JSON.parse(directClaude.body).five_hour.utilization, 40);

    const directGrok = await localHttpRequest({
      port: proxyInstance.port,
      reqPath: "/direct/grok/v1/billing?format=credits",
      headers: { Host: `127.0.0.1:${proxyInstance.port}` },
    });
    assert.equal(directGrok.statusCode, 200);
    assert.equal(JSON.parse(directGrok.body).config.creditUsagePercent, 35);

    const statusRes = await localHttpRequest({
      port: proxyInstance.port,
      reqPath: "/api/status",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        "X-UI-Token": proxyInstance.uiToken,
      },
    });
    assert.equal(statusRes.statusCode, 200);
    const status = JSON.parse(statusRes.body);
    assert.equal(status.providers.claude.selectedAccounts, 2);
    assert.equal(status.providers.claude.disabledAccounts, 1);
    assert.equal(status.providers.codex.selectedAccounts, 0);
    assert.ok(status.ca.sha256.includes(":"));
  });

  it("chains CONNECT tunnels through a configured upstreamProxy", async () => {
    const upstreamProxyConnects = [];
    const upstreamProxySockets = new Set();
    // Local mock upstream HTTP proxy that tunnels CONNECT example.com:443 -> mockExamplePort
    const mockUpstreamProxy = http.createServer((req, res) => {
      res.writeHead(405);
      res.end();
    });
    mockUpstreamProxy.on("connect", (req, clientSock, head) => {
      upstreamProxySockets.add(clientSock);
      clientSock.on("close", () => upstreamProxySockets.delete(clientSock));
      upstreamProxyConnects.push(req.url);
      const targetSock = net.connect(mockExamplePort, "127.0.0.1", () => {
        clientSock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head && head.length > 0) targetSock.write(head);
        clientSock.pipe(targetSock);
        targetSock.pipe(clientSock);
      });
      upstreamProxySockets.add(targetSock);
      targetSock.on("close", () => upstreamProxySockets.delete(targetSock));
      targetSock.on("error", () => clientSock.destroy());
      clientSock.on("error", () => targetSock.destroy());
    });
    const upProxyPort = await listenServer(mockUpstreamProxy);

    const chainedDir = path.join(tmpDir, "chained");
    const chained = await startServer({
      configDir: chainedDir,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${mockMagpiePort}`,
        upstreamProxy: `http://127.0.0.1:${upProxyPort}`,
      },
    });

    try {
      const res = await httpsViaProxy({
        proxyPort: chained.port,
        host: "example.com",
        method: "GET",
        reqPath: "/via-upstream",
        caCert: exampleCert.cert,
      });
      assert.equal(res.statusCode, 200);
      assert.equal(JSON.parse(res.body).upstream, "real-example");
      assert.deepEqual(upstreamProxyConnects, ["example.com:443"]);
    } finally {
      await chained.close();
      await closeServer(mockUpstreamProxy, upstreamProxySockets);
    }
  });

  it("exports only default { id, server } in index.mjs and serves valid Control UI HTML", async () => {
    const mod = await import("../index.mjs");
    assert.deepEqual(Object.keys(mod), ["default"]);
    assert.equal(pluginDefault.id, "magpie-quota-proxy");
    assert.equal(typeof pluginDefault.server, "function");

    const uiRes = await localHttpRequest({
      port: proxyInstance.port,
      reqPath: "/",
      headers: { Host: `127.0.0.1:${proxyInstance.port}` },
    });
    assert.equal(uiRes.statusCode, 200);
    assert.ok(uiRes.headers["content-security-policy"]?.includes("default-src 'self'"));
    assert.ok(uiRes.body.includes("Quota Proxy"));
    assert.ok(uiRes.body.includes(proxyInstance.uiToken));
  });

  it("supports live port rebinding via POST /api/port and syncs plugins.json", async () => {
    const rebindDir = path.join(tmpDir, "rebind");
    fs.mkdirSync(rebindDir, { recursive: true });
    const pluginsPath = path.join(rebindDir, "plugins.json");
    fs.writeFileSync(
      pluginsPath,
      JSON.stringify({
        plugins: [{ spec: "github:uiuing/magpie-quota-proxy", options: { port: 3479 } }],
      }),
    );

    const inst = await startServer({
      configDir: rebindDir,
      portOverride: 0,
      hostOptions: { magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
    });
    try {
      const oldPort = inst.port;
      // Reserve an ephemeral free port, close it, then switch to it.
      const probe = net.createServer();
      const freePort = await listenServer(probe);
      await closeServer(probe);

      const res = await localHttpRequest({
        port: oldPort,
        method: "POST",
        reqPath: "/api/port",
        headers: {
          Host: `127.0.0.1:${oldPort}`,
          "Content-Type": "application/json",
          "X-UI-Token": inst.uiToken,
        },
        body: JSON.stringify({ port: freePort }),
      });
      assert.equal(res.statusCode, 200);
      const data = JSON.parse(res.body);
      assert.equal(data.ok, true);
      assert.equal(data.changed, true);
      assert.equal(data.port, freePort);
      assert.equal(data.magpiePluginsUpdated, true);
      assert.equal(inst.port, freePort);

      const healthNew = await localHttpRequest({
        port: freePort,
        reqPath: "/health",
        headers: { Host: `127.0.0.1:${freePort}` },
      });
      assert.equal(healthNew.statusCode, 200);
      assert.equal(JSON.parse(healthNew.body).port, freePort);
    } finally {
      await inst.close();
    }
  });

  it("handles plain HTTP proxy forwarding, loopback 403, and DNS-rebinding 403", async () => {
    const plainHits = [];
    const mockPlainUpstream = http.createServer((req, res) => {
      plainHits.push({ method: req.method, url: req.url, host: req.headers.host });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ plain: true, url: req.url }));
    });
    const plainPort = await listenServer(mockPlainUpstream);

    const plainDir = path.join(tmpDir, "plain-http");
    const plainInst = await startServer({
      configDir: plainDir,
      portOverride: 0,
      hostOptions: { magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
      upstreamResolver: (host) => {
        if (host === "example.com") return { host: "127.0.0.1", port: plainPort };
        throw new Error(`Unexpected host: ${host}`);
      },
    });

    // Separate instance without upstreamResolver using custom dnsLookup simulating 127.0.0.1.nip.io
    const dnsDir = path.join(tmpDir, "dns-rebind");
    const dnsInst = await startServer({
      configDir: dnsDir,
      portOverride: 0,
      hostOptions: { magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
      dnsLookup: (hostname, opts, cb) => {
        if (opts && opts.all) {
          cb(null, [{ address: "127.0.0.1", family: 4 }]);
        } else {
          cb(null, "127.0.0.1", 4);
        }
      },
    });

    try {
      // 1. Plain HTTP absolute-URI forward works
      const fwd = await localHttpRequest({
        port: plainInst.port,
        method: "GET",
        reqPath: "http://example.com/plain-check?a=1",
        headers: { Host: "example.com" },
      });
      assert.equal(fwd.statusCode, 200);
      assert.deepEqual(JSON.parse(fwd.body), { plain: true, url: "/plain-check?a=1" });
      assert.equal(plainHits.length, 1);

      // 2. Plain HTTP loopback variants blocked with 403
      for (const badUrl of [
        "http://127.0.0.1/secret",
        "http://0177.0.0.1/secret",
        "http://127.1/secret",
        "http://[0::1]/secret",
        "http://[0:0:0:0:0:ffff:127.0.0.1]/secret",
      ]) {
        const blocked = await localHttpRequest({
          port: plainInst.port,
          method: "GET",
          reqPath: badUrl,
          headers: { Host: "example.com" },
        });
        assert.equal(blocked.statusCode, 403, `expected 403 for ${badUrl}`);
      }

      // 3. Non-canonical IP CONNECT variants blocked with 403
      for (const badAuth of [
        `127.1:${plainInst.port}`,
        `0177.0.0.1:${plainInst.port}`,
        `0x7f.0.0.1:${plainInst.port}`,
        `017700000001:${plainInst.port}`,
        `[0::1]:${plainInst.port}`,
        `[::0:1]:${plainInst.port}`,
        `[::0001]:${plainInst.port}`,
        `[0:0:0:0:0:ffff:127.0.0.1]:${plainInst.port}`,
        `[0:0:0:0:0:ffff:7f00:1]:${plainInst.port}`,
      ]) {
        const conn = await openProxyConnect(plainInst.port, badAuth);
        conn.socket.destroy();
        assert.equal(conn.statusCode, 403, `expected 403 for CONNECT ${badAuth}`);
      }

      // 4. DNS-rebinding hostname resolving to 127.0.0.1 blocked at CONNECT & plain HTTP
      const rebindConnect = await openProxyConnect(dnsInst.port, "127.0.0.1.nip.io:443");
      rebindConnect.socket.destroy();
      assert.equal(rebindConnect.statusCode, 403);

      const rebindHttp = await localHttpRequest({
        port: dnsInst.port,
        method: "GET",
        reqPath: "http://127.0.0.1.nip.io/admin",
        headers: { Host: "127.0.0.1.nip.io" },
      });
      assert.equal(rebindHttp.statusCode, 403);
    } finally {
      await plainInst.close();
      await dnsInst.close();
      await closeServer(mockPlainUpstream);
    }
  });

  it("rejects cross-site Origin (403), invalidates cache on config change, handles fallbackUpstreamOnEmpty=false (502), Magpie offline fallback, and preserves headers when Claude pool is empty", async () => {
    // 1. Cross-site Origin rejected with 403 on both GET and OPTIONS
    const badOriginGet = await localHttpRequest({
      port: proxyInstance.port,
      method: "GET",
      reqPath: "/api/status",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        Origin: "https://evil.example",
        "X-UI-Token": proxyInstance.uiToken,
      },
    });
    assert.equal(badOriginGet.statusCode, 403);

    const badOriginOpts = await localHttpRequest({
      port: proxyInstance.port,
      method: "OPTIONS",
      reqPath: "/api/config",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        Origin: "https://evil.example",
      },
    });
    assert.equal(badOriginOpts.statusCode, 403);

    // 2. fallbackUpstreamOnEmpty: false returns 502 on empty Codex pool
    proxyInstance.configStore.update({ fallbackUpstreamOnEmpty: false });
    try {
      const strict502 = await httpsViaProxy({
        proxyPort: proxyInstance.port,
        host: "chatgpt.com",
        method: "GET",
        reqPath: "/backend-api/wham/usage",
        caCert: proxyCaPem,
      });
      assert.equal(strict502.statusCode, 502);
      assert.equal(strict502.headers["x-magpie-quota-proxy"], "1");
    } finally {
      proxyInstance.configStore.update({ fallbackUpstreamOnEmpty: true });
    }

    // 3. When Claude pool is empty (all Claude accounts excluded), do NOT strip anthropic-ratelimit-unified-*
    proxyInstance.configStore.update({
      excludedAccounts: ["claude:c1@example.com:", "claude:c2@example.com:"],
    });
    try {
      const reqBody = JSON.stringify({ model: "claude-sonnet", messages: [] });
      const emptyPoolChat = await httpsViaProxy({
        proxyPort: proxyInstance.port,
        host: "api.anthropic.com",
        method: "POST",
        reqPath: "/v1/messages",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(reqBody),
        },
        body: reqBody,
        caCert: proxyCaPem,
      });
      assert.equal(emptyPoolChat.statusCode, 200);
      assert.equal(emptyPoolChat.headers["anthropic-ratelimit-unified-5h-utilization"], "0.91");
      assert.equal(emptyPoolChat.headers["anthropic-ratelimit-unified-7d-utilization"], "0.88");
    } finally {
      proxyInstance.configStore.update({ excludedAccounts: [] });
    }

    // 4. POST /api/config modifying magpieUrl / refreshMode invalidates cache immediately
    const secondMagpieCalls = [];
    const secondMagpie = http.createServer((req, res) => {
      secondMagpieCalls.push(req.url);
      if (req.url?.startsWith("/v1/magpie/quotas")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            data: [
              {
                provider: "claude",
                user: "new@example.com",
                windows: [{ name: "5 hours", used: 77 }],
              },
            ],
          }),
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ data: [{ provider: "claude", user: "new@example.com", on: true }] }));
    });
    const secondMagpiePort = await listenServer(secondMagpie);

    const invDir = path.join(tmpDir, "invalidate");
    const invInst = await startServer({
      configDir: invDir,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${mockMagpiePort}`,
        refreshMode: "kept",
        enabledProviders: { claude: true },
      },
      fetcherOptions: { keptTtlMs: 60_000, liveTtlMs: 60_000 },
      upstreamResolver: (host) => {
        if (host === "api.anthropic.com") return { host: "127.0.0.1", port: mockAnthropicPort };
        throw new Error(`Unexpected host: ${host}`);
      },
      upstreamTlsOptions: { rejectUnauthorized: false },
    });
    const invCaPem = await invInst.caManager.getCaCertPem();

    try {
      // Prime cache from mockMagpiePort (40% utilization)
      const first = await localHttpRequest({
        port: invInst.port,
        reqPath: "/direct/claude/api/oauth/usage",
        headers: { Host: `127.0.0.1:${invInst.port}` },
      });
      assert.equal(JSON.parse(first.body).five_hour.utilization, 40);

      // Update magpieUrl via POST /api/config -> cache must invalidate immediately (not wait 60s TTL)
      const updUrl = await localHttpRequest({
        port: invInst.port,
        method: "POST",
        reqPath: "/api/config",
        headers: {
          Host: `127.0.0.1:${invInst.port}`,
          "Content-Type": "application/json",
          "X-UI-Token": invInst.uiToken,
        },
        body: JSON.stringify({ magpieUrl: `http://127.0.0.1:${secondMagpiePort}` }),
      });
      assert.equal(updUrl.statusCode, 200);
      assert.equal(JSON.parse(updUrl.body).status, undefined);

      const second = await localHttpRequest({
        port: invInst.port,
        reqPath: "/direct/claude/api/oauth/usage",
        headers: { Host: `127.0.0.1:${invInst.port}` },
      });
      assert.equal(JSON.parse(second.body).five_hour.utilization, 77);
      assert.ok(secondMagpieCalls.some((u) => u.includes("kept=1")));

      // Update refreshMode to live via POST /api/config -> invalidates cache and hits live endpoint
      const updMode = await localHttpRequest({
        port: invInst.port,
        method: "POST",
        reqPath: "/api/config",
        headers: {
          Host: `127.0.0.1:${invInst.port}`,
          "Content-Type": "application/json",
          "X-UI-Token": invInst.uiToken,
        },
        body: JSON.stringify({ refreshMode: "live" }),
      });
      assert.equal(updMode.statusCode, 200);

      const third = await localHttpRequest({
        port: invInst.port,
        reqPath: "/direct/claude/api/oauth/usage",
        headers: { Host: `127.0.0.1:${invInst.port}` },
      });
      assert.equal(third.statusCode, 200);
      assert.ok(secondMagpieCalls.includes("/v1/magpie/quotas"));

      // 5. Magpie offline degrades transparently to real upstream
      const deadProbe = net.createServer();
      const deadPort = await listenServer(deadProbe);
      await closeServer(deadProbe);

      const updOffline = await localHttpRequest({
        port: invInst.port,
        method: "POST",
        reqPath: "/api/config",
        headers: {
          Host: `127.0.0.1:${invInst.port}`,
          "Content-Type": "application/json",
          "X-UI-Token": invInst.uiToken,
        },
        body: JSON.stringify({ magpieUrl: `http://127.0.0.1:${deadPort}`, refreshMode: "kept" }),
      });
      assert.equal(updOffline.statusCode, 200);

      const offlineFallback = await httpsViaProxy({
        proxyPort: invInst.port,
        host: "api.anthropic.com",
        method: "GET",
        reqPath: "/api/oauth/usage",
        caCert: invCaPem,
      });
      assert.equal(offlineFallback.statusCode, 200);
      assert.equal(JSON.parse(offlineFallback.body).upstream, "real-anthropic");
      assert.equal(invInst.proxy.getActivity()[0].action, "fallback");
    } finally {
      await invInst.close();
      await closeServer(secondMagpie);
    }
  });

  it("defaults all 5 provider rules to false, serves all-DIRECT /proxy.pac, and passes allowlisted hosts through without signing leaf certs", async () => {
    const defDir = path.join(tmpDir, "default-all-off");
    const inst = await startServer({
      configDir: defDir,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${mockMagpiePort}`,
      },
      upstreamResolver: (host) => {
        if (host === "api.anthropic.com") return { host: "127.0.0.1", port: mockAnthropicPort };
        if (host === "chatgpt.com") return { host: "127.0.0.1", port: mockChatgptPort };
        if (
          host === "cloudcode-pa.googleapis.com" ||
          host === "daily-cloudcode-pa.googleapis.com" ||
          host === "daily-cloudcode-pa.sandbox.googleapis.com"
        ) {
          return { host: "127.0.0.1", port: mockGooglePort };
        }
        throw new Error(`Unexpected host: ${host}`);
      },
      upstreamTlsOptions: { rejectUnauthorized: false },
    });

    let getLeafCalls = 0;
    const origGetLeafCert = inst.caManager.getLeafCert;
    inst.caManager.getLeafCert = async (...args) => {
      getLeafCalls += 1;
      return origGetLeafCert(...args);
    };

    try {
      // 1. /api/status reports all 5 rules disabled by default
      const statusRes = await localHttpRequest({
        port: inst.port,
        reqPath: "/api/status",
        headers: {
          Host: `127.0.0.1:${inst.port}`,
          "X-UI-Token": inst.uiToken,
        },
      });
      assert.equal(statusRes.statusCode, 200);
      const status = JSON.parse(statusRes.body);
      assert.deepEqual(status.config.enabledProviders, {
        claude: false,
        codex: false,
        gemini: false,
        antigravity: false,
        grok: false,
      });
      for (const p of ["claude", "codex", "gemini", "antigravity", "grok"]) {
        assert.equal(status.providers[p].enabled, false, `expected default ${p}.enabled === false`);
      }

      // 2. Default /proxy.pac routes nothing to local proxy (all DIRECT)
      const pacRes = await localHttpRequest({
        port: inst.port,
        reqPath: "/proxy.pac",
        headers: { Host: `127.0.0.1:${inst.port}` },
      });
      assert.equal(pacRes.statusCode, 200);
      assert.equal(pacRes.body.includes("PROXY 127.0.0.1"), false);
      assert.equal(pacRes.body.includes("api.anthropic.com"), false);
      assert.equal(pacRes.body.includes("chatgpt.com"), false);
      assert.equal(pacRes.body.includes("cloudcode-pa.googleapis.com"), false);
      assert.equal(pacRes.body.includes("daily-cloudcode-pa.googleapis.com"), false);
      assert.equal(pacRes.body.includes("cli-chat-proxy.grok.com"), false);
      assert.ok(pacRes.body.includes('return "DIRECT"'));

      // 3. Requests to allowlisted domains use pure TCP passthrough (verified against real upstream certs) and NEVER sign leaf certs
      const claudeRes = await httpsViaProxy({
        proxyPort: inst.port,
        host: "api.anthropic.com",
        method: "GET",
        reqPath: "/api/oauth/usage",
        caCert: anthropicCert.cert,
      });
      assert.equal(claudeRes.statusCode, 200);
      assert.equal(JSON.parse(claudeRes.body).upstream, "real-anthropic");

      const codexRes = await httpsViaProxy({
        proxyPort: inst.port,
        host: "chatgpt.com",
        method: "GET",
        reqPath: "/backend-api/wham/usage",
        caCert: chatgptCert.cert,
      });
      assert.equal(codexRes.statusCode, 200);
      assert.equal(JSON.parse(codexRes.body).upstream, "real-chatgpt");

      const gemBody = JSON.stringify({ project: "default-off" });
      const gemRes = await httpsViaProxy({
        proxyPort: inst.port,
        host: "cloudcode-pa.googleapis.com",
        method: "POST",
        reqPath: "/v1internal:retrieveUserQuota",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(gemBody),
        },
        body: gemBody,
        caCert: googleCert.cert,
      });
      assert.equal(gemRes.statusCode, 200);
      assert.equal(JSON.parse(gemRes.body).upstream, "real-google");

      const agyRes = await httpsViaProxy({
        proxyPort: inst.port,
        host: "daily-cloudcode-pa.googleapis.com",
        method: "POST",
        reqPath: "/v1internal:retrieveUserQuotaSummary",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(gemBody),
        },
        body: gemBody,
        caCert: googleCert.cert,
      });
      assert.equal(agyRes.statusCode, 200);
      assert.equal(JSON.parse(agyRes.body).upstream, "real-google");

      assert.equal(getLeafCalls, 0);
      assert.deepEqual(inst.caManager.getLeafCacheHosts(), []);
    } finally {
      await inst.close();
    }
  });

  it("never calls getLeafCert or caches leaf cert for an allowlisted host disabled from startup", async () => {
    const disabledDir = path.join(tmpDir, "disabled-from-start");
    const inst = await startServer({
      configDir: disabledDir,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${mockMagpiePort}`,
        enabledProviders: { claude: false, codex: true, grok: true },
      },
      upstreamResolver: (host) => {
        if (host === "api.anthropic.com") return { host: "127.0.0.1", port: mockAnthropicPort };
        throw new Error(`Unexpected host: ${host}`);
      },
      upstreamTlsOptions: { rejectUnauthorized: false },
    });

    let getLeafCalls = 0;
    const origGetLeafCert = inst.caManager.getLeafCert;
    inst.caManager.getLeafCert = async (...args) => {
      getLeafCalls += 1;
      return origGetLeafCert(...args);
    };

    try {
      const res = await httpsViaProxy({
        proxyPort: inst.port,
        host: "api.anthropic.com",
        method: "GET",
        reqPath: "/api/oauth/usage",
        caCert: anthropicCert.cert,
      });
      assert.equal(res.statusCode, 200);
      assert.equal(JSON.parse(res.body).upstream, "real-anthropic");
      assert.equal(getLeafCalls, 0);
      assert.equal(inst.caManager.getLeafCacheHosts().includes("api.anthropic.com"), false);
    } finally {
      await inst.close();
    }
  });

  it("does not block non-/usage POST /v1/messages when Magpie is slow/hanging in live mode", async () => {
    let slowMode = true;
    const magpieReqs = [];
    const timers = new Set();

    const slowMagpie = http.createServer((req, res) => {
      magpieReqs.push(req.url);
      if (slowMode) {
        const t = setTimeout(() => {
          timers.delete(t);
          if (!res.writableEnded) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ data: magpieQuotas }));
          }
        }, 5000);
        timers.add(t);
        req.on("close", () => {
          clearTimeout(t);
          timers.delete(t);
        });
        return;
      }
      if (req.url?.startsWith("/v1/magpie/quotas")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: magpieQuotas }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ data: magpieAccounts }));
    });
    const slowMagpiePort = await listenServer(slowMagpie);

    const h2Dir = path.join(tmpDir, "h2-non-blocking");
    const inst = await startServer({
      configDir: h2Dir,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${slowMagpiePort}`,
        refreshMode: "live",
        enabledProviders: { claude: true },
      },
      upstreamResolver: (host) => {
        if (host === "api.anthropic.com") return { host: "127.0.0.1", port: mockAnthropicPort };
        throw new Error(`Unexpected host: ${host}`);
      },
      upstreamTlsOptions: { rejectUnauthorized: false },
    });
    const caPem = await inst.caManager.getCaCertPem();

    try {
      const reqBody = JSON.stringify({ model: "claude-sonnet", messages: [{ role: "user", content: "fast" }] });

      // 1. Cold start with hanging Magpie in live mode: must finish quickly (<= ~250ms probe) and NEVER trigger live refresh
      const t0 = Date.now();
      const coldRes = await httpsViaProxy({
        proxyPort: inst.port,
        host: "api.anthropic.com",
        method: "POST",
        reqPath: "/v1/messages",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(reqBody),
        },
        body: reqBody,
        caCert: caPem,
      });
      const coldElapsed = Date.now() - t0;
      assert.equal(coldRes.statusCode, 200);
      assert.ok(coldRes.body.includes('data: {"chunk":1}'));
      assert.ok(coldElapsed < 1500, `expected non-blocking chat passthrough, took ${coldElapsed}ms`);
      assert.equal(
        magpieReqs.includes("/v1/magpie/quotas"),
        false,
        "non-/usage path must NEVER trigger live /v1/magpie/quotas refresh",
      );
      // Probe timed out -> gracefully leaves ratelimit headers untouched
      assert.equal(coldRes.headers["anthropic-ratelimit-unified-5h-utilization"], "0.91");

      // 2. Warm cache, then hang Magpie again -> synchronous cache hit (0 Magpie requests) and strips headers
      slowMode = false;
      const warmUsage = await httpsViaProxy({
        proxyPort: inst.port,
        host: "api.anthropic.com",
        method: "GET",
        reqPath: "/api/oauth/usage",
        caCert: caPem,
      });
      assert.equal(warmUsage.statusCode, 200);

      slowMode = true;
      const reqCountBefore = magpieReqs.length;
      const t1 = Date.now();
      const warmChat = await httpsViaProxy({
        proxyPort: inst.port,
        host: "api.anthropic.com",
        method: "POST",
        reqPath: "/v1/messages",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(reqBody),
        },
        body: reqBody,
        caCert: caPem,
      });
      const warmElapsed = Date.now() - t1;
      assert.equal(warmChat.statusCode, 200);
      assert.ok(warmElapsed < 1000, `expected instant cached chat passthrough, took ${warmElapsed}ms`);
      assert.equal(magpieReqs.length, reqCountBefore, "warm cache must not query Magpie on /v1/messages");
      assert.equal(warmChat.headers["anthropic-ratelimit-unified-5h-utilization"], undefined);
    } finally {
      for (const t of timers) clearTimeout(t);
      await inst.close();
      await closeServer(slowMagpie);
    }
  });

  it("intercepts Gemini & Antigravity POST quota calls over real TLS, passes through non-quota & empty-pool POSTs, and respects independent toggles", async () => {
    const beforeHits = upstreamHits.length;

    // 1. Gemini CLI: POST cloudcode-pa.googleapis.com/v1internal:retrieveUserQuota -> intercepted
    const gemReqBody = JSON.stringify({ project: "proj-1" });
    const gemRes = await httpsViaProxy({
      proxyPort: proxyInstance.port,
      host: "cloudcode-pa.googleapis.com",
      method: "POST",
      reqPath: "/v1internal:retrieveUserQuota",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(gemReqBody),
        Authorization: "Bearer ya29.super-secret-google-token",
      },
      body: gemReqBody,
      caCert: proxyCaPem,
    });
    assert.equal(gemRes.statusCode, 200);
    assert.equal(gemRes.headers["x-magpie-quota-proxy"], "1");
    assert.equal(upstreamHits.length, beforeHits);
    const gemPayload = JSON.parse(gemRes.body);
    assert.equal(gemPayload.buckets.length, 2);
    assert.equal(gemPayload.buckets[0].modelId, "gemini-2.5-pro");
    assert.equal(gemPayload.buckets[0].remainingFraction, 0.6);
    assert.equal(gemPayload.buckets[0].tokenType, "REQUESTS");
    assert.equal(gemPayload.buckets[1].modelId, "gemini-2.5-flash");
    assert.equal(gemPayload.buckets[1].remainingFraction, 0.8);
    assert.equal(
      JSON.stringify(proxyInstance.proxy.getActivity()).includes("ya29.super-secret-google-token"),
      false,
    );

    // 2. Antigravity: POST daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary -> intercepted
    const agyReqBody = JSON.stringify({});
    const agyRes = await httpsViaProxy({
      proxyPort: proxyInstance.port,
      host: "daily-cloudcode-pa.googleapis.com",
      method: "POST",
      reqPath: "/v1internal:retrieveUserQuotaSummary",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(agyReqBody),
      },
      body: agyReqBody,
      caCert: proxyCaPem,
    });
    assert.equal(agyRes.statusCode, 200);
    assert.equal(agyRes.headers["x-magpie-quota-proxy"], "1");
    assert.equal(upstreamHits.length, beforeHits);
    const agyPayload = JSON.parse(agyRes.body);
    assert.equal(agyPayload.buckets.length, 2);
    assert.equal(agyPayload.buckets[0].bucketId, "gemini-5h");
    assert.equal(agyPayload.buckets[0].remainingFraction, 0.7);
    assert.equal(agyPayload.buckets[1].bucketId, "3p-5h");
    assert.equal(agyPayload.buckets[1].remainingFraction, 0.7);

    // 3. Non-quota Code Assist requests pass through transparently (JSON + SSE)
    const genBody = JSON.stringify({ model: "gemini-2.5-pro", contents: [{ text: "hello" }] });
    const genRes = await httpsViaProxy({
      proxyPort: proxyInstance.port,
      host: "cloudcode-pa.googleapis.com",
      method: "POST",
      reqPath: "/v1internal:generateContent",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(genBody),
      },
      body: genBody,
      caCert: proxyCaPem,
    });
    assert.equal(genRes.statusCode, 200);
    assert.equal(genRes.headers["x-magpie-quota-proxy"], undefined);
    const genData = JSON.parse(genRes.body);
    assert.equal(genData.upstream, "real-google");
    assert.equal(genData.echo, genBody);

    const sseRes = await httpsViaProxy({
      proxyPort: proxyInstance.port,
      host: "daily-cloudcode-pa.googleapis.com",
      method: "POST",
      reqPath: "/v1internal:streamGenerateContent?alt=sse",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(genBody),
      },
      body: genBody,
      caCert: proxyCaPem,
    });
    assert.equal(sseRes.statusCode, 200);
    assert.equal(sseRes.headers["content-type"], "text/event-stream");
    assert.ok(sseRes.body.includes('data: {"candidates":[{"content":"hello"}]}'));
    assert.ok(sseRes.body.includes("gemini-2.5-pro"));

    // 4. Independent toggles: disable Gemini only -> Gemini passes through, Antigravity still intercepts
    proxyInstance.configStore.update({ enabledProviders: { gemini: false, antigravity: true } });
    try {
      const gemPass = await httpsViaProxy({
        proxyPort: proxyInstance.port,
        host: "cloudcode-pa.googleapis.com",
        method: "POST",
        reqPath: "/v1internal:retrieveUserQuota",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(gemReqBody),
        },
        body: gemReqBody,
        caCert: proxyCaPem,
      });
      assert.equal(gemPass.statusCode, 200);
      assert.equal(gemPass.headers["x-magpie-quota-proxy"], undefined);
      assert.equal(JSON.parse(gemPass.body).upstream, "real-google");
      assert.equal(JSON.parse(gemPass.body).echo, gemReqBody);

      const agyStillIntercepted = await httpsViaProxy({
        proxyPort: proxyInstance.port,
        host: "daily-cloudcode-pa.googleapis.com",
        method: "POST",
        reqPath: "/v1internal:retrieveUserQuotaSummary",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(agyReqBody),
        },
        body: agyReqBody,
        caCert: proxyCaPem,
      });
      assert.equal(agyStillIntercepted.statusCode, 200);
      assert.equal(agyStillIntercepted.headers["x-magpie-quota-proxy"], "1");

      // 5. Disable BOTH Gemini & Antigravity -> pure TCP tunnel (verify with real googleCert, NOT proxyCaPem)
      proxyInstance.configStore.update({ enabledProviders: { gemini: false, antigravity: false } });
      const pacBothOff = await localHttpRequest({
        port: proxyInstance.port,
        reqPath: "/proxy.pac",
        headers: { Host: `127.0.0.1:${proxyInstance.port}` },
      });
      assert.equal(pacBothOff.body.includes("cloudcode-pa.googleapis.com"), false);
      assert.equal(pacBothOff.body.includes("daily-cloudcode-pa.googleapis.com"), false);

      const pureTcp = await httpsViaProxy({
        proxyPort: proxyInstance.port,
        host: "cloudcode-pa.googleapis.com",
        method: "POST",
        reqPath: "/v1internal:retrieveUserQuota",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(gemReqBody),
        },
        body: gemReqBody,
        caCert: googleCert.cert,
      });
      assert.equal(pureTcp.statusCode, 200);
      assert.equal(JSON.parse(pureTcp.body).upstream, "real-google");
    } finally {
      proxyInstance.configStore.update({ enabledProviders: { gemini: true, antigravity: true } });
    }

    // 6. Empty Gemini pool -> POST quota passes through with body intact and records passthrough-empty
    proxyInstance.configStore.update({
      excludedAccounts: ["gemini:gem1@example.com:", "gemini:gem2@example.com:"],
    });
    try {
      const emptyGem = await httpsViaProxy({
        proxyPort: proxyInstance.port,
        host: "cloudcode-pa.googleapis.com",
        method: "POST",
        reqPath: "/v1internal:retrieveUserQuota",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(gemReqBody),
        },
        body: gemReqBody,
        caCert: proxyCaPem,
      });
      assert.equal(emptyGem.statusCode, 200);
      assert.equal(JSON.parse(emptyGem.body).upstream, "real-google");
      assert.equal(JSON.parse(emptyGem.body).echo, gemReqBody);
      assert.equal(proxyInstance.proxy.getActivity()[0].action, "passthrough-empty");
      assert.equal(proxyInstance.proxy.getActivity()[0].provider, "gemini");
    } finally {
      proxyInstance.configStore.update({ excludedAccounts: [] });
    }

    // 7. CA-free direct endpoints for Gemini & Antigravity (both POST and GET)
    const directGemPost = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/direct/gemini/v1internal:retrieveUserQuota",
      headers: { Host: `127.0.0.1:${proxyInstance.port}`, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(directGemPost.statusCode, 200);
    assert.equal(JSON.parse(directGemPost.body).buckets[0].modelId, "gemini-2.5-pro");

    const directAgyGet = await localHttpRequest({
      port: proxyInstance.port,
      method: "GET",
      reqPath: "/direct/antigravity/v1internal:retrieveUserQuotaSummary",
      headers: { Host: `127.0.0.1:${proxyInstance.port}` },
    });
    assert.equal(directAgyGet.statusCode, 200);
    assert.equal(JSON.parse(directAgyGet.body).buckets[0].bucketId, "gemini-5h");
  });

  it("chains HTTPS CONNECT and plain HTTP through upstream SOCKS5/SOCKS5H proxies (no-auth & RFC 1929 auth) and redacts credentials", async () => {
    const plainHits = [];
    const mockPlain = http.createServer((req, res) => {
      plainHits.push({ url: req.url, host: req.headers.host });
      res.writeHead(200, { "Content-Type": "application/json", Connection: "close" });
      res.end(JSON.stringify({ via: "socks5-plain", url: req.url }));
    });
    const plainPort = await listenServer(mockPlain);

    const routeTarget = (host, port) => {
      if ((host === "example.com" || host === "93.184.216.34") && port === 443) {
        return { host: "127.0.0.1", port: mockExamplePort };
      }
      if ((host === "example.com" || host === "93.184.216.34") && port === 80) {
        return { host: "127.0.0.1", port: plainPort };
      }
      if (host === "api.anthropic.com" && port === 443) {
        return { host: "127.0.0.1", port: mockAnthropicPort };
      }
      if (host === "cloudcode-pa.googleapis.com" && port === 443) {
        return { host: "127.0.0.1", port: mockGooglePort };
      }
      throw new Error(`Unexpected SOCKS5 target: ${host}:${port}`);
    };

    const socksNoAuth = createMockSocks5Server({ auth: null, routeTarget });
    const socksNoAuthPort = await listenServer(socksNoAuth.server);

    const socksWithAuth = createMockSocks5Server({
      auth: { user: "alice", pass: "s3cr3t!pw" },
      routeTarget,
    });
    const socksWithAuthPort = await listenServer(socksWithAuth.server);

    const socksDir = path.join(tmpDir, "socks5-chain");
    const inst = await startServer({
      configDir: socksDir,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${mockMagpiePort}`,
        upstreamProxy: `socks5h://127.0.0.1:${socksNoAuthPort}`,
        enabledProviders: {
          claude: true,
          codex: true,
          gemini: true,
          antigravity: true,
          grok: true,
        },
      },
      dnsLookup: (hostname, opts, cb) => {
        if (hostname === "example.com") {
          if (opts && opts.all) cb(null, [{ address: "93.184.216.34", family: 4 }]);
          else cb(null, "93.184.216.34", 4);
          return;
        }
        if (opts && opts.all) cb(null, [{ address: "127.0.0.1", family: 4 }]);
        else cb(null, "127.0.0.1", 4);
      },
      upstreamTlsOptions: { rejectUnauthorized: false },
    });
    const instCaPem = await inst.caManager.getCaCertPem();

    try {
      // 1. No-auth socks5h:// chaining HTTPS CONNECT (uses ATYP=0x03 remote domain)
      const resNoAuth = await httpsViaProxy({
        proxyPort: inst.port,
        host: "example.com",
        method: "GET",
        reqPath: "/via-socks5h-noauth",
        caCert: exampleCert.cert,
      });
      assert.equal(resNoAuth.statusCode, 200);
      assert.equal(JSON.parse(resNoAuth.body).upstream, "real-example");
      assert.equal(socksNoAuth.requests.length, 1);
      assert.equal(socksNoAuth.requests[0].atyp, 0x03);
      assert.equal(socksNoAuth.requests[0].host, "example.com");
      assert.equal(socksNoAuth.requests[0].port, 443);

      // 1a. No-auth socks5:// also sends ATYP=0x03 DOMAINNAME (avoids GFW DNS poisoning & Clash rule breakage)
      inst.configStore.update({ upstreamProxy: `socks5://127.0.0.1:${socksNoAuthPort}` });
      const resSocks5Domain = await httpsViaProxy({
        proxyPort: inst.port,
        host: "example.com",
        method: "GET",
        reqPath: "/via-socks5-domain",
        caCert: exampleCert.cert,
      });
      assert.equal(resSocks5Domain.statusCode, 200);
      assert.equal(socksNoAuth.requests.length, 2);
      assert.equal(socksNoAuth.requests[1].atyp, 0x03);
      assert.equal(socksNoAuth.requests[1].host, "example.com");
      assert.equal(socksNoAuth.requests[1].port, 443);

      // Restore socks5h:// for remote-domain MITM passthrough checks
      inst.configStore.update({ upstreamProxy: `socks5h://127.0.0.1:${socksNoAuthPort}` });

      // 1b. MITM-decrypted non-quota HTTPS passthrough (Anthropic & Google SSE) chained via SOCKS5H
      const chatBody = JSON.stringify({ model: "claude-sonnet", messages: [{ role: "user", content: "socks5" }] });
      const mitmChatViaSocks = await httpsViaProxy({
        proxyPort: inst.port,
        host: "api.anthropic.com",
        method: "POST",
        reqPath: "/v1/messages",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(chatBody),
        },
        body: chatBody,
        caCert: instCaPem,
      });
      assert.equal(mitmChatViaSocks.statusCode, 200);
      assert.equal(mitmChatViaSocks.headers["content-type"], "text/event-stream");
      assert.equal(mitmChatViaSocks.headers["anthropic-ratelimit-unified-5h-utilization"], undefined);
      assert.ok(mitmChatViaSocks.body.includes('data: {"chunk":1}'));

      const googleSseBody = JSON.stringify({ model: "gemini-2.5-pro", contents: [{ text: "via-socks5" }] });
      const mitmGoogleViaSocks = await httpsViaProxy({
        proxyPort: inst.port,
        host: "cloudcode-pa.googleapis.com",
        method: "POST",
        reqPath: "/v1internal:streamGenerateContent?alt=sse",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(googleSseBody),
        },
        body: googleSseBody,
        caCert: instCaPem,
      });
      assert.equal(mitmGoogleViaSocks.statusCode, 200);
      assert.equal(mitmGoogleViaSocks.headers["content-type"], "text/event-stream");
      assert.ok(mitmGoogleViaSocks.body.includes("via-socks5"));
      assert.equal(socksNoAuth.requests.length, 4);
      assert.equal(socksNoAuth.requests[2].host, "api.anthropic.com");
      assert.equal(socksNoAuth.requests[3].host, "cloudcode-pa.googleapis.com");

      // 2. Reject self-loop SOCKS5 and malformed percent-encoded HTTP credentials with 400
      const selfLoopSocks = await localHttpRequest({
        port: inst.port,
        method: "POST",
        reqPath: "/api/config",
        headers: {
          Host: `127.0.0.1:${inst.port}`,
          "Content-Type": "application/json",
          "X-UI-Token": inst.uiToken,
        },
        body: JSON.stringify({ upstreamProxy: `socks5h://127.0.0.1:${inst.port}` }),
      });
      assert.equal(selfLoopSocks.statusCode, 400);

      const badPercentHttp = await localHttpRequest({
        port: inst.port,
        method: "POST",
        reqPath: "/api/config",
        headers: {
          Host: `127.0.0.1:${inst.port}`,
          "Content-Type": "application/json",
          "X-UI-Token": inst.uiToken,
        },
        body: JSON.stringify({ upstreamProxy: "http://alice:%ZZ@127.0.0.1:7890" }),
      });
      assert.equal(badPercentHttp.statusCode, 400);

      // 3. Configure authenticated socks5h:// with percent-encoded password -> verify redaction in API responses
      const setAuthRes = await localHttpRequest({
        port: inst.port,
        method: "POST",
        reqPath: "/api/config",
        headers: {
          Host: `127.0.0.1:${inst.port}`,
          "Content-Type": "application/json",
          "X-UI-Token": inst.uiToken,
        },
        body: JSON.stringify({
          upstreamProxy: `socks5h://alice:s3cr3t%21pw@127.0.0.1:${socksWithAuthPort}`,
        }),
      });
      assert.equal(setAuthRes.statusCode, 200);
      const setAuthBody = JSON.parse(setAuthRes.body);
      assert.equal(setAuthBody.config.upstreamProxy, `socks5h://127.0.0.1:${socksWithAuthPort}`);
      assert.equal(setAuthBody.config.hasUpstreamAuth, true);
      assert.equal(setAuthBody.config.upstreamProxyHostPort, `127.0.0.1:${socksWithAuthPort}`);
      assert.equal(setAuthRes.body.includes("s3cr3t"), false);
      assert.equal(setAuthRes.body.includes("alice"), false);

      const statusRes = await localHttpRequest({
        port: inst.port,
        reqPath: "/api/status",
        headers: {
          Host: `127.0.0.1:${inst.port}`,
          "X-UI-Token": inst.uiToken,
        },
      });
      assert.equal(statusRes.statusCode, 200);
      assert.equal(statusRes.body.includes("s3cr3t"), false);
      assert.equal(statusRes.body.includes("alice"), false);

      // 4. Authenticated socks5h:// chaining HTTPS CONNECT
      const resAuthTls = await httpsViaProxy({
        proxyPort: inst.port,
        host: "example.com",
        method: "GET",
        reqPath: "/via-socks5-auth-tls",
        caCert: exampleCert.cert,
      });
      assert.equal(resAuthTls.statusCode, 200);
      assert.equal(JSON.parse(resAuthTls.body).upstream, "real-example");

      // 5. Authenticated socks5h:// chaining plain HTTP proxy request
      const resAuthPlain = await localHttpRequest({
        port: inst.port,
        method: "GET",
        reqPath: "http://example.com/via-socks5-plain",
        headers: { Host: "example.com" },
      });
      assert.equal(resAuthPlain.statusCode, 200);
      assert.deepEqual(JSON.parse(resAuthPlain.body), {
        via: "socks5-plain",
        url: "/via-socks5-plain",
      });
      assert.equal(plainHits.length, 1);

      assert.equal(socksWithAuth.requests.length, 2);
      assert.deepEqual(socksWithAuth.requests[0].auth, { user: "alice", pass: "s3cr3t!pw" });
      assert.equal(socksWithAuth.requests[0].atyp, 0x03);
      assert.deepEqual(socksWithAuth.requests[1].auth, { user: "alice", pass: "s3cr3t!pw" });
      assert.equal(socksWithAuth.requests[1].port, 80);

      // 5b. Updating unrelated config (noProxy & rule toggle) preserves stored upstream credentials
      const updOther = await localHttpRequest({
        port: inst.port,
        method: "POST",
        reqPath: "/api/config",
        headers: {
          Host: `127.0.0.1:${inst.port}`,
          "Content-Type": "application/json",
          "X-UI-Token": inst.uiToken,
        },
        body: JSON.stringify({ noProxy: "internal.local", enabledProviders: { grok: false } }),
      });
      assert.equal(updOther.statusCode, 200);
      assert.equal(JSON.parse(updOther.body).config.hasUpstreamAuth, true);

      const resAfterOtherUpd = await httpsViaProxy({
        proxyPort: inst.port,
        host: "example.com",
        method: "GET",
        reqPath: "/still-authed",
        caCert: exampleCert.cert,
      });
      assert.equal(resAfterOtherUpd.statusCode, 200);
      assert.equal(socksWithAuth.requests.length, 3);
      assert.deepEqual(socksWithAuth.requests[2].auth, { user: "alice", pass: "s3cr3t!pw" });

      // 5c. clearUpstreamAuth: true strips credentials while keeping socks5h://host:port (auth-required proxy now returns 502)
      const clearAuthRes = await localHttpRequest({
        port: inst.port,
        method: "POST",
        reqPath: "/api/config",
        headers: {
          Host: `127.0.0.1:${inst.port}`,
          "Content-Type": "application/json",
          "X-UI-Token": inst.uiToken,
        },
        body: JSON.stringify({ clearUpstreamAuth: true }),
      });
      assert.equal(clearAuthRes.statusCode, 200);
      const clearAuthBody = JSON.parse(clearAuthRes.body);
      assert.equal(clearAuthBody.config.hasUpstreamAuth, false);
      assert.equal(clearAuthBody.config.upstreamProxy, `socks5h://127.0.0.1:${socksWithAuthPort}`);

      const noAuthConn = await openProxyConnect(inst.port, "example.com:443");
      noAuthConn.socket.destroy();
      assert.equal(noAuthConn.statusCode, 502);

      // 6. Wrong SOCKS5 credentials fail cleanly with 502
      inst.configStore.update({
        upstreamProxy: `socks5h://alice:wrong-pw@127.0.0.1:${socksWithAuthPort}`,
      });
      const badAuthConn = await openProxyConnect(inst.port, "example.com:443");
      badAuthConn.socket.destroy();
      assert.equal(badAuthConn.statusCode, 502);
    } finally {
      await inst.close();
      await socksNoAuth.close();
      await socksWithAuth.close();
      await closeServer(mockPlain);
    }
  });

  it("handles POST /api/copy with auth, origin, size limit, and error checks", async () => {
    copiedTexts.length = 0;
    clipboardShouldFail = false;

    // 1. Missing X-UI-Token -> 403
    const noTok = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/api/copy",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ text: "hello" }),
    });
    assert.equal(noTok.statusCode, 403);

    // 2. Cross-site Origin -> 403
    const badOrigin = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/api/copy",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        Origin: "https://evil.example",
        "Content-Type": "application/json",
        "X-UI-Token": proxyInstance.uiToken,
      },
      body: JSON.stringify({ text: "hello" }),
    });
    assert.equal(badOrigin.statusCode, 403);

    // 3. Empty text -> 400
    const emptyRes = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/api/copy",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        "Content-Type": "application/json",
        "X-UI-Token": proxyInstance.uiToken,
      },
      body: JSON.stringify({ text: "" }),
    });
    assert.equal(emptyRes.statusCode, 400);

    // 4. Oversized text (> 16KB) -> 413
    const tooBig = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/api/copy",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        "Content-Type": "application/json",
        "X-UI-Token": proxyInstance.uiToken,
      },
      body: JSON.stringify({ text: "a".repeat(16 * 1024 + 1) }),
    });
    assert.equal(tooBig.statusCode, 413);

    // 5. Valid copy request -> 200 { ok: true }
    const okRes = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/api/copy",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        "Content-Type": "application/json",
        "X-UI-Token": proxyInstance.uiToken,
      },
      body: JSON.stringify({ text: "http://127.0.0.1:3479/proxy.pac" }),
    });
    assert.equal(okRes.statusCode, 200);
    assert.deepEqual(JSON.parse(okRes.body), { ok: true });
    assert.deepEqual(copiedTexts, ["http://127.0.0.1:3479/proxy.pac"]);

    // 6. Clipboard backend failure -> 500
    clipboardShouldFail = true;
    try {
      const failRes = await localHttpRequest({
        port: proxyInstance.port,
        method: "POST",
        reqPath: "/api/copy",
        headers: {
          Host: `127.0.0.1:${proxyInstance.port}`,
          "Content-Type": "application/json",
          "X-UI-Token": proxyInstance.uiToken,
        },
        body: JSON.stringify({ text: "retry" }),
      });
      assert.equal(failRes.statusCode, 500);
      assert.ok(JSON.parse(failRes.body).error.includes("mock clipboard failure"));
    } finally {
      clipboardShouldFail = false;
    }
  });

  it("rolls back candidate listener and preserves old port/state when port persistence fails", async () => {
    const failDir = path.join(tmpDir, "rebind-fail");
    fs.mkdirSync(failDir, { recursive: true });
    const inst = await startServer({
      configDir: failDir,
      portOverride: 0,
      hostOptions: { magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
    });

    try {
      const oldPort = inst.port;
      const probe = net.createServer();
      const targetPort = await listenServer(probe);
      await closeServer(probe);

      // Force quota-proxy.json rename to fail by creating a directory at that path
      const cfgPath = path.join(failDir, "quota-proxy.json");
      if (fs.existsSync(cfgPath)) fs.unlinkSync(cfgPath);
      fs.mkdirSync(cfgPath);

      const res = await localHttpRequest({
        port: oldPort,
        method: "POST",
        reqPath: "/api/port",
        headers: {
          Host: `127.0.0.1:${oldPort}`,
          "Content-Type": "application/json",
          "X-UI-Token": inst.uiToken,
        },
        body: JSON.stringify({ port: targetPort }),
      });
      assert.equal(res.statusCode, 500);
      assert.equal(inst.port, oldPort);

      // Candidate port MUST have been closed (can immediately rebind it)
      const checkFree = net.createServer();
      const rebound = await new Promise((resolve, reject) => {
        checkFree.once("error", reject);
        checkFree.listen(targetPort, "127.0.0.1", () => resolve(checkFree.address().port));
      });
      assert.equal(rebound, targetPort);
      await closeServer(checkFree);

      // Old port is still healthy
      const healthOld = await localHttpRequest({
        port: oldPort,
        reqPath: "/health",
        headers: { Host: `127.0.0.1:${oldPort}` },
      });
      assert.equal(healthOld.statusCode, 200);
      assert.equal(JSON.parse(healthOld.body).port, oldPort);
    } finally {
      const cfgPath = path.join(failDir, "quota-proxy.json");
      try {
        if (fs.existsSync(cfgPath) && fs.statSync(cfgPath).isDirectory()) fs.rmdirSync(cfgPath);
      } catch {}
      await inst.close();
    }
  });

  it("preserves CONNECT half-close reverse data after upstream FIN and drains active tunnels on close", async () => {
    const serverReceivedAfterFin = [];
    const halfCloseSrv = net.createServer({ allowHalfOpen: true }, (sock) => {
      const chunks = [];
      sock.on("data", (d) => chunks.push(d));
      sock.on("end", () => {
        serverReceivedAfterFin.push(Buffer.concat(chunks).toString("utf8"));
        sock.destroy();
      });
      // Upstream sends payload and immediately half-closes (FIN) BEFORE client sends its 3-byte ACK!
      sock.end("HELLO");
    });
    const halfClosePort = await listenServer(halfCloseSrv);

    const idleSockets = new Set();
    const idleSrv = net.createServer((sock) => {
      idleSockets.add(sock);
      sock.on("close", () => idleSockets.delete(sock));
    });
    const idlePort = await listenServer(idleSrv);

    const inst = await startServer({
      configDir: null,
      portOverride: 0,
      hostOptions: { magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
      upstreamResolver: (host) => {
        if (host === "halfclose.example") return { host: "127.0.0.1", port: halfClosePort };
        if (host === "idle.example") return { host: "127.0.0.1", port: idlePort };
        throw new Error(`Unexpected host: ${host}`);
      },
    });

    try {
      // Upstream sends "HELLO" + FIN first; client waits for EOF then sends "ACK" + FIN
      const conn = await openProxyConnect(inst.port, "halfclose.example:443");
      assert.equal(conn.statusCode, 200);
      const clientSocket = conn.socket;
      const gotFromUpstream = await new Promise((resolve, reject) => {
        const chunks = [];
        clientSocket.on("error", reject);
        clientSocket.on("data", (d) => chunks.push(d));
        clientSocket.on("end", () => {
          // After receiving upstream FIN, send 3-byte confirmation and close
          clientSocket.end("ACK");
          resolve(Buffer.concat(chunks).toString("utf8"));
        });
      });
      assert.equal(gotFromUpstream, "HELLO");
      // Give upstream a moment to receive ACK + FIN
      await new Promise((r) => setTimeout(r, 80));
      assert.deepEqual(serverReceivedAfterFin, ["ACK"]);

      // Keep an active CONNECT tunnel open and verify inst.close() completes quickly (< 1000ms)
      const idleConn = await openProxyConnect(inst.port, "idle.example:443");
      assert.equal(idleConn.statusCode, 200);
      idleConn.socket.on("error", () => {});

      const t0 = Date.now();
      await inst.close();
      const elapsed = Date.now() - t0;
      assert.ok(elapsed < 1000, `expected inst.close() to complete promptly with active CONNECT, took ${elapsed}ms`);
      idleConn.socket.destroy();
    } finally {
      await inst.close();
      await closeServer(halfCloseSrv);
      await closeServer(idleSrv, idleSockets);
    }
  });

  it("forwards WebSocket HTTP/1.1 upgrade over both MITM wss:// and absolute-form ws://", async () => {
    const wsSockets = new Set();
    const attachWsEcho = (server) => {
      server.on("upgrade", (req, socket, head) => {
        wsSockets.add(socket);
        socket.on("close", () => wsSockets.delete(socket));
        socket.on("error", () => socket.destroy());
        const key = String(req.headers["sec-websocket-key"] || "");
        socket.write(
          [
            "HTTP/1.1 101 Switching Protocols",
            "Upgrade: websocket",
            "Connection: Upgrade",
            `X-Echo-Path: ${req.url}`,
            `X-Echo-Key: ${key}`,
            "",
            "",
          ].join("\r\n"),
        );
        if (head && head.length > 0) socket.write(head);
        socket.on("data", (chunk) => socket.write(Buffer.concat([Buffer.from("ECHO:"), chunk])));
      });
    };

    const mockWssServer = https.createServer(anthropicCert, (req, res) => {
      res.writeHead(426);
      res.end();
    });
    attachWsEcho(mockWssServer);
    const mockWssPort = await listenServer(mockWssServer);

    const mockWsServer = http.createServer((req, res) => {
      res.writeHead(426);
      res.end();
    });
    attachWsEcho(mockWsServer);
    const mockWsPort = await listenServer(mockWsServer);

    const inst = await startServer({
      configDir: null,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${mockMagpiePort}`,
        enabledProviders: { claude: true },
      },
      upstreamResolver: (host) => {
        if (host === "api.anthropic.com") return { host: "127.0.0.1", port: mockWssPort };
        if (host === "example.com") return { host: "127.0.0.1", port: mockWsPort };
        throw new Error(`Unexpected host: ${host}`);
      },
      upstreamTlsOptions: { rejectUnauthorized: false },
    });
    const instCaPem = await inst.caManager.getCaCertPem();

    try {
      // 1. MITM wss:// upgrade on enabled allowlisted host (api.anthropic.com)
      const conn = await openProxyConnect(inst.port, "api.anthropic.com:443");
      assert.equal(conn.statusCode, 200);
      const wssReply = await new Promise((resolve, reject) => {
        const ts = tls.connect({
          socket: conn.socket,
          servername: "api.anthropic.com",
          ca: instCaPem,
          rejectUnauthorized: true,
        });
        ts.once("error", reject);
        let buf = Buffer.alloc(0);
        let upgraded = false;
        let headerText = "";
        ts.once("secureConnect", () => {
          ts.write(
            [
              "GET /v1/realtime?beta=1 HTTP/1.1",
              "Host: api.anthropic.com",
              "Upgrade: websocket",
              "Connection: Upgrade",
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
              "Sec-WebSocket-Version: 13",
              "",
              "",
            ].join("\r\n"),
          );
        });
        ts.on("data", (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          if (!upgraded) {
            const idx = buf.indexOf("\r\n\r\n");
            if (idx < 0) return;
            headerText = buf.subarray(0, idx).toString("utf8");
            buf = buf.subarray(idx + 4);
            upgraded = true;
            ts.write("ping-wss");
          }
          if (upgraded && buf.includes("ECHO:ping-wss")) {
            ts.destroy();
            resolve({ headerText, frame: buf.toString("utf8") });
          }
        });
      });
      assert.ok(wssReply.headerText.includes("101 Switching Protocols"));
      assert.ok(wssReply.headerText.includes("X-Echo-Path: /v1/realtime?beta=1"));
      assert.ok(wssReply.frame.includes("ECHO:ping-wss"));

      // 2. Plain absolute-form ws:// upgrade on main HTTP server (RFC 9110 http:// request-target)
      const wsReply = await new Promise((resolve, reject) => {
        const sock = net.connect(inst.port, "127.0.0.1");
        sock.once("error", reject);
        let buf = Buffer.alloc(0);
        let upgraded = false;
        let headerText = "";
        sock.once("connect", () => {
          sock.write(
            [
              "GET http://example.com/live-ws HTTP/1.1",
              "Host: example.com",
              "Upgrade: websocket",
              "Connection: Upgrade",
              "Sec-WebSocket-Key: cGxhaW4td3Mta2V5",
              "Sec-WebSocket-Version: 13",
              "",
              "",
            ].join("\r\n"),
          );
        });
        sock.on("data", (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          if (!upgraded) {
            const idx = buf.indexOf("\r\n\r\n");
            if (idx < 0) return;
            headerText = buf.subarray(0, idx).toString("utf8");
            buf = buf.subarray(idx + 4);
            upgraded = true;
            sock.write("ping-ws");
          }
          if (upgraded && buf.includes("ECHO:ping-ws")) {
            sock.destroy();
            resolve({ headerText, frame: buf.toString("utf8") });
          }
        });
      });
      assert.ok(wsReply.headerText.includes("101 Switching Protocols"));
      assert.ok(wsReply.headerText.includes("X-Echo-Path: /live-ws"));
      assert.ok(wsReply.frame.includes("ECHO:ping-ws"));
    } finally {
      await inst.close();
      await closeServer(mockWssServer, wsSockets);
      await closeServer(mockWsServer, wsSockets);
    }
  });

  it("handles oversized control payloads (413), absolute https:// via HTTP proxy, upstream self-loop aliases, and TLS handshake timeouts", async () => {
    // 1. >256 KiB POST /api/config reliably returns HTTP 413 JSON (not connection reset)
    const oversizedBody = JSON.stringify({ pad: "a".repeat(260 * 1024) });
    const res413 = await localHttpRequest({
      port: proxyInstance.port,
      method: "POST",
      reqPath: "/api/config",
      headers: {
        Host: `127.0.0.1:${proxyInstance.port}`,
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(oversizedBody),
        "X-UI-Token": proxyInstance.uiToken,
      },
      body: oversizedBody,
    });
    assert.equal(res413.statusCode, 413);
    assert.ok(JSON.parse(res413.body).error.toLowerCase().includes("too large"));

    // 2. Absolute-form `GET https://example.com/...` over HTTP upstream proxy uses CONNECT + target TLS
    const httpUpConnects = [];
    const httpUpPlainReqs = [];
    const httpUpSockets = new Set();
    const mockHttpUpstream = http.createServer((req, res) => {
      httpUpPlainReqs.push(req.url);
      res.writeHead(400);
      res.end("plaintext https forbidden");
    });
    mockHttpUpstream.on("connect", (req, c, head) => {
      httpUpSockets.add(c);
      c.on("close", () => httpUpSockets.delete(c));
      httpUpConnects.push(req.url);
      const t = net.connect(mockExamplePort, "127.0.0.1", () => {
        c.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head && head.length > 0) t.write(head);
        c.pipe(t);
        t.pipe(c);
      });
      httpUpSockets.add(t);
      t.on("close", () => httpUpSockets.delete(t));
      t.on("error", () => c.destroy());
      c.on("error", () => t.destroy());
    });
    const httpUpPort = await listenServer(mockHttpUpstream);

    const m16Inst = await startServer({
      configDir: null,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${mockMagpiePort}`,
        upstreamProxy: `http://local-proxy.test:${httpUpPort}`,
      },
      dnsLookup: (hostname, opts, cb) => {
        if (hostname === "local-proxy.test" || hostname === "self-alias.test") {
          if (opts && opts.all) cb(null, [{ address: "127.0.0.1", family: 4 }]);
          else cb(null, "127.0.0.1", 4);
          return;
        }
        if (opts && opts.all) cb(null, [{ address: "93.184.216.34", family: 4 }]);
        else cb(null, "93.184.216.34", 4);
      },
      upstreamTlsOptions: { ca: exampleCert.cert, rejectUnauthorized: true },
    });

    // 3. TLS handshake timeout: TCP accepts but never completes TLS handshake -> returns 502 quickly
    const stallSockets = new Set();
    const stallTlsSrv = net.createServer((s) => {
      stallSockets.add(s);
      s.on("close", () => stallSockets.delete(s));
    });
    const stallPort = await listenServer(stallTlsSrv);
    const stallInst = await startServer({
      configDir: null,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${mockMagpiePort}`,
        enabledProviders: { claude: true },
      },
      upstreamResolver: () => ({ host: "127.0.0.1", port: stallPort }),
      tlsHandshakeTimeoutMs: 150,
    });
    const stallCaPem = await stallInst.caManager.getCaCertPem();

    try {
      // Different port on local alias succeeds via CONNECT + TLS
      const absHttps = await localHttpRequest({
        port: m16Inst.port,
        method: "GET",
        reqPath: "https://example.com/via-http-connect-tls",
        headers: { Host: "example.com" },
      });
      assert.equal(absHttps.statusCode, 200);
      assert.equal(JSON.parse(absHttps.body).upstream, "real-example");
      assert.deepEqual(httpUpConnects, ["example.com:443"]);
      assert.deepEqual(httpUpPlainReqs, []);

      // Upstream alias resolving to 127.0.0.1 on the proxy's OWN active port is blocked (403)
      m16Inst.configStore.update(
        { upstreamProxy: `http://self-alias.test:${m16Inst.port}` },
        { activePort: m16Inst.port },
      );
      const selfLoopConn = await openProxyConnect(m16Inst.port, "example.com:443");
      selfLoopConn.socket.destroy();
      assert.equal(selfLoopConn.statusCode, 403);

      // Stalled upstream TLS handshake times out cleanly within ~150ms -> 502
      const t0 = Date.now();
      const stalledRes = await httpsViaProxy({
        proxyPort: stallInst.port,
        host: "api.anthropic.com",
        method: "GET",
        reqPath: "/v1/stall-tls",
        caCert: stallCaPem,
      });
      const elapsed = Date.now() - t0;
      assert.equal(stalledRes.statusCode, 502);
      assert.ok(elapsed < 2000, `expected fast TLS handshake timeout, took ${elapsed}ms`);
    } finally {
      await m16Inst.close();
      await stallInst.close();
      await closeServer(mockHttpUpstream, httpUpSockets);
      await closeServer(stallTlsSrv, stallSockets);
    }
  });

  it("allows direct forwarding only to configured local Magpie gateway (HTTP/CONNECT/WS) while blocking other loopback ports, self-port, obfuscated IPs, and DNS rebinding", async () => {
    const gwSockets = new Set();
    const mockLocalMagpie = http.createServer((req, res) => {
      if (req.url === "/v1/messages") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, from: "local-magpie-gateway" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ data: [] }));
    });
    mockLocalMagpie.on("upgrade", (req, socket) => {
      gwSockets.add(socket);
      socket.on("close", () => gwSockets.delete(socket));
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-GW-WS: ok\r\n\r\n",
      );
      socket.on("data", (d) => socket.write(d));
    });
    const gwPort = await listenServer(mockLocalMagpie);

    const otherLoopback = http.createServer((req, res) => {
      res.writeHead(200);
      res.end("secret-local-service");
    });
    const otherPort = await listenServer(otherLoopback);

    let upstreamProxyHits = 0;
    const dummyUpstreamProxy = http.createServer((req, res) => {
      upstreamProxyHits += 1;
      res.writeHead(500);
      res.end("must-not-hit-upstream-proxy");
    });
    const dummyUpPort = await listenServer(dummyUpstreamProxy);

    const inst = await startServer({
      configDir: null,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${gwPort}`,
        upstreamProxy: `http://127.0.0.1:${dummyUpPort}`,
      },
      dnsLookup: (hostname, opts, cb) => {
        if (hostname === "rebind-to-magpie.example") {
          if (opts && opts.all) cb(null, [{ address: "127.0.0.1", family: 4 }]);
          else cb(null, "127.0.0.1", 4);
          return;
        }
        if (opts && opts.all) cb(null, [{ address: "93.184.216.34", family: 4 }]);
        else cb(null, "93.184.216.34", 4);
      },
    });

    try {
      // 1. Plain HTTP to 127.0.0.1:<gwPort> and localhost:<gwPort> succeeds directly (never hits upstreamProxy)
      const r1 = await localHttpRequest({
        port: inst.port,
        method: "POST",
        reqPath: `http://127.0.0.1:${gwPort}/v1/messages`,
        headers: { Host: `127.0.0.1:${gwPort}` },
        body: "{}",
      });
      assert.equal(r1.statusCode, 200);
      assert.equal(JSON.parse(r1.body).from, "local-magpie-gateway");

      const r2 = await localHttpRequest({
        port: inst.port,
        method: "POST",
        reqPath: `http://localhost:${gwPort}/v1/messages`,
        headers: { Host: `localhost:${gwPort}` },
        body: "{}",
      });
      assert.equal(r2.statusCode, 200);
      assert.equal(JSON.parse(r2.body).from, "local-magpie-gateway");
      assert.equal(upstreamProxyHits, 0);

      // 2. CONNECT tunnel to 127.0.0.1:<gwPort> succeeds
      const connOk = await openProxyConnect(inst.port, `127.0.0.1:${gwPort}`);
      assert.equal(connOk.statusCode, 200);
      connOk.socket.destroy();

      // 3. WebSocket upgrade to ws://127.0.0.1:<gwPort> succeeds
      const wsRes = await new Promise((resolve, reject) => {
        const s = net.connect(inst.port, "127.0.0.1", () => {
          s.write(
            `GET http://127.0.0.1:${gwPort}/ws HTTP/1.1\r\nHost: 127.0.0.1:${gwPort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`,
          );
        });
        let data = "";
        s.on("data", (c) => {
          data += c.toString("utf8");
          if (data.includes("\r\n\r\n")) {
            s.destroy();
            resolve(data);
          }
        });
        s.on("error", reject);
      });
      assert.ok(wsRes.startsWith("HTTP/1.1 101") && wsRes.includes("X-GW-WS: ok"));

      // 4. Other local port, own proxy port, obfuscated 0.0.0.0/127.1, and DNS rebinding are STILL 403!
      for (const blockedUrl of [
        `http://127.0.0.1:${otherPort}/`,
        `http://127.0.0.1:${inst.port}/health`,
        `http://0.0.0.0:${gwPort}/v1/messages`,
        `http://127.1:${gwPort}/v1/messages`,
      ]) {
        const r = await localHttpRequest({
          port: inst.port,
          method: "GET",
          reqPath: blockedUrl,
          headers: { Host: new URL(blockedUrl).host },
        });
        assert.equal(r.statusCode, 403, `expected 403 for ${blockedUrl}`);
      }

      // Clear upstreamProxy to test direct egress DNS rebinding to local Magpie port is still blocked (403)
      inst.configStore.update({ upstreamProxy: "" }, { activePort: inst.port });
      const rebindRes = await localHttpRequest({
        port: inst.port,
        method: "GET",
        reqPath: `http://rebind-to-magpie.example:${gwPort}/v1/messages`,
        headers: { Host: `rebind-to-magpie.example:${gwPort}` },
      });
      assert.equal(rebindRes.statusCode, 403);
    } finally {
      await inst.close();
      await closeServer(mockLocalMagpie, gwSockets);
      await closeServer(otherLoopback);
      await closeServer(dummyUpstreamProxy);
    }
  });

  it("retries persistently past bounded timeout when port is held by a slow-draining holder and binds once released", async () => {
    const dir = path.join(tmpDir, "persistent-retry");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "quota-proxy.json"), JSON.stringify({ port: 3479 }));

    // Hold a free port with a plain TCP server (simulating a legacy instance without handoff support)
    const blocker = net.createServer();
    const busyPort = await listenServer(blocker);

    // 1. Bounded mode fails once maxBindAttempts expires
    const bounded = await startServer({
      configDir: dir,
      hostOptions: { port: busyPort, magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
      hostPortExplicit: true,
      maxBindAttempts: 2,
      fastRetryDelayMs: 15,
      slowRetryDelayMs: 15,
      fastRetryWindowMs: 20,
    });
    assert.equal(bounded.listening, false);
    await assert.rejects(() => bounded.ready, /remained busy/);
    await bounded.close();

    // 2. Persistent mode keeps waiting across fast & slow backoff windows and binds once blocker exits
    const statusEvents = [];
    const persistent = await startServer({
      configDir: dir,
      hostOptions: { port: busyPort, magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
      hostPortExplicit: true,
      maxBindAttempts: Infinity,
      fastRetryDelayMs: 20,
      slowRetryDelayMs: 35,
      fastRetryWindowMs: 50,
      busyLogIntervalMs: 80,
      onBindStatus: (ev) => statusEvents.push(ev),
    });
    try {
      assert.equal(persistent.listening, false);
      // Hold port well past fastRetryWindowMs (50ms) so slow backoff ticks run
      await new Promise((r) => setTimeout(r, 140));
      assert.equal(persistent.listening, false);
      assert.ok(statusEvents.length >= 1);

      // Release blocker -> persistent instance must bind the original port automatically
      await closeServer(blocker);
      const boundPort = await persistent.ready;
      assert.equal(boundPort, busyPort);
      assert.equal(persistent.listening, true);

      const health = await localHttpRequest({
        port: busyPort,
        reqPath: "/health",
        headers: { Host: `127.0.0.1:${busyPort}` },
      });
      assert.equal(health.statusCode, 200);
      assert.equal(JSON.parse(health.body).port, busyPort);

      // Disk quota-proxy.json synced to the bound port
      const savedDisk = JSON.parse(fs.readFileSync(path.join(dir, "quota-proxy.json"), "utf8"));
      assert.equal(savedDisk.port, busyPort);
    } finally {
      await closeServer(blocker);
      await persistent.close();
    }
  });

  it("performs authenticated graceful listener handoff in <1s while preserving active CONNECT tunnels", async () => {
    const dir = path.join(tmpDir, "handoff-e2e");
    fs.mkdirSync(dir, { recursive: true });

    // Start a raw echo server as the CONNECT tunnel target
    const echoSockets = new Set();
    const echoServer = net.createServer((sock) => {
      echoSockets.add(sock);
      sock.on("close", () => echoSockets.delete(sock));
      sock.pipe(sock);
    });
    const echoPort = await listenServer(echoServer);

    // Reserve a free port for the proxy instances
    const probe = net.createServer();
    const sharedPort = await listenServer(probe);
    await closeServer(probe);

    const instA = await startServer({
      configDir: dir,
      hostOptions: { port: sharedPort, magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
      hostPortExplicit: true,
      upstreamResolver: () => ({ host: "127.0.0.1", port: echoPort, allowLoopback: true }),
    });

    const instanceFile = path.join(dir, "quota-proxy.instance.json");
    let instB = null;
    let tunnelSocket = null;

    // Verify direct loopback handoff ignores broken HTTP_PROXY / ALL_PROXY env vars
    const prevHttpProxy = process.env.HTTP_PROXY;
    const prevAllProxy = process.env.ALL_PROXY;
    try {
      assert.equal(instA.listening, true);
      assert.equal(instA.port, sharedPort);
      assert.equal(fs.existsSync(instanceFile), true);
      const modeA = fs.statSync(instanceFile).mode & 0o777;
      assert.equal(modeA, 0o600);
      const metaA = JSON.parse(fs.readFileSync(instanceFile, "utf8"));
      assert.equal(metaA.instanceId, instA.instanceId);
      assert.equal(metaA.port, sharedPort);

      // Open a live CONNECT tunnel through Instance A and exchange data BEFORE handoff
      const conn = await openProxyConnect(sharedPort, "echo.example:443");
      assert.equal(conn.statusCode, 200);
      tunnelSocket = conn.socket;

      const sendAndRecv = (sock, text) =>
        new Promise((resolve, reject) => {
          const onData = (chunk) => {
            sock.removeListener("error", onErr);
            resolve(chunk.toString("utf8"));
          };
          const onErr = (err) => {
            sock.removeListener("data", onData);
            reject(err);
          };
          sock.once("data", onData);
          sock.once("error", onErr);
          sock.write(text);
        });

      const beforeEcho = await sendAndRecv(tunnelSocket, "ping-before-handoff");
      assert.equal(beforeEcho, "ping-before-handoff");

      // Start Instance B with the same configDir and port (simulating Magpie rolling update)
      process.env.HTTP_PROXY = "http://127.0.0.1:1";
      process.env.ALL_PROXY = "http://127.0.0.1:1";
      const t0 = Date.now();
      instB = await startServer({
        configDir: dir,
        hostOptions: { port: sharedPort, magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
        hostPortExplicit: true,
        maxBindAttempts: Infinity,
      });
      const boundB = await instB.ready;
      const elapsedMs = Date.now() - t0;

      assert.equal(boundB, sharedPort);
      assert.equal(instB.listening, true);
      assert.ok(elapsedMs < 1000, `expected <1s handoff, took ${elapsedMs}ms`);

      // Instance file now belongs to Instance B
      const metaB = JSON.parse(fs.readFileSync(instanceFile, "utf8"));
      assert.equal(metaB.instanceId, instB.instanceId);
      assert.equal(metaB.port, sharedPort);

      // New HTTP requests on sharedPort are served cleanly by Instance B
      const healthB = await localHttpRequest({
        port: sharedPort,
        reqPath: "/health",
        headers: { Host: `127.0.0.1:${sharedPort}` },
      });
      assert.equal(healthB.statusCode, 200);
      assert.equal(JSON.parse(healthB.body).port, sharedPort);

      // Existing CONNECT tunnel established via Instance A MUST stay alive and carry traffic
      const afterEcho = await sendAndRecv(tunnelSocket, "ping-after-handoff");
      assert.equal(afterEcho, "ping-after-handoff");

      // Closing old Instance A must NOT delete Instance B's instance file
      tunnelSocket.destroy();
      tunnelSocket = null;
      await instA.close();
      assert.equal(fs.existsSync(instanceFile), true);
      assert.equal(JSON.parse(fs.readFileSync(instanceFile, "utf8")).instanceId, instB.instanceId);

      // Closing Instance B deletes its own instance file
      await instB.close();
      instB = null;
      assert.equal(fs.existsSync(instanceFile), false);
    } finally {
      if (prevHttpProxy === undefined) delete process.env.HTTP_PROXY;
      else process.env.HTTP_PROXY = prevHttpProxy;
      if (prevAllProxy === undefined) delete process.env.ALL_PROXY;
      else process.env.ALL_PROXY = prevAllProxy;
      if (tunnelSocket && !tunnelSocket.destroyed) tunnelSocket.destroy();
      await instA.close();
      if (instB) await instB.close();
      await closeServer(echoServer, echoSockets);
    }
  });

  it("enforces strict auth and origin checks on /_internal/handoff without stopping the server", async () => {
    const dir = path.join(tmpDir, "handoff-auth");
    fs.mkdirSync(dir, { recursive: true });
    const inst = await startServer({
      configDir: dir,
      portOverride: 0,
      hostOptions: { magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
    });
    try {
      const p = inst.port;
      const body = JSON.stringify({ instanceId: "other-instance", pid: 99999 });

      // 1. Missing token -> 403
      const rMissing = await localHttpRequest({
        port: p,
        method: "POST",
        reqPath: "/_internal/handoff",
        headers: { Host: `127.0.0.1:${p}`, "Content-Type": "application/json" },
        body,
      });
      assert.equal(rMissing.statusCode, 403);

      // 2. Wrong token (different length and same length) -> 403
      for (const badTok of ["short", "x".repeat(inst.handoffToken.length)]) {
        const rBad = await localHttpRequest({
          port: p,
          method: "POST",
          reqPath: "/_internal/handoff",
          headers: {
            Host: `127.0.0.1:${p}`,
            "Content-Type": "application/json",
            "X-Handoff-Token": badTok,
          },
          body,
        });
        assert.equal(rBad.statusCode, 403);
      }

      // 3. Valid token with Origin header -> 403
      const rOrigin = await localHttpRequest({
        port: p,
        method: "POST",
        reqPath: "/_internal/handoff",
        headers: {
          Host: `127.0.0.1:${p}`,
          "Content-Type": "application/json",
          "X-Handoff-Token": inst.handoffToken,
          Origin: `http://127.0.0.1:${p}`,
        },
        body,
      });
      assert.equal(rOrigin.statusCode, 403);

      // 4. Valid token with Sec-Fetch-Site header -> 403
      const rFetchSite = await localHttpRequest({
        port: p,
        method: "POST",
        reqPath: "/_internal/handoff",
        headers: {
          Host: `127.0.0.1:${p}`,
          "Content-Type": "application/json",
          "X-Handoff-Token": inst.handoffToken,
          "Sec-Fetch-Site": "same-origin",
        },
        body,
      });
      assert.equal(rFetchSite.statusCode, 403);

      // 5. Spoofed Host headers (including prefix lookalike) -> 403
      for (const badHost of ["evil.example", `127.0.0.1.evil.com:${p}`]) {
        const rHost = await localHttpRequest({
          port: p,
          method: "POST",
          reqPath: "/_internal/handoff",
          headers: {
            Host: badHost,
            "Content-Type": "application/json",
            "X-Handoff-Token": inst.handoffToken,
          },
          body,
        });
        assert.equal(rHost.statusCode, 403, `expected 403 for Host: ${badHost}`);
      }

      // 6. CORS preflight request header -> 403
      const rAcrm = await localHttpRequest({
        port: p,
        method: "POST",
        reqPath: "/_internal/handoff",
        headers: {
          Host: `127.0.0.1:${p}`,
          "Content-Type": "application/json",
          "X-Handoff-Token": inst.handoffToken,
          "Access-Control-Request-Method": "POST",
        },
        body,
      });
      assert.equal(rAcrm.statusCode, 403);

      // 7. Non-POST method -> 405
      const rGet = await localHttpRequest({
        port: p,
        method: "GET",
        reqPath: "/_internal/handoff",
        headers: {
          Host: `127.0.0.1:${p}`,
          "X-Handoff-Token": inst.handoffToken,
        },
      });
      assert.equal(rGet.statusCode, 405);

      // Server MUST still be listening and healthy
      assert.equal(inst.listening, true);
      const health = await localHttpRequest({
        port: p,
        reqPath: "/health",
        headers: { Host: `127.0.0.1:${p}` },
      });
      assert.equal(health.statusCode, 200);
    } finally {
      await inst.close();
    }
  });

  it("cancels persistent EADDRINUSE retry timers immediately on close() without hanging", async () => {
    const dir = path.join(tmpDir, "cancel-retry");
    fs.mkdirSync(dir, { recursive: true });
    const blocker = net.createServer();
    const busyPort = await listenServer(blocker);
    try {
      const inst = await startServer({
        configDir: dir,
        hostOptions: { port: busyPort, magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
        hostPortExplicit: true,
        maxBindAttempts: Infinity,
        fastRetryDelayMs: 5000,
        slowRetryDelayMs: 5000,
      });
      assert.equal(inst.listening, false);

      const t0 = Date.now();
      await inst.close();
      const readyRes = await inst.ready;
      const elapsedMs = Date.now() - t0;

      assert.equal(readyRes, null);
      assert.ok(elapsedMs < 300, `expected immediate retry cancellation, took ${elapsedMs}ms`);
    } finally {
      await closeServer(blocker);
    }
  });

  it("falls back to persistent retry on corrupt instance metadata and non-cooperative port holders", async () => {
    const scenarios = [
      {
        name: "corrupt-token-crlf",
        token: "valid-prefix-123456\r\nX-Injected: bad",
        makeHolder: () => {
          const sockets = new Set();
          const srv = net.createServer((s) => {
            sockets.add(s);
            s.on("close", () => sockets.delete(s));
          });
          return { srv, sockets, getHits: () => 0 };
        },
      },
      {
        name: "hanging-tcp",
        token: "0123456789abcdef0123456789abcdef",
        makeHolder: () => {
          const sockets = new Set();
          const srv = net.createServer((s) => {
            sockets.add(s);
            s.on("close", () => sockets.delete(s));
          });
          return { srv, sockets, getHits: () => 0 };
        },
      },
      {
        name: "immediate-reset",
        token: "0123456789abcdef0123456789abcdef",
        makeHolder: () => {
          const sockets = new Set();
          const srv = net.createServer((s) => {
            sockets.add(s);
            s.on("close", () => sockets.delete(s));
            s.destroy();
          });
          return { srv, sockets, getHits: () => 0 };
        },
      },
      {
        name: "non-http-garbage",
        token: "0123456789abcdef0123456789abcdef",
        makeHolder: () => {
          const sockets = new Set();
          const srv = net.createServer((s) => {
            sockets.add(s);
            s.on("close", () => sockets.delete(s));
            s.write(Buffer.from([0x00, 0xff, 0xfe, 0x01, 0x42, 0x0d, 0x0a]));
            s.end();
          });
          return { srv, sockets, getHits: () => 0 };
        },
      },
      {
        name: "legacy-http-404",
        token: "0123456789abcdef0123456789abcdef",
        makeHolder: () => {
          let hits = 0;
          const sockets = new Set();
          const srv = http.createServer((req, res) => {
            hits += 1;
            res.writeHead(404, { "Content-Type": "application/json", Connection: "close" });
            res.end(JSON.stringify({ error: "Not Found" }));
          });
          srv.on("connection", (s) => {
            sockets.add(s);
            s.on("close", () => sockets.delete(s));
          });
          return { srv, sockets, getHits: () => hits };
        },
      },
    ];

    for (const sc of scenarios) {
      const dir = path.join(tmpDir, `fallback-${sc.name}`);
      fs.mkdirSync(dir, { recursive: true });
      const holder = sc.makeHolder();
      const port = await listenServer(holder.srv);
      fs.writeFileSync(
        path.join(dir, "quota-proxy.instance.json"),
        JSON.stringify({
          instanceId: `stale-${sc.name}`,
          pid: 999999,
          port,
          handoffToken: sc.token,
          startedAt: Date.now() - 10_000,
        }),
      );

      let inst = null;
      try {
        inst = await startServer({
          configDir: dir,
          hostOptions: { port, magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
          hostPortExplicit: true,
          maxBindAttempts: Infinity,
          fastRetryDelayMs: 20,
          slowRetryDelayMs: 30,
          fastRetryWindowMs: 40,
          handoffTimeoutMs: 60,
        });
        assert.equal(inst.listening, false, `${sc.name}: should start waiting`);

        await new Promise((r) => setTimeout(r, 110));
        if (sc.name === "legacy-http-404") {
          assert.equal(holder.getHits(), 1, "unrelated HTTP 404 holder must only be probed once");
        }

        await closeServer(holder.srv, holder.sockets);
        const bound = await inst.ready;
        assert.equal(bound, port, `${sc.name}: expected bind after holder released`);
        assert.equal(inst.listening, true);

        const health = await localHttpRequest({
          port,
          reqPath: "/health",
          headers: { Host: `127.0.0.1:${port}` },
        });
        assert.equal(health.statusCode, 200);
      } finally {
        await closeServer(holder.srv, holder.sockets);
        if (inst) await inst.close();
      }
    }
  });

  it("aborts in-flight hanging handoff immediately on close() and releaseListener() without leaking listener or instance file", async () => {
    for (const mode of ["close", "releaseListener"]) {
      const dir = path.join(tmpDir, `abort-handoff-${mode}`);
      fs.mkdirSync(dir, { recursive: true });
      const sockets = new Set();
      let onProbeConnected;
      const probeConnected = new Promise((r) => {
        onProbeConnected = r;
      });
      const silentHolder = net.createServer((s) => {
        sockets.add(s);
        s.on("close", () => sockets.delete(s));
        onProbeConnected();
      });
      const port = await listenServer(silentHolder);
      const staleFile = path.join(dir, "quota-proxy.instance.json");
      fs.writeFileSync(
        staleFile,
        JSON.stringify({
          instanceId: `stale-holder-${mode}`,
          pid: 999998,
          port,
          handoffToken: "abcdef0123456789abcdef0123456789",
          startedAt: Date.now() - 5000,
        }),
      );

      let inst = null;
      try {
        inst = await startServer({
          configDir: dir,
          hostOptions: { port, magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
          hostPortExplicit: true,
          maxBindAttempts: Infinity,
          fastRetryDelayMs: 5000,
          slowRetryDelayMs: 5000,
          handoffTimeoutMs: 5000,
        });
        await probeConnected;

        const t0 = Date.now();
        if (mode === "close") {
          await inst.close();
        } else {
          inst.releaseListener();
        }
        const readyVal = await inst.ready;
        const elapsedMs = Date.now() - t0;

        assert.equal(readyVal, null);
        assert.equal(inst.listening, false);
        assert.ok(elapsedMs < 350, `${mode}: expected immediate abort, took ${elapsedMs}ms`);

        // Stale file must NOT have been overwritten with this cancelled instance's ID
        const onDisk = JSON.parse(fs.readFileSync(staleFile, "utf8"));
        assert.equal(onDisk.instanceId, `stale-holder-${mode}`);

        // Once silent holder closes, the port must remain free (no leaked listener)
        await closeServer(silentHolder, sockets);
        const verifyFree = net.createServer();
        await new Promise((resolve, reject) => {
          verifyFree.once("error", reject);
          verifyFree.listen(port, "127.0.0.1", () => verifyFree.close(resolve));
        });
      } finally {
        await closeServer(silentHolder, sockets);
        if (inst) await inst.close();
      }
    }
  });

  it("prevents concurrent POST /api/port rebind from resurrecting listener after close() or releaseListener()", async () => {
    for (const mode of ["close", "releaseListener"]) {
      const dir = path.join(tmpDir, `rebind-shutdown-race-${mode}`);
      fs.mkdirSync(dir, { recursive: true });
      const inst = await startServer({
        configDir: dir,
        portOverride: 0,
        hostOptions: { magpieUrl: `http://127.0.0.1:${mockMagpiePort}` },
      });
      const probe = net.createServer();
      const targetPort = await listenServer(probe);
      await closeServer(probe);

      const instanceFile = path.join(dir, "quota-proxy.instance.json");
      try {
        const oldPort = inst.port;
        if (mode === "releaseListener") {
          // Keep an existing keep-alive socket open while releasing the listener, then send POST /api/port on it
          const sock = net.connect(oldPort, "127.0.0.1");
          await new Promise((resolve, reject) => {
            sock.once("connect", resolve);
            sock.once("error", reject);
          });
          // Send an initial GET /health so the socket is active on the server before releaseListener()
          const payload = JSON.stringify({ port: targetPort });
          const responsePromise = new Promise((resolve) => {
            let buf = "";
            sock.on("data", (c) => {
              buf += c.toString("utf8");
              if (buf.includes("\r\n\r\n")) resolve(buf);
            });
            sock.on("close", () => resolve(buf));
            sock.on("error", () => resolve(buf));
          });
          inst.releaseListener();
          sock.write(
            [
              "POST /api/port HTTP/1.1",
              `Host: 127.0.0.1:${oldPort}`,
              "Content-Type: application/json",
              `X-UI-Token: ${inst.uiToken}`,
              `Content-Length: ${Buffer.byteLength(payload)}`,
              "Connection: close",
              "",
              payload,
            ].join("\r\n"),
          );
          const rawRes = await responsePromise;
          sock.destroy();
          if (rawRes) {
            assert.ok(rawRes.includes("503"), `expected 503 after releaseListener, got: ${rawRes}`);
          }
        } else {
          const rebindPromise = localHttpRequest({
            port: oldPort,
            method: "POST",
            reqPath: "/api/port",
            headers: {
              Host: `127.0.0.1:${oldPort}`,
              "Content-Type": "application/json",
              "X-UI-Token": inst.uiToken,
            },
            body: JSON.stringify({ port: targetPort }),
          }).catch((err) => ({ error: err }));

          await inst.close();
          const res = await rebindPromise;
          if (res && !res.error) {
            assert.equal(res.statusCode, 503);
          }
        }

        assert.equal(inst.listening, false);
        assert.equal(fs.existsSync(instanceFile), false);

        // Target port MUST be free (no resurrected listener left behind)
        const checkFree = net.createServer();
        await new Promise((resolve, reject) => {
          checkFree.once("error", reject);
          checkFree.listen(targetPort, "127.0.0.1", () => checkFree.close(resolve));
        });
      } finally {
        await inst.close();
      }
    }
  });

  it("filters weekly-exhausted short-window resets end-to-end across Claude, Codex, and Antigravity direct endpoints", async () => {
    const nowMs = Date.now();
    const t20m = new Date(nowMs + 20 * 60_000).toISOString();
    const t55m = new Date(nowMs + 55 * 60_000).toISOString();
    const t8h = new Date(nowMs + 8 * 3_600_000).toISOString();
    const t3d = new Date(nowMs + 3 * 86_400_000).toISOString();

    const quotasData = [
      // Claude mixed pool: a1 has weekly quota (5h=100% +55m), a2 has weekly=0 (5h=46% +20m)
      {
        provider: "claude",
        user: "c1",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 100, remaining: 0, resetsAt: t55m },
          { name: "7 days", used: 20, remaining: 80, resetsAt: t3d },
        ],
      },
      {
        provider: "claude",
        user: "c2",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 46, remaining: 54, resetsAt: t20m },
          { name: "7 days", used: 100, remaining: 0, resetsAt: t8h },
        ],
      },
      // Codex all-weekly-exhausted pool
      {
        provider: "codex",
        user: "x1",
        plan: "plus",
        windows: [
          { name: "5 hours", used: 25, remaining: 75, resetsAt: t20m },
          { name: "7 days", used: 100, remaining: 0, resetsAt: t8h },
        ],
      },
      // Antigravity multi-pool: Gemini 7d exhausted, Claude & GPT 7d healthy
      {
        provider: "antigravity",
        user: "ag1",
        windows: [
          { name: "Gemini · 5 hours", used: 10, resetsAt: t20m },
          { name: "Gemini · 7 days", used: 100, resetsAt: t8h },
          { name: "Claude & GPT · 5 hours", used: 30, resetsAt: t55m },
          { name: "Claude & GPT · 7 days", used: 40, resetsAt: t3d },
        ],
      },
    ];

    const mockMagpie = http.createServer((req, res) => {
      if (req.url.startsWith("/v1/magpie/quotas")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: quotasData }));
        return;
      }
      if (req.url.startsWith("/v1/magpie/accounts")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: [] }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const magpiePort = await listenServer(mockMagpie);

    const inst = await startServer({
      configDir: null,
      portOverride: 0,
      hostOptions: {
        magpieUrl: `http://127.0.0.1:${magpiePort}`,
        pooledResetStrategy: "earliest",
        enabledProviders: { claude: true, codex: true, antigravity: true },
      },
    });

    try {
      const cRes = await localHttpRequest({
        port: inst.port,
        method: "GET",
        reqPath: "/direct/claude/api/oauth/usage",
      });
      assert.equal(cRes.statusCode, 200);
      const cJson = JSON.parse(cRes.body);
      assert.equal(cJson.five_hour.utilization, 100);
      assert.equal(cJson.five_hour.resets_at, t55m);
      assert.equal(cJson.seven_day.resets_at, t8h);

      const xRes = await localHttpRequest({
        port: inst.port,
        method: "GET",
        reqPath: "/direct/codex/backend-api/wham/usage",
      });
      assert.equal(xRes.statusCode, 200);
      const xJson = JSON.parse(xRes.body);
      assert.equal(xJson.rate_limit.limit_reached, true);
      assert.equal(xJson.rate_limit.primary_window.used_percent, 100);
      assert.equal("reset_at" in xJson.rate_limit.primary_window, false);
      assert.equal("reset_after_seconds" in xJson.rate_limit.primary_window, false);
      assert.equal(xJson.rate_limit.secondary_window.reset_at, Math.floor(Date.parse(t8h) / 1000));

      const agRes = await localHttpRequest({
        port: inst.port,
        method: "POST",
        reqPath: "/direct/antigravity/v1internal:retrieveUserQuotaSummary",
        body: "{}",
      });
      assert.equal(agRes.statusCode, 200);
      const agJson = JSON.parse(agRes.body);
      const gem5 = agJson.buckets.find((b) => b.bucketId === "gemini-5h");
      const gem7 = agJson.buckets.find((b) => b.bucketId === "gemini-weekly");
      const third5 = agJson.buckets.find((b) => b.bucketId === "3p-5h");
      assert.equal(gem5.remainingFraction, 0);
      assert.equal("resetTime" in gem5, false);
      assert.equal(gem7.resetTime, t8h);
      assert.equal(third5.remainingFraction, 0.7);
      assert.equal(third5.resetTime, t55m);
    } finally {
      await inst.close();
      await closeServer(mockMagpie);
    }
  });
});
