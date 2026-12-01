#!/usr/bin/env bun
// Standalone runner (works with `bun serve.mjs` or `node serve.mjs`).

import { startServer } from "./lib/server.mjs";

const hostOptions = {};
if (process.env.PORT) hostOptions.port = Number(process.env.PORT);
if (process.env.MAGPIE_URL) hostOptions.magpieUrl = process.env.MAGPIE_URL;
if (process.env.MAGPIE_API_KEY) hostOptions.magpieApiKey = process.env.MAGPIE_API_KEY;
if (process.env.UPSTREAM_PROXY) hostOptions.upstreamProxy = process.env.UPSTREAM_PROXY;
if (process.env.NO_PROXY) hostOptions.noProxy = process.env.NO_PROXY;
if (process.env.REFRESH_MODE) hostOptions.refreshMode = process.env.REFRESH_MODE;
if (process.env.KEPT_ONLY !== undefined && !process.env.REFRESH_MODE) {
  hostOptions.keptOnly = process.env.KEPT_ONLY !== "false";
}

const info = await startServer({
  configDir: process.env.MAGPIE_QUOTA_PROXY_DIR || "",
  hostOptions,
  hostPortExplicit: Boolean(process.env.PORT),
});

let shuttingDown = false;
const shutdown = async () => {
  if (shuttingDown) return;
  shuttingDown = true;
  const forceExit = setTimeout(() => process.exit(0), 3000);
  if (typeof forceExit.unref === "function") forceExit.unref();
  try {
    await info.close();
  } finally {
    clearTimeout(forceExit);
    process.exit(0);
  }
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

const port = info.listening ? info.port : await info.ready;
if (!port || shuttingDown) {
  process.exit(0);
}
const ca = await info.caManager.getPublicInfo({ refreshTrust: true });

console.log(`[magpie-quota-proxy] listening on http://127.0.0.1:${port}`);
console.log(`[magpie-quota-proxy] Proxy URL:    http://127.0.0.1:${port}`);
console.log(`[magpie-quota-proxy] Control UI:   http://127.0.0.1:${port}/`);
console.log(`[magpie-quota-proxy] CA cert:      ${ca.caCertPath}`);
console.log(`[magpie-quota-proxy] CA SHA-256:   ${ca.sha256}`);
console.log(`[magpie-quota-proxy] CA trusted:   ${ca.trust.trusted ? "yes" : "no"} (${ca.trust.status})`);
