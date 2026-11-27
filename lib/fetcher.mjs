// Magpie gateway fetcher with two refresh strategies:
// 1. "kept" (default, recommended): GET /v1/magpie/quotas?kept=1 + /v1/magpie/accounts
//    with 2s memory deduplication cache and in-flight request coalescing (<20ms, zero 429 risk).
// 2. "live" (optional): GET /v1/magpie/quotas + /v1/magpie/accounts
//    with 30s cooldown TTL + 8s soft timeout fallback to ?kept=1 so clients never hit 10s timeouts.
//
// Transport & safety guarantees:
// - Loopback Magpie gateways use direct node:http / node:https when fetchImpl is default,
//   bypassing external HTTP_PROXY / HTTPS_PROXY / ALL_PROXY env vars (critical under Bun).
// - Remote Magpie URLs keep standard fetchImpl proxy behavior.
// - All responses enforce bounded streaming byte limits (default 8 MiB JSON, 4 KiB error snippet).
// - Transient `/v1/magpie/accounts` failures reuse the last valid accounts snapshot for the same
//   source and never cache degraded account states in the 30s live cache.

import http from "node:http";
import https from "node:https";
import zlib from "node:zlib";
import { resolveMagpieBaseUrl } from "./config.mjs";
import { isLoopbackHost } from "./rules.mjs";

export const DEFAULT_KEPT_CACHE_TTL_MS = 2_000;
export const DEFAULT_LIVE_CACHE_TTL_MS = 30_000;
export const DEFAULT_LIVE_SOFT_TIMEOUT_MS = 8_000;
export const DEFAULT_FALLBACK_KEPT_TIMEOUT_MS = 1_500;
export const DEFAULT_HARD_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_JSON_BYTES = 8 * 1024 * 1024;
export const DEFAULT_MAX_ERROR_BYTES = 4 * 1024;

function raceWithTimeout(promise, timeoutMs) {
  let timer = null;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("timeout")), timeoutMs);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

function isLoopbackUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return isLoopbackHost(u.hostname);
  } catch {
    return false;
  }
}

function createHttpStatusError(status, snippet = "") {
  return Object.assign(
    new Error(`Magpie HTTP ${status}${snippet ? `: ${snippet.slice(0, 160)}` : ""}`),
    { status: Number(status) || 0 },
  );
}

function createSizeLimitError(maxBytes) {
  return Object.assign(new Error(`Magpie response exceeded ${maxBytes} bytes limit`), {
    code: "EMAGPIE_BODY_TOO_LARGE",
  });
}

function fetchJsonDirectLoopback(
  url,
  headers,
  timeoutMs,
  { maxJsonBytes = DEFAULT_MAX_JSON_BYTES, maxErrorBytes = DEFAULT_MAX_ERROR_BYTES } = {},
) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      reject(new Error(`Invalid Magpie URL: ${url}`));
      return;
    }

    const transport = parsed.protocol === "https:" ? https : http;
    let settled = false;
    let activeStream = null;

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        try {
          if (activeStream && !activeStream.destroyed) activeStream.destroy();
        } catch {}
        try {
          if (req && !req.destroyed) req.destroy();
        } catch {}
        reject(err);
      } else {
        resolve(value);
      }
    };

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname.replace(/^\[|\]$/g, ""),
        port: parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80,
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        headers: {
          "Accept-Encoding": "identity",
          Connection: "close",
          ...headers,
        },
        agent: false,
      },
      (res) => {
        const status = res.statusCode || 0;
        const ok = status >= 200 && status < 300;
        const encoding = String(res.headers["content-encoding"] || "").trim().toLowerCase();
        const contentLen = Number(res.headers["content-length"]);
        if (ok && !encoding && Number.isFinite(contentLen) && contentLen > maxJsonBytes) {
          res.destroy();
          finish(createSizeLimitError(maxJsonBytes));
          return;
        }

        let stream = res;
        if (encoding === "gzip" || encoding === "x-gzip") {
          stream = res.pipe(zlib.createGunzip());
        } else if (encoding === "deflate") {
          stream = res.pipe(zlib.createInflate());
        } else if (encoding === "br" && typeof zlib.createBrotliDecompress === "function") {
          stream = res.pipe(zlib.createBrotliDecompress());
        }
        activeStream = stream;
        if (stream !== res) {
          res.on("error", (err) => finish(err));
        }

        const limit = ok ? maxJsonBytes : maxErrorBytes;
        const chunks = [];
        let total = 0;

        stream.on("data", (chunk) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          if (ok) {
            total += buf.length;
            if (total > limit) {
              finish(createSizeLimitError(maxJsonBytes));
              return;
            }
            chunks.push(buf);
          } else {
            const remaining = limit - total;
            if (remaining > 0) {
              chunks.push(buf.length > remaining ? buf.subarray(0, remaining) : buf);
              total += Math.min(buf.length, remaining);
            }
            if (total >= limit) {
              const snippet = Buffer.concat(chunks).toString("utf8").slice(0, 160);
              res.destroy();
              finish(createHttpStatusError(status, snippet));
            }
          }
        });

        stream.on("end", () => {
          if (settled) return;
          const text = Buffer.concat(chunks).toString("utf8");
          if (!ok) {
            finish(createHttpStatusError(status, text));
            return;
          }
          try {
            finish(null, JSON.parse(text));
          } catch (err) {
            finish(new Error(`Invalid JSON from Magpie: ${err?.message || err}`));
          }
        });

        stream.on("error", (err) => finish(err));
      },
    );

    const timer = setTimeout(() => {
      finish(new Error("timeout"));
    }, timeoutMs);

    req.on("error", (err) => finish(err));
    req.end();
  });
}

async function readBoundedWebResponse(res, maxBytes, { allowTruncate = false } = {}) {
  const clHeader = typeof res?.headers?.get === "function" ? res.headers.get("content-length") : null;
  const contentLen = clHeader != null && clHeader !== "" ? Number(clHeader) : NaN;
  const encoding =
    typeof res?.headers?.get === "function"
      ? String(res.headers.get("content-encoding") || "").trim()
      : "";
  if (!allowTruncate && !encoding && Number.isFinite(contentLen) && contentLen > maxBytes) {
    try {
      await res.body?.cancel?.();
    } catch {}
    throw createSizeLimitError(maxBytes);
  }

  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.isBuffer(value)
          ? value
          : Buffer.from(value.buffer, value.byteOffset, value.byteLength);
        if (!allowTruncate) {
          total += buf.length;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            throw createSizeLimitError(maxBytes);
          }
          chunks.push(buf);
        } else {
          const remaining = maxBytes - total;
          if (remaining > 0) {
            chunks.push(buf.length > remaining ? buf.subarray(0, remaining) : buf);
            total += Math.min(buf.length, remaining);
          }
          if (total >= maxBytes) {
            await reader.cancel().catch(() => {});
            break;
          }
        }
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {}
    }
    return Buffer.concat(chunks).toString("utf8");
  }

  if (res.body && typeof res.body[Symbol.asyncIterator] === "function") {
    const chunks = [];
    let total = 0;
    for await (const chunk of res.body) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (!allowTruncate) {
        total += buf.length;
        if (total > maxBytes) {
          try {
            res.body.destroy?.();
          } catch {}
          throw createSizeLimitError(maxBytes);
        }
        chunks.push(buf);
      } else {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(buf.length > remaining ? buf.subarray(0, remaining) : buf);
          total += Math.min(buf.length, remaining);
        }
        if (total >= maxBytes) {
          try {
            res.body.destroy?.();
          } catch {}
          break;
        }
      }
    }
    return Buffer.concat(chunks).toString("utf8");
  }

  // Fallback for lightweight unit-test mock Response objects without `.body`.
  if (allowTruncate) {
    if (typeof res.text === "function") {
      const raw = await res.text().catch(() => "");
      return Buffer.from(String(raw), "utf8").subarray(0, maxBytes).toString("utf8");
    }
    return "";
  }
  if (typeof res.text === "function" && typeof res.json !== "function") {
    const raw = await res.text();
    if (Buffer.byteLength(raw, "utf8") > maxBytes) {
      throw createSizeLimitError(maxBytes);
    }
    return raw;
  }
  return null;
}

async function fetchJsonWithTimeout(
  fetchImpl,
  url,
  headers,
  timeoutMs,
  {
    useDirectLoopback = false,
    maxJsonBytes = DEFAULT_MAX_JSON_BYTES,
    maxErrorBytes = DEFAULT_MAX_ERROR_BYTES,
  } = {},
) {
  if (useDirectLoopback && isLoopbackUrl(url)) {
    return fetchJsonDirectLoopback(url, headers, timeoutMs, { maxJsonBytes, maxErrorBytes });
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("timeout")), timeoutMs);
  try {
    const res = await fetchImpl(url, { headers, signal: controller.signal });
    if (!res.ok) {
      const text = await readBoundedWebResponse(res, maxErrorBytes, { allowTruncate: true }).catch(
        () => "",
      );
      throw createHttpStatusError(res.status, text);
    }
    const text = await readBoundedWebResponse(res, maxJsonBytes, { allowTruncate: false });
    if (text !== null) {
      return JSON.parse(text);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

function unwrapArray(payload) {
  if (Array.isArray(payload?.data)) return payload.data;
  if (Array.isArray(payload)) return payload;
  return [];
}

export function createMagpieFetcher({
  fetchImpl = globalThis.fetch,
  env = process.env,
  now = () => Date.now(),
  keptTtlMs = DEFAULT_KEPT_CACHE_TTL_MS,
  liveTtlMs = DEFAULT_LIVE_CACHE_TTL_MS,
  liveSoftTimeoutMs = DEFAULT_LIVE_SOFT_TIMEOUT_MS,
  fallbackKeptTimeoutMs = DEFAULT_FALLBACK_KEPT_TIMEOUT_MS,
  hardTimeoutMs = DEFAULT_HARD_TIMEOUT_MS,
  maxJsonBytes = DEFAULT_MAX_JSON_BYTES,
  maxErrorBytes = DEFAULT_MAX_ERROR_BYTES,
} = {}) {
  // Only bypass fetchImpl for loopback when using the runtime's default fetch (not an injected test mock).
  const useDirectLoopback = !fetchImpl || fetchImpl === globalThis.fetch;
  const effectiveFetch = fetchImpl || globalThis.fetch;

  let sourceGen = 0;
  let keptCache = {
    at: 0,
    key: "",
    quotas: null,
    accounts: null,
    accountsStatus: "",
    accountsFetchedAt: 0,
    error: "",
    errorAt: 0,
  };
  let liveCache = {
    at: 0,
    key: "",
    quotas: null,
    accounts: null,
    accountsStatus: "",
    accountsFetchedAt: 0,
    error: "",
    errorAt: 0,
  };
  let lastValidAccounts = { key: "", accounts: null, at: 0 };
  const inflight = new Map();

  function buildHeaders(cfg) {
    const headers = { Accept: "application/json" };
    if (cfg?.magpieApiKey) {
      headers.Authorization = `Bearer ${cfg.magpieApiKey}`;
    }
    return headers;
  }

  function sourceKey(baseUrl, cfg) {
    return `${baseUrl}|${cfg?.magpieApiKey || ""}`;
  }

  function invalidate() {
    sourceGen += 1;
    keptCache = {
      at: 0,
      key: "",
      quotas: null,
      accounts: null,
      accountsStatus: "",
      accountsFetchedAt: 0,
      error: "",
      errorAt: 0,
    };
    liveCache = {
      at: 0,
      key: "",
      quotas: null,
      accounts: null,
      accountsStatus: "",
      accountsFetchedAt: 0,
      error: "",
      errorAt: 0,
    };
    lastValidAccounts = { key: "", accounts: null, at: 0 };
  }

  async function doFetch(cfg, { mode, timeoutMs } = {}) {
    const baseUrl = resolveMagpieBaseUrl(cfg?.magpieUrl, env);
    const sKey = sourceKey(baseUrl, cfg);
    const effectiveTimeout =
      Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.min(hardTimeoutMs, timeoutMs) : hardTimeoutMs;
    const isShortTimeout = effectiveTimeout < hardTimeoutMs;
    const stdFlightKey = `${sourceGen}|${mode}|${sKey}`;

    if (inflight.has(stdFlightKey)) {
      const existing = inflight.get(stdFlightKey);
      return isShortTimeout ? raceWithTimeout(existing, effectiveTimeout) : existing;
    }

    const flightKey = isShortTimeout
      ? `${sourceGen}|${mode}|t${effectiveTimeout}|${sKey}`
      : stdFlightKey;

    if (inflight.has(flightKey)) {
      return inflight.get(flightKey);
    }

    const myGen = sourceGen;
    const headers = buildHeaders(cfg);
    const quotasUrl = `${baseUrl}/v1/magpie/quotas${mode === "kept" ? "?kept=1" : ""}`;
    const accountsUrl = `${baseUrl}/v1/magpie/accounts`;
    const fetchOpts = { useDirectLoopback, maxJsonBytes, maxErrorBytes };

    const work = (async () => {
      const [quotasRes, accountsRes] = await Promise.allSettled([
        fetchJsonWithTimeout(effectiveFetch, quotasUrl, headers, effectiveTimeout, fetchOpts),
        fetchJsonWithTimeout(
          effectiveFetch,
          accountsUrl,
          headers,
          Math.min(effectiveTimeout, 6_000),
          fetchOpts,
        ),
      ]);

      if (quotasRes.status === "rejected") {
        const errMsg = String(quotasRes.reason?.message || quotasRes.reason);
        if (myGen === sourceGen) {
          const target = mode === "kept" ? keptCache : liveCache;
          target.error = errMsg;
          target.errorAt = now();
        }
        throw quotasRes.reason;
      }

      const fetchedAt = now();
      const quotas = unwrapArray(quotasRes.value);
      let accounts = null;
      let accountsStatus = "fresh";
      let accountsFetchedAt = fetchedAt;
      let accountsError = "";

      if (accountsRes.status === "fulfilled") {
        accounts = unwrapArray(accountsRes.value);
        if (myGen === sourceGen) {
          lastValidAccounts = { key: sKey, accounts, at: fetchedAt };
        }
      } else {
        const errStatus = Number(accountsRes.reason?.status) || 0;
        const isUnsupported = errStatus === 404 || errStatus === 405 || errStatus === 501;
        if (isUnsupported) {
          accounts = null;
          accountsStatus = "unsupported";
          accountsFetchedAt = 0;
          accountsError = "";
        } else {
          accountsError = String(accountsRes.reason?.message || accountsRes.reason);
          if (
            myGen === sourceGen &&
            lastValidAccounts.key === sKey &&
            Array.isArray(lastValidAccounts.accounts)
          ) {
            accounts = lastValidAccounts.accounts;
            accountsStatus = "stale";
            accountsFetchedAt = lastValidAccounts.at;
          } else {
            accounts = null;
            accountsStatus = "unavailable";
            accountsFetchedAt = 0;
          }
        }
      }

      const result = {
        baseUrl,
        quotas,
        accounts,
        accountsStatus,
        accountsFetchedAt,
        accountsError,
        source: mode,
        fellBackToKept: false,
        fetchedAt,
      };

      // Always commit short-lived keptCache (2s) to prevent stampedes and keep fastCheckOnly warm;
      // commit 30s liveCache for fresh, unsupported, and stale (reused lastValidAccounts) states
      // so live cooldown protection stays intact without pinning cold-start transient failures for 30s.
      if (myGen === sourceGen) {
        const entry = {
          at: fetchedAt,
          key: sKey,
          quotas,
          accounts,
          accountsStatus,
          accountsFetchedAt,
          error: "",
          errorAt: 0,
        };
        keptCache = entry;
        if (
          mode === "live" &&
          (accountsStatus === "fresh" ||
            accountsStatus === "unsupported" ||
            accountsStatus === "stale")
        ) {
          liveCache = { ...entry };
        }
      }

      return result;
    })().finally(() => {
      if (inflight.get(flightKey) === work) {
        inflight.delete(flightKey);
      }
    });

    inflight.set(flightKey, work);
    return work;
  }

  async function fetchKept(cfg, { bypassCache = false, timeoutMs } = {}) {
    const baseUrl = resolveMagpieBaseUrl(cfg?.magpieUrl, env);
    const sKey = sourceKey(baseUrl, cfg);
    const nowMs = now();

    if (
      !bypassCache &&
      Array.isArray(keptCache.quotas) &&
      keptCache.key === sKey &&
      nowMs - keptCache.at < keptTtlMs
    ) {
      return {
        baseUrl,
        quotas: keptCache.quotas,
        accounts: keptCache.accounts,
        accountsStatus: keptCache.accountsStatus || "fresh",
        accountsFetchedAt: keptCache.accountsFetchedAt || keptCache.at,
        accountsError: "",
        source: "kept-cache",
        fellBackToKept: false,
        fetchedAt: keptCache.at,
      };
    }

    return doFetch(cfg, { mode: "kept", timeoutMs });
  }

  async function fallbackToKeptOrStale(cfg) {
    try {
      const kept = await fetchKept(cfg, {
        bypassCache: false,
        timeoutMs: fallbackKeptTimeoutMs,
      });
      return {
        ...kept,
        source: "kept-fallback",
        fellBackToKept: true,
      };
    } catch (keptErr) {
      const stale = getCachedSnapshot(cfg, Infinity);
      if (stale) {
        return {
          ...stale,
          source: "stale-cache-fallback",
          fellBackToKept: true,
        };
      }
      throw keptErr;
    }
  }

  async function fetchSnapshot(
    cfg,
    { bypassCache = false, forceLive = false, preferFastFallback = true } = {},
  ) {
    const baseUrl = resolveMagpieBaseUrl(cfg?.magpieUrl, env);
    const sKey = sourceKey(baseUrl, cfg);
    const useLive = forceLive || cfg?.refreshMode === "live";

    if (!useLive) {
      return fetchKept(cfg, { bypassCache });
    }

    const nowMs = now();
    if (
      !bypassCache &&
      Array.isArray(liveCache.quotas) &&
      liveCache.key === sKey &&
      nowMs - liveCache.at < liveTtlMs
    ) {
      return {
        baseUrl,
        quotas: liveCache.quotas,
        accounts: liveCache.accounts,
        accountsStatus: liveCache.accountsStatus || "fresh",
        accountsFetchedAt: liveCache.accountsFetchedAt || liveCache.at,
        accountsError: "",
        source: "live-cache",
        fellBackToKept: false,
        fetchedAt: liveCache.at,
      };
    }

    const livePromise = doFetch(cfg, { mode: "live" });
    // Prevent unhandled rejection if soft-timeout triggers before livePromise settles.
    livePromise.catch(() => {});

    if (!preferFastFallback || liveSoftTimeoutMs <= 0) {
      return livePromise;
    }

    let softTimer = null;
    const softTimeout = new Promise((resolve) => {
      softTimer = setTimeout(() => resolve({ __softTimeout: true }), liveSoftTimeoutMs);
    });

    let winner;
    try {
      winner = await Promise.race([
        livePromise.then((res) => ({ __liveOk: true, res })),
        softTimeout,
      ]);
    } catch (liveErr) {
      if (softTimer) clearTimeout(softTimer);
      try {
        return await fallbackToKeptOrStale(cfg);
      } catch {
        throw liveErr;
      }
    }
    if (softTimer) clearTimeout(softTimer);

    if (winner?.__liveOk) {
      return winner.res;
    }

    // Live exceeded soft timeout (8s): fall back to ?kept=1 with a short timeout (<= 1.5s),
    // or last known stale cache if available, so total latency stays within 10s.
    return fallbackToKeptOrStale(cfg);
  }

  function getCachedSnapshot(cfg, maxAgeMs = 60_000) {
    const baseUrl = resolveMagpieBaseUrl(cfg?.magpieUrl, env);
    const sKey = sourceKey(baseUrl, cfg);
    const nowMs = now();
    const candidate =
      liveCache.key === sKey && liveCache.at >= keptCache.at ? liveCache : keptCache;
    if (
      Array.isArray(candidate.quotas) &&
      candidate.key === sKey &&
      nowMs - candidate.at < maxAgeMs
    ) {
      return {
        baseUrl,
        quotas: candidate.quotas,
        accounts: candidate.accounts,
        accountsStatus: candidate.accountsStatus || "fresh",
        accountsFetchedAt: candidate.accountsFetchedAt || candidate.at,
        accountsError: "",
        fetchedAt: candidate.at,
      };
    }
    return null;
  }

  return {
    fetchSnapshot,
    fetchKept,
    getCachedSnapshot,
    invalidate,
  };
}
