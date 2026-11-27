// Magpie gateway fetcher with two refresh strategies:
// 1. "kept" (default, recommended): GET /v1/magpie/quotas?kept=1 + /v1/magpie/accounts
//    with 2s memory deduplication cache and in-flight request coalescing (<20ms, zero 429 risk).
// 2. "live" (optional): GET /v1/magpie/quotas + /v1/magpie/accounts
//    with 30s cooldown TTL + 8s soft timeout fallback to ?kept=1 so clients never hit 10s timeouts.

import { resolveMagpieBaseUrl } from "./config.mjs";

export const DEFAULT_KEPT_CACHE_TTL_MS = 2_000;
export const DEFAULT_LIVE_CACHE_TTL_MS = 30_000;
export const DEFAULT_LIVE_SOFT_TIMEOUT_MS = 8_000;
export const DEFAULT_FALLBACK_KEPT_TIMEOUT_MS = 1_500;
export const DEFAULT_HARD_TIMEOUT_MS = 15_000;

function raceWithTimeout(promise, timeoutMs) {
  let timer = null;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("timeout")), timeoutMs);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

async function fetchJsonWithTimeout(fetchImpl, url, headers, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("timeout")), timeoutMs);
  try {
    const res = await fetchImpl(url, { headers, signal: controller.signal });
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(
        `Magpie HTTP ${res.status}${text ? `: ${text.slice(0, 160)}` : ""}`,
      );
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
} = {}) {
  let sourceGen = 0;
  let keptCache = { at: 0, key: "", quotas: null, accounts: null, error: "", errorAt: 0 };
  let liveCache = { at: 0, key: "", quotas: null, accounts: null, error: "", errorAt: 0 };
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
    keptCache = { at: 0, key: "", quotas: null, accounts: null, error: "", errorAt: 0 };
    liveCache = { at: 0, key: "", quotas: null, accounts: null, error: "", errorAt: 0 };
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

    const work = (async () => {
      const [quotasRes, accountsRes] = await Promise.allSettled([
        fetchJsonWithTimeout(fetchImpl, quotasUrl, headers, effectiveTimeout),
        fetchJsonWithTimeout(fetchImpl, accountsUrl, headers, Math.min(effectiveTimeout, 6_000)),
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

      const quotas = unwrapArray(quotasRes.value);
      const accounts = accountsRes.status === "fulfilled" ? unwrapArray(accountsRes.value) : null;
      const result = {
        baseUrl,
        quotas,
        accounts,
        source: mode,
        fellBackToKept: false,
        fetchedAt: now(),
      };

      if (myGen === sourceGen) {
        const entry = {
          at: result.fetchedAt,
          key: sKey,
          quotas,
          accounts,
          error: "",
          errorAt: 0,
        };
        if (mode === "kept") {
          keptCache = entry;
        } else {
          liveCache = entry;
          // Fresh live data is also valid as a kept snapshot.
          keptCache = { ...entry };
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
