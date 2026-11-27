// Quota pooling helpers mirroring Magpie's internal/gui/assets/quotaall.js rules:
// - Accounts with errors or no windows are left out (counted as unknown, never 0%).
// - Cached readings (asOf) whose resetsAt has already passed are excluded as stale.
// - A shorter window held by an exhausted longer window (used >= 100% and resetting later)
//   counts as 100% used and does not pollute the shorter window's reset times.
// - Clusters nearby account reset timestamps into configurable "waves" (resetMergeWindowSecs).

const SECOND_MS = 1_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

export const DEFAULT_RESET_MERGE_WINDOW_SECS = 300;

export function clampPercent(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(100, n));
}

export function inferWindowSpanMs(win) {
  const name = String(win?.name || "").toLowerCase();
  if (/\b5\s*(?:h|hr|hrs|hour|hours)\b|five.?hour|session/.test(name)) return 5 * HOUR_MS;
  if (/\b(?:1\s*d|24\s*h|daily|day)\b/.test(name)) return DAY_MS;
  if (/\b7\s*(?:d|day|days)\b|weekly|\bweek\b/.test(name)) return 7 * DAY_MS;
  if (/\b(?:30\s*d|monthly|month)\b/.test(name)) return 30 * DAY_MS;
  return 0;
}

export function isStaleWindow(quota, win, nowMs = Date.now()) {
  if (!quota?.asOf || !win?.resetsAt) return false;
  const resetMs = Date.parse(win.resetsAt);
  return Number.isFinite(resetMs) && resetMs <= nowMs;
}

/**
 * Returns the blocking reset timestamp (ms) if `win` cannot be spent because a
 * longer overall window on the same account is exhausted (used >= 100) and resets
 * later; otherwise returns 0.
 */
export function blockingLongerWindowResetMs(windows, win, nowMs = Date.now()) {
  const span = inferWindowSpanMs(win);
  if (span <= 0 || span >= 7 * DAY_MS) return 0;
  const winReset = win?.resetsAt ? Date.parse(win.resetsAt) : NaN;
  let blockUntilMs = 0;

  for (const other of windows || []) {
    if (other === win || other?.text || other?.unlimited) continue;
    if ((other?.pool || "") !== (win?.pool || "")) continue;
    const otherName = String(other?.name || "").toLowerCase();
    if (otherName.includes("·") || otherName.includes("extra") || otherName.includes("credit")) {
      continue;
    }
    const otherSpan = inferWindowSpanMs(other);
    if (otherSpan <= span) continue;
    if (clampPercent(other.used) < 100) continue;
    const otherReset = other?.resetsAt ? Date.parse(other.resetsAt) : NaN;
    if (Number.isFinite(otherReset) && otherReset > nowMs) {
      if (!Number.isFinite(winReset) || otherReset >= winReset) {
        if (otherReset > blockUntilMs) blockUntilMs = otherReset;
      }
    }
  }
  return blockUntilMs;
}

export function isHeldByLongerWindow(windows, win, nowMs = Date.now()) {
  return blockingLongerWindowResetMs(windows, win, nowMs) > 0;
}

/**
 * Cluster sorted reset timestamps into refill waves using an anchor-based window
 * (every account in a wave resets within `mergeWindowSecs` of the wave's earliest entry,
 * avoiding transitive chaining across wide spans).
 */
export function clusterResetWaves(
  resetTimes,
  totalAccounts,
  mergeWindowSecs = DEFAULT_RESET_MERGE_WINDOW_SECS,
) {
  if (!Array.isArray(resetTimes) || resetTimes.length === 0) return [];
  const windowMs = Math.max(0, Number(mergeWindowSecs) || 0) * SECOND_MS;
  const sorted = [...resetTimes].sort((a, b) => a.ms - b.ms);
  const denom = Math.max(1, Number(totalAccounts) || sorted.length);
  const rawWaves = [];

  for (const entry of sorted) {
    const last = rawWaves[rawWaves.length - 1];
    if (last && entry.ms - last.anchorMs <= windowMs) {
      last.endMs = entry.ms;
      last.items.push(entry);
    } else {
      rawWaves.push({ anchorMs: entry.ms, endMs: entry.ms, items: [entry] });
    }
  }

  return rawWaves.map((w) => {
    const usedSum = w.items.reduce((sum, item) => sum + clampPercent(item.used), 0);
    return {
      at: new Date(w.anchorMs).toISOString(),
      endAt: new Date(w.endMs).toISOString(),
      count: w.items.length,
      restorePercent: Math.round(usedSum / denom),
    };
  });
}

function resolveMergeWindowSecs({ resetMergeWindowSecs, resetMergeWindowMins } = {}) {
  if (resetMergeWindowSecs !== undefined && resetMergeWindowSecs !== null) {
    return Math.max(0, Number(resetMergeWindowSecs) || 0);
  }
  if (resetMergeWindowMins !== undefined && resetMergeWindowMins !== null) {
    return Math.max(0, Number(resetMergeWindowMins) || 0) * 60;
  }
  return DEFAULT_RESET_MERGE_WINDOW_SECS;
}

/**
 * Merge a list of Magpie Quota entries that belong to the same provider into
 * one aggregated window summary (with configurable reset wave clustering).
 *
 * When `poolAcrossPlans` is true (default for provider-level quota proxy),
 * percentage windows with the same name are pooled across plans so a single
 * official provider endpoint reflects the full selected account pool.
 */
export function summarizeProviderQuotas(
  quotas,
  nowMs = Date.now(),
  {
    resetStrategy = "latest",
    resetMergeWindowSecs,
    resetMergeWindowMins,
    poolAcrossPlans = true,
  } = {},
) {
  const list = Array.isArray(quotas) ? quotas : [];
  const read = list.filter(
    (q) => !q?.error && ((Array.isArray(q?.windows) && q.windows.length > 0) || q?.balance),
  );
  const unknown = list.length - read.length;
  const plans = new Set(read.map((q) => String(q.plan || "").trim().toLowerCase()).filter(Boolean));
  const mergeWindowSecs = resolveMergeWindowSecs({ resetMergeWindowSecs, resetMergeWindowMins });
  const mergeWindowMs = mergeWindowSecs * SECOND_MS;
  const byKey = new Map();

  for (const q of read) {
    const planKey = String(q.plan || "").trim().toLowerCase();
    for (const w of q.windows || []) {
      if (w?.text) continue;
      const kind = w.unlimited
        ? "u"
        : Number(w.limit) > 0
          ? "c"
          : w.balance != null
            ? "b"
            : w.used != null
              ? poolAcrossPlans
                ? "p"
                : `p:${planKey}`
              : "";
      if (!kind) continue;

      const key = JSON.stringify([
        w.name || "",
        w.model || w.modelId || "",
        w.pool || "",
        w.lane || "",
        w.unit || "",
        kind,
      ]);
      let acc = byKey.get(key);
      if (!acc) {
        acc = {
          sample: w,
          kind,
          plan: String(q.plan || "").trim(),
          count: 0,
          stale: 0,
          held: 0,
          amount: 0,
          limit: 0,
          balance: 0,
          usedSum: 0,
          resetTimes: [],
          unclockedUsedCount: 0,
        };
        byKey.set(key, acc);
      }

      if (isStaleWindow(q, w, nowMs)) {
        acc.stale += 1;
        continue;
      }

      acc.count += 1;
      const heldUntilMs =
        kind !== "u" && kind !== "b" ? blockingLongerWindowResetMs(q.windows, w, nowMs) : 0;
      const held = heldUntilMs > 0;
      if (held) acc.held += 1;

      const effectiveUsed = held ? 100 : clampPercent(w.used);
      if (kind === "c") {
        acc.amount += held ? Number(w.limit) : Math.max(0, Number(w.amount) || 0);
        acc.limit += Number(w.limit);
      } else if (kind === "b") {
        acc.balance += Number(w.balance) || 0;
      } else if (kind !== "u") {
        acc.usedSum += effectiveUsed;
      }

      // A window held by an exhausted longer one counts as 100% used, but its reset
      // belongs to the longer window so it never pollutes the shorter window's waves.
      if (held) continue;
      // An untouched window (0% used) is already full; its reset brings nothing back.
      if (effectiveUsed <= 0) continue;

      const rawResetMs = w.resetsAt ? Date.parse(w.resetsAt) : NaN;
      if (Number.isFinite(rawResetMs) && rawResetMs > nowMs) {
        acc.resetTimes.push({ ms: rawResetMs, used: effectiveUsed });
      } else {
        acc.unclockedUsedCount += 1;
      }
    }
  }

  const windows = [];
  for (const acc of byKey.values()) {
    if (acc.count === 0) continue;
    if (acc.kind === "u" && acc.count < read.length) continue;
    const base = {
      name: acc.sample.name,
      model: acc.sample.model || acc.sample.modelId || undefined,
      pool: acc.sample.pool || undefined,
      lane: acc.sample.lane || undefined,
      unit: acc.sample.unit || undefined,
      accounts: acc.count,
      stale: acc.stale,
      held: acc.held,
    };
    if (acc.kind === "u") {
      base.unlimited = true;
      base.used = 0;
      base.remaining = 100;
    } else if (acc.kind === "c") {
      const used = acc.limit > 0 ? Math.round((1000 * acc.amount) / acc.limit) / 10 : 0;
      base.amount = acc.amount;
      base.limit = acc.limit;
      base.used = clampPercent(used);
      base.remaining = clampPercent(100 - base.used);
    } else if (acc.kind === "b") {
      base.balance = acc.balance;
      base.used = 0;
      base.remaining = 100;
    } else {
      const used = Math.round((10 * acc.usedSum) / acc.count) / 10;
      base.used = clampPercent(used);
      base.remaining = clampPercent(100 - base.used);
      if (!poolAcrossPlans && plans.size > 1 && acc.plan) base.plan = acc.plan;
    }

    if (acc.resetTimes.length > 0) {
      const sorted = [...acc.resetTimes].sort((a, b) => a.ms - b.ms);
      const earliestMs = sorted[0].ms;
      const latestMs = sorted[sorted.length - 1].ms;
      const resetWaves = clusterResetWaves(sorted, acc.count, mergeWindowSecs);
      const firstWave = resetWaves[0];
      const resetCoverageComplete = acc.unclockedUsedCount === 0;
      const allResetsAligned =
        resetCoverageComplete && latestMs - earliestMs <= mergeWindowMs;

      base.soonestResetAt = firstWave.at;
      base.soonestResetCount = firstWave.count;
      base.soonestRestorePercent = firstWave.restorePercent;
      base.latestResetAt = new Date(latestMs).toISOString();
      base.averageResetAt = new Date(
        Math.round(sorted.reduce((sum, r) => sum + r.ms, 0) / sorted.length),
      ).toISOString();
      base.resetWaves = resetWaves;
      base.resetCoverageComplete = resetCoverageComplete;
      base.allResetsAligned = allResetsAligned;

      if (resetStrategy === "when-aligned") {
        if (allResetsAligned) {
          base.resetsAt = base.latestResetAt;
        }
      } else if (resetStrategy === "earliest") {
        base.resetsAt = base.soonestResetAt;
      } else if (resetStrategy === "latest") {
        if (resetCoverageComplete) {
          base.resetsAt = base.latestResetAt;
        }
      } else if (resetStrategy === "average") {
        base.resetsAt = base.averageResetAt;
      }
      // resetStrategy === "none" intentionally omits resetsAt.
    }

    windows.push(base);
  }

  return {
    total: list.length,
    readable: read.length,
    unknown,
    windows,
  };
}
