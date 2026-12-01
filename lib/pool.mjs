// Quota pooling helpers:
// - Accounts with errors or no windows are left out (counted as unknown, never 0%).
// - Cached readings (asOf) whose resetsAt has already passed are excluded as stale,
//   unless a fresh covering longer/broader window is exhausted and still holds them at 100%.
// - Any window covered by an exhausted longer-period or broader-scope window on the same
//   account counts as 100% used and suppresses short-period reset times that will not
//   restore usable quota.
// - Clusters nearby account reset timestamps into configurable "waves" (resetMergeWindowSecs).

const SECOND_MS = 1_000;
const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

export const EXHAUSTED_EPSILON = 1e-6;
export const DEFAULT_RESET_MERGE_WINDOW_SECS = 300;

const FIVE_HOUR_RE =
  /(?:^|[^a-z0-9.])5\s*-?\s*(?:hours?|hrs?|hr)\b|(?:^|[\s·:/(\[])5\s*h\b|\bfive[\s-]*hour\b|\bsession\b/i;
const THIRTY_DAY_RE =
  /(?:^|[^a-z0-9.])30\s*-?\s*days?\b|(?:^|[\s·:/(\[])30\s*d\b|\bmonthly\b|\bmonth\b/i;
const OVERALL_WEEKLY_RE =
  /^(?:7[\s-]*days?|7\s*d|weekly|week|all\s*models?(?:\s*[·:/-]\s*|\s*\(?\s*)?(?:7[\s-]*days?|7\s*d|weekly|week)\)?|(?:7[\s-]*days?|7\s*d|weekly|week)\s*[·:/-]\s*(?:all\s*models?|all|overall|total))$/i;
const EXTRA_OR_CREDIT_RE = /\bextra(?:\s*usage)?\b|\bcredits?\b|monthly\s*spend/i;
const SCOPED_WEEKLY_FWD_RE =
  /^(?:7[\s-]*days?|7\s*d|weekly|week)\b\s*(?:[·:/]|-\s*)\s*(.+)$/i;
const SCOPED_WEEKLY_REV_RE =
  /^(.+?)\s*(?:[·:/]|\s+-)\s*(?:7[\s-]*days?|7\s*d|weekly|week)\b$/i;
const GENERIC_OVERALL_SCOPE_RE = /^(?:all\s*models?|all|overall|total)$/i;
const GENERIC_STRUCTURED_NAME_RE =
  /^(?:all\s*models?|all|overall|total|primary|secondary|quota|usage|limit|default)$/i;

const MONTH_FULL_RE = /(?:^|[^a-z0-9.])(\d+)\s*-?\s*(?:months?|mos?|mons?)\b/i;
const WEEK_FULL_RE = /(?:^|[^a-z0-9.])(\d+)\s*-?\s*(?:weeks?|wks?)\b/i;
const WEEK_SHORT_RE = /(?:^|[\s·:/(\[])(\d+)\s*w\b/i;
const DAY_FULL_RE = /(?:^|[^a-z0-9.])(\d+)\s*-?\s*days?\b/i;
const DAY_SHORT_RE = /(?:^|[\s·:/(\[])(\d+)\s*d\b/i;
const HOUR_FULL_RE = /(?:^|[^a-z0-9.])(\d+)\s*-?\s*(?:hours?|hrs?|hr)\b/i;
const HOUR_SHORT_RE = /(?:^|[\s·:/(\[])(\d+)\s*h\b/i;
const MIN_FULL_RE = /(?:^|[^a-z0-9.])(\d+)\s*-?\s*(?:minutes?|mins?|min)\b/i;
const MIN_SHORT_RE = /(?:^|[\s·:/(\[])(\d+)\s*m\b(?!\s*[tT][oO][kK][eE][nN][sS]?\b)/;

const NAMED_FIVE_HOUR_RE = /\bfive[\s-]*hour\b|\bsession\b/i;
const NAMED_MONTHLY_RE = /\bmonthly\b|\bmonth\b/i;
const NAMED_WEEKLY_RE = /\bweekly\b|\bweek\b/i;
const NAMED_DAILY_RE = /\bdaily\b|\bper[\s-]*day\b/i;
const NAMED_HOURLY_RE = /\bhourly\b|\bper[\s-]*hour\b/i;

const PERIOD_TOKEN_SRC =
  "(?:\\d+\\s*-?\\s*(?:months?|mos?|mons?|weeks?|wks?|days?|hours?|hrs?|hr|minutes?|mins?|min)|\\d+\\s*[wWdDhHmM]|five[\\s-]*hour|session|hourly|daily|weekly|week|monthly|month)";
const PURE_PERIOD_RE = new RegExp(`^${PERIOD_TOKEN_SRC}$`, "i");
const SCOPED_PERIOD_FWD_RE = new RegExp(
  `^(${PERIOD_TOKEN_SRC})\\b\\s*(?:[·:/]|-\\s*)\\s*(.+)$`,
  "i",
);
const SCOPED_PERIOD_REV_RE = new RegExp(
  `^(.+?)\\s*(?:[·:/]|\\s+-)\\s*(${PERIOD_TOKEN_SRC})\\b$`,
  "i",
);

export function clampPercent(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(100, n));
}

function hasNumericValue(v) {
  return v != null && v !== "" && Number.isFinite(Number(v));
}

/**
 * Return effective used percentage (0-100) for percentage or counting (`amount`/`limit`) windows.
 */
export function getEffectiveWindowUsedPercent(win) {
  if (!win || win.text || win.unlimited || win.balance != null) return 0;
  const limit = Number(win.limit);
  if (Number.isFinite(limit) && limit > 0) {
    if (hasNumericValue(win.amount)) {
      return clampPercent((100 * Math.max(0, Number(win.amount))) / limit);
    }
    if (hasNumericValue(win.used)) {
      return clampPercent(win.used);
    }
    if (typeof win.remaining === "number" && Number.isFinite(win.remaining)) {
      return clampPercent(100 - win.remaining);
    }
    return 0;
  }
  if (hasNumericValue(win.used)) {
    return clampPercent(win.used);
  }
  if (typeof win.remaining === "number" && Number.isFinite(win.remaining)) {
    return clampPercent(100 - win.remaining);
  }
  return 0;
}

/**
 * Return true if a quota window is exhausted (0% remaining), tolerating floating-point drift.
 */
export function isWindowExhausted(win) {
  if (!win || win.text || win.unlimited || win.balance != null) return false;
  const limit = Number(win.limit);
  if (Number.isFinite(limit) && limit > 0) {
    if (hasNumericValue(win.amount)) {
      return Number(win.amount) / limit >= 1 - EXHAUSTED_EPSILON;
    }
    if (hasNumericValue(win.used)) {
      return clampPercent(win.used) >= 100 - EXHAUSTED_EPSILON;
    }
    if (typeof win.remaining === "number" && Number.isFinite(win.remaining)) {
      return win.remaining <= EXHAUSTED_EPSILON;
    }
    return false;
  }
  if (hasNumericValue(win.used)) {
    if (clampPercent(win.used) >= 100 - EXHAUSTED_EPSILON) return true;
    if (typeof win.remaining === "number" && Number.isFinite(win.remaining)) {
      return win.remaining <= EXHAUSTED_EPSILON;
    }
    return false;
  }
  if (typeof win.remaining === "number" && Number.isFinite(win.remaining)) {
    return win.remaining <= EXHAUSTED_EPSILON;
  }
  return false;
}

export function isFiveHourWindowName(name) {
  return FIVE_HOUR_RE.test(String(name || "").trim());
}

export function isOverallWeeklyWindowName(name) {
  return OVERALL_WEEKLY_RE.test(String(name || "").trim());
}

export function isMonthlyWindowName(name) {
  return THIRTY_DAY_RE.test(String(name || "").trim());
}

export function isExtraOrCreditWindowName(name) {
  return EXTRA_OR_CREDIT_RE.test(String(name || "").trim());
}

function isPurePeriodToken(text) {
  const s = String(text || "").trim();
  return Boolean(s) && PURE_PERIOD_RE.test(s) && parseSpanMsFromText(s) > 0;
}

export function extractScopedModelName(name) {
  const clean = String(name || "").trim();
  if (!clean || isOverallWeeklyWindowName(clean)) return null;
  const m = clean.match(SCOPED_WEEKLY_FWD_RE);
  if (m && m[1]?.trim()) {
    const scope = m[1].trim();
    return GENERIC_OVERALL_SCOPE_RE.test(scope) || isPurePeriodToken(scope) ? null : scope;
  }
  const rev = clean.match(SCOPED_WEEKLY_REV_RE);
  if (rev && rev[1]?.trim()) {
    const scope = rev[1].trim();
    return GENERIC_OVERALL_SCOPE_RE.test(scope) || isPurePeriodToken(scope) ? null : scope;
  }
  return null;
}

/**
 * Extract a scope label from any period-qualified window name (e.g. "Gemini · 5 hours",
 * "7 days · Sonnet", "Claude + GPT · 5 hours"), stripping generic overall phrases and
 * standalone period tokens.
 */
export function extractWindowScope(name) {
  const clean = String(name || "").trim();
  if (!clean) return null;
  const fwd = clean.match(SCOPED_PERIOD_FWD_RE);
  if (fwd && fwd[1] && fwd[2]?.trim() && parseSpanMsFromText(fwd[1]) > 0) {
    const scope = fwd[2].trim();
    if (!GENERIC_OVERALL_SCOPE_RE.test(scope) && !isPurePeriodToken(scope)) {
      return scope;
    }
  }
  const rev = clean.match(SCOPED_PERIOD_REV_RE);
  if (rev && rev[1]?.trim() && rev[2] && parseSpanMsFromText(rev[2]) > 0) {
    const scope = rev[1].trim();
    if (!GENERIC_OVERALL_SCOPE_RE.test(scope) && !isPurePeriodToken(scope)) {
      return scope;
    }
  }
  return null;
}

function parseSpanMsFromText(raw) {
  const s = String(raw || "").trim();
  if (!s) return 0;

  let m = s.match(MONTH_FULL_RE);
  if (m && Number(m[1]) > 0) return Number(m[1]) * 30 * DAY_MS;

  m = s.match(WEEK_FULL_RE) || s.match(WEEK_SHORT_RE);
  if (m && Number(m[1]) > 0) return Number(m[1]) * 7 * DAY_MS;

  m = s.match(DAY_FULL_RE) || s.match(DAY_SHORT_RE);
  if (m && Number(m[1]) > 0) return Number(m[1]) * DAY_MS;

  m = s.match(HOUR_FULL_RE) || s.match(HOUR_SHORT_RE);
  if (m && Number(m[1]) > 0) return Number(m[1]) * HOUR_MS;

  m = s.match(MIN_FULL_RE) || s.match(MIN_SHORT_RE);
  if (m && Number(m[1]) > 0) return Number(m[1]) * MINUTE_MS;

  if (NAMED_FIVE_HOUR_RE.test(s)) return 5 * HOUR_MS;
  if (NAMED_MONTHLY_RE.test(s)) return 30 * DAY_MS;
  if (NAMED_WEEKLY_RE.test(s)) return 7 * DAY_MS;
  if (NAMED_DAILY_RE.test(s)) return DAY_MS;
  if (NAMED_HOURLY_RE.test(s)) return HOUR_MS;
  return 0;
}

export function inferWindowSpanMs(win) {
  if (!win || typeof win !== "object" || win.text || win.unlimited || win.balance != null) {
    return 0;
  }

  const secField =
    win.limit_window_seconds ?? win.limitWindowSeconds ?? win.windowSeconds;
  if (secField != null && secField !== "") {
    const secs = Number(secField);
    if (Number.isFinite(secs) && secs > 0) return Math.round(secs * SECOND_MS);
  }

  const msField = win.spanMs ?? win.durationMs;
  if (msField != null && msField !== "") {
    const ms = Number(msField);
    if (Number.isFinite(ms) && ms > 0) return Math.round(ms);
  }

  for (const field of [win.window, win.period, win.name]) {
    if (typeof field !== "string" || !field.trim()) continue;
    const parsed = parseSpanMsFromText(field);
    if (parsed > 0) return parsed;
  }

  return 0;
}

/**
 * Unified window classifier shared by pool.mjs and adapter.mjs.
 */
export function classifyWindow(win) {
  const name = String(win?.name || "").trim();
  const pool = String(win?.pool || "").trim();
  const poolLower = pool.toLowerCase();
  const lane = String(win?.lane || "").trim();
  const model = String(win?.model || win?.modelId || "").trim();
  const spanMs = inferWindowSpanMs(win);
  const isExtra = isExtraOrCreditWindowName(name);
  const rawScoped = isExtra ? null : extractScopedModelName(name);
  const rawPeriodScope = isExtra ? null : extractWindowScope(name);
  // When duration comes purely from structured fields (e.g. `{ name: "Gemini", window: "5h" }`),
  // a non-generic window name identifies its pool/model scope so unrelated pools stay isolated.
  const structuredNameScope =
    !isExtra &&
    !rawPeriodScope &&
    !rawScoped &&
    spanMs > 0 &&
    name &&
    parseSpanMsFromText(name) === 0 &&
    !GENERIC_STRUCTURED_NAME_RE.test(name)
      ? name
      : null;

  // Pool-prefixed windows (e.g. `{ name: "Gemini · 7 days", pool: "Gemini" }`) represent
  // the overall cap for that pool, not a sub-model scope.
  const scopedModel =
    rawScoped && !(poolLower && rawScoped.toLowerCase() === poolLower) ? rawScoped : null;
  const rawCandidateScope = rawPeriodScope || structuredNameScope;
  const scope =
    rawCandidateScope && !(poolLower && rawCandidateScope.toLowerCase() === poolLower)
      ? rawCandidateScope
      : null;
  const modelScope = String(model || scope || scopedModel || "").trim().toLowerCase();
  const isScoped = Boolean(modelScope);
  return {
    name,
    pool,
    poolLower,
    lane,
    model,
    scope,
    modelScope,
    spanMs,
    isExtra,
    scopedModel,
    isScoped,
    isFiveHour: !isExtra && (spanMs > 0 ? spanMs === 5 * HOUR_MS : isFiveHourWindowName(name)),
    isOverallWeekly:
      !isExtra &&
      !isScoped &&
      !scopedModel &&
      !scope &&
      (spanMs > 0
        ? spanMs === 7 * DAY_MS
        : isOverallWeeklyWindowName(name) ||
          (Boolean(poolLower) && Boolean(rawScoped) && rawScoped.toLowerCase() === poolLower)),
    isMonthly: !isExtra && (spanMs > 0 ? spanMs === 30 * DAY_MS : isMonthlyWindowName(name)),
  };
}

export function isStaleWindow(quota, win, nowMs = Date.now()) {
  if (!quota?.asOf || !win?.resetsAt) return false;
  const resetMs = Date.parse(win.resetsAt);
  return Number.isFinite(resetMs) && resetMs <= nowMs;
}

/**
 * Evaluate whether `otherMeta` covers `winMeta` in pool/model scope.
 * Returns `{ covers: boolean, sameEffectiveScope: boolean }`.
 */
function matchScopeCoverage(otherMeta, winMeta) {
  if (otherMeta.lane !== winMeta.lane) {
    return { covers: false, sameEffectiveScope: false };
  }

  // Case 1: Both specify a pool -> require case-insensitive pool match and modelScope coverage.
  if (otherMeta.poolLower && winMeta.poolLower) {
    if (otherMeta.poolLower !== winMeta.poolLower) {
      return { covers: false, sameEffectiveScope: false };
    }
    if (otherMeta.modelScope && otherMeta.modelScope !== winMeta.modelScope) {
      return { covers: false, sameEffectiveScope: false };
    }
    return {
      covers: true,
      sameEffectiveScope: otherMeta.modelScope === winMeta.modelScope,
    };
  }

  // Case 2: Only blocker specifies a pool -> aligns only when blocker is overall for its pool
  // and target's extracted scope matches that pool (never blocks unrelated pools or global).
  if (otherMeta.poolLower && !winMeta.poolLower) {
    if (!otherMeta.modelScope && winMeta.modelScope === otherMeta.poolLower) {
      return { covers: true, sameEffectiveScope: true };
    }
    return { covers: false, sameEffectiveScope: false };
  }

  // Case 3: Only target specifies a pool -> aligns only when blocker's extracted scope matches
  // target's pool (representing the overall cap for that pool).
  if (!otherMeta.poolLower && winMeta.poolLower) {
    if (otherMeta.modelScope === winMeta.poolLower) {
      return { covers: true, sameEffectiveScope: !winMeta.modelScope };
    }
    return { covers: false, sameEffectiveScope: false };
  }

  // Case 4: Neither specifies a pool -> overall blocker covers all; scoped blocker matches exact scope.
  if (otherMeta.modelScope && otherMeta.modelScope !== winMeta.modelScope) {
    return { covers: false, sameEffectiveScope: false };
  }
  return {
    covers: true,
    sameEffectiveScope: otherMeta.modelScope === winMeta.modelScope,
  };
}

/**
 * Evaluate whether `win` is currently blocked by any exhausted longer-period or broader-scope
 * window on the same account (matching pool/lane and covering modelScope).
 * Accepts either a full quota object `{ asOf, windows }` or a raw `windows` array.
 */
export function evaluateWindowBlocking(quotaOrWindows, win, nowMs = Date.now()) {
  const empty = {
    blocked: false,
    blockerResetUnknown: false,
    maxBlockerResetMs: 0,
    blockerName: "",
  };
  if (!win || win.text || win.unlimited || win.balance != null) return empty;
  const winMeta = classifyWindow(win);
  if (winMeta.isExtra || winMeta.spanMs <= 0) return empty;

  const isQuotaObj = Boolean(
    quotaOrWindows && !Array.isArray(quotaOrWindows) && typeof quotaOrWindows === "object",
  );
  const quota = isQuotaObj ? quotaOrWindows : null;
  const windows = isQuotaObj ? quotaOrWindows.windows : quotaOrWindows;

  let blocked = false;
  let blockerResetUnknown = false;
  let maxBlockerResetMs = 0;
  let blockerName = "";

  for (const other of windows || []) {
    if (!other || other === win || other.text || other.unlimited || other.balance != null) {
      continue;
    }
    if (quota && isStaleWindow(quota, other, nowMs)) continue;

    const otherMeta = classifyWindow(other);
    if (otherMeta.isExtra || otherMeta.spanMs <= 0) continue;

    const { covers, sameEffectiveScope } = matchScopeCoverage(otherMeta, winMeta);
    if (!covers) continue;

    // Coverage hierarchy: strictly longer period (e.g. 30d -> 7d -> 24h -> 5h), or
    // same period with strictly broader scope (e.g. overall 7d -> "7 days · Sonnet").
    const isLonger = otherMeta.spanMs > winMeta.spanMs;
    const isBroaderSameSpan = otherMeta.spanMs === winMeta.spanMs && !sameEffectiveScope;
    if (!isLonger && !isBroaderSameSpan) continue;

    if (!isWindowExhausted(other)) continue;

    const otherReset = other.resetsAt ? Date.parse(other.resetsAt) : NaN;
    if (Number.isFinite(otherReset) && otherReset <= nowMs) {
      continue;
    }

    blocked = true;
    if (Number.isFinite(otherReset)) {
      if (otherReset > maxBlockerResetMs) {
        maxBlockerResetMs = otherReset;
        blockerName = otherMeta.name || blockerName;
      }
    } else {
      blockerResetUnknown = true;
      if (!blockerName) blockerName = otherMeta.name;
    }
  }

  return {
    blocked,
    blockerResetUnknown,
    maxBlockerResetMs,
    blockerName,
  };
}

/**
 * Determine whether a blocked window's own `resetsAt` should be suppressed because
 * resetting it will not restore usable quota (either the blocker resets later/unknown,
 * or this window still has unspent quota so recovery happens at the earlier blocker reset).
 */
export function shouldSuppressBlockedReset(
  win,
  blockInfo,
  options = {},
  nowMs = Date.now(),
) {
  if (!blockInfo?.blocked) return false;
  const stale = typeof options === "boolean" ? options : Boolean(options?.stale);
  if (stale || blockInfo.blockerResetUnknown) return true;
  const winResetMs = win?.resetsAt ? Date.parse(win.resetsAt) : NaN;
  if (!Number.isFinite(winResetMs) || winResetMs <= nowMs) return true;
  if (blockInfo.maxBlockerResetMs >= winResetMs) return true;
  if (!isWindowExhausted(win)) return true;
  return false;
}

/**
 * Returns the latest blocking reset timestamp (ms) when `win` is blocked by a longer/broader
 * exhausted window with a known future reset time; otherwise returns 0.
 */
export function blockingLongerWindowResetMs(quotaOrWindows, win, nowMs = Date.now()) {
  const info = evaluateWindowBlocking(quotaOrWindows, win, nowMs);
  return info.blocked ? info.maxBlockerResetMs : 0;
}

export function isHeldByLongerWindow(quotaOrWindows, win, nowMs = Date.now()) {
  return evaluateWindowBlocking(quotaOrWindows, win, nowMs).blocked;
}

/**
 * Produce annotated window copies for single-account UI display without mutating input windows.
 */
export function annotateAccountWindows(quota, nowMs = Date.now()) {
  const rawWindows = Array.isArray(quota?.windows) ? quota.windows : [];
  return rawWindows.map((w) => {
    if (!w || typeof w !== "object") return w;
    if (w.text || w.unlimited || w.balance != null) return { ...w };
    const stale = isStaleWindow(quota, w, nowMs);
    const blockInfo = evaluateWindowBlocking(quota, w, nowMs);
    if (!blockInfo.blocked) return { ...w };
    const resetSuppressed = shouldSuppressBlockedReset(w, blockInfo, { stale }, nowMs);
    return {
      ...w,
      held: true,
      effectiveUsed: 100,
      effectiveRemaining: 0,
      ...(blockInfo.blockerName ? { blockedBy: blockInfo.blockerName } : {}),
      ...(resetSuppressed ? { displayResetsAt: null } : {}),
    };
  });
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
  { alreadySorted = false } = {},
) {
  if (!Array.isArray(resetTimes) || resetTimes.length === 0) return [];
  const windowMs = Math.max(0, Number(mergeWindowSecs) || 0) * SECOND_MS;
  const sorted = alreadySorted ? resetTimes : [...resetTimes].sort((a, b) => a.ms - b.ms);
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
            : w.used != null || typeof w.remaining === "number"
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
        inferWindowSpanMs(w) || "",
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

      const stale = isStaleWindow(q, w, nowMs);
      const blockInfo =
        kind !== "u" && kind !== "b" ? evaluateWindowBlocking(q, w, nowMs) : null;
      const held = Boolean(blockInfo?.blocked);

      // Only drop a stale cached reading when no fresh covering longer/broader window
      // holds it at 100%; otherwise keep it in the pool denominator as held (0% available).
      if (stale && !held) {
        acc.stale += 1;
        continue;
      }

      acc.count += 1;
      if (held) acc.held += 1;

      const rawUsed = stale ? 0 : getEffectiveWindowUsedPercent(w);
      const effectiveUsed = held ? 100 : rawUsed;
      if (kind === "c") {
        acc.amount += held ? Number(w.limit) : Math.max(0, Number(w.amount) || 0);
        acc.limit += Number(w.limit);
      } else if (kind === "b") {
        acc.balance += Number(w.balance) || 0;
      } else if (kind !== "u") {
        acc.usedSum += effectiveUsed;
      }

      // Expired reset timestamps on stale-but-held windows must never enter reset waves.
      if (stale) continue;
      // Suppress shorter-window resets that cannot restore usable quota while blocked.
      if (held && shouldSuppressBlockedReset(w, blockInfo, { stale }, nowMs)) continue;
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
      ...(acc.sample.window !== undefined ? { window: acc.sample.window } : {}),
      ...(acc.sample.period !== undefined ? { period: acc.sample.period } : {}),
      ...(acc.sample.windowSeconds !== undefined ? { windowSeconds: acc.sample.windowSeconds } : {}),
      ...(acc.sample.limitWindowSeconds !== undefined
        ? { limitWindowSeconds: acc.sample.limitWindowSeconds }
        : {}),
      ...(acc.sample.limit_window_seconds !== undefined
        ? { limit_window_seconds: acc.sample.limit_window_seconds }
        : {}),
      ...(acc.sample.durationMs !== undefined ? { durationMs: acc.sample.durationMs } : {}),
      ...(acc.sample.spanMs !== undefined ? { spanMs: acc.sample.spanMs } : {}),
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
      const sorted = acc.resetTimes.sort((a, b) => a.ms - b.ms);
      const earliestMs = sorted[0].ms;
      const latestMs = sorted[sorted.length - 1].ms;
      const resetWaves = clusterResetWaves(sorted, acc.count, mergeWindowSecs, {
        alreadySorted: true,
      });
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
