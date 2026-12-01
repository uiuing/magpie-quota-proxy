// Maps Magpie multi-account quota snapshots + account enabled states into
// official vendor API response payloads (Claude, Codex/ChatGPT, Gemini CLI, Antigravity, Grok).

import { commonText } from "./i18n.mjs";
import {
  annotateAccountWindows,
  clampPercent,
  classifyWindow,
  DEFAULT_RESET_MERGE_WINDOW_SECS,
  evaluateWindowBlocking,
  extractScopedModelName,
  getEffectiveWindowUsedPercent,
  inferWindowSpanMs,
  isExtraOrCreditWindowName,
  isFiveHourWindowName,
  isMonthlyWindowName,
  isOverallWeeklyWindowName,
  isStaleWindow,
  shouldSuppressBlockedReset,
  summarizeProviderQuotas,
} from "./pool.mjs";
import { getRuleByProvider, PROVIDER_RULES } from "./rules.mjs";

const FIVE_HOUR_SECS = 5 * 3600;
const SEVEN_DAY_SECS = 7 * 86400;
const THIRTY_DAY_SECS = 30 * 86400;

const PROVIDER_MAP = new Map([
  ["claude", "claude"],
  ["codex", "codex"],
  ["chatgpt", "codex"],
  ["gemini", "gemini"],
  ["antigravity", "antigravity"],
  ["agy", "antigravity"],
  ["agy-cli", "antigravity"],
  ["grok", "grok"],
  ["xai", "grok"],
]);

export function mapProvider(rawProvider) {
  const norm = String(rawProvider || "").trim().toLowerCase();
  return PROVIDER_MAP.get(norm) || null;
}

export function normalizeCodexPlan(plan) {
  const p = String(plan || "").trim().toLowerCase();
  if (!p) return undefined;
  if (p.includes("enterprise")) return "enterprise";
  if (p.includes("business")) return "business";
  if (p.includes("team")) return "team";
  if (p.includes("pro")) return "pro";
  if (p.includes("plus")) return "plus";
  if (p.includes("go")) return "go";
  if (p.includes("free")) return "free";
  return p;
}

function accountDisplayLabel(q, lang = "en") {
  const user = String(q?.user || "").trim();
  const alias = String(q?.alias || "").trim();
  const seat = String(q?.seat || "").trim();
  const from = String(q?.from || "").trim();
  const base = user || alias || seat || String(q?.name || q?.provider || "account").trim();
  return from ? commonText(lang, "from", { base, from }) : base;
}

/**
 * Build an index of Magpie `/v1/magpie/accounts` states so accounts disabled in Magpie
 * (`on === false`) are excluded from pooled quota calculation.
 */
function buildAccountStatusIndex(rawAccounts, filterProvider = null) {
  const list = Array.isArray(rawAccounts) ? rawAccounts : [];
  const byPinOrId = new Map();
  const byProviderUser = new Map();

  for (const a of list) {
    if (!a || typeof a !== "object") continue;
    const canonical = mapProvider(a.provider);
    if (!canonical) continue;
    if (filterProvider && canonical !== filterProvider) continue;
    const isOn = a.on !== false;

    if (a.pin) {
      byPinOrId.set(`pin:${String(a.pin).trim().toLowerCase()}`, isOn);
    }
    if (a.id) {
      byPinOrId.set(`id:${canonical}:${String(a.id).trim().toLowerCase()}`, isOn);
    }

    for (const field of [a.user, a.label, a.alias]) {
      const norm = String(field || "").trim().toLowerCase();
      if (!norm) continue;
      const key = `${canonical}:${norm}`;
      let rec = byProviderUser.get(key);
      if (!rec) {
        rec = { enabled: 0, disabled: 0 };
        byProviderUser.set(key, rec);
      }
      if (isOn) rec.enabled += 1;
      else rec.disabled += 1;
    }
  }

  return { byPinOrId, byProviderUser };
}

function resolveQuotaAccountStatus(q, canonical, index) {
  if (q?.on === false || q?.disabled === true) {
    return { disabledInMagpie: true, accountStatusUnknown: false };
  }
  if (q?.on === true || q?.disabled === false) {
    return { disabledInMagpie: false, accountStatusUnknown: false };
  }
  // When `/v1/magpie/accounts` is unsupported or transiently unavailable on cold start,
  // fail open pragmatically (inline `on`/`disabled` flags above are still respected).
  if (!index) {
    return { disabledInMagpie: false, accountStatusUnknown: false };
  }

  if (q.pin) {
    const hit = index.byPinOrId.get(`pin:${String(q.pin).trim().toLowerCase()}`);
    if (hit !== undefined) return { disabledInMagpie: !hit, accountStatusUnknown: false };
  }
  if (q.id) {
    const hit = index.byPinOrId.get(`id:${canonical}:${String(q.id).trim().toLowerCase()}`);
    if (hit !== undefined) return { disabledInMagpie: !hit, accountStatusUnknown: false };
  }

  // Only mark disabled by user/alias match if all matching entries in `/v1/magpie/accounts`
  // are disabled (prevents accidentally hiding an enabled duplicate-email account).
  for (const field of [q.user, q.alias, q.seat]) {
    const norm = String(field || "").trim().toLowerCase();
    if (!norm) continue;
    const rec = index.byProviderUser.get(`${canonical}:${norm}`);
    if (rec && rec.disabled > 0 && rec.enabled === 0) {
      return { disabledInMagpie: true, accountStatusUnknown: false };
    }
  }
  return { disabledInMagpie: false, accountStatusUnknown: false };
}

function buildLegacyAccountIdentity(canonical, q) {
  return [
    canonical,
    String(q.user || q.alias || q.seat || q.name || "default").trim().toLowerCase(),
    String(q.from || "").trim().toLowerCase(),
  ].join(":");
}

/**
 * Inspect Magpie's `/v1/magpie/quotas` + `/v1/magpie/accounts` arrays and assign
 * deterministic account keys for supported proxy providers.
 * Prefers stable `pin` / `id` keys when available so selection never drifts on reorder.
 */
export function classifyMagpieQuotas(
  rawQuotas,
  rawAccounts = null,
  { lang = "en", providerFilter = null, accountsStatus = "" } = {},
) {
  const list = Array.isArray(rawQuotas) ? rawQuotas : [];
  const accountIndex = Array.isArray(rawAccounts)
    ? buildAccountStatusIndex(rawAccounts, providerFilter)
    : null;
  const seenKey = new Map();
  const legacyCounts = new Map();
  const proxyAccounts = [];
  const otherAccounts = [];

  for (const q of list) {
    if (!q || typeof q !== "object") continue;
    const canonical = mapProvider(q.provider);
    const isBalance = String(q.kind || "").toLowerCase() === "balance";

    if (!canonical || isBalance) {
      if (!providerFilter) otherAccounts.push(q);
      continue;
    }
    if (providerFilter && canonical !== providerFilter) continue;

    const legacyIdentity = buildLegacyAccountIdentity(canonical, q);
    legacyCounts.set(legacyIdentity, (legacyCounts.get(legacyIdentity) || 0) + 1);

    const pinNorm = String(q.pin || "").trim().toLowerCase();
    const idNorm = String(q.id || "").trim().toLowerCase();
    let baseKey;
    let usesStableKey = false;
    if (pinNorm) {
      baseKey = `${canonical}:pin:${pinNorm}`;
      usesStableKey = true;
    } else if (idNorm) {
      baseKey = `${canonical}:id:${idNorm}`;
      usesStableKey = true;
    } else {
      baseKey = legacyIdentity;
    }

    const count = (seenKey.get(baseKey) || 0) + 1;
    seenKey.set(baseKey, count);
    const key = count === 1 ? baseKey : `${baseKey}#${count}`;
    const plan = String(q.plan || "").trim();
    const { disabledInMagpie, accountStatusUnknown } = resolveQuotaAccountStatus(
      q,
      canonical,
      accountIndex,
      accountsStatus,
    );

    proxyAccounts.push({
      key,
      legacyIdentity,
      usesStableKey,
      legacyKey: null,
      canonical,
      plan,
      displayLabel: accountDisplayLabel(q, lang),
      disabledInMagpie,
      accountStatusUnknown,
      quota: q,
    });
  }

  // Attach legacyKey ONLY when unambiguous (no duplicate provider:user:from identity).
  for (const item of proxyAccounts) {
    if (item.usesStableKey && legacyCounts.get(item.legacyIdentity) === 1) {
      item.legacyKey = item.legacyIdentity;
    }
    delete item.legacyIdentity;
    delete item.usesStableKey;
  }

  return { proxyAccounts, otherAccounts };
}

export function buildSelectionSets(config) {
  return {
    selectionMode: config?.selectionMode || "all-except",
    selectedSet: new Set(config?.selectedAccounts || []),
    excludedSet: new Set(config?.excludedAccounts || []),
  };
}

export function isAccountSelected(item, config, prebuiltSets = null) {
  if (!item || item.disabledInMagpie || item.accountStatusUnknown) return false;
  const enabledProviders = config?.enabledProviders || {};
  if (enabledProviders[item.canonical] !== true) return false;

  const selectionMode = prebuiltSets?.selectionMode || config?.selectionMode || "all-except";
  const selectedSet = prebuiltSets?.selectedSet || new Set(config?.selectedAccounts || []);
  const excludedSet = prebuiltSets?.excludedSet || new Set(config?.excludedAccounts || []);

  const isExcluded =
    excludedSet.has(item.key) || (item.legacyKey ? excludedSet.has(item.legacyKey) : false);
  if (isExcluded) return false;

  if (selectionMode === "only-selected") {
    return (
      selectedSet.has(item.key) || (item.legacyKey ? selectedSet.has(item.legacyKey) : false)
    );
  }

  // Default: "all-except" (new accounts auto-included unless explicitly excluded).
  return true;
}

function toIsoOrNull(value) {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

function toUnixSecondsOrNull(value) {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && ms > 0 ? Math.floor(ms / 1000) : null;
}

function freshWindowsOf(q, nowMs) {
  const raw = Array.isArray(q?.windows) ? q.windows : [];
  if (q?.pooled) {
    return raw.filter((w) => w && !w.text && !w.lane && !isStaleWindow(q, w, nowMs));
  }
  const out = [];
  for (const w of raw) {
    if (!w || w.text || w.lane) continue;
    const stale = isStaleWindow(q, w, nowMs);
    const blockInfo = evaluateWindowBlocking(q, w, nowMs);
    if (stale && !blockInfo.blocked) continue;
    if (!blockInfo.blocked) {
      out.push(w);
      continue;
    }
    const suppressReset = shouldSuppressBlockedReset(w, blockInfo, { stale }, nowMs);
    out.push({
      ...w,
      used: 100,
      remaining: 0,
      ...(Number(w.limit) > 0 ? { amount: Number(w.limit) } : {}),
      ...(suppressReset ? { resetsAt: null } : {}),
    });
  }
  return out;
}

export function buildClaudeUsagePayload(q, nowMs = Date.now()) {
  const windows = freshWindowsOf(q, nowMs);
  let fiveHour = null;
  let sevenDay = null;
  const limits = [];
  let extraUsage = null;

  for (const w of windows) {
    const name = String(w.name || "").trim();
    const used = getEffectiveWindowUsedPercent(w);
    const resetsAt = toIsoOrNull(w.resetsAt);

    if (isExtraOrCreditWindowName(name)) {
      extraUsage = {
        is_enabled: true,
        monthly_limit: Number(w.limit) > 0 ? Number(w.limit) : null,
        used_credits: Number(w.amount) >= 0 && Number(w.limit) > 0 ? Number(w.amount) : null,
        utilization: used,
      };
      continue;
    }

    if (!fiveHour && isFiveHourWindowName(name)) {
      fiveHour = { utilization: used, resets_at: resetsAt };
      continue;
    }

    if (!sevenDay && isOverallWeeklyWindowName(name)) {
      sevenDay = { utilization: used, resets_at: resetsAt };
      continue;
    }

    const scoped = extractScopedModelName(name);
    if (scoped) {
      limits.push({
        kind: "weekly_scoped",
        percent: used,
        resets_at: resetsAt,
        scope: { model: { display_name: scoped } },
      });
    }
  }

  return {
    ...(fiveHour ? { five_hour: fiveHour } : {}),
    ...(sevenDay ? { seven_day: sevenDay } : {}),
    ...(limits.length > 0 ? { limits } : {}),
    ...(extraUsage ? { extra_usage: extraUsage } : {}),
  };
}

function inferCodexLimitWindowSeconds(win, slotFallback) {
  const spanMs = inferWindowSpanMs(win);
  if (spanMs > 0) return Math.max(1, Math.round(spanMs / 1000));
  const name = String(win?.name || "").trim();
  if (isMonthlyWindowName(name)) return THIRTY_DAY_SECS;
  if (isOverallWeeklyWindowName(name) || /week|7[\s-]*d/i.test(name)) return SEVEN_DAY_SECS;
  if (isFiveHourWindowName(name)) return FIVE_HOUR_SECS;
  return slotFallback;
}

function makeCodexWindowSnapshot(win, nowMs, slotFallback) {
  const usedPercent = Math.round(clampPercent(getEffectiveWindowUsedPercent(win)));
  const limitWindowSeconds = inferCodexLimitWindowSeconds(win, slotFallback);
  const resetAt = toUnixSecondsOrNull(win?.resetsAt);
  const entry = {
    used_percent: usedPercent,
    limit_window_seconds: limitWindowSeconds,
  };
  if (resetAt !== null) {
    entry.reset_at = resetAt;
    entry.reset_after_seconds = Math.max(0, Math.round(resetAt - nowMs / 1000));
  }
  return entry;
}

export function buildCodexUsagePayload(q, nowMs = Date.now()) {
  const windows = freshWindowsOf(q, nowMs);
  let primary = null;
  let secondary = null;

  for (const w of windows) {
    const meta = classifyWindow(w);
    if (meta.isExtra) continue;

    if (!primary && (meta.isFiveHour || meta.isMonthly)) {
      primary = makeCodexWindowSnapshot(
        w,
        nowMs,
        meta.isMonthly ? THIRTY_DAY_SECS : FIVE_HOUR_SECS,
      );
    } else if (!secondary && (meta.isOverallWeekly || /week|7[\s-]*d/i.test(meta.name))) {
      secondary = makeCodexWindowSnapshot(w, nowMs, SEVEN_DAY_SECS);
    } else if (!primary) {
      primary = makeCodexWindowSnapshot(w, nowMs, FIVE_HOUR_SECS);
    } else if (!secondary) {
      secondary = makeCodexWindowSnapshot(w, nowMs, SEVEN_DAY_SECS);
    }
  }

  const limitReached = Boolean(
    (primary && primary.used_percent >= 100) || (secondary && secondary.used_percent >= 100),
  );
  const allowed = !limitReached;
  const planType = normalizeCodexPlan(q?.plan);
  return {
    ...(planType ? { plan_type: planType } : {}),
    rate_limit: {
      allowed,
      limit_reached: limitReached,
      primary_window: primary,
      secondary_window: secondary,
    },
  };
}

export function buildGrokUsagePayload(q, nowMs = Date.now()) {
  const windows = freshWindowsOf(q, nowMs);
  const win = windows[0];
  if (!win) {
    return { config: {} };
  }

  const name = String(win.name || "").trim();
  const weekly = /week|7[\s-]*d/i.test(name);
  const monthly = /month|30[\s-]*d/i.test(name);
  const type = weekly
    ? "USAGE_PERIOD_TYPE_WEEKLY"
    : monthly
      ? "USAGE_PERIOD_TYPE_MONTHLY"
      : "USAGE_PERIOD_TYPE_CUSTOM";

  const endMs = win.resetsAt ? Date.parse(win.resetsAt) : NaN;
  const period = { type };
  if (Number.isFinite(endMs)) {
    period.end = new Date(endMs).toISOString();
    const durationMs =
      inferWindowSpanMs(win) ||
      (weekly ? 7 * 86_400_000 : monthly ? 30 * 86_400_000 : 0);
    if (durationMs > 0) {
      period.start = new Date(endMs - durationMs).toISOString();
    } else if (endMs > nowMs) {
      period.start = new Date(nowMs).toISOString();
    }
  }

  return {
    config: {
      creditUsagePercent: getEffectiveWindowUsedPercent(win),
      currentPeriod: period,
    },
  };
}

function remainingFractionFromUsed(used) {
  const frac = Math.max(0, Math.min(1, (100 - clampPercent(used)) / 100));
  return Math.round(frac * 10000) / 10000;
}

export function buildGeminiQuotaPayload(q, nowMs = Date.now()) {
  const windows = freshWindowsOf(q, nowMs);
  const buckets = windows.map((w, index) => {
    const modelId =
      String(w.modelId ?? "").trim() ||
      String(w.model ?? "").trim() ||
      String(w.name ?? "").trim() ||
      `gemini-bucket-${index + 1}`;
    const remainingFraction = remainingFractionFromUsed(getEffectiveWindowUsedPercent(w));
    const resetTime = toIsoOrNull(w.resetsAt);
    return {
      modelId,
      remainingFraction,
      ...(resetTime ? { resetTime } : {}),
      tokenType: "REQUESTS",
    };
  });
  return { buckets };
}

function resolveAntigravityWindowKind(w) {
  const spanMs = inferWindowSpanMs(w);
  if (spanMs === SEVEN_DAY_SECS * 1000) return "weekly";
  if (spanMs === FIVE_HOUR_SECS * 1000) return "5h";
  if (spanMs > 0) return "";
  const combined = `${w.pool || ""} ${w.name || ""} ${w.window || ""} ${w.period || ""}`.toLowerCase();
  if (/week|7[\s-]*d/.test(combined)) return "weekly";
  if (/5[\s-]*h|five.?hour|session/.test(combined)) return "5h";
  return "";
}

function deriveAntigravityBucketId(w, index, windowKind = resolveAntigravityWindowKind(w)) {
  const pool = String(w.pool || "").toLowerCase();
  const name = String(w.name || "").toLowerCase();
  const combined = `${pool} ${name}`;
  const suffix = windowKind || `slot-${index}`;

  if (combined.includes("argon")) return `gemini-argon-${suffix}`;
  if (combined.includes("carbon")) return `gemini-carbon-${suffix}`;
  if (combined.includes("gemini")) return `gemini-${suffix}`;
  if (combined.includes("claude") || combined.includes("gpt") || combined.includes("3p")) {
    return `3p-${suffix}`;
  }

  const slug = combined
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return slug ? `${slug}-${suffix}` : `bucket-${index}`;
}

export function buildAntigravitySummaryPayload(q, nowMs = Date.now()) {
  const windows = freshWindowsOf(q, nowMs);
  const seenIds = new Map();
  const buckets = windows.map((w, index) => {
    const windowKind = resolveAntigravityWindowKind(w);
    const remainingFraction = remainingFractionFromUsed(getEffectiveWindowUsedPercent(w));
    const resetTime = toIsoOrNull(w.resetsAt);
    const baseId = deriveAntigravityBucketId(w, index, windowKind);
    const seenCount = (seenIds.get(baseId) || 0) + 1;
    seenIds.set(baseId, seenCount);
    const bucketId = seenCount === 1 ? baseId : `${baseId}-${seenCount}`;
    const displayName =
      String(w.pool ?? "").trim() || String(w.name ?? "").trim() || `Bucket ${index + 1}`;

    return {
      bucketId,
      displayName,
      ...(windowKind ? { window: windowKind } : {}),
      remainingFraction,
      ...(resetTime ? { resetTime } : {}),
    };
  });

  return { buckets };
}

function payloadHasUsableData(provider, payload) {
  if (!payload || typeof payload !== "object") return false;
  if (provider === "claude") {
    return Boolean(
      payload.five_hour ||
        payload.seven_day ||
        (Array.isArray(payload.limits) && payload.limits.length > 0) ||
        payload.extra_usage,
    );
  }
  if (provider === "codex") {
    return Boolean(payload.rate_limit?.primary_window || payload.rate_limit?.secondary_window);
  }
  if (provider === "gemini" || provider === "antigravity") {
    return Array.isArray(payload.buckets) && payload.buckets.length > 0;
  }
  if (provider === "grok") {
    return typeof payload.config?.creditUsagePercent === "number";
  }
  return false;
}

function formatCodexWindowLabel(win, fallback) {
  const secs = Number(win?.limit_window_seconds);
  if (!Number.isFinite(secs) || secs <= 0) return fallback;
  if (secs >= 25 * 86400) return `${Math.round(secs / 86400)}d`;
  if (secs >= 86400 && secs % 86400 === 0) return `${secs / 86400}d`;
  if (secs >= 3600 && secs % 3600 === 0) return `${secs / 3600}h`;
  if (secs >= 60 && secs % 60 === 0) return `${secs / 60}m`;
  return fallback;
}

export function formatQuotaSummary(provider, payload, readableCount) {
  const parts = [];
  if (provider === "claude") {
    if (payload.five_hour) {
      parts.push(`5h ${Math.round(100 - clampPercent(payload.five_hour.utilization))}%`);
    }
    if (payload.seven_day) {
      parts.push(`7d ${Math.round(100 - clampPercent(payload.seven_day.utilization))}%`);
    }
  } else if (provider === "codex") {
    if (payload.rate_limit?.primary_window) {
      const p = payload.rate_limit.primary_window;
      parts.push(`${formatCodexWindowLabel(p, "5h")} ${Math.round(100 - clampPercent(p.used_percent))}%`);
    }
    if (payload.rate_limit?.secondary_window) {
      const s = payload.rate_limit.secondary_window;
      parts.push(`${formatCodexWindowLabel(s, "7d")} ${Math.round(100 - clampPercent(s.used_percent))}%`);
    }
  } else if (provider === "gemini") {
    const buckets = Array.isArray(payload.buckets) ? payload.buckets : [];
    for (const b of buckets.slice(0, 2)) {
      const pct = Math.round(Math.max(0, Math.min(1, Number(b.remainingFraction) || 0)) * 100);
      parts.push(`${b.modelId || "model"} ${pct}%`);
    }
    if (buckets.length > 2) parts.push(`+${buckets.length - 2}`);
  } else if (provider === "antigravity") {
    const buckets = Array.isArray(payload.buckets) ? payload.buckets : [];
    for (const b of buckets.slice(0, 2)) {
      const pct = Math.round(Math.max(0, Math.min(1, Number(b.remainingFraction) || 0)) * 100);
      const label = b.window
        ? `${b.displayName || b.bucketId} ${b.window}`
        : b.displayName || b.bucketId || "bucket";
      parts.push(`${label} ${pct}%`);
    }
    if (buckets.length > 2) parts.push(`+${buckets.length - 2}`);
  } else if (provider === "grok") {
    if (typeof payload.config?.creditUsagePercent === "number") {
      parts.push(`credits ${Math.round(100 - clampPercent(payload.config.creditUsagePercent))}%`);
    }
  }
  const head = parts.join(" · ");
  return head ? `${head} (${readableCount})` : `${readableCount} acct`;
}

function pickRepresentativePlan(selectedItems) {
  const plans = selectedItems.map((x) => String(x.plan || "").trim()).filter(Boolean);
  if (plans.length === 0) return "";
  const unique = new Set(plans.map((p) => p.toLowerCase()));
  if (unique.size === 1) return plans[0];
  // Prefer highest tier if mixed (enterprise > business > team > max > pro > plus > free)
  const order = ["enterprise", "business", "team", "max", "pro", "plus", "go", "free"];
  for (const tier of order) {
    const hit = plans.find((p) => p.toLowerCase().includes(tier));
    if (hit) return hit;
  }
  return plans[0];
}

function buildPayloadForProvider(provider, syntheticQuota, nowMs) {
  if (provider === "claude") return buildClaudeUsagePayload(syntheticQuota, nowMs);
  if (provider === "codex") return buildCodexUsagePayload(syntheticQuota, nowMs);
  if (provider === "gemini") return buildGeminiQuotaPayload(syntheticQuota, nowMs);
  if (provider === "antigravity") return buildAntigravitySummaryPayload(syntheticQuota, nowMs);
  if (provider === "grok") return buildGrokUsagePayload(syntheticQuota, nowMs);
  return null;
}

function buildSingleProviderSnapshot(
  rule,
  all,
  config,
  nowMs,
  selectionSets,
  { includeAccountDetails = true } = {},
) {
  const enabledInConfig = config?.enabledProviders?.[rule.provider] === true;
  const resetStrategy = config?.pooledResetStrategy || "latest";
  const resetMergeWindowSecs =
    config?.resetMergeWindowSecs ?? DEFAULT_RESET_MERGE_WINDOW_SECS;

  // Evaluate account selection even when provider switch is toggled off so UI shows saved ticks.
  const evalConfig = {
    ...config,
    enabledProviders: { ...(config?.enabledProviders || {}), [rule.provider]: true },
  };

  let enabledCount = 0;
  const selected = [];
  const selectedKeys = includeAccountDetails ? new Set() : null;
  for (const acc of all) {
    if (!acc.disabledInMagpie && !acc.accountStatusUnknown) enabledCount += 1;
    if (isAccountSelected(acc, evalConfig, selectionSets)) {
      selected.push(acc);
      if (selectedKeys) selectedKeys.add(acc.key);
    }
  }

  const selectedQuotas = selected.map((a) => a.quota);
  const summary = summarizeProviderQuotas(selectedQuotas, nowMs, {
    resetStrategy,
    resetMergeWindowSecs,
    poolAcrossPlans: true,
  });

  const syntheticQuota = {
    provider: rule.provider,
    plan: pickRepresentativePlan(selected),
    pooled: true,
    windows: summary.windows,
  };

  const payload = buildPayloadForProvider(rule.provider, syntheticQuota, nowMs);
  const hasQuotaData =
    selected.length > 0 &&
    summary.readable > 0 &&
    payloadHasUsableData(rule.provider, payload);

  const entry = {
    provider: rule.provider,
    displayName: rule.displayName,
    host: rule.host,
    hosts: [...(rule.hosts || [rule.host])],
    method: rule.method,
    path: rule.path,
    directPath: rule.directPath,
    enabled: enabledInConfig,
    totalAccounts: all.length,
    enabledAccounts: enabledCount,
    disabledAccounts: all.length - enabledCount,
    selectedAccounts: selected.length,
    readableAccounts: summary.readable,
    hasQuotaData,
    summary,
    payload: hasQuotaData ? payload : null,
    summaryText: hasQuotaData ? formatQuotaSummary(rule.provider, payload, summary.readable) : "",
  };

  if (includeAccountDetails) {
    entry.accounts = all.map((a) => ({
      key: a.key,
      legacyKey: a.legacyKey || "",
      canonical: a.canonical,
      plan: a.plan,
      displayLabel: a.displayLabel,
      from: a.quota.from || "",
      disabledInMagpie: a.disabledInMagpie,
      accountStatusUnknown: Boolean(a.accountStatusUnknown),
      checked: selectedKeys.has(a.key),
      error: a.quota.error || "",
      asOf: a.quota.asOf || a.quota.readAt || null,
      windows: annotateAccountWindows(a.quota, nowMs),
    }));
  }

  return entry;
}

/**
 * Fast single-provider snapshot path for MITM interception and `/direct/<provider>/...`:
 * only classifies and pools accounts belonging to the requested provider, constructs
 * selection Sets once, and omits heavy UI account detail lists.
 */
export function buildProviderSnapshotForProvider(
  rawQuotas,
  rawAccounts,
  provider,
  config,
  nowMs = Date.now(),
  { lang = "en", accountsStatus = "", includeAccountDetails = false } = {},
) {
  const rule = getRuleByProvider(provider);
  if (!rule) return null;
  const { proxyAccounts } = classifyMagpieQuotas(rawQuotas, rawAccounts, {
    lang,
    providerFilter: rule.provider,
    accountsStatus,
  });
  const selectionSets = buildSelectionSets(config);
  return buildSingleProviderSnapshot(rule, proxyAccounts, config, nowMs, selectionSets, {
    includeAccountDetails,
  });
}

/**
 * Build per-provider pooled quota snapshots and official API payloads.
 */
export function buildProviderPoolSnapshots(proxyAccounts, config, nowMs = Date.now()) {
  const byProvider = new Map();
  for (const rule of PROVIDER_RULES) {
    byProvider.set(rule.provider, []);
  }
  for (const acc of proxyAccounts || []) {
    const arr = byProvider.get(acc.canonical);
    if (arr) arr.push(acc);
  }

  const selectionSets = buildSelectionSets(config);
  const providers = {};

  for (const rule of PROVIDER_RULES) {
    const all = byProvider.get(rule.provider) || [];
    providers[rule.provider] = buildSingleProviderSnapshot(
      rule,
      all,
      config,
      nowMs,
      selectionSets,
      { includeAccountDetails: true },
    );
  }

  return providers;
}
