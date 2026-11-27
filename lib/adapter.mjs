// Maps Magpie multi-account quota snapshots + account enabled states into
// official vendor API response payloads (Claude, Codex/ChatGPT, Gemini CLI, Antigravity, Grok).

import { commonText } from "./i18n.mjs";
import {
  clampPercent,
  DEFAULT_RESET_MERGE_WINDOW_SECS,
  inferWindowSpanMs,
  isStaleWindow,
  summarizeProviderQuotas,
} from "./pool.mjs";
import { PROVIDER_RULES } from "./rules.mjs";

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
function buildAccountStatusIndex(rawAccounts) {
  const list = Array.isArray(rawAccounts) ? rawAccounts : [];
  const byPinOrId = new Map();
  const byProviderUser = new Map();

  for (const a of list) {
    if (!a || typeof a !== "object") continue;
    const canonical = mapProvider(a.provider);
    if (!canonical) continue;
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

function isQuotaAccountDisabledInMagpie(q, canonical, index) {
  if (q?.on === false || q?.disabled === true) return true;
  if (!index) return false;

  if (q.pin) {
    const hit = index.byPinOrId.get(`pin:${String(q.pin).trim().toLowerCase()}`);
    if (hit !== undefined) return !hit;
  }
  if (q.id) {
    const hit = index.byPinOrId.get(`id:${canonical}:${String(q.id).trim().toLowerCase()}`);
    if (hit !== undefined) return !hit;
  }

  // Only mark disabled by user/alias match if all matching entries in `/v1/magpie/accounts`
  // are disabled (prevents accidentally hiding an enabled duplicate-email account).
  for (const field of [q.user, q.alias, q.seat]) {
    const norm = String(field || "").trim().toLowerCase();
    if (!norm) continue;
    const rec = index.byProviderUser.get(`${canonical}:${norm}`);
    if (rec && rec.disabled > 0 && rec.enabled === 0) {
      return true;
    }
  }
  return false;
}

/**
 * Inspect Magpie's `/v1/magpie/quotas` + `/v1/magpie/accounts` arrays and assign
 * deterministic account keys for supported proxy providers.
 */
export function classifyMagpieQuotas(rawQuotas, rawAccounts = null, { lang = "en" } = {}) {
  const list = Array.isArray(rawQuotas) ? rawQuotas : [];
  const accountIndex = Array.isArray(rawAccounts) ? buildAccountStatusIndex(rawAccounts) : null;
  const seen = new Map();
  const proxyAccounts = [];
  const otherAccounts = [];

  for (const q of list) {
    if (!q || typeof q !== "object") continue;
    const canonical = mapProvider(q.provider);
    const isBalance = String(q.kind || "").toLowerCase() === "balance";

    if (!canonical || isBalance) {
      otherAccounts.push(q);
      continue;
    }

    const identity = [
      canonical,
      String(q.user || q.alias || q.seat || q.name || "default").trim().toLowerCase(),
      String(q.from || "").trim().toLowerCase(),
    ].join(":");

    const count = (seen.get(identity) || 0) + 1;
    seen.set(identity, count);
    const key = count === 1 ? identity : `${identity}#${count}`;
    const plan = String(q.plan || "").trim();
    const disabledInMagpie = isQuotaAccountDisabledInMagpie(q, canonical, accountIndex);

    proxyAccounts.push({
      key,
      canonical,
      plan,
      displayLabel: accountDisplayLabel(q, lang),
      disabledInMagpie,
      quota: q,
    });
  }

  return { proxyAccounts, otherAccounts };
}

export function isAccountSelected(item, config) {
  if (!item || item.disabledInMagpie) return false;
  const enabledProviders = config?.enabledProviders || {};
  if (enabledProviders[item.canonical] !== true) return false;

  const selectionMode = config?.selectionMode || "all-except";
  const selectedAccounts = new Set(config?.selectedAccounts || []);
  const excludedAccounts = new Set(config?.excludedAccounts || []);

  if (selectionMode === "only-selected") {
    if (excludedAccounts.has(item.key)) return false;
    return selectedAccounts.has(item.key);
  }

  // Default: "all-except" (new accounts auto-included unless explicitly excluded).
  if (excludedAccounts.has(item.key)) return false;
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

function isFiveHourName(name) {
  return /\b5[\s-]*(?:h|hr|hrs|hour|hours)\b|five.?hour|^session$/i.test(name);
}

function isOverallWeeklyName(name) {
  return /^(?:7[\s-]*(?:d|day|days)|weekly|week|all\s*models?\s*\(?7[\s-]*(?:d|day|days)\)?)$/i.test(
    name,
  );
}

function isMonthlyName(name) {
  return /\b(?:30[\s-]*d|monthly|month)\b/i.test(name);
}

function extractScopedModelName(name) {
  const m = name.match(/(?:7[\s-]*(?:d|days?)|weekly)\s*[·:\-/]\s*(.+)$/i);
  if (m && m[1]?.trim()) return m[1].trim();
  const rev = name.match(/^([A-Za-z0-9 ._-]+?)\s*[·:\-/]\s*(?:7[\s-]*(?:d|days?)|weekly)$/i);
  if (rev && rev[1]?.trim()) return rev[1].trim();
  return null;
}

function freshWindowsOf(q, nowMs) {
  return (q?.windows || []).filter((w) => w && !w.text && !w.lane && !isStaleWindow(q, w, nowMs));
}

export function buildClaudeUsagePayload(q, nowMs = Date.now()) {
  const windows = freshWindowsOf(q, nowMs);
  let fiveHour = null;
  let sevenDay = null;
  const limits = [];
  let extraUsage = null;

  for (const w of windows) {
    const name = String(w.name || "").trim();
    const used = clampPercent(w.used);
    const resetsAt = toIsoOrNull(w.resetsAt);

    if (/extra\s*usage|usage\s*credits|monthly\s*spend/i.test(name)) {
      extraUsage = {
        is_enabled: true,
        monthly_limit: Number(w.limit) > 0 ? Number(w.limit) : null,
        used_credits: Number(w.amount) >= 0 && Number(w.limit) > 0 ? Number(w.amount) : null,
        utilization: used,
      };
      continue;
    }

    if (!fiveHour && isFiveHourName(name)) {
      fiveHour = { utilization: used, resets_at: resetsAt };
      continue;
    }

    if (!sevenDay && isOverallWeeklyName(name)) {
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

export function buildCodexUsagePayload(q, nowMs = Date.now()) {
  const windows = freshWindowsOf(q, nowMs);
  let primary = null;
  let secondary = null;

  for (const w of windows) {
    const name = String(w.name || "").trim();
    const spanMs = inferWindowSpanMs(w);
    const entry = {
      used_percent: clampPercent(w.used),
      reset_at: toUnixSecondsOrNull(w.resetsAt),
      ...(spanMs > 0 ? { limit_window_seconds: Math.round(spanMs / 1000) } : {}),
    };

    if (!primary && (isFiveHourName(name) || isMonthlyName(name))) {
      primary = entry;
    } else if (!secondary && (isOverallWeeklyName(name) || /week|7[\s-]*d/i.test(name))) {
      secondary = entry;
    } else if (!primary) {
      primary = entry;
    } else if (!secondary) {
      secondary = entry;
    }
  }

  const planType = normalizeCodexPlan(q?.plan);
  return {
    ...(planType ? { plan_type: planType } : {}),
    rate_limit: {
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
      creditUsagePercent: clampPercent(win.used),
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
    const remainingFraction = remainingFractionFromUsed(w.used);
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

function deriveAntigravityBucketId(w, index) {
  const pool = String(w.pool || "").toLowerCase();
  const name = String(w.name || "").toLowerCase();
  const combined = `${pool} ${name}`;
  const isWeekly = /week|7[\s-]*d/.test(combined);
  const is5h = /5[\s-]*h|five.?hour|session/.test(combined);
  const suffix = isWeekly ? "weekly" : is5h ? "5h" : `slot-${index}`;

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
    const combined = `${w.pool || ""} ${w.name || ""}`.toLowerCase();
    const isWeekly = /week|7[\s-]*d/.test(combined);
    const is5h = /5[\s-]*h|five.?hour|session/.test(combined);
    const remainingFraction = remainingFractionFromUsed(w.used);
    const resetTime = toIsoOrNull(w.resetsAt);
    const baseId = deriveAntigravityBucketId(w, index);
    const seenCount = (seenIds.get(baseId) || 0) + 1;
    seenIds.set(baseId, seenCount);
    const bucketId = seenCount === 1 ? baseId : `${baseId}-${seenCount}`;
    const displayName =
      String(w.pool ?? "").trim() || String(w.name ?? "").trim() || `Bucket ${index + 1}`;

    return {
      bucketId,
      displayName,
      ...(isWeekly ? { window: "weekly" } : is5h ? { window: "5h" } : {}),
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

function formatSummaryText(provider, payload, readableCount) {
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
      parts.push(
        `5h ${Math.round(100 - clampPercent(payload.rate_limit.primary_window.used_percent))}%`,
      );
    }
    if (payload.rate_limit?.secondary_window) {
      parts.push(
        `7d ${Math.round(100 - clampPercent(payload.rate_limit.secondary_window.used_percent))}%`,
      );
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
      const label = b.window ? `${b.displayName || b.bucketId} ${b.window}` : (b.displayName || b.bucketId || "bucket");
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
  const plans = selectedItems
    .map((x) => String(x.plan || "").trim())
    .filter(Boolean);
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

  const resetStrategy = config?.pooledResetStrategy || "latest";
  const resetMergeWindowSecs =
    config?.resetMergeWindowSecs ?? DEFAULT_RESET_MERGE_WINDOW_SECS;

  const providers = {};

  for (const rule of PROVIDER_RULES) {
    const all = byProvider.get(rule.provider) || [];
    const enabledInConfig = config?.enabledProviders?.[rule.provider] === true;
    const enabledInMagpie = all.filter((a) => !a.disabledInMagpie);
    const selected = all.filter((a) =>
      isAccountSelected(a, {
        ...config,
        // Evaluate account selection even when provider switch is toggled off so UI shows saved ticks.
        enabledProviders: { ...(config?.enabledProviders || {}), [rule.provider]: true },
      }),
    );

    const selectedQuotas = selected.map((a) => a.quota);
    const summary = summarizeProviderQuotas(selectedQuotas, nowMs, {
      resetStrategy,
      resetMergeWindowSecs,
      poolAcrossPlans: true,
    });

    const syntheticQuota = {
      provider: rule.provider,
      plan: pickRepresentativePlan(selected),
      windows: summary.windows,
    };

    let payload = null;
    if (rule.provider === "claude") {
      payload = buildClaudeUsagePayload(syntheticQuota, nowMs);
    } else if (rule.provider === "codex") {
      payload = buildCodexUsagePayload(syntheticQuota, nowMs);
    } else if (rule.provider === "gemini") {
      payload = buildGeminiQuotaPayload(syntheticQuota, nowMs);
    } else if (rule.provider === "antigravity") {
      payload = buildAntigravitySummaryPayload(syntheticQuota, nowMs);
    } else if (rule.provider === "grok") {
      payload = buildGrokUsagePayload(syntheticQuota, nowMs);
    }

    const hasQuotaData =
      selected.length > 0 &&
      summary.readable > 0 &&
      payloadHasUsableData(rule.provider, payload);

    const selectedSet = new Set(selected.map((a) => a.key));

    providers[rule.provider] = {
      provider: rule.provider,
      displayName: rule.displayName,
      host: rule.host,
      hosts: [...(rule.hosts || [rule.host])],
      method: rule.method,
      path: rule.path,
      directPath: rule.directPath,
      enabled: enabledInConfig,
      totalAccounts: all.length,
      enabledAccounts: enabledInMagpie.length,
      disabledAccounts: all.length - enabledInMagpie.length,
      selectedAccounts: selected.length,
      readableAccounts: summary.readable,
      hasQuotaData,
      summary,
      payload: hasQuotaData ? payload : null,
      summaryText: hasQuotaData ? formatSummaryText(rule.provider, payload, summary.readable) : "",
      accounts: all.map((a) => ({
        key: a.key,
        canonical: a.canonical,
        plan: a.plan,
        displayLabel: a.displayLabel,
        from: a.quota.from || "",
        disabledInMagpie: a.disabledInMagpie,
        checked: selectedSet.has(a.key),
        error: a.quota.error || "",
        asOf: a.quota.asOf || a.quota.readAt || null,
        windows: a.quota.windows || [],
      })),
    };
  }

  return providers;
}
