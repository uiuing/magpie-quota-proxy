import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { describe, it } from "node:test";
import {
  buildAntigravitySummaryPayload,
  buildClaudeUsagePayload,
  buildCodexUsagePayload,
  buildGeminiQuotaPayload,
  buildGrokUsagePayload,
  buildProviderPoolSnapshots,
  buildProviderSnapshotForProvider,
  classifyMagpieQuotas,
  formatQuotaSummary,
  isAccountSelected,
} from "../lib/adapter.mjs";
import {
  ALLOWED_MITM_HOSTS as CA_ALLOWED_MITM_HOSTS,
  createCaManager,
  validateCaKeyPair,
} from "../lib/ca.mjs";
import {
  createConfigStore,
  defaultConfig,
  normalizeConfig,
  normalizePluginSpecMatch,
  readPluginPortFromMagpie,
  redactUpstreamProxy,
  syncPluginPortInMagpie,
  toPublicConfig,
  validateUpstreamProxy,
} from "../lib/config.mjs";
import { createMagpieFetcher } from "../lib/fetcher.mjs";
import { generatePacScript } from "../lib/server.mjs";
import {
  annotateAccountWindows,
  classifyWindow,
  clusterResetWaves,
  evaluateWindowBlocking,
  extractWindowScope,
  getEffectiveWindowUsedPercent,
  inferWindowSpanMs,
  isHeldByLongerWindow,
  isStaleWindow,
  isWindowExhausted,
  shouldSuppressBlockedReset,
  summarizeProviderQuotas,
} from "../lib/pool.mjs";
import { connectViaSocks5Proxy, createSafeDnsLookup, shouldBypassUpstream } from "../lib/proxy.mjs";
import {
  ALLOWED_MITM_HOSTS,
  getEnabledMitmHosts,
  isAllowlistedMitmHost,
  isLoopbackHost,
  matchDirectRequest,
  matchQuotaRequest,
  parseConnectTarget,
  shouldInterceptHost,
  SUPPORTED_PROVIDERS,
} from "../lib/rules.mjs";
import { renderUiHtml } from "../lib/ui.mjs";
import { UI_MESSAGES } from "../lib/uitext.mjs";

const NOW = Date.parse("2026-11-27T12:00:00.000Z");

describe("rules & security guards", () => {
  it("allows only the hardcoded quota hosts for MITM (single source of truth with ca.mjs)", () => {
    assert.strictEqual(CA_ALLOWED_MITM_HOSTS, ALLOWED_MITM_HOSTS);
    assert.deepEqual([...SUPPORTED_PROVIDERS], ["claude", "codex", "gemini", "antigravity", "grok"]);
    assert.equal(isAllowlistedMitmHost("api.anthropic.com"), true);
    assert.equal(isAllowlistedMitmHost("API.ANTHROPIC.COM."), true);
    assert.equal(isAllowlistedMitmHost("chatgpt.com"), true);
    assert.equal(isAllowlistedMitmHost("cloudcode-pa.googleapis.com"), true);
    assert.equal(isAllowlistedMitmHost("daily-cloudcode-pa.googleapis.com"), true);
    assert.equal(isAllowlistedMitmHost("daily-cloudcode-pa.sandbox.googleapis.com"), true);
    assert.equal(isAllowlistedMitmHost("cli-chat-proxy.grok.com"), true);
    assert.equal(isAllowlistedMitmHost("example.com"), false);
    assert.equal(isAllowlistedMitmHost("anthropic.com"), false);
    assert.equal(isAllowlistedMitmHost("googleapis.com"), false);
    assert.equal(isAllowlistedMitmHost("evil.api.anthropic.com"), false);
  });

  it("matches exact and suffix quota query paths (including Gemini & Antigravity) and respects per-provider toggles", () => {
    const enabled = { claude: true, codex: true, gemini: true, antigravity: true, grok: true };
    assert.equal(
      matchQuotaRequest("api.anthropic.com", "GET", "/api/oauth/usage", enabled)?.provider,
      "claude",
    );
    assert.equal(
      matchQuotaRequest("api.anthropic.com", "GET", "/api/oauth/usage?foo=1", enabled)?.provider,
      "claude",
    );
    assert.equal(matchQuotaRequest("api.anthropic.com", "POST", "/api/oauth/usage", enabled), null);
    assert.equal(matchQuotaRequest("api.anthropic.com", "GET", "/v1/messages", enabled), null);
    assert.equal(
      matchQuotaRequest("chatgpt.com", "GET", "/backend-api/wham/usage", enabled)?.provider,
      "codex",
    );
    assert.equal(
      matchQuotaRequest("cli-chat-proxy.grok.com", "GET", "/v1/billing?format=credits", enabled)
        ?.provider,
      "grok",
    );

    // Gemini vs Antigravity precise POST suffix matching
    assert.equal(
      matchQuotaRequest("cloudcode-pa.googleapis.com", "POST", "/v1internal:retrieveUserQuota", enabled)
        ?.provider,
      "gemini",
    );
    assert.equal(
      matchQuotaRequest(
        "cloudcode-pa.googleapis.com",
        "POST",
        "/prod/v1internal:retrieveUserQuota?alt=json",
        enabled,
      )?.provider,
      "gemini",
    );
    assert.equal(
      matchQuotaRequest("cloudcode-pa.googleapis.com", "GET", "/v1internal:retrieveUserQuota", enabled),
      null,
    );
    assert.equal(
      matchQuotaRequest(
        "daily-cloudcode-pa.googleapis.com",
        "POST",
        "/v1internal:retrieveUserQuotaSummary",
        enabled,
      )?.provider,
      "antigravity",
    );
    assert.equal(
      matchQuotaRequest(
        "cloudcode-pa.googleapis.com",
        "POST",
        "/v1internal:retrieveUserQuotaSummary",
        enabled,
      )?.provider,
      "antigravity",
    );
    assert.equal(
      matchQuotaRequest(
        "daily-cloudcode-pa.sandbox.googleapis.com",
        "POST",
        "/v1internal:retrieveUserQuotaSummary",
        enabled,
      )?.provider,
      "antigravity",
    );
    // Non-quota Code Assist paths MUST NOT be intercepted
    for (const nonQuotaPath of [
      "/v1internal:generateContent",
      "/v1internal:streamGenerateContent?alt=sse",
      "/v1internal:loadCodeAssist",
      "/v1internal:onboardUser",
      "/v1internal:fetchAvailableModels",
    ]) {
      assert.equal(
        matchQuotaRequest("cloudcode-pa.googleapis.com", "POST", nonQuotaPath, enabled),
        null,
        `must not intercept ${nonQuotaPath}`,
      );
    }

    // Independent gemini / antigravity switches on shared Google Code Assist hosts
    const onlyGemini = { gemini: true, antigravity: false };
    assert.equal(shouldInterceptHost("cloudcode-pa.googleapis.com", onlyGemini), true);
    assert.equal(
      matchQuotaRequest("cloudcode-pa.googleapis.com", "POST", "/v1internal:retrieveUserQuota", onlyGemini)
        ?.provider,
      "gemini",
    );
    assert.equal(
      matchQuotaRequest(
        "cloudcode-pa.googleapis.com",
        "POST",
        "/v1internal:retrieveUserQuotaSummary",
        onlyGemini,
      ),
      null,
    );

    const onlyAgy = { gemini: false, antigravity: true };
    assert.equal(shouldInterceptHost("daily-cloudcode-pa.googleapis.com", onlyAgy), true);
    assert.equal(
      matchQuotaRequest("cloudcode-pa.googleapis.com", "POST", "/v1internal:retrieveUserQuota", onlyAgy),
      null,
    );
    assert.equal(
      matchQuotaRequest(
        "cloudcode-pa.googleapis.com",
        "POST",
        "/v1internal:retrieveUserQuotaSummary",
        onlyAgy,
      )?.provider,
      "antigravity",
    );

    const bothGoogleOff = { gemini: false, antigravity: false };
    assert.equal(shouldInterceptHost("cloudcode-pa.googleapis.com", bothGoogleOff), false);
    assert.equal(shouldInterceptHost("daily-cloudcode-pa.googleapis.com", bothGoogleOff), false);
    assert.equal(shouldInterceptHost("daily-cloudcode-pa.sandbox.googleapis.com", bothGoogleOff), false);

    assert.equal(
      matchQuotaRequest("api.anthropic.com", "GET", "/api/oauth/usage", { claude: false }),
      null,
    );
    assert.equal(shouldInterceptHost("api.anthropic.com", { claude: false }), false);

    // Safe default: empty or missing provider keys MUST default to OFF (false)
    const defRules = defaultConfig().enabledProviders;
    assert.deepEqual(getEnabledMitmHosts(defRules), []);
    assert.deepEqual(getEnabledMitmHosts({}), []);
    for (const host of ALLOWED_MITM_HOSTS) {
      assert.equal(shouldInterceptHost(host, defRules), false, `default must not intercept ${host}`);
      assert.equal(shouldInterceptHost(host, {}), false, `missing key must not intercept ${host}`);
    }
    assert.equal(matchQuotaRequest("api.anthropic.com", "GET", "/api/oauth/usage", {}), null);
    assert.equal(matchQuotaRequest("chatgpt.com", "GET", "/backend-api/wham/usage", defRules), null);
    assert.equal(
      matchQuotaRequest("cloudcode-pa.googleapis.com", "POST", "/v1internal:retrieveUserQuota", {}),
      null,
    );
    assert.equal(
      matchQuotaRequest(
        "daily-cloudcode-pa.googleapis.com",
        "POST",
        "/v1internal:retrieveUserQuotaSummary",
        { gemini: true },
      ),
      null,
    );
    assert.equal(matchQuotaRequest("cli-chat-proxy.grok.com", "GET", "/v1/billing", {}), null);
  });

  it("matches CA-free direct HTTP endpoints", () => {
    assert.equal(matchDirectRequest("GET", "/direct/claude/api/oauth/usage")?.provider, "claude");
    assert.equal(
      matchDirectRequest("GET", "/direct/codex/backend-api/wham/usage")?.provider,
      "codex",
    );
    assert.equal(
      matchDirectRequest("POST", "/direct/gemini/v1internal:retrieveUserQuota")?.provider,
      "gemini",
    );
    assert.equal(
      matchDirectRequest("GET", "/direct/gemini/v1internal:retrieveUserQuota")?.provider,
      "gemini",
    );
    assert.equal(
      matchDirectRequest("POST", "/direct/antigravity/v1internal:retrieveUserQuotaSummary")?.provider,
      "antigravity",
    );
    assert.equal(
      matchDirectRequest("GET", "/direct/antigravity/v1internal:retrieveUserQuotaSummary")?.provider,
      "antigravity",
    );
    assert.equal(matchDirectRequest("GET", "/direct/grok/v1/billing")?.provider, "grok");
    assert.equal(matchDirectRequest("POST", "/direct/claude/api/oauth/usage"), null);
    assert.equal(matchDirectRequest("GET", "/direct/unknown/usage"), null);
  });

  it("detects loopback & local-interface addresses to block SSRF/self-loops", () => {
    for (const h of [
      "127.0.0.1",
      "127.0.1.2",
      "127.1",
      "0177.0.0.1",
      "0x7f.0.0.1",
      "017700000001",
      "localhost",
      "sub.localhost",
      "::1",
      "[::1]",
      "[0::1]",
      "[::0:1]",
      "[::0001]",
      "[0:0:0:0:0:ffff:127.0.0.1]",
      "[0:0:0:0:0:ffff:7f00:1]",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "::ffff:0.0.0.1",
      "::1%lo0",
      "0.0.0.0",
      "0.0.0.1",
      "::",
      "0:0:0:0:0:0:0:0",
      "0:0:0:0:0:0:0:1",
      "2130706433",
      "0x7f000001",
    ]) {
      assert.equal(isLoopbackHost(h), true, `expected loopback: ${h}`);
    }
    for (const h of [
      "api.anthropic.com",
      "1.1.1.1",
      "8.8.8.8",
      "192.168.1.10",
      "example.com",
      "010.example.com",
      "[2606:4700:4700::1111]",
      "[::ffff:1.1.1.1]",
    ]) {
      assert.equal(isLoopbackHost(h), false, `expected non-loopback: ${h}`);
    }
  });

  it("blocks DNS rebinding / loopback DNS resolution in createSafeDnsLookup", async () => {
    const fakeSingleLoopback = (h, opts, cb) => cb(null, "127.0.0.1", 4);
    const lookup1 = createSafeDnsLookup(fakeSingleLoopback);
    await assert.rejects(
      () =>
        new Promise((resolve, reject) => {
          lookup1("127.0.0.1.nip.io", {}, (err, addr) => (err ? reject(err) : resolve(addr)));
        }),
      (err) => err?.code === "ELOOPBACK",
    );

    const fakeAllMixed = (h, opts, cb) =>
      cb(null, [
        { address: "93.184.216.34", family: 4 },
        { address: "::ffff:127.0.0.1", family: 6 },
      ]);
    const lookup2 = createSafeDnsLookup(fakeAllMixed);
    await assert.rejects(
      () =>
        new Promise((resolve, reject) => {
          lookup2("rebind.example", { all: true }, (err, list) =>
            err ? reject(err) : resolve(list),
          );
        }),
      (err) => err?.code === "ELOOPBACK",
    );

    const fakePublic = (h, opts, cb) => cb(null, [{ address: "93.184.216.34", family: 4 }]);
    const lookup3 = createSafeDnsLookup(fakePublic);
    const okList = await new Promise((resolve, reject) => {
      lookup3("example.com", { all: true }, (err, list) => (err ? reject(err) : resolve(list)));
    });
    assert.equal(okList[0].address, "93.184.216.34");
  });

  it("parses CONNECT authorities safely", () => {
    assert.deepEqual(parseConnectTarget("api.anthropic.com:443"), {
      host: "api.anthropic.com",
      port: 443,
    });
    assert.deepEqual(parseConnectTarget("[::1]:3479"), { host: "::1", port: 3479 });
    assert.equal(parseConnectTarget("api.anthropic.com"), null);
    assert.equal(parseConnectTarget("bad host:443"), null);
    assert.equal(parseConnectTarget("api.anthropic.com:99999"), null);
  });

  it("evaluates NO_PROXY bypass list", () => {
    assert.equal(shouldBypassUpstream("internal.local", "internal.local, .corp.example"), true);
    assert.equal(shouldBypassUpstream("api.corp.example", "internal.local, .corp.example"), true);
    assert.equal(shouldBypassUpstream("api.anthropic.com", "internal.local, .corp.example"), false);
    assert.equal(shouldBypassUpstream("api.anthropic.com", "*"), true);
  });
});

describe("pool engine", () => {
  it("excludes stale cached windows, applies 7d-holds-5h, and clusters reset waves", () => {
    const tPlus1h = new Date(NOW + 3_600_000).toISOString();
    const tPlus1h2m = new Date(NOW + 3_600_000 + 120_000).toISOString();
    const tPlus4h = new Date(NOW + 4 * 3_600_000).toISOString();
    const tPlus3d = new Date(NOW + 3 * 86_400_000).toISOString();
    const tPast = new Date(NOW - 60_000).toISOString();

    const quotas = [
      // Account 1: normal 40% used 5h, 20% used 7d
      {
        provider: "claude",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 40, resetsAt: tPlus1h },
          { name: "7 days", used: 20, resetsAt: tPlus3d },
        ],
      },
      // Account 2: 7d exhausted (100%) -> holds 5h at 100% and does NOT pollute 5h reset times
      {
        provider: "claude",
        plan: "max",
        windows: [
          { name: "5 hours", used: 10, resetsAt: tPlus4h },
          { name: "7 days", used: 100, resetsAt: tPlus3d },
        ],
      },
      // Account 3: normal 60% used 5h resetting 2 mins after Account 1 (same wave within 300s)
      {
        provider: "claude",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 60, resetsAt: tPlus1h2m },
          { name: "7 days", used: 50, resetsAt: tPlus3d },
        ],
      },
      // Account 4: stale cached 5h window (resetsAt in past with asOf) -> excluded
      {
        provider: "claude",
        plan: "pro",
        asOf: tPast,
        windows: [
          { name: "5 hours", used: 90, resetsAt: tPast },
          { name: "7 days", used: 10, resetsAt: tPlus3d },
        ],
      },
    ];

    assert.equal(isStaleWindow(quotas[3], quotas[3].windows[0], NOW), true);
    assert.equal(isHeldByLongerWindow(quotas[1].windows, quotas[1].windows[0], NOW), true);

    const summary = summarizeProviderQuotas(quotas, NOW, {
      resetStrategy: "latest",
      resetMergeWindowSecs: 300,
      poolAcrossPlans: true,
    });

    assert.equal(summary.readable, 4);
    const w5h = summary.windows.find((w) => w.name === "5 hours");
    assert.ok(w5h);
    // 3 fresh 5h accounts: 40%, 100% (held), 60% => average 66.7% used
    assert.equal(w5h.accounts, 3);
    assert.equal(w5h.stale, 1);
    assert.equal(w5h.held, 1);
    assert.equal(w5h.used, 66.7);
    // Held account's 4h reset is excluded; only Account 1 & 3 reset in 1 wave -> latest is tPlus1h2m
    assert.equal(w5h.resetWaves.length, 1);
    assert.equal(w5h.resetsAt, tPlus1h2m);

    const waves = clusterResetWaves(
      [
        { ms: NOW + 1000, used: 50 },
        { ms: NOW + 60_000, used: 50 },
        { ms: NOW + 600_000, used: 100 },
      ],
      3,
      300,
    );
    assert.equal(waves.length, 2);
    assert.equal(waves[0].count, 2);
    assert.equal(waves[1].count, 1);
  });

  it("isolates different model/modelId keys and prevents cross-pool 7d/5h blocking", () => {
    const t5h = new Date(NOW + 2 * 3_600_000).toISOString();
    const t7d = new Date(NOW + 4 * 86_400_000).toISOString();

    // 1. Different model / modelId with same window name must NOT be merged
    const gemSummary = summarizeProviderQuotas(
      [
        {
          provider: "gemini",
          windows: [
            { name: "requests", model: "gemini-2.5-pro", used: 20, resetsAt: t5h },
            { name: "requests", modelId: "gemini-2.5-flash", used: 80, resetsAt: t5h },
          ],
        },
      ],
      NOW,
    );
    assert.equal(gemSummary.windows.length, 2);
    assert.equal(gemSummary.windows[0].model, "gemini-2.5-pro");
    assert.equal(gemSummary.windows[0].used, 20);
    assert.equal(gemSummary.windows[1].model, "gemini-2.5-flash");
    assert.equal(gemSummary.windows[1].used, 80);

    // 2. Exhausted 7d in pool "Gemini" blocks 5h in pool "Gemini" ONLY, NOT pool "Claude & GPT"
    const agyWindows = [
      { name: "5 hours", pool: "Gemini", used: 10, resetsAt: t5h },
      { name: "7 days", pool: "Gemini", used: 100, resetsAt: t7d },
      { name: "5 hours", pool: "Claude & GPT", used: 25, resetsAt: t5h },
      { name: "7 days", pool: "Claude & GPT", used: 30, resetsAt: t7d },
    ];
    assert.equal(isHeldByLongerWindow(agyWindows, agyWindows[0], NOW), true);
    assert.equal(isHeldByLongerWindow(agyWindows, agyWindows[2], NOW), false);

    const agySummary = summarizeProviderQuotas([{ provider: "antigravity", windows: agyWindows }], NOW);
    const gem5h = agySummary.windows.find((w) => w.pool === "Gemini" && w.name === "5 hours");
    const thirdParty5h = agySummary.windows.find(
      (w) => w.pool === "Claude & GPT" && w.name === "5 hours",
    );
    assert.equal(gem5h.used, 100);
    assert.equal(gem5h.held, 1);
    assert.equal(thirdParty5h.used, 25);
    assert.equal(thirdParty5h.held, 0);
  });
});

describe("adapter & official payload builders", () => {
  it("excludes disabled Magpie accounts (on: false) and formats Claude/Codex/Grok payloads", () => {
    const t5h = new Date(NOW + 2 * 3_600_000).toISOString();
    const t7d = new Date(NOW + 5 * 86_400_000).toISOString();

    const rawQuotas = [
      {
        provider: "claude",
        user: "active@example.com",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 20, resetsAt: t5h },
          { name: "7 days", used: 30, resetsAt: t7d },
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
        provider: "codex",
        user: "codex@example.com",
        plan: "ChatGPT Plus",
        windows: [
          { name: "5 hours", used: 25, resetsAt: t5h },
          { name: "7 days", used: 50, resetsAt: t7d },
        ],
      },
      {
        provider: "grok",
        user: "grok@example.com",
        windows: [{ name: "7 days", used: 42, resetsAt: t7d }],
      },
    ];

    const rawAccounts = [
      { provider: "claude", user: "active@example.com", on: true },
      { provider: "claude", user: "disabled@example.com", on: false },
      { provider: "codex", user: "codex@example.com", on: true },
      { provider: "grok", user: "grok@example.com", on: true },
    ];

    const { proxyAccounts } = classifyMagpieQuotas(rawQuotas, rawAccounts, { lang: "en" });
    const snapshots = buildProviderPoolSnapshots(
      proxyAccounts,
      {
        enabledProviders: { claude: true, codex: true, grok: true },
        pooledResetStrategy: "latest",
        resetMergeWindowSecs: 300,
      },
      NOW,
    );

    assert.equal(snapshots.claude.totalAccounts, 2);
    assert.equal(snapshots.claude.disabledAccounts, 1);
    assert.equal(snapshots.claude.selectedAccounts, 1);
    assert.equal(snapshots.claude.payload.five_hour.utilization, 20);
    assert.equal(snapshots.claude.payload.seven_day.utilization, 30);

    assert.equal(snapshots.codex.payload.plan_type, "plus");
    assert.equal(snapshots.codex.payload.rate_limit.primary_window.used_percent, 25);
    assert.equal(
      snapshots.codex.payload.rate_limit.primary_window.reset_at,
      Math.floor(Date.parse(t5h) / 1000),
    );
    assert.equal(snapshots.codex.payload.rate_limit.secondary_window.used_percent, 50);

    assert.equal(snapshots.grok.payload.config.creditUsagePercent, 42);
    assert.equal(snapshots.grok.payload.config.currentPeriod.type, "USAGE_PERIOD_TYPE_WEEKLY");

    // Direct helper smoke checks (including "7-day" hyphenated window name & pin:/id: isolation)
    assert.deepEqual(
      buildClaudeUsagePayload(
        {
          windows: [
            { name: "5 hours", used: 12, resetsAt: t5h },
            { name: "7-day", used: 34, resetsAt: t7d },
          ],
        },
        NOW,
      ),
      {
        five_hour: { utilization: 12, resets_at: t5h },
        seven_day: { utilization: 34, resets_at: t7d },
      },
    );
    const pinVsId = classifyMagpieQuotas(
      [{ provider: "claude", user: "x@example.com", pin: "claude:abc", windows: [{ name: "5h", used: 10 }] }],
      [
        { provider: "claude", user: "other@example.com", id: "abc", on: false },
        { provider: "claude", user: "x@example.com", pin: "claude:abc", on: true },
      ],
    );
    assert.equal(pinVsId.proxyAccounts[0].disabledInMagpie, false);
    assert.equal(
      buildCodexUsagePayload({ plan: "pro", windows: [{ name: "5h", used: 5, resetsAt: t5h }] }, NOW)
        .plan_type,
      "pro",
    );
    assert.equal(
      buildGrokUsagePayload({ windows: [{ name: "30d", used: 15, resetsAt: t7d }] }, NOW).config
        .currentPeriod.type,
      "USAGE_PERIOD_TYPE_MONTHLY",
    );
  });

  it("pools Gemini CLI and Antigravity (including agy / agy-cli aliases) into official Code Assist payloads", () => {
    const t5h = new Date(NOW + 2 * 3_600_000).toISOString();
    const t7d = new Date(NOW + 5 * 86_400_000).toISOString();
    const t24h = new Date(NOW + 20 * 3_600_000).toISOString();

    const rawQuotas = [
      {
        provider: "gemini",
        user: "g1@example.com",
        plan: "Gemini Code Assist Standard",
        windows: [
          { name: "gemini-2.5-pro", model: "gemini-2.5-pro", used: 20, resetsAt: t24h },
          { name: "gemini-2.5-flash", model: "gemini-2.5-flash", used: 10, resetsAt: t24h },
        ],
      },
      {
        provider: "gemini",
        user: "g2@example.com",
        plan: "Gemini Code Assist Standard",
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
          { name: "Gemini · 7 days", pool: "Gemini", used: 40, resetsAt: t7d },
          { name: "Claude & GPT · 5 hours", pool: "Claude & GPT", used: 50, resetsAt: t5h },
        ],
      },
      {
        provider: "agy-cli",
        user: "ag2@example.com",
        plan: "Google AI Pro",
        windows: [
          { name: "Gemini · 5 hours", pool: "Gemini", used: 40, resetsAt: t5h },
          { name: "Gemini · 7 days", pool: "Gemini", used: 60, resetsAt: t7d },
          { name: "Claude & GPT · 5 hours", pool: "Claude & GPT", used: 10, resetsAt: t5h },
        ],
      },
      {
        provider: "agy",
        user: "ag-disabled@example.com",
        windows: [{ name: "Gemini · 5 hours", pool: "Gemini", used: 100, resetsAt: t5h }],
      },
    ];
    const rawAccounts = [
      { provider: "gemini", user: "g1@example.com", on: true },
      { provider: "gemini", user: "g2@example.com", on: true },
      { provider: "antigravity", user: "ag1@example.com", on: true },
      { provider: "agy-cli", user: "ag2@example.com", on: true },
      { provider: "agy", user: "ag-disabled@example.com", on: false },
    ];

    const { proxyAccounts } = classifyMagpieQuotas(rawQuotas, rawAccounts, { lang: "en" });
    const snapshots = buildProviderPoolSnapshots(
      proxyAccounts,
      {
        enabledProviders: { claude: true, codex: true, gemini: true, antigravity: true, grok: true },
        pooledResetStrategy: "latest",
        resetMergeWindowSecs: 300,
      },
      NOW,
    );

    // Gemini CLI: 2 accounts pooled (pro avg used 40% -> remainingFraction 0.6; flash avg 20% -> 0.8)
    assert.equal(snapshots.gemini.selectedAccounts, 2);
    assert.equal(snapshots.gemini.hasQuotaData, true);
    assert.equal(snapshots.gemini.method, "POST");
    assert.deepEqual(snapshots.gemini.payload, {
      buckets: [
        {
          modelId: "gemini-2.5-pro",
          remainingFraction: 0.6,
          resetTime: t24h,
          tokenType: "REQUESTS",
        },
        {
          modelId: "gemini-2.5-flash",
          remainingFraction: 0.8,
          resetTime: t24h,
          tokenType: "REQUESTS",
        },
      ],
    });

    // Antigravity: 2 active + 1 disabled (excluded)
    assert.equal(snapshots.antigravity.totalAccounts, 3);
    assert.equal(snapshots.antigravity.disabledAccounts, 1);
    assert.equal(snapshots.antigravity.selectedAccounts, 2);
    assert.equal(snapshots.antigravity.hasQuotaData, true);
    assert.equal(snapshots.antigravity.method, "POST");
    assert.deepEqual(snapshots.antigravity.payload, {
      buckets: [
        {
          bucketId: "gemini-5h",
          displayName: "Gemini",
          window: "5h",
          remainingFraction: 0.7,
          resetTime: t5h,
        },
        {
          bucketId: "gemini-weekly",
          displayName: "Gemini",
          window: "weekly",
          remainingFraction: 0.5,
          resetTime: t7d,
        },
        {
          bucketId: "3p-5h",
          displayName: "Claude & GPT",
          window: "5h",
          remainingFraction: 0.7,
          resetTime: t5h,
        },
      ],
    });

    // Direct helper smoke checks
    const directGem = buildGeminiQuotaPayload(
      { windows: [{ name: "gemini-3.5-flash", used: 25, resetsAt: t24h }] },
      NOW,
    );
    assert.equal(directGem.buckets[0].modelId, "gemini-3.5-flash");
    assert.equal(directGem.buckets[0].remainingFraction, 0.75);
    assert.equal(directGem.buckets[0].tokenType, "REQUESTS");

    const directAgy = buildAntigravitySummaryPayload(
      { windows: [{ name: "Gemini 4 Argon · 7 days", pool: "Gemini 4 Argon", used: 10, resetsAt: t7d }] },
      NOW,
    );
    assert.equal(directAgy.buckets[0].bucketId, "gemini-argon-weekly");
    assert.equal(directAgy.buckets[0].remainingFraction, 0.9);

    // Boundary guards: whitespace-only names fall back safely, duplicate bucketIds get dedup suffixes
    const wsGem = buildGeminiQuotaPayload(
      { windows: [{ name: "   ", model: "  ", used: 50 }] },
      NOW,
    );
    assert.equal(wsGem.buckets[0].modelId, "gemini-bucket-1");

    const dupAgy = buildAntigravitySummaryPayload(
      {
        windows: [
          { name: "5 hours", pool: "Gemini", used: 10 },
          { name: "5 hours", pool: "Gemini", used: 30 },
          { name: "   ", pool: "   ", used: 50 },
        ],
      },
      NOW,
    );
    assert.deepEqual(
      dupAgy.buckets.map((b) => b.bucketId),
      ["gemini-5h", "gemini-5h-2", "bucket-2"],
    );
    assert.equal(dupAgy.buckets[2].displayName, "Bucket 3");
  });
});

describe("config store & self-loop validation", () => {
  it("validates upstreamProxy against self-loops, defaults all 5 rules to false + direct + strip headers, and generates dynamic PAC", () => {
    const def = defaultConfig();
    assert.equal(def.upstreamProxy, "");
    assert.equal(def.refreshMode, "kept");
    assert.equal(def.fallbackUpstreamOnEmpty, true);
    assert.equal(def.stripAnthropicRateLimitHeaders, true);
    assert.deepEqual(def.enabledProviders, {
      claude: false,
      codex: false,
      gemini: false,
      antigravity: false,
      grok: false,
    });

    // Missing keys in normalizeConfig always fall back to false while explicit true is preserved
    const normEmpty = normalizeConfig({}, {});
    assert.deepEqual(normEmpty.enabledProviders, {
      claude: false,
      codex: false,
      gemini: false,
      antigravity: false,
      grok: false,
    });
    const normPartial = normalizeConfig({ enabledProviders: { claude: true, grok: true } });
    assert.deepEqual(normPartial.enabledProviders, {
      claude: true,
      codex: false,
      gemini: false,
      antigravity: false,
      grok: true,
    });

    // Default /proxy.pac (and empty enabledProviders) must not route any domain to the proxy
    for (const pacDefault of [
      generatePacScript({ port: 3479, enabledProviders: def.enabledProviders }),
      generatePacScript({ port: 3479, enabledProviders: {} }),
    ]) {
      assert.equal(pacDefault.includes("PROXY 127.0.0.1"), false);
      assert.equal(pacDefault.includes('"api.anthropic.com"'), false);
      assert.equal(pacDefault.includes('"chatgpt.com"'), false);
      assert.equal(pacDefault.includes('"cloudcode-pa.googleapis.com"'), false);
      assert.equal(pacDefault.includes('"daily-cloudcode-pa.googleapis.com"'), false);
      assert.equal(pacDefault.includes('"cli-chat-proxy.grok.com"'), false);
      assert.ok(pacDefault.includes('return "DIRECT"'));
    }

    const pacAll = generatePacScript({
      port: 3479,
      enabledProviders: { claude: true, codex: true, gemini: true, antigravity: true, grok: true },
    });
    assert.ok(pacAll.includes('"api.anthropic.com"'));
    assert.ok(pacAll.includes('"chatgpt.com"'));
    assert.ok(pacAll.includes('"cloudcode-pa.googleapis.com"'));
    assert.ok(pacAll.includes('"daily-cloudcode-pa.googleapis.com"'));
    assert.ok(pacAll.includes('"cli-chat-proxy.grok.com"'));
    assert.ok(pacAll.includes("PROXY 127.0.0.1:3479; DIRECT"));
    assert.ok(pacAll.includes('return "DIRECT"'));

    const pacClaudeOnly = generatePacScript({
      port: 4567,
      enabledProviders: { claude: true, codex: false, gemini: false, antigravity: false, grok: false },
    });
    assert.ok(pacClaudeOnly.includes('"api.anthropic.com"'));
    assert.equal(pacClaudeOnly.includes('"chatgpt.com"'), false);
    assert.equal(pacClaudeOnly.includes('"cloudcode-pa.googleapis.com"'), false);
    assert.equal(pacClaudeOnly.includes('"daily-cloudcode-pa.googleapis.com"'), false);
    assert.equal(pacClaudeOnly.includes('"cli-chat-proxy.grok.com"'), false);
    assert.ok(pacClaudeOnly.includes("PROXY 127.0.0.1:4567; DIRECT"));

    const pacNone = generatePacScript({
      port: 3479,
      enabledProviders: { claude: false, codex: false, gemini: false, antigravity: false, grok: false },
    });
    assert.equal(pacNone.includes("PROXY 127.0.0.1"), false);
    assert.ok(pacNone.includes('return "DIRECT"'));

    assert.equal(validateUpstreamProxy("", 3479).ok, true);
    assert.equal(validateUpstreamProxy("http://127.0.0.1:7890", 3479).ok, true);
    assert.equal(validateUpstreamProxy("https://proxy.example.com:8443", 3479).ok, true);
    assert.equal(validateUpstreamProxy("socks5://127.0.0.1:1080", 3479).ok, true);
    assert.equal(validateUpstreamProxy("socks5h://user:pass@127.0.0.1:7891", 3479).ok, true);
    assert.equal(validateUpstreamProxy("socks5://proxy.example.com", 3479).ok, true);
    assert.equal(validateUpstreamProxy("http://127.0.0.1:3479", 3479).ok, false);
    assert.equal(validateUpstreamProxy("http://localhost:3479", 3479).ok, false);
    assert.equal(validateUpstreamProxy("socks5://127.0.0.1:3479", 3479).ok, false);
    assert.equal(validateUpstreamProxy("socks5h://localhost:3479", 3479).ok, false);
    assert.equal(validateUpstreamProxy("socks5://[::1]:3479", 3479).ok, false);
    assert.equal(validateUpstreamProxy("socks4://127.0.0.1:1080", 3479).ok, false);
    assert.equal(validateUpstreamProxy("ftp://127.0.0.1:21", 3479).ok, false);
    // Malformed percent-encoding in credentials rejected across ALL protocols (no uncaught URIError)
    for (const badCred of [
      "http://user:%ZZ@127.0.0.1:7890",
      "https://%ZZ:pass@proxy.example.com:8443",
      "socks5://user:%ZZ@127.0.0.1:1080",
      "socks5h://%E0%A4%A:pass@127.0.0.1:1080",
    ]) {
      assert.equal(validateUpstreamProxy(badCred, 3479).ok, false, `expected reject: ${badCred}`);
    }
    assert.equal(
      validateUpstreamProxy(`socks5://user:${"a".repeat(256)}@127.0.0.1:1080`, 3479).ok,
      false,
    );
    assert.equal(
      redactUpstreamProxy("socks5://alice:s3cr3t@127.0.0.1:7891"),
      "socks5://127.0.0.1:7891",
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "magpie-qp-cfg-"));
    try {
      const pluginsFile = path.join(tmpDir, "plugins.json");
      fs.writeFileSync(
        pluginsFile,
        JSON.stringify({
          plugins: [
            { spec: "github:other/plugin", options: { port: 9999 } },
            { spec: "github:uiuing/magpie-quota-proxy", options: { port: 3479 } },
          ],
        }),
      );

      const sync = syncPluginPortInMagpie({ configDir: tmpDir, port: 4479 });
      assert.equal(sync.updated, true);
      const updated = JSON.parse(fs.readFileSync(pluginsFile, "utf8"));
      assert.equal(updated.plugins[0].options.port, 9999);
      assert.equal(updated.plugins[1].options.port, 4479);

      const store = createConfigStore({ configDir: tmpDir });
      // Fresh config file missing: all 5 rules default to false
      assert.deepEqual(store.get().enabledProviders, {
        claude: false,
        codex: false,
        gemini: false,
        antigravity: false,
        grok: false,
      });

      store.update({
        magpieApiKey: "secret-key",
        refreshMode: "live",
        upstreamProxy: "socks5h://alice:top-secret-pw@127.0.0.1:7891",
      });

      // Persisted partial config with explicit true preserves true and keeps missing keys false
      const partialDir = path.join(tmpDir, "partial-saved");
      fs.mkdirSync(partialDir, { recursive: true });
      fs.writeFileSync(
        path.join(partialDir, "quota-proxy.json"),
        JSON.stringify({ enabledProviders: { claude: true, codex: true } }),
      );
      const partialStore = createConfigStore({ configDir: partialDir });
      assert.deepEqual(partialStore.get().enabledProviders, {
        claude: true,
        codex: true,
        gemini: false,
        antigravity: false,
        grok: false,
      });
      const pub = toPublicConfig(store.get());
      assert.equal(pub.hasMagpieApiKey, true);
      assert.equal("magpieApiKey" in pub, false);
      assert.equal(pub.refreshMode, "live");
      assert.equal(pub.hasUpstreamAuth, true);
      assert.equal(pub.upstreamProxy, "socks5h://127.0.0.1:7891");
      assert.equal(pub.upstreamProxyHostPort, "127.0.0.1:7891");
      assert.equal(JSON.stringify(pub).includes("top-secret-pw"), false);
      assert.equal(JSON.stringify(pub).includes("alice"), false);

      // Updating unrelated config retains stored upstream credentials
      store.update({ noProxy: "internal.local" });
      assert.equal(store.get().upstreamProxy, "socks5h://alice:top-secret-pw@127.0.0.1:7891");
      assert.equal(store.getPublic().hasUpstreamAuth, true);

      // clearUpstreamAuth strips credentials while preserving scheme/host/port
      store.update({ clearUpstreamAuth: true });
      assert.equal(store.get().upstreamProxy, "socks5h://127.0.0.1:7891");
      assert.equal(store.getPublic().hasUpstreamAuth, false);

      // activePort overrides base cfg.port for self-loop validation
      store.update({ upstreamProxy: "socks5://127.0.0.1:9988" }, { activePort: 9988 });
      assert.equal(store.get().upstreamProxy, "socks5h://127.0.0.1:7891");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("CA manager & macOS trust check", () => {
  it("generates local Root CA with strict permissions, allowlist-only leaf certs, and checks trust", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "magpie-qp-ca-test-"));
    try {
      const caDir = path.join(tmpDir, "ca");
      const ca = createCaManager({ caDir });
      const root = await ca.ensureRootCa();
      assert.ok(root.sha256.includes(":"));
      assert.ok(root.certPem.includes("BEGIN CERTIFICATE"));

      const keyMode = fs.statSync(path.join(caDir, "ca.key")).mode & 0o777;
      assert.equal(keyMode, 0o600);
      const dirMode = fs.statSync(caDir).mode & 0o777;
      assert.equal(dirMode, 0o700);

      const pubPem = await ca.getCaCertPem();
      assert.ok(pubPem.includes("BEGIN CERTIFICATE"));
      assert.equal(pubPem.includes("PRIVATE KEY"), false);

      // Refuses non-allowlisted domain
      await assert.rejects(() => ca.getLeafCert("example.com"), /non-allowlisted/i);

      // Issues and caches allowlisted leaf certs (including Google Code Assist hosts)
      const leaf1 = await ca.getLeafCert("api.anthropic.com");
      const leaf2 = await ca.getLeafCert("api.anthropic.com");
      assert.equal(leaf1.cert, leaf2.cert);
      assert.ok(leaf1.cert.includes("BEGIN CERTIFICATE"));

      const leafGem = await ca.getLeafCert("cloudcode-pa.googleapis.com");
      const leafAgy = await ca.getLeafCert("daily-cloudcode-pa.googleapis.com");
      assert.ok(leafGem.cert.includes("BEGIN CERTIFICATE"));
      assert.ok(leafAgy.cert.includes("BEGIN CERTIFICATE"));

      // Verify X.509 attributes: validity <= 397 days, CA:FALSE, SAN, serverAuth EKU
      const x509 = new crypto.X509Certificate(leaf1.cert);
      assert.equal(x509.ca, false);
      assert.ok(x509.subjectAltName?.includes("DNS:api.anthropic.com"));
      const validDays = (Date.parse(x509.validTo) - Date.parse(x509.validFrom)) / 86_400_000;
      assert.ok(validDays > 0 && validDays <= 397, `unexpected leaf validity days: ${validDays}`);

      const leafTmpPath = path.join(tmpDir, "inspect-leaf.crt");
      fs.writeFileSync(leafTmpPath, leaf1.cert, { mode: 0o600 });
      const x509Text = execFileSync("openssl", ["x509", "-in", leafTmpPath, "-noout", "-text"], {
        encoding: "utf8",
      });
      assert.ok(x509Text.includes("CA:FALSE"));
      assert.ok(x509Text.includes("DNS:api.anthropic.com"));
      assert.ok(x509Text.includes("TLS Web Server Authentication"));

      // On macOS, an untrusted temporary CA MUST report trusted: false
      if (process.platform === "darwin") {
        const trust = await ca.checkCaTrustStatus();
        assert.equal(trust.trusted, false);
        assert.equal(trust.status, "untrusted");
      }

      // Rotate CA yields new fingerprint and clears leaf cache
      const oldSha = root.sha256;
      const rotated = await ca.rotateRootCa();
      assert.notEqual(rotated.sha256, oldSha);
      assert.deepEqual(ca.getLeafCacheHosts(), []);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("Magpie fetcher refresh strategies", () => {
  it("supports kept 2s cache dedup, live 30s TTL dedup, and live soft-timeout fallback to kept", async () => {
    let clock = NOW;
    const calls = [];
    let slowLive = false;

    const fakeFetch = async (url, { signal } = {}) => {
      calls.push(url);
      if (url.endsWith("/v1/magpie/accounts")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ data: [{ provider: "claude", user: "a@x.com", on: true }] }),
        };
      }
      if (url.includes("kept=1")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            data: [{ provider: "claude", user: "a@x.com", windows: [{ name: "5 hours", used: 11 }] }],
          }),
        };
      }
      // Live endpoint
      if (slowLive) {
        await new Promise((resolve, reject) => {
          const t = setTimeout(resolve, 400);
          signal?.addEventListener("abort", () => {
            clearTimeout(t);
            reject(new Error("aborted"));
          });
        });
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: [{ provider: "claude", user: "a@x.com", windows: [{ name: "5 hours", used: 22 }] }],
        }),
      };
    };

    const fetcher = createMagpieFetcher({
      fetchImpl: fakeFetch,
      now: () => clock,
      keptTtlMs: 2000,
      liveTtlMs: 30_000,
      liveSoftTimeoutMs: 80,
      hardTimeoutMs: 1000,
    });

    // 1. Default kept mode: uses ?kept=1 and caches for 2s
    const k1 = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "kept" });
    assert.equal(k1.quotas[0].windows[0].used, 11);
    assert.equal(calls.filter((u) => u.includes("kept=1")).length, 1);

    clock += 1000;
    const k2 = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "kept" });
    assert.equal(k2.source, "kept-cache");
    assert.equal(calls.filter((u) => u.includes("kept=1")).length, 1);

    // 2. Live mode: 30s TTL dedup
    const l1 = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "live" });
    assert.equal(l1.quotas[0].windows[0].used, 22);
    assert.equal(calls.filter((u) => u.endsWith("/v1/magpie/quotas")).length, 1);

    clock += 10_000;
    const l2 = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "live" });
    assert.equal(l2.source, "live-cache");
    assert.equal(calls.filter((u) => u.endsWith("/v1/magpie/quotas")).length, 1);

    // 3. Live soft timeout (simulates 8s fallback) -> falls back immediately to ?kept=1
    clock += 35_000;
    slowLive = true;
    const lFallback = await fetcher.fetchSnapshot({
      magpieUrl: "http://127.0.0.1:3425",
      refreshMode: "live",
    });
    assert.equal(lFallback.fellBackToKept, true);
    assert.equal(lFallback.source, "kept-fallback");
    assert.equal(lFallback.quotas[0].windows[0].used, 11);
  });

  it("caps kept fallback timeout after live soft-timeout and falls back to stale cache or fast error", async () => {
    let clock = NOW;
    let hangAll = false;

    const fakeFetch = async (url, { signal } = {}) => {
      if (hangAll) {
        await new Promise((resolve, reject) => {
          const t = setTimeout(resolve, 5000);
          signal?.addEventListener("abort", () => {
            clearTimeout(t);
            reject(new Error("aborted"));
          });
        });
      }
      if (url.endsWith("/v1/magpie/accounts")) {
        return { ok: true, status: 200, json: async () => ({ data: [] }) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: [{ provider: "claude", user: "stale@x.com", windows: [{ name: "5 hours", used: 33 }] }],
        }),
      };
    };

    const fetcher = createMagpieFetcher({
      fetchImpl: fakeFetch,
      now: () => clock,
      keptTtlMs: 2000,
      liveTtlMs: 30_000,
      liveSoftTimeoutMs: 60,
      fallbackKeptTimeoutMs: 80,
      hardTimeoutMs: 5000,
    });

    // Warm cache first
    await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "kept" });

    // Advance past both TTLs and hang both live & kept -> returns stale cache quickly (< 400ms)
    clock += 40_000;
    hangAll = true;
    const t0 = Date.now();
    const staleRes = await fetcher.fetchSnapshot({
      magpieUrl: "http://127.0.0.1:3425",
      refreshMode: "live",
    });
    assert.ok(Date.now() - t0 < 500, "expected fast stale-cache fallback");
    assert.equal(staleRes.source, "stale-cache-fallback");
    assert.equal(staleRes.fellBackToKept, true);
    assert.equal(staleRes.quotas[0].windows[0].used, 33);

    // Without any prior cache (invalidate), fails quickly so proxy can pass through upstream
    fetcher.invalidate();
    const t1 = Date.now();
    await assert.rejects(() =>
      fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "live" }),
    );
    assert.ok(Date.now() - t1 < 500, "expected fast rejection when no stale cache exists");
  });
});

describe("SOCKS5 client validation & wire protocol", () => {
  it("rejects malformed URLs, unsupported protocols, invalid ports, and oversized targets before opening sockets", async () => {
    await assert.rejects(() => connectViaSocks5Proxy("not a url", "example.com", 443), /Invalid/i);
    await assert.rejects(
      () => connectViaSocks5Proxy("http://127.0.0.1:7890", "example.com", 443),
      /Unsupported SOCKS5 protocol/i,
    );
    await assert.rejects(
      () => connectViaSocks5Proxy("socks5://127.0.0.1:1080", "a".repeat(256), 443),
      /hostname length/i,
    );
    await assert.rejects(
      () => connectViaSocks5Proxy("socks5://127.0.0.1:1080", "example.com", 70000),
      /target port/i,
    );
    await assert.rejects(
      () =>
        connectViaSocks5Proxy(
          `socks5://user:${"x".repeat(256)}@127.0.0.1:1080`,
          "example.com",
          443,
        ),
      /255 bytes/i,
    );
  });

  it("encodes IPv4 (0x01) / IPv6 (0x04) targets, parses 1-byte fragmented & 0x03/0x04 replies, and preserves >4KB coalesced payload", async () => {
    const sockets = new Set();
    let behavior = null;
    const seen = [];

    const srv = net.createServer((c) => {
      sockets.add(c);
      c.on("close", () => sockets.delete(c));
      let phase = "greeting";
      let buf = Buffer.alloc(0);

      const writeMaybeFragmented = (payload, oneByte) => {
        if (!oneByte) {
          c.write(payload);
          return;
        }
        let i = 0;
        const step = () => {
          if (c.destroyed || i >= payload.length) return;
          c.write(payload.subarray(i, i + 1));
          i += 1;
          if (i < payload.length) setTimeout(step, 1);
        };
        step();
      };

      c.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (phase === "greeting") {
          if (buf.length < 2) return;
          const n = buf[1];
          if (buf.length < 2 + n) return;
          buf = buf.subarray(2 + n);
          if (behavior.oversizedGreeting) {
            // Send valid-looking incomplete garbage? No, greeting needs 2 bytes; test oversized connect reply.
            phase = "connect";
            c.write(Buffer.from([0x05, 0x00]));
            return;
          }
          phase = "connect";
          writeMaybeFragmented(Buffer.from([0x05, 0x00]), behavior.fragment);
          return;
        }
        if (phase === "connect") {
          if (buf.length < 4) return;
          const atyp = buf[3];
          let reqLen = 0;
          let addrBytes = null;
          if (atyp === 0x01) {
            reqLen = 4 + 4 + 2;
            if (buf.length < reqLen) return;
            addrBytes = Buffer.from(buf.subarray(4, 8));
          } else if (atyp === 0x04) {
            reqLen = 4 + 16 + 2;
            if (buf.length < reqLen) return;
            addrBytes = Buffer.from(buf.subarray(4, 20));
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            reqLen = 4 + 1 + buf[4] + 2;
            if (buf.length < reqLen) return;
            addrBytes = Buffer.from(buf.subarray(5, 5 + buf[4]));
          }
          const port = buf.readUInt16BE(reqLen - 2);
          seen.push({ atyp, addrBytes, port });
          buf = buf.subarray(reqLen);
          phase = "done";

          if (behavior.replyBuf) {
            writeMaybeFragmented(behavior.replyBuf, behavior.fragment);
          }
        }
      });
    });

    await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const port = srv.address().port;

    try {
      // 1. IPv4 literal target -> ATYP=0x01 + ATYP=0x03 DOMAINNAME server reply + 1-byte fragmented reads
      const bndDomain = Buffer.from("proxy.local", "utf8");
      behavior = {
        fragment: true,
        replyBuf: Buffer.concat([
          Buffer.from([0x05, 0x00, 0x00, 0x03, bndDomain.length]),
          bndDomain,
          Buffer.from([0x00, 0x50]),
        ]),
      };
      const s1 = await connectViaSocks5Proxy(`socks5://127.0.0.1:${port}`, "93.184.216.34", 443, 3000);
      s1.destroy();
      assert.equal(seen[0].atyp, 0x01);
      assert.deepEqual([...seen[0].addrBytes], [93, 184, 216, 34]);
      assert.equal(seen[0].port, 443);

      // 2. IPv6 compressed literal target -> ATYP=0x04 + ATYP=0x04 IPv6 server reply
      behavior = {
        fragment: false,
        replyBuf: Buffer.from([
          0x05, 0x00, 0x00, 0x04,
          0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
          0x01, 0xbb,
        ]),
      };
      const s2 = await connectViaSocks5Proxy(
        `socks5://127.0.0.1:${port}`,
        "[2606:4700::1111]",
        8443,
        3000,
      );
      s2.destroy();
      assert.equal(seen[1].atyp, 0x04);
      assert.equal(seen[1].addrBytes.length, 16);
      assert.equal(seen[1].addrBytes.readUInt16BE(0), 0x2606);
      assert.equal(seen[1].addrBytes.readUInt16BE(2), 0x4700);
      assert.equal(seen[1].addrBytes.readUInt16BE(14), 0x1111);
      assert.equal(seen[1].port, 8443);

      // 3. IPv4-mapped IPv6 literal -> ATYP=0x04 + coalesced >4KB (6144 bytes) trailing data unshifted cleanly
      const trailingPayload = Buffer.alloc(6144, 0x42);
      behavior = {
        fragment: false,
        replyBuf: Buffer.concat([
          Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]),
          trailingPayload,
        ]),
      };
      const s3 = await connectViaSocks5Proxy(
        `socks5://127.0.0.1:${port}`,
        "::ffff:93.184.216.34",
        443,
        3000,
      );
      assert.equal(seen[2].atyp, 0x04);
      assert.equal(seen[2].addrBytes.readUInt16BE(10), 0xffff);
      assert.deepEqual([...seen[2].addrBytes.subarray(12, 16)], [93, 184, 216, 34]);

      const readBack = await new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        const t = setTimeout(() => reject(new Error("timed out reading unshifted data")), 2000);
        s3.on("data", (d) => {
          chunks.push(d);
          total += d.length;
          if (total >= trailingPayload.length) {
            clearTimeout(t);
            resolve(Buffer.concat(chunks));
          }
        });
        s3.resume();
      });
      s3.destroy();
      assert.equal(readBack.length, trailingPayload.length);
      assert.equal(Buffer.compare(readBack, trailingPayload), 0);
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise((resolve) => srv.close(resolve));
    }
  });
});

describe("Control UI HTML conventions & minimalist copy", () => {
  it("uses relative paths, omits initial open on caCard, maintains trilingual key parity, and strips verbose onboarding bloat", () => {
    const html = renderUiHtml({ uiToken: "tok123" });
    assert.ok(html.includes('<details class="card" id="caCard">'));
    assert.equal(html.includes('<details class="card" id="caCard" open>'), false);
    assert.ok(html.includes('href="magpie-quota-proxy-ca.crt"'));
    assert.ok(html.includes('apiFetch("api/status"'));
    assert.ok(html.includes('postJson("api/config"'));
    assert.ok(html.includes('postJson("api/port"'));
    assert.ok(html.includes('postJson("api/copy"'));
    assert.ok(html.includes('id="quickUpstreamInput"'));
    assert.ok(html.includes('id="saveQuickUpstreamBtn"'));
    assert.ok(html.includes('id="upstreamAuthBadge"'));
    assert.ok(html.includes('id="clearUpstreamAuthBtn"'));
    assert.ok(html.includes("/direct/gemini/v1internal:retrieveUserQuota"));
    assert.ok(html.includes("/direct/antigravity/v1internal:retrieveUserQuotaSummary"));
    assert.equal(html.includes('apiFetch("/api/'), false);
    assert.equal(html.includes('postJson("/api/'), false);

    // Verbose onboarding/bloat elements and keys must be removed
    for (const removed of [
      "steps-bar",
      "step1Pill",
      "caScopeNote",
      "caRotateWarn",
      "proxyGuide",
      "quickUpstreamHint",
      "directHint",
      "rulesSub",
      "activityPrivacy",
      "refreshKeptDesc",
      "refreshLiveDesc",
      "resetNoteAligned",
      "providerDisabledHint",
    ]) {
      assert.equal(html.includes(removed), false, `expected slimmed UI to omit ${removed}`);
    }

    // Strict trilingual key parity (zh-CN === zh-TW === en)
    const keysEn = Object.keys(UI_MESSAGES.en).sort();
    const keysCn = Object.keys(UI_MESSAGES["zh-CN"]).sort();
    const keysTw = Object.keys(UI_MESSAGES["zh-TW"]).sort();
    assert.deepEqual(keysCn, keysEn);
    assert.deepEqual(keysTw, keysEn);

    // Every data-t / data-t-ph / static t("...") key referenced in lib/ui.mjs must exist in UI_MESSAGES
    const uiSrc = fs.readFileSync(new URL("../lib/ui.mjs", import.meta.url), "utf8");
    const referenced = new Set();
    for (const m of uiSrc.matchAll(/data-t(?:-ph|-title)?="([A-Za-z0-9_]+)"/g)) {
      referenced.add(m[1]);
    }
    for (const m of uiSrc.matchAll(/\bt\("([A-Za-z0-9_]+)"/g)) {
      referenced.add(m[1]);
    }
    assert.ok(referenced.size > 30);
    for (const key of referenced) {
      assert.ok(key in UI_MESSAGES.en, `missing UI_MESSAGES key: ${key}`);
      assert.ok(String(UI_MESSAGES["zh-CN"][key]).trim().length > 0, `empty zh-CN key: ${key}`);
      assert.ok(String(UI_MESSAGES["zh-TW"][key]).trim().length > 0, `empty zh-TW key: ${key}`);
      assert.ok(String(UI_MESSAGES.en[key]).trim().length > 0, `empty en key: ${key}`);
    }
  });
});

describe("protocol, pooling, config, and UI edge cases", () => {
  it("fetches loopback Magpie directly via node:http (immune to HTTP_PROXY) and enforces bounded JSON/error byte limits", async () => {
    const bigPayload = JSON.stringify({ data: [{ provider: "claude", user: "a", pad: "x".repeat(4096) }] });
    const hugeErrText = "E".repeat(8192);
    let mode = "ok";

    const srv = http.createServer((req, res) => {
      if (req.url?.startsWith("/v1/magpie/accounts")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: [{ provider: "claude", user: "a", on: true }] }));
        return;
      }
      if (mode === "big") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(bigPayload);
        return;
      }
      if (mode === "err") {
        res.writeHead(500, { "Content-Type": "text/plain" });
        res.end(hugeErrText);
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ data: [{ provider: "claude", user: "a", windows: [{ name: "5h", used: 15 }] }] }));
    });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const port = srv.address().port;

    try {
      // 1. Default fetchImpl on loopback bypasses proxy env vars (node:http direct)
      const directFetcher = createMagpieFetcher({
        maxJsonBytes: 2048,
        maxErrorBytes: 256,
      });
      const okRes = await directFetcher.fetchSnapshot({
        magpieUrl: `http://127.0.0.1:${port}`,
        refreshMode: "kept",
      });
      assert.equal(okRes.quotas[0].windows[0].used, 15);

      // 2. Oversized JSON response (> maxJsonBytes) rejected cleanly on node:http path
      mode = "big";
      directFetcher.invalidate();
      await assert.rejects(
        () =>
          directFetcher.fetchSnapshot({
            magpieUrl: `http://127.0.0.1:${port}`,
            refreshMode: "kept",
          }),
        /exceeded 2048 bytes/i,
      );

      // 3. Oversized error response bounded & truncated to 160 chars
      mode = "err";
      directFetcher.invalidate();
      await assert.rejects(
        () =>
          directFetcher.fetchSnapshot({
            magpieUrl: `http://127.0.0.1:${port}`,
            refreshMode: "kept",
          }),
        (err) => {
          assert.ok(String(err.message).startsWith("Magpie HTTP 500: "));
          assert.ok(String(err.message).length <= "Magpie HTTP 500: ".length + 160);
          return true;
        },
      );

      // 4. Streaming fetchImpl path also enforces maxJsonBytes & remote URLs still use fetchImpl
      const remoteCalls = [];
      const streamFetch = async (url) => {
        remoteCalls.push(url);
        if (url.endsWith("/v1/magpie/accounts")) {
          return { ok: true, status: 200, json: async () => ({ data: [] }) };
        }
        const chunk = new TextEncoder().encode("x".repeat(1024));
        let sent = 0;
        const body = new ReadableStream({
          pull(controller) {
            if (sent >= 4) {
              controller.close();
              return;
            }
            sent += 1;
            controller.enqueue(chunk);
          },
        });
        return { ok: true, status: 200, headers: new Headers(), body };
      };
      const remoteFetcher = createMagpieFetcher({
        fetchImpl: streamFetch,
        maxJsonBytes: 1500,
      });
      await assert.rejects(
        () =>
          remoteFetcher.fetchSnapshot({
            magpieUrl: "https://remote-magpie.example:3425",
            refreshMode: "kept",
          }),
        /exceeded 1500 bytes/i,
      );
      assert.ok(remoteCalls.some((u) => u.startsWith("https://remote-magpie.example:3425")));
    } finally {
      await new Promise((r) => srv.close(r));
    }
  });

  it("formats Codex usage payload with strongly typed rate_limit fields and monthly 30d summary", () => {
    const t5h = new Date(NOW + 2 * 3_600_000 + 30_000).toISOString();
    const t7d = new Date(NOW + 5 * 86_400_000).toISOString();
    const t30d = new Date(NOW + 20 * 86_400_000).toISOString();

    // 1. Normal 5h + 7d with fractional used -> integers, positive limit_window_seconds, reset_after_seconds, allowed=true
    const p1 = buildCodexUsagePayload(
      {
        plan: "ChatGPT Pro",
        windows: [
          { name: "5-hour", used: 33.7, resetsAt: t5h },
          { name: "7-day", used: 49.2, resetsAt: t7d },
        ],
      },
      NOW,
    );
    assert.equal(p1.plan_type, "pro");
    assert.equal(p1.rate_limit.allowed, true);
    assert.equal(p1.rate_limit.limit_reached, false);
    assert.equal(Number.isInteger(p1.rate_limit.primary_window.used_percent), true);
    assert.equal(p1.rate_limit.primary_window.used_percent, 34);
    assert.equal(p1.rate_limit.primary_window.limit_window_seconds, 18000);
    assert.equal(p1.rate_limit.primary_window.reset_at, Math.floor(Date.parse(t5h) / 1000));
    assert.equal(p1.rate_limit.primary_window.reset_after_seconds, 7230);
    assert.equal(p1.rate_limit.secondary_window.used_percent, 49);
    assert.equal(p1.rate_limit.secondary_window.limit_window_seconds, 604800);
    assert.equal(p1.rate_limit.secondary_window.reset_after_seconds, 5 * 86400);

    // 2. Exhausted secondary -> allowed=false, limit_reached=true; missing resetsAt omits null fields
    const p2 = buildCodexUsagePayload(
      {
        windows: [
          { name: "custom-primary", used: 20 },
          { name: "7 days", used: 100 },
        ],
      },
      NOW,
    );
    assert.equal(p2.rate_limit.allowed, false);
    assert.equal(p2.rate_limit.limit_reached, true);
    assert.equal(p2.rate_limit.primary_window.limit_window_seconds, 18000);
    assert.equal("reset_at" in p2.rate_limit.primary_window, false);
    assert.equal("reset_after_seconds" in p2.rate_limit.primary_window, false);
    assert.equal(p2.rate_limit.secondary_window.used_percent, 100);
    assert.equal(p2.rate_limit.secondary_window.limit_window_seconds, 604800);

    // 3. Monthly Codex window gets 30d limit_window_seconds and summary reads "30d" (not "5h")
    const pMonthly = buildCodexUsagePayload(
      {
        plan: "team",
        windows: [{ name: "Monthly", used: 25, resetsAt: t30d }],
      },
      NOW,
    );
    assert.equal(pMonthly.rate_limit.primary_window.limit_window_seconds, 2592000);
    const summaryText = formatQuotaSummary("codex", pMonthly, 2);
    assert.equal(summaryText, "30d 75% (2)");
    assert.equal(summaryText.includes("5h"), false);
  });

  it("enforces atomic config rollback, exact plugin matching, persistent clearMagpieApiKey, and paired SOCKS5 credentials", () => {
    // Single-sided SOCKS5 username/password rejected
    for (const bad of [
      "socks5://alice@127.0.0.1:1080",
      "socks5://alice:@127.0.0.1:1080",
      "socks5://:secret@127.0.0.1:1080",
      "socks5h://alice@127.0.0.1:1080",
      "socks5h://:secret@127.0.0.1:1080",
    ]) {
      assert.equal(validateUpstreamProxy(bad, 3479).ok, false, `expected reject: ${bad}`);
    }
    assert.equal(validateUpstreamProxy("socks5://alice:secret@127.0.0.1:1080", 3479).ok, true);
    assert.equal(validateUpstreamProxy("socks5://127.0.0.1:1080", 3479).ok, true);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "magpie-qp-h3-"));
    try {
      // Failed config persistence leaves in-memory state untouched
      const store = createConfigStore({ configDir: tmpDir });
      store.update({ noProxy: "keep.local" });
      assert.equal(store.get().noProxy, "keep.local");

      // Replace quota-proxy.json with a directory so fs.renameSync fails atomically
      const cfgPath = path.join(tmpDir, "quota-proxy.json");
      fs.unlinkSync(cfgPath);
      fs.mkdirSync(cfgPath);
      assert.throws(() => store.update({ noProxy: "mutated.local" }));
      assert.equal(store.get().noProxy, "keep.local");
      fs.rmdirSync(cfgPath);

      // Clearing host-injected magpieApiKey persists across restart
      const l4Dir = path.join(tmpDir, "l4");
      const s1 = createConfigStore({
        configDir: l4Dir,
        hostOptions: { magpieApiKey: "host-injected-key" },
      });
      assert.equal(s1.get().magpieApiKey, "host-injected-key");
      s1.update({ clearMagpieApiKey: true });
      assert.equal(s1.get().magpieApiKey, "");

      const s2 = createConfigStore({
        configDir: l4Dir,
        hostOptions: { magpieApiKey: "host-injected-key" },
      });
      assert.equal(s2.get().magpieApiKey, "");
      assert.equal(s2.getPublic().hasMagpieApiKey, false);

      // Setting a new key later works and persists
      s2.update({ magpieApiKey: "new-user-key" });
      const s3 = createConfigStore({
        configDir: l4Dir,
        hostOptions: { magpieApiKey: "host-injected-key" },
      });
      assert.equal(s3.get().magpieApiKey, "new-user-key");

      // syncPluginPortInMagpie exact matching + structured status
      const m10Dir = path.join(tmpDir, "m10");
      fs.mkdirSync(m10Dir, { recursive: true });
      const pluginsPath = path.join(m10Dir, "plugins.json");
      fs.writeFileSync(
        pluginsPath,
        JSON.stringify({
          plugins: [
            { spec: "github:someone/magpie-quota-proxy-fork", options: { port: 1111 } },
            { spec: "magpie-quota-proxy-v2", options: { port: 2222 } },
            { spec: "/opt/plugins/magpie-quota-proxy-backup", options: { port: 3333 } },
          ],
        }),
      );
      const noMatch = syncPluginPortInMagpie({ configDir: m10Dir, port: 4500 });
      assert.equal(noMatch.status, "noop");
      assert.equal(noMatch.updated, false);
      assert.equal(noMatch.reason, "entry-not-found");

      // Exact spec match updates only the real entry
      fs.writeFileSync(
        pluginsPath,
        JSON.stringify({
          plugins: [
            { spec: "github:someone/magpie-quota-proxy-fork", options: { port: 1111 } },
            { spec: "github:uiuing/magpie-quota-proxy#main", options: { port: 3479 } },
          ],
        }),
      );
      const updated = syncPluginPortInMagpie({ configDir: m10Dir, port: 4501 });
      assert.equal(updated.status, "updated");
      assert.equal(updated.updated, true);
      assert.equal(updated.reason, "saved");
      const afterSync = JSON.parse(fs.readFileSync(pluginsPath, "utf8"));
      assert.equal(afterSync.plugins[0].options.port, 1111);
      assert.equal(afterSync.plugins[1].options.port, 4501);

      const noopSame = syncPluginPortInMagpie({ configDir: m10Dir, port: 4501 });
      assert.equal(noopSame.status, "noop");
      assert.equal(noopSame.reason, "up-to-date");

      // Invalid JSON returns status: "error"
      fs.writeFileSync(pluginsPath, "{bad json");
      const errSync = syncPluginPortInMagpie({ configDir: m10Dir, port: 4502 });
      assert.equal(errSync.status, "error");
      assert.equal(errSync.updated, false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports NO_PROXY host:port and bracketed IPv6 without bypassing mismatched ports", () => {
    assert.equal(shouldBypassUpstream("internal.local", "internal.local:8080", 8080), true);
    assert.equal(shouldBypassUpstream("internal.local", "internal.local:8080", 8081), false);
    assert.equal(shouldBypassUpstream("internal.local", "internal.local:8080"), false);
    assert.equal(shouldBypassUpstream("api.corp.example", ".corp.example:8443", 8443), true);
    assert.equal(shouldBypassUpstream("api.corp.example", ".corp.example:8443", 443), false);
    assert.equal(shouldBypassUpstream("::1", "[::1]:8080", 8080), true);
    assert.equal(shouldBypassUpstream("::1", "[::1]:8080", 9090), false);
    assert.equal(shouldBypassUpstream("[0::1]", "[::1]:8080", 8080), true);
    assert.equal(shouldBypassUpstream("2001:db8::1", "[2001:db8::1]:8443", 8443), true);
    assert.equal(shouldBypassUpstream("2001:db8::1", "[2001:db8::1]:8443", 443), false);
    assert.equal(shouldBypassUpstream("example.com", "example.com", 443), true);
  });

  it("keeps remote ATYP=0x03 for domains on socks5:// and socks5h://, uses 0x01/0x04 for IP literals, and rejects single-sided credentials", async () => {
    await assert.rejects(
      () => connectViaSocks5Proxy("socks5://alice@127.0.0.1:1080", "example.com", 443),
      /both username and password/i,
    );
    await assert.rejects(
      () => connectViaSocks5Proxy("socks5h://:secret@127.0.0.1:1080", "example.com", 443),
      /both username and password/i,
    );

    const seen = [];
    const sockets = new Set();
    const srv = net.createServer((c) => {
      sockets.add(c);
      c.on("close", () => sockets.delete(c));
      let phase = "greeting";
      let buf = Buffer.alloc(0);
      c.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (phase === "greeting") {
          if (buf.length < 2 || buf.length < 2 + buf[1]) return;
          buf = buf.subarray(2 + buf[1]);
          phase = "connect";
          c.write(Buffer.from([0x05, 0x00]));
          return;
        }
        if (phase === "connect") {
          if (buf.length < 4) return;
          const atyp = buf[3];
          let reqLen = 0;
          let addr = null;
          if (atyp === 0x01) {
            reqLen = 10;
            if (buf.length < reqLen) return;
            addr = [...buf.subarray(4, 8)].join(".");
          } else if (atyp === 0x04) {
            reqLen = 22;
            if (buf.length < reqLen) return;
            addr = Buffer.from(buf.subarray(4, 20));
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            reqLen = 4 + 1 + buf[4] + 2;
            if (buf.length < reqLen) return;
            addr = buf.subarray(5, 5 + buf[4]).toString("utf8");
          }
          seen.push({ atyp, addr, port: buf.readUInt16BE(reqLen - 2) });
          phase = "done";
          c.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
        }
      });
    });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const port = srv.address().port;

    try {
      // Both socks5:// and socks5h:// send ATYP=0x03 DOMAINNAME for domains
      const s1 = await connectViaSocks5Proxy(`socks5://127.0.0.1:${port}`, "api.anthropic.com", 443, 3000);
      s1.destroy();
      assert.equal(seen[0].atyp, 0x03);
      assert.equal(seen[0].addr, "api.anthropic.com");

      const s2 = await connectViaSocks5Proxy(`socks5h://127.0.0.1:${port}`, "remote-only.internal", 443, 3000);
      s2.destroy();
      assert.equal(seen[1].atyp, 0x03);
      assert.equal(seen[1].addr, "remote-only.internal");

      // IPv4 and IPv6 literals still use ATYP=0x01 and ATYP=0x04
      const s3 = await connectViaSocks5Proxy(`socks5://127.0.0.1:${port}`, "93.184.216.34", 443, 3000);
      s3.destroy();
      assert.equal(seen[2].atyp, 0x01);
      assert.equal(seen[2].addr, "93.184.216.34");

      const s4 = await connectViaSocks5Proxy(`socks5://127.0.0.1:${port}`, "2606:4700::1111", 443, 3000);
      s4.destroy();
      assert.equal(seen[3].atyp, 0x04);
      assert.equal(seen[3].addr.readUInt16BE(0), 0x2606);
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise((r) => srv.close(r));
    }
  });

  it("handles /v1/magpie/accounts 404/cold-start fail-open with keptCache protection and stale snapshot reuse with liveCache cooldown", async () => {
    let clock = NOW;
    let accountsMode = "ok"; // "ok" | "404" | "503"
    let accountsCalls = 0;
    let quotasCalls = 0;

    const fakeFetch = async (url) => {
      if (url.endsWith("/v1/magpie/accounts")) {
        accountsCalls += 1;
        if (accountsMode === "404") {
          return { ok: false, status: 404, text: async () => "Not Found" };
        }
        if (accountsMode === "503") {
          return { ok: false, status: 503, text: async () => "Service Unavailable" };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            data: [
              { provider: "claude", user: "on@x.com", on: true },
              { provider: "claude", user: "off@x.com", on: false },
            ],
          }),
        };
      }
      quotasCalls += 1;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: [
            { provider: "claude", user: "on@x.com", windows: [{ name: "5h", used: 20 }] },
            { provider: "claude", user: "off@x.com", windows: [{ name: "5h", used: 100 }] },
            { provider: "claude", user: "inline-off@x.com", on: false, windows: [{ name: "5h", used: 90 }] },
          ],
        }),
      };
    };

    const fetcher = createMagpieFetcher({
      fetchImpl: fakeFetch,
      now: () => clock,
      keptTtlMs: 2_000,
      liveTtlMs: 30_000,
      liveSoftTimeoutMs: 0,
    });

    // 1. Cold start with transient 503 -> pragmatic fail-open (inline on:false still excluded),
    //    writes 2s keptCache (prevents stampede) without pinning 30s liveCache
    accountsMode = "503";
    const cold = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "live" });
    assert.equal(cold.accounts, null);
    assert.equal(cold.accountsStatus, "unavailable");
    const coldSnap = buildProviderSnapshotForProvider(
      cold.quotas,
      cold.accounts,
      "claude",
      { enabledProviders: { claude: true } },
      NOW,
      { accountsStatus: cold.accountsStatus },
    );
    assert.equal(coldSnap.selectedAccounts, 2);
    assert.equal(coldSnap.hasQuotaData, true);

    // Within 2s, kept mode hits keptCache without calling upstream again
    const coldKeptHit = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "kept" });
    assert.equal(coldKeptHit.source, "kept-cache");
    assert.equal(quotasCalls, 1);

    // 2. Immediately recover on next live call (cold unavailable was NOT pinned in 30s liveCache)
    accountsMode = "ok";
    const warm = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "live" });
    assert.equal(warm.accountsStatus, "fresh");
    assert.equal(accountsCalls, 2);

    // 3. After TTL expires, /accounts fails again -> reuses lastValidAccounts (off@x.com stays excluded)
    //    AND commits liveCache cooldown to prevent 429 storms
    clock += 35_000;
    accountsMode = "503";
    const degraded = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "live" });
    assert.equal(degraded.accountsStatus, "stale");
    assert.equal(degraded.accounts.length, 2);
    const degradedSnap = buildProviderSnapshotForProvider(
      degraded.quotas,
      degraded.accounts,
      "claude",
      { enabledProviders: { claude: true } },
      NOW,
      { accountsStatus: degraded.accountsStatus },
    );
    assert.equal(degradedSnap.selectedAccounts, 1);
    assert.equal(degradedSnap.payload.five_hour.utilization, 20);

    // Within 30s cooldown, stale snapshot serves from live-cache without hammering Magpie
    const cooled = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "live" });
    assert.equal(cooled.source, "live-cache");
    assert.equal(accountsCalls, 3);

    // 4. Unsupported 404 -> accountsStatus="unsupported", fail-open and cached in liveCache
    clock += 35_000;
    accountsMode = "404";
    const unsup = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "live" });
    assert.equal(unsup.accountsStatus, "unsupported");
    assert.equal(unsup.accountsError, "");
    const unsupCached = await fetcher.fetchSnapshot({ magpieUrl: "http://127.0.0.1:3425", refreshMode: "live" });
    assert.equal(unsupCached.source, "live-cache");
  });

  it("prefers stable id/pin account keys against reorder/delete drift with unambiguous legacy compatibility", () => {
    const qA = { provider: "claude", user: "dup@x.com", id: "acc-a", windows: [{ name: "5h", used: 10 }] };
    const qB = { provider: "claude", user: "dup@x.com", id: "acc-b", windows: [{ name: "5h", used: 80 }] };
    const qUnique = { provider: "claude", user: "solo@x.com", pin: "pin-solo", windows: [{ name: "5h", used: 30 }] };

    const first = classifyMagpieQuotas([qA, qB, qUnique]).proxyAccounts;
    assert.equal(first[0].key, "claude:id:acc-a");
    assert.equal(first[1].key, "claude:id:acc-b");
    assert.equal(first[2].key, "claude:pin:pin-solo");
    // Ambiguous duplicate identity has no legacyKey; unique identity has legacyKey
    assert.equal(first[0].legacyKey, null);
    assert.equal(first[1].legacyKey, null);
    assert.equal(first[2].legacyKey, "claude:solo@x.com:");

    // Reorder & remove first item -> acc-b retains exact stable key
    const reordered = classifyMagpieQuotas([qB, qUnique]).proxyAccounts;
    assert.equal(reordered[0].key, "claude:id:acc-b");
    const cfg = {
      enabledProviders: { claude: true },
      selectionMode: "only-selected",
      selectedAccounts: ["claude:id:acc-b", "claude:solo@x.com:"],
    };
    assert.equal(isAccountSelected(reordered[0], cfg), true);
    assert.equal(isAccountSelected(reordered[1], cfg), true);
  });

  it("handles hyphenated 5-hour/7-day blocking, excludes colon/slash scoped weekly from blocking, and computes counting windows consistently", () => {
    const t5h = new Date(NOW + 2 * 3_600_000).toISOString();
    const t7d = new Date(NOW + 5 * 86_400_000).toISOString();

    assert.equal(inferWindowSpanMs({ name: "5-hour" }), 5 * 3_600_000);
    assert.equal(inferWindowSpanMs({ name: "7-day" }), 7 * 86_400_000);
    assert.equal(inferWindowSpanMs({ name: "30-day" }), 30 * 86_400_000);

    // 1. Hyphenated "5-hour" (10%) blocked by exhausted "7-day" (100%)
    const hyphenated = [
      {
        provider: "claude",
        windows: [
          { name: "5-hour", used: 10, resetsAt: t5h },
          { name: "7-day", used: 100, resetsAt: t7d },
        ],
      },
    ];
    const hSum = summarizeProviderQuotas(hyphenated, NOW);
    const h5 = hSum.windows.find((w) => w.name === "5-hour");
    assert.equal(h5.held, 1);
    assert.equal(h5.used, 100);

    // 2. Colon / slash scoped weekly windows at 100% must NOT block overall 5-hour
    const scoped = [
      {
        provider: "claude",
        windows: [
          { name: "5-hour", used: 15, resetsAt: t5h },
          { name: "7 days: Opus", used: 100, resetsAt: t7d },
          { name: "7d/Sonnet", used: 100, resetsAt: t7d },
        ],
      },
    ];
    const sSum = summarizeProviderQuotas(scoped, NOW);
    const s5 = sSum.windows.find((w) => w.name === "5-hour");
    assert.equal(s5.held, 0);
    assert.equal(s5.used, 15);
    const claudePayload = buildClaudeUsagePayload({ windows: sSum.windows }, NOW);
    assert.equal(claudePayload.five_hour.utilization, 15);
    assert.equal(claudePayload.limits.length, 2);
    assert.deepEqual(
      claudePayload.limits.map((l) => l.scope.model.display_name),
      ["Opus", "Sonnet"],
    );

    // 3. Counting window (amount/limit without used) produces both 50% and reset waves,
    //    and exhausted counting longer window holds shorter window at 100%
    assert.equal(getEffectiveWindowUsedPercent({ amount: 2, limit: 4 }), 50);
    const countSum = summarizeProviderQuotas(
      [
        {
          provider: "claude",
          windows: [{ name: "5 hours", amount: 2, limit: 4, resetsAt: t5h }],
        },
      ],
      NOW,
    );
    assert.equal(countSum.windows[0].used, 50);
    assert.equal(countSum.windows[0].resetWaves.length, 1);
    assert.equal(countSum.windows[0].resetsAt, t5h);

    const countHeldSum = summarizeProviderQuotas(
      [
        {
          provider: "claude",
          windows: [
            { name: "5-hour", amount: 1, limit: 10, resetsAt: t5h },
            { name: "7-day", amount: 10, limit: 10, resetsAt: t7d },
          ],
        },
      ],
      NOW,
    );
    const ch5 = countHeldSum.windows.find((w) => w.name === "5-hour");
    assert.equal(ch5.held, 1);
    assert.equal(ch5.used, 100);
  });

  it("rotates CA atomically in versioned directories with key-cert verification and preserves old CA on failure", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "magpie-qp-ca-m11-"));
    try {
      const caDir = path.join(tmpDir, "ca");
      const ca1 = createCaManager({ caDir });
      const root1 = await ca1.ensureRootCa();
      assert.ok(fs.existsSync(path.join(caDir, "active.json")));
      assert.ok(root1.versionId);

      // Pair validation rejects mismatched key/cert
      const otherDir = path.join(tmpDir, "ca-other");
      const caOther = createCaManager({ caDir: otherDir });
      const rootOther = await caOther.ensureRootCa();
      assert.throws(
        () => validateCaKeyPair(root1.keyPem, rootOther.certPem),
        /does not match/i,
      );

      // Corrupting active key on disk triggers automatic regeneration on fresh manager load
      fs.writeFileSync(root1.caKeyPath, rootOther.keyPem, { mode: 0o600 });
      const caReloaded = createCaManager({ caDir });
      const repaired = await caReloaded.ensureRootCa();
      assert.notEqual(repaired.sha256, root1.sha256);
      assert.doesNotThrow(() => validateCaKeyPair(repaired.keyPem, repaired.certPem));

      // Failed rotation with broken openssl binary leaves existing active CA intact
      const brokenCa = createCaManager({ caDir, opensslBin: "nonexistent-openssl-bin-xyz" });
      const loadedBefore = await brokenCa.ensureRootCa();
      assert.equal(loadedBefore.sha256, repaired.sha256);
      await assert.rejects(() => brokenCa.rotateRootCa());
      const caAfterFail = createCaManager({ caDir });
      const loadedAfter = await caAfterFail.ensureRootCa();
      assert.equal(loadedAfter.sha256, repaired.sha256);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("serializes rapid Control UI toggles without clobbering and preserves reverse-proxy port on switch", async () => {
    const html = renderUiHtml({ uiToken: "tok-test" });
    const bootSrc = fs.readFileSync(new URL("../page/boot.js", import.meta.url), "utf8");
    assert.ok(bootSrc.includes('u.searchParams.set("via", "service")'));
    assert.ok(html.includes("isDirectLoopbackPortMatch"));
    assert.ok(html.includes("flushSaveQueue"));
    assert.ok(html.includes("mutationSeq"));

    // Run the embedded clientMain in a lightweight VM sandbox to test rapid toggles and reverse-proxy port switch
    const scriptMatch = html.match(/<script>\n([\s\S]*?)\n<\/script>/);
    assert.ok(scriptMatch);

    const makeEl = () => {
      const listeners = new Map();
      return {
        textContent: "",
        innerHTML: "",
        value: "",
        checked: false,
        disabled: false,
        hidden: false,
        open: false,
        className: "",
        dataset: {},
        style: { setProperty() {} },
        classList: { toggle() {}, remove() {}, add() {} },
        addEventListener(ev, fn) {
          const arr = listeners.get(ev) || [];
          arr.push(fn);
          listeners.set(ev, arr);
        },
        emit(ev) {
          for (const fn of listeners.get(ev) || []) fn({ stopPropagation() {}, preventDefault() {} });
        },
        querySelectorAll() {
          return [];
        },
      };
    };

    const posted = [];
    let releaseFirstPost;
    let postCount = 0;
    const replacedUrls = [];
    let reloaded = false;

    const elements = new Map();
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl());
      return elements.get(id);
    };

    const provToggleClaude = makeEl();
    provToggleClaude.dataset = { provToggle: "claude" };
    const provToggleCodex = makeEl();
    provToggleCodex.dataset = { provToggle: "codex" };
    const providersWrap = getEl("providersWrap");
    providersWrap.querySelectorAll = (sel) => {
      if (sel === "[data-prov-toggle]") return [provToggleClaude, provToggleCodex];
      return [];
    };

    const baseStatus = {
      port: 3479,
      proxyUrl: "http://127.0.0.1:3479",
      pacUrl: "http://127.0.0.1:3479/proxy.pac",
      lang: "en",
      autoLang: "en",
      config: {
        port: 3479,
        enabledProviders: { claude: false, codex: false, gemini: false, antigravity: false, grok: false },
        selectedAccounts: [],
        excludedAccounts: [],
        language: "en",
      },
      providers: {},
      activity: [],
      stats: {},
    };

    const sandbox = {
      URL,
      URLSearchParams,
      Set,
      Map,
      Promise,
      Date,
      Math,
      Number,
      String,
      Boolean,
      Array,
      Object,
      JSON,
      RegExp,
      Error,
      setTimeout: (fn) => {
        // Defer port navigation timers synchronously for deterministic assertion when triggered
        if (String(fn).includes("location.reload") || String(fn).includes("location.replace")) {
          fn();
        }
        return 1;
      },
      clearTimeout() {},
      matchMedia: () => ({ matches: false }),
      navigator: { language: "en" },
      location: {
        href: "https://proxy.example.com:8443/plugins/quota-proxy/?via=service",
        hostname: "proxy.example.com",
        port: "8443",
        protocol: "https:",
        origin: "https://proxy.example.com:8443",
        search: "?via=service",
        replace(u) {
          replacedUrls.push(u);
        },
        reload() {
          reloaded = true;
        },
      },
      parent: { postMessage() {} },
      window: null,
      document: {
        documentElement: { lang: "en", dataset: {}, style: { setProperty() {} } },
        title: "",
        getElementById: getEl,
        querySelectorAll: () => [],
      },
      fetch: async (url, opts = {}) => {
        if (url.startsWith("api/status")) {
          return { ok: true, status: 200, json: async () => structuredClone(baseStatus) };
        }
        if (url === "api/config") {
          const body = JSON.parse(opts.body);
          posted.push(body);
          postCount += 1;
          if (postCount === 1) {
            await new Promise((r) => {
              releaseFirstPost = r;
            });
          }
          const next = structuredClone(baseStatus);
          next.config.enabledProviders = {
            ...next.config.enabledProviders,
            ...(body.enabledProviders || {}),
          };
          return { ok: true, status: 200, json: async () => ({ ok: true, status: next }) };
        }
        if (url === "api/port") {
          return { ok: true, status: 200, json: async () => ({ ok: true, changed: true, port: 4567 }) };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    };
    sandbox.window = sandbox;
    sandbox.window.addEventListener = () => {};

    vm.runInNewContext(scriptMatch[1], sandbox);
    // Allow initial loadStatus() to resolve
    await new Promise((r) => setTimeout(r, 10));

    // Rapidly toggle Claude ON, then Codex ON before first POST returns!
    provToggleClaude.checked = true;
    provToggleClaude.emit("change");
    provToggleCodex.checked = true;
    provToggleCodex.emit("change");

    assert.equal(posted.length, 1);
    assert.deepEqual(posted[0], { enabledProviders: { claude: true } });

    releaseFirstPost();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(posted.length, 2);
    assert.deepEqual(posted[1], { enabledProviders: { codex: true } });

    // Switching port from reverse-proxy URL must NOT rewrite proxy port 8443 -> 4567
    getEl("portInput").value = "4567";
    getEl("switchPortBtn").emit("click");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(replacedUrls.length, 0);
    assert.equal(reloaded, true);
  });

  it("computes 1000-account single-provider fast path in O(A) without UI detail overhead", () => {
    const t5h = new Date(NOW + 2 * 3_600_000).toISOString();
    const t7d = new Date(NOW + 5 * 86_400_000).toISOString();
    const rawQuotas = [];
    const rawAccounts = [];
    const selectedKeys = [];

    for (let i = 0; i < 1000; i += 1) {
      const id = `acc-${i}`;
      rawQuotas.push({
        provider: "claude",
        id,
        user: `u${i}@example.com`,
        plan: "pro",
        windows: [
          { name: "5 hours", used: i % 100, resetsAt: t5h },
          { name: "7 days", used: (i * 3) % 100, resetsAt: t7d },
        ],
      });
      rawAccounts.push({ provider: "claude", id, user: `u${i}@example.com`, on: true });
      selectedKeys.push(`claude:id:${id}`);
    }
    // Add accounts for other providers that single-provider path must skip
    for (let i = 0; i < 200; i += 1) {
      rawQuotas.push({
        provider: "codex",
        id: `cx-${i}`,
        user: `c${i}@example.com`,
        windows: [{ name: "5 hours", used: 50, resetsAt: t5h }],
      });
    }

    const cfg = {
      enabledProviders: { claude: true, codex: true },
      selectionMode: "only-selected",
      selectedAccounts: selectedKeys,
      excludedAccounts: [],
    };

    const t0 = performance.now();
    let snap;
    for (let run = 0; run < 10; run += 1) {
      snap = buildProviderSnapshotForProvider(rawQuotas, rawAccounts, "claude", cfg, NOW);
    }
    const elapsedMs = performance.now() - t0;

    assert.equal(snap.selectedAccounts, 1000);
    assert.equal(snap.hasQuotaData, true);
    assert.equal("accounts" in snap, false);
    assert.ok(elapsedMs < 1500, `expected fast O(A) single-provider path, took ${elapsedMs.toFixed(1)}ms`);
  });

  it("exposes and cleans up legacyKey on UI toggle and keeps stable ca/ca.crt public path across CA rotations", async () => {
    // Adapter exposes legacyKey for UI migration
    const classified = classifyMagpieQuotas([
      { provider: "claude", user: "old@x.com", pin: "pin-old", windows: [{ name: "5h", used: 10 }] },
    ]);
    const providers = buildProviderPoolSnapshots(classified.proxyAccounts, {
      enabledProviders: { claude: true },
      excludedAccounts: ["claude:old@x.com:"],
    });
    assert.equal(providers.claude.accounts[0].key, "claude:pin:pin-old");
    assert.equal(providers.claude.accounts[0].legacyKey, "claude:old@x.com:");
    assert.equal(providers.claude.accounts[0].checked, false);

    // UI checkbox handler must include data-legacy-acct and delete legacyKey on toggle
    const html = renderUiHtml({ uiToken: "legacy-token" });
    assert.ok(html.includes("data-legacy-acct"));
    assert.ok(html.includes("excluded.delete(legacyKey)"));
    assert.ok(html.includes("selected.delete(legacyKey)"));

    // Rotated CA keeps stable <caDir>/ca.crt in getPublicInfo and install commands
    const tmpCaDir = fs.mkdtempSync(path.join(os.tmpdir(), "mqp-stable-ca-"));
    try {
      const caMgr = createCaManager({ caDir: tmpCaDir });
      await caMgr.ensureRootCa();
      await caMgr.rotateRootCa();
      const pub = await caMgr.getPublicInfo();
      const expectedStable = path.join(tmpCaDir, "ca.crt");
      assert.equal(pub.caCertPath, expectedStable);
      assert.equal(caMgr.caCertPath, expectedStable);
      const cmdJson = JSON.stringify(pub.commands);
      assert.ok(cmdJson.includes(expectedStable));
      assert.equal(cmdJson.includes("versions"), false);
      assert.equal(pub.caCertPath.includes("versions"), false);
    } finally {
      fs.rmSync(tmpCaDir, { recursive: true, force: true });
    }
  });

  it("preserves custom quota-proxy.json port against manifest default 3479, syncs explicit plugins.json port, and matches scoped npm specs", () => {
    // Scoped npm package matching
    assert.equal(normalizePluginSpecMatch({ spec: "@magpie-community/magpie-quota-proxy" }), true);
    assert.equal(normalizePluginSpecMatch({ spec: "@magpie-community/magpie-quota-proxy@0.1.2" }), true);
    assert.equal(normalizePluginSpecMatch({ spec: "@magpie-community/magpie-quota-proxy@latest" }), true);
    assert.equal(normalizePluginSpecMatch({ spec: "@magpie-community/magpie-quota-proxy-fork" }), false);
    assert.equal(normalizePluginSpecMatch({ spec: "@magpie-community/other-plugin" }), false);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mqp-dual-port-"));
    try {
      const pluginsPath = path.join(tmpDir, "plugins.json");
      const cfgPath = path.join(tmpDir, "quota-proxy.json");

      // Case 1: plugins.json has NO explicit options.port, quota-proxy.json has custom 4567,
      // and host passes manifest default port 3479 -> custom 4567 MUST win.
      fs.writeFileSync(
        pluginsPath,
        JSON.stringify({ plugins: [{ spec: "@scope/magpie-quota-proxy@latest" }] }),
      );
      fs.writeFileSync(cfgPath, JSON.stringify({ port: 4567 }));

      const metaNoPort = readPluginPortFromMagpie({ configDir: tmpDir });
      assert.deepEqual(metaNoPort, { found: true, hasExplicitPort: false, port: null });

      const store1 = createConfigStore({ configDir: tmpDir, hostOptions: { port: 3479 } });
      assert.equal(store1.get().port, 4567);

      // Explicit CLI override (hostPortExplicit: true) still overrides saved port even if 3479
      const storeCli = createConfigStore({
        configDir: tmpDir,
        hostOptions: { port: 3479 },
        hostPortExplicit: true,
      });
      assert.equal(storeCli.get().port, 3479);

      // syncPluginPortInMagpie updates scoped npm package entry
      const scopedSync = syncPluginPortInMagpie({ configDir: tmpDir, port: 4568 });
      assert.equal(scopedSync.status, "updated");
      assert.equal(scopedSync.updated, true);

      // Case 2: plugins.json explicitly sets options.port -> overrides stale quota-proxy.json
      // and syncPersistedPort writes it back atomically to keep both files aligned.
      const metaExplicit = readPluginPortFromMagpie({ configDir: tmpDir });
      assert.deepEqual(metaExplicit, { found: true, hasExplicitPort: true, port: 4568 });

      const store2 = createConfigStore({ configDir: tmpDir, hostOptions: { port: 4568 } });
      assert.equal(store2.get().port, 4568);
      const persistRes = store2.syncPersistedPort(4568);
      assert.equal(persistRes.updated, true);
      assert.equal(JSON.parse(fs.readFileSync(cfgPath, "utf8")).port, 4568);
      // Second call is a no-op
      assert.equal(store2.syncPersistedPort(4568).updated, false);

      // Case 3: plugins.json explicitly sets 3479 while quota-proxy.json has 4568 -> explicit 3479 wins
      fs.writeFileSync(
        pluginsPath,
        JSON.stringify({ plugins: [{ spec: "@scope/magpie-quota-proxy", options: { port: 3479 } }] }),
      );
      const store3 = createConfigStore({ configDir: tmpDir, hostOptions: { port: 3479 } });
      assert.equal(store3.get().port, 3479);
      store3.syncPersistedPort(3479);
      assert.equal(JSON.parse(fs.readFileSync(cfgPath, "utf8")).port, 3479);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("keeps boot.js recovery non-destructive without prefilled incremented ports and surfaces portSyncWarn in Control UI", async () => {
    const bootSrc = fs.readFileSync(new URL("../page/boot.js", import.meta.url), "utf8");
    // Must never auto-prefill 13479 or p + 1 into the manual port input
    assert.equal(bootSrc.includes("13479"), false);
    assert.equal(bootSrc.includes("p + 1"), false);
    assert.ok(bootSrc.includes('input.value = ""'));
    assert.ok(bootSrc.includes("boot-port-details"));
    assert.ok(bootSrc.includes("setInterval"));
    assert.ok(bootSrc.includes("manualPortPanel.open"));
    assert.ok(bootSrc.includes("retryBtn.onclick = () => {\n        if (switching) return;"));

    // Control UI must not post unsupported port-changed event and must warn when magpieSync fails
    const html = renderUiHtml({ uiToken: "sync-warn-tok" });
    assert.equal(html.includes('"port-changed"'), false);
    assert.ok(html.includes("portSyncWarn"));

    const scriptMatch = html.match(/<script>\n([\s\S]*?)\n<\/script>/);
    assert.ok(scriptMatch);
    const elements = new Map();
    const makeEl = () => {
      const listeners = new Map();
      return {
        textContent: "",
        innerHTML: "",
        value: "",
        checked: false,
        disabled: false,
        hidden: false,
        open: false,
        className: "",
        dataset: {},
        style: { setProperty() {} },
        classList: { toggle() {}, remove() {}, add() {} },
        addEventListener(ev, fn) {
          const arr = listeners.get(ev) || [];
          arr.push(fn);
          listeners.set(ev, arr);
        },
        emit(ev) {
          for (const fn of listeners.get(ev) || []) fn({ stopPropagation() {}, preventDefault() {} });
        },
        querySelectorAll() {
          return [];
        },
      };
    };
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl());
      return elements.get(id);
    };
    const sandbox = {
      URL,
      URLSearchParams,
      Set,
      Map,
      Promise,
      Date,
      Math,
      Number,
      String,
      Boolean,
      Array,
      Object,
      JSON,
      RegExp,
      Error,
      setTimeout: () => 1,
      clearTimeout() {},
      matchMedia: () => ({ matches: false }),
      navigator: { language: "en" },
      location: {
        href: "http://127.0.0.1:3479/",
        hostname: "127.0.0.1",
        port: "3479",
        protocol: "http:",
        origin: "http://127.0.0.1:3479",
        search: "",
        replace() {},
        reload() {},
      },
      parent: { postMessage() {} },
      window: null,
      document: {
        documentElement: { lang: "en", dataset: {}, style: { setProperty() {} } },
        title: "",
        getElementById: getEl,
        querySelectorAll: () => [],
      },
      fetch: async (url) => {
        if (url.startsWith("api/status")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              port: 3479,
              proxyUrl: "http://127.0.0.1:3479",
              pacUrl: "http://127.0.0.1:3479/proxy.pac",
              lang: "en",
              autoLang: "en",
              config: {
                port: 3479,
                enabledProviders: { claude: false, codex: false, gemini: false, antigravity: false, grok: false },
                selectedAccounts: [],
                excludedAccounts: [],
                language: "en",
              },
              providers: {},
              activity: [],
              stats: {},
            }),
          };
        }
        if (url === "api/port") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              changed: true,
              port: 4567,
              magpiePluginsUpdated: false,
              magpieSync: { status: "error", updated: false, reason: "EACCES" },
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    };
    sandbox.window = sandbox;
    sandbox.window.addEventListener = () => {};
    vm.runInNewContext(scriptMatch[1], sandbox);
    await new Promise((r) => setTimeout(r, 15));

    getEl("portInput").value = "4567";
    getEl("switchPortBtn").emit("click");
    await new Promise((r) => setTimeout(r, 15));

    assert.ok(getEl("saveToast").className.includes("warn"));
    assert.ok(getEl("saveToast").textContent.includes("4567"));
    assert.ok(getEl("saveToast").textContent.includes("failed to sync"));
  });
});

describe("cross-provider longer-window blocking and reset filtering", () => {
  it("parses arbitrary structured and text window spans and extracts unified scopes without false positives", () => {
    assert.equal(inferWindowSpanMs({ name: "custom", limit_window_seconds: 10800 }), 3 * 3_600_000);
    assert.equal(inferWindowSpanMs({ name: "custom", windowSeconds: 43200 }), 12 * 3_600_000);
    assert.equal(inferWindowSpanMs({ name: "custom", durationMs: 900_000 }), 900_000);
    assert.equal(inferWindowSpanMs({ name: "Gemini", window: "5h" }), 5 * 3_600_000);
    assert.equal(inferWindowSpanMs({ name: "Gemini", period: "weekly" }), 7 * 86_400_000);
    assert.equal(inferWindowSpanMs({ name: "15m" }), 15 * 60_000);
    assert.equal(inferWindowSpanMs({ name: "3 hours" }), 3 * 3_600_000);
    assert.equal(inferWindowSpanMs({ name: "12h" }), 12 * 3_600_000);
    assert.equal(inferWindowSpanMs({ name: "2 weeks" }), 14 * 86_400_000);
    assert.equal(inferWindowSpanMs({ name: "1 month" }), 30 * 86_400_000);
    assert.equal(inferWindowSpanMs({ name: "Hourly" }), 3_600_000);

    // Model names, uppercase megabyte/million suffixes, decimals, and hyphenated short tokens must not match
    for (const nonDuration of [
      "gemini-2.5-pro",
      "deepseek-v4.1-flash tokens (est.)",
      "100M tokens",
      "1M",
      "1M context",
      "2M window",
      "100M",
      "o3-mini",
      "claude-3-5-haiku",
      "gpt-5-m",
      "model-3-d",
      "model-2-h",
      "tier-1-w",
      "stable-3d",
      "2.5h",
      "0.5h",
      "2.5 hours",
      "1.30d",
      "5-h",
    ]) {
      assert.equal(inferWindowSpanMs({ name: nonDuration }), 0, `expected 0 span for ${nonDuration}`);
    }

    // Non-quota decorative/balance windows always yield 0 span
    assert.equal(inferWindowSpanMs({ name: "5 hours", text: "note" }), 0);
    assert.equal(inferWindowSpanMs({ name: "5 hours", unlimited: true }), 0);
    assert.equal(inferWindowSpanMs({ name: "5 hours", balance: 42 }), 0);

    // classifyWindow prioritizes positive spanMs over name regexes and filters pure-period scopes
    const session24h = classifyWindow({ name: "Session · 24h" });
    assert.equal(session24h.spanMs, 24 * 3_600_000);
    assert.equal(session24h.isFiveHour, false);
    assert.equal(session24h.modelScope, "");
    assert.equal(extractWindowScope("Session · 24h"), null);

    const structured3h = classifyWindow({ name: "5 hours", limit_window_seconds: 10800 });
    assert.equal(structured3h.spanMs, 3 * 3_600_000);
    assert.equal(structured3h.isFiveHour, false);

    // Unified scope extraction across periods including +, (), /, and non-ASCII names
    assert.equal(extractWindowScope("Gemini · 5 hours"), "Gemini");
    assert.equal(extractWindowScope("Gemini · 7 days"), "Gemini");
    assert.equal(extractWindowScope("Claude + GPT · 5 hours"), "Claude + GPT");
    assert.equal(extractWindowScope("Gemini (Pro) · 7 days"), "Gemini (Pro)");
    assert.equal(extractWindowScope("Claude/GPT · 5 hours"), "Claude/GPT");
    assert.equal(extractWindowScope("中文模型池 · 7 days"), "中文模型池");
    assert.equal(extractWindowScope("24h · gemini-2.5-pro"), "gemini-2.5-pro");
    assert.equal(extractWindowScope("All models · 7 days"), null);
    assert.equal(extractWindowScope("5 hours · All"), null);
    assert.equal(extractWindowScope("5-hour"), null);
    assert.equal(extractWindowScope("7-day"), null);
  });

  it("filters weekly-exhausted 5h resets in mixed pools while preserving earliest non-exhausted waves", () => {
    const tPlus20m = new Date(NOW + 20 * 60_000).toISOString();
    const tPlus55m = new Date(NOW + 55 * 60_000).toISOString();
    const tPlus8h = new Date(NOW + 8 * 3_600_000).toISOString();
    const tPlus5d = new Date(NOW + 5 * 86_400_000).toISOString();

    const mixedQuotas = [
      // Account 1: 5h exhausted (+55m), weekly still available (87% left)
      {
        provider: "claude",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 100, remaining: 0, resetsAt: tPlus55m },
          { name: "7 days", used: 13, remaining: 87, resetsAt: tPlus5d },
        ],
      },
      // Account 2: weekly exhausted (+8h), raw 5h resets earlier (+20m) -> must be suppressed
      {
        provider: "claude",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 46, remaining: 54, resetsAt: tPlus20m },
          { name: "7 days", used: 100, remaining: 0, resetsAt: tPlus8h },
        ],
      },
    ];

    const earliest = summarizeProviderQuotas(mixedQuotas, NOW, { resetStrategy: "earliest" });
    const w5e = earliest.windows.find((w) => w.name === "5 hours");
    const w7e = earliest.windows.find((w) => w.name === "7 days");
    assert.equal(w5e.used, 100);
    assert.equal(w5e.remaining, 0);
    assert.equal(w5e.held, 1);
    assert.equal(w5e.resetsAt, tPlus55m);
    assert.equal(w7e.used, 56.5);
    assert.equal(w7e.resetsAt, tPlus8h);

    // Non-exhausted account (used > 0, not blocked) continues to participate under earliest
    const tPlus10m = new Date(NOW + 10 * 60_000).toISOString();
    const withPartial = [
      ...mixedQuotas,
      {
        provider: "claude",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 20, remaining: 80, resetsAt: tPlus10m },
          { name: "7 days", used: 20, remaining: 80, resetsAt: tPlus5d },
        ],
      },
    ];
    const partialSum = summarizeProviderQuotas(withPartial, NOW, { resetStrategy: "earliest" });
    const w5p = partialSum.windows.find((w) => w.name === "5 hours");
    assert.equal(w5p.resetsAt, tPlus10m);
    assert.equal(w5p.held, 1);
  });

  it("omits short-window reset time across Claude, Codex, and Antigravity when all accounts are weekly-exhausted", () => {
    const tPlus30m = new Date(NOW + 30 * 60_000).toISOString();
    const tPlus2h = new Date(NOW + 2 * 3_600_000).toISOString();
    const tPlus8h = new Date(NOW + 8 * 3_600_000).toISOString();
    const tPlus3d = new Date(NOW + 3 * 86_400_000).toISOString();

    // 1. Claude pool (all 7d = 100%)
    const claudeRaw = [
      {
        provider: "claude",
        user: "a1",
        windows: [
          { name: "5 hours", used: 20, resetsAt: tPlus30m },
          { name: "7 days", used: 100, resetsAt: tPlus8h },
        ],
      },
      {
        provider: "claude",
        user: "a2",
        windows: [
          { name: "5 hours", used: 100, resetsAt: tPlus2h },
          { name: "7 days", used: 100, resetsAt: tPlus3d },
        ],
      },
    ];
    const claudeSnap = buildProviderSnapshotForProvider(
      claudeRaw,
      null,
      "claude",
      { enabledProviders: { claude: true }, pooledResetStrategy: "earliest" },
      NOW,
    );
    assert.equal(claudeSnap.payload.five_hour.utilization, 100);
    assert.equal(claudeSnap.payload.five_hour.resets_at, null);
    assert.equal(claudeSnap.payload.seven_day.utilization, 100);
    assert.equal(claudeSnap.payload.seven_day.resets_at, tPlus8h);

    // Direct single-account Claude payload builder applies the same blocking rule
    const directClaude = buildClaudeUsagePayload(claudeRaw[0], NOW);
    assert.equal(directClaude.five_hour.utilization, 100);
    assert.equal(directClaude.five_hour.resets_at, null);
    assert.equal(directClaude.seven_day.resets_at, tPlus8h);

    // 2. Codex pool (all secondary 7d = 100%)
    const codexRaw = [
      {
        provider: "codex",
        user: "c1",
        plan: "ChatGPT Plus",
        windows: [
          { name: "5 hours", used: 30, resetsAt: tPlus30m },
          { name: "7 days", used: 100, resetsAt: tPlus8h },
        ],
      },
    ];
    const codexSnap = buildProviderSnapshotForProvider(
      codexRaw,
      null,
      "codex",
      { enabledProviders: { codex: true }, pooledResetStrategy: "earliest" },
      NOW,
    );
    assert.equal(codexSnap.payload.rate_limit.limit_reached, true);
    assert.equal(codexSnap.payload.rate_limit.allowed, false);
    assert.equal(codexSnap.payload.rate_limit.primary_window.used_percent, 100);
    assert.equal("reset_at" in codexSnap.payload.rate_limit.primary_window, false);
    assert.equal("reset_after_seconds" in codexSnap.payload.rate_limit.primary_window, false);
    assert.equal(
      codexSnap.payload.rate_limit.secondary_window.reset_at,
      Math.floor(Date.parse(tPlus8h) / 1000),
    );
    assert.equal(codexSnap.payload.rate_limit.secondary_window.reset_after_seconds, 8 * 3600);

    // Direct single-account Codex call matches pooled output
    const directCodex = buildCodexUsagePayload(codexRaw[0], NOW);
    assert.equal(directCodex.rate_limit.primary_window.used_percent, 100);
    assert.equal("reset_at" in directCodex.rate_limit.primary_window, false);
    assert.equal("reset_after_seconds" in directCodex.rate_limit.primary_window, false);

    // 3. Antigravity multi-pool isolation (even without explicit `pool` field)
    const agyRaw = [
      {
        provider: "antigravity",
        user: "ag1",
        windows: [
          { name: "Gemini · 5 hours", used: 15, resetsAt: tPlus30m },
          { name: "Gemini · 7 days", used: 100, resetsAt: tPlus8h },
          { name: "Claude & GPT · 5 hours", used: 25, resetsAt: tPlus2h },
          { name: "Claude & GPT · 7 days", used: 40, resetsAt: tPlus3d },
        ],
      },
    ];
    const agySnap = buildProviderSnapshotForProvider(
      agyRaw,
      null,
      "antigravity",
      { enabledProviders: { antigravity: true }, pooledResetStrategy: "earliest" },
      NOW,
    );
    const gem5 = agySnap.payload.buckets.find((b) => b.bucketId === "gemini-5h");
    const gem7 = agySnap.payload.buckets.find((b) => b.bucketId === "gemini-weekly");
    const third5 = agySnap.payload.buckets.find((b) => b.bucketId === "3p-5h");
    assert.equal(gem5.remainingFraction, 0);
    assert.equal("resetTime" in gem5, false);
    assert.equal(gem7.remainingFraction, 0);
    assert.equal(gem7.resetTime, tPlus8h);
    assert.equal(third5.remainingFraction, 0.75);
    assert.equal(third5.resetTime, tPlus2h);
  });

  it("handles earlier blocker reset, missing blocker resetsAt, stale-but-held cache, and float exhaustion tolerance", () => {
    const tPast = new Date(NOW - 30 * 60_000).toISOString();
    const tPlus90m = new Date(NOW + 90 * 60_000).toISOString();
    const tPlus210m = new Date(NOW + 210 * 60_000).toISOString();
    const tPlus3d = new Date(NOW + 3 * 86_400_000).toISOString();

    // 1. Earlier weekly reset (+1.5h) than 5h reset (+3.5h):
    // 1a. 5h partially used (40%) -> currently blocked (100% used) AND +3.5h suppressed
    const partialEarlier = summarizeProviderQuotas(
      [
        {
          provider: "claude",
          windows: [
            { name: "5 hours", used: 40, resetsAt: tPlus210m },
            { name: "7 days", used: 100, resetsAt: tPlus90m },
          ],
        },
      ],
      NOW,
      { resetStrategy: "earliest" },
    );
    const w5a = partialEarlier.windows.find((w) => w.name === "5 hours");
    assert.equal(w5a.held, 1);
    assert.equal(w5a.used, 100);
    assert.equal(w5a.resetsAt, undefined);

    // 1b. 5h also 100% exhausted (+3.5h) while 7d resets at +1.5h -> +3.5h is the true unlock time, kept!
    const bothExhaustedEarlier = summarizeProviderQuotas(
      [
        {
          provider: "claude",
          windows: [
            { name: "5 hours", used: 100, resetsAt: tPlus210m },
            { name: "7 days", used: 100, resetsAt: tPlus90m },
          ],
        },
      ],
      NOW,
      { resetStrategy: "earliest" },
    );
    const w5b = bothExhaustedEarlier.windows.find((w) => w.name === "5 hours");
    assert.equal(w5b.held, 1);
    assert.equal(w5b.used, 100);
    assert.equal(w5b.resetsAt, tPlus210m);

    // Ensure buildProviderSnapshotForProvider does NOT double-suppress the physical exception
    const snapException = buildProviderSnapshotForProvider(
      [
        {
          provider: "claude",
          user: "u1",
          windows: [
            { name: "5 hours", used: 100, resetsAt: tPlus210m },
            { name: "7 days", used: 100, resetsAt: tPlus90m },
          ],
        },
        {
          provider: "claude",
          user: "u2",
          windows: [
            { name: "5 hours", used: 10, resetsAt: tPlus90m },
            { name: "7 days", used: 100, resetsAt: tPlus3d },
          ],
        },
      ],
      null,
      "claude",
      { enabledProviders: { claude: true }, pooledResetStrategy: "latest" },
      NOW,
    );
    assert.equal(snapException.payload.five_hour.resets_at, tPlus210m);
    assert.equal(snapException.payload.seven_day.resets_at, tPlus3d);

    // 2. Exhausted longer window with missing resetsAt still blocks and suppresses 5h reset
    const missingBlockerReset = summarizeProviderQuotas(
      [
        {
          provider: "claude",
          windows: [
            { name: "5 hours", used: 25, resetsAt: tPlus210m },
            { name: "7 days", used: 100 },
          ],
        },
      ],
      NOW,
      { resetStrategy: "earliest" },
    );
    const w5Missing = missingBlockerReset.windows.find((w) => w.name === "5 hours");
    assert.equal(w5Missing.held, 1);
    assert.equal(w5Missing.used, 100);
    assert.equal(w5Missing.resetsAt, undefined);
    assert.equal(
      evaluateWindowBlocking(
        [
          { name: "5 hours", used: 25, resetsAt: tPlus210m },
          { name: "7 days", used: 100 },
        ],
        { name: "5 hours", used: 25, resetsAt: tPlus210m },
        NOW,
      ).blockerResetUnknown,
      true,
    );

    // 3. Stale cached 5h + fresh exhausted 7d stays in denominator at 100% (never inflates pool)
    const staleHeldSum = summarizeProviderQuotas(
      [
        {
          provider: "claude",
          windows: [
            { name: "5 hours", used: 0 },
            { name: "7 days", used: 20, resetsAt: tPlus3d },
          ],
        },
        {
          provider: "claude",
          asOf: tPast,
          windows: [
            { name: "5 hours", used: 80, resetsAt: tPast },
            { name: "7 days", used: 100, resetsAt: tPlus3d },
          ],
        },
      ],
      NOW,
      { resetStrategy: "earliest" },
    );
    const w5StaleHeld = staleHeldSum.windows.find((w) => w.name === "5 hours");
    assert.equal(w5StaleHeld.accounts, 2);
    assert.equal(w5StaleHeld.stale, 0);
    assert.equal(w5StaleHeld.held, 1);
    assert.equal(w5StaleHeld.used, 50);
    assert.equal(w5StaleHeld.resetsAt, undefined);

    // Stale 7d (resetsAt in past) must NOT block 5h
    const staleBlocker = evaluateWindowBlocking(
      {
        asOf: tPast,
        windows: [
          { name: "5 hours", used: 20, resetsAt: tPlus210m },
          { name: "7 days", used: 100, resetsAt: tPast },
        ],
      },
      { name: "5 hours", used: 20, resetsAt: tPlus210m },
      NOW,
    );
    assert.equal(staleBlocker.blocked, false);

    // 4. Floating-point exhaustion tolerance and explicit remaining === 0
    assert.equal(isWindowExhausted({ name: "7 days", used: 99.9999999 }), true);
    assert.equal(isWindowExhausted({ name: "7 days", used: 99.9, remaining: 0 }), true);
    assert.equal(isWindowExhausted({ name: "7 days", amount: 9.9999999, limit: 10 }), true);
    assert.equal(isWindowExhausted({ name: "7 days", used: 99.5, remaining: 0.5 }), false);
    const floatHeld = summarizeProviderQuotas(
      [
        {
          provider: "claude",
          windows: [
            { name: "5 hours", used: 10, resetsAt: tPlus90m },
            { name: "7 days", used: 99.9999999, resetsAt: tPlus3d },
          ],
        },
      ],
      NOW,
    );
    assert.equal(floatHeld.windows.find((w) => w.name === "5 hours").held, 1);
    assert.equal(floatHeld.windows.find((w) => w.name === "5 hours").resetsAt, undefined);
  });

  it("supports multi-tier chains (30d -> 7d -> 5h), overall-to-scoped same-period blocking, and zero interference on Gemini CLI & Grok", () => {
    const t5h = new Date(NOW + 2 * 3_600_000).toISOString();
    const t7d = new Date(NOW + 4 * 86_400_000).toISOString();
    const t30d = new Date(NOW + 15 * 86_400_000).toISOString();
    const t24h = new Date(NOW + 18 * 3_600_000).toISOString();

    // 1. 3-tier chain: exhausted 30d blocks both 7d and 5h
    const chainSum = summarizeProviderQuotas(
      [
        {
          provider: "codex",
          windows: [
            { name: "5 hours", used: 15, resetsAt: t5h },
            { name: "7 days", used: 30, resetsAt: t7d },
            { name: "30 days", used: 100, resetsAt: t30d },
          ],
        },
      ],
      NOW,
      { resetStrategy: "earliest" },
    );
    const c5 = chainSum.windows.find((w) => w.name === "5 hours");
    const c7 = chainSum.windows.find((w) => w.name === "7 days");
    const c30 = chainSum.windows.find((w) => w.name === "30 days");
    assert.equal(c5.held, 1);
    assert.equal(c5.used, 100);
    assert.equal(c5.resetsAt, undefined);
    assert.equal(c7.held, 1);
    assert.equal(c7.used, 100);
    assert.equal(c7.resetsAt, undefined);
    assert.equal(c30.held, 0);
    assert.equal(c30.used, 100);
    assert.equal(c30.resetsAt, t30d);

    // 2. Overall 7d exhausted blocks same-period scoped "7 days · Sonnet"
    const scopedSum = summarizeProviderQuotas(
      [
        {
          provider: "claude",
          windows: [
            { name: "5 hours", used: 10, resetsAt: t5h },
            { name: "7 days", used: 100, resetsAt: t7d },
            { name: "7 days · Sonnet", used: 20, resetsAt: t7d },
          ],
        },
      ],
      NOW,
      { resetStrategy: "earliest" },
    );
    const sSonnet = scopedSum.windows.find((w) => w.name === "7 days · Sonnet");
    assert.equal(sSonnet.held, 1);
    assert.equal(sSonnet.used, 100);
    assert.equal(sSonnet.resetsAt, undefined);

    // 3. Gemini CLI per-model buckets remain strictly isolated
    const gemSnap = buildProviderSnapshotForProvider(
      [
        {
          provider: "gemini",
          user: "g1",
          windows: [
            { name: "gemini-2.5-pro", model: "gemini-2.5-pro", used: 100, resetsAt: t24h },
            { name: "gemini-2.5-flash", model: "gemini-2.5-flash", used: 10, resetsAt: t24h },
          ],
        },
      ],
      null,
      "gemini",
      { enabledProviders: { gemini: true }, pooledResetStrategy: "earliest" },
      NOW,
    );
    assert.equal(
      gemSnap.payload.buckets.find((b) => b.modelId === "gemini-2.5-pro").remainingFraction,
      0,
    );
    assert.equal(
      gemSnap.payload.buckets.find((b) => b.modelId === "gemini-2.5-pro").resetTime,
      t24h,
    );
    assert.equal(
      gemSnap.payload.buckets.find((b) => b.modelId === "gemini-2.5-flash").remainingFraction,
      0.9,
    );

    // 4. Grok single-window billing payload remains unaffected
    const grokSnap = buildProviderSnapshotForProvider(
      [
        {
          provider: "grok",
          user: "x1",
          windows: [{ name: "7 days", used: 100, resetsAt: t7d }],
        },
      ],
      null,
      "grok",
      { enabledProviders: { grok: true }, pooledResetStrategy: "earliest" },
      NOW,
    );
    assert.equal(grokSnap.payload.config.creditUsagePercent, 100);
    assert.equal(grokSnap.payload.config.currentPeriod.end, t7d);
  });

  it("annotates held account windows and hides suppressed short-window countdowns in Control UI", async () => {
    const nowReal = Date.now();
    const tPlus55m = new Date(nowReal + 55 * 60_000).toISOString();
    const tPlus90m = new Date(nowReal + 90 * 60_000).toISOString();
    const tPlus210m = new Date(nowReal + 210 * 60_000).toISOString();
    const tPlus3d = new Date(nowReal + 3 * 86_400_000).toISOString();

    const rawQuotas = [
      {
        provider: "claude",
        user: "held@example.com",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 46, remaining: 54, resetsAt: tPlus55m },
          { name: "7 days", used: 100, remaining: 0, resetsAt: tPlus3d },
        ],
      },
      {
        provider: "claude",
        user: "exception@example.com",
        plan: "pro",
        windows: [
          { name: "5 hours", used: 100, remaining: 0, resetsAt: tPlus210m },
          { name: "7 days", used: 100, remaining: 0, resetsAt: tPlus90m },
        ],
      },
    ];

    const annotated = annotateAccountWindows(rawQuotas[0], nowReal);
    assert.equal(annotated[0].held, true);
    assert.equal(annotated[0].effectiveRemaining, 0);
    assert.equal(annotated[0].displayResetsAt, null);
    assert.equal(annotated[1].held, undefined);

    const { proxyAccounts } = classifyMagpieQuotas(rawQuotas, null, { lang: "en" });
    const providers = buildProviderPoolSnapshots(
      proxyAccounts,
      { enabledProviders: { claude: true }, pooledResetStrategy: "earliest" },
      nowReal,
    );

    const html = renderUiHtml({ uiToken: "ui-held-test" });
    assert.ok(html.includes(".win-chip.held"));
    const scriptMatch = html.match(/<script>\n([\s\S]*?)\n<\/script>/);
    assert.ok(scriptMatch);

    const makeEl = () => ({
      textContent: "",
      innerHTML: "",
      value: "",
      checked: false,
      disabled: false,
      hidden: false,
      open: false,
      className: "",
      dataset: {},
      style: { setProperty() {} },
      classList: { toggle() {}, remove() {}, add() {} },
      addEventListener() {},
      querySelectorAll() {
        return [];
      },
    });
    const elements = new Map();
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl());
      return elements.get(id);
    };

    const statusPayload = {
      port: 3479,
      proxyUrl: "http://127.0.0.1:3479",
      pacUrl: "http://127.0.0.1:3479/proxy.pac",
      lang: "en",
      autoLang: "en",
      resolvedMagpieUrl: "http://127.0.0.1:3425",
      config: toPublicConfig({ ...defaultConfig(), enabledProviders: { ...defaultConfig().enabledProviders, claude: true }, pooledResetStrategy: "earliest" }),
      magpieError: "",
      ca: { sha256: "AA:BB", caCertPath: "/tmp/ca.crt", platform: "darwin", trust: { trusted: true, status: "trusted" }, commands: { macos: { install: "i", uninstall: "u" } } },
      providers,
      activity: [],
      stats: { interceptedCount: 0, passthroughEmptyCount: 0, directCount: 0 },
    };

    const ctx = vm.createContext({
      console,
      setTimeout,
      clearTimeout,
      URL,
      URLSearchParams,
      Date,
      Math,
      Number,
      String,
      Boolean,
      Array,
      Object,
      Set,
      Map,
      JSON,
      Promise,
      atob: (s) => Buffer.from(s, "base64").toString("binary"),
      navigator: { language: "en-US" },
      location: { search: "", href: "http://127.0.0.1:3479/", origin: "http://127.0.0.1:3479", hostname: "127.0.0.1", port: "3479", protocol: "http:", replace() {}, reload() {} },
      matchMedia: () => ({ matches: false }),
      document: {
        documentElement: { lang: "en", dataset: {}, style: { setProperty() {} } },
        title: "",
        getElementById: getEl,
        querySelectorAll: () => [],
      },
      fetch: async () => ({ ok: true, status: 200, json: async () => statusPayload }),
      window: null,
      parent: null,
    });
    ctx.window = ctx;
    ctx.parent = ctx;
    ctx.addEventListener = () => {};

    vm.runInContext(scriptMatch[1], ctx);
    await new Promise((r) => setTimeout(r, 30));

    const rendered = getEl("providersWrap").innerHTML;
    assert.ok(html.includes(".acct-row.dim .win-chip.held"));
    // Account 1 (weekly exhausted, 5h resets earlier): dimmed chip with escaped tooltip, 0% left, and NO 5h countdown
    assert.ok(
      rendered.includes('<span class="win-chip held" title="Held by 7 days">5 hours 0% left</span>'),
    );
    assert.equal(rendered.includes("5 hours 54% left"), false);
    // Account 2 (weekly resets in 1.5h, 5h also 100% resets in 3.5h): dimmed chip keeps 3.5h countdown
    assert.ok(
      rendered.includes(
        '<span class="win-chip held" title="Held by 7 days">5 hours 0% left · in 3.5h</span>',
      ),
    );
  });

  it("aligns partial or different-case pool names, isolates special-char pools, and separates same-name structured multi-period windows", () => {
    const t5h = new Date(NOW + 2 * 3_600_000).toISOString();
    const t7d = new Date(NOW + 4 * 86_400_000).toISOString();

    // 1. Case-insensitive pool match ("Gemini" vs "gemini")
    const caseWins = [
      { name: "5 hours", pool: "gemini", used: 20, resetsAt: t5h },
      { name: "7 days", pool: "Gemini", used: 100, resetsAt: t7d },
    ];
    assert.equal(evaluateWindowBlocking(caseWins, caseWins[0], NOW).blocked, true);

    // 2. Single-sided pool alignment in both directions, while keeping unrelated pools & global isolated
    const blockerHasPool = [
      { name: "Gemini · 5 hours", used: 20, resetsAt: t5h },
      { name: "Gemini · 7 days", pool: "Gemini", used: 100, resetsAt: t7d },
      { name: "Claude & GPT · 5 hours", used: 20, resetsAt: t5h },
      { name: "5 hours", used: 20, resetsAt: t5h },
    ];
    assert.equal(evaluateWindowBlocking(blockerHasPool, blockerHasPool[0], NOW).blocked, true);
    assert.equal(evaluateWindowBlocking(blockerHasPool, blockerHasPool[2], NOW).blocked, false);
    assert.equal(evaluateWindowBlocking(blockerHasPool, blockerHasPool[3], NOW).blocked, false);

    const targetHasPool = [
      { name: "Gemini · 5 hours", pool: "Gemini", used: 20, resetsAt: t5h },
      { name: "Gemini · 7 days", used: 100, resetsAt: t7d },
      { name: "Claude & GPT · 5 hours", pool: "Claude & GPT", used: 20, resetsAt: t5h },
    ];
    assert.equal(evaluateWindowBlocking(targetHasPool, targetHasPool[0], NOW).blocked, true);
    assert.equal(evaluateWindowBlocking(targetHasPool, targetHasPool[2], NOW).blocked, false);

    // Narrower sub-model inside a pool never blocks the pool-less matching pool name
    const narrowInPool = [
      { name: "Claude · 5 hours", used: 20, resetsAt: t5h },
      { name: "7 days · Sonnet", pool: "Claude", used: 100, resetsAt: t7d },
    ];
    assert.equal(evaluateWindowBlocking(narrowInPool, narrowInPool[0], NOW).blocked, false);

    // 3. Special-character & non-ASCII pool names without explicit `pool` field stay strictly isolated
    const specialPools = [
      { name: "Claude + GPT · 5 hours", used: 25, resetsAt: t5h },
      { name: "Gemini (Pro) · 7 days", used: 100, resetsAt: t7d },
      { name: "Claude/GPT · 5 hours", used: 30, resetsAt: t5h },
      { name: "中文模型池 · 5 hours", used: 10, resetsAt: t5h },
      { name: "中文模型池 · 7 days", used: 100, resetsAt: t7d },
    ];
    assert.equal(evaluateWindowBlocking(specialPools, specialPools[0], NOW).blocked, false);
    assert.equal(evaluateWindowBlocking(specialPools, specialPools[2], NOW).blocked, false);
    assert.equal(evaluateWindowBlocking(specialPools, specialPools[3], NOW).blocked, true);

    // 4. Same-name structured multi-period windows stay separated in summarizeProviderQuotas and Antigravity buckets
    const structuredMulti = [
      {
        provider: "antigravity",
        user: "ag-struct",
        windows: [
          { name: "Gemini", window: "5h", used: 20, resetsAt: t5h },
          { name: "Gemini", window: "weekly", used: 100, resetsAt: t7d },
          { name: "Claude & GPT", window: "5h", used: 35, resetsAt: t5h },
          { name: "Claude & GPT", window: "weekly", used: 40, resetsAt: t7d },
        ],
      },
    ];
    const structSum = summarizeProviderQuotas(structuredMulti, NOW, { resetStrategy: "earliest" });
    assert.equal(structSum.windows.length, 4);
    const agSnap = buildProviderSnapshotForProvider(
      structuredMulti,
      null,
      "antigravity",
      { enabledProviders: { antigravity: true }, pooledResetStrategy: "earliest" },
      NOW,
    );
    const gem5 = agSnap.payload.buckets.find((b) => b.bucketId === "gemini-5h");
    const gem7 = agSnap.payload.buckets.find((b) => b.bucketId === "gemini-weekly");
    const third5 = agSnap.payload.buckets.find((b) => b.bucketId === "3p-5h");
    const third7 = agSnap.payload.buckets.find((b) => b.bucketId === "3p-weekly");
    assert.ok(gem5 && gem7 && third5 && third7);
    assert.equal(gem5.window, "5h");
    assert.equal(gem5.remainingFraction, 0);
    assert.equal("resetTime" in gem5, false);
    assert.equal(gem7.window, "weekly");
    assert.equal(gem7.resetTime, t7d);
    assert.equal(third5.remainingFraction, 0.65);
    assert.equal(third5.resetTime, t5h);
    assert.equal(third7.remainingFraction, 0.6);

    // Same period across accounts (text name vs structured windowSeconds) still pools into one bucket
    const mergedSameSpan = summarizeProviderQuotas(
      [
        { provider: "claude", windows: [{ name: "5 hours", used: 20, resetsAt: t5h }] },
        {
          provider: "claude",
          windows: [{ name: "5 hours", windowSeconds: 18000, used: 60, resetsAt: t5h }],
        },
      ],
      NOW,
    );
    assert.equal(mergedSameSpan.windows.length, 1);
    assert.equal(mergedSameSpan.windows[0].accounts, 2);
    assert.equal(mergedSameSpan.windows[0].used, 40);
  });

  it("preserves resetCoverageComplete under latest/when-aligned, applies relative counting tolerance, and clamps sub-second Codex spans", () => {
    const tPlus55m = new Date(NOW + 55 * 60_000).toISOString();
    const tPlus57m = new Date(NOW + 57 * 60_000).toISOString();
    const tPlus90m = new Date(NOW + 90 * 60_000).toISOString();
    const tPlus210m = new Date(NOW + 210 * 60_000).toISOString();
    const tPlus3d = new Date(NOW + 3 * 86_400_000).toISOString();

    // 1. Mixed pool under `latest` and `when-aligned`: held account without 5h resetsAt must not poison unclockedUsedCount
    const mixedForStrategies = [
      {
        provider: "claude",
        windows: [
          { name: "5 hours", used: 100, resetsAt: tPlus55m },
          { name: "7 days", used: 20, resetsAt: tPlus3d },
        ],
      },
      {
        provider: "claude",
        windows: [
          { name: "5 hours", used: 80, resetsAt: tPlus57m },
          { name: "7 days", used: 30, resetsAt: tPlus3d },
        ],
      },
      {
        provider: "claude",
        windows: [
          { name: "5 hours", used: 0 },
          { name: "7 days", used: 100, resetsAt: tPlus3d },
        ],
      },
    ];
    const latestSum = summarizeProviderQuotas(mixedForStrategies, NOW, {
      resetStrategy: "latest",
      resetMergeWindowSecs: 300,
    });
    const w5Latest = latestSum.windows.find((w) => w.name === "5 hours");
    assert.equal(w5Latest.resetCoverageComplete, true);
    assert.equal(w5Latest.resetsAt, tPlus57m);

    const alignedSum = summarizeProviderQuotas(mixedForStrategies, NOW, {
      resetStrategy: "when-aligned",
      resetMergeWindowSecs: 300,
    });
    const w5Aligned = alignedSum.windows.find((w) => w.name === "5 hours");
    assert.equal(w5Aligned.allResetsAligned, true);
    assert.equal(w5Aligned.resetsAt, tPlus57m);

    // 2. Relative counting exhaustion tolerance and empty-string rejection + unified shouldSuppressBlockedReset
    assert.equal(isWindowExhausted({ name: "7 days", amount: 999999.5, limit: 1000000 }), true);
    assert.equal(isWindowExhausted({ name: "7 days", amount: "", limit: 10 }), false);
    assert.equal(isWindowExhausted({ name: "7 days", used: "" }), false);

    const countingExhaustedWin = { name: "5 hours", amount: 10, limit: 10, resetsAt: tPlus210m };
    const countingPartialWin = { name: "5 hours", amount: 5, limit: 10, resetsAt: tPlus210m };
    const earlierBlock = { blocked: true, blockerResetUnknown: false, maxBlockerResetMs: Date.parse(tPlus90m), blockerName: "7 days" };
    assert.equal(shouldSuppressBlockedReset(countingExhaustedWin, earlierBlock, { stale: false }, NOW), false);
    assert.equal(shouldSuppressBlockedReset(countingPartialWin, earlierBlock, { stale: false }, NOW), true);

    // 3. Sub-second durationMs never produces limit_window_seconds: 0 in Codex payload
    const codexSubSec = buildCodexUsagePayload(
      { windows: [{ name: "burst", durationMs: 200, used: 10, resetsAt: tPlus55m }] },
      NOW,
    );
    assert.equal(codexSubSec.rate_limit.primary_window.limit_window_seconds, 1);
  });
});
