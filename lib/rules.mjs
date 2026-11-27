// Hardcoded narrow allowlist of quota query targets and security guards.
// The proxy ONLY terminates TLS for hosts in this allowlist (when enabled),
// and ONLY replaces responses for the exact quota query paths below.
// All other hosts are pure TCP tunnels; all other paths on allowlisted hosts
// are streamed transparently to the real upstream without inspecting headers/bodies.

import net from "node:net";

export const GOOGLE_CODE_ASSIST_HOSTS = Object.freeze([
  "cloudcode-pa.googleapis.com",
  "daily-cloudcode-pa.googleapis.com",
  "daily-cloudcode-pa.sandbox.googleapis.com",
]);

export const PROVIDER_RULES = Object.freeze([
  Object.freeze({
    provider: "claude",
    displayName: "Claude",
    host: "api.anthropic.com",
    hosts: Object.freeze(["api.anthropic.com"]),
    method: "GET",
    path: "/api/oauth/usage",
    pathMatch: "exact",
    directPath: "/direct/claude/api/oauth/usage",
  }),
  Object.freeze({
    provider: "codex",
    displayName: "Codex (ChatGPT)",
    host: "chatgpt.com",
    hosts: Object.freeze(["chatgpt.com"]),
    method: "GET",
    path: "/backend-api/wham/usage",
    pathMatch: "exact",
    directPath: "/direct/codex/backend-api/wham/usage",
  }),
  Object.freeze({
    provider: "gemini",
    displayName: "Gemini CLI",
    host: "cloudcode-pa.googleapis.com",
    hosts: GOOGLE_CODE_ASSIST_HOSTS,
    method: "POST",
    path: "/v1internal:retrieveUserQuota",
    pathMatch: "suffix",
    directPath: "/direct/gemini/v1internal:retrieveUserQuota",
  }),
  Object.freeze({
    provider: "antigravity",
    displayName: "Antigravity",
    host: "daily-cloudcode-pa.googleapis.com",
    hosts: GOOGLE_CODE_ASSIST_HOSTS,
    method: "POST",
    path: "/v1internal:retrieveUserQuotaSummary",
    pathMatch: "suffix",
    directPath: "/direct/antigravity/v1internal:retrieveUserQuotaSummary",
  }),
  Object.freeze({
    provider: "grok",
    displayName: "Grok",
    host: "cli-chat-proxy.grok.com",
    hosts: Object.freeze(["cli-chat-proxy.grok.com"]),
    method: "GET",
    path: "/v1/billing",
    pathMatch: "exact",
    directPath: "/direct/grok/v1/billing",
  }),
]);

export const SUPPORTED_PROVIDERS = Object.freeze(PROVIDER_RULES.map((r) => r.provider));

const ALL_MITM_HOSTS_LIST = Object.freeze([
  ...new Set(PROVIDER_RULES.flatMap((r) => r.hosts)),
]);

export const ALLOWED_MITM_HOSTS = Object.freeze(new Set(ALL_MITM_HOSTS_LIST));

const RULES_BY_HOST = new Map();
for (const rule of PROVIDER_RULES) {
  for (const h of rule.hosts) {
    let arr = RULES_BY_HOST.get(h);
    if (!arr) {
      arr = [];
      RULES_BY_HOST.set(h, arr);
    }
    arr.push(rule);
  }
}
const RULE_BY_PROVIDER = new Map(PROVIDER_RULES.map((r) => [r.provider, r]));
const RULE_BY_DIRECT_PATH = new Map(PROVIDER_RULES.map((r) => [r.directPath, r]));

export function normalizeHostname(rawHost) {
  let h = String(rawHost || "").trim().toLowerCase();
  if (!h) return "";
  if (h.startsWith("[") && h.endsWith("]")) {
    h = h.slice(1, -1);
  }
  return h.replace(/\.$/, "");
}

export function getRuleByProvider(provider) {
  return RULE_BY_PROVIDER.get(String(provider || "").trim().toLowerCase()) || null;
}

export function getRulesByHost(host) {
  return RULES_BY_HOST.get(normalizeHostname(host)) || [];
}

export function getRuleByHost(host) {
  const rules = getRulesByHost(host);
  return rules[0] || null;
}

export function isAllowlistedMitmHost(host) {
  return ALLOWED_MITM_HOSTS.has(normalizeHostname(host));
}

export function shouldInterceptHost(host, enabledProviders = {}) {
  const rules = getRulesByHost(host);
  if (rules.length === 0) return false;
  return rules.some((rule) => enabledProviders?.[rule.provider] === true);
}

/**
 * Return the deduplicated list of allowlisted MITM hosts that have at least one
 * enabled provider rule. Used by dynamic `/proxy.pac` generation.
 */
export function getEnabledMitmHosts(enabledProviders = {}) {
  return ALL_MITM_HOSTS_LIST.filter((host) => shouldInterceptHost(host, enabledProviders));
}

/**
 * Match a decrypted request inside a CONNECT tunnel for an allowlisted host.
 * Supports exact-path rules and suffix-path rules (with optional query string
 * and optional single trailing slash).
 */
export function matchQuotaRequest(host, method, rawUrl, enabledProviders = {}) {
  const cleanHost = normalizeHostname(host);
  const rules = getRulesByHost(cleanHost);
  if (rules.length === 0) return null;

  const upperMethod = String(method || "").toUpperCase();
  let pathname = "";
  try {
    pathname = new URL(String(rawUrl || "/"), `https://${cleanHost}`).pathname;
  } catch {
    return null;
  }
  const normalizedPath = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;

  for (const rule of rules) {
    if (enabledProviders?.[rule.provider] !== true) continue;
    if (upperMethod !== rule.method) continue;
    if (rule.pathMatch === "suffix") {
      if (normalizedPath.endsWith(rule.path)) return rule;
    } else if (normalizedPath === rule.path) {
      return rule;
    }
  }
  return null;
}

/**
 * Match a CA-free direct HTTP quota endpoint, e.g. `/direct/claude/api/oauth/usage`
 * or `/direct/gemini/v1internal:retrieveUserQuota`.
 */
export function matchDirectRequest(method, pathname) {
  const upperMethod = String(method || "").toUpperCase();
  const normalizedPath =
    pathname && pathname.length > 1 ? pathname.replace(/\/+$/, "") : String(pathname || "");
  const rule = RULE_BY_DIRECT_PATH.get(normalizedPath) || null;
  if (!rule) return null;
  if (upperMethod === rule.method) return rule;
  // Allow read-only GET convenience calls for POST quota endpoints (Gemini / Antigravity).
  if (rule.method === "POST" && upperMethod === "GET") return rule;
  return null;
}

/**
 * Parse a CONNECT authority (`host:port` or `[ipv6]:port`).
 * Returns `{ host, port }` or `null` if malformed.
 */
export function parseConnectTarget(authority) {
  const raw = String(authority || "").trim();
  if (!raw || /\s/.test(raw)) return null;

  let host = "";
  let portStr = "";

  if (raw.startsWith("[")) {
    const closeIdx = raw.indexOf("]");
    if (closeIdx < 2) return null;
    host = raw.slice(1, closeIdx);
    const rest = raw.slice(closeIdx + 1);
    if (!rest.startsWith(":")) return null;
    portStr = rest.slice(1);
  } else {
    const colonIdx = raw.lastIndexOf(":");
    if (colonIdx <= 0) return null;
    host = raw.slice(0, colonIdx);
    portStr = raw.slice(colonIdx + 1);
    if (host.includes(":")) return null; // unbracketed IPv6
  }

  if (!/^\d+$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;

  const cleanHost = normalizeHostname(host);
  if (!cleanHost) return null;
  return { host: cleanHost, port };
}

function parseIpv6Groups(raw) {
  let s = String(raw || "").trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1);
  }
  const zoneIdx = s.indexOf("%");
  if (zoneIdx >= 0) s = s.slice(0, zoneIdx);
  if (!s || !s.includes(":")) return null;

  // Handle trailing embedded IPv4 (e.g. ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:127.0.0.1)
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

  const dblIdx = s.indexOf("::");
  if (dblIdx >= 0) {
    if (s.indexOf("::", dblIdx + 2) >= 0) return null; // multiple ::
    const leftRaw = s.slice(0, dblIdx);
    const rightRaw = s.slice(dblIdx + 2);
    const left = leftRaw ? leftRaw.split(":") : [];
    const right = rightRaw ? rightRaw.split(":") : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    const parts = [...left, ...Array(missing).fill("0"), ...right];
    if (parts.length !== 8 || !parts.every((p) => /^[0-9a-f]{1,4}$/.test(p))) return null;
    return parts.map((p) => parseInt(p, 16));
  }

  const parts = s.split(":");
  if (parts.length !== 8 || !parts.every((p) => /^[0-9a-f]{1,4}$/.test(p))) return null;
  return parts.map((p) => parseInt(p, 16));
}

function isLoopbackIpv6Groups(groups) {
  if (!groups || groups.length !== 8) return false;
  const zero0to4 =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0;
  if (!zero0to4) return false;

  // :: and ::1
  if (groups[5] === 0 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
    return true;
  }

  // ::ffff:0:0/96 (IPv4-mapped IPv6 covering 127.0.0.0/8 and 0.0.0.0/8)
  if (groups[5] === 0xffff) {
    const firstOctet = (groups[6] >> 8) & 0xff;
    if (firstOctet === 127 || firstOctet === 0) return true;
  }

  return false;
}

function isLoopbackSingleCandidate(cand) {
  if (!cand) return true;

  if (
    cand === "localhost" ||
    cand.endsWith(".localhost") ||
    cand === "0.0.0.0" ||
    cand === "::" ||
    cand === "::1"
  ) {
    return true;
  }

  // Standard IPv4 literal check (127.0.0.0/8 or 0.0.0.0/8)
  if (net.isIPv4(cand)) {
    const firstOctet = Number(cand.split(".")[0]);
    return firstOctet === 127 || firstOctet === 0;
  }

  // Single-integer IPv4 bypasses: leading-zero octal (e.g. 017700000001), hex (0x7f000001), decimal (2130706433)
  let intVal = NaN;
  if (/^0[0-7]+$/.test(cand)) {
    intVal = parseInt(cand, 8);
  } else if (/^0x[0-9a-f]+$/i.test(cand)) {
    intVal = parseInt(cand, 16);
  } else if (/^\d+$/.test(cand)) {
    intVal = Number(cand);
  }
  if (Number.isInteger(intVal) && intVal >= 0 && intVal <= 0xffffffff) {
    const firstOctet = (intVal >>> 24) & 0xff;
    if (firstOctet === 127 || firstOctet === 0) return true;
  }

  // Full 128-bit IPv6 check (::1, ::, and ::ffff:0:0/96 for 127.0.0.0/8 & 0.0.0.0/8)
  if (cand.includes(":")) {
    const groups = parseIpv6Groups(cand);
    if (groups && isLoopbackIpv6Groups(groups)) return true;
  }

  return false;
}

/**
 * Return true if `rawHost` targets loopback or unspecified local interfaces.
 * Used to block CONNECT/HTTP proxy SSRF and self-loop attacks.
 */
export function isLoopbackHost(rawHost) {
  const h = normalizeHostname(rawHost);
  if (!h) return true;

  const zoneIdx = h.indexOf("%");
  const stripped = zoneIdx >= 0 ? h.slice(0, zoneIdx) : h;
  if (!stripped) return true;

  const candidates = [stripped];

  // WHATWG URL canonicalization normalizes shorthand/octal/hex IPv4 (127.1, 0177.0.0.1,
  // 0x7f.0.0.1, 017700000001) and non-canonical IPv6 ([0::1], [::0:1], [::0001],
  // [0:0:0:0:0:ffff:127.0.0.1], [0:0:0:0:0:ffff:7f00:1]).
  try {
    const urlInput = stripped.includes(":") ? `http://[${stripped}]` : `http://${stripped}`;
    const canonical = normalizeHostname(new URL(urlInput).hostname);
    if (canonical && canonical !== stripped) {
      candidates.push(canonical);
    }
  } catch {
    // Non-URL-parseable strings still fall through to direct literal & IPv6 checks below.
  }

  for (const cand of candidates) {
    if (isLoopbackSingleCandidate(cand)) return true;
  }

  return false;
}
