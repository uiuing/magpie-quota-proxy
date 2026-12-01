import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { normalizeLang, VALID_LANGUAGE_SETTINGS } from "./i18n.mjs";
import { DEFAULT_RESET_MERGE_WINDOW_SECS } from "./pool.mjs";
import { isLoopbackHost, normalizeHostname, SUPPORTED_PROVIDERS } from "./rules.mjs";

export const DEFAULT_PORT = 3479;
export const VALID_REFRESH_MODES = ["kept", "live"];
export const VALID_SELECTION_MODES = ["all-except", "only-selected"];
export const VALID_POOLED_RESET_STRATEGIES = ["latest", "when-aligned", "earliest", "average", "none"];
export const VALID_POOLED_RESET_PICKS = ["latest", "earliest", "average"];
export const CONFIG_VERSION_SYM = Symbol("magpieQuotaProxyConfigVersion");

const PLUGIN_PACKAGE_NAME = "magpie-quota-proxy";
const PLUGIN_ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export function defaultConfig() {
  return {
    port: DEFAULT_PORT,
    magpieUrl: "",
    magpieApiKey: "",
    magpieApiKeyCleared: false,
    refreshMode: "kept",
    fallbackUpstreamOnEmpty: true,
    stripAnthropicRateLimitHeaders: true,
    pooledResetStrategy: "latest",
    pooledResetPick: "latest",
    resetMergeWindowSecs: DEFAULT_RESET_MERGE_WINDOW_SECS,
    upstreamProxy: "",
    noProxy: "",
    language: "auto",
    magpieLang: "",
    selectionMode: "all-except",
    enabledProviders: {
      claude: false,
      codex: false,
      gemini: false,
      antigravity: false,
      grok: false,
    },
    selectedAccounts: [],
    excludedAccounts: [],
  };
}

/**
 * Resolve Magpie's gateway base URL.
 * Prefers explicit config -> process.env.MAGPIE_ADDR (injected by Magpie's Bun host) -> 127.0.0.1:3425.
 */
export function resolveMagpieBaseUrl(magpieUrlOption, env = process.env) {
  let raw = String(magpieUrlOption || "").trim();
  if (!raw) {
    raw = String(env?.MAGPIE_ADDR || "").trim() || "127.0.0.1:3425";
  }
  if (!/^https?:\/\//i.test(raw)) {
    raw = `http://${raw}`;
  }
  try {
    const u = new URL(raw);
    if (
      u.hostname === "0.0.0.0" ||
      u.hostname === "::" ||
      u.hostname === "[::]" ||
      u.hostname === ""
    ) {
      u.hostname = "127.0.0.1";
    }
    return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}`;
  } catch {
    return "http://127.0.0.1:3425";
  }
}

export function parsePort(value) {
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

export function parseResetMergeWindowSecs(value) {
  if (value === "" || value === null || value === undefined) return null;
  const n = Number(value);
  return Number.isInteger(n) && n >= 0 && n <= 86400 ? n : null;
}

export function parseResetMergeWindowMins(value) {
  if (value === "" || value === null || value === undefined) return null;
  const n = Number(value);
  return Number.isInteger(n) && n >= 0 && n <= 1440 ? n : null;
}

const ALLOWED_UPSTREAM_PROTOCOLS = new Set(["http:", "https:", "socks5:", "socks5h:"]);

function defaultPortForProtocol(protocol) {
  if (protocol === "https:") return 443;
  if (protocol === "socks5:" || protocol === "socks5h:") return 1080;
  return 80;
}

export function isLocalInterfaceAddress(rawHost) {
  const target = normalizeHostname(rawHost);
  if (!target) return false;
  const stripped = target.includes("%") ? target.slice(0, target.indexOf("%")) : target;
  if (isLoopbackHost(stripped)) return true;
  try {
    const ifaces = os.networkInterfaces();
    for (const entries of Object.values(ifaces || {})) {
      for (const info of entries || []) {
        const addr = normalizeHostname(info?.address || "");
        const cleanAddr = addr.includes("%") ? addr.slice(0, addr.indexOf("%")) : addr;
        if (cleanAddr && cleanAddr === stripped) return true;
      }
    }
  } catch {}
  return false;
}

/**
 * Validate an upstream HTTP/HTTPS/SOCKS5 proxy URL and block self-loops to the proxy's own listening port.
 */
export function validateUpstreamProxy(raw, activePort) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) return { ok: true, value: "" };

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = `http://${candidate}`;
  }

  let u;
  try {
    u = new URL(candidate);
  } catch {
    return { ok: false, error: "Invalid upstreamProxy URL" };
  }

  if (!ALLOWED_UPSTREAM_PROTOCOLS.has(u.protocol)) {
    return {
      ok: false,
      error: "upstreamProxy must use http://, https://, socks5://, or socks5h://",
    };
  }
  if (!u.hostname) {
    return { ok: false, error: "upstreamProxy is missing a host" };
  }

  const effectivePort = u.port ? Number(u.port) : defaultPortForProtocol(u.protocol);
  if (!Number.isInteger(effectivePort) || effectivePort < 1 || effectivePort > 65535) {
    return { ok: false, error: "upstreamProxy has an invalid port" };
  }

  let decodedUser = "";
  let decodedPass = "";
  try {
    decodedUser = decodeURIComponent(u.username || "");
    decodedPass = decodeURIComponent(u.password || "");
  } catch {
    return { ok: false, error: "Invalid percent-encoding in upstreamProxy credentials" };
  }

  if (u.protocol === "socks5:" || u.protocol === "socks5h:") {
    const hasAnyCred = Boolean(u.username || u.password);
    if (hasAnyCred) {
      const userBytes = Buffer.byteLength(decodedUser, "utf8");
      const passBytes = Buffer.byteLength(decodedPass, "utf8");
      if (userBytes < 1 || passBytes < 1) {
        return {
          ok: false,
          error: "SOCKS5 authentication requires both username and password (1-255 bytes each)",
        };
      }
      if (userBytes > 255 || passBytes > 255) {
        return {
          ok: false,
          error: "SOCKS5 username and password must each be at most 255 bytes",
        };
      }
    }
  }

  if (
    activePort &&
    effectivePort === Number(activePort) &&
    (isLoopbackHost(u.hostname) || isLocalInterfaceAddress(u.hostname))
  ) {
    return {
      ok: false,
      error: `upstreamProxy cannot point to this proxy's own port (${activePort})`,
    };
  }

  return { ok: true, value: u.toString().replace(/\/+$/, "") };
}

/**
 * Strip embedded credentials from an upstream proxy URL for safe UI/log display.
 */
export function redactUpstreamProxy(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) return "";
  try {
    const u = new URL(trimmed);
    if (!u.username && !u.password) {
      return u.toString().replace(/\/+$/, "");
    }
    u.username = "";
    u.password = "";
    return u.toString().replace(/\/+$/, "");
  } catch {
    return "";
  }
}

export function hasUpstreamProxyAuth(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) return false;
  try {
    const u = new URL(trimmed);
    return Boolean(u.username || u.password);
  } catch {
    return false;
  }
}

export function formatUpstreamHostPort(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) return "";
  try {
    const u = new URL(trimmed);
    const effectivePort = u.port ? Number(u.port) : defaultPortForProtocol(u.protocol);
    return `${u.hostname}:${effectivePort}`;
  } catch {
    return "";
  }
}

function normalizeStringList(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const s = String(item ?? "").trim();
    if (s && !seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  return out;
}

export function normalizeConfig(input, base = defaultConfig(), { activePort } = {}) {
  const src = input && typeof input === "object" ? input : {};
  const port = parsePort(src.port) ?? base.port;
  const effectiveActivePort = parsePort(activePort) ?? port;

  const magpieUrl =
    typeof src.magpieUrl === "string" ? src.magpieUrl.trim() : base.magpieUrl;

  let magpieApiKey = base.magpieApiKey || "";
  let magpieApiKeyCleared = Boolean(base.magpieApiKeyCleared);
  if (src.clearMagpieApiKey === true || src.magpieApiKeyCleared === true) {
    magpieApiKey = "";
    magpieApiKeyCleared = true;
  } else if (typeof src.magpieApiKey === "string" && src.magpieApiKey.trim() !== "") {
    magpieApiKey = src.magpieApiKey.trim();
    magpieApiKeyCleared = false;
  }

  let refreshMode = base.refreshMode;
  if (VALID_REFRESH_MODES.includes(src.refreshMode)) {
    refreshMode = src.refreshMode;
  } else if (typeof src.keptOnly === "boolean") {
    refreshMode = src.keptOnly ? "kept" : "live";
  }

  const fallbackUpstreamOnEmpty =
    typeof src.fallbackUpstreamOnEmpty === "boolean"
      ? src.fallbackUpstreamOnEmpty
      : base.fallbackUpstreamOnEmpty;

  const stripAnthropicRateLimitHeaders =
    typeof src.stripAnthropicRateLimitHeaders === "boolean"
      ? src.stripAnthropicRateLimitHeaders
      : base.stripAnthropicRateLimitHeaders;

  const pooledResetStrategy = VALID_POOLED_RESET_STRATEGIES.includes(src.pooledResetStrategy)
    ? src.pooledResetStrategy
    : base.pooledResetStrategy;

  const pooledResetPick = VALID_POOLED_RESET_PICKS.includes(pooledResetStrategy)
    ? pooledResetStrategy
    : VALID_POOLED_RESET_PICKS.includes(src.pooledResetPick)
      ? src.pooledResetPick
      : VALID_POOLED_RESET_PICKS.includes(base.pooledResetPick)
        ? base.pooledResetPick
        : "latest";

  const parsedSecs = parseResetMergeWindowSecs(src.resetMergeWindowSecs);
  const parsedMins =
    parsedSecs === null && src.resetMergeWindowSecs === undefined
      ? parseResetMergeWindowMins(src.resetMergeWindowMins)
      : null;
  const resetMergeWindowSecs =
    parsedSecs !== null
      ? parsedSecs
      : parsedMins !== null
        ? parsedMins * 60
        : base.resetMergeWindowSecs;

  let upstreamProxy = base.upstreamProxy;
  if (src.clearUpstreamAuth === true && upstreamProxy) {
    upstreamProxy = redactUpstreamProxy(upstreamProxy);
  }
  if (typeof src.upstreamProxy === "string") {
    const check = validateUpstreamProxy(src.upstreamProxy, effectiveActivePort);
    if (check.ok) {
      upstreamProxy = check.value;
    }
  }

  const noProxy = typeof src.noProxy === "string" ? src.noProxy.trim() : base.noProxy;

  const language = VALID_LANGUAGE_SETTINGS.includes(src.language)
    ? src.language
    : VALID_LANGUAGE_SETTINGS.includes(base.language)
      ? base.language
      : "auto";

  const magpieLang =
    typeof src.magpieLang === "string" ? normalizeLang(src.magpieLang) : base.magpieLang || "";

  const selectionMode = VALID_SELECTION_MODES.includes(src.selectionMode)
    ? src.selectionMode
    : base.selectionMode;

  const enabledProviders = {};
  for (const p of SUPPORTED_PROVIDERS) {
    if (src.enabledProviders && typeof src.enabledProviders[p] === "boolean") {
      enabledProviders[p] = src.enabledProviders[p];
    } else if (base?.enabledProviders && typeof base.enabledProviders[p] === "boolean") {
      enabledProviders[p] = base.enabledProviders[p];
    } else {
      enabledProviders[p] = false;
    }
  }

  const selectedAccounts =
    src.selectedAccounts !== undefined
      ? normalizeStringList(src.selectedAccounts)
      : Array.isArray(base?.selectedAccounts)
        ? [...base.selectedAccounts]
        : [];

  const excludedAccounts =
    src.excludedAccounts !== undefined
      ? normalizeStringList(src.excludedAccounts)
      : Array.isArray(base?.excludedAccounts)
        ? [...base.excludedAccounts]
        : [];

  return {
    port,
    magpieUrl,
    magpieApiKey,
    magpieApiKeyCleared,
    refreshMode,
    fallbackUpstreamOnEmpty,
    stripAnthropicRateLimitHeaders,
    pooledResetStrategy,
    pooledResetPick,
    resetMergeWindowSecs,
    upstreamProxy,
    noProxy,
    language,
    magpieLang,
    selectionMode,
    enabledProviders,
    selectedAccounts,
    excludedAccounts,
  };
}

export function readJsonSafe(filePath) {
  if (!filePath) return null;
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

export function writeJsonAtomic(filePath, data) {
  if (!filePath) return;
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

export function normalizePluginSpecMatch(entry, pluginRootDir = PLUGIN_ROOT_DIR) {
  if (!entry || typeof entry !== "object") return false;
  if (String(entry.id || "").trim().toLowerCase() === PLUGIN_PACKAGE_NAME) {
    return true;
  }
  const raw = String(entry.spec || "").trim();
  if (!raw) return false;

  // 1. Exact npm package name (optional @scope/ and/or @version or @tag,
  //    e.g. magpie-quota-proxy@0.1.0, @scope/magpie-quota-proxy@latest)
  const lower = raw.toLowerCase();
  if (
    lower === PLUGIN_PACKAGE_NAME ||
    new RegExp(`^${PLUGIN_PACKAGE_NAME}@[^/\\s]+$`).test(lower) ||
    new RegExp(`^@[^/\\s]+/${PLUGIN_PACKAGE_NAME}(?:@[^/\\s]+)?$`).test(lower)
  ) {
    return true;
  }

  // 2. Exact github:<owner>/magpie-quota-proxy (optional .git, #ref, or @ref)
  const ghMatch = raw.match(/^github:([^/\s#]+)\/([^/\s#@]+?)(?:\.git)?(?:[#@].*)?$/i);
  if (ghMatch && ghMatch[2].toLowerCase() === PLUGIN_PACKAGE_NAME) {
    return true;
  }

  // 3. Exact file:// URL or filesystem path matching plugin root or exact basename
  if (/^file:\/\//i.test(raw)) {
    try {
      const resolved = path.resolve(fileURLToPath(raw));
      if (
        resolved === path.resolve(pluginRootDir) ||
        path.basename(resolved).toLowerCase() === PLUGIN_PACKAGE_NAME
      ) {
        return true;
      }
    } catch {}
    return false;
  }

  if (/^https?:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      const segs = u.pathname.replace(/\/+$/, "").split("/").filter(Boolean);
      const last = (segs[segs.length - 1] || "").replace(/\.git$/i, "").toLowerCase();
      return last === PLUGIN_PACKAGE_NAME;
    } catch {
      return false;
    }
  }

  // Local path (absolute or relative, e.g. ./magpie-quota-proxy or /path/to/magpie-quota-proxy)
  if (raw.includes("/") || raw.includes("\\") || raw.startsWith(".")) {
    const cleaned = raw.replace(/[\\/]+$/, "");
    const resolved = path.resolve(cleaned);
    if (
      resolved === path.resolve(pluginRootDir) ||
      path.basename(cleaned).toLowerCase() === PLUGIN_PACKAGE_NAME
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Inspect Magpie's `plugins.json` for this plugin's entry and whether `options.port`
 * was explicitly configured there (as opposed to a default from package.json).
 */
export function readPluginPortFromMagpie({
  configDir,
  pluginRootDir = PLUGIN_ROOT_DIR,
} = {}) {
  if (!configDir) {
    return { found: false, hasExplicitPort: false, port: null };
  }
  const pluginsPath = path.join(configDir, "plugins.json");
  const parsed = readJsonSafe(pluginsPath);
  if (!parsed || !Array.isArray(parsed.plugins)) {
    return { found: false, hasExplicitPort: false, port: null };
  }
  const entry = parsed.plugins.find((e) => normalizePluginSpecMatch(e, pluginRootDir));
  if (!entry) {
    return { found: false, hasExplicitPort: false, port: null };
  }
  const explicitPort = parsePort(entry?.options?.port);
  return {
    found: true,
    hasExplicitPort: explicitPort !== null,
    port: explicitPort,
  };
}

/**
 * Sync this plugin's `options.port` inside Magpie's `plugins.json` (if present),
 * so Magpie's boot.js, `magpie.page.service`, and future restarts follow the new port.
 * Uses exact normalized plugin identity matching and returns structured status:
 * `{ status: "updated" | "noop" | "error", updated: boolean, reason: string }`.
 */
export function syncPluginPortInMagpie({
  configDir,
  port,
  pluginRootDir = PLUGIN_ROOT_DIR,
} = {}) {
  if (!configDir || !parsePort(port)) {
    return { status: "noop", updated: false, reason: "no-config-dir" };
  }
  const pluginsPath = path.join(configDir, "plugins.json");
  if (!fs.existsSync(pluginsPath)) {
    return { status: "noop", updated: false, reason: "no-plugins-json" };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(pluginsPath, "utf8"));
    if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.plugins)) {
      return {
        status: "error",
        updated: false,
        reason: "invalid-plugins-json",
        error: "plugins.json is missing a valid plugins array",
      };
    }
    const idx = parsed.plugins.findIndex((e) => normalizePluginSpecMatch(e, pluginRootDir));
    if (idx < 0) {
      return { status: "noop", updated: false, reason: "entry-not-found" };
    }
    const entry = parsed.plugins[idx];
    const prevOpts = entry.options && typeof entry.options === "object" ? entry.options : {};
    if (Number(prevOpts.port) === port) {
      return { status: "noop", updated: false, reason: "up-to-date" };
    }
    parsed.plugins[idx] = {
      ...entry,
      options: { ...prevOpts, port },
    };
    writeJsonAtomic(pluginsPath, parsed);
    return { status: "updated", updated: true, reason: "saved" };
  } catch (err) {
    const msg = String(err?.message || err);
    return { status: "error", updated: false, reason: msg, error: msg };
  }
}

export function toPublicConfig(cfg) {
  const c = {
    ...cfg,
    enabledProviders: { ...(cfg?.enabledProviders || {}) },
    selectedAccounts: [...(cfg?.selectedAccounts || [])],
    excludedAccounts: [...(cfg?.excludedAccounts || [])],
  };
  const hasMagpieApiKey = Boolean(c.magpieApiKey);
  delete c.magpieApiKey;
  delete c.magpieApiKeyCleared;
  const rawUpstream = c.upstreamProxy || "";
  const hasUpstreamAuth = hasUpstreamProxyAuth(rawUpstream);
  c.upstreamProxy = redactUpstreamProxy(rawUpstream);
  return {
    ...c,
    hasMagpieApiKey,
    hasUpstreamAuth,
    upstreamProxyHostPort: formatUpstreamHostPort(rawUpstream),
  };
}

export function resolveStorageDir(configDir) {
  if (configDir === null) return null;
  return configDir || path.join(os.homedir(), ".config", "magpie-quota-proxy");
}

export function createConfigStore({ configDir, hostOptions = {}, hostPortExplicit } = {}) {
  const storageDir = resolveStorageDir(configDir);
  const filePath = storageDir ? path.join(storageDir, "quota-proxy.json") : null;

  const saved = readJsonSafe(filePath);
  const rawHostPort = parsePort(hostOptions?.port);
  const magpiePort = readPluginPortFromMagpie({ configDir });

  // Distinguish an explicit user port (from plugins.json options.port or CLI PORT env)
  // from a manifest default (3479) so default host options never overwrite a saved custom port.
  let effectiveHostPort = null;
  if (hostPortExplicit === true) {
    effectiveHostPort = rawHostPort;
  } else if (hostPortExplicit === false) {
    effectiveHostPort = null;
  } else if (magpiePort.found) {
    if (magpiePort.hasExplicitPort) {
      effectiveHostPort = rawHostPort ?? magpiePort.port;
    } else if (rawHostPort && rawHostPort !== DEFAULT_PORT) {
      effectiveHostPort = rawHostPort;
    }
  } else if (rawHostPort && rawHostPort !== DEFAULT_PORT) {
    effectiveHostPort = rawHostPort;
  }

  const fromHost = normalizeConfig(
    effectiveHostPort !== null ? { ...hostOptions, port: effectiveHostPort } : hostOptions,
    defaultConfig(),
  );

  let current = saved
    ? normalizeConfig(
        {
          ...saved,
          ...(effectiveHostPort !== null ? { port: effectiveHostPort } : {}),
        },
        fromHost,
      )
    : fromHost;
  let version = 1;

  return {
    filePath,
    storageDir,
    configDir: configDir || "",
    getVersion() {
      return version;
    },
    get() {
      const copy = {
        ...current,
        enabledProviders: { ...current.enabledProviders },
        selectedAccounts: [...current.selectedAccounts],
        excludedAccounts: [...current.excludedAccounts],
      };
      Object.defineProperty(copy, CONFIG_VERSION_SYM, {
        value: version,
        enumerable: false,
        configurable: false,
        writable: false,
      });
      return copy;
    },
    getPublic() {
      return toPublicConfig(current);
    },
    update(patch, { allowPortChange = false, activePort } = {}) {
      const safePatch = { ...(patch && typeof patch === "object" ? patch : {}) };
      if (!allowPortChange) {
        delete safePatch.port;
      }
      const candidate = normalizeConfig(safePatch, current, { activePort });
      // Persist BEFORE publishing to memory so failed disk writes never split in-memory state.
      if (filePath) {
        writeJsonAtomic(filePath, candidate);
      }
      current = candidate;
      version += 1;
      return this.get();
    },
    /**
     * Atomically sync the bound port back to `quota-proxy.json` when disk state differs
     * (e.g. port was changed via Magpie's `plugins.json` options), keeping both sources aligned.
     */
    syncPersistedPort(boundPort) {
      const validPort = parsePort(boundPort);
      if (!filePath || !validPort) {
        return { updated: false, port: current.port };
      }
      const diskSaved = readJsonSafe(filePath);
      const diskPort = diskSaved ? parsePort(diskSaved.port) : null;
      const shouldWrite =
        (diskSaved !== null && diskPort !== validPort) ||
        (diskSaved === null && validPort !== DEFAULT_PORT);
      if (!shouldWrite) {
        return { updated: false, port: validPort };
      }
      this.update({ port: validPort }, { allowPortChange: true, activePort: validPort });
      return { updated: true, port: validPort };
    },
  };
}
