// Language handling shared by the proxy backend and control UI.
// Supported: zh-CN, zh-TW, en. "auto" follows Magpie's UI language,
// then the system locale, then English.

export const SUPPORTED_LANGS = ["zh-CN", "zh-TW", "en"];
export const VALID_LANGUAGE_SETTINGS = ["auto", ...SUPPORTED_LANGS];

export function normalizeLang(raw) {
  const s = String(raw || "").trim().replace(/_/g, "-").toLowerCase();
  if (!s || s === "c" || s === "posix") return "";
  if (s.startsWith("zh")) {
    return /(?:-tw|-hk|-mo|-hant)/.test(s) ? "zh-TW" : "zh-CN";
  }
  return s.startsWith("en") ? "en" : s.length >= 2 ? "en" : "";
}

export function systemLang(env = process.env) {
  for (const k of ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"]) {
    const v = normalizeLang(String(env?.[k] || "").split(/[.:@]/)[0]);
    if (v) return v;
  }
  try {
    return normalizeLang(Intl.DateTimeFormat().resolvedOptions().locale) || "en";
  } catch {
    return "en";
  }
}

export function resolveLang(cfg, env = process.env) {
  if (SUPPORTED_LANGS.includes(cfg?.language)) return cfg.language;
  return normalizeLang(cfg?.magpieLang) || systemLang(env);
}

function fill(template, vars = {}) {
  return String(template).replace(/\{(\w+)\}/g, (_, k) => (vars[k] ?? `{${k}}`));
}

const COMMON_TEXT = {
  "zh-CN": {
    from: "{base}（来自 {from}）",
    accounts: "{n} 个账号",
  },
  "zh-TW": {
    from: "{base}（來自 {from}）",
    accounts: "{n} 個帳號",
  },
  en: {
    from: "{base} (via {from})",
    accounts: "{n} accounts",
  },
};

export function commonText(lang, key, vars) {
  const table = COMMON_TEXT[lang] || COMMON_TEXT.en;
  return fill(table[key] ?? COMMON_TEXT.en[key] ?? key, vars);
}
