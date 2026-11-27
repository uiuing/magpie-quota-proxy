// Local unique Root CA and on-demand allowlist-only leaf certificate manager.
// Security invariants:
// - Uses child_process.execFile with argument arrays only (zero shell interpolation).
// - CA directory is mode 0700; ca.key is mode 0600; ca.crt is mode 0644.
// - Leaf certificates are ONLY issued for hosts in ALLOWED_MITM_HOSTS.
// - Leaf certificates are cached in memory; temp OpenSSL files live in a 0700 temp dir
//   and are deleted unconditionally in `finally`.
// - Leaf validity is 365 days (<= 397-day Apple/Chromium maximum) with SAN + serverAuth EKU.

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { ALLOWED_MITM_HOSTS, isAllowlistedMitmHost, normalizeHostname } from "./rules.mjs";

export { ALLOWED_MITM_HOSTS };

const execFileAsync = promisify(execFile);

const CA_DAYS = 3650;
const LEAF_DAYS = 365;
const LEAF_RENEW_BEFORE_MS = 7 * 86_400_000;
const EXEC_TIMEOUT_MS = 15_000;

function runBin(bin, args, opts = {}) {
  return execFileAsync(bin, args, {
    timeout: EXEC_TIMEOUT_MS,
    maxBuffer: 2 * 1024 * 1024,
    ...opts,
  });
}

function pemToDer(pem) {
  const m = String(pem || "").match(
    /-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/,
  );
  if (!m) return null;
  return Buffer.from(m[1].replace(/\s+/g, ""), "base64");
}

function formatColonHex(hex) {
  return hex
    .toUpperCase()
    .replace(/(.{2})(?=.)/g, "$1:");
}

export function parseCertificateMeta(certPem) {
  const der = pemToDer(certPem);
  if (!der) {
    throw new Error("Invalid PEM certificate");
  }
  const sha256Hex = crypto.createHash("sha256").update(der).digest("hex");
  const sha1Hex = crypto.createHash("sha1").update(der).digest("hex");

  let subject = "";
  let commonName = "";
  let validFrom = null;
  let validTo = null;

  try {
    if (typeof crypto.X509Certificate === "function") {
      const x = new crypto.X509Certificate(certPem);
      subject = String(x.subject || "");
      const cnMatch = subject.match(/(?:^|\n)CN=([^\n]+)/);
      if (cnMatch) commonName = cnMatch[1].trim();
      const fromMs = Date.parse(x.validFrom);
      const toMs = Date.parse(x.validTo);
      if (Number.isFinite(fromMs)) validFrom = new Date(fromMs).toISOString();
      if (Number.isFinite(toMs)) validTo = new Date(toMs).toISOString();
    }
  } catch {
    // Fallback gracefully if runtime lacks full X509Certificate metadata
  }

  return {
    sha256: formatColonHex(sha256Hex),
    sha1: sha1Hex.toUpperCase(),
    subject,
    commonName,
    validFrom,
    validTo,
  };
}

function randomPositiveSerialHex() {
  const bytes = crypto.randomBytes(16);
  bytes[0] = bytes[0] & 0x7f; // ensure positive ASN.1 integer
  if (bytes[0] === 0) bytes[0] = 0x01;
  return `0x${bytes.toString("hex")}`;
}

function withSecureTempDir(prefix, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    fs.chmodSync(tmpDir, 0o700);
  } catch {}
  return Promise.resolve()
    .then(() => fn(tmpDir))
    .finally(() => {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {}
    });
}

function buildRootCaConfig(commonName) {
  return [
    "[req]",
    "distinguished_name = dn",
    "x509_extensions = v3_ca",
    "prompt = no",
    "",
    "[dn]",
    `CN = ${commonName}`,
    "O = Magpie Quota Proxy",
    "",
    "[v3_ca]",
    "basicConstraints = critical, CA:TRUE, pathlen:0",
    "keyUsage = critical, keyCertSign, cRLSign",
    "subjectKeyIdentifier = hash",
    "",
  ].join("\n");
}

function buildLeafExtConfig(hostname) {
  return [
    "basicConstraints = critical, CA:FALSE",
    "keyUsage = critical, digitalSignature, keyEncipherment",
    "extendedKeyUsage = serverAuth",
    `subjectAltName = DNS:${hostname}`,
    "subjectKeyIdentifier = hash",
    "authorityKeyIdentifier = keyid,issuer",
    "",
  ].join("\n");
}

function buildLeafCsrConfig(hostname) {
  return [
    "[req]",
    "distinguished_name = dn",
    "prompt = no",
    "",
    "[dn]",
    `CN = ${hostname}`,
    "O = Magpie Quota Proxy",
    "",
  ].join("\n");
}

function quoteShellPath(p) {
  return `"${String(p).replace(/(["\\$`])/g, "\\$1")}"`;
}

export function buildCaInstallCommands({ caCertPath, sha1 = "", commonName = "" }) {
  const quoted = quoteShellPath(caCertPath);
  const winPath = String(caCertPath).replace(/\//g, "\\");
  const deleteTarget = sha1 ? `-Z ${sha1}` : `-c ${quoteShellPath(commonName || "Magpie Quota Proxy Local CA")}`;
  return {
    macos: {
      install: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ${quoted}`,
      installLogin: `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ${quoted}`,
      uninstall: `sudo security delete-certificate ${deleteTarget} /Library/Keychains/System.keychain`,
    },
    windows: {
      install: `certutil -user -addstore -f "Root" "${winPath}"`,
      installMachine: `certutil -addstore -f "Root" "${winPath}"`,
      uninstall: `certutil -user -delstore "Root" "${sha1 || commonName || "Magpie Quota Proxy Local CA"}"`,
    },
    linux: {
      install: `sudo cp ${quoted} /usr/local/share/ca-certificates/magpie-quota-proxy-ca.crt && sudo update-ca-certificates`,
      uninstall: `sudo rm -f /usr/local/share/ca-certificates/magpie-quota-proxy-ca.crt && sudo update-ca-certificates`,
    },
    node: {
      install: `export NODE_EXTRA_CA_CERTS=${quoted}`,
      uninstall: `unset NODE_EXTRA_CA_CERTS`,
    },
  };
}

export function createCaManager({
  caDir,
  opensslBin = "openssl",
  platform = process.platform,
  now = () => Date.now(),
} = {}) {
  const resolvedCaDir =
    caDir || path.join(os.homedir(), ".config", "magpie-quota-proxy", "ca");
  const caKeyPath = path.join(resolvedCaDir, "ca.key");
  const caCertPath = path.join(resolvedCaDir, "ca.crt");

  let rootState = null;
  let rootInitPromise = null;
  const leafCache = new Map();
  const leafInflight = new Map();
  let lastTrustCheck = null;

  function ensureCaDir() {
    fs.mkdirSync(resolvedCaDir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(resolvedCaDir, 0o700);
    } catch {}
  }

  async function generateRootCaFiles() {
    ensureCaDir();
    const shortId = crypto.randomBytes(4).toString("hex");
    const commonName = `Magpie Quota Proxy Local CA (${shortId})`;

    await withSecureTempDir("magpie-qp-ca-", async (tmpDir) => {
      const cfgPath = path.join(tmpDir, "ca.cnf");
      const tmpKey = path.join(tmpDir, "ca.key");
      const tmpCert = path.join(tmpDir, "ca.crt");

      fs.writeFileSync(cfgPath, buildRootCaConfig(commonName), { mode: 0o600 });

      await runBin(opensslBin, [
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        tmpKey,
      ]);
      fs.chmodSync(tmpKey, 0o600);

      await runBin(opensslBin, [
        "req",
        "-new",
        "-x509",
        "-key",
        tmpKey,
        "-out",
        tmpCert,
        "-days",
        String(CA_DAYS),
        "-sha256",
        "-config",
        cfgPath,
        "-extensions",
        "v3_ca",
        "-set_serial",
        randomPositiveSerialHex(),
      ]);

      const keyPem = fs.readFileSync(tmpKey, "utf8");
      const certPem = fs.readFileSync(tmpCert, "utf8");

      // Write atomically into caDir with strict permissions; clean up staged files on any failure.
      const stagedKey = `${caKeyPath}.${process.pid}.${Date.now()}.tmp`;
      const stagedCert = `${caCertPath}.${process.pid}.${Date.now()}.tmp`;
      try {
        fs.writeFileSync(stagedKey, keyPem, { mode: 0o600 });
        fs.chmodSync(stagedKey, 0o600);
        fs.writeFileSync(stagedCert, certPem, { mode: 0o644 });
        fs.chmodSync(stagedCert, 0o644);
        fs.renameSync(stagedKey, caKeyPath);
        fs.renameSync(stagedCert, caCertPath);
      } finally {
        for (const p of [stagedKey, stagedCert]) {
          try {
            if (fs.existsSync(p)) fs.unlinkSync(p);
          } catch {}
        }
      }
    });
  }

  async function loadRootCaFromDisk() {
    const keyPem = fs.readFileSync(caKeyPath, "utf8");
    const certPem = fs.readFileSync(caCertPath, "utf8");
    if (!certPem.includes("BEGIN CERTIFICATE") || !keyPem.includes("PRIVATE KEY")) {
      throw new Error("Corrupted CA files on disk");
    }
    try {
      fs.chmodSync(caKeyPath, 0o600);
    } catch {}
    const meta = parseCertificateMeta(certPem);
    return {
      keyPem,
      certPem,
      caDir: resolvedCaDir,
      caCertPath,
      caKeyPath,
      ...meta,
    };
  }

  async function ensureRootCa() {
    if (rootState) return rootState;
    if (rootInitPromise) return rootInitPromise;

    rootInitPromise = (async () => {
      ensureCaDir();
      if (fs.existsSync(caKeyPath) && fs.existsSync(caCertPath)) {
        try {
          rootState = await loadRootCaFromDisk();
          return rootState;
        } catch {
          // Regenerate if existing CA files are corrupted.
        }
      }
      await generateRootCaFiles();
      rootState = await loadRootCaFromDisk();
      return rootState;
    })().finally(() => {
      rootInitPromise = null;
    });

    return rootInitPromise;
  }

  async function rotateRootCa() {
    // Generate and atomically rename new ca.key/ca.crt over existing files without deleting first,
    // so a failure leaves the previous Root CA intact.
    await generateRootCaFiles();
    const srlPath = path.join(resolvedCaDir, "ca.srl");
    try {
      if (fs.existsSync(srlPath)) fs.unlinkSync(srlPath);
    } catch {}
    const nextRoot = await loadRootCaFromDisk();
    rootState = nextRoot;
    leafCache.clear();
    leafInflight.clear();
    lastTrustCheck = null;
    return getPublicInfo();
  }

  async function signLeafCert(root, hostname) {
    return withSecureTempDir("magpie-qp-leaf-", async (tmpDir) => {
      const leafKeyPath = path.join(tmpDir, "leaf.key");
      const csrPath = path.join(tmpDir, "leaf.csr");
      const leafCertPath = path.join(tmpDir, "leaf.crt");
      const csrCfgPath = path.join(tmpDir, "csr.cnf");
      const extCfgPath = path.join(tmpDir, "ext.cnf");

      fs.writeFileSync(csrCfgPath, buildLeafCsrConfig(hostname), { mode: 0o600 });
      fs.writeFileSync(extCfgPath, buildLeafExtConfig(hostname), { mode: 0o600 });

      await runBin(opensslBin, [
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        leafKeyPath,
      ]);
      fs.chmodSync(leafKeyPath, 0o600);

      await runBin(opensslBin, [
        "req",
        "-new",
        "-key",
        leafKeyPath,
        "-out",
        csrPath,
        "-config",
        csrCfgPath,
      ]);

      await runBin(opensslBin, [
        "x509",
        "-req",
        "-in",
        csrPath,
        "-CA",
        root.caCertPath,
        "-CAkey",
        root.caKeyPath,
        "-set_serial",
        randomPositiveSerialHex(),
        "-out",
        leafCertPath,
        "-days",
        String(LEAF_DAYS),
        "-sha256",
        "-extfile",
        extCfgPath,
      ]);

      const key = fs.readFileSync(leafKeyPath, "utf8");
      const cert = fs.readFileSync(leafCertPath, "utf8");
      const meta = parseCertificateMeta(cert);
      const expiresAt = meta.validTo
        ? Date.parse(meta.validTo)
        : now() + LEAF_DAYS * 86_400_000;

      return {
        hostname,
        key,
        cert,
        caSha256: root.sha256,
        createdAt: now(),
        expiresAt,
      };
    });
  }

  async function getLeafCert(rawHostname) {
    const hostname = normalizeHostname(rawHostname);
    if (!isAllowlistedMitmHost(hostname)) {
      throw new Error(`Refusing to issue certificate for non-allowlisted host: ${hostname}`);
    }

    const root = await ensureRootCa();
    const nowMs = now();
    const cached = leafCache.get(hostname);
    if (
      cached &&
      cached.caSha256 === root.sha256 &&
      cached.expiresAt - nowMs > LEAF_RENEW_BEFORE_MS
    ) {
      return cached;
    }

    if (leafInflight.has(hostname)) {
      return leafInflight.get(hostname);
    }

    const work = (async () => {
      const issued = await signLeafCert(root, hostname);
      if (rootState?.sha256 === issued.caSha256) {
        leafCache.set(hostname, issued);
      }
      return issued;
    })().finally(() => {
      if (leafInflight.get(hostname) === work) {
        leafInflight.delete(hostname);
      }
    });

    leafInflight.set(hostname, work);
    return work;
  }

  async function checkCaTrustStatus() {
    const root = await ensureRootCa();
    const checkedAt = new Date(now()).toISOString();

    if (platform === "darwin") {
      try {
        await runBin("security", ["verify-cert", "-c", root.caCertPath, "-p", "basic", "-L"]);
        lastTrustCheck = {
          trusted: true,
          status: "trusted",
          method: "macos-basic",
          detail: "",
          checkedAt,
        };
        return lastTrustCheck;
      } catch (basicErr) {
        // Also check SSL-only trust settings via an ephemeral leaf probe (without polluting leafCache).
        try {
          const probe = await signLeafCert(root, "api.anthropic.com");
          const sslTrusted = await withSecureTempDir("magpie-qp-verify-", async (tmpDir) => {
            const leafPath = path.join(tmpDir, "leaf.crt");
            fs.writeFileSync(leafPath, probe.cert, { mode: 0o600 });
            try {
              await runBin("security", ["verify-cert", "-c", leafPath, "-p", "ssl", "-L"]);
              return true;
            } catch {
              return false;
            }
          });
          if (sslTrusted) {
            lastTrustCheck = {
              trusted: true,
              status: "trusted",
              method: "macos-ssl",
              detail: "",
              checkedAt,
            };
            return lastTrustCheck;
          }
        } catch {
          // Fall through to untrusted result
        }
        const rawDetail = String(basicErr?.stderr || basicErr?.stdout || basicErr?.message || "").trim();
        lastTrustCheck = {
          trusted: false,
          status: "untrusted",
          method: "macos-security",
          detail: rawDetail.slice(0, 240),
          checkedAt,
        };
        return lastTrustCheck;
      }
    }

    if (platform === "linux") {
      try {
        await runBin(opensslBin, ["verify", root.caCertPath]);
        lastTrustCheck = {
          trusted: true,
          status: "trusted",
          method: "linux-openssl",
          detail: "",
          checkedAt,
        };
        return lastTrustCheck;
      } catch (err) {
        lastTrustCheck = {
          trusted: false,
          status: "untrusted",
          method: "linux-openssl",
          detail: String(err?.stderr || err?.stdout || err?.message || "").trim().slice(0, 240),
          checkedAt,
        };
        return lastTrustCheck;
      }
    }

    if (platform === "win32") {
      try {
        const thumb = root.sha1.toUpperCase();
        const { stdout } = await runBin("powershell", [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          `(Get-ChildItem Cert:\\CurrentUser\\Root,Cert:\\LocalMachine\\Root -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq '${thumb}' } | Measure-Object).Count`,
        ]);
        const found = Number(String(stdout || "").trim()) > 0;
        lastTrustCheck = {
          trusted: found,
          status: found ? "trusted" : "untrusted",
          method: "windows-certstore",
          detail: "",
          checkedAt,
        };
        return lastTrustCheck;
      } catch (err) {
        lastTrustCheck = {
          trusted: false,
          status: "unknown",
          method: "windows-certstore",
          detail: String(err?.message || err).slice(0, 240),
          checkedAt,
        };
        return lastTrustCheck;
      }
    }

    lastTrustCheck = {
      trusted: false,
      status: "unknown",
      method: "unsupported-platform",
      detail: platform,
      checkedAt,
    };
    return lastTrustCheck;
  }

  async function getCaCertPem() {
    const root = await ensureRootCa();
    if (root.certPem.includes("PRIVATE KEY")) {
      throw new Error("Refusing to expose private key material");
    }
    return root.certPem;
  }

  async function getPublicInfo({ refreshTrust = false } = {}) {
    const root = await ensureRootCa();
    const trust =
      refreshTrust || !lastTrustCheck ? await checkCaTrustStatus() : lastTrustCheck;
    return {
      ready: true,
      platform,
      caDir: root.caDir,
      caCertPath: root.caCertPath,
      commonName: root.commonName,
      sha256: root.sha256,
      sha1: root.sha1,
      validFrom: root.validFrom,
      validTo: root.validTo,
      leafCacheCount: leafCache.size,
      trust,
      commands: buildCaInstallCommands({
        caCertPath: root.caCertPath,
        sha1: root.sha1,
        commonName: root.commonName,
      }),
    };
  }

  return {
    caDir: resolvedCaDir,
    caCertPath,
    ensureRootCa,
    rotateRootCa,
    getLeafCert,
    getCaCertPem,
    checkCaTrustStatus,
    getPublicInfo,
    getLeafCacheHosts: () => [...leafCache.keys()],
  };
}
