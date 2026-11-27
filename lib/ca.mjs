// Local unique Root CA and on-demand allowlist-only leaf certificate manager.
// Security invariants:
// - Uses child_process.execFile with argument arrays only (zero shell interpolation).
// - CA directory is mode 0700; ca.key is mode 0600; ca.crt is mode 0644.
// - Root CA rotation writes to an immutable versioned directory, validates key-cert pairing
//   and validity dates, and switches an atomic `active.json` pointer so failures never leave
//   mismatched key/cert material on disk.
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
const CLOCK_SKEW_MS = 5 * 60_000;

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

/**
 * Verify that a Root CA private key and X.509 certificate are well-formed,
 * cryptographically paired (matching public key SPKI), marked as a CA, and within validity.
 */
export function validateCaKeyPair(keyPem, certPem, nowMs = Date.now()) {
  if (
    typeof certPem !== "string" ||
    typeof keyPem !== "string" ||
    !certPem.includes("BEGIN CERTIFICATE") ||
    !keyPem.includes("PRIVATE KEY")
  ) {
    throw new Error("Corrupted CA files on disk");
  }

  const meta = parseCertificateMeta(certPem);

  let x509;
  try {
    x509 = new crypto.X509Certificate(certPem);
  } catch (err) {
    throw new Error(`Invalid CA X.509 certificate: ${err?.message || err}`);
  }

  if (x509.ca === false) {
    throw new Error("CA certificate is missing CA basicConstraints");
  }

  const validFromMs = Date.parse(x509.validFrom);
  const validToMs = Date.parse(x509.validTo);
  if (Number.isFinite(validToMs) && validToMs <= nowMs) {
    throw new Error("CA certificate has expired");
  }
  if (Number.isFinite(validFromMs) && validFromMs > nowMs + CLOCK_SKEW_MS) {
    throw new Error("CA certificate is not yet valid");
  }

  let derivedPub;
  try {
    const privKey = crypto.createPrivateKey(keyPem);
    derivedPub = crypto.createPublicKey(privKey);
  } catch (err) {
    throw new Error(`Invalid CA private key: ${err?.message || err}`);
  }

  const certPub = x509.publicKey;
  const derivedDer = derivedPub.export({ type: "spki", format: "der" });
  const certDer = certPub.export({ type: "spki", format: "der" });
  if (!derivedDer.equals(certDer)) {
    throw new Error("CA private key does not match certificate public key");
  }

  return meta;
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

function writeFileAtomic(filePath, content, mode) {
  const tmp = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}.tmp`;
  try {
    fs.writeFileSync(tmp, content, { mode });
    try {
      fs.chmodSync(tmp, mode);
    } catch {}
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

function replaceSymlinkOrCopy(linkPath, relativeTarget, fallbackContent, fallbackMode, platform) {
  if (platform !== "win32") {
    const tmpLink = `${linkPath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}.lnk`;
    try {
      fs.symlinkSync(relativeTarget, tmpLink);
      fs.renameSync(tmpLink, linkPath);
      return;
    } catch {
      try {
        if (fs.existsSync(tmpLink)) fs.unlinkSync(tmpLink);
      } catch {}
    }
  }
  writeFileAtomic(linkPath, fallbackContent, fallbackMode);
}

export function createCaManager({
  caDir,
  opensslBin = "openssl",
  platform = process.platform,
  now = () => Date.now(),
} = {}) {
  const resolvedCaDir =
    caDir || path.join(os.homedir(), ".config", "magpie-quota-proxy", "ca");
  const versionsDir = path.join(resolvedCaDir, "versions");
  const activePointerPath = path.join(resolvedCaDir, "active.json");
  const legacyCaKeyPath = path.join(resolvedCaDir, "ca.key");
  const legacyCaCertPath = path.join(resolvedCaDir, "ca.crt");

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
    fs.mkdirSync(versionsDir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(versionsDir, 0o700);
    } catch {}
  }

  function readActiveVersionId() {
    if (!fs.existsSync(activePointerPath)) return null;
    try {
      const parsed = JSON.parse(fs.readFileSync(activePointerPath, "utf8"));
      const ver = String(parsed?.version || "").trim();
      if (!ver || !/^[a-zA-Z0-9._-]+$/.test(ver)) return null;
      return ver;
    } catch {
      return null;
    }
  }

  function pruneOldVersions(activeVersionId) {
    try {
      if (!fs.existsSync(versionsDir)) return;
      for (const name of fs.readdirSync(versionsDir)) {
        if (name === activeVersionId) continue;
        try {
          fs.rmSync(path.join(versionsDir, name), { recursive: true, force: true });
        } catch {}
      }
    } catch {}
  }

  async function generateRootCaVersion() {
    ensureCaDir();
    const shortId = crypto.randomBytes(4).toString("hex");
    const versionId = `v-${Date.now()}-${shortId}`;
    const commonName = `Magpie Quota Proxy Local CA (${shortId})`;
    const versionDir = path.join(versionsDir, versionId);
    const versionKeyPath = path.join(versionDir, "ca.key");
    const versionCertPath = path.join(versionDir, "ca.crt");

    let switched = false;
    try {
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
        // Verify pairing, CA constraints, and validity BEFORE staging into caDir.
        validateCaKeyPair(keyPem, certPem, now());

        fs.mkdirSync(versionDir, { recursive: true, mode: 0o700 });
        try {
          fs.chmodSync(versionDir, 0o700);
        } catch {}

        fs.writeFileSync(versionKeyPath, keyPem, { mode: 0o600 });
        try {
          fs.chmodSync(versionKeyPath, 0o600);
        } catch {}
        fs.writeFileSync(versionCertPath, certPem, { mode: 0o644 });
        try {
          fs.chmodSync(versionCertPath, 0o644);
        } catch {}

        // Single atomic pointer switch makes the new key+cert pair active together.
        writeFileAtomic(
          activePointerPath,
          JSON.stringify({ version: versionId, createdAt: new Date(now()).toISOString() }, null, 2) + "\n",
          0o600,
        );
        switched = true;

        // Best-effort update of convenience root paths (ca.key / ca.crt) pointing to active version.
        try {
          replaceSymlinkOrCopy(
            legacyCaKeyPath,
            path.join("versions", versionId, "ca.key"),
            keyPem,
            0o600,
            platform,
          );
          replaceSymlinkOrCopy(
            legacyCaCertPath,
            path.join("versions", versionId, "ca.crt"),
            certPem,
            0o644,
            platform,
          );
        } catch {}
      });

      pruneOldVersions(versionId);
      return versionId;
    } catch (err) {
      if (!switched) {
        try {
          fs.rmSync(versionDir, { recursive: true, force: true });
        } catch {}
      }
      throw err;
    }
  }

  function loadPairFromPaths(keyPath, certPath, versionId = null) {
    const keyPem = fs.readFileSync(keyPath, "utf8");
    const certPem = fs.readFileSync(certPath, "utf8");
    const meta = validateCaKeyPair(keyPem, certPem, now());
    try {
      fs.chmodSync(keyPath, 0o600);
    } catch {}
    return {
      versionId,
      keyPem,
      certPem,
      caDir: resolvedCaDir,
      caCertPath: certPath,
      caKeyPath: keyPath,
      ...meta,
    };
  }

  async function loadRootCaFromDisk() {
    const activeVer = readActiveVersionId();
    if (activeVer) {
      const verDir = path.join(versionsDir, activeVer);
      const verKey = path.join(verDir, "ca.key");
      const verCert = path.join(verDir, "ca.crt");
      if (fs.existsSync(verKey) && fs.existsSync(verCert)) {
        return loadPairFromPaths(verKey, verCert, activeVer);
      }
      throw new Error(`Active CA version ${activeVer} is missing files on disk`);
    }

    // Legacy compatibility: read traditional ca.key / ca.crt if active.json does not exist yet.
    if (fs.existsSync(legacyCaKeyPath) && fs.existsSync(legacyCaCertPath)) {
      return loadPairFromPaths(legacyCaKeyPath, legacyCaCertPath, null);
    }

    throw new Error("Root CA files not found on disk");
  }

  async function ensureRootCa() {
    if (rootState) return rootState;
    if (rootInitPromise) return rootInitPromise;

    rootInitPromise = (async () => {
      ensureCaDir();
      if (
        fs.existsSync(activePointerPath) ||
        (fs.existsSync(legacyCaKeyPath) && fs.existsSync(legacyCaCertPath))
      ) {
        try {
          rootState = await loadRootCaFromDisk();
          return rootState;
        } catch {
          // Regenerate if existing CA files are corrupted, expired, or mismatched.
        }
      }
      await generateRootCaVersion();
      rootState = await loadRootCaFromDisk();
      return rootState;
    })().finally(() => {
      rootInitPromise = null;
    });

    return rootInitPromise;
  }

  async function rotateRootCa() {
    // Stage into a fresh versioned directory and atomically switch active.json;
    // any failure leaves the previous active version and rootState completely intact.
    await generateRootCaVersion();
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

  function resolvePublicCaCertPath(root) {
    if (fs.existsSync(legacyCaCertPath)) {
      return legacyCaCertPath;
    }
    return root?.caCertPath || legacyCaCertPath;
  }

  async function getPublicInfo({ refreshTrust = false } = {}) {
    const root = await ensureRootCa();
    const trust =
      refreshTrust || !lastTrustCheck ? await checkCaTrustStatus() : lastTrustCheck;
    const publicCertPath = resolvePublicCaCertPath(root);
    return {
      ready: true,
      platform,
      caDir: root.caDir,
      caCertPath: publicCertPath,
      commonName: root.commonName,
      sha256: root.sha256,
      sha1: root.sha1,
      validFrom: root.validFrom,
      validTo: root.validTo,
      leafCacheCount: leafCache.size,
      trust,
      commands: buildCaInstallCommands({
        caCertPath: publicCertPath,
        sha1: root.sha1,
        commonName: root.commonName,
      }),
    };
  }

  return {
    caDir: resolvedCaDir,
    get caCertPath() {
      return resolvePublicCaCertPath(rootState);
    },
    ensureRootCa,
    rotateRootCa,
    getLeafCert,
    getCaCertPem,
    checkCaTrustStatus,
    getPublicInfo,
    getLeafCacheHosts: () => [...leafCache.keys()],
  };
}
