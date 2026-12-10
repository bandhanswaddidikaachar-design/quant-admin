/**
 * Shared primitives for the QuantAdmin ops gateway (ADR-011: Node 24 built-ins only).
 * Canonical JSON, hashing, secret-key detection, redaction and PII masking.
 */

import { createHash } from "node:crypto";

/** Stable JSON: object keys sorted recursively so audit hashes are reproducible. */
export function canonicalJson(value) {
  return JSON.stringify(sortDeep(value));
}

function sortDeep(value) {
  if (Array.isArray(value)) return value.map(sortDeep);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = sortDeep(value[key]);
    return out;
  }
  return value;
}

export function sha256Hex(input) {
  return createHash("sha256").update(input).digest("hex");
}

/** Normalised key used to detect credential-bearing fields in any casing. */
function normaliseKey(key) {
  return String(key).toLowerCase().replace(/[^a-z0-9]/g, "");
}

const EXACT_SECRET_KEYS = new Set([
  "password",
  "passwd",
  "secret",
  "token",
  "apikey",
  "authorization",
  "cookie",
  "credential",
  "clientsecret",
  "privatekey",
  "accesstoken",
  "refreshtoken",
  "sessiontoken",
  "bearer",
  "jwt",
  "otp",
  "seedphrase",
]);

// A key ending in one of these is treated as secret material unless it is a
// reference/id (e.g. apiKeyId, credentialRef, vaultRef are all allowed).
const SUFFIX_SECRET_KEYS = [
  "password",
  "passwd",
  "secret",
  "clientsecret",
  "privatekey",
  "accesstoken",
  "refreshtoken",
  "sessiontoken",
  "apikey",
  "token",
];

export function isSecretKey(key) {
  const n = normaliseKey(key);
  if (EXACT_SECRET_KEYS.has(n)) return true;
  return SUFFIX_SECRET_KEYS.some((suffix) => n.length > suffix.length && n.endsWith(suffix));
}

/** Lists dotted paths of every credential-bearing field found in a value. */
export function findSecretPaths(value, prefix = "") {
  const paths = [];
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      paths.push(...findSecretPaths(item, `${prefix}[${index}]`));
    });
    return paths;
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      const path = prefix ? `${prefix}.${key}` : key;
      if (isSecretKey(key)) paths.push(path);
      paths.push(...findSecretPaths(child, path));
    }
  }
  return paths;
}

export function maskString(value) {
  if (typeof value !== "string") return value;
  const maskedEmails = value.replace(/[^\s@]+@[^\s@]+\.[^\s@]+/g, (email) => {
    const [local, domain] = email.split("@");
    return `${local.slice(0, 1)}***@${domain}`;
  });
  if (/^\+?\d{8,15}$/.test(maskedEmails)) return `***${maskedEmails.slice(-2)}`;
  return maskedEmails;
}

/**
 * Deep copy with credential-bearing fields replaced by [REDACTED] and
 * email/phone-shaped strings masked. Used before any audit write or API echo.
 */
export function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, child] of Object.entries(value)) {
      out[key] = isSecretKey(key) ? "[REDACTED]" : redact(child);
    }
    return out;
  }
  return maskString(value);
}

/** Masks an opaque vault reference while keeping its scheme/path context. */
export function maskVaultRef(ref) {
  if (typeof ref !== "string" || ref.length === 0) return "***";
  const parts = ref.split("/");
  const tail = parts.pop();
  if (!tail) return `${ref.replace(/\/+$/, "")}/***`;
  return `${parts.join("/")}/***`;
}

export function maskIp(ip) {
  if (typeof ip !== "string" || ip.length === 0) return "";
  const clean = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) {
    const octets = clean.split(".");
    return `${octets[0]}.${octets[1]}.***.***`;
  }
  if (clean.includes(":")) {
    const groups = clean.split(":");
    return `${groups.slice(0, 2).join(":")}:***`;
  }
  return "";
}
