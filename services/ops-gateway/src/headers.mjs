/**
 * ADR-020 host isolation and hardened response headers for the ops surface.
 *
 * The gateway answers ONLY on the isolated operations host allowlist. Every
 * other Host header — including every consumer host — receives a generic 404
 * (never 403: no existence oracle) and no API data.
 */

export const DEFAULT_ALLOWED_HOSTS = Object.freeze([
  "admin.quantrinity.in",
  "ops.quantrinity.in",
  // Loopback is allowed because the service runs behind the Zero Trust edge;
  // the public name is supplied by the proxy. A consumer host still 404s.
  "127.0.0.1",
  "localhost",
  "::1",
]);

export const SECURITY_HEADERS = Object.freeze({
  "x-robots-tag": "noindex, nofollow",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "cache-control": "no-store, max-age=0",
  "content-security-policy":
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "vary": "Host",
});

export const UI_CONTENT_SECURITY_POLICY =
  "default-src 'none'; script-src 'self' https://static.cloudflareinsights.com; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://cloudflareinsights.com; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/** Strips port/brackets, lowercases, drops a trailing dot. Never trusts X-Forwarded-Host. */
export function normalizeHost(rawHost) {
  if (typeof rawHost !== "string" || rawHost.length === 0) return "";
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[")) {
    const end = host.indexOf("]");
    if (end !== -1) host = host.slice(1, end);
  } else {
    const firstColon = host.indexOf(":");
    const lastColon = host.lastIndexOf(":");
    if (firstColon !== -1 && firstColon === lastColon) host = host.slice(0, firstColon);
  }
  return host.endsWith(".") ? host.slice(0, -1) : host;
}

export function isAllowedOpsHost(rawHost, allowlist = DEFAULT_ALLOWED_HOSTS) {
  const host = normalizeHost(rawHost);
  if (!host) return false;
  return allowlist.some((allowed) => normalizeHost(allowed) === host);
}

export function applySecurityHeaders(res) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
}
