/**
 * QuantAdmin ops gateway — zero-dependency Node 24 ESM service (ADR-011).
 *
 * Zero-Trust operations plane (ADR-020):
 *   - host isolation: only the ops host allowlist is served; everything else 404
 *   - hardened anti-index / anti-frame / no-referrer headers on every response
 *   - 5-role server-side RBAC, deny-by-default
 *   - Four-Eyes dual approval for sensitive actions (202 pending_approval)
 *   - 0ms offboard kill-switch via synchronous tokenVersion bump
 *   - per-product admin plugin registry (vault refs, never raw secrets)
 *   - append-only SQLite WAL audit log with hash chain
 */

import { createServer } from "node:http";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath, URL } from "node:url";
import { resolve } from "node:path";

import { openStore } from "./store.mjs";
import { createAuditLog } from "./audit.mjs";
import { createOperatorsRepo } from "./operators.mjs";
import { createApprovalsRepo } from "./approvals.mjs";
import { createPluginsRepo, publicPluginView, validatePluginManifest } from "./plugins.mjs";
import { AI_PROVIDER_PRESETS, createAiControlRepo, createBifrostService } from "./ai-control.mjs";
import {
  can,
  canApprove,
  capabilitiesFor,
  isExecutableAction,
  isKnownAction,
  isSensitive,
} from "./rbac.mjs";
import {
  DEFAULT_ALLOWED_HOSTS,
  UI_CONTENT_SECURITY_POLICY,
  applySecurityHeaders,
  isAllowedOpsHost,
} from "./headers.mjs";
import { maskIp } from "./util.mjs";

const DEFAULT_WEB_ROOT = fileURLToPath(new URL("../../../apps/web", import.meta.url));
const STATIC_UI_ASSETS = new Map([
  ["/", { file: "index.html", contentType: "text/html; charset=utf-8" }],
  ["/index.html", { file: "index.html", contentType: "text/html; charset=utf-8" }],
  ["/styles.css", { file: "styles.css", contentType: "text/css; charset=utf-8" }],
  ["/app.mjs", { file: "app.mjs", contentType: "text/javascript; charset=utf-8" }],
  ["/favicon.svg", { file: "favicon.svg", contentType: "image/svg+xml; charset=utf-8" }],
]);

const SESSION_COOKIE = "__Host-quant.admin";
const SESSION_ABSOLUTE_MS = 8 * 60 * 60 * 1000;
const SESSION_IDLE_MS = 30 * 60 * 1000;
const MAX_BODY_BYTES = 256 * 1024;

function sha256(input) {
  return createHash("sha256").update(input).digest("hex");
}

function secretMatches(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || expected.length === 0) return false;
  return timingSafeEqual(createHash("sha256").update(provided).digest(), createHash("sha256").update(expected).digest());
}

function sendJson(res, status, body, extraHeaders = {}) {
  applySecurityHeaders(res);
  for (const [name, value] of Object.entries(extraHeaders)) res.setHeader(name, value);
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

async function sendStaticAsset(res, method, filePath, contentType) {
  const payload = await readFile(filePath);
  applySecurityHeaders(res);
  res.setHeader("content-security-policy", UI_CONTENT_SECURITY_POLICY);
  res.writeHead(200, {
    "content-type": contentType,
    "content-length": payload.byteLength,
  });
  res.end(method === "HEAD" ? undefined : payload);
}

function readJson(req) {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        rejectPromise(Object.assign(new Error("payload_too_large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolvePromise({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return rejectPromise(Object.assign(new Error("invalid_json_body"), { status: 400 }));
        }
        return resolvePromise(parsed);
      } catch {
        return rejectPromise(Object.assign(new Error("invalid_json"), { status: 400 }));
      }
    });
    req.on("error", rejectPromise);
  });
}

function parseCookies(header) {
  const cookies = {};
  if (typeof header !== "string") return cookies;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index === -1) continue;
    const name = part.slice(0, index).trim();
    if (!name) continue;
    cookies[name] = decodeURIComponent(part.slice(index + 1).trim());
  }
  return cookies;
}

function extractToken(req) {
  const authorization = req.headers.authorization;
  if (typeof authorization === "string") {
    const match = /^Bearer\s+(\S+)$/i.exec(authorization);
    if (match) return match[1];
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[SESSION_COOKIE] || cookies["quant.admin"] || "";
}

function auditRowView(row) {
  return {
    seq: row.seq,
    id: row.id,
    ts: row.ts,
    actorId: row.actor_id,
    actorRole: row.actor_role,
    action: row.action,
    target: row.target,
    outcome: row.outcome,
    ticketRef: row.ticket_ref,
    reason: row.reason,
    sessionId: row.session_id,
    ip: row.ip,
    metadata: row.metadata,
    prevHash: row.prev_hash,
    hash: row.hash,
  };
}

function requireString(value, field, { max = 512, pattern } = {}) {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > max) {
    throw Object.assign(new Error(`invalid_${field}`), { status: 400 });
  }
  if (pattern && !pattern.test(value)) {
    throw Object.assign(new Error(`invalid_${field}`), { status: 400 });
  }
  return value;
}

function optionalString(value, field, { max = 512 } = {}) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || value.length > max) {
    throw Object.assign(new Error(`invalid_${field}`), { status: 400 });
  }
  return value;
}

export function createOpsGateway(options = {}) {
  const {
    dbPath = process.env.QUANT_ADMIN_DB_PATH || resolve(".data", "ops-gateway.db"),
    sessionSecret = process.env.QUANT_ADMIN_SESSION_SECRET || "",
    allowedHosts = DEFAULT_ALLOWED_HOSTS,
    webRoot = DEFAULT_WEB_ROOT,
    sessionAbsoluteMs = SESSION_ABSOLUTE_MS,
    sessionIdleMs = SESSION_IDLE_MS,
    quantyAdminUrl,
    quantyAdminToken,
    quantyAgentUrl,
    quantyAgentToken,
    now = () => Date.now(),
  } = options;

  const db = openStore(dbPath);
  const audit = createAuditLog(db);
  const operators = createOperatorsRepo(db);
  const approvals = createApprovalsRepo(db);
  const plugins = createPluginsRepo(db);
  const aiControl = createAiControlRepo(db, { encryptionSecret: sessionSecret });
  const bifrostService = createBifrostService(aiControl);

  /** token-hash -> session. Sessions are in-memory; the kill-switch purges them. */
  const sessions = new Map();

  function mintSession(operator) {
    const token = `op_${randomBytes(32).toString("base64url")}`;
    const session = {
      sessionId: randomUUID(),
      operatorId: operator.id,
      role: operator.role,
      tokenVersion: operator.token_version,
      createdAt: now(),
      lastSeenAt: now(),
    };
    sessions.set(sha256(token), session);
    return { token, session };
  }

  function purgeSessionsFor(operatorId) {
    let purged = 0;
    for (const [key, session] of sessions) {
      if (session.operatorId === operatorId) {
        sessions.delete(key);
        purged += 1;
      }
    }
    return purged;
  }

  function authenticate(req) {
    const token = extractToken(req);
    if (!token) return { ok: false, error: "missing_session" };
    const key = sha256(token);
    const session = sessions.get(key);
    if (!session) return { ok: false, error: "invalid_session" };
    const current = now();
    if (current - session.createdAt > sessionAbsoluteMs || current - session.lastSeenAt > sessionIdleMs) {
      sessions.delete(key);
      return { ok: false, error: "session_expired" };
    }
    const operator = operators.get(session.operatorId);
    // 0ms kill-switch: a tokenVersion bump invalidates live tokens on the next request.
    if (!operator || operator.status !== "active" || operator.token_version !== session.tokenVersion) {
      sessions.delete(key);
      return { ok: false, error: "invalid_session" };
    }
    session.lastSeenAt = current;
    return { ok: true, session, operator, tokenHash: key };
  }

  function setSessionCookie(res, token) {
    res.setHeader(
      "set-cookie",
      `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${Math.floor(
        sessionAbsoluteMs / 1000,
      )}`,
    );
  }

  function denyAction(operator, action, target, outcome, ip, sessionId, extra = {}) {
    return audit.append({
      actorId: operator.id,
      actorRole: operator.role,
      action,
      target,
      outcome,
      ip,
      sessionId,
      ...extra,
    });
  }

  function quantyAdminConfig() {
    return {
      baseUrl: String(quantyAdminUrl ?? process.env.QUANTY_ADMIN_URL ?? "").trim().replace(/\/+$/, ""),
      token: String(quantyAdminToken ?? process.env.QUANTY_ADMIN_TOKEN ?? "").trim(),
    };
  }

  function quantyAgentConfig() {
    return {
      baseUrl: String(quantyAgentUrl ?? process.env.QUANTY_AGENT_URL ?? "").trim().replace(/\/+$/, ""),
      token: String(quantyAgentToken ?? process.env.QUANTY_AGENT_TOKEN ?? "").trim(),
    };
  }

  const QUANTY_AGENT_STATUS_FIELDS = [
    "version",
    "gateway_running",
    "gateway_state",
    "active_sessions",
    "auth_required",
    "auth_providers",
    "overall",
  ];

  function pickQuantyAgentStatus(payload) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
    const status = {};
    for (const field of QUANTY_AGENT_STATUS_FIELDS) {
      if (Object.hasOwn(payload, field) && payload[field] !== undefined) {
        status[field] = payload[field];
      }
    }
    return status;
  }

  function decodeProviderId(raw) {
    try {
      const value = decodeURIComponent(raw);
      return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value) ? value : null;
    } catch {
      return null;
    }
  }

  function canManageAi(role) {
    return can(role, "ai.manage") || can(role, "ai.write");
  }

  function providerPatchFromBody(body) {
    const patch = {};
    for (const field of [
      "name",
      "kind",
      "status",
      "base_url",
      "api_key",
      "models",
      "enabled",
      "active",
      "upstream_provider",
      "upstream_base_url",
      "upstream_chat_path",
      "clear_api_key",
    ]) {
      if (body[field] !== undefined) patch[field] = body[field];
    }
    return patch;
  }

  function decodeKeyPathId(raw) {
    try {
      const value = decodeURIComponent(raw);
      return /^[A-Za-z0-9_-]{1,64}$/.test(value) ? value : null;
    } catch {
      return null;
    }
  }

  function publicQuantyKey(row) {
    return {
      id: typeof row?.id === "string" ? row.id : "",
      name: typeof row?.name === "string" ? row.name : "",
      prefix: typeof row?.prefix === "string" ? row.prefix : "",
      created_at: row?.created_at ?? null,
      last_used_at: row?.last_used_at ?? null,
      revoked: Boolean(row?.revoked),
    };
  }

  function executeAction({ operator, action, target, payload, ticketRef, reason, sessionId, ip }) {
    return audit.append({
      actorId: operator.id,
      actorRole: operator.role,
      action,
      target,
      outcome: "executed",
      ticketRef,
      reason,
      sessionId,
      ip,
      metadata: { payload: payload ?? {} },
    });
  }

  const server = createServer((req, res) => {
    handle(req, res).catch((error) => {
      if (res.headersSent) {
        res.end();
        return;
      }
      const status = Number(error.status) || 500;
      sendJson(res, status, { error: error.status ? error.message : "internal_error" });
    });
  });
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  async function handle(req, res) {
    applySecurityHeaders(res);

    const host = req.headers.host;
    if (!isAllowedOpsHost(host, allowedHosts)) {
      // Consumer or unknown host: no existence oracle, no API data.
      return sendJson(res, 404, { error: "not_found" });
    }

    let url;
    try {
      url = new URL(req.url ?? "/", "http://ops.invalid");
    } catch {
      return sendJson(res, 400, { error: "bad_request" });
    }
    const method = (req.method ?? "GET").toUpperCase();
    const pathname = url.pathname;
    const ip = maskIp(req.socket.remoteAddress ?? "");

    if (method === "GET" && pathname === "/healthz") {
      return sendJson(res, 200, { status: "ok", service: "quant-admin/ops-gateway" });
    }

    if (method === "GET" || method === "HEAD") {
      const staticAsset = STATIC_UI_ASSETS.get(pathname);
      if (staticAsset) {
        return sendStaticAsset(res, method, resolve(webRoot, staticAsset.file), staticAsset.contentType);
      }
    }

    if (method === "POST" && pathname === "/v1/ops/session") {
      return handleSessionMint(req, res, ip);
    }

    // ---- authenticated routes ----
    if (pathname.startsWith("/v1/ops/")) {
      const auth = authenticate(req);
      if (!auth.ok) return sendJson(res, 401, { error: auth.error });
      const { operator, session } = auth;

      if (method === "POST" && pathname === "/v1/ops/session/logout") {
        sessions.delete(auth.tokenHash);
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "session.logout",
          target: operator.id,
          outcome: "success",
          sessionId: session.sessionId,
          ip,
        });
        return sendJson(res, 200, { status: "logged_out" });
      }

      if (method === "GET" && pathname === "/v1/ops/me") {
        return sendJson(res, 200, {
          operator: {
            id: operator.id,
            role: operator.role,
            displayName: operator.display_name,
            tokenVersion: operator.token_version,
          },
          session: {
            id: session.sessionId,
            expiresAt: new Date(session.createdAt + sessionAbsoluteMs).toISOString(),
          },
          capabilities: capabilitiesFor(operator.role),
        });
      }

      if (method === "GET" && pathname === "/v1/ops/operators") {
        if (!can(operator.role, "operator.list")) {
          denyAction(operator, "operator.list", "", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        return sendJson(res, 200, {
          operators: operators.list().map((row) => ({
            id: row.id,
            role: row.role,
            displayName: row.display_name,
            tokenVersion: row.token_version,
            status: row.status,
            createdAt: row.created_at,
            offboardedAt: row.offboarded_at,
          })),
        });
      }

      if (method === "POST" && pathname === "/v1/ops/operators") {
        if (!can(operator.role, "operator.invite")) {
          denyAction(operator, "operator.invite", "", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const body = await readJson(req);
        const created = operators.create({
          id: body.id,
          role: body.role,
          displayName: body.displayName,
        });
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "operator.invite",
          target: created.id,
          outcome: "success",
          sessionId: session.sessionId,
          ip,
          metadata: { role: created.role },
        });
        return sendJson(res, 201, {
          operator: {
            id: created.id,
            role: created.role,
            displayName: created.display_name,
            tokenVersion: created.token_version,
            status: created.status,
          },
        });
      }

      const offboardMatch = /^\/v1\/ops\/operators\/([^/]+)\/offboard$/.exec(pathname);
      if (method === "POST" && offboardMatch) {
        if (!can(operator.role, "operator.offboard")) {
          denyAction(operator, "operator.offboard", decodeURIComponent(offboardMatch[1]), "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const targetId = decodeURIComponent(offboardMatch[1]);
        const result = operators.offboard(targetId);
        const purged = purgeSessionsFor(targetId);
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "operator.offboard",
          target: targetId,
          outcome: "success",
          sessionId: session.sessionId,
          ip,
          metadata: {
            tokenVersion: result.operator.token_version,
            purgedSessions: purged,
            changed: result.changed,
          },
        });
        return sendJson(res, 200, {
          status: "offboarded",
          operatorId: targetId,
          tokenVersion: result.operator.token_version,
          purgedSessions: purged,
        });
      }

      if (method === "GET" && pathname === "/v1/ops/plugins") {
        if (!can(operator.role, "plugin.read")) {
          denyAction(operator, "plugin.read", "", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        return sendJson(res, 200, {
          plugins: plugins.list().map((row) => ({
            name: row.name,
            product: row.product,
            version: row.version,
            registeredBy: row.registered_by,
            createdAt: row.created_at,
            manifest: publicPluginView(row.manifest),
          })),
        });
      }

      if (method === "POST" && pathname === "/v1/ops/plugins") {
        if (!can(operator.role, "plugin.manage")) {
          denyAction(operator, "plugin.manage", "", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const body = await readJson(req);
        const validation = validatePluginManifest(body.plugin);
        if (!validation.ok) {
          denyAction(operator, "plugin.manage", body?.plugin?.name ?? "", "denied", ip, session.sessionId, {
            reason: "manifest_invalid",
            metadata: { errors: validation.errors },
          });
          return sendJson(res, 400, { error: "plugin_manifest_invalid", details: validation.errors });
        }
        const registered = plugins.register({ manifest: validation.value, registeredBy: operator.id });
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "plugin.register",
          target: registered.name,
          outcome: "success",
          sessionId: session.sessionId,
          ip,
          metadata: {
            product: registered.product,
            version: registered.version,
            connectors: (registered.manifest.connectors ?? []).length,
            aiTiers: registered.manifest.aiTiers ?? {},
          },
        });
        return sendJson(res, 201, {
          plugin: {
            name: registered.name,
            product: registered.product,
            version: registered.version,
            registeredBy: registered.registered_by,
            createdAt: registered.created_at,
            manifest: publicPluginView(registered.manifest),
          },
        });
      }

      if (method === "GET" && pathname === "/v1/ops/ai/presets") {
        if (!can(operator.role, "ai.read")) {
          denyAction(operator, "ai.read", "presets", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        return sendJson(res, 200, { presets: AI_PROVIDER_PRESETS });
      }

      if (method === "GET" && pathname === "/v1/ops/ai/tiers") {
        if (!can(operator.role, "ai.read")) {
          denyAction(operator, "ai.read", "", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        return sendJson(res, 200, { tiers: aiControl.listTiers() });
      }

      const aiTierMatch = /^\/v1\/ops\/ai\/tiers\/([^/]+)$/.exec(pathname);
      if (method === "PUT" && aiTierMatch) {
        const tierId = decodeURIComponent(aiTierMatch[1]);
        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", tierId, "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const body = await readJson(req);
        const tier = aiControl.updateTier(tierId, {
          summary: body.summary,
          enabled: body.enabled,
          model_binding: body.model_binding,
          provider_id: body.provider_id,
          fallback_models: body.fallback_models,
        });
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "ai.tier.update",
          target: tierId,
          outcome: "success",
          sessionId: session.sessionId,
          ip,
          metadata: {
            summary: tier.summary,
            enabled: tier.enabled,
            model_binding: tier.model_binding,
            provider_id: tier.provider_id,
            fallback_models: tier.fallback_models,
          },
        });
        return sendJson(res, 200, { tier });
      }

      if (method === "GET" && pathname === "/v1/ops/ai/providers") {
        if (!can(operator.role, "ai.read")) {
          denyAction(operator, "ai.read", "", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        return sendJson(res, 200, { providers: aiControl.listProviders() });
      }

      if (method === "PUT" && pathname === "/v1/ops/ai/providers") {
        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", "providers", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const body = await readJson(req);
        const providerId =
          typeof body.id === "string" && body.id.length > 0
            ? body.id
            : typeof body.provider === "string" && body.provider.length > 0
              ? body.provider
              : "bifrost";
        const provider = aiControl.updateProvider(providerId, providerPatchFromBody(body));
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "ai.provider.update",
          target: providerId,
          outcome: "success",
          sessionId: session.sessionId,
          ip,
          metadata: {
            base_url: provider.base_url,
            apiKeyMasked: provider.api_key,
            enabled: provider.enabled,
            health: provider.health,
          },
        });
        return sendJson(res, 200, { provider });
      }

      if (method === "POST" && pathname === "/v1/ops/ai/providers") {
        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", "providers", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const body = await readJson(req);
        const provider = aiControl.createProvider({
          id: body.id,
          name: body.name,
          kind: body.kind,
          base_url: body.base_url,
          api_key: body.api_key,
          models: body.models,
          enabled: body.enabled,
          active: body.active,
          upstream_provider: body.upstream_provider,
          upstream_base_url: body.upstream_base_url,
          upstream_chat_path: body.upstream_chat_path,
        });
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "ai.provider.create",
          target: provider.id,
          outcome: "success",
          sessionId: session.sessionId,
          ip,
          metadata: {
            name: provider.name,
            kind: provider.kind,
            base_url: provider.base_url,
            apiKeyMasked: provider.api_key,
            models: provider.models.length,
            enabled: provider.enabled,
            active: provider.active,
          },
        });
        return sendJson(res, 201, { provider });
      }

      if (method === "GET" && pathname === "/v1/ops/ai/bifrost/overview") {
        if (!can(operator.role, "ai.read")) {
          denyAction(operator, "ai.read", "bifrost", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        return sendJson(res, 200, bifrostService.overview());
      }

      if (method === "GET" && pathname === "/v1/ops/ai/bifrost/health") {
        if (!can(operator.role, "ai.read")) {
          denyAction(operator, "ai.read", "bifrost", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const result = await bifrostService.healthCheck("bifrost");
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "ai.provider.check",
          target: "bifrost",
          outcome: result.reachable ? "success" : "failed",
          sessionId: session.sessionId,
          ip,
          metadata: {
            configured: result.configured,
            reachable: result.reachable,
            status: result.status,
            health: result.health,
            latencyMs: result.latency_ms,
          },
        });
        return sendJson(res, 200, result);
      }

      if (method === "GET" && pathname === "/v1/ops/ai/bifrost/models") {
        if (!can(operator.role, "ai.read")) {
          denyAction(operator, "ai.read", "bifrost", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const result = await bifrostService.fetchModels("bifrost");
        return sendJson(res, 200, result);
      }

      if (method === "POST" && pathname === "/v1/ops/ai/bifrost/test-call") {
        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", "bifrost", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const body = await readJson(req);
        const result = await bifrostService.testCall({
          tier: body.tier,
          provider_id: body.provider_id,
          model: body.model,
          prompt: body.prompt,
          max_tokens: body.max_tokens,
          try_fallbacks: body.try_fallbacks,
        });
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "ai.bifrost.test_call",
          target: result.tier || result.provider_id || "custom",
          outcome: result.ok ? "success" : "failed",
          sessionId: session.sessionId,
          ip,
          metadata: {
            tier: result.tier,
            provider_id: result.provider_id,
            model: result.model,
            httpStatus: result.status,
            latencyMs: result.latency_ms,
            errorCode: result.error_code,
            rateLimited: result.rate_limited,
            fallbackUsed: result.fallback_used,
            attempts: result.attempts?.length ?? 1,
          },
        });
        return sendJson(res, 200, result);
      }

      if (method === "POST" && pathname === "/v1/ops/ai/bifrost/virtual-key") {
        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", "bifrost", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const body = await readJson(req);
        if (typeof body.api_key !== "string") {
          throw Object.assign(new Error("invalid_api_key"), { status: 400 });
        }
        const candidate = body.api_key.trim();
        if (candidate.length < 3 || candidate.length > 1024 || candidate.startsWith("••••")) {
          throw Object.assign(new Error("invalid_api_key"), { status: 400 });
        }
        const provider = aiControl.updateProvider("bifrost", { api_key: candidate });
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "ai.bifrost.key.set",
          target: "bifrost",
          outcome: "success",
          sessionId: session.sessionId,
          ip,
          metadata: {
            virtualKeyMasked: provider.api_key,
            apiKeyLast4: provider.api_key_last4,
          },
        });
        return sendJson(res, 200, {
          ok: true,
          virtual_key: provider.api_key,
          virtual_key_configured: provider.api_key_configured,
          virtual_key_last4: provider.api_key_last4,
          provider,
        });
      }

      const aiProviderTestMatch = /^\/v1\/ops\/ai\/providers\/([^/]+)\/test$/.exec(pathname);
      if (method === "POST" && aiProviderTestMatch) {
        const providerId = decodeProviderId(aiProviderTestMatch[1]);
        if (!providerId) return sendJson(res, 400, { error: "invalid_provider_id" });
        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", providerId, "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const body = await readJson(req);
        const result = await bifrostService.testCall({
          provider_id: providerId,
          model: body.model,
          prompt: body.prompt,
          max_tokens: body.max_tokens,
        });
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "ai.bifrost.test_call",
          target: providerId,
          outcome: result.ok ? "success" : "failed",
          sessionId: session.sessionId,
          ip,
          metadata: {
            provider_id: result.provider_id,
            model: result.model,
            httpStatus: result.status,
            latencyMs: result.latency_ms,
            errorCode: result.error_code,
            rateLimited: result.rate_limited,
            attempts: result.attempts?.length ?? 1,
          },
        });
        return sendJson(res, 200, result);
      }

      const aiProviderModelsMatch = /^\/v1\/ops\/ai\/providers\/([^/]+)\/models$/.exec(pathname);
      if ((method === "GET" || method === "POST") && aiProviderModelsMatch) {
        const providerId = decodeProviderId(aiProviderModelsMatch[1]);
        if (!providerId) return sendJson(res, 400, { error: "invalid_provider_id" });
        if (!can(operator.role, "ai.read")) {
          denyAction(operator, "ai.read", providerId, "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const result = await bifrostService.fetchModels(providerId);
        return sendJson(res, 200, result);
      }

      const aiProviderActivateMatch = /^\/v1\/ops\/ai\/providers\/([^/]+)\/activate$/.exec(pathname);
      if (method === "POST" && aiProviderActivateMatch) {
        const providerId = decodeProviderId(aiProviderActivateMatch[1]);
        if (!providerId) return sendJson(res, 400, { error: "invalid_provider_id" });
        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", providerId, "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const provider = aiControl.setActiveProvider(providerId);
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "ai.provider.activate",
          target: providerId,
          outcome: "success",
          sessionId: session.sessionId,
          ip,
        });
        return sendJson(res, 200, { provider });
      }

      const aiProviderMatch = /^\/v1\/ops\/ai\/providers\/([^/]+)$/.exec(pathname);
      if (aiProviderMatch) {
        const providerId = decodeProviderId(aiProviderMatch[1]);
        if (!providerId) return sendJson(res, 400, { error: "invalid_provider_id" });

        if (method === "GET") {
          if (!can(operator.role, "ai.read")) {
            denyAction(operator, "ai.read", providerId, "denied", ip, session.sessionId, {
              reason: "capability_denied",
            });
            return sendJson(res, 403, { error: "forbidden" });
          }
          const provider = aiControl.getProvider(providerId);
          if (!provider) return sendJson(res, 404, { error: "provider_not_found" });
          return sendJson(res, 200, { provider });
        }

        if (method === "PUT") {
          if (!canManageAi(operator.role)) {
            denyAction(operator, "ai.manage", providerId, "denied", ip, session.sessionId, {
              reason: "capability_denied",
            });
            return sendJson(res, 403, { error: "forbidden" });
          }
          const body = await readJson(req);
          const provider = aiControl.updateProvider(providerId, providerPatchFromBody(body));
          audit.append({
            actorId: operator.id,
            actorRole: operator.role,
            action: "ai.provider.update",
            target: providerId,
            outcome: "success",
            sessionId: session.sessionId,
            ip,
            metadata: {
              name: provider.name,
              kind: provider.kind,
              base_url: provider.base_url,
              apiKeyMasked: provider.api_key,
              enabled: provider.enabled,
              active: provider.active,
              health: provider.health,
            },
          });
          return sendJson(res, 200, { provider });
        }

        if (method === "DELETE") {
          if (!canManageAi(operator.role)) {
            denyAction(operator, "ai.manage", providerId, "denied", ip, session.sessionId, {
              reason: "capability_denied",
            });
            return sendJson(res, 403, { error: "forbidden" });
          }
          const deleted = aiControl.deleteProvider(providerId);
          audit.append({
            actorId: operator.id,
            actorRole: operator.role,
            action: "ai.provider.delete",
            target: providerId,
            outcome: "success",
            sessionId: session.sessionId,
            ip,
          });
          return sendJson(res, 200, { ok: true, ...deleted });
        }
      }

      if (method === "POST" && pathname === "/v1/ops/ai/providers/bifrost/check") {
        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", "bifrost", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const result = await bifrostService.healthCheck("bifrost");
        audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: "ai.provider.check",
          target: "bifrost",
          outcome: result.reachable ? "success" : "failed",
          sessionId: session.sessionId,
          ip,
          metadata: {
            configured: result.configured,
            reachable: result.reachable,
            status: result.status,
            health: result.health,
            latencyMs: result.latency_ms,
          },
        });
        return sendJson(res, 200, result);
      }

      if (method === "GET" && pathname === "/v1/ops/ai/users") {
        if (!can(operator.role, "ai.read")) {
          denyAction(operator, "ai.read", "", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const { baseUrl, token } = quantyAdminConfig();
        if (!baseUrl || !token) {
          return sendJson(res, 200, { configured: false, users: [] });
        }
        try {
          const response = await fetch(`${baseUrl.replace(/\/+$/, "")}/admin/users?limit=50`, {
            method: "GET",
            headers: { authorization: `Bearer ${token}`, accept: "application/json" },
            signal: AbortSignal.timeout(5000),
          });
          if (!response.ok) {
            return sendJson(res, 200, {
              configured: true,
              users: [],
              error: "upstream_error",
              status: response.status,
            });
          }
          const data = await response.json();
          const users = Array.isArray(data)
            ? data
            : Array.isArray(data?.users)
              ? data.users
              : Array.isArray(data?.data)
                ? data.data
                : [];
          return sendJson(res, 200, { configured: true, users });
        } catch {
          return sendJson(res, 200, { configured: true, users: [], error: "upstream_unreachable" });
        }
      }

      const aiUserKeysMatch = /^\/v1\/ops\/ai\/users\/([^/]+)\/keys$/.exec(pathname);
      if ((method === "GET" || method === "POST") && aiUserKeysMatch) {
        const userId = decodeKeyPathId(aiUserKeysMatch[1]);
        if (!userId) return sendJson(res, 400, { error: "invalid_user_id" });

        if (method === "GET") {
          if (!can(operator.role, "ai.read")) {
            denyAction(operator, "ai.read", userId, "denied", ip, session.sessionId, {
              reason: "capability_denied",
            });
            return sendJson(res, 403, { error: "forbidden" });
          }
          const { baseUrl, token } = quantyAdminConfig();
          if (!baseUrl || !token) {
            return sendJson(res, 200, { configured: false, keys: [] });
          }
          try {
            const response = await fetch(`${baseUrl}/admin/users/${encodeURIComponent(userId)}/keys`, {
              method: "GET",
              headers: { authorization: `Bearer ${token}`, accept: "application/json" },
              signal: AbortSignal.timeout(5000),
            });
            if (!response.ok) {
              return sendJson(res, 200, {
                configured: true,
                keys: [],
                error: "upstream_error",
                status: response.status,
              });
            }
            const data = await response.json();
            const keys = Array.isArray(data?.keys) ? data.keys.map(publicQuantyKey) : [];
            return sendJson(res, 200, { configured: true, keys });
          } catch {
            return sendJson(res, 200, { configured: true, keys: [], error: "upstream_unreachable" });
          }
        }

        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", userId, "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const body = await readJson(req);
        let name;
        if (body.name !== undefined && body.name !== null) {
          if (typeof body.name !== "string" || body.name.trim().length > 64) {
            return sendJson(res, 400, { error: "invalid_name" });
          }
          const cleaned = body.name.replace(/\s+/g, " ").trim();
          if (cleaned.length > 0) name = cleaned;
        }
        const { baseUrl, token } = quantyAdminConfig();
        if (!baseUrl || !token) {
          return sendJson(res, 200, { configured: false, error: "not_configured" });
        }
        try {
          const response = await fetch(`${baseUrl}/admin/users/${encodeURIComponent(userId)}/keys`, {
            method: "POST",
            headers: {
              authorization: `Bearer ${token}`,
              accept: "application/json",
              "content-type": "application/json",
            },
            body: JSON.stringify(name === undefined ? {} : { name }),
            signal: AbortSignal.timeout(5000),
          });
          if (!response.ok) {
            audit.append({
              actorId: operator.id,
              actorRole: operator.role,
              action: "ai.key.create",
              target: userId,
              outcome: "failed",
              sessionId: session.sessionId,
              ip,
              metadata: { userId, status: response.status },
            });
            return sendJson(res, 200, {
              configured: true,
              error: "upstream_error",
              status: response.status,
            });
          }
          const data = await response.json();
          if (
            !data ||
            typeof data.id !== "string" ||
            typeof data.prefix !== "string" ||
            typeof data.key !== "string"
          ) {
            return sendJson(res, 200, { configured: true, error: "upstream_invalid_response" });
          }
          const key = {
            id: data.id,
            name: typeof data.name === "string" ? data.name : name ?? "admin-issued",
            prefix: data.prefix,
            key: data.key,
          };
          audit.append({
            actorId: operator.id,
            actorRole: operator.role,
            action: "ai.key.create",
            target: `${userId}:${key.id}`,
            outcome: "success",
            sessionId: session.sessionId,
            ip,
            metadata: { userId, keyId: key.id, name: key.name, prefix: key.prefix },
          });
          return sendJson(res, 200, { configured: true, key });
        } catch {
          return sendJson(res, 200, { configured: true, error: "upstream_unreachable" });
        }
      }

      const aiUserKeyMatch = /^\/v1\/ops\/ai\/users\/([^/]+)\/keys\/([^/]+)$/.exec(pathname);
      if (method === "DELETE" && aiUserKeyMatch) {
        const userId = decodeKeyPathId(aiUserKeyMatch[1]);
        const keyId = decodeKeyPathId(aiUserKeyMatch[2]);
        if (!userId) return sendJson(res, 400, { error: "invalid_user_id" });
        if (!keyId) return sendJson(res, 400, { error: "invalid_key_id" });
        if (!canManageAi(operator.role)) {
          denyAction(operator, "ai.manage", `${userId}:${keyId}`, "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const { baseUrl, token } = quantyAdminConfig();
        if (!baseUrl || !token) {
          return sendJson(res, 200, { configured: false, ok: false, error: "not_configured" });
        }
        try {
          const response = await fetch(
            `${baseUrl}/admin/users/${encodeURIComponent(userId)}/keys/${encodeURIComponent(keyId)}`,
            {
              method: "DELETE",
              headers: { authorization: `Bearer ${token}`, accept: "application/json" },
              signal: AbortSignal.timeout(5000),
            },
          );
          if (!response.ok) {
            audit.append({
              actorId: operator.id,
              actorRole: operator.role,
              action: "ai.key.revoke",
              target: `${userId}:${keyId}`,
              outcome: "failed",
              sessionId: session.sessionId,
              ip,
              metadata: { userId, keyId, status: response.status },
            });
            return sendJson(res, 200, {
              configured: true,
              ok: false,
              error: "upstream_error",
              status: response.status,
            });
          }
          audit.append({
            actorId: operator.id,
            actorRole: operator.role,
            action: "ai.key.revoke",
            target: `${userId}:${keyId}`,
            outcome: "success",
            sessionId: session.sessionId,
            ip,
            metadata: { userId, keyId },
          });
          return sendJson(res, 200, { ok: true });
        } catch {
          return sendJson(res, 200, { configured: true, ok: false, error: "upstream_unreachable" });
        }
      }

      if (method === "GET" && pathname === "/v1/ops/quanty/agent/status") {
        if (!can(operator.role, "ai.read")) {
          denyAction(operator, "ai.read", "quanty-agent", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const { baseUrl, token } = quantyAgentConfig();
        if (!baseUrl) {
          return sendJson(res, 200, { configured: false, reachable: false, status: null });
        }
        try {
          const headers = { accept: "application/json" };
          if (token) headers.authorization = `Bearer ${token}`;
          const response = await fetch(`${baseUrl}/api/status`, {
            method: "GET",
            headers,
            signal: AbortSignal.timeout(5000),
          });
          if (!response.ok) {
            return sendJson(res, 200, {
              configured: true,
              reachable: false,
              status: null,
              error: "upstream_error",
              http: response.status,
            });
          }
          let data;
          try {
            data = await response.json();
          } catch {
            return sendJson(res, 200, {
              configured: true,
              reachable: false,
              status: null,
              error: "upstream_error",
              http: response.status,
            });
          }
          const status = pickQuantyAgentStatus(data);
          if (!status) {
            return sendJson(res, 200, {
              configured: true,
              reachable: false,
              status: null,
              error: "upstream_error",
              http: response.status,
            });
          }
          return sendJson(res, 200, { configured: true, reachable: true, status });
        } catch {
          return sendJson(res, 200, {
            configured: true,
            reachable: false,
            status: null,
            error: "upstream_unreachable",
          });
        }
      }

      if (method === "POST" && pathname === "/v1/ops/actions") {
        const body = await readJson(req);
        const action = body.action;
        if (typeof action !== "string" || !isKnownAction(action)) {
          return sendJson(res, 400, { error: "unknown_action" });
        }
        if (!isExecutableAction(action)) {
          return sendJson(res, 400, { error: "action_not_executable" });
        }
        const target = requireString(body.target, "target", { max: 256 });
        const payload = body.payload === undefined ? {} : body.payload;
        if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
          return sendJson(res, 400, { error: "invalid_payload" });
        }
        const ticketRef = optionalString(body.ticketRef, "ticket_ref", { max: 128 });
        const reason = optionalString(body.reason, "reason", { max: 512 });

        if (!can(operator.role, action)) {
          denyAction(operator, action, target, "denied", ip, session.sessionId, {
            reason: "capability_denied",
            ticketRef,
          });
          return sendJson(res, 403, { error: "forbidden", action });
        }

        if (isSensitive(action)) {
          const approval = approvals.create({
            action,
            target,
            payload,
            requestedBy: operator.id,
            requestedRole: operator.role,
            ticketRef,
            reason,
          });
          const requestAudit = audit.append({
            actorId: operator.id,
            actorRole: operator.role,
            action: "approval.request",
            target,
            outcome: "pending_approval",
            ticketRef,
            reason,
            sessionId: session.sessionId,
            ip,
            metadata: { approvalId: approval.id, action, payload },
          });
          // Persist the request audit id for traceability.
          db.prepare("UPDATE approvals SET request_audit_id = ? WHERE id = ?").run(requestAudit.id, approval.id);
          return sendJson(res, 202, {
            status: "pending_approval",
            approvalId: approval.id,
            action,
            target,
            requestedBy: operator.id,
            auditId: requestAudit.id,
          });
        }

        const executed = executeAction({
          operator,
          action,
          target,
          payload,
          ticketRef,
          reason,
          sessionId: session.sessionId,
          ip,
        });
        return sendJson(res, 200, { status: "executed", action, target, auditId: executed.id });
      }

      if (method === "GET" && pathname === "/v1/ops/approvals") {
        // Pending requests are invisible to non-approvers and to the requester.
        const visible = approvals
          .listPending()
          .filter(
            (approval) =>
              can(operator.role, "approval.approve") &&
              can(operator.role, approval.action) &&
              approval.requested_by !== operator.id,
          )
          .map((approval) => ({
            id: approval.id,
            action: approval.action,
            target: approval.target,
            requestedBy: approval.requested_by,
            requestedRole: approval.requested_role,
            ticketRef: approval.ticket_ref,
            reason: approval.reason,
            createdAt: approval.created_at,
            payload: approval.payload,
          }));
        return sendJson(res, 200, { approvals: visible });
      }

      const approvalDecisionMatch = /^\/v1\/ops\/approvals\/([^/]+)\/(approve|reject)$/.exec(pathname);
      if (method === "POST" && approvalDecisionMatch) {
        const approvalId = decodeURIComponent(approvalDecisionMatch[1]);
        const decision = approvalDecisionMatch[2];
        const approval = approvals.get(approvalId);
        if (!approval) return sendJson(res, 404, { error: "approval_not_found" });
        if (approval.status !== "pending") return sendJson(res, 409, { error: "approval_not_pending" });

        if (!can(operator.role, "approval.approve")) {
          denyAction(operator, "approval.approve", approval.target, "denied", ip, session.sessionId, {
            reason: "capability_denied",
            metadata: { approvalId },
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        if (approval.requested_by === operator.id) {
          denyAction(operator, approval.action, approval.target, "denied", ip, session.sessionId, {
            reason: "self_approval_forbidden",
            metadata: { approvalId },
          });
          return sendJson(res, 403, { error: "self_approval_forbidden" });
        }
        if (!canApprove(operator.role, approval.action)) {
          denyAction(operator, approval.action, approval.target, "denied", ip, session.sessionId, {
            reason: "action_not_permitted",
            metadata: { approvalId },
          });
          return sendJson(res, 403, { error: "action_not_permitted" });
        }

        if (decision === "reject") {
          const decided = approvals.decide(approvalId, {
            status: "rejected",
            decidedBy: operator.id,
            decidedRole: operator.role,
          });
          const auditRow = audit.append({
            actorId: operator.id,
            actorRole: operator.role,
            action: "approval.reject",
            target: approval.target,
            outcome: "rejected",
            ticketRef: approval.ticket_ref,
            reason: approval.reason,
            sessionId: session.sessionId,
            ip,
            metadata: {
              approvalId,
              pendingAction: approval.action,
              requestedBy: approval.requested_by,
              rejectedBy: operator.id,
              twoPerson: true,
            },
          });
          return sendJson(res, 200, {
            status: decided.status,
            approvalId,
            action: approval.action,
            decidedBy: operator.id,
            auditId: auditRow.id,
          });
        }

        // Execute with BOTH identities recorded in the audit row.
        const auditRow = audit.append({
          actorId: operator.id,
          actorRole: operator.role,
          action: approval.action,
          target: approval.target,
          outcome: "executed",
          ticketRef: approval.ticket_ref,
          reason: approval.reason,
          sessionId: session.sessionId,
          ip,
          metadata: {
            approvalId,
            twoPerson: true,
            requestedBy: approval.requested_by,
            requestedRole: approval.requested_role,
            approvedBy: operator.id,
            approvedRole: operator.role,
            payload: approval.payload,
          },
        });
        approvals.decide(approvalId, {
          status: "executed",
          decidedBy: operator.id,
          decidedRole: operator.role,
        });
        return sendJson(res, 200, {
          status: "executed",
          approvalId,
          action: approval.action,
          target: approval.target,
          requestedBy: approval.requested_by,
          executedBy: operator.id,
          auditId: auditRow.id,
        });
      }

      if (method === "GET" && pathname === "/v1/ops/audit") {
        if (!can(operator.role, "audit.read")) {
          denyAction(operator, "audit.read", "", "denied", ip, session.sessionId, {
            reason: "capability_denied",
          });
          return sendJson(res, 403, { error: "forbidden" });
        }
        const limit = Number(url.searchParams.get("limit") ?? 50);
        return sendJson(res, 200, { entries: audit.list(limit).map(auditRowView) });
      }

      if (method === "GET" && pathname === "/v1/ops/audit/verify") {
        if (!can(operator.role, "audit.read")) {
          return sendJson(res, 403, { error: "forbidden" });
        }
        return sendJson(res, 200, audit.verify());
      }
    }

    return sendJson(res, 404, { error: "not_found" });
  }

  async function handleSessionMint(req, res, ip) {
    if (!sessionSecret) return sendJson(res, 401, { error: "session_minting_disabled" });
    if (!secretMatches(req.headers["x-ops-session-secret"], sessionSecret)) {
      audit.append({
        actorId: "anonymous",
        actorRole: "none",
        action: "session.create",
        target: "",
        outcome: "denied",
        reason: "invalid_session_secret",
        ip,
      });
      return sendJson(res, 401, { error: "invalid_session_secret" });
    }

    const body = await readJson(req);
    const operatorId = requireString(body.operatorId, "operator_id", { max: 128 });
    const operator = operators.get(operatorId);
    if (!operator || operator.status !== "active") {
      audit.append({
        actorId: "anonymous",
        actorRole: "none",
        action: "session.create",
        target: operatorId,
        outcome: "denied",
        reason: "operator_inactive",
        ip,
      });
      return sendJson(res, 403, { error: "operator_inactive" });
    }

    const { token, session } = mintSession(operator);
    audit.append({
      actorId: operator.id,
      actorRole: operator.role,
      action: "session.create",
      target: operator.id,
      outcome: "success",
      sessionId: session.sessionId,
      ip,
    });
    setSessionCookie(res, token);
    return sendJson(res, 201, {
      token,
      tokenType: "Bearer",
      operator: { id: operator.id, role: operator.role, displayName: operator.display_name },
      expiresAt: new Date(session.createdAt + sessionAbsoluteMs).toISOString(),
    });
  }

  let closed = false;

  function listen(port = 4300, host = "127.0.0.1") {
    return new Promise((resolvePromise, rejectPromise) => {
      server.once("error", rejectPromise);
      server.listen(port, host, () => {
        server.removeListener("error", rejectPromise);
        const address = server.address();
        resolvePromise({ port: address.port, host, url: `http://${host}:${address.port}` });
      });
    });
  }

  function close() {
    return new Promise((resolvePromise) => {
      if (closed) return resolvePromise();
      closed = true;
      const finish = () => {
        try {
          db.close();
        } catch {
          /* already closed */
        }
        resolvePromise();
      };
      if (server.listening) {
        server.close(finish);
        server.closeIdleConnections?.();
        server.closeAllConnections?.();
      } else {
        finish();
      }
    });
  }

  return {
    server,
    db,
    audit,
    listen,
    close,
    createOperator: (input) => operators.create(input),
    getOperator: (id) => operators.get(id),
    listOperators: () => operators.list(),
    getApproval: (id) => approvals.get(id),
    listPendingApprovals: () => approvals.listPending(),
    listPlugins: () => plugins.list(),
  };
}
