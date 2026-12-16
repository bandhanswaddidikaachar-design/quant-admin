/**
 * Quanty AI control plane acceptance suite (Wave 16B).
 *
 * Proves through the real HTTP surface and SQLite store:
 *   - staff auth + admin RBAC required on /v1/ops/ai/*
 *   - tiers seeded Crust / Mantle / Core with admin-only model bindings
 *   - PUT tier updates + rejects unknown tier ids
 *   - Bifrost provider config masks the stored API key (last 4 only)
 *   - Bifrost health check is honest when unconfigured / reachable / unreachable
 *   - Quanty users proxy is honest: configured:false with no synthetic data
 */

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createOpsGateway } from "../src/server.mjs";

const SESSION_SECRET = "test-ai-control-secret-not-real";
const OPS_HOST = "admin.quantrinity.in";

const state = {
  gateway: null,
  port: 0,
  tmpDir: "",
  dbPath: "",
  mockServer: null,
  mockPort: 0,
};

function request(method, path, { host = OPS_HOST, token, body, headers = {}, secret } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const data = body === undefined ? null : JSON.stringify(body);
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: state.port,
        method,
        path,
        agent: false,
        headers: {
          host,
          ...(data ? { "content-type": "application/json", "content-length": Buffer.byteLength(data) } : {}),
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          ...(secret ? { "x-ops-session-secret": secret } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
          resolvePromise({ status: res.statusCode, headers: res.headers, text, body: json });
        });
      },
    );
    req.on("error", rejectPromise);
    if (data) req.write(data);
    req.end();
  });
}

async function mint(operatorId) {
  const res = await request("POST", "/v1/ops/session", {
    body: { operatorId },
    secret: SESSION_SECRET,
  });
  assert.equal(res.status, 201, `session mint for ${operatorId}: ${res.text}`);
  return res.body.token;
}

before(async () => {
  state.tmpDir = mkdtempSync(join(tmpdir(), "quant-admin-ai-"));
  state.dbPath = join(state.tmpDir, "ops-gateway.db");
  state.gateway = createOpsGateway({ dbPath: state.dbPath, sessionSecret: SESSION_SECRET });
  const { port } = await state.gateway.listen(0, "127.0.0.1");
  state.port = port;

  state.gateway.createOperator({ id: "op_super", role: "super_admin", displayName: "Super Admin" });
  state.gateway.createOperator({ id: "op_support", role: "support_agent", displayName: "Support Agent" });

  state.mockServer = createServer((req, res) => {
    if (req.url === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }
    if (req.url === "/admin/users?limit=50") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          users: [{ id: "u_1", email: "u***@example.com", tier: "mantle", api_keys: 2 }],
        }),
      );
      return;
    }
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  });
  await new Promise((resolvePromise) => state.mockServer.listen(0, "127.0.0.1", resolvePromise));
  state.mockPort = state.mockServer.address().port;
});

after(async () => {
  if (state.gateway) await state.gateway.close();
  if (state.mockServer) await new Promise((resolvePromise) => state.mockServer.close(resolvePromise));
  if (state.tmpDir) rmSync(state.tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

test("ai-1. auth required on /v1/ops/ai/*: 401 without session, 404 on consumer host, 403 for non-admin", async () => {
  const anon = await request("GET", "/v1/ops/ai/tiers");
  assert.equal(anon.status, 401);
  assert.equal(anon.body.error, "missing_session");

  const consumer = await request("GET", "/v1/ops/ai/tiers", { host: "quantzing.quantrinity.in" });
  assert.equal(consumer.status, 404);
  assert.deepEqual(consumer.body, { error: "not_found" });

  const supportToken = await mint("op_support");
  for (const [method, path, body] of [
    ["GET", "/v1/ops/ai/tiers"],
    ["PUT", "/v1/ops/ai/tiers/crust", { enabled: false }],
    ["GET", "/v1/ops/ai/providers"],
    ["PUT", "/v1/ops/ai/providers", { id: "bifrost", base_url: "https://example.invalid" }],
    ["POST", "/v1/ops/ai/providers/bifrost/check"],
    ["GET", "/v1/ops/ai/users"],
  ]) {
    const res = await request(method, path, { token: supportToken, body });
    assert.equal(res.status, 403, `${method} ${path} must be admin-only`);
    assert.equal(res.body.error, "forbidden");
  }
});

test("ai-2. tiers list is seeded with Crust, Mantle and Core", async () => {
  const superToken = await mint("op_super");
  const res = await request("GET", "/v1/ops/ai/tiers", { token: superToken });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.body.tiers.length, 3);
  assert.deepEqual(
    res.body.tiers.map((tier) => tier.id),
    ["crust", "mantle", "core"],
  );
  assert.deepEqual(
    res.body.tiers.map((tier) => tier.name),
    ["Crust", "Mantle", "Core"],
  );
  assert.deepEqual(
    res.body.tiers.map((tier) => tier.model_binding),
    [
      "@cf/meta/llama-4-scout-17b-16e-instruct",
      "@cf/deepseek-ai/deepseek-v4.1-flash-1017",
      "@cf/zai-org/glm-5.3",
    ],
  );
  for (const tier of res.body.tiers) {
    assert.equal(typeof tier.summary, "string");
    assert.ok(tier.summary.length > 0);
    assert.equal(typeof tier.capability, "string");
    assert.equal(tier.enabled, true);
    assert.equal(typeof tier.premium, "boolean");
    assert.equal(typeof tier.sort, "number");
  }
  const core = res.body.tiers.find((tier) => tier.id === "core");
  const mantle = res.body.tiers.find((tier) => tier.id === "mantle");
  assert.equal(core.premium, true);
  assert.equal(mantle.premium, false);
});

test("ai-3. PUT tier updates and persists; unknown tier id is rejected", async () => {
  const superToken = await mint("op_super");

  const updated = await request("PUT", "/v1/ops/ai/tiers/mantle", {
    token: superToken,
    body: {
      summary: "Updated balanced tier summary",
      enabled: false,
      model_binding: "@cf/deepseek-ai/test-binding-v2",
    },
  });
  assert.equal(updated.status, 200, updated.text);
  assert.equal(updated.body.tier.summary, "Updated balanced tier summary");
  assert.equal(updated.body.tier.enabled, false);
  assert.equal(updated.body.tier.model_binding, "@cf/deepseek-ai/test-binding-v2");

  const listed = await request("GET", "/v1/ops/ai/tiers", { token: superToken });
  const mantle = listed.body.tiers.find((tier) => tier.id === "mantle");
  assert.equal(mantle.summary, "Updated balanced tier summary");
  assert.equal(mantle.enabled, false);
  assert.equal(mantle.model_binding, "@cf/deepseek-ai/test-binding-v2");

  const unknown = await request("PUT", "/v1/ops/ai/tiers/platinum", {
    token: superToken,
    body: { enabled: true },
  });
  assert.equal(unknown.status, 404);
  assert.equal(unknown.body.error, "tier_not_found");

  const invalidType = await request("PUT", "/v1/ops/ai/tiers/crust", {
    token: superToken,
    body: { enabled: "yes" },
  });
  assert.equal(invalidType.status, 400);
  assert.equal(invalidType.body.error, "invalid_enabled");

  const auditRow = state.gateway.audit
    .list(500)
    .find((row) => row.action === "ai.tier.update" && row.target === "mantle");
  assert.ok(auditRow, "tier update must be audited");
});

test("ai-4. bifrost check reports configured:false (no crash) when unconfigured", async () => {
  const superToken = await mint("op_super");
  const res = await request("POST", "/v1/ops/ai/providers/bifrost/check", { token: superToken });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.body.configured, false);
  assert.equal(res.body.reachable, false);
  assert.equal(res.body.health, "not configured");
});

test("ai-5. providers PUT stores the key server-side and returns only masked last4", async () => {
  const superToken = await mint("op_super");
  const initial = await request("GET", "/v1/ops/ai/providers", { token: superToken });
  assert.equal(initial.status, 200, initial.text);
  assert.equal(initial.body.providers.length, 2);
  const builtin = initial.body.providers.find((p) => p.id === "builtin-workers-ai");
  const bifrostInitial = initial.body.providers.find((p) => p.id === "bifrost");
  assert.deepEqual(builtin, {
    id: "builtin-workers-ai",
    kind: "cloudflare-workers-ai",
    status: "active",
  });
  assert.equal(bifrostInitial.kind, "bifrost");
  assert.equal(bifrostInitial.base_url, "");
  assert.equal(bifrostInitial.api_key, "");
  assert.equal(bifrostInitial.enabled, false);
  assert.equal(bifrostInitial.health, "not configured");

  const rawKey = "sk-live-super-secret-9f3a";
  const saved = await request("PUT", "/v1/ops/ai/providers", {
    token: superToken,
    body: {
      id: "bifrost",
      base_url: `http://127.0.0.1:${state.mockPort}`,
      api_key: rawKey,
    },
  });
  assert.equal(saved.status, 200, saved.text);
  assert.equal(saved.body.provider.base_url, `http://127.0.0.1:${state.mockPort}`);
  assert.equal(saved.body.provider.api_key, "••••9f3a");
  assert.equal(saved.body.provider.enabled, true);
  assert.equal(saved.text.includes(rawKey), false, "raw api_key must never be echoed");

  const listed = await request("GET", "/v1/ops/ai/providers", { token: superToken });
  const bifrost = listed.body.providers.find((p) => p.id === "bifrost");
  assert.equal(bifrost.api_key, "••••9f3a");
  assert.equal(listed.text.includes(rawKey), false);

  const stored = state.gateway.db.prepare("SELECT api_key FROM ai_providers WHERE id = 'bifrost'").get();
  assert.equal(stored.api_key, rawKey, "raw key is persisted server-side for upstream calls");

  const badUrl = await request("PUT", "/v1/ops/ai/providers", {
    token: superToken,
    body: { id: "bifrost", base_url: "javascript:alert(1)" },
  });
  assert.equal(badUrl.status, 400);
  assert.equal(badUrl.body.error, "invalid_base_url");
});

test("ai-6. bifrost health check reports reachable against mock and unreachable on closed port", async () => {
  const superToken = await mint("op_super");

  const ok = await request("POST", "/v1/ops/ai/providers/bifrost/check", { token: superToken });
  assert.equal(ok.status, 200, ok.text);
  assert.equal(ok.body.configured, true);
  assert.equal(ok.body.reachable, true);
  assert.equal(ok.body.status, 200);
  assert.equal(ok.body.health, "reachable");

  await request("PUT", "/v1/ops/ai/providers", {
    token: superToken,
    body: { id: "bifrost", base_url: "http://127.0.0.1:1" },
  });
  const down = await request("POST", "/v1/ops/ai/providers/bifrost/check", { token: superToken });
  assert.equal(down.status, 200, down.text);
  assert.equal(down.body.configured, true);
  assert.equal(down.body.reachable, false);
  assert.equal(down.body.health, "unreachable");

  await request("PUT", "/v1/ops/ai/providers", {
    token: superToken,
    body: { id: "bifrost", base_url: "" },
  });
  const cleared = await request("POST", "/v1/ops/ai/providers/bifrost/check", { token: superToken });
  assert.equal(cleared.status, 200);
  assert.equal(cleared.body.configured, false);
});

test("ai-7. users endpoint is honest: configured:false by default and proxies when configured", async () => {
  const superToken = await mint("op_super");
  const savedUrl = process.env.QUANTY_ADMIN_URL;
  const savedToken = process.env.QUANTY_ADMIN_TOKEN;
  try {
    delete process.env.QUANTY_ADMIN_URL;
    delete process.env.QUANTY_ADMIN_TOKEN;
    const unconfigured = await request("GET", "/v1/ops/ai/users", { token: superToken });
    assert.equal(unconfigured.status, 200, unconfigured.text);
    assert.deepEqual(unconfigured.body, { configured: false, users: [] });

    process.env.QUANTY_ADMIN_URL = `http://127.0.0.1:${state.mockPort}`;
    process.env.QUANTY_ADMIN_TOKEN = "test-quanty-admin-token";
    const configured = await request("GET", "/v1/ops/ai/users", { token: superToken });
    assert.equal(configured.status, 200, configured.text);
    assert.equal(configured.body.configured, true);
    assert.equal(configured.body.users.length, 1);
    assert.equal(configured.body.users[0].id, "u_1");
  } finally {
    if (savedUrl === undefined) delete process.env.QUANTY_ADMIN_URL;
    else process.env.QUANTY_ADMIN_URL = savedUrl;
    if (savedToken === undefined) delete process.env.QUANTY_ADMIN_TOKEN;
    else process.env.QUANTY_ADMIN_TOKEN = savedToken;
  }
});
