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
import { decryptApiKey } from "../src/ai-control.mjs";

const SESSION_SECRET = "test-ai-control-secret-not-real";
const OPS_HOST = "admin.quantrinity.in";
const INITIAL_RAW_KEY = "sk-live-super-secret-9f3a";
const ROTATED_RAW_KEY = "sk-rotated-secret-wxyz";

const state = {
  gateway: null,
  port: 0,
  tmpDir: "",
  dbPath: "",
  mockServer: null,
  mockPort: 0,
  upstreamCalls: [],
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
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      let parsedBody = null;
      try {
        parsedBody = rawBody ? JSON.parse(rawBody) : null;
      } catch {
        parsedBody = null;
      }
      const json = (status, payload, extraHeaders = {}) => {
        res.writeHead(status, { "content-type": "application/json", ...extraHeaders });
        res.end(JSON.stringify(payload));
      };
      state.upstreamCalls.push({
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: parsedBody,
      });
      if (req.url === "/health") {
        return json(200, { status: "ok", components: { db_pings: "ok" } });
      }
      if (req.url === "/v1/models" && req.method === "GET") {
        if (!req.headers["x-bf-vk"] && !req.headers.authorization) {
          return json(401, { error: { message: "virtual key is required" } });
        }
        return json(200, {
          data: [
            { id: "quanty/quant-core", created: 1767225600, owned_by: "quantrinity" },
            { id: "quanty/quant-crust", created: 1767225600, owned_by: "quantrinity" },
            { id: "quanty/quant-mantle", created: 1767225600, owned_by: "quantrinity" },
          ],
          key_statuses: [{ key_id: "44493e0f-6b66-4900-a260-edc79a8de92f", status: "success", provider: "quanty" }],
        });
      }
      if (req.url === "/v1/chat/completions" && req.method === "POST") {
        const model = typeof parsedBody?.model === "string" ? parsedBody.model : "";
        if (model.includes("mantle")) {
          return json(
            429,
            { error: { message: "rate limit exceeded for test", type: "rate_limit_error", code: "rate_limited" } },
            { "retry-after": "3" },
          );
        }
        if (model.includes("core")) {
          return json(500, { error: { message: "upstream exploded" } });
        }
        return json(
          200,
          {
            model: model || "quant-crust",
            choices: [{ message: { role: "assistant", content: "ok" } }],
            usage: { prompt_tokens: 4, completion_tokens: 1, total_tokens: 5 },
          },
          { "x-bf-resolved-model": model || "quant-crust", "x-bf-provider": "quanty" },
        );
      }
      if (req.url === "/admin/users?limit=50") {
        return json(200, {
          users: [{ id: "u_1", email: "u***@example.com", tier: "mantle", api_keys: 2 }],
        });
      }
      return json(404, { error: "not_found" });
    });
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
    ["POST", "/v1/ops/ai/providers", { name: "x", kind: "custom", base_url: "https://example.com" }],
    ["PUT", "/v1/ops/ai/providers/bifrost", { enabled: false }],
    ["DELETE", "/v1/ops/ai/providers/some-provider"],
    ["POST", "/v1/ops/ai/providers/bifrost/activate"],
    ["GET", "/v1/ops/ai/providers/bifrost/models"],
    ["GET", "/v1/ops/ai/bifrost/overview"],
    ["GET", "/v1/ops/ai/bifrost/health"],
    ["GET", "/v1/ops/ai/bifrost/models"],
    ["POST", "/v1/ops/ai/bifrost/test-call", { tier: "crust" }],
    ["POST", "/v1/ops/ai/bifrost/virtual-key", { api_key: "sk-denied" }],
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

  const rawKey = INITIAL_RAW_KEY;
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
  assert.equal(bifrost.api_key_configured, true);
  assert.equal(listed.text.includes(rawKey), false);

  const stored = state.gateway.db.prepare("SELECT api_key FROM ai_providers WHERE id = 'bifrost'").get();
  assert.equal(stored.api_key.startsWith("enc:v1:"), true, "api_key must be encrypted at rest");
  assert.equal(stored.api_key.includes(rawKey), false, "stored value must not contain the raw key");
  assert.equal(decryptApiKey(stored.api_key, SESSION_SECRET), rawKey, "server-side decryption recovers the key");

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

test("ai-8. AI provider registry: create/list/edit/activate/delete, encrypted keys, SSRF validation", async () => {
  const superToken = await mint("op_super");
  const rawProviderKey = "sk-provider-secret-abcd";

  const created = await request("POST", "/v1/ops/ai/providers", {
    token: superToken,
    body: {
      id: "openai-compat",
      name: "OpenAI Compatible",
      kind: "openai-compatible",
      base_url: `http://127.0.0.1:${state.mockPort}`,
      api_key: rawProviderKey,
      models: "gpt-4o-mini, gpt-4.1, gpt-4o-mini",
      enabled: true,
      active: false,
    },
  });
  assert.equal(created.status, 201, created.text);
  assert.equal(created.body.provider.id, "openai-compat");
  assert.equal(created.body.provider.kind, "openai-compatible");
  assert.equal(created.body.provider.api_key, "••••abcd");
  assert.deepEqual(created.body.provider.models, ["gpt-4o-mini", "gpt-4.1"]);
  assert.equal(created.text.includes(rawProviderKey), false, "raw provider key must never be echoed");

  const storedRow = state.gateway.db.prepare("SELECT api_key, api_key_last4 FROM ai_providers WHERE id = ?").get("openai-compat");
  assert.equal(storedRow.api_key.startsWith("enc:v1:"), true, "provider key must be encrypted at rest");
  assert.equal(storedRow.api_key.includes(rawProviderKey), false);
  assert.equal(decryptApiKey(storedRow.api_key, SESSION_SECRET), rawProviderKey);
  assert.equal(storedRow.api_key_last4, "abcd");

  const duplicate = await request("POST", "/v1/ops/ai/providers", {
    token: superToken,
    body: { id: "openai-compat", name: "Dup", kind: "custom", base_url: "https://api.example.com" },
  });
  assert.equal(duplicate.status, 409);
  assert.equal(duplicate.body.error, "provider_exists");

  for (const badBody of [
    { name: "Bad Kind", kind: "evil", base_url: "https://api.example.com" },
    { name: "Metadata", kind: "custom", base_url: "https://169.254.169.254/latest/meta-data" },
    { name: "Http Public", kind: "custom", base_url: "http://api.example.com" },
    { name: "Bad Scheme", kind: "custom", base_url: "ftp://api.example.com" },
    { name: "Bad Models", kind: "custom", base_url: "https://api.example.com", models: ["x".repeat(200)] },
  ]) {
    const res = await request("POST", "/v1/ops/ai/providers", { token: superToken, body: badBody });
    assert.equal(res.status, 400, `${badBody.name}: ${res.text}`);
  }

  const httpsProvider = await request("POST", "/v1/ops/ai/providers", {
    token: superToken,
    body: { name: "HTTPS Example", kind: "custom", base_url: "https://api.example.com/v1" },
  });
  assert.equal(httpsProvider.status, 201, httpsProvider.text);
  const httpsDeleted = await request("DELETE", `/v1/ops/ai/providers/${httpsProvider.body.provider.id}`, {
    token: superToken,
  });
  assert.equal(httpsDeleted.status, 200);

  const listed = await request("GET", "/v1/ops/ai/providers", { token: superToken });
  assert.equal(listed.status, 200);
  assert.equal(listed.body.providers.some((p) => p.id === "openai-compat"), true);
  assert.equal(listed.text.includes(rawProviderKey), false);

  const updated = await request("PUT", "/v1/ops/ai/providers/openai-compat", {
    token: superToken,
    body: { name: "OpenAI Compat v2", models: ["gpt-4o-mini"], enabled: false },
  });
  assert.equal(updated.status, 200, updated.text);
  assert.equal(updated.body.provider.name, "OpenAI Compat v2");
  assert.deepEqual(updated.body.provider.models, ["gpt-4o-mini"]);
  assert.equal(updated.body.provider.enabled, false);
  assert.equal(updated.body.provider.api_key, "••••abcd", "blank key edit preserves existing masked key");

  const rotated = await request("PUT", "/v1/ops/ai/providers/openai-compat", {
    token: superToken,
    body: { api_key: "sk-provider-rotated-9999" },
  });
  assert.equal(rotated.status, 200, rotated.text);
  assert.equal(rotated.body.provider.api_key, "••••9999");
  assert.equal(rotated.text.includes("sk-provider-rotated-9999"), false);

  const activated = await request("POST", "/v1/ops/ai/providers/openai-compat/activate", { token: superToken });
  assert.equal(activated.status, 200, activated.text);
  assert.equal(activated.body.provider.active, true);
  assert.equal(activated.body.provider.status, "active");

  const afterActivate = await request("GET", "/v1/ops/ai/providers", { token: superToken });
  const bifrostAfter = afterActivate.body.providers.find((p) => p.id === "bifrost");
  assert.equal(bifrostAfter.status, "standby");
  assert.equal(bifrostAfter.active, false);
  const activeOnes = afterActivate.body.providers.filter((p) => p.active);
  assert.equal(activeOnes.length, 1);
  assert.equal(activeOnes[0].id, "openai-compat");

  const modelsFetch = await request("GET", "/v1/ops/ai/providers/openai-compat/models", { token: superToken });
  assert.equal(modelsFetch.status, 200, modelsFetch.text);
  assert.equal(modelsFetch.body.ok, true);
  assert.equal(modelsFetch.body.models.length, 3);

  const protectedDelete = await request("DELETE", "/v1/ops/ai/providers/builtin-workers-ai", { token: superToken });
  assert.equal(protectedDelete.status, 400);
  assert.equal(protectedDelete.body.error, "provider_protected");

  const deleted = await request("DELETE", "/v1/ops/ai/providers/openai-compat", { token: superToken });
  assert.equal(deleted.status, 200, deleted.text);
  assert.equal(deleted.body.deleted, true);
  const missing = await request("DELETE", "/v1/ops/ai/providers/openai-compat", { token: superToken });
  assert.equal(missing.status, 404);

  const auditRows = state.gateway.audit.list(500).filter((row) => row.action.startsWith("ai.provider."));
  assert.ok(auditRows.some((row) => row.action === "ai.provider.create" && row.target === "openai-compat"));
  assert.ok(auditRows.some((row) => row.action === "ai.provider.activate" && row.target === "openai-compat"));
  assert.ok(auditRows.some((row) => row.action === "ai.provider.delete" && row.target === "openai-compat"));
  const auditJson = JSON.stringify(auditRows);
  assert.equal(auditJson.includes(rawProviderKey), false, "raw provider key must never enter audit log");
  assert.equal(auditJson.includes("sk-provider-rotated-9999"), false);
});

test("ai-9. Bifrost overview + virtual key set/rotate stays masked and encrypted", async () => {
  const superToken = await mint("op_super");
  await request("PUT", "/v1/ops/ai/providers", {
    token: superToken,
    body: { id: "bifrost", base_url: `http://127.0.0.1:${state.mockPort}`, enabled: true },
  });

  const overview = await request("GET", "/v1/ops/ai/bifrost/overview", { token: superToken });
  assert.equal(overview.status, 200, overview.text);
  assert.equal(overview.body.base_url, `http://127.0.0.1:${state.mockPort}`);
  assert.equal(overview.body.virtual_key, "••••9f3a");
  assert.equal(overview.body.virtual_key_configured, true);
  assert.equal(overview.body.virtual_key_last4, "9f3a");
  assert.equal(overview.body.upstream_provider, "quanty");
  assert.equal(overview.body.upstream_base_url, "https://ai.quantrinity.in");
  assert.equal(overview.body.upstream_chat_path, "/v1/chat/completions");
  assert.equal(overview.body.tiers.length, 3);
  assert.equal(overview.text.includes(INITIAL_RAW_KEY), false);

  const rotated = await request("POST", "/v1/ops/ai/bifrost/virtual-key", {
    token: superToken,
    body: { api_key: ROTATED_RAW_KEY },
  });
  assert.equal(rotated.status, 200, rotated.text);
  assert.equal(rotated.body.virtual_key, "••••wxyz");
  assert.equal(rotated.body.virtual_key_last4, "wxyz");
  assert.equal(rotated.body.virtual_key_configured, true);
  assert.equal(rotated.text.includes(ROTATED_RAW_KEY), false, "rotated raw key must never be echoed");

  const stored = state.gateway.db.prepare("SELECT api_key, api_key_last4 FROM ai_providers WHERE id = 'bifrost'").get();
  assert.equal(stored.api_key.startsWith("enc:v1:"), true);
  assert.equal(stored.api_key.includes(ROTATED_RAW_KEY), false);
  assert.equal(decryptApiKey(stored.api_key, SESSION_SECRET), ROTATED_RAW_KEY);
  assert.equal(stored.api_key_last4, "wxyz");

  for (const badKey of ["", "ab", "••••wxyz"]) {
    const res = await request("POST", "/v1/ops/ai/bifrost/virtual-key", {
      token: superToken,
      body: { api_key: badKey },
    });
    assert.equal(res.status, 400, `bad key "${badKey}" must be rejected`);
    assert.equal(res.body.error, "invalid_api_key");
  }

  for (const badUrl of ["https://169.254.169.254/x", "http://metadata.google.internal", "http://example.com"]) {
    const res = await request("PUT", "/v1/ops/ai/providers", {
      token: superToken,
      body: { id: "bifrost", base_url: badUrl },
    });
    assert.equal(res.status, 400, `${badUrl} must be rejected`);
    assert.equal(res.body.error, "invalid_base_url");
  }

  const auditRow = state.gateway.audit
    .list(500)
    .find((row) => row.action === "ai.bifrost.key.set" && row.target === "bifrost");
  assert.ok(auditRow, "virtual key rotation must be audited");
  assert.equal(auditRow.metadata.virtualKeyMasked, "••••wxyz");
  assert.equal(JSON.stringify(auditRow).includes(ROTATED_RAW_KEY), false);
});

test("ai-10. Bifrost health + model catalog use virtual key and return models/key_statuses", async () => {
  const superToken = await mint("op_super");
  const health = await request("GET", "/v1/ops/ai/bifrost/health", { token: superToken });
  assert.equal(health.status, 200, health.text);
  assert.equal(health.body.configured, true);
  assert.equal(health.body.reachable, true);
  assert.equal(health.body.status, 200);
  assert.equal(health.body.health, "reachable");
  assert.equal(typeof health.body.latency_ms, "number");

  state.upstreamCalls.length = 0;
  const models = await request("GET", "/v1/ops/ai/bifrost/models", { token: superToken });
  assert.equal(models.status, 200, models.text);
  assert.equal(models.body.ok, true);
  assert.equal(models.body.status, 200);
  assert.deepEqual(
    models.body.models.map((m) => m.id),
    ["quanty/quant-core", "quanty/quant-crust", "quanty/quant-mantle"],
  );
  assert.equal(models.body.key_statuses.length, 1);
  assert.equal(models.body.key_statuses[0].status, "success");
  assert.equal(models.body.key_statuses[0].provider, "quanty");
  assert.equal(models.text.includes(ROTATED_RAW_KEY), false);

  const upstream = state.upstreamCalls.find((call) => call.url === "/v1/models");
  assert.ok(upstream, "models call must hit upstream /v1/models");
  assert.equal(upstream.headers["x-bf-vk"], ROTATED_RAW_KEY, "models call must send x-bf-vk");
  assert.equal(upstream.headers.authorization, `Bearer ${ROTATED_RAW_KEY}`);

  const viaProvider = await request("GET", "/v1/ops/ai/providers/bifrost/models", { token: superToken });
  assert.equal(viaProvider.status, 200);
  assert.equal(viaProvider.body.ok, true);
  assert.equal(viaProvider.body.models.length, 3);
});

test("ai-11. Bifrost test-call per tier reports success, 429 and 500 honestly", async () => {
  const superToken = await mint("op_super");

  for (const [id, binding] of [
    ["crust", "quant-crust"],
    ["mantle", "quant-mantle"],
    ["core", "quant-core"],
  ]) {
    const res = await request("PUT", `/v1/ops/ai/tiers/${id}`, {
      token: superToken,
      body: { model_binding: binding, enabled: true },
    });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.body.tier.model_binding, binding);
  }
  const tiers = await request("GET", "/v1/ops/ai/tiers", { token: superToken });
  assert.deepEqual(
    tiers.body.tiers.map((tier) => tier.model_binding),
    ["quant-crust", "quant-mantle", "quant-core"],
  );

  const crust = await request("POST", "/v1/ops/ai/bifrost/test-call", {
    token: superToken,
    body: { tier: "crust" },
  });
  assert.equal(crust.status, 200, crust.text);
  assert.equal(crust.body.ok, true);
  assert.equal(crust.body.tier, "crust");
  assert.equal(crust.body.model, "quant-crust");
  assert.equal(crust.body.status, 200);
  assert.equal(crust.body.reply, "ok");
  assert.equal(typeof crust.body.latency_ms, "number");
  assert.equal(crust.text.includes(ROTATED_RAW_KEY), false);

  const mantle = await request("POST", "/v1/ops/ai/bifrost/test-call", {
    token: superToken,
    body: { tier: "mantle" },
  });
  assert.equal(mantle.status, 200, mantle.text);
  assert.equal(mantle.body.ok, false);
  assert.equal(mantle.body.status, 429);
  assert.equal(mantle.body.rate_limited, true);
  assert.equal(mantle.body.error_code, "rate_limited");
  assert.equal(mantle.body.retry_after, "3");
  assert.match(mantle.body.error, /rate limit/i);

  const core = await request("POST", "/v1/ops/ai/bifrost/test-call", {
    token: superToken,
    body: { tier: "core" },
  });
  assert.equal(core.status, 200, core.text);
  assert.equal(core.body.ok, false);
  assert.equal(core.body.status, 500);
  assert.match(core.body.error, /upstream exploded/i);

  const badTier = await request("POST", "/v1/ops/ai/bifrost/test-call", {
    token: superToken,
    body: { tier: "platinum" },
  });
  assert.equal(badTier.status, 400);
  assert.equal(badTier.body.error, "invalid_tier");

  const auditRows = state.gateway.audit.list(500).filter((row) => row.action === "ai.bifrost.test_call");
  assert.equal(auditRows.length >= 3, true);
  assert.equal(JSON.stringify(auditRows).includes(ROTATED_RAW_KEY), false);

  const chatCalls = state.upstreamCalls.filter((call) => call.url === "/v1/chat/completions");
  const crustCall = chatCalls.find((call) => call.body?.model === "quant-crust");
  assert.ok(crustCall, "crust test call must send quant-crust");
  assert.equal(crustCall.body.messages[0].content, "Reply: ok");
  assert.equal(crustCall.headers["x-bf-vk"], ROTATED_RAW_KEY);
});

test("ai-12. presets endpoint lists curated providers and enforces ai.read RBAC", async () => {
  const supportToken = await mint("op_support");
  const denied = await request("GET", "/v1/ops/ai/presets", { token: supportToken });
  assert.equal(denied.status, 403);

  const superToken = await mint("op_super");
  const res = await request("GET", "/v1/ops/ai/presets", { token: superToken });
  assert.equal(res.status, 200, res.text);
  assert.ok(Array.isArray(res.body.presets));
  const ids = res.body.presets.map((p) => p.id);
  for (const expected of ["bifrost", "openai", "gemini", "anthropic", "deepseek", "openrouter", "groq", "xai", "custom"]) {
    assert.ok(ids.includes(expected), `missing preset ${expected}`);
  }
});

test("ai-13. tiers persist provider_id and fallback_models and reject invalid values", async () => {
  const superToken = await mint("op_super");
  const updated = await request("PUT", "/v1/ops/ai/tiers/mantle", {
    token: superToken,
    body: {
      model_binding: "quant-mantle",
      provider_id: "bifrost",
      fallback_models: "quant-crust, quant-crust, quant-fast",
      enabled: true,
    },
  });
  assert.equal(updated.status, 200, updated.text);
  assert.equal(updated.body.tier.provider_id, "bifrost");
  assert.deepEqual(updated.body.tier.fallback_models, ["quant-crust", "quant-fast"]);

  const badProvider = await request("PUT", "/v1/ops/ai/tiers/mantle", {
    token: superToken,
    body: { provider_id: "does-not-exist" },
  });
  assert.equal(badProvider.status, 400);
  assert.equal(badProvider.body.error, "invalid_provider_id");

  const tooManyFallbacks = await request("PUT", "/v1/ops/ai/tiers/mantle", {
    token: superToken,
    body: { fallback_models: Array.from({ length: 11 }, (_, i) => `m-${i}`) },
  });
  assert.equal(tooManyFallbacks.status, 400);
  assert.equal(tooManyFallbacks.body.error, "invalid_fallback_models");
});

test("ai-14. test-call supports custom prompt, direct provider test, and 429 fallback failover", async () => {
  const superToken = await mint("op_super");
  state.upstreamCalls.length = 0;

  // Mantle primary returns 429; fallback quant-crust succeeds.
  const failover = await request("POST", "/v1/ops/ai/bifrost/test-call", {
    token: superToken,
    body: {
      tier: "mantle",
      prompt: "Ping custom prompt",
      try_fallbacks: true,
    },
  });
  assert.equal(failover.status, 200, failover.text);
  assert.equal(failover.body.ok, true);
  assert.equal(failover.body.fallback_used, true);
  assert.equal(failover.body.prompt_used, "Ping custom prompt");
  assert.equal(failover.body.attempts.length, 2);
  assert.equal(failover.body.attempts[0].model, "quant-mantle");
  assert.equal(failover.body.attempts[0].status, 429);
  assert.equal(failover.body.attempts[1].model, "quant-crust");
  assert.equal(failover.body.attempts[1].status, 200);
  assert.equal(failover.text.includes(ROTATED_RAW_KEY), false);

  const customCall = state.upstreamCalls.find((call) => call.body?.model === "quant-crust");
  assert.equal(customCall.body.messages[0].content, "Ping custom prompt");
  assert.equal(customCall.body.max_tokens, 256);

  // Direct provider test route
  const created = await request("POST", "/v1/ops/ai/providers", {
    token: superToken,
    body: {
      id: "direct-mock",
      name: "Direct Mock",
      kind: "openai-compatible",
      base_url: `http://127.0.0.1:${state.mockPort}/v1`,
      api_key: "sk-direct-secret-7777",
      models: ["gpt-4.1-mini"],
    },
  });
  assert.equal(created.status, 201, created.text);
  const directRes = await request("POST", "/v1/ops/ai/providers/direct-mock/test", {
    token: superToken,
    body: { model: "gpt-4.1-mini", prompt: "Direct hello" },
  });
  assert.equal(directRes.status, 200, directRes.text);
  assert.equal(directRes.body.ok, true);
  assert.equal(directRes.body.provider_id, "direct-mock");
  assert.equal(directRes.body.reply, "ok");
  assert.equal(directRes.text.includes("sk-direct-secret-7777"), false);

  await request("DELETE", "/v1/ops/ai/providers/direct-mock", { token: superToken });
});
