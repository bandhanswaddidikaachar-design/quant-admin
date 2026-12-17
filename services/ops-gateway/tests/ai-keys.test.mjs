/**
 * Quanty API key management proxy acceptance suite (Wave 19A).
 *
 * Proves through the real HTTP surface and SQLite store:
 *   - staff auth + ai.read / ai.manage RBAC required
 *   - GET /v1/ops/ai/users/:id/keys is honest (configured:false when unset) and sanitizes fields
 *   - POST proxies raw key once and audits without ever recording the raw key
 *   - DELETE proxies revoke and audits
 *   - upstream errors surface honestly
 */

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createOpsGateway } from "../src/server.mjs";

const SESSION_SECRET = "test-ai-keys-secret-not-real";
const OPS_HOST = "admin.quantrinity.in";
const UPSTREAM_TOKEN = "test-quanty-admin-token";
const RAW_KEY = "qk_live_" + "A".repeat(43);
const NOW = 1_767_225_600_000;

const state = {
  gateway: null,
  port: 0,
  tmpDir: "",
  dbPath: "",
  mockServer: null,
  mockPort: 0,
  requests: [],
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

function withUpstream(fn) {
  const savedUrl = process.env.QUANTY_ADMIN_URL;
  const savedToken = process.env.QUANTY_ADMIN_TOKEN;
  return (async () => {
    try {
      process.env.QUANTY_ADMIN_URL = `http://127.0.0.1:${state.mockPort}`;
      process.env.QUANTY_ADMIN_TOKEN = UPSTREAM_TOKEN;
      return await fn();
    } finally {
      if (savedUrl === undefined) delete process.env.QUANTY_ADMIN_URL;
      else process.env.QUANTY_ADMIN_URL = savedUrl;
      if (savedToken === undefined) delete process.env.QUANTY_ADMIN_TOKEN;
      else process.env.QUANTY_ADMIN_TOKEN = savedToken;
    }
  })();
}

before(async () => {
  state.tmpDir = mkdtempSync(join(tmpdir(), "quant-admin-ai-keys-"));
  state.dbPath = join(state.tmpDir, "ops-gateway.db");
  state.gateway = createOpsGateway({ dbPath: state.dbPath, sessionSecret: SESSION_SECRET });
  const { port } = await state.gateway.listen(0, "127.0.0.1");
  state.port = port;

  state.gateway.createOperator({ id: "op_super", role: "super_admin", displayName: "Super Admin" });
  state.gateway.createOperator({ id: "op_support", role: "support_agent", displayName: "Support Agent" });

  let nextKey = 1;
  state.mockServer = createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      state.requests.push({
        method: req.method,
        url: req.url,
        authorization: req.headers.authorization || "",
        body: rawBody,
      });
      const json = (status, payload) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(payload));
      };
      if (req.url === "/admin/users/u_1/keys" && req.method === "GET") {
        return json(200, {
          keys: [
            {
              id: "k_1",
              name: "Laptop",
              prefix: "qk_live_abcd",
              created_at: NOW,
              last_used_at: null,
              revoked: false,
              key_hash: "must-not-leak",
              key: "must-not-leak-raw",
            },
            {
              id: "k_0",
              name: "Old",
              prefix: "qk_live_old1",
              created_at: NOW - 1000,
              last_used_at: NOW - 500,
              revoked: true,
            },
          ],
        });
      }
      if (req.url === "/admin/users/u_1/keys" && req.method === "POST") {
        let name = "admin-issued";
        try {
          const parsed = JSON.parse(rawBody || "{}");
          if (typeof parsed.name === "string" && parsed.name.length > 0) name = parsed.name;
        } catch {
          /* default */
        }
        const id = `k_new${nextKey++}`;
        return json(201, { id, name, prefix: "qk_live_new1", key: RAW_KEY });
      }
      if (req.url === "/admin/users/u_1/keys/k_1" && req.method === "DELETE") {
        return json(200, { ok: true });
      }
      if (req.url === "/admin/users/u_missing/keys" && req.method === "GET") {
        return json(404, { error: "not_found" });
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

test("ai-keys-1. auth and RBAC: 401 anonymous, 403 non-super_admin on all key routes", async () => {
  const anon = await request("GET", "/v1/ops/ai/users/u_1/keys");
  assert.equal(anon.status, 401);

  const supportToken = await mint("op_support");
  for (const [method, path, body] of [
    ["GET", "/v1/ops/ai/users/u_1/keys"],
    ["POST", "/v1/ops/ai/users/u_1/keys", { name: "x" }],
    ["DELETE", "/v1/ops/ai/users/u_1/keys/k_1"],
  ]) {
    const res = await request(method, path, { token: supportToken, body });
    assert.equal(res.status, 403, `${method} ${path} must be super_admin-only`);
    assert.equal(res.body.error, "forbidden");
  }
});

test("ai-keys-2. configured:false when QUANTY_ADMIN_URL/TOKEN are unset", async () => {
  const superToken = await mint("op_super");
  const savedUrl = process.env.QUANTY_ADMIN_URL;
  const savedToken = process.env.QUANTY_ADMIN_TOKEN;
  try {
    delete process.env.QUANTY_ADMIN_URL;
    delete process.env.QUANTY_ADMIN_TOKEN;
    const list = await request("GET", "/v1/ops/ai/users/u_1/keys", { token: superToken });
    assert.equal(list.status, 200);
    assert.deepEqual(list.body, { configured: false, keys: [] });

    const created = await request("POST", "/v1/ops/ai/users/u_1/keys", {
      token: superToken,
      body: { name: "Laptop" },
    });
    assert.equal(created.status, 200);
    assert.equal(created.body.configured, false);
    assert.equal(created.body.error, "not_configured");

    const revoked = await request("DELETE", "/v1/ops/ai/users/u_1/keys/k_1", { token: superToken });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.body.configured, false);
    assert.equal(revoked.body.ok, false);
  } finally {
    if (savedUrl === undefined) delete process.env.QUANTY_ADMIN_URL;
    else process.env.QUANTY_ADMIN_URL = savedUrl;
    if (savedToken === undefined) delete process.env.QUANTY_ADMIN_TOKEN;
    else process.env.QUANTY_ADMIN_TOKEN = savedToken;
  }
});

test("ai-keys-3. GET list proxies upstream keys, strips extra fields and sends Bearer token", async () => {
  const superToken = await mint("op_super");
  await withUpstream(async () => {
    state.requests.length = 0;
    const res = await request("GET", "/v1/ops/ai/users/u_1/keys", { token: superToken });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.body.configured, true);
    assert.equal(res.body.keys.length, 2);
    assert.deepEqual(res.body.keys[0], {
      id: "k_1",
      name: "Laptop",
      prefix: "qk_live_abcd",
      created_at: NOW,
      last_used_at: null,
      revoked: false,
    });
    assert.deepEqual(res.body.keys[1], {
      id: "k_0",
      name: "Old",
      prefix: "qk_live_old1",
      created_at: NOW - 1000,
      last_used_at: NOW - 500,
      revoked: true,
    });
    assert.equal(res.text.includes("must-not-leak"), false);
    assert.equal(res.text.includes("key_hash"), false);
    const upstream = state.requests.find((r) => r.method === "GET" && r.url === "/admin/users/u_1/keys");
    assert.ok(upstream);
    assert.equal(upstream.authorization, `Bearer ${UPSTREAM_TOKEN}`);
  });
});

test("ai-keys-4. POST creates a key, returns raw key once, and audit never stores the raw key", async () => {
  const superToken = await mint("op_super");
  await withUpstream(async () => {
    state.requests.length = 0;
    const res = await request("POST", "/v1/ops/ai/users/u_1/keys", {
      token: superToken,
      body: { name: "CI token" },
    });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.body.configured, true);
    assert.equal(res.body.key.id.startsWith("k_new"), true);
    assert.equal(res.body.key.name, "CI token");
    assert.equal(res.body.key.prefix, "qk_live_new1");
    assert.equal(res.body.key.key, RAW_KEY);

    const upstream = state.requests.find((r) => r.method === "POST" && r.url === "/admin/users/u_1/keys");
    assert.ok(upstream);
    assert.equal(upstream.authorization, `Bearer ${UPSTREAM_TOKEN}`);
    assert.deepEqual(JSON.parse(upstream.body), { name: "CI token" });

    const auditRow = state.gateway.audit
      .list(500)
      .find((row) => row.action === "ai.key.create" && row.target.startsWith("u_1:"));
    assert.ok(auditRow, "key create must be audited");
    assert.equal(auditRow.outcome, "success");
    assert.equal(auditRow.metadata.name, "CI token");
    assert.equal(auditRow.metadata.prefix, "qk_live_new1");
    assert.equal(JSON.stringify(auditRow).includes(RAW_KEY), false, "raw key must never enter audit log");
  });
});

test("ai-keys-5. DELETE revokes and audits; upstream 404 is honest; invalid name 400", async () => {
  const superToken = await mint("op_super");
  await withUpstream(async () => {
    const revoked = await request("DELETE", "/v1/ops/ai/users/u_1/keys/k_1", { token: superToken });
    assert.equal(revoked.status, 200, revoked.text);
    assert.deepEqual(revoked.body, { ok: true });

    const auditRow = state.gateway.audit
      .list(500)
      .find((row) => row.action === "ai.key.revoke" && row.target === "u_1:k_1");
    assert.ok(auditRow, "key revoke must be audited");
    assert.equal(auditRow.outcome, "success");

    const missing = await request("DELETE", "/v1/ops/ai/users/u_1/keys/k_missing", { token: superToken });
    assert.equal(missing.status, 200);
    assert.equal(missing.body.configured, true);
    assert.equal(missing.body.ok, false);
    assert.equal(missing.body.error, "upstream_error");
    assert.equal(missing.body.status, 404);

    const badName = await request("POST", "/v1/ops/ai/users/u_1/keys", {
      token: superToken,
      body: { name: "x".repeat(65) },
    });
    assert.equal(badName.status, 400);
    assert.equal(badName.body.error, "invalid_name");

    const upstreamMissing = await request("GET", "/v1/ops/ai/users/u_missing/keys", { token: superToken });
    assert.equal(upstreamMissing.status, 200);
    assert.equal(upstreamMissing.body.configured, true);
    assert.deepEqual(upstreamMissing.body.keys, []);
    assert.equal(upstreamMissing.body.error, "upstream_error");
    assert.equal(upstreamMissing.body.status, 404);
  });
});
