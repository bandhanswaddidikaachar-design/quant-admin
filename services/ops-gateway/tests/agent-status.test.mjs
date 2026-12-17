/**
 * Quanty Agent status proxy acceptance suite (Wave 25B).
 *
 * Proves through the real HTTP surface:
 *   - staff auth + ai.read RBAC required on /v1/ops/quanty/agent/status
 *   - configured:false when QUANTY_AGENT_URL is unset
 *   - reachable:true proxies only allowlisted fields from /api/status
 *   - reachable:false + upstream_unreachable when the upstream is down
 */

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createOpsGateway } from "../src/server.mjs";

const SESSION_SECRET = "test-agent-status-secret-not-real";
const OPS_HOST = "admin.quantrinity.in";
const AGENT_TOKEN = "test-quanty-agent-token";

const state = {
  gateway: null,
  port: 0,
  tmpDir: "",
  dbPath: "",
  agentServer: null,
  agentPort: 0,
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

async function withAgentEnv(baseUrl, token, fn) {
  const savedUrl = process.env.QUANTY_AGENT_URL;
  const savedToken = process.env.QUANTY_AGENT_TOKEN;
  try {
    if (baseUrl === undefined) delete process.env.QUANTY_AGENT_URL;
    else process.env.QUANTY_AGENT_URL = baseUrl;
    if (token === undefined) delete process.env.QUANTY_AGENT_TOKEN;
    else process.env.QUANTY_AGENT_TOKEN = token;
    return await fn();
  } finally {
    if (savedUrl === undefined) delete process.env.QUANTY_AGENT_URL;
    else process.env.QUANTY_AGENT_URL = savedUrl;
    if (savedToken === undefined) delete process.env.QUANTY_AGENT_TOKEN;
    else process.env.QUANTY_AGENT_TOKEN = savedToken;
  }
}

before(async () => {
  state.tmpDir = mkdtempSync(join(tmpdir(), "quant-admin-agent-status-"));
  state.dbPath = join(state.tmpDir, "ops-gateway.db");
  state.gateway = createOpsGateway({ dbPath: state.dbPath, sessionSecret: SESSION_SECRET });
  const { port } = await state.gateway.listen(0, "127.0.0.1");
  state.port = port;

  state.gateway.createOperator({ id: "op_super", role: "super_admin", displayName: "Super Admin" });
  state.gateway.createOperator({ id: "op_support", role: "support_agent", displayName: "Support Agent" });

  state.agentServer = createServer((req, res) => {
    state.requests.push({
      method: req.method,
      url: req.url,
      authorization: req.headers.authorization || "",
    });
    if (req.url === "/api/status" && req.method === "GET") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          version: "1.2.3",
          gateway_running: true,
          gateway_state: "running",
          active_sessions: 4,
          auth_required: true,
          auth_providers: ["quantid", "password"],
          overall: "ok",
          secret: "must-not-leak",
          headers: { authorization: "must-not-leak" },
        }),
      );
      return;
    }
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  });
  await new Promise((resolvePromise) => state.agentServer.listen(0, "127.0.0.1", resolvePromise));
  state.agentPort = state.agentServer.address().port;
});

after(async () => {
  if (state.gateway) await state.gateway.close();
  if (state.agentServer) await new Promise((resolvePromise) => state.agentServer.close(resolvePromise));
  if (state.tmpDir) rmSync(state.tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

test("agent-status-1. 401 anonymous on /v1/ops/quanty/agent/status", async () => {
  const anon = await request("GET", "/v1/ops/quanty/agent/status");
  assert.equal(anon.status, 401);
  assert.equal(anon.body.error, "missing_session");
});

test("agent-status-2. configured:false when QUANTY_AGENT_URL is unset", async () => {
  const superToken = await mint("op_super");
  await withAgentEnv(undefined, undefined, async () => {
    const res = await request("GET", "/v1/ops/quanty/agent/status", { token: superToken });
    assert.equal(res.status, 200, res.text);
    assert.deepEqual(res.body, { configured: false, reachable: false, status: null });
  });
});

test("agent-status-3. reachable:true proxies only allowlisted fields and sends Bearer token", async () => {
  const superToken = await mint("op_super");
  await withAgentEnv(`http://127.0.0.1:${state.agentPort}/`, AGENT_TOKEN, async () => {
    state.requests.length = 0;
    const res = await request("GET", "/v1/ops/quanty/agent/status", { token: superToken });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.body.configured, true);
    assert.equal(res.body.reachable, true);
    assert.deepEqual(res.body.status, {
      version: "1.2.3",
      gateway_running: true,
      gateway_state: "running",
      active_sessions: 4,
      auth_required: true,
      auth_providers: ["quantid", "password"],
      overall: "ok",
    });
    assert.equal(Object.hasOwn(res.body.status, "secret"), false);
    assert.equal(res.text.includes("must-not-leak"), false);
    assert.equal(Object.hasOwn(res.body.status, "headers"), false);
    const upstream = state.requests.find((r) => r.method === "GET" && r.url === "/api/status");
    assert.ok(upstream, "must call {QUANTY_AGENT_URL}/api/status");
    assert.equal(upstream.authorization, `Bearer ${AGENT_TOKEN}`);
  });
});

test("agent-status-4. reachable:false + upstream_unreachable when the upstream is down", async () => {
  const superToken = await mint("op_super");
  await withAgentEnv("http://127.0.0.1:1", undefined, async () => {
    const res = await request("GET", "/v1/ops/quanty/agent/status", { token: superToken });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.body.configured, true);
    assert.equal(res.body.reachable, false);
    assert.equal(res.body.status, null);
    assert.equal(res.body.error, "upstream_unreachable");
  });
});

test("agent-status-5. non-ai.read role is denied with 403 and audited", async () => {
  const supportToken = await mint("op_support");
  const res = await request("GET", "/v1/ops/quanty/agent/status", { token: supportToken });
  assert.equal(res.status, 403);
  assert.equal(res.body.error, "forbidden");
  const auditRow = state.gateway.audit
    .list(500)
    .find((row) => row.action === "ai.read" && row.target === "quanty-agent" && row.outcome === "denied");
  assert.ok(auditRow, "denied ai.read on quanty-agent must be audited");
});
