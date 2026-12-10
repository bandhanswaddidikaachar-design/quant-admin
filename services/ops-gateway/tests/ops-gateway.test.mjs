/**
 * QuantAdmin ops-gateway acceptance suite (ADR-020 / ADR-031 / ADR-011).
 *
 * Proves, through the real HTTP surface and the real SQLite store:
 *   1. ops-host isolation + hardened headers (consumer hosts get 404)
 *   2. five-role RBAC deny-by-default matrix
 *   3. Four-Eyes: 202 pending, self-approval 403, distinct approver executes
 *   4. 0ms tokenVersion offboard kill-switch
 *   5. per-product admin plugin registry with vault-ref masking
 *   6. persistent append-only SQLite WAL audit log (survives restart)
 */

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createOpsGateway } from "../src/server.mjs";
import { ACTIONS, ROLES, SENSITIVE_ACTIONS, can, isSensitive } from "../src/rbac.mjs";

const SESSION_SECRET = "test-session-secret-not-a-real-secret";
const OPS_HOST = "admin.quantrinity.in";

const state = {
  gateway: null,
  port: 0,
  tmpDir: "",
  dbPath: "",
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

async function mint(operatorId, secret = SESSION_SECRET) {
  const res = await request("POST", "/v1/ops/session", { body: { operatorId }, secret });
  assert.equal(res.status, 201, `session mint for ${operatorId}: ${res.text}`);
  return res.body.token;
}

before(async () => {
  state.tmpDir = mkdtempSync(join(tmpdir(), "quant-admin-ops-"));
  state.dbPath = join(state.tmpDir, "ops-gateway.db");
  state.gateway = createOpsGateway({ dbPath: state.dbPath, sessionSecret: SESSION_SECRET });
  const { port } = await state.gateway.listen(0, "127.0.0.1");
  state.port = port;

  const operators = [
    { id: "op_super", role: "super_admin", displayName: "Super Admin" },
    { id: "op_l2_a", role: "l2_trust_safety", displayName: "L2 Trust A" },
    { id: "op_l2_b", role: "l2_trust_safety", displayName: "L2 Trust B" },
    { id: "op_l1", role: "l1_moderator", displayName: "L1 Moderator" },
    { id: "op_ver", role: "verification_ops", displayName: "Verification Ops" },
    { id: "op_support", role: "support_agent", displayName: "Support Agent" },
    { id: "op_offboard", role: "l2_trust_safety", displayName: "Leaving Staffer" },
  ];
  for (const operator of operators) state.gateway.createOperator(operator);
});

after(async () => {
  if (state.gateway) await state.gateway.close();
  if (state.tmpDir) rmSync(state.tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

test("1. host isolation: only the ops host is served, consumer hosts 404", async () => {
  const opsHealth = await request("GET", "/healthz");
  assert.equal(opsHealth.status, 200);
  assert.equal(opsHealth.body.status, "ok");
  assert.equal(opsHealth.headers["x-robots-tag"], "noindex, nofollow");
  assert.equal(opsHealth.headers["x-frame-options"], "DENY");
  assert.equal(opsHealth.headers["referrer-policy"], "no-referrer");
  assert.equal(opsHealth.headers["cache-control"], "no-store, max-age=0");
  assert.equal(opsHealth.headers["x-content-type-options"], "nosniff");

  for (const host of [
    "quantzing.quantrinity.in",
    "gram.quantrinity.in",
    "tube.quantrinity.in",
    "max.quantrinity.in",
    "ads.quantrinity.in",
    "attacker.example",
  ]) {
    const health = await request("GET", "/healthz", { host });
    assert.equal(health.status, 404, `host ${host || "<empty>"} must not be served`);
    assert.deepEqual(health.body, { error: "not_found" });

    const adminPath = await request("GET", "/admin", { host });
    assert.equal(adminPath.status, 404);

    const opsPath = await request("GET", "/v1/admin/users", { host });
    assert.equal(opsPath.status, 404);
    assert.equal(opsPath.headers["x-robots-tag"], "noindex, nofollow", "even 404s are non-indexable");
  }

  // Host with port is normalised; X-Forwarded-Host is never trusted.
  const withPort = await request("GET", "/healthz", { host: "admin.quantrinity.in:443" });
  assert.equal(withPort.status, 200);

  const spoofed = await request("GET", "/healthz", {
    host: "gram.quantrinity.in",
    headers: { "x-forwarded-host": OPS_HOST },
  });
  assert.equal(spoofed.status, 404, "X-Forwarded-Host must not unlock the ops plane");
});

test("2. staff session minting requires the bootstrap secret and a cookie-scoped token", async () => {
  const noSecret = await request("POST", "/v1/ops/session", { body: { operatorId: "op_super" } });
  assert.equal(noSecret.status, 401);
  assert.equal(noSecret.body.error, "invalid_session_secret");

  const wrongSecret = await request("POST", "/v1/ops/session", {
    body: { operatorId: "op_super" },
    secret: "wrong",
  });
  assert.equal(wrongSecret.status, 401);

  const ok = await request("POST", "/v1/ops/session", {
    body: { operatorId: "op_super" },
    secret: SESSION_SECRET,
  });
  assert.equal(ok.status, 201);
  assert.match(ok.body.token, /^op_/);
  const cookie = String(ok.headers["set-cookie"]);
  assert.match(cookie, /^__Host-quant\.admin=op_/);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
  assert.match(cookie, /SameSite=Strict/);
  assert.match(cookie, /Path=\//);

  const me = await request("GET", "/v1/ops/me", { token: ok.body.token });
  assert.equal(me.status, 200);
  assert.equal(me.body.operator.role, "super_admin");
  assert.equal(me.body.capabilities.length, ACTIONS.length);
});

test("3. five-role RBAC is deny-by-default across every role x action", () => {
  const expected = {
    super_admin: new Set(ACTIONS),
    l2_trust_safety: new Set([
      "case.read",
      "case.assign",
      "case.enforce",
      "account.read",
      "account.inspect_pii",
      "account.suspend",
      "account.ban",
      "account.unban",
      "verification.approve",
      "verification.reject",
      "plugin.read",
      "api_key.revoke",
      "approval.read",
      "approval.approve",
      "audit.read",
      "metrics.read",
    ]),
    l1_moderator: new Set(["case.read", "case.assign", "account.read", "account.suspend", "plugin.read", "approval.read"]),
    verification_ops: new Set([
      "case.read",
      "account.read",
      "account.inspect_pii",
      "verification.approve",
      "verification.reject",
      "plugin.read",
      "approval.read",
      "approval.approve",
    ]),
    support_agent: new Set(["case.read", "case.assign", "account.read", "plugin.read"]),
  };

  assert.deepEqual([...ROLES].sort(), Object.keys(expected).sort());
  for (const role of ROLES) {
    for (const action of ACTIONS) {
      assert.equal(can(role, action), expected[role].has(action), `${role} x ${action}`);
    }
  }

  // Unknown role / unknown action are denied by construction.
  assert.equal(can("root", "case.read"), false);
  assert.equal(can("super_admin", "audit.purge"), false);
  assert.equal(can("super_admin", ""), false);

  // Sensitive set is explicit; the 0ms kill-switch is break-glass, not Four-Eyes.
  assert.deepEqual(
    [...SENSITIVE_ACTIONS].sort(),
    [
      "account.ban",
      "account.inspect_pii",
      "account.suspend",
      "api_key.revoke",
      "case.enforce",
      "verification.approve",
      "verification.reject",
    ].sort(),
  );
  assert.equal(isSensitive("operator.offboard"), false);
});

test("3b. RBAC enforced on the wire: support denied, l1 sensitive request queued", async () => {
  const supportToken = await mint("op_support");
  const denied = await request("POST", "/v1/ops/actions", {
    token: supportToken,
    body: { action: "account.ban", target: "user_1", payload: { reasonCode: "abuse" } },
  });
  assert.equal(denied.status, 403);
  assert.equal(denied.body.error, "forbidden");

  const supportAudit = await request("GET", "/v1/ops/audit", { token: supportToken });
  assert.equal(supportAudit.status, 403, "support_agent has no audit.read");

  const l1Token = await mint("op_l1");
  const queued = await request("POST", "/v1/ops/actions", {
    token: l1Token,
    body: { action: "account.suspend", target: "user_2", reason: "spam wave" },
  });
  assert.equal(queued.status, 202, "sensitive action by l1 must be queued, not executed");
  assert.equal(queued.body.status, "pending_approval");

  const unknown = await request("POST", "/v1/ops/actions", {
    token: l1Token,
    body: { action: "audit.purge", target: "all" },
  });
  assert.equal(unknown.status, 400);
  assert.equal(unknown.body.error, "unknown_action");
});

test("4. Four-Eyes: self-approval 403, unauthorized approver 403, distinct approver executes", async () => {
  const l2a = await mint("op_l2_a");
  const l2b = await mint("op_l2_b");
  const ver = await mint("op_ver");

  const requestRes = await request("POST", "/v1/ops/actions", {
    token: l2a,
    body: {
      action: "account.ban",
      target: "user_verified_42",
      payload: { reasonCode: "fraud", note: "contact a@b.com" },
      ticketRef: "QAD-01",
      reason: "confirmed fraud ring",
    },
  });
  assert.equal(requestRes.status, 202);
  assert.equal(requestRes.body.status, "pending_approval");
  const approvalId = requestRes.body.approvalId;
  assert.ok(approvalId);

  // The requester cannot approve their own action.
  const selfApproval = await request("POST", `/v1/ops/approvals/${approvalId}/approve`, { token: l2a });
  assert.equal(selfApproval.status, 403);
  assert.equal(selfApproval.body.error, "self_approval_forbidden");

  // An approver who cannot perform the action is refused.
  const wrongRole = await request("POST", `/v1/ops/approvals/${approvalId}/approve`, { token: ver });
  assert.equal(wrongRole.status, 403);
  assert.equal(wrongRole.body.error, "action_not_permitted");

  // A non-approver cannot even see pending actions.
  const supportToken = await mint("op_support");
  const hidden = await request("GET", "/v1/ops/approvals", { token: supportToken });
  assert.equal(hidden.status, 200);
  assert.deepEqual(hidden.body.approvals, []);

  // The requester does not see their own request as approvable.
  const requesterView = await request("GET", "/v1/ops/approvals", { token: l2a });
  assert.equal(requesterView.status, 200);
  assert.equal(requesterView.body.approvals.some((a) => a.id === approvalId), false);

  // A distinct, authorized second operator executes it.
  const listed = await request("GET", "/v1/ops/approvals", { token: l2b });
  assert.equal(listed.status, 200);
  assert.ok(listed.body.approvals.some((a) => a.id === approvalId), "l2_b must see the pending action");
  assert.ok(listed.body.approvals.every((a) => a.requestedBy !== "op_l2_b"));

  const executed = await request("POST", `/v1/ops/approvals/${approvalId}/approve`, { token: l2b });
  assert.equal(executed.status, 200);
  assert.equal(executed.body.status, "executed");
  assert.equal(executed.body.requestedBy, "op_l2_a");
  assert.equal(executed.body.executedBy, "op_l2_b");

  // Both identities are in the immutable audit row.
  const auditRows = state.gateway.audit.list(500);
  const executedRow = auditRows.find(
    (row) => row.action === "account.ban" && row.metadata.approvalId === approvalId && row.outcome === "executed",
  );
  assert.ok(executedRow, "executed action must have an audit row");
  assert.equal(executedRow.metadata.requestedBy, "op_l2_a");
  assert.equal(executedRow.metadata.approvedBy, "op_l2_b");
  assert.equal(executedRow.metadata.twoPerson, true);
  assert.equal(executedRow.actor_id, "op_l2_b");
  assert.equal(executedRow.ticket_ref, "QAD-01");
  assert.equal(executedRow.metadata.payload.note, "contact a***@b.com", "PII masked in audit metadata");

  const pendingRequestRow = auditRows.find(
    (row) => row.action === "approval.request" && row.metadata.approvalId === approvalId,
  );
  assert.ok(pendingRequestRow);
  assert.equal(pendingRequestRow.outcome, "pending_approval");
  assert.equal(pendingRequestRow.actor_id, "op_l2_a");

  // The approval cannot be executed twice.
  const again = await request("POST", `/v1/ops/approvals/${approvalId}/approve`, { token: l2b });
  assert.equal(again.status, 409);
});

test("5. 0ms offboard kill-switch invalidates every live token immediately", async () => {
  const tokenOne = await mint("op_offboard");
  const tokenTwo = await mint("op_offboard");

  assert.equal((await request("GET", "/v1/ops/me", { token: tokenOne })).status, 200);
  assert.equal((await request("GET", "/v1/ops/me", { token: tokenTwo })).status, 200);

  const superToken = await mint("op_super");
  const offboard = await request("POST", "/v1/ops/operators/op_offboard/offboard", { token: superToken });
  assert.equal(offboard.status, 200);
  assert.equal(offboard.body.status, "offboarded");
  assert.equal(offboard.body.tokenVersion, 2);
  assert.ok(offboard.body.purgedSessions >= 2);

  // Same tick, no waiting: both previously valid tokens are 401.
  const killedOne = await request("GET", "/v1/ops/me", { token: tokenOne });
  const killedTwo = await request("GET", "/v1/ops/me", { token: tokenTwo });
  assert.equal(killedOne.status, 401);
  assert.equal(killedTwo.status, 401);
  assert.equal(killedOne.body.error, "invalid_session");

  const remint = await request("POST", "/v1/ops/session", {
    body: { operatorId: "op_offboard" },
    secret: SESSION_SECRET,
  });
  // A session mint for an offboarded operator must fail closed.
  assert.equal(remint.status, 403);
  assert.equal(remint.body.error, "operator_inactive");

  const offboardRow = state.gateway.audit.list(500).find((row) => row.action === "operator.offboard");
  assert.ok(offboardRow, "offboard must be audited");
  assert.equal(offboardRow.target, "op_offboard");
  assert.equal(offboardRow.metadata.tokenVersion, 2);
});

test("6. per-product admin plugin registry never exposes raw secrets", async () => {
  const superToken = await mint("op_super");
  const supportToken = await mint("op_support");

  const manifest = {
    name: "quant-gram-admin",
    product: "gram",
    version: "1.2.0",
    capabilities: [
      { id: "gram.post.takedown", action: "case.enforce", coreAction: "case.enforce" },
      { id: "gram.moments.privacy", action: "case.assign" },
    ],
    connectors: [
      { id: "drive-oauth", vaultRef: "openbao://quant/apps/gram/connectors/drive", provider: "quantdrive" },
    ],
    aiTiers: { Crust: true, Mantle: true, Core: false, monthlySpendCapUsd: 250 },
  };

  const registered = await request("POST", "/v1/ops/plugins", {
    token: superToken,
    body: { plugin: manifest },
  });
  assert.equal(registered.status, 201, registered.text);
  assert.equal(registered.body.plugin.name, "quant-gram-admin");
  const connector = registered.body.plugin.manifest.connectors[0];
  assert.equal(connector.vaultRef, undefined, "raw vaultRef must never be returned");
  assert.match(connector.vaultRefMasked, /\*\*\*$/);
  assert.match(connector.vaultRefMasked, /^openbao:\/\/quant\/apps\/gram\/connectors\//);
  assert.deepEqual(registered.body.plugin.manifest.aiTiers, {
    Crust: true,
    Mantle: true,
    Core: false,
    monthlySpendCapUsd: 250,
  });

  // Raw credential material is rejected at the boundary.
  const withSecret = await request("POST", "/v1/ops/plugins", {
    token: superToken,
    body: {
      plugin: {
        ...manifest,
        name: "quant-ads-admin",
        product: "ads",
        connectors: [{ id: "partner", vaultRef: "openbao://x", clientSecret: "super-secret-value" }],
      },
    },
  });
  assert.equal(withSecret.status, 400);
  assert.equal(withSecret.body.error, "plugin_manifest_invalid");
  assert.ok(withSecret.body.details.some((d) => d.startsWith("secret_material_forbidden")));

  // Non-vault connector credentials fail closed.
  const noVault = await request("POST", "/v1/ops/plugins", {
    token: superToken,
    body: {
      plugin: {
        ...manifest,
        name: "quant-tube-admin",
        product: "tube",
        connectors: [{ id: "cdn" }],
      },
    },
  });
  assert.equal(noVault.status, 400);

  // Only super_admin can manage the registry; support_agent can read it.
  const supportRegister = await request("POST", "/v1/ops/plugins", {
    token: supportToken,
    body: { plugin: { ...manifest, name: "quant-max-admin", product: "max" } },
  });
  assert.equal(supportRegister.status, 403);

  const listed = await request("GET", "/v1/ops/plugins", { token: supportToken });
  assert.equal(listed.status, 200);
  assert.equal(listed.body.plugins.length, 1);
  assert.equal(listed.text.includes("openbao://quant/apps/gram/connectors/drive"), false);
});

test("7. audit log: WAL, immutable append-only rows, hash chain, survives restart", async () => {
  const journal = state.gateway.db.prepare("PRAGMA journal_mode").get();
  assert.equal(String(journal.journal_mode).toLowerCase(), "wal");

  const beforeCount = state.gateway.audit.count();
  assert.ok(beforeCount > 0);

  assert.throws(
    () => state.gateway.db.prepare("UPDATE audit_log SET outcome = 'tampered' WHERE seq = 1").run(),
    /append-only/i,
    "UPDATE must be rejected by the append-only trigger",
  );
  assert.throws(
    () => state.gateway.db.prepare("DELETE FROM audit_log WHERE seq = 1").run(),
    /append-only/i,
    "DELETE must be rejected by the append-only trigger",
  );

  const chain = state.gateway.audit.verify();
  assert.equal(chain.ok, true);
  assert.equal(chain.count, beforeCount);

  // Restart on the same file: audit rows, approvals and plugins persist.
  await state.gateway.close();
  state.gateway = createOpsGateway({ dbPath: state.dbPath, sessionSecret: SESSION_SECRET });
  const { port } = await state.gateway.listen(0, "127.0.0.1");
  state.port = port;

  assert.equal(state.gateway.audit.count(), beforeCount, "audit rows must persist across restart");
  const restartCount = state.gateway.audit.count();
  const replayed = state.gateway.audit.verify();
  assert.equal(replayed.ok, true);
  assert.equal(replayed.headHash, chain.headHash);
  assert.equal(state.gateway.listPlugins().length, 1, "plugin registry persists");
  assert.ok(
    state.gateway.listPendingApprovals().every((approval) => approval.status === "pending"),
    "pending approvals persist",
  );

  // A fresh session still cannot see a tampered audit row (chain is intact).
  const superToken = await mint("op_super");
  const verified = await request("GET", "/v1/ops/audit/verify", { token: superToken });
  assert.equal(verified.status, 200);
  assert.equal(verified.body.ok, true);
  assert.equal(verified.body.count, restartCount + 1, "only the new session.create row was appended");

  const listed = await request("GET", "/v1/ops/audit?limit=5", { token: superToken });
  assert.equal(listed.status, 200);
  assert.equal(listed.body.entries.length, 5);
  assert.ok(listed.body.entries.every((entry) => /^[a-f0-9]{64}$/.test(entry.hash)));
});

test("8. UI host isolation: 200 on ops host with hardened headers, 404 on consumer hosts", async () => {
  const uiAssets = [
    { path: "/", contentType: /^text\/html;\s*charset=utf-8$/ },
    { path: "/index.html", contentType: /^text\/html;\s*charset=utf-8$/ },
    { path: "/styles.css", contentType: /^text\/css;\s*charset=utf-8$/ },
    { path: "/app.mjs", contentType: /^text\/javascript;\s*charset=utf-8$/ },
    { path: "/favicon.svg", contentType: /^image\/svg\+xml;\s*charset=utf-8$/ },
  ];

  // Zero-emoji hygiene across every shipped web UI asset (Unicode Extended_Pictographic).
  const emojiRe = /\p{Extended_Pictographic}/u;

  for (const opsHost of ["admin.quantrinity.in", "ops.quantrinity.in"]) {
    for (const asset of uiAssets) {
      const res = await request("GET", asset.path, { host: opsHost });
      assert.equal(res.status, 200, `${opsHost}${asset.path} must return 200`);
      assert.match(String(res.headers["content-type"]), asset.contentType);
      assert.equal(res.headers["x-robots-tag"], "noindex, nofollow");
      assert.equal(res.headers["x-frame-options"], "DENY");
      assert.equal(res.headers["referrer-policy"], "no-referrer");
      assert.equal(res.headers["x-content-type-options"], "nosniff");
      assert.equal(res.headers["cache-control"], "no-store, max-age=0");
      assert.equal(res.headers["cross-origin-opener-policy"], "same-origin");
      assert.equal(res.headers["cross-origin-resource-policy"], "same-origin");
      assert.match(String(res.headers["content-security-policy"]), /frame-ancestors 'none'/);
      assert.match(String(res.headers["content-security-policy"]), /script-src 'self'/);
      assert.equal(emojiRe.test(res.text), false, `${asset.path} must contain zero emojis`);
    }
  }

  const indexHtml = await request("GET", "/", { host: OPS_HOST });
  for (const role of ROLES) {
    assert.ok(indexHtml.text.includes(role), `UI HTML must render role ${role}`);
  }
  assert.ok(indexHtml.text.includes("Four-Eyes Dual Approval Queue"));
  assert.ok(indexHtml.text.includes("0ms Offboard Kill-Switch"));
  assert.ok(indexHtml.text.includes("Per-Product Admin Plugin Modules"));
  assert.ok(indexHtml.text.includes("Immutable Hash-Chained Audit Log"));

  const headRes = await request("HEAD", "/index.html", { host: OPS_HOST });
  assert.equal(headRes.status, 200);
  assert.equal(headRes.text, "");

  for (const consumerHost of [
    "quantzing.quantrinity.in",
    "gram.quantrinity.in",
    "tube.quantrinity.in",
    "max.quantrinity.in",
    "ads.quantrinity.in",
    "attacker.example",
  ]) {
    for (const asset of uiAssets) {
      const blocked = await request("GET", asset.path, { host: consumerHost });
      assert.equal(blocked.status, 404, `${consumerHost}${asset.path} must return 404`);
      assert.deepEqual(blocked.body, { error: "not_found" });
      assert.equal(blocked.headers["x-robots-tag"], "noindex, nofollow");
      assert.equal(blocked.headers["x-frame-options"], "DENY");
    }

    const spoofed = await request("GET", "/", {
      host: consumerHost,
      headers: { "x-forwarded-host": OPS_HOST },
    });
    assert.equal(spoofed.status, 404, "X-Forwarded-Host must never serve the UI on a consumer host");
    assert.deepEqual(spoofed.body, { error: "not_found" });
  }
});
