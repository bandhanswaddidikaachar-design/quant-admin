/**
 * Four-Eyes dual-approval persistence.
 *
 * Requests are created `pending`; only a distinct, authorized second operator
 * can transition them to `executed` (or `rejected`). Payloads are stored
 * redacted (no credential material ever reaches disk).
 */

import { randomUUID } from "node:crypto";
import { canonicalJson, redact } from "./util.mjs";
import { nowIso } from "./store.mjs";

export function createApprovalsRepo(db) {
  const insertStmt = db.prepare(`
    INSERT INTO approvals
      (id, action, target, payload, requested_by, requested_role, status,
       ticket_ref, reason, created_at, request_audit_id)
    VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)
  `);
  const getStmt = db.prepare("SELECT * FROM approvals WHERE id = ?");
  const pendingStmt = db.prepare("SELECT * FROM approvals WHERE status = 'pending' ORDER BY created_at ASC");
  const decideStmt = db.prepare(`
    UPDATE approvals
       SET status = ?, decided_by = ?, decided_role = ?, decided_at = ?
     WHERE id = ? AND status = 'pending'
  `);

  function toRow(row) {
    if (!row) return null;
    return { ...row, payload: JSON.parse(row.payload) };
  }

  function create({ action, target, payload, requestedBy, requestedRole, ticketRef, reason, requestAuditId }) {
    const id = randomUUID();
    insertStmt.run(
      id,
      action,
      target,
      canonicalJson(redact(payload && typeof payload === "object" ? payload : {})),
      requestedBy,
      requestedRole,
      ticketRef ?? null,
      reason ?? null,
      nowIso(),
      requestAuditId ?? null,
    );
    return toRow(getStmt.get(id));
  }

  function get(id) {
    return toRow(getStmt.get(id));
  }

  function listPending() {
    return pendingStmt.all().map(toRow);
  }

  function decide(id, { status, decidedBy, decidedRole }) {
    const result = decideStmt.run(status, decidedBy, decidedRole, nowIso(), id);
    if (result.changes !== 1) {
      throw Object.assign(new Error("approval_not_pending"), { status: 409 });
    }
    return get(id);
  }

  return { create, get, listPending, decide };
}
