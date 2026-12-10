/**
 * Immutable, append-only audit log with a SHA-256 hash chain.
 *
 * - SQLite triggers reject UPDATE and DELETE for every connection.
 * - Each row's hash covers the previous row's hash plus the canonical record,
 *   so out-of-band tampering is detectable even if triggers are bypassed.
 * - Credential fields are redacted and PII masked before the write.
 */

import { randomUUID } from "node:crypto";
import { canonicalJson, redact, sha256Hex } from "./util.mjs";
import { nowIso } from "./store.mjs";

const GENESIS_HASH = "0".repeat(64);

export function createAuditLog(db) {
  const lastHashStmt = db.prepare("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1");
  const insertStmt = db.prepare(`
    INSERT INTO audit_log
      (id, ts, actor_id, actor_role, action, target, outcome,
       ticket_ref, reason, session_id, ip, metadata, prev_hash, hash)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const listStmt = db.prepare("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?");
  const allStmt = db.prepare("SELECT * FROM audit_log ORDER BY seq ASC");
  const countStmt = db.prepare("SELECT COUNT(*) AS n FROM audit_log");

  function append(entry) {
    const prev = lastHashStmt.get();
    const prevHash = prev ? prev.hash : GENESIS_HASH;
    const metadata = canonicalJson(redact(entry.metadata && typeof entry.metadata === "object" ? entry.metadata : {}));
    const record = {
      id: randomUUID(),
      ts: nowIso(),
      actor_id: String(entry.actorId ?? "anonymous"),
      actor_role: String(entry.actorRole ?? "none"),
      action: String(entry.action ?? "unknown"),
      target: String(entry.target ?? ""),
      outcome: String(entry.outcome ?? "unknown"),
      ticket_ref: entry.ticketRef ?? null,
      reason: entry.reason ?? null,
      session_id: entry.sessionId ?? null,
      ip: entry.ip ?? null,
      metadata,
    };
    const hash = sha256Hex(`${prevHash}\n${canonicalJson(record)}`);
    insertStmt.run(
      record.id,
      record.ts,
      record.actor_id,
      record.actor_role,
      record.action,
      record.target,
      record.outcome,
      record.ticket_ref,
      record.reason,
      record.session_id,
      record.ip,
      record.metadata,
      prevHash,
      hash,
    );
    return { ...record, metadata: JSON.parse(record.metadata), prevHash, hash };
  }

  function toRow(row) {
    return { ...row, metadata: JSON.parse(row.metadata) };
  }

  function list(limit = 50) {
    const bounded = Math.max(1, Math.min(Number(limit) || 50, 500));
    return listStmt.all(bounded).map(toRow);
  }

  function count() {
    return countStmt.get().n;
  }

  function verify() {
    let prevHash = GENESIS_HASH;
    let countRows = 0;
    for (const row of allStmt.all()) {
      const record = {
        id: row.id,
        ts: row.ts,
        actor_id: row.actor_id,
        actor_role: row.actor_role,
        action: row.action,
        target: row.target,
        outcome: row.outcome,
        ticket_ref: row.ticket_ref,
        reason: row.reason,
        session_id: row.session_id,
        ip: row.ip,
        metadata: row.metadata,
      };
      const expected = sha256Hex(`${prevHash}\n${canonicalJson(record)}`);
      if (row.prev_hash !== prevHash || row.hash !== expected) {
        return { ok: false, count: countRows, brokenAt: row.seq, headHash: prevHash };
      }
      prevHash = row.hash;
      countRows += 1;
    }
    return { ok: true, count: countRows, headHash: prevHash, genesis: countRows === 0 };
  }

  return { append, list, count, verify };
}
