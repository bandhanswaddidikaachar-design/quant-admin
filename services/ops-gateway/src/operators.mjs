/**
 * Staff operator records, including the `tokenVersion` used by the 0ms
 * offboard kill-switch. A version bump is synchronous and immediately
 * invalidates every live session token for that operator.
 */

import { isRole } from "./rbac.mjs";
import { nowIso } from "./store.mjs";

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:@-]{1,127}$/;

export function createOperatorsRepo(db) {
  const insertStmt = db.prepare(`
    INSERT INTO operators (id, role, display_name, token_version, status, created_at)
    VALUES (?, ?, ?, 1, 'active', ?)
  `);
  const getStmt = db.prepare("SELECT * FROM operators WHERE id = ?");
  const listStmt = db.prepare("SELECT * FROM operators ORDER BY created_at ASC");
  const bumpStmt = db.prepare(`
    UPDATE operators
       SET token_version = token_version + 1,
           status = 'offboarded',
           offboarded_at = ?
     WHERE id = ? AND status = 'active'
  `);

  function create({ id, role, displayName }) {
    if (typeof id !== "string" || !ID_PATTERN.test(id)) {
      throw Object.assign(new Error("invalid_operator_id"), { status: 400 });
    }
    if (!isRole(role)) {
      throw Object.assign(new Error("invalid_role"), { status: 400 });
    }
    if (typeof displayName !== "string" || displayName.trim().length === 0 || displayName.length > 128) {
      throw Object.assign(new Error("invalid_display_name"), { status: 400 });
    }
    try {
      insertStmt.run(id, role, displayName.trim(), nowIso());
    } catch (error) {
      if (String(error.message).includes("UNIQUE")) {
        throw Object.assign(new Error("operator_exists"), { status: 409 });
      }
      throw error;
    }
    return get(id);
  }

  function get(id) {
    return getStmt.get(id) ?? null;
  }

  function list() {
    return listStmt.all();
  }

  /** 0ms kill-switch: increments tokenVersion and marks the operator offboarded. */
  function offboard(id) {
    const operator = get(id);
    if (!operator) throw Object.assign(new Error("operator_not_found"), { status: 404 });
    if (operator.status !== "active") {
      return { operator, changed: false };
    }
    bumpStmt.run(nowIso(), id);
    return { operator: get(id), changed: true };
  }

  return { create, get, list, offboard };
}
