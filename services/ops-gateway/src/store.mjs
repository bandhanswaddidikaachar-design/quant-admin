/**
 * SQLite store (node:sqlite) for the ops gateway.
 *
 * WAL journal mode, durable synchronous writes, and append-only triggers on the
 * audit table. Persistence is real: operators, approvals, registered product
 * admin plugins and the audit chain all survive a process restart.
 */

import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname, isAbsolute } from "node:path";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS operators (
  id            TEXT PRIMARY KEY,
  role          TEXT NOT NULL,
  display_name  TEXT NOT NULL,
  token_version INTEGER NOT NULL DEFAULT 1,
  status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','offboarded')),
  created_at    TEXT NOT NULL,
  offboarded_at TEXT
);

CREATE TABLE IF NOT EXISTS admin_plugins (
  name          TEXT PRIMARY KEY,
  product       TEXT NOT NULL,
  version       TEXT NOT NULL,
  manifest      TEXT NOT NULL,
  registered_by TEXT NOT NULL,
  created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
  id               TEXT PRIMARY KEY,
  action           TEXT NOT NULL,
  target           TEXT NOT NULL,
  payload          TEXT NOT NULL DEFAULT '{}',
  requested_by     TEXT NOT NULL,
  requested_role   TEXT NOT NULL,
  status           TEXT NOT NULL CHECK (status IN ('pending','executed','rejected')),
  decided_by       TEXT,
  decided_role     TEXT,
  ticket_ref       TEXT,
  reason           TEXT,
  created_at       TEXT NOT NULL,
  decided_at       TEXT,
  request_audit_id TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  id          TEXT NOT NULL UNIQUE,
  ts          TEXT NOT NULL,
  actor_id    TEXT NOT NULL,
  actor_role  TEXT NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT NOT NULL,
  outcome     TEXT NOT NULL,
  ticket_ref  TEXT,
  reason      TEXT,
  session_id  TEXT,
  ip          TEXT,
  metadata    TEXT NOT NULL DEFAULT '{}',
  prev_hash   TEXT NOT NULL,
  hash        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_log_ts_idx ON audit_log (ts);
CREATE INDEX IF NOT EXISTS approvals_status_idx ON approvals (status, created_at);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only (update denied)');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only (delete denied)');
END;
`;

export function openStore(dbPath) {
  if (dbPath !== ":memory:" && isAbsolute(dbPath)) {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA synchronous = FULL;");
  db.exec("PRAGMA busy_timeout = 5000;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec(SCHEMA);
  return db;
}

export function nowIso() {
  return new Date().toISOString();
}
