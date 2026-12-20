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

CREATE TABLE IF NOT EXISTS ai_tiers (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  summary         TEXT NOT NULL,
  capability      TEXT NOT NULL,
  model_binding   TEXT NOT NULL,
  provider_id     TEXT NOT NULL DEFAULT '',
  fallback_models TEXT NOT NULL DEFAULT '[]',
  enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  premium         INTEGER NOT NULL DEFAULT 0 CHECK (premium IN (0,1)),
  sort            INTEGER NOT NULL DEFAULT 0,
  updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_providers (
  id                  TEXT PRIMARY KEY,
  kind                TEXT NOT NULL,
  status              TEXT NOT NULL DEFAULT 'active',
  base_url            TEXT NOT NULL DEFAULT '',
  api_key             TEXT NOT NULL DEFAULT '',
  enabled             INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
  health              TEXT NOT NULL DEFAULT 'not configured',
  updated_at          TEXT NOT NULL,
  name                TEXT NOT NULL DEFAULT '',
  models              TEXT NOT NULL DEFAULT '[]',
  upstream_provider   TEXT NOT NULL DEFAULT '',
  upstream_base_url   TEXT NOT NULL DEFAULT '',
  upstream_chat_path  TEXT NOT NULL DEFAULT '',
  api_key_last4       TEXT NOT NULL DEFAULT ''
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

const AI_PROVIDER_MIGRATIONS = [
  ["name", "TEXT NOT NULL DEFAULT ''"],
  ["models", "TEXT NOT NULL DEFAULT '[]'"],
  ["upstream_provider", "TEXT NOT NULL DEFAULT ''"],
  ["upstream_base_url", "TEXT NOT NULL DEFAULT ''"],
  ["upstream_chat_path", "TEXT NOT NULL DEFAULT ''"],
  ["api_key_last4", "TEXT NOT NULL DEFAULT ''"],
];

const AI_TIER_MIGRATIONS = [
  ["provider_id", "TEXT NOT NULL DEFAULT ''"],
  ["fallback_models", "TEXT NOT NULL DEFAULT '[]'"],
];

function migrateAiProviders(db) {
  const columns = new Set(db.prepare("PRAGMA table_info(ai_providers)").all().map((row) => row.name));
  for (const [name, definition] of AI_PROVIDER_MIGRATIONS) {
    if (!columns.has(name)) {
      db.exec(`ALTER TABLE ai_providers ADD COLUMN ${name} ${definition}`);
    }
  }
}

function migrateAiTiers(db) {
  const columns = new Set(db.prepare("PRAGMA table_info(ai_tiers)").all().map((row) => row.name));
  for (const [name, definition] of AI_TIER_MIGRATIONS) {
    if (!columns.has(name)) {
      db.exec(`ALTER TABLE ai_tiers ADD COLUMN ${name} ${definition}`);
    }
  }
}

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
  migrateAiProviders(db);
  migrateAiTiers(db);
  return db;
}

export function nowIso() {
  return new Date().toISOString();
}
