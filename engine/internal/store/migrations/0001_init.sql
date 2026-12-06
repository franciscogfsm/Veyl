-- Veyl schema v1. Portable SQL: INTEGER timestamps (unix ms), TEXT ids, JSON in TEXT.
-- PostgreSQL port: INTEGER -> bigint, TEXT JSON -> jsonb, `?` -> `$n`; nothing else changes.

CREATE TABLE tenants (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE users (
  id            TEXT PRIMARY KEY,
  email         TEXT NOT NULL UNIQUE, -- stored lower-cased
  password_hash TEXT NOT NULL,        -- argon2id PHC string
  created_at    INTEGER NOT NULL
);

CREATE TABLE memberships (
  user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  role      TEXT NOT NULL DEFAULT 'owner',
  PRIMARY KEY (user_id, tenant_id)
);
CREATE INDEX memberships_tenant_idx ON memberships(tenant_id);

-- Only the SHA-256 of a session token is stored; a database leak yields no usable sessions.
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_user_idx ON sessions(user_id);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);

-- tenant_id has no FK: the self-hosted admin tenant exists without a tenants row.
CREATE TABLE connections (
  id            TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL,
  provider      TEXT NOT NULL,
  access        TEXT NOT NULL,
  method        TEXT NOT NULL,
  team_id       TEXT NOT NULL DEFAULT '',
  secret_sealed TEXT NOT NULL, -- AES-256-GCM, AAD = id
  label         TEXT NOT NULL DEFAULT '',
  created_at    INTEGER NOT NULL
);
CREATE INDEX connections_tenant_idx ON connections(tenant_id, created_at);

CREATE TABLE projects (
  id                  TEXT PRIMARY KEY,
  tenant_id           TEXT NOT NULL,
  read_connection_id  TEXT NOT NULL,
  write_connection_id TEXT NOT NULL DEFAULT '',
  provider_project_id TEXT NOT NULL,
  name                TEXT NOT NULL DEFAULT '',
  plan                TEXT NOT NULL,
  mode                TEXT NOT NULL,
  sensors_installed   INTEGER NOT NULL DEFAULT 0,
  allowlist           TEXT NOT NULL DEFAULT '[]',
  created_at          INTEGER NOT NULL
);
CREATE INDEX projects_tenant_idx ON projects(tenant_id, created_at);

CREATE TABLE incidents (
  id            TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL,
  project_id    TEXT NOT NULL,
  status        TEXT NOT NULL,
  last_seen     INTEGER NOT NULL,
  pseudonymized INTEGER NOT NULL DEFAULT 0,
  doc           TEXT NOT NULL
);
CREATE INDEX incidents_tenant_idx ON incidents(tenant_id, project_id, last_seen);
CREATE INDEX incidents_retention_idx ON incidents(last_seen, status, pseudonymized);

CREATE TABLE mitigations (
  id         TEXT PRIMARY KEY,
  tenant_id  TEXT NOT NULL,
  project_id TEXT NOT NULL,
  status     TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  doc        TEXT NOT NULL
);
CREATE INDEX mitigations_status_idx ON mitigations(status, expires_at);
CREATE INDEX mitigations_tenant_idx ON mitigations(tenant_id);

CREATE TABLE audit_log (
  seq        INTEGER PRIMARY KEY,
  at         INTEGER NOT NULL,
  tenant_id  TEXT NOT NULL,
  project_id TEXT NOT NULL DEFAULT '',
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  detail     TEXT NOT NULL DEFAULT '{}',
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL
);
CREATE INDEX audit_tenant_idx ON audit_log(tenant_id, seq);
-- Append-only: rows are never modified. Deletion is allowed only for tenant erasure;
-- the hash chain makes any other deletion detectable.
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

-- Server-only settings (pseudonymization key).
CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
