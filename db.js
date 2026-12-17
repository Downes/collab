import Database from 'better-sqlite3'
import { initSettingsTable } from './admin_settings.js'

const DATA_DIR = process.env.DATA_DIR || '/data'

export const db = new Database(`${DATA_DIR}/collab.db`)

initSettingsTable(db)

db.exec(`
  CREATE TABLE IF NOT EXISTS documents (
    id              TEXT    PRIMARY KEY,
    title           TEXT    NOT NULL DEFAULT '',
    data            BLOB,
    created_at      INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at      INTEGER NOT NULL DEFAULT (unixepoch()),
    allow_anonymous INTEGER NOT NULL DEFAULT 0,
    expires_at      INTEGER
  );
  CREATE TABLE IF NOT EXISTS users (
    username      TEXT    PRIMARY KEY,
    did           TEXT,
    registered_at INTEGER NOT NULL DEFAULT (unixepoch())
  )
`)

// Migration: add columns that may not exist in older databases.
try { db.exec(`ALTER TABLE documents ADD COLUMN owner TEXT`) } catch {}

// SH03: additive columns for the invitation-based access contract (v1).
// Existing rows default to access_policy='legacy' — the old allow_anonymous /
// any-authenticated-user behavior in server.js/api.js is preserved for them
// unchanged. Only documents created through POST /api/v1/documents get
// access_policy='invitation-v1'.
try { db.exec(`ALTER TABLE documents ADD COLUMN format TEXT NOT NULL DEFAULT 'richtext'`) } catch {}
try { db.exec(`ALTER TABLE documents ADD COLUMN access_policy TEXT NOT NULL DEFAULT 'legacy'`) } catch {}
try { db.exec(`ALTER TABLE documents ADD COLUMN hosted_editing_enabled INTEGER NOT NULL DEFAULT 1`) } catch {}
// Idempotency key for POST /api/v1/documents replay detection (SH03 contract
// §5: same owner/id/operationId/params returns the same document; changed
// params conflict). NULL for legacy/pre-v1 rows.
try { db.exec(`ALTER TABLE documents ADD COLUMN create_operation_id TEXT`) } catch {}
// Multi-file LaTeX project seed (2026-12-16): hash of the canonicalized seed
// given at creation time, folded into the create_operation_id idempotency
// check above so a replay with a different seed conflicts like any other
// changed param. NULL when no seed was given (non-latex formats, or latex
// documents created without one).
try { db.exec(`ALTER TABLE documents ADD COLUMN create_seed_hash TEXT`) } catch {}

// SH03: link invitations. One authorization boundary for document access
// grants — subject_type/subject_id are typed so a future 'group' subject can
// be added without a second permission engine (see document-sharing-contract.md).
// secret_hash only — the plaintext secret is never stored (contract §5).
db.exec(`
  CREATE TABLE IF NOT EXISTS invitations (
    id           TEXT    PRIMARY KEY,
    document_id  TEXT    NOT NULL,
    role         TEXT    NOT NULL CHECK (role IN ('read','edit')),
    subject_type TEXT    NOT NULL DEFAULT 'link',
    subject_id   TEXT,
    secret_hash  TEXT    NOT NULL,
    operation_id TEXT    NOT NULL,
    owner        TEXT    NOT NULL,
    created_at   INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at   INTEGER,
    revoked_at   INTEGER
  );
  CREATE UNIQUE INDEX IF NOT EXISTS idx_invitations_owner_op
    ON invitations(document_id, owner, operation_id);
  CREATE INDEX IF NOT EXISTS idx_invitations_document ON invitations(document_id);
`)

// Migration: rebuild users table with did_key as primary key if still on old schema.
{
  const cols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name)
  if (!cols.includes('did_key')) {
    db.exec(`
      CREATE TABLE users_new (
        did_key       TEXT    PRIMARY KEY,
        did_web       TEXT,
        username      TEXT    NOT NULL,
        kvhost        TEXT    NOT NULL DEFAULT '',
        registered_at INTEGER NOT NULL DEFAULT (unixepoch())
      );
      INSERT OR IGNORE INTO users_new (did_key, did_web, username, kvhost, registered_at)
        SELECT did, did, username, '', registered_at FROM users WHERE did IS NOT NULL;
      DROP TABLE users;
      ALTER TABLE users_new RENAME TO users;
    `)
  }
}
