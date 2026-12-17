// SH03: invitation-based document access — the single authorization
// boundary for contract-v1 documents (see document-sharing-contract.md).
// Link invitations (subject.type='link') are the only supported subject
// today; future group grants (subject.type='group') reuse this same
// boundary rather than a parallel permission engine. Never trust a
// client-supplied role — every role/right returned here comes from a DB
// row this module itself looked up and validated.
import { randomBytes, createHash } from 'crypto'
import * as Y from 'yjs'
import { db } from './db.js'
import { validateLatexProject, LatexProjectError } from './assets/latex-project/latex-project-contract.js'
import { createLatexProjectDocument } from './assets/latex-project/latex-project-yjs.js'

export const CONTRACT_VERSION = 1
const WS_TOKEN_PREFIX = 'clist-invite-v1:'

function now() {
  return Math.floor(Date.now() / 1000)
}

// ---- base64url helpers ----

function b64urlToBuffer(s) {
  const b64 = String(s).replace(/-/g, '+').replace(/_/g, '/')
  return Buffer.from(b64, 'base64')
}

function b64urlFromBuffer(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function generateInvitationId() {
  return b64urlFromBuffer(randomBytes(16))
}

// Server-side equivalent of the client's hashing step (contract §5): the
// client generates 32 random bytes, base64url-encodes them as `secret`,
// and sends SHA-256(raw bytes) — also base64url-encoded — as secretHash.
// This computes that same hash given the secret string, so creation
// (hash only) and resolution (secret presented) use one code path.
export function hashSecret(secretB64url) {
  const raw = b64urlToBuffer(secretB64url)
  return b64urlFromBuffer(createHash('sha256').update(raw).digest())
}

// ---- credential envelope parsing — discriminated before any identity
// verification call, per contract §4: "no invitation may reach the opaque
// kvstore fallback." ----

function parseInvitationEnvelopeJson(jsonText) {
  let obj
  try { obj = JSON.parse(jsonText) } catch { return { kind: 'malformed', reason: 'bad_envelope_json' } }
  if (!obj || obj.version !== 1 || typeof obj.invitationId !== 'string' || typeof obj.secret !== 'string') {
    return { kind: 'malformed', reason: 'bad_envelope_shape' }
  }
  if (obj.invitationId.length > 200 || obj.secret.length > 200) {
    return { kind: 'malformed', reason: 'oversized_envelope' }
  }
  return { kind: 'invitation', invitationId: obj.invitationId, secret: obj.secret }
}

// HTTP: `Authorization: CListInvitation <base64url JSON {version,invitationId,secret}>`
// Returns { kind: 'invitation', ... } | { kind: 'account', token } | { kind: 'none' } | { kind: 'malformed', reason }
export function parseHttpAuthorization(header) {
  if (!header) return { kind: 'none' }
  const trimmed = String(header).trim()
  const invite = /^CListInvitation\s+(\S+)$/.exec(trimmed)
  if (invite) {
    let jsonText
    try { jsonText = b64urlToBuffer(invite[1]).toString('utf8') } catch { return { kind: 'malformed', reason: 'bad_envelope_base64' } }
    return parseInvitationEnvelopeJson(jsonText)
  }
  const bearer = /^Bearer\s+(\S+)$/.exec(trimmed)
  if (bearer) return { kind: 'account', token: bearer[1] }
  return { kind: 'malformed', reason: 'unrecognized_scheme' }
}

// WS: token string prefixed `clist-invite-v1:` followed by literal JSON of
// the same fields (not base64 — distinct from the HTTP envelope shape).
export function parseWsToken(token) {
  if (!token || token === 'anonymous') return { kind: 'none' }
  if (token.startsWith(WS_TOKEN_PREFIX)) {
    return parseInvitationEnvelopeJson(token.slice(WS_TOKEN_PREFIX.length))
  }
  return { kind: 'account', token }
}

export function buildWsInvitationToken({ invitationId, secret }) {
  return WS_TOKEN_PREFIX + JSON.stringify({ version: 1, invitationId, secret })
}

export function buildHttpInvitationHeader({ invitationId, secret }) {
  const json = JSON.stringify({ version: 1, invitationId, secret })
  return 'CListInvitation ' + b64urlFromBuffer(Buffer.from(json, 'utf8'))
}

// ---- document helpers ----

export function getDocumentRow(id) {
  return db.prepare('SELECT * FROM documents WHERE id = ?').get(id)
}

export function isDocumentExpired(doc) {
  return !!doc?.expires_at && doc.expires_at <= now()
}

export function toDocMeta(row) {
  return {
    id: row.id,
    format: row.format,
    title: row.title,
    accessPolicy: row.access_policy,
    hostedEditingEnabled: !!row.hosted_editing_enabled,
    expiresAt: row.expires_at || null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  }
}

const SUPPORTED_FORMATS = ['richtext', 'slides', 'latex']

// POST /api/v1/documents — owner-authenticated. Never created as a side
// effect of a GET or of a holder (invitation) connection.
// `seed` (multi-file LaTeX projects only, SH03 follow-on): a
// CListLatexProjectSnapshot — {schemaVersion, mainFileId, files:[{id, path,
// source, removed?}]}. Validated and hashed before any write; the hash is
// folded into the operationId idempotency check below so a replay with a
// changed seed conflicts like any other changed param. The seed is encoded
// straight into the same INSERT that creates the row (`data` column), so
// creation is atomic with no separate transaction needed — a single
// better-sqlite3 .run() is already one atomic SQLite statement.
export function createDocumentV1({ id, owner, format, title, hostedEditingEnabled, expiresAt, operationId, seed }) {
  if (!id || typeof id !== 'string') return { ok: false, status: 400, error: 'id is required' }
  if (!operationId || typeof operationId !== 'string') return { ok: false, status: 400, error: 'operationId is required' }
  const fmt = format || 'richtext'
  if (!SUPPORTED_FORMATS.includes(fmt)) return { ok: false, status: 400, error: `unsupported format '${fmt}'` }
  const hostedEnabled = hostedEditingEnabled === undefined ? 1 : (hostedEditingEnabled ? 1 : 0)
  const titleVal = title ? String(title).slice(0, 500) : ''
  const expiresVal = expiresAt || null

  if (seed !== undefined && fmt !== 'latex') {
    return { ok: false, status: 400, error: 'seed is only supported for format \'latex\'' }
  }
  let validatedSeed = null
  let seedHash = null
  let seedData = null
  if (seed !== undefined) {
    try {
      validatedSeed = validateLatexProject(seed)
    } catch (e) {
      if (e instanceof LatexProjectError) return { ok: false, status: 400, error: { code: e.code, message: e.message } }
      throw e
    }
    const canonical = {
      schemaVersion: validatedSeed.schemaVersion,
      mainFileId: validatedSeed.mainFileId,
      files: [...validatedSeed.files].sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    }
    seedHash = createHash('sha256').update(JSON.stringify(canonical)).digest('hex')
  }

  const existing = db.prepare('SELECT * FROM documents WHERE id = ?').get(id)
  if (existing) {
    if (existing.access_policy !== 'invitation-v1') {
      return { ok: false, status: 409, error: 'id already in use by a legacy document' }
    }
    const sameOperation = existing.create_operation_id === operationId && existing.owner === owner
    if (!sameOperation) return { ok: false, status: 409, error: 'document id already exists' }
    const sameParams = existing.format === fmt &&
      !!existing.hosted_editing_enabled === !!hostedEnabled &&
      (existing.expires_at || null) === expiresVal &&
      (existing.title || '') === titleVal &&
      (existing.create_seed_hash || null) === seedHash
    if (!sameParams) return { ok: false, status: 409, error: 'operationId already used with different parameters' }
    return { ok: true, status: 200, document: toDocMeta(existing) }
  }

  if (validatedSeed) {
    const ydoc = createLatexProjectDocument(Y, validatedSeed)
    seedData = Buffer.from(Y.encodeStateAsUpdate(ydoc))
    ydoc.destroy()
  }

  db.prepare(`
    INSERT INTO documents (id, title, owner, format, access_policy, hosted_editing_enabled, expires_at, create_operation_id, create_seed_hash, data)
    VALUES (?, ?, ?, ?, 'invitation-v1', ?, ?, ?, ?, ?)
  `).run(id, titleVal, owner, fmt, hostedEnabled, expiresVal, operationId, seedHash, seedData)
  return { ok: true, status: 201, document: toDocMeta(db.prepare('SELECT * FROM documents WHERE id = ?').get(id)) }
}

export function getDocumentForOwner({ id, owner }) {
  const doc = db.prepare('SELECT * FROM documents WHERE id = ?').get(id)
  if (!doc) return { ok: false, status: 404, error: 'document not found' }
  if (doc.access_policy !== 'invitation-v1') return { ok: false, status: 409, error: 'not an invitation-v1 document' }
  if (doc.owner !== owner) return { ok: false, status: 403, error: 'forbidden' }
  return { ok: true, status: 200, document: toDocMeta(doc) }
}

// GET /api/v1/documents/<id> via a resolved invitation credential (read-only
// metadata; no hidden edit credential, per contract §5/§7).
export function getDocumentForInvitation({ id, invitationId, secret }) {
  const resolved = resolveInvitation({ invitationId, secret })
  if (!resolved.ok) return resolved
  if (resolved.document.id !== id) return { ok: false, status: 403, error: 'invitation is not valid for this document' }
  return { ok: true, status: 200, document: resolved.document }
}

// PATCH /api/v1/documents/<id> — owner only; title/hostedEditingEnabled/
// expiresAt are ordinary metadata edits. format/accessPolicy are not
// (format changes require content migration; accessPolicy changes would be
// a legacy<->v1 cutover) — neither is accepted here.
export function patchDocumentV1({ id, owner, updates }) {
  const doc = db.prepare('SELECT * FROM documents WHERE id = ?').get(id)
  if (!doc) return { ok: false, status: 404, error: 'document not found' }
  if (doc.access_policy !== 'invitation-v1') return { ok: false, status: 409, error: 'not an invitation-v1 document' }
  if (doc.owner !== owner) return { ok: false, status: 403, error: 'forbidden' }
  const set = []
  const params = []
  if (updates.title !== undefined) { set.push('title = ?'); params.push(String(updates.title).slice(0, 500)) }
  if (updates.hostedEditingEnabled !== undefined) { set.push('hosted_editing_enabled = ?'); params.push(updates.hostedEditingEnabled ? 1 : 0) }
  if (updates.expiresAt !== undefined) { set.push('expires_at = ?'); params.push(updates.expiresAt || null) }
  if (!set.length) return { ok: false, status: 400, error: 'no updatable fields provided' }
  set.push('updated_at = unixepoch()')
  params.push(id)
  db.prepare(`UPDATE documents SET ${set.join(', ')} WHERE id = ?`).run(...params)
  return { ok: true, status: 200, document: toDocMeta(db.prepare('SELECT * FROM documents WHERE id = ?').get(id)) }
}

// DELETE /api/v1/documents/<id> — owner only. Deletes the document and all
// of its invitations (nothing should be left pointing at a deleted
// document). Content/format (richtext/slides/latex/future formats) makes
// no difference here — ownership is the only gate, same check as PATCH.
// The caller (api.js) is responsible for force-closing any live WS
// connections to the document BEFORE calling this, so a session that's
// still open doesn't re-persist the Yjs doc into a fresh row afterward
// (see onStoreDocument in server.js).
export function deleteDocumentV1({ id, owner }) {
  const doc = db.prepare('SELECT * FROM documents WHERE id = ?').get(id)
  if (!doc) return { ok: false, status: 404, error: 'document not found' }
  if (doc.access_policy !== 'invitation-v1') return { ok: false, status: 409, error: 'not an invitation-v1 document' }
  if (doc.owner !== owner) return { ok: false, status: 403, error: 'forbidden' }
  db.prepare('DELETE FROM invitations WHERE document_id = ?').run(id)
  db.prepare('DELETE FROM documents WHERE id = ?').run(id)
  return { ok: true, status: 200, id }
}

// ---- invitations ----

function toInviteMeta(row) {
  return {
    id: row.id,
    documentId: row.document_id,
    role: row.role,
    subject: { type: row.subject_type },
    createdAt: row.created_at,
    expiresAt: row.expires_at || null,
    revokedAt: row.revoked_at || null,
    operationId: row.operation_id,
  }
}

const SUPPORTED_ROLES = ['read', 'edit']
const SUPPORTED_SUBJECT_TYPES = ['link']

// POST /api/v1/documents/<id>/invitations — owner only. secretHash is the
// client-computed hash; the server never sees or stores the plaintext
// secret. Idempotent replay on (documentId, owner, operationId): identical
// parameters return the existing invitation, changed parameters conflict.
export function createInvitation({ documentId, owner, role, subjectType, secretHash, operationId, expiresAt }) {
  const subject = subjectType || 'link'
  if (!SUPPORTED_SUBJECT_TYPES.includes(subject)) {
    return { ok: false, status: 400, error: `unsupported subject type '${subject}'`, groupGrants: false }
  }
  if (!SUPPORTED_ROLES.includes(role)) return { ok: false, status: 400, error: `unsupported role '${role}'` }
  if (!secretHash || typeof secretHash !== 'string' || secretHash.length < 16 || secretHash.length > 200) {
    return { ok: false, status: 400, error: 'secretHash is required (base64url-encoded SHA-256 hash)' }
  }
  if (!operationId || typeof operationId !== 'string' || operationId.length > 200) {
    return { ok: false, status: 400, error: 'operationId is required' }
  }
  const doc = db.prepare('SELECT * FROM documents WHERE id = ?').get(documentId)
  if (!doc) return { ok: false, status: 404, error: 'document not found' }
  if (doc.access_policy !== 'invitation-v1') return { ok: false, status: 409, error: 'invitations require an invitation-v1 document' }
  if (doc.owner !== owner) return { ok: false, status: 403, error: 'forbidden' }

  const existing = db.prepare(
    'SELECT * FROM invitations WHERE document_id = ? AND owner = ? AND operation_id = ?'
  ).get(documentId, owner, operationId)
  if (existing) {
    const sameParams = existing.role === role && existing.secret_hash === secretHash &&
      (existing.expires_at || null) === (expiresAt || null)
    if (!sameParams) return { ok: false, status: 409, error: 'operationId already used with different parameters' }
    return { ok: true, status: 200, invitation: toInviteMeta(existing) }
  }

  const id = generateInvitationId()
  db.prepare(`
    INSERT INTO invitations (id, document_id, role, subject_type, secret_hash, operation_id, owner, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, documentId, role, subject, secretHash, operationId, owner, expiresAt || null)
  return { ok: true, status: 201, invitation: toInviteMeta(db.prepare('SELECT * FROM invitations WHERE id = ?').get(id)) }
}

// GET /api/v1/documents/<id>/invitations — owner only, nonsecret. Supports
// an optional operationId filter so the owner can recover a lost creation
// response without creating another invitation (contract §5).
export function listInvitations({ documentId, owner, operationId }) {
  const doc = db.prepare('SELECT owner, access_policy FROM documents WHERE id = ?').get(documentId)
  if (!doc) return { ok: false, status: 404, error: 'document not found' }
  if (doc.owner !== owner) return { ok: false, status: 403, error: 'forbidden' }
  const rows = operationId
    ? db.prepare('SELECT * FROM invitations WHERE document_id = ? AND operation_id = ?').all(documentId, operationId)
    : db.prepare('SELECT * FROM invitations WHERE document_id = ? ORDER BY created_at DESC').all(documentId)
  return { ok: true, status: 200, invitations: rows.map(toInviteMeta) }
}

export function getInvitationForOwner({ invitationId, owner }) {
  const row = db.prepare('SELECT * FROM invitations WHERE id = ?').get(invitationId)
  if (!row) return { ok: false, status: 404, error: 'invitation not found' }
  if (row.owner !== owner) return { ok: false, status: 403, error: 'forbidden' }
  return { ok: true, status: 200, invitation: toInviteMeta(row) }
}

// DELETE /api/v1/invitations/<id> — revokes the grant only, never the
// document. Already-connected holders are disconnected by the WS
// beforeHandleMessage revalidation in server.js on their next message.
export function revokeInvitation({ invitationId, owner }) {
  const row = db.prepare('SELECT * FROM invitations WHERE id = ?').get(invitationId)
  if (!row) return { ok: false, status: 404, error: 'invitation not found' }
  if (row.owner !== owner) return { ok: false, status: 403, error: 'forbidden' }
  if (!row.revoked_at) {
    db.prepare('UPDATE invitations SET revoked_at = unixepoch() WHERE id = ?').run(invitationId)
  }
  return { ok: true, status: 200, invitation: toInviteMeta(db.prepare('SELECT * FROM invitations WHERE id = ?').get(invitationId)) }
}

// Full resolution (secret presented) — used by GET /api/v1/invitations/<id>/resolve,
// the WS onAuthenticate invitation path, and the /share hosted shell.
export function resolveInvitation({ invitationId, secret }) {
  const row = db.prepare('SELECT * FROM invitations WHERE id = ?').get(invitationId)
  if (!row) return { ok: false, status: 404, reason: 'not_found', error: 'invitation not found' }
  if (row.revoked_at) return { ok: false, status: 410, reason: 'revoked', error: 'invitation has been revoked' }
  if (row.expires_at && row.expires_at <= now()) return { ok: false, status: 410, reason: 'expired', error: 'invitation has expired' }
  let computedHash
  try { computedHash = hashSecret(secret) } catch { return { ok: false, status: 403, reason: 'invalid_secret', error: 'invalid secret' } }
  if (computedHash !== row.secret_hash) return { ok: false, status: 403, reason: 'invalid_secret', error: 'invalid secret' }
  const doc = db.prepare('SELECT * FROM documents WHERE id = ?').get(row.document_id)
  if (!doc) return { ok: false, status: 404, reason: 'document_not_found', error: 'document not found' }
  if (doc.access_policy !== 'invitation-v1') return { ok: false, status: 409, reason: 'not_v1', error: 'document is not invitation-v1' }
  if (isDocumentExpired(doc)) return { ok: false, status: 410, reason: 'document_expired', error: 'document has expired' }
  return { ok: true, invitation: toInviteMeta(row), document: toDocMeta(doc), role: row.role }
}

// Cheap re-check without the secret — used per-message (beforeHandleMessage)
// to disconnect already-connected holders on revoke/expire (contract §5).
export function revalidateInvitation(invitationId) {
  const row = db.prepare('SELECT revoked_at, expires_at, document_id FROM invitations WHERE id = ?').get(invitationId)
  if (!row) return { ok: false, reason: 'not_found' }
  if (row.revoked_at) return { ok: false, reason: 'revoked' }
  if (row.expires_at && row.expires_at <= now()) return { ok: false, reason: 'expired' }
  const doc = db.prepare('SELECT access_policy, expires_at FROM documents WHERE id = ?').get(row.document_id)
  if (!doc) return { ok: false, reason: 'document_not_found' }
  if (doc.access_policy !== 'invitation-v1') return { ok: false, reason: 'not_v1' }
  if (doc.expires_at && doc.expires_at <= now()) return { ok: false, reason: 'document_expired' }
  return { ok: true }
}

// Read mode can only reduce granted authority (contract §4): a read
// invitation requesting edit is refused outright; an edit invitation
// requesting read is downgraded; neither ever escalates.
export function applyModeReduction(role, requestedMode) {
  if (role === 'read') {
    if (requestedMode === 'edit') return { ok: false, reason: 'escalation_denied' }
    return { ok: true, editable: false }
  }
  if (requestedMode === 'read') return { ok: true, editable: false }
  return { ok: true, editable: true }
}

export function capabilities() {
  return {
    contractVersion: CONTRACT_VERSION,
    formats: SUPPORTED_FORMATS,
    invitation: { supported: true, roles: SUPPORTED_ROLES },
    groupGrants: false,
    hostedEditingPolicy: true,
    revocationExpiry: true,
    // Phase L: Slides/LaTeX now also have a real hosted /share editor (a
    // concurrency-safe Yjs binding — common-prefix/suffix diff for LaTeX,
    // direct Y.Map/Y.XmlFragment mutation for Slides), gated per-document by
    // hostedEditingEnabled exactly like richtext already was.
    hostedReaders: ['richtext', 'slides', 'latex'],
    hostedEditors: ['richtext', 'slides', 'latex'],
    // Multi-file LaTeX projects (2026-12-16): the seed schema version(s)
    // POST /api/v1/documents accepts for format 'latex', and that the
    // hosted /share editor/reader can render (see latex-project-contract.js's
    // LATEX_PROJECT_VERSION, latexEditorModuleScript/latexReaderModuleScript
    // in api.js). A document created without a seed is unaffected — this
    // only advertises the opt-in multi-file capability, not a requirement.
    latexProjectVersions: [1],
  }
}
