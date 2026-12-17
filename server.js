import { Server } from '@hocuspocus/server'
import * as Y from 'yjs'
import { db } from './db.js'
import { verifyIdentity, resolveUserDid, kvHostShort } from './auth.js'
import { parseWsToken, resolveInvitation, revalidateInvitation, applyModeReduction, isDocumentExpired } from './grants.js'
import { handleRequest, setHocuspocusServer } from './api.js'
import { getSetting } from './admin_settings.js'

const PORT = parseInt(process.env.PORT || '3003')

// SH03: beforeHandleMessage only re-checks revocation/expiry on a connection's
// OWN incoming messages. A passive invitation-based reader who never sends
// anything (no edits — forbidden anyway for role=read; no awareness/presence
// updates) has nothing to trigger that check, and Hocuspocus's own broadcast
// path (Document.handleUpdate/handleAwarenessUpdate) sends to every connected
// socket unconditionally, with no revocation check of its own. So without this
// timer, such a reader could keep receiving other users' updates indefinitely
// after its invitation is revoked or expires. This timer proactively re-checks
// and force-closes invitation-based connections on a short interval,
// independent of whether they ever send a message themselves.
const INVITATION_REVALIDATION_INTERVAL_MS = 5000
const invitationRevalidationTimers = new Map() // socketId -> interval handle

const server = Server.configure({
  port: PORT,

  // Authenticate each WebSocket connection.
  // The client passes a token via HocuspocusProvider({ token: '...' }).
  // Anonymous access (no token or token='anonymous') is allowed only when
  // the document record has allow_anonymous=1 AND is not an invitation-v1
  // document (SH03: legacy anonymous/any-authenticated fallback never
  // applies to contract-v1 documents, even via this same WS route).
  async onAuthenticate({ token, documentName, connection, requestParameters }) {
    if (getSetting(db, 'WS_ENABLED', 'true') === 'false') {
      throw new Error('Real-time editing temporarily disabled by administrator')
    }
    const requestedMode = requestParameters?.get('mode') || null
    if (requestedMode === 'read') {
      connection.readOnly = true
    }

    // Discriminate invitation credentials from account tokens before any
    // identity verification — an invitation must never reach verifyIdentity
    // or the kvstore fallback (SH03 contract §4).
    const parsed = parseWsToken(token)

    if (parsed.kind === 'malformed') {
      throw new Error('Malformed invitation credential')
    }

    if (parsed.kind === 'invitation') {
      const resolved = resolveInvitation({ invitationId: parsed.invitationId, secret: parsed.secret })
      if (!resolved.ok) throw new Error('Invalid, expired, or revoked invitation')
      // Document binding cannot be substituted: the invitation must resolve
      // to exactly the document being connected to.
      if (resolved.document.id !== documentName) throw new Error('Invitation is not valid for this document')
      // Requested mode can only reduce granted authority, never escalate it.
      const reduction = applyModeReduction(resolved.role, requestedMode)
      if (!reduction.ok) throw new Error('Requested mode exceeds invitation authority')
      connection.readOnly = !reduction.editable
      // Surfaced as context.grant in later hooks (beforeHandleMessage) so an
      // already-connected holder session can be revalidated and dropped on
      // revoke/expire without touching unrelated connections.
      return { grant: { kind: 'invitation', invitationId: parsed.invitationId } }
    }

    if (parsed.kind === 'none') {
      const doc = db
        .prepare('SELECT allow_anonymous, access_policy FROM documents WHERE id = ?')
        .get(documentName)
      if (doc?.access_policy === 'invitation-v1') {
        throw new Error('Authentication required')
      }
      if (doc?.allow_anonymous) return
      throw new Error('Authentication required')
    }

    // parsed.kind === 'account' — the token's own `iss` claim (verified,
    // tamper-proof) is authoritative; a client-supplied kvstoreUrl is never
    // consulted for verification or for the DID/namespace lookups below.
    const result = await verifyIdentity(parsed.token)
    if (!result.ok) throw new Error(result.message)
    const { username, iss } = result.identity
    const identity = result.identity

    // Resolve the user's portable DID (did:key preferred, did:web fallback,
    // qualifiedId as last resort).  did:key survives kvstore migrations.
    const didInfo   = await resolveUserDid(username, iss)
    const namespace = didInfo?.didKey || didInfo?.didWeb || identity.qualifiedId

    // Cache the user's DID info locally so the share page can display it
    // without an extra kvstore round-trip.
    if (didInfo?.didKey) {
      db.prepare(`
        INSERT INTO users (did_key, did_web, username, kvhost, registered_at)
        VALUES (?, ?, ?, ?, unixepoch())
        ON CONFLICT(did_key) DO UPDATE SET
          did_web = excluded.did_web,
          username = excluded.username,
          kvhost = excluded.kvhost,
          registered_at = unixepoch()
      `).run(didInfo.didKey, didInfo.didWeb || null, username, kvHostShort(iss))
    }

    const existingDoc = db
      .prepare('SELECT owner, access_policy, expires_at FROM documents WHERE id = ?')
      .get(documentName)

    if (existingDoc?.access_policy === 'invitation-v1') {
      // Invitation-v1 has no "any authenticated user may join" fallback —
      // only the verified owner may connect with an account token.
      if (existingDoc.owner !== namespace) {
        throw new Error('Only the document owner may connect with an account token')
      }
      if (isDocumentExpired(existingDoc)) {
        throw new Error('Document has expired')
      }
      return
    }

    // Namespace validation: the part before the first '/' must match the
    // resolved namespace.  Joining an existing document owned by someone else
    // is always allowed; only CREATING in another's namespace is rejected.
    const slash = documentName.indexOf('/')
    if (slash !== -1) {
      const ns = documentName.slice(0, slash)
      if (ns !== namespace) {
        const exists = db.prepare('SELECT 1 FROM documents WHERE id = ?').get(documentName)
        if (!exists) throw new Error(`Cannot create document in namespace '${ns}'`)
      }
    }
    // Pre-create the document record so we can record the owner now.
    // INSERT OR IGNORE leaves existing records (and their owner) untouched.
    db.prepare(`INSERT OR IGNORE INTO documents (id, owner) VALUES (?, ?)`)
      .run(documentName, namespace)
  },

  // SH03: re-validate invitation-based sessions on every incoming message so
  // revoke/expire stop future writes/sync for already-connected holders, not
  // just new connection attempts (contract §5). Scoped to invitation grants
  // only — legacy/owner connections are unaffected, preserving prior behavior.
  async beforeHandleMessage({ context }) {
    if (context?.grant?.kind === 'invitation') {
      const check = revalidateInvitation(context.grant.invitationId)
      if (!check.ok) {
        throw new Error(`Invitation no longer valid: ${check.reason}`)
      }
    }
  },

  // SH03: start the proactive revalidation timer once a connection is fully
  // established, for invitation-based grants only. `connectionInstance` here
  // is the real Hocuspocus Connection object, not the plain hookPayload stub
  // passed to onAuthenticate — closing it tears down the actual WebSocket.
  async connected({ context, socketId, connectionInstance }) {
    if (context?.grant?.kind !== 'invitation') return
    const invitationId = context.grant.invitationId
    const timer = setInterval(() => {
      const check = revalidateInvitation(invitationId)
      if (!check.ok) {
        clearInterval(timer)
        invitationRevalidationTimers.delete(socketId)
        connectionInstance.close({ code: 4001, reason: `Invitation no longer valid: ${check.reason}` })
      }
    }, INVITATION_REVALIDATION_INTERVAL_MS)
    invitationRevalidationTimers.set(socketId, timer)
  },

  // Stop the revalidation timer on ordinary disconnects too, so it doesn't
  // keep firing (and leaking) after the socket is already gone.
  async onDisconnect({ socketId }) {
    const timer = invitationRevalidationTimers.get(socketId)
    if (timer) {
      clearInterval(timer)
      invitationRevalidationTimers.delete(socketId)
    }
  },

  // Load persisted Yjs state into the document on first connection.
  async onLoadDocument({ documentName, document }) {
    const row = db
      .prepare('SELECT data FROM documents WHERE id = ?')
      .get(documentName)
    if (row?.data) {
      try {
        Y.applyUpdate(document, row.data)
      } catch (e) {
        // Corrupt Yjs binary — log and serve empty document rather than crashing.
        console.error(`[collab] corrupt Yjs state for "${documentName}", serving empty document:`, e.message)
        db.prepare('UPDATE documents SET data = NULL WHERE id = ?').run(documentName)
      }
    }
    return document
  },

  // Persist Yjs state to SQLite after each change.
  async onStoreDocument({ documentName, document }) {
    try {
      const data = Buffer.from(Y.encodeStateAsUpdate(document))
      db.prepare(`
        INSERT INTO documents (id, data, updated_at)
        VALUES (?, ?, unixepoch())
        ON CONFLICT(id) DO UPDATE SET
          data       = excluded.data,
          updated_at = excluded.updated_at
      `).run(documentName, data)
    } catch (e) {
      console.error(`[collab] failed to store document "${documentName}":`, e.message)
    }
  },

  onRequest: handleRequest,
})

// Give api.js a handle to the live server so its DELETE /api/v1/documents
// route can force-close WS connections before deleting a document (see
// setHocuspocusServer's own comment in api.js for why this is injected
// rather than imported directly).
setHocuspocusServer(server)

server.listen()
