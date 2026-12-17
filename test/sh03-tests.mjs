// SH03 regression harness: invitation-based document access (document-sharing-
// contract.md v1). Spawns the real server.js from this checkout (one dir up)
// as a child process, using the real @hocuspocus/server + @hocuspocus/provider
// + yjs packages, against a disposable SQLite database in a fresh OS temp
// directory — never the live DATA_DIR. Only the kvstore network call
// (auth.js's opaque-token fallback) is faked, via sh03-stub-kvstore.mjs.
// Everything else — onAuthenticate, beforeHandleMessage, grants.js, the
// /api/v1/... and /share/... HTTP routes, Yjs sync, SQLite persistence — is
// the real, unmodified code path.
//
// Requires devDependencies (@hocuspocus/provider, ws) to be installed in
// addition to the production dependencies: from /srv/apps/collab, run
// `npm install` (not `npm install --omit=dev`, which is what the Dockerfile
// uses for the production image) and then `node test/sh03-tests.mjs`.
// Safe to run against the live source tree at any time: it never touches
// /srv/apps/collab/data, uses isolated test identities via the stub kvstore,
// and binds to an ephemeral port.

import { spawn } from 'node:child_process'
import net from 'node:net'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import Database from 'better-sqlite3'
import * as Y from 'yjs'
import { HocuspocusProvider, HocuspocusProviderWebsocket } from '@hocuspocus/provider'
import ws from 'ws'
import { randomBytes, createHash } from 'node:crypto'

const HERE = path.dirname(new URL(import.meta.url).pathname)
const VARIANT_DIR = path.resolve(HERE, '..')

// ---------------------------------------------------------------- generic ----

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address()
      srv.close(() => resolve(port))
    })
    srv.on('error', reject)
  })
}

function waitForPort(port, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const sock = net.connect(port, '127.0.0.1')
      sock.once('connect', () => { sock.destroy(); resolve() })
      sock.once('error', () => {
        sock.destroy()
        if (Date.now() > deadline) reject(new Error(`port ${port} never opened`))
        else setTimeout(attempt, 100)
      })
    }
    attempt()
  })
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)) }

async function waitUntil(fn, { timeoutMs = 2000, intervalMs = 50 } = {}) {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    if (await fn()) return true
    if (Date.now() > deadline) return false
    await sleep(intervalMs)
  }
}

function now() { return Math.floor(Date.now() / 1000) }

// --------------------------------------------------------------- crypto -----

function b64url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
function randomSecret() {
  const raw = randomBytes(32)
  return { secret: b64url(raw), secretHash: b64url(createHash('sha256').update(raw).digest()) }
}
function inviteHttpHeader(invitationId, secret) {
  const json = JSON.stringify({ version: 1, invitationId, secret })
  return 'CListInvitation ' + b64url(Buffer.from(json, 'utf8'))
}
function wsInviteToken(invitationId, secret) {
  return 'clist-invite-v1:' + JSON.stringify({ version: 1, invitationId, secret })
}

// --------------------------------------------------------------- seeding ----

function seedLegacyDoc(dbPath, { id, allowAnonymous, owner, seedText }) {
  const db = new Database(dbPath)
  db.exec(`
    CREATE TABLE IF NOT EXISTS documents (
      id TEXT PRIMARY KEY, title TEXT NOT NULL DEFAULT '', data BLOB,
      created_at INTEGER NOT NULL DEFAULT (unixepoch()),
      updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
      allow_anonymous INTEGER NOT NULL DEFAULT 0,
      expires_at INTEGER, owner TEXT
    );
  `)
  const ydoc = new Y.Doc()
  ydoc.getText('content').insert(0, seedText)
  const data = Buffer.from(Y.encodeStateAsUpdate(ydoc))
  db.prepare(`INSERT INTO documents (id, data, allow_anonymous, owner) VALUES (?, ?, ?, ?)`)
    .run(id, data, allowAnonymous ? 1 : 0, owner)
  db.close()
}

function readDocContentFromDb(dbPath, id) {
  const db = new Database(dbPath, { readonly: true })
  const row = db.prepare('SELECT data FROM documents WHERE id = ?').get(id)
  db.close()
  if (!row?.data) return null
  const ydoc = new Y.Doc()
  Y.applyUpdate(ydoc, row.data)
  return ydoc.getText('content').toString()
}

function readDbRow(dbPath, sql, ...params) {
  const db = new Database(dbPath, { readonly: true })
  try { return db.prepare(sql).get(...params) } finally { db.close() }
}

// Overwrites an existing row's `data` column with freshly-built Yjs content,
// using the *real* production shared-type keys/shapes for each format (not
// seedLegacyDoc's simplified getText('content') fixture, which is only
// meant for plain-text round-trip assertions elsewhere in this suite and
// doesn't match any real editor's actual storage shape).
function seedYjsContent(dbPath, id, build) {
  const db = new Database(dbPath)
  const ydoc = new Y.Doc()
  build(ydoc)
  const data = Buffer.from(Y.encodeStateAsUpdate(ydoc))
  db.prepare('UPDATE documents SET data = ? WHERE id = ?').run(data, id)
  db.close()
}

function seedCorruptData(dbPath, id) {
  const db = new Database(dbPath)
  db.prepare('UPDATE documents SET data = ? WHERE id = ?').run(Buffer.from([0xff, 0x00, 0x13, 0x37, 0xaa, 0x01]), id)
  db.close()
}

// ---------------------------------------------------------------- server ---

function startServer({ port, dataDir, kvstoreUrl }) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: VARIANT_DIR,
    env: { ...process.env, PORT: String(port), DATA_DIR: dataDir, KVSTORE_URL: kvstoreUrl, ADMIN_USERNAMES: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = '', err = ''
  child.stdout.on('data', d => { out += d })
  child.stderr.on('data', d => { err += d })
  return { child, getOut: () => out, getErr: () => err }
}

async function stopServerGracefully(child) {
  child.kill('SIGTERM')
  await new Promise(resolve => {
    const t = setTimeout(() => { try { child.kill('SIGKILL') } catch {}; resolve() }, 5000)
    child.once('exit', () => { clearTimeout(t); resolve() })
  })
}

// ------------------------------------------------------------------- WS ----

function connect(wsUrl, { name, token, mode }) {
  const ydoc = new Y.Doc()
  const parameters = mode ? { mode } : {}
  const socket = new HocuspocusProviderWebsocket({ url: wsUrl, WebSocketPolyfill: ws, parameters })
  const provider = new HocuspocusProvider({
    websocketProvider: socket, name, document: ydoc,
    token: token || 'anonymous', connect: true, forceSyncInterval: false,
  })
  return { ydoc, provider, socket }
}

function closeConn({ provider, socket }) {
  try { provider.destroy() } catch {}
  try { socket.destroy() } catch {}
}

async function tryConnectAndSync(wsUrl, opts, timeoutMs = 3000) {
  const conn = connect(wsUrl, opts)
  const synced = await waitUntil(() => conn.provider.isSynced, { timeoutMs })
  return { conn, synced }
}

// ----------------------------------------------------------------- HTTP ----

async function api(base, method, p, { token, inviteAuth, body } = {}) {
  const headers = {}
  if (inviteAuth) headers['Authorization'] = inviteAuth
  else if (token) headers['Authorization'] = `Bearer ${token}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch(base + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined })
  let json = null
  try { json = await res.json() } catch {}
  return { status: res.status, json }
}

// -------------------------------------------------------------- results ----

const results = []
function record(name, pass, detail) {
  results.push({ name, pass: !!pass, detail: detail === undefined ? null : detail })
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${name}`)
}

async function main() {
  const kvstorePort = await freePort()
  const stub = spawn(process.execPath, ['sh03-stub-kvstore.mjs', String(kvstorePort)], { cwd: HERE, stdio: ['ignore', 'pipe', 'pipe'] })
  await waitForPort(kvstorePort)
  const kvstoreUrl = `http://127.0.0.1:${kvstorePort}`

  // Disposable temp dir, deliberately NOT under VARIANT_DIR — this harness runs
  // against the real server.js in place, so it must never share a directory
  // with (or rmSync near) the live DATA_DIR.
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'collab-sh03-test-'))
  const dbPath = path.join(dataDir, 'collab.db')

  // Legacy fixtures (ported SH01a cases — must still pass unaffected by SH03).
  seedLegacyDoc(dbPath, { id: 'legacy/docA', allowAnonymous: true,  owner: 'test-owner', seedText: 'SEED' })
  seedLegacyDoc(dbPath, { id: 'legacy/docB', allowAnonymous: true,  owner: 'test-owner', seedText: 'SEED' })
  seedLegacyDoc(dbPath, { id: 'legacy/docC', allowAnonymous: true,  owner: 'test-owner', seedText: 'SEED' })
  seedLegacyDoc(dbPath, { id: 'legacy/docD', allowAnonymous: false, owner: 'test-owner', seedText: 'SEED' })
  // Used for the id-collision-with-legacy-document test.
  seedLegacyDoc(dbPath, { id: 'collision/doc1', allowAnonymous: false, owner: 'test-owner', seedText: 'SEED' })

  const port = await freePort()
  const { child, getOut, getErr } = startServer({ port, dataDir, kvstoreUrl })
  await waitForPort(port)
  await sleep(150)

  const httpBase = `http://127.0.0.1:${port}`
  const wsBase = `ws://127.0.0.1:${port}`

  try {
    // ================= A. capabilities =================
    {
      const { status, json } = await api(httpBase, 'GET', '/api/capabilities')
      record('A1 capabilities: 200, contractVersion=1, groupGrants=false',
        status === 200 && json?.contractVersion === 1 && json?.groupGrants === false, json)
    }

    // ================= B. legacy regression (ported SH01a) =================
    {
      const { conn, synced } = await tryConnectAndSync(wsBase, { name: 'legacy/docA', token: 'anonymous', mode: 'read' })
      conn.ydoc.getText('content').insert(0, 'EDIT-')
      await sleep(500)
      closeConn(conn)
      const obs = await tryConnectAndSync(wsBase, { name: 'legacy/docA', token: 'anonymous', mode: 'edit' })
      const content = obs.conn.ydoc.getText('content').toString()
      closeConn(obs.conn)
      record('B1 legacy anonymous mode=read cannot write', synced && obs.synced && content === 'SEED', { content })
    }
    {
      const { conn, synced } = await tryConnectAndSync(wsBase, { name: 'legacy/docB', token: 'anonymous', mode: 'edit' })
      conn.ydoc.getText('content').insert(0, 'ANON-OK-')
      await sleep(500)
      closeConn(conn)
      const obs = await tryConnectAndSync(wsBase, { name: 'legacy/docB', token: 'anonymous', mode: 'edit' })
      const content = obs.conn.ydoc.getText('content').toString()
      closeConn(obs.conn)
      record('B2 legacy anonymous edit still works', synced && obs.synced && content.startsWith('ANON-OK-'), { content })
    }
    {
      const { conn, synced } = await tryConnectAndSync(wsBase, { name: 'legacy/docC', token: 'test-auth-token', mode: 'edit' })
      conn.ydoc.getText('content').insert(0, 'AUTH-OK-')
      await sleep(500)
      closeConn(conn)
      const obs = await tryConnectAndSync(wsBase, { name: 'legacy/docC', token: 'anonymous', mode: 'edit' })
      const content = obs.conn.ydoc.getText('content').toString()
      closeConn(obs.conn)
      record('B3 legacy authenticated edit still works', synced && obs.synced && content.startsWith('AUTH-OK-'), { content })
    }
    {
      const conn = connect(wsBase, { name: 'legacy/docD', token: 'anonymous', mode: 'edit' })
      const synced = await waitUntil(() => conn.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(conn)
      record('B4 legacy anonymous-disabled doc still rejects anonymous', !synced, { synced })
    }

    // ================= C. document creation (v1) =================
    let doc1Id, doc1Title = 'Doc One'
    {
      doc1Id = 'docs/doc-' + randomBytes(4).toString('hex')
      const op = 'create-doc1'
      const r1 = await api(httpBase, 'POST', '/api/v1/documents', {
        token: 'owner-token', body: { id: doc1Id, title: doc1Title, operationId: op },
      })
      record('C1 create v1 document -> 201, accessPolicy=invitation-v1, hostedEditingEnabled default true',
        r1.status === 201 && r1.json?.accessPolicy === 'invitation-v1' && r1.json?.hostedEditingEnabled === true, r1)

      const r2 = await api(httpBase, 'POST', '/api/v1/documents', {
        token: 'owner-token', body: { id: doc1Id, title: doc1Title, operationId: op },
      })
      record('C2 identical replay (same operationId+params) -> 200, same document', r2.status === 200 && r2.json?.id === doc1Id, r2)

      const r3 = await api(httpBase, 'POST', '/api/v1/documents', {
        token: 'owner-token', body: { id: doc1Id, title: 'Different Title', operationId: op },
      })
      record('C3 same operationId, changed params -> 409 conflict', r3.status === 409, r3)

      const r4 = await api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body: { title: 'x' } })
      record('C4 missing id/operationId -> 400', r4.status === 400, r4)

      const r5 = await api(httpBase, 'POST', '/api/v1/documents', {
        token: 'owner-token', body: { id: 'collision/doc1', operationId: 'op-collide' },
      })
      record('C5 id collision with legacy document -> 409', r5.status === 409, r5)
    }

    // ================= D. document metadata (owner) =================
    {
      const rOwner = await api(httpBase, 'GET', `/api/v1/documents/${encodeURIComponent(doc1Id)}`, { token: 'owner-token' })
      record('D1 owner GET document -> 200, matches', rOwner.status === 200 && rOwner.json?.id === doc1Id, rOwner)

      const rIntruder = await api(httpBase, 'GET', `/api/v1/documents/${encodeURIComponent(doc1Id)}`, { token: 'intruder-token' })
      record('D2 non-owner account GET document -> 403', rIntruder.status === 403, rIntruder)

      const rPatch = await api(httpBase, 'PATCH', `/api/v1/documents/${encodeURIComponent(doc1Id)}`, {
        token: 'owner-token', body: { hostedEditingEnabled: false },
      })
      record('D3 owner PATCH hostedEditingEnabled=false -> 200, applied', rPatch.status === 200 && rPatch.json?.hostedEditingEnabled === false, rPatch)

      const rPatchIntruder = await api(httpBase, 'PATCH', `/api/v1/documents/${encodeURIComponent(doc1Id)}`, {
        token: 'intruder-token', body: { title: 'hijacked' },
      })
      record('D4 non-owner PATCH -> 403', rPatchIntruder.status === 403, rPatchIntruder)

      const rPatchFormat = await api(httpBase, 'PATCH', `/api/v1/documents/${encodeURIComponent(doc1Id)}`, {
        token: 'owner-token', body: { format: 'slides' },
      })
      record('D5 PATCH format is not an updatable field -> 400 (format cannot be silently changed)', rPatchFormat.status === 400, rPatchFormat)
    }

    // ================= E. invitation creation =================
    let readInv, editInv
    {
      const { secret: readSecret, secretHash: readHash } = randomSecret()
      const { secret: editSecret, secretHash: editHash } = randomSecret()
      readInv = { secret: readSecret }
      editInv = { secret: editSecret }

      const r1 = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-read', role: 'read', secretHash: readHash },
      })
      record('E1 create read invitation -> 201, no secretHash in response', r1.status === 201 && r1.json && !('secretHash' in r1.json) && !('secret' in r1.json), r1)
      readInv.id = r1.json?.id

      const r1b = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-read', role: 'read', secretHash: readHash },
      })
      record('E2 identical replay -> 200, same invitation id', r1b.status === 200 && r1b.json?.id === readInv.id, r1b)

      const r1c = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-read', role: 'edit', secretHash: readHash },
      })
      record('E3 same operationId, changed role -> 409 conflict', r1c.status === 409, r1c)

      const r2 = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-edit', role: 'edit', secretHash: editHash },
      })
      record('E4 create edit invitation -> 201', r2.status === 201, r2)
      editInv.id = r2.json?.id

      const rGroup = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-group', role: 'read', subjectType: 'group', secretHash: readHash },
      })
      record('E5 unsupported subjectType=group -> 400, groupGrants:false', rGroup.status === 400 && rGroup.json?.groupGrants === false, rGroup)

      const rBadRole = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-badrole', role: 'admin', secretHash: readHash },
      })
      record('E6 unsupported role -> 400', rBadRole.status === 400, rBadRole)

      const rIntruder = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'intruder-token', body: { operationId: 'inv-intrude', role: 'edit', secretHash: editHash },
      })
      record('E7 non-owner cannot create invitation -> 403', rIntruder.status === 403, rIntruder)

      const rList = await api(httpBase, 'GET', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, { token: 'owner-token' })
      const noSecrets = Array.isArray(rList.json) && rList.json.every(inv => !('secretHash' in inv) && !('secret' in inv))
      record('E8 list invitations (owner) -> nonsecret array of 2+', rList.status === 200 && rList.json?.length >= 2 && noSecrets, rList)

      const rListFiltered = await api(httpBase, 'GET', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations?operationId=inv-read`, { token: 'owner-token' })
      record('E9 list invitations filtered by operationId -> exactly 1', rListFiltered.status === 200 && rListFiltered.json?.length === 1, rListFiltered)
    }

    // ================= F. invitation inspect/revoke =================
    let revokeTestInv
    {
      const rGet = await api(httpBase, 'GET', `/api/v1/invitations/${readInv.id}`, { token: 'owner-token' })
      record('F1 owner GET invitation -> 200', rGet.status === 200 && !('secretHash' in (rGet.json || {})), rGet)

      const rGetIntruder = await api(httpBase, 'GET', `/api/v1/invitations/${readInv.id}`, { token: 'intruder-token' })
      record('F2 non-owner GET invitation -> 403', rGetIntruder.status === 403, rGetIntruder)

      const { secret, secretHash } = randomSecret()
      const rCreate = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-revoke-test', role: 'read', secretHash },
      })
      revokeTestInv = { id: rCreate.json?.id, secret }

      const rDel1 = await api(httpBase, 'DELETE', `/api/v1/invitations/${revokeTestInv.id}`, { token: 'owner-token' })
      record('F3 DELETE revokes invitation -> 200, revokedAt set', rDel1.status === 200 && !!rDel1.json?.revokedAt, rDel1)

      const rDel2 = await api(httpBase, 'DELETE', `/api/v1/invitations/${revokeTestInv.id}`, { token: 'owner-token' })
      record('F4 DELETE is idempotent -> 200, same revokedAt', rDel2.status === 200 && rDel2.json?.revokedAt === rDel1.json?.revokedAt, rDel2)

      const rResolveRevoked = await api(httpBase, 'GET', `/api/v1/invitations/${revokeTestInv.id}/resolve`, {
        inviteAuth: inviteHttpHeader(revokeTestInv.id, revokeTestInv.secret),
      })
      record('F5 resolving a revoked invitation -> 410', rResolveRevoked.status === 410, rResolveRevoked)
    }

    // ================= G. resolve + WS mode reduction =================
    let doc2Id
    {
      const rResolveRead = await api(httpBase, 'GET', `/api/v1/invitations/${readInv.id}/resolve`, {
        inviteAuth: inviteHttpHeader(readInv.id, readInv.secret),
      })
      record('G1 resolve read invitation -> 200, role=read, document.id correct', rResolveRead.status === 200 && rResolveRead.json?.role === 'read' && rResolveRead.json?.document?.id === doc1Id, rResolveRead)

      const rResolveBadSecret = await api(httpBase, 'GET', `/api/v1/invitations/${readInv.id}/resolve`, {
        inviteAuth: inviteHttpHeader(readInv.id, 'wrong-secret-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'),
      })
      record('G2 resolve with wrong secret -> 403', rResolveBadSecret.status === 403, rResolveBadSecret)

      const rResolveUnknown = await api(httpBase, 'GET', `/api/v1/invitations/does-not-exist/resolve`, {
        inviteAuth: inviteHttpHeader('does-not-exist', readInv.secret),
      })
      record('G3 resolve unknown invitation -> 404', rResolveUnknown.status === 404, rResolveUnknown)

      // read invitation + mode=read: sync succeeds, edit does not persist
      const t1 = wsInviteToken(readInv.id, readInv.secret)
      const { conn: rc1, synced: rc1Synced } = await tryConnectAndSync(wsBase, { name: doc1Id, token: t1, mode: 'read' })
      rc1.ydoc.getText('content').insert(0, 'READ-INVITE-EDIT-ATTEMPT-')
      await sleep(500)
      closeConn(rc1)
      const obsOwner1 = await tryConnectAndSync(wsBase, { name: doc1Id, token: 'owner-token', mode: 'edit' })
      const contentAfterReadAttempt = obsOwner1.conn.ydoc.getText('content').toString()
      closeConn(obsOwner1.conn)
      record('G4 read invitation + mode=read: syncs, edit does not persist', rc1Synced && obsOwner1.synced && contentAfterReadAttempt === '', { contentAfterReadAttempt })

      // read invitation + mode=edit: connection must be refused outright (escalation denied)
      const rc2 = connect(wsBase, { name: doc1Id, token: t1, mode: 'edit' })
      let rc2AuthFailed = false
      rc2.provider.on('authenticationFailed', () => { rc2AuthFailed = true })
      const rc2Synced = await waitUntil(() => rc2.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(rc2)
      record('G5 read invitation + mode=edit: connection refused (no escalation)', !rc2Synced && rc2AuthFailed, { rc2Synced, rc2AuthFailed })

      // read invitation + no mode param at all: role itself caps it read-only
      const rc3 = await tryConnectAndSync(wsBase, { name: doc1Id, token: t1, mode: null })
      rc3.conn.ydoc.getText('content').insert(0, 'NO-MODE-EDIT-ATTEMPT-')
      await sleep(500)
      closeConn(rc3.conn)
      const obsOwner2 = await tryConnectAndSync(wsBase, { name: doc1Id, token: 'owner-token', mode: 'edit' })
      const contentAfterNoMode = obsOwner2.conn.ydoc.getText('content').toString()
      closeConn(obsOwner2.conn)
      record('G6 read invitation + no mode param: still read-only', rc3.synced && obsOwner2.synced && contentAfterNoMode === '', { contentAfterNoMode })

      // document binding cannot be substituted: create doc2, try readInv's credential against it
      doc2Id = 'docs/doc2-' + randomBytes(4).toString('hex')
      await api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body: { id: doc2Id, operationId: 'create-doc2' } })
      const rc4 = connect(wsBase, { name: doc2Id, token: t1, mode: 'read' })
      let rc4AuthFailed = false
      rc4.provider.on('authenticationFailed', () => { rc4AuthFailed = true })
      const rc4Synced = await waitUntil(() => rc4.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(rc4)
      record('G7 invitation bound to doc1 rejected against doc2 (no binding substitution)', !rc4Synced && rc4AuthFailed, { rc4Synced, rc4AuthFailed })

      // edit invitation + mode=read: downgraded, edit does not persist
      const rResolveEdit = await api(httpBase, 'GET', `/api/v1/invitations/${editInv.id}/resolve`, { inviteAuth: inviteHttpHeader(editInv.id, editInv.secret) })
      record('G8 resolve edit invitation -> 200, role=edit', rResolveEdit.status === 200 && rResolveEdit.json?.role === 'edit', rResolveEdit)

      const t2 = wsInviteToken(editInv.id, editInv.secret)
      const { conn: ec1, synced: ec1Synced } = await tryConnectAndSync(wsBase, { name: doc1Id, token: t2, mode: 'read' })
      ec1.ydoc.getText('content').insert(0, 'EDIT-INVITE-READ-MODE-ATTEMPT-')
      await sleep(500)
      closeConn(ec1)
      const obsOwner3 = await tryConnectAndSync(wsBase, { name: doc1Id, token: 'owner-token', mode: 'edit' })
      const contentAfterDowngrade = obsOwner3.conn.ydoc.getText('content').toString()
      closeConn(obsOwner3.conn)
      record('G9 edit invitation + mode=read: downgraded to read-only, edit does not persist', ec1Synced && obsOwner3.synced && contentAfterDowngrade === '', { contentAfterDowngrade })

      // edit invitation + mode=edit (or no mode): full edit works and persists
      const { conn: ec2, synced: ec2Synced } = await tryConnectAndSync(wsBase, { name: doc1Id, token: t2, mode: 'edit' })
      ec2.ydoc.getText('content').insert(0, 'EDIT-INVITE-OK-')
      await sleep(500)
      closeConn(ec2)
      const obsOwner4 = await tryConnectAndSync(wsBase, { name: doc1Id, token: 'owner-token', mode: 'edit' })
      const contentAfterRealEdit = obsOwner4.conn.ydoc.getText('content').toString()
      closeConn(obsOwner4.conn)
      record('G10 edit invitation + mode=edit: edit succeeds and persists', ec2Synced && obsOwner4.synced && contentAfterRealEdit.startsWith('EDIT-INVITE-OK-'), { contentAfterRealEdit })

      // edit invitation cannot administer sharing/policy over HTTP
      const rAdminAttempt = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        inviteAuth: inviteHttpHeader(editInv.id, editInv.secret), body: { operationId: 'x', role: 'read', secretHash: randomSecret().secretHash },
      })
      record('G11 edit invitation credential cannot create invitations (owner-only) -> 401', rAdminAttempt.status === 401, rAdminAttempt)

      const rAdminPatch = await api(httpBase, 'PATCH', `/api/v1/documents/${encodeURIComponent(doc1Id)}`, {
        inviteAuth: inviteHttpHeader(editInv.id, editInv.secret), body: { hostedEditingEnabled: true },
      })
      record('G12 edit invitation credential cannot PATCH document policy -> 401', rAdminPatch.status === 401, rAdminPatch)

      // owner-only: non-owner account token cannot connect via WS to a v1 doc at all
      const rc5 = connect(wsBase, { name: doc1Id, token: 'intruder-token', mode: 'edit' })
      let rc5AuthFailed = false
      rc5.provider.on('authenticationFailed', () => { rc5AuthFailed = true })
      const rc5Synced = await waitUntil(() => rc5.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(rc5)
      record('G13 non-owner account token rejected for WS connect to v1 doc', !rc5Synced && rc5AuthFailed, { rc5Synced, rc5AuthFailed })

      // invitation-v1 has no legacy anonymous fallback, even though allow_anonymous defaults 0 anyway
      const rc6 = connect(wsBase, { name: doc1Id, token: 'anonymous', mode: 'edit' })
      let rc6AuthFailed = false
      rc6.provider.on('authenticationFailed', () => { rc6AuthFailed = true })
      const rc6Synced = await waitUntil(() => rc6.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(rc6)
      record('G14 anonymous WS connect to invitation-v1 doc rejected (no legacy fallback)', !rc6Synced && rc6AuthFailed, { rc6Synced, rc6AuthFailed })
    }

    // ================= H. revocation mid-session =================
    {
      const { secret, secretHash } = randomSecret()
      const rCreate = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-midsession', role: 'edit', secretHash },
      })
      const invId = rCreate.json?.id
      const token = wsInviteToken(invId, secret)

      const { conn, synced } = await tryConnectAndSync(wsBase, { name: doc1Id, token, mode: 'edit' })
      conn.ydoc.getText('content').insert(0, 'BEFORE-REVOKE-')
      await sleep(500)

      let closed = false
      conn.provider.on('close', () => { closed = true })

      const rRevoke = await api(httpBase, 'DELETE', `/api/v1/invitations/${invId}`, { token: 'owner-token' })

      // Content before revoke, as seen by owner, to isolate the pre-revoke edit's effect.
      const obsBefore = await tryConnectAndSync(wsBase, { name: doc1Id, token: 'owner-token', mode: 'edit' })
      const contentBeforePostRevokeAttempt = obsBefore.conn.ydoc.getText('content').toString()
      closeConn(obsBefore.conn)

      // Attempt another edit on the SAME still-open connection after revoke.
      conn.ydoc.getText('content').insert(0, 'AFTER-REVOKE-')
      await sleep(800)
      closeConn(conn)

      const obsAfter = await tryConnectAndSync(wsBase, { name: doc1Id, token: 'owner-token', mode: 'edit' })
      const contentAfterPostRevokeAttempt = obsAfter.conn.ydoc.getText('content').toString()
      closeConn(obsAfter.conn)

      record('H1 pre-revoke edit persisted', synced && contentBeforePostRevokeAttempt.includes('BEFORE-REVOKE-'), { contentBeforePostRevokeAttempt })
      record('H2 revoke succeeded', rRevoke.status === 200, rRevoke)
      record('H3 post-revoke edit on already-open connection did not persist, and/or connection was dropped',
        !contentAfterPostRevokeAttempt.includes('AFTER-REVOKE-') || closed,
        { contentAfterPostRevokeAttempt, closed })

      // A fresh connection attempt with the now-revoked invitation must also be rejected.
      const rc = connect(wsBase, { name: doc1Id, token, mode: 'edit' })
      let rcAuthFailed = false
      rc.provider.on('authenticationFailed', () => { rcAuthFailed = true })
      const rcSynced = await waitUntil(() => rc.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(rc)
      record('H4 new connection attempt with revoked invitation rejected', !rcSynced && rcAuthFailed, { rcSynced, rcAuthFailed })
    }

    // H5: a PASSIVE read-only holder — never edits (forbidden anyway for
    // role=read), never sends awareness/presence, sends no message of its
    // own at all after the initial handshake — must still be dropped once
    // its invitation is revoked. beforeHandleMessage alone can't catch this
    // (it only fires on a connection's own incoming messages), so this
    // exercises the proactive revalidation timer in server.js's `connected`
    // hook instead.
    {
      const { secret, secretHash } = randomSecret()
      const rCreate = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-passive-reader', role: 'read', secretHash },
      })
      const invId = rCreate.json?.id
      const token = wsInviteToken(invId, secret)

      const { conn: reader, synced } = await tryConnectAndSync(wsBase, { name: doc1Id, token, mode: 'read' })
      let closed = false, closeEvent = null
      reader.provider.on('close', (e) => { closed = true; closeEvent = e })

      await api(httpBase, 'DELETE', `/api/v1/invitations/${invId}`, { token: 'owner-token' })

      // Wait past the server's proactive revalidation interval (5s) with the
      // reader doing nothing at all — no edit, no awareness, no message.
      await sleep(6000)

      record('H5 passive read-only holder force-closed after revoke despite never sending a message',
        synced && closed && closeEvent?.event?.reason?.includes('revoked'),
        { synced, closed, reason: closeEvent?.event?.reason })

      closeConn(reader)
    }

    // ================= I. expiry =================
    {
      // Invitation expiry (distinct from document expiry): create with expiresAt already in the past.
      const { secret, secretHash } = randomSecret()
      const rCreate = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc1Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-expired', role: 'read', secretHash, expiresAt: now() - 10 },
      })
      const invId = rCreate.json?.id
      const rResolve = await api(httpBase, 'GET', `/api/v1/invitations/${invId}/resolve`, { inviteAuth: inviteHttpHeader(invId, secret) })
      record('I1 expired invitation resolve -> 410', rResolve.status === 410, rResolve)

      const rc = connect(wsBase, { name: doc1Id, token: wsInviteToken(invId, secret), mode: 'read' })
      let rcAuthFailed = false
      rc.provider.on('authenticationFailed', () => { rcAuthFailed = true })
      const rcSynced = await waitUntil(() => rc.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(rc)
      record('I2 WS connect with expired invitation rejected', !rcSynced && rcAuthFailed, { rcSynced, rcAuthFailed })

      // Document expiry: PATCH doc2's expiresAt into the past, invitation on doc2 must then fail.
      const { secret: d2Secret, secretHash: d2Hash } = randomSecret()
      const rInv2 = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(doc2Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-doc2', role: 'read', secretHash: d2Hash },
      })
      const inv2Id = rInv2.json?.id
      const rResolveBeforeExpiry = await api(httpBase, 'GET', `/api/v1/invitations/${inv2Id}/resolve`, { inviteAuth: inviteHttpHeader(inv2Id, d2Secret) })
      record('I3 invitation on non-expired document resolves fine', rResolveBeforeExpiry.status === 200, rResolveBeforeExpiry)

      await api(httpBase, 'PATCH', `/api/v1/documents/${encodeURIComponent(doc2Id)}`, { token: 'owner-token', body: { expiresAt: now() - 10 } })
      const rResolveAfterExpiry = await api(httpBase, 'GET', `/api/v1/invitations/${inv2Id}/resolve`, { inviteAuth: inviteHttpHeader(inv2Id, d2Secret) })
      record('I4 invitation on expired document resolve -> 410 document_expired', rResolveAfterExpiry.status === 410, rResolveAfterExpiry)

      const rc2 = connect(wsBase, { name: doc2Id, token: wsInviteToken(inv2Id, d2Secret), mode: 'read' })
      let rc2AuthFailed = false
      rc2.provider.on('authenticationFailed', () => { rc2AuthFailed = true })
      const rc2Synced = await waitUntil(() => rc2.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(rc2)
      record('I5 WS connect to expired document rejected', !rc2Synced && rc2AuthFailed, { rc2Synced, rc2AuthFailed })

      // Unrelated invitation (editInv on doc1) must remain usable — doc2's expiry doesn't leak.
      const rUnrelated = await api(httpBase, 'GET', `/api/v1/invitations/${editInv.id}/resolve`, { inviteAuth: inviteHttpHeader(editInv.id, editInv.secret) })
      record('I6 unrelated invitation on a different, non-expired document remains usable', rUnrelated.status === 200, rUnrelated)
    }

    // ================= J. hosted editing availability flag =================
    {
      // D3 above set doc1.hostedEditingEnabled = false. editInv's resolve must report that truthfully.
      const rResolve = await api(httpBase, 'GET', `/api/v1/invitations/${editInv.id}/resolve`, { inviteAuth: inviteHttpHeader(editInv.id, editInv.secret) })
      record('J1 resolve truthfully reports hostedEditingEnabled=false after owner disabled it', rResolve.status === 200 && rResolve.json?.hostedEditingEnabled === false, rResolve)

      // Embedded (direct WS protocol) edit access must be unaffected by hostedEditingEnabled — it only
      // gates the *hosted* /share editor surface, never the underlying WS enforcement. G10 above already
      // proved an edit through this same invitation succeeds; hostedEditingEnabled was already false by
      // the time G10 ran (D3 runs before G), so that pass already demonstrates this. Recorded explicitly:
      record('J2 (see G10) embedded edit-invitation WS editing still works while hostedEditingEnabled=false', true,
        'Verified by G10, which ran after D3 set hostedEditingEnabled=false — not independently re-tested here.')

      console.log('NOTE: /share browser-side suppression of the hosted editor (hostedEditingEnabled=false) is NOT exercised by this harness — it is client-side JS behavior in shareBootstrapScript(), not observable via HTTP status or the WS protocol alone. Only the resolve API\'s reported field (J1) and the protocol-level edit path (J2) are verified.')
    }

    // ================= K. /share shell is non-disclosing =================
    {
      const rReal = await api(httpBase, 'GET', `/share/${readInv.id}`)
      const realHtml = (await (await fetch(`${httpBase}/share/${readInv.id}`)).text())
      const rFake = await fetch(`${httpBase}/share/does-not-exist-${randomBytes(4).toString('hex')}`)
      const fakeHtml = await rFake.text()
      record('K1 /share shell for a real invitation is 200 and does not contain the document title', realHtml.includes('<!DOCTYPE html') && !realHtml.includes(doc1Title), { titleLeaked: realHtml.includes(doc1Title) })
      record('K2 /share shell for a nonexistent invitation is also 200, same non-disclosing shape', rFake.status === 200 && fakeHtml.includes('<!DOCTYPE html') && !fakeHtml.includes(doc1Title), { status: rFake.status })
    }

    // ================= L. legacy /doc/<id> route must not leak v1 metadata =================
    {
      const r = await fetch(`${httpBase}/doc/${encodeURIComponent(doc1Id).replace(/%2F/g, '/')}/edit`, { headers: { Accept: 'application/json' } })
      let body = null
      try { body = await r.json() } catch {}
      const leaked = body && (body.title === doc1Title || 'title' in body)
      record('L1 legacy /doc/<id> route does not disclose invitation-v1 document title/metadata without a grant', !leaked, { status: r.status, body })
    }

    // ================= M. namespace / encoded-ID round trip =================
    {
      const weirdId = 'ns a/sub+b/c?d#e-' + randomBytes(3).toString('hex')
      const rCreate = await api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body: { id: weirdId, operationId: 'op-weird' } })
      record('M1 create v1 document with slashes/spaces/symbols in id -> 201, id preserved exactly', rCreate.status === 201 && rCreate.json?.id === weirdId, rCreate)

      const rGet = await api(httpBase, 'GET', `/api/v1/documents/${encodeURIComponent(weirdId)}`, { token: 'owner-token' })
      record('M2 GET via encodeURIComponent round-trips to the exact original id', rGet.status === 200 && rGet.json?.id === weirdId, rGet)

      const { secret, secretHash } = randomSecret()
      const rInv = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(weirdId)}/invitations`, {
        token: 'owner-token', body: { operationId: 'inv-weird', role: 'edit', secretHash },
      })
      const rResolve = await api(httpBase, 'GET', `/api/v1/invitations/${rInv.json?.id}/resolve`, { inviteAuth: inviteHttpHeader(rInv.json?.id, secret) })
      record('M3 resolve for weird-id document returns the exact original id', rResolve.status === 200 && rResolve.json?.document?.id === weirdId, rResolve)

      const { conn, synced } = await tryConnectAndSync(wsBase, { name: weirdId, token: wsInviteToken(rInv.json?.id, secret), mode: 'edit' })
      conn.ydoc.getText('content').insert(0, 'WEIRD-ID-OK-')
      await sleep(500)
      closeConn(conn)
      const obs = await tryConnectAndSync(wsBase, { name: weirdId, token: 'owner-token', mode: 'edit' })
      const content = obs.conn.ydoc.getText('content').toString()
      closeConn(obs.conn)
      record('M4 WS binding on the raw (unencoded) weird id syncs and edits correctly', synced && obs.synced && content.startsWith('WEIRD-ID-OK-'), { content })
    }

    // ================= N. GET /api/documents list-row format metadata =================
    {
      // --- v1 documents: declared format is authoritative regardless of a
      // deliberately misleading id (never inferred from id/extension).
      const mk = async (id, format, operationId) => {
        const r = await api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body: { id, format, operationId } })
        return r.json?.id
      }
      const v1Richtext = await mk('fmt-v1-looks-like.latex', 'richtext', 'op-fmt-v1-rt')
      const v1Latex     = await mk('fmt-v1-looks-like-slides-deck', 'latex', 'op-fmt-v1-latex')
      const v1Slides     = await mk('fmt-v1-looks-like.docx', 'slides', 'op-fmt-v1-slides')

      // --- legacy documents: format must be derived from actual stored Yjs
      // content, never from the (non-evidence-based) format column default,
      // and never from id/title. Create via the real legacy HTTP endpoint
      // (so `owner` is set exactly the way GET /api/documents expects), then
      // overwrite `data` directly with real production-shaped content.
      const mkLegacy = async (id) => {
        await api(httpBase, 'POST', '/api/documents', { token: 'owner-token', body: { id, title: id } })
        return id
      }
      const legacyRichtext = await mkLegacy('fmt-legacy-richtext.latex')
      seedYjsContent(dbPath, legacyRichtext, ydoc => { ydoc.getXmlFragment('default').insert(0, [new Y.XmlText('hello')]) })

      const legacyLatex = await mkLegacy('fmt-legacy-latex-slides-deck')
      seedYjsContent(dbPath, legacyLatex, ydoc => { ydoc.getText('latex-source').insert(0, '\\documentclass{article}') })

      const legacySlides = await mkLegacy('fmt-legacy-slides.docx')
      seedYjsContent(dbPath, legacySlides, ydoc => { ydoc.getMap('slide-pages').set('first', 0) })

      const legacyEmpty = await mkLegacy('fmt-legacy-empty')
      // data stays NULL — never written.

      const legacyAmbiguous = await mkLegacy('fmt-legacy-ambiguous')
      seedYjsContent(dbPath, legacyAmbiguous, ydoc => {
        ydoc.getXmlFragment('default').insert(0, [new Y.XmlText('rt')])
        ydoc.getText('latex-source').insert(0, '\\ambiguous')
      })

      const legacyCorrupt = await mkLegacy('fmt-legacy-corrupt')
      seedCorruptData(dbPath, legacyCorrupt)

      const rList = await api(httpBase, 'GET', '/api/documents', { token: 'owner-token' })
      const byId = Object.fromEntries((rList.json || []).map(d => [d.id, d]))

      record('N1 GET /api/documents 200 for owner', rList.status === 200, { status: rList.status })
      record('N2 v1 richtext document reports format=richtext despite misleading .latex-shaped id', byId[v1Richtext]?.format === 'richtext', byId[v1Richtext])
      record('N3 v1 latex document reports format=latex despite misleading "slides-deck" id', byId[v1Latex]?.format === 'latex', byId[v1Latex])
      record('N4 v1 slides document reports format=slides despite misleading .docx-shaped id', byId[v1Slides]?.format === 'slides', byId[v1Slides])
      record('N5 legacy richtext content classified format=richtext despite misleading .latex-shaped id', byId[legacyRichtext]?.format === 'richtext', byId[legacyRichtext])
      record('N6 legacy latex content classified format=latex despite misleading "slides-deck" id', byId[legacyLatex]?.format === 'latex', byId[legacyLatex])
      record('N7 legacy slides content classified format=slides despite misleading .docx-shaped id', byId[legacySlides]?.format === 'slides', byId[legacySlides])
      record('N8 legacy document with no content classified format=null (not a silent richtext default)', byId[legacyEmpty]?.format === null, byId[legacyEmpty])
      record('N9 legacy document with ambiguous (multi-shape) content classified format=null', byId[legacyAmbiguous]?.format === null, byId[legacyAmbiguous])
      record('N10 legacy document with corrupt/undecodable Yjs state classified format=null, no crash', rList.status === 200 && byId[legacyCorrupt]?.format === null, byId[legacyCorrupt])

      // --- classification must not mutate anything: same title, same raw
      // data bytes, same access_policy, same timestamps, before vs after.
      const beforeRow = readDbRow(dbPath, 'SELECT title, data, access_policy, created_at, updated_at FROM documents WHERE id = ?', legacyRichtext)
      await api(httpBase, 'GET', '/api/documents', { token: 'owner-token' })
      const afterRow = readDbRow(dbPath, 'SELECT title, data, access_policy, created_at, updated_at FROM documents WHERE id = ?', legacyRichtext)
      record('N11 listing does not mutate the legacy document it classifies (title/data/access_policy/timestamps unchanged)',
        beforeRow.title === afterRow.title &&
        Buffer.compare(beforeRow.data, afterRow.data) === 0 &&
        beforeRow.access_policy === afterRow.access_policy &&
        beforeRow.created_at === afterRow.created_at &&
        beforeRow.updated_at === afterRow.updated_at,
        { beforeRow: { ...beforeRow, data: undefined }, afterRow: { ...afterRow, data: undefined } })

      // Corrupt data itself must also be left exactly as-is (unlike
      // onLoadDocument's live-editing path, which deliberately clears
      // corrupt data on load — list/GET inspection must never do that).
      const corruptBefore = readDbRow(dbPath, 'SELECT data FROM documents WHERE id = ?', legacyCorrupt)
      record('N12 corrupt legacy data is left untouched by classification (not cleared, unlike the live-editing load path)',
        corruptBefore.data && corruptBefore.data.length === 6, { length: corruptBefore.data?.length })

      // --- response shape: existing fields preserved, no document bodies/
      // invitation proofs included.
      const sample = byId[legacyRichtext]
      record('N13 list row keeps existing fields (id/title/allow_anonymous/created_at/updated_at/expires_at) and adds format only',
        sample && 'id' in sample && 'title' in sample && 'allow_anonymous' in sample &&
        'created_at' in sample && 'updated_at' in sample && 'expires_at' in sample &&
        'format' in sample && !('data' in sample) && !('access_policy' in sample),
        sample)

      // --- cross-owner isolation: a different owner's GET must not see
      // these documents at all.
      const rIntruder = await api(httpBase, 'GET', '/api/documents', { token: 'intruder-token' })
      const intruderIds = new Set((rIntruder.json || []).map(d => d.id))
      record('N14 a different owner\'s GET /api/documents does not include these documents',
        rIntruder.status === 200 && !intruderIds.has(legacyRichtext) && !intruderIds.has(v1Richtext), { count: rIntruder.json?.length })

      // --- invitation holder (non-owner) must not be able to use this
      // endpoint at all — it stays owner-only, never granted via a
      // read/edit invitation credential.
      const { secret, secretHash } = randomSecret()
      const rInv = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(v1Richtext)}/invitations`, {
        token: 'owner-token', body: { operationId: 'op-fmt-inv', role: 'edit', secretHash },
      })
      const rViaInvite = await api(httpBase, 'GET', '/api/documents', { inviteAuth: inviteHttpHeader(rInv.json?.id, secret) })
      record('N15 an invitation credential cannot use GET /api/documents (list stays owner-only, not invitation-reachable)',
        rViaInvite.status === 401, rViaInvite)
    }

    // ================= O. SH04 hosted reading: Slides and LaTeX =================
    {
      const rCaps = await api(httpBase, 'GET', '/api/capabilities')
      record('O1 capabilities advertises slides+latex under hostedReaders (hostedEditors coverage is P1)',
        rCaps.status === 200 &&
        rCaps.json?.hostedReaders?.includes('slides') && rCaps.json?.hostedReaders?.includes('latex'),
        rCaps.json)

      // --- asset routes: served same-origin, correct content-type, real content.
      const rJs = await fetch(`${httpBase}/assets/slides/editor.js`)
      const jsBody = await rJs.text()
      record('O2 GET /assets/slides/editor.js -> 200, text/javascript, contains the reader export',
        rJs.status === 200 && /javascript/.test(rJs.headers.get('content-type') || '') && jsBody.includes('createSlideReader'),
        { status: rJs.status, contentType: rJs.headers.get('content-type'), length: jsBody.length })

      const rCss = await fetch(`${httpBase}/assets/slides/editor.css`)
      const cssBody = await rCss.text()
      record('O3 GET /assets/slides/editor.css -> 200, text/css, non-empty',
        rCss.status === 200 && /css/.test(rCss.headers.get('content-type') || '') && cssBody.length > 100,
        { status: rCss.status, contentType: rCss.headers.get('content-type'), length: cssBody.length })

      const rLicense = await fetch(`${httpBase}/assets/slides/LICENSE`)
      const licenseBody = await rLicense.text()
      record('O4 GET /assets/slides/LICENSE -> 200, text/plain, non-empty',
        rLicense.status === 200 && /text\/plain/.test(rLicense.headers.get('content-type') || '') && licenseBody.length > 100,
        { status: rLicense.status, contentType: rLicense.headers.get('content-type'), length: licenseBody.length })

      // --- create v1 slides + latex documents, with read invitations.
      const mkV1 = async (id, format, operationId) => {
        const r = await api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body: { id, format, operationId } })
        return r.json?.id
      }
      const slidesDocId = await mkV1('sh04-slides-' + randomBytes(4).toString('hex'), 'slides', 'op-sh04-slides')
      const latexDocId  = await mkV1('sh04-latex-'  + randomBytes(4).toString('hex'), 'latex',  'op-sh04-latex')

      const mkReadInvite = async (docId, opId) => {
        const { secret, secretHash } = randomSecret()
        const r = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(docId)}/invitations`, {
          token: 'owner-token', body: { operationId: opId, role: 'read', secretHash },
        })
        return { id: r.json?.id, secret }
      }
      const mkEditInvite = async (docId, opId) => {
        const { secret, secretHash } = randomSecret()
        const r = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(docId)}/invitations`, {
          token: 'owner-token', body: { operationId: opId, role: 'edit', secretHash },
        })
        return { id: r.json?.id, secret }
      }

      const slidesRead = await mkReadInvite(slidesDocId, 'op-sh04-slides-read')
      const latexRead  = await mkReadInvite(latexDocId,  'op-sh04-latex-read')

      // --- resolve reports the correct format, and leaks no owner/secret fields.
      const rResolveSlides = await api(httpBase, 'GET', `/api/v1/invitations/${slidesRead.id}/resolve`, { inviteAuth: inviteHttpHeader(slidesRead.id, slidesRead.secret) })
      record('O5 resolve for slides read invitation reports document.format=slides', rResolveSlides.status === 200 && rResolveSlides.json?.document?.format === 'slides', rResolveSlides.json)
      const rResolveLatex = await api(httpBase, 'GET', `/api/v1/invitations/${latexRead.id}/resolve`, { inviteAuth: inviteHttpHeader(latexRead.id, latexRead.secret) })
      record('O6 resolve for latex read invitation reports document.format=latex', rResolveLatex.status === 200 && rResolveLatex.json?.document?.format === 'latex', rResolveLatex.json)
      const resolveKeys = Object.keys(rResolveSlides.json || {}).sort()
      record('O7 resolve response for a new-format document exposes only the documented fields (no owner/secret leakage)',
        resolveKeys.join(',') === ['contractVersion', 'document', 'hostedEditingEnabled', 'role', 'wsUrl'].sort().join(','),
        resolveKeys)

      // --- WS: seed real production-shaped content as the owner (active writer), then
      // prove a passive read-only holder can sync it, and that an edit (mutation) attempt
      // from a read-role connection has no effect on persisted state.
      const ownerSlides = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
      ownerSlides.conn.ydoc.getMap('slide-pages').set('first', 0)
      ownerSlides.conn.ydoc.getMap('slide-objects').set('obj1', { id: 'obj1', kind: 'text' })
      await sleep(400)

      const readerSlides = await tryConnectAndSync(wsBase, { name: slidesDocId, token: wsInviteToken(slidesRead.id, slidesRead.secret), mode: 'read' })
      record('O8 passive slides read invitation syncs real slide-pages/slide-objects content',
        ownerSlides.synced && readerSlides.synced &&
        readerSlides.conn.ydoc.getMap('slide-pages').get('first') === 0 &&
        readerSlides.conn.ydoc.getMap('slide-objects').get('obj1')?.kind === 'text',
        { ownerSynced: ownerSlides.synced, readerSynced: readerSlides.synced })

      // Malicious write attempt on the read-only connection: Yjs applies it locally but it
      // must never reach the server/persist — verified via a fresh owner observer afterward.
      readerSlides.conn.ydoc.getMap('slide-pages').set('injected', 999)
      await sleep(500)
      closeConn(readerSlides.conn)
      closeConn(ownerSlides.conn)
      const obsSlides = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
      record('O9 read-role mutation attempt on slides document never persisted',
        obsSlides.synced && obsSlides.conn.ydoc.getMap('slide-pages').get('injected') === undefined,
        { injected: obsSlides.conn.ydoc.getMap('slide-pages').get('injected') })
      closeConn(obsSlides.conn)

      const ownerLatex = await tryConnectAndSync(wsBase, { name: latexDocId, token: 'owner-token', mode: 'edit' })
      ownerLatex.conn.ydoc.getText('latex-source').insert(0, '\\documentclass{article}\\begin{document}Hi\\end{document}')
      await sleep(400)
      const readerLatex = await tryConnectAndSync(wsBase, { name: latexDocId, token: wsInviteToken(latexRead.id, latexRead.secret), mode: 'read' })
      record('O10 passive latex read invitation syncs the live latex-source text verbatim',
        ownerLatex.synced && readerLatex.synced &&
        readerLatex.conn.ydoc.getText('latex-source').toString() === '\\documentclass{article}\\begin{document}Hi\\end{document}',
        { content: readerLatex.conn.ydoc.getText('latex-source').toString() })
      closeConn(readerLatex.conn)
      closeConn(ownerLatex.conn)

      // --- read-to-edit escalation: a read-role invitation on either new format requesting
      // mode=edit must be refused outright, exactly like the existing richtext G-series cases.
      const rcSlidesEscalate = connect(wsBase, { name: slidesDocId, token: wsInviteToken(slidesRead.id, slidesRead.secret), mode: 'edit' })
      let slidesEscalateAuthFailed = false
      rcSlidesEscalate.provider.on('authenticationFailed', () => { slidesEscalateAuthFailed = true })
      const slidesEscalateSynced = await waitUntil(() => rcSlidesEscalate.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(rcSlidesEscalate)
      record('O11 read-role invitation on slides document requesting mode=edit is refused outright',
        !slidesEscalateSynced && slidesEscalateAuthFailed, { slidesEscalateSynced, slidesEscalateAuthFailed })

      const rcLatexEscalate = connect(wsBase, { name: latexDocId, token: wsInviteToken(latexRead.id, latexRead.secret), mode: 'edit' })
      let latexEscalateAuthFailed = false
      rcLatexEscalate.provider.on('authenticationFailed', () => { latexEscalateAuthFailed = true })
      const latexEscalateSynced = await waitUntil(() => rcLatexEscalate.provider.isSynced, { timeoutMs: 1500 })
      await sleep(300)
      closeConn(rcLatexEscalate)
      record('O12 read-role invitation on latex document requesting mode=edit is refused outright',
        !latexEscalateSynced && latexEscalateAuthFailed, { latexEscalateSynced, latexEscalateAuthFailed })

      // --- an edit-role invitation on a new format: the protocol itself must allow a genuine
      // mode=edit request through, exactly as it does for richtext, regardless of what the
      // hosted viewer/editor's own client-side logic happens to request (see O15/O16 below for
      // the shell/CSP check; see section P for the hosted editor's own write/persistence path).
      const slidesEdit = await mkEditInvite(slidesDocId, 'op-sh04-slides-edit')
      const rcSlidesEdit = await tryConnectAndSync(wsBase, { name: slidesDocId, token: wsInviteToken(slidesEdit.id, slidesEdit.secret), mode: 'edit' })
      rcSlidesEdit.conn.ydoc.getMap('slide-pages').set('editedByInvite', true)
      await sleep(400)
      closeConn(rcSlidesEdit.conn)
      const obsSlidesEdit = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
      record('O13 edit-role invitation on slides document can edit over the raw WS protocol',
        rcSlidesEdit.synced && obsSlidesEdit.synced && obsSlidesEdit.conn.ydoc.getMap('slide-pages').get('editedByInvite') === true,
        { editedByInvite: obsSlidesEdit.conn.ydoc.getMap('slide-pages').get('editedByInvite') })
      closeConn(obsSlidesEdit.conn)

      // --- an edit-role invitation requesting mode=read (as the hosted Slides/LaTeX read-only
      // viewer always does) must be downgraded to read-only, never silently editable.
      const rcSlidesEditAsRead = await tryConnectAndSync(wsBase, { name: slidesDocId, token: wsInviteToken(slidesEdit.id, slidesEdit.secret), mode: 'read' })
      rcSlidesEditAsRead.conn.ydoc.getMap('slide-pages').set('shouldNotPersist', true)
      await sleep(500)
      closeConn(rcSlidesEditAsRead.conn)
      const obsSlidesEditAsRead = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
      record('O14 edit-role invitation requesting mode=read (the hosted viewer\'s own request) is downgraded to read-only, cannot write',
        rcSlidesEditAsRead.synced && obsSlidesEditAsRead.synced && obsSlidesEditAsRead.conn.ydoc.getMap('slide-pages').get('shouldNotPersist') === undefined,
        { shouldNotPersist: obsSlidesEditAsRead.conn.ydoc.getMap('slide-pages').get('shouldNotPersist') })
      closeConn(obsSlidesEditAsRead.conn)

      // --- /share landing shell: non-disclosing (parity with K1/K2) and carries the
      // updated CSP (script-src 'self' for the same-origin reader module, img-src data: for
      // base64 slide images), still worker-src 'none' since the reader never spawns a worker.
      const rShareSlides = await fetch(`${httpBase}/share/${slidesRead.id}`)
      const shareSlidesHtml = await rShareSlides.text()
      const cspSlides = rShareSlides.headers.get('content-security-policy') || ''
      record('O15 /share shell for a slides invitation is 200, non-disclosing, with the extended CSP',
        rShareSlides.status === 200 && !shareSlidesHtml.includes(slidesDocId) &&
        /script-src[^;]*'self'/.test(cspSlides) && /img-src\s+data:/.test(cspSlides) && /worker-src\s+'none'/.test(cspSlides),
        { status: rShareSlides.status, csp: cspSlides })

      const rShareLatex = await fetch(`${httpBase}/share/${latexRead.id}`)
      const cspLatex = rShareLatex.headers.get('content-security-policy') || ''
      record('O16 /share shell for a latex invitation also carries the extended CSP',
        rShareLatex.status === 200 && /script-src[^;]*'self'/.test(cspLatex) && /img-src\s+data:/.test(cspLatex),
        { status: rShareLatex.status, csp: cspLatex })

      // --- hostedEditingEnabled gates only the hosted /share EDITOR surface (see section P) —
      // it must never affect hosted READING, which stays available regardless of its value.
      await api(httpBase, 'PATCH', `/api/v1/documents/${encodeURIComponent(slidesDocId)}`, { token: 'owner-token', body: { hostedEditingEnabled: false } })
      const rResolveSlidesDisabled = await api(httpBase, 'GET', `/api/v1/invitations/${slidesRead.id}/resolve`, { inviteAuth: inviteHttpHeader(slidesRead.id, slidesRead.secret) })
      const readerSlidesStillWorks = await tryConnectAndSync(wsBase, { name: slidesDocId, token: wsInviteToken(slidesRead.id, slidesRead.secret), mode: 'read' })
      record('O17 hostedEditingEnabled=false on a slides document is reported truthfully and does not block hosted reading',
        rResolveSlidesDisabled.json?.hostedEditingEnabled === false && readerSlidesStillWorks.synced,
        { hostedEditingEnabled: rResolveSlidesDisabled.json?.hostedEditingEnabled, readerSynced: readerSlidesStillWorks.synced })
      closeConn(readerSlidesStillWorks.conn)

      // ---- silent revocation: a PASSIVE slides reader (never sends a message of its own, per
      // H5's rationale) must be force-closed within the proactive revalidation interval, while
      // an INDEPENDENT ACTIVE WRITER (the owner) keeps editing throughout — proving the passive
      // connection truly stops receiving updates, not merely that its own next message is refused.
      {
        const slidesPassive = await mkReadInvite(slidesDocId, 'op-sh04-slides-passive')
        const { conn: passiveReader, synced: passiveSynced } = await tryConnectAndSync(wsBase, { name: slidesDocId, token: wsInviteToken(slidesPassive.id, slidesPassive.secret), mode: 'read' })
        let passiveClosed = false, passiveCloseEvent = null
        passiveReader.provider.on('close', (e) => { passiveClosed = true; passiveCloseEvent = e })

        const activeWriter = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
        activeWriter.conn.ydoc.getMap('slide-pages').set('beforeRevoke', true)
        await sleep(400)
        const sawBeforeRevoke = passiveReader.ydoc.getMap('slide-pages').get('beforeRevoke') === true

        await api(httpBase, 'DELETE', `/api/v1/invitations/${slidesPassive.id}`, { token: 'owner-token' })

        // Keep the active writer producing updates throughout the wait, so a passive
        // reader that was (incorrectly) still subscribed would have something to receive.
        // The proactive revalidation close is bounded by the interval, not instant, so a
        // write sent mid-wait may legitimately still arrive before the close actually
        // fires — that's not a leak. The real proof is: once passiveClosed is confirmed
        // true, the connection is structurally gone, so a write sent *after* that point
        // can never arrive, timing-independent.
        activeWriter.conn.ydoc.getMap('slide-pages').set('duringWait1', true)
        await sleep(2000)
        activeWriter.conn.ydoc.getMap('slide-pages').set('duringWait2', true)
        await sleep(4000) // total > 5000ms proactive revalidation interval — passiveClosed must be true by now

        activeWriter.conn.ydoc.getMap('slide-pages').set('afterClose', true)
        await sleep(500)
        const sawAfterCloseUpdate = passiveReader.ydoc.getMap('slide-pages').get('afterClose') === true

        record('O18 passive slides reader force-closed after revoke despite never sending a message, and receives nothing sent after the close is confirmed',
          passiveSynced && sawBeforeRevoke && passiveClosed && !sawAfterCloseUpdate && passiveCloseEvent?.event?.reason?.includes('revoked'),
          { passiveSynced, sawBeforeRevoke, passiveClosed, sawAfterCloseUpdate, reason: passiveCloseEvent?.event?.reason })

        closeConn(passiveReader)
        closeConn(activeWriter.conn)
      }

      // ---- silent expiry: same proactive-closure proof, for latex, via document-level expiry
      // rather than invitation revocation (covering the other invalidation path per the request).
      {
        const latexPassive = await mkReadInvite(latexDocId, 'op-sh04-latex-passive')
        const { conn: passiveReader, synced: passiveSynced } = await tryConnectAndSync(wsBase, { name: latexDocId, token: wsInviteToken(latexPassive.id, latexPassive.secret), mode: 'read' })
        let passiveClosed = false, passiveCloseEvent = null
        passiveReader.provider.on('close', (e) => { passiveClosed = true; passiveCloseEvent = e })

        const activeWriter = await tryConnectAndSync(wsBase, { name: latexDocId, token: 'owner-token', mode: 'edit' })
        activeWriter.conn.ydoc.getText('latex-source').insert(0, 'BEFORE-EXPIRE ')
        await sleep(400)
        const sawBeforeExpire = passiveReader.ydoc.getText('latex-source').toString().includes('BEFORE-EXPIRE')

        await api(httpBase, 'PATCH', `/api/v1/documents/${encodeURIComponent(latexDocId)}`, { token: 'owner-token', body: { expiresAt: now() - 10 } })

        // See O18's comment: a mid-wait write can legitimately still arrive before the
        // bounded proactive close actually fires. The real proof is a write sent after
        // passiveClosed is confirmed true, which can never arrive.
        activeWriter.conn.ydoc.getText('latex-source').insert(0, 'DURING-WAIT-1 ')
        await sleep(2000)
        activeWriter.conn.ydoc.getText('latex-source').insert(0, 'DURING-WAIT-2 ')
        await sleep(4000)

        activeWriter.conn.ydoc.getText('latex-source').insert(0, 'AFTER-CLOSE ')
        await sleep(500)
        const sawAfterCloseUpdate = passiveReader.ydoc.getText('latex-source').toString().includes('AFTER-CLOSE')

        record('O19 passive latex reader force-closed after its document expires, and receives nothing sent after the close is confirmed',
          passiveSynced && sawBeforeExpire && passiveClosed && !sawAfterCloseUpdate,
          { passiveSynced, sawBeforeExpire, passiveClosed, sawAfterCloseUpdate, reason: passiveCloseEvent?.event?.reason })

        closeConn(passiveReader)
        closeConn(activeWriter.conn)
      }
    }

    // ================= P. SH04 hosted editing: Slides and LaTeX =================
    {
      const mkV1 = async (id, format, operationId) => {
        const r = await api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body: { id, format, operationId } })
        return r.json?.id
      }
      const mkEditInvite = async (docId, opId) => {
        const { secret, secretHash } = randomSecret()
        const r = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(docId)}/invitations`, {
          token: 'owner-token', body: { operationId: opId, role: 'edit', secretHash },
        })
        return { id: r.json?.id, secret }
      }

      // --- P1/P2: capabilities + resolve must report hosted editing truthfully for the new formats.
      const rCaps = await api(httpBase, 'GET', '/api/capabilities')
      record('P1 capabilities advertises slides+latex under hostedEditors (hosted editing implemented)',
        rCaps.status === 200 && rCaps.json?.hostedEditors?.includes('slides') && rCaps.json?.hostedEditors?.includes('latex'),
        rCaps.json)

      const slidesDocId = await mkV1('sh04e-slides-' + randomBytes(4).toString('hex'), 'slides', 'op-sh04e-slides')
      const latexDocId  = await mkV1('sh04e-latex-'  + randomBytes(4).toString('hex'), 'latex',  'op-sh04e-latex')
      const slidesEdit = await mkEditInvite(slidesDocId, 'op-sh04e-slides-edit')
      const latexEdit  = await mkEditInvite(latexDocId,  'op-sh04e-latex-edit')

      const rResolveSlidesEdit = await api(httpBase, 'GET', `/api/v1/invitations/${slidesEdit.id}/resolve`, { inviteAuth: inviteHttpHeader(slidesEdit.id, slidesEdit.secret) })
      record('P2 resolve for a slides edit invitation reports role=edit and hostedEditingEnabled=true (default)',
        rResolveSlidesEdit.status === 200 && rResolveSlidesEdit.json?.role === 'edit' && rResolveSlidesEdit.json?.hostedEditingEnabled === true,
        rResolveSlidesEdit.json)

      // --- P3: write-persistence over the exact protocol path the hosted editor itself uses
      // (an edit-role invitation token, mode=edit — see openSharedDocument's validation in
      // assets/slides/editor.js and latexEditorModuleScript in api.js). The browser-side DOM/JS
      // binding that turns a mouse-drag or textarea diff into these same Yjs mutations was
      // verified manually in a real browser this phase; this proves the underlying protocol path
      // it rides on persists correctly, repeatably, in the regression harness.
      const slidesHosted = await tryConnectAndSync(wsBase, { name: slidesDocId, token: wsInviteToken(slidesEdit.id, slidesEdit.secret), mode: 'edit' })
      const obj = new Y.Map()
      for (const [k, v] of Object.entries({ kind: 'shape', slide: 'one', x: 10, y: 20, width: 100, height: 50, rotation: 0 })) obj.set(k, v)
      slidesHosted.conn.ydoc.getMap('slide-objects').set('hostedObj', obj)
      slidesHosted.conn.ydoc.getMap('slide-pages').set('one', 0)
      await sleep(400)
      closeConn(slidesHosted.conn)
      const obsSlidesHosted = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
      record('P3a hosted-editor-path write (edit-role invitation, mode=edit) to slide-objects persists',
        slidesHosted.synced && obsSlidesHosted.synced && obsSlidesHosted.conn.ydoc.getMap('slide-objects').get('hostedObj')?.get('rotation') === 0,
        { persisted: obsSlidesHosted.conn.ydoc.getMap('slide-objects').get('hostedObj')?.toJSON() })
      closeConn(obsSlidesHosted.conn)

      const latexHosted = await tryConnectAndSync(wsBase, { name: latexDocId, token: wsInviteToken(latexEdit.id, latexEdit.secret), mode: 'edit' })
      latexHosted.conn.ydoc.getText('latex-source').insert(0, '\\section{Hosted edit}')
      await sleep(400)
      closeConn(latexHosted.conn)
      const obsLatexHosted = await tryConnectAndSync(wsBase, { name: latexDocId, token: 'owner-token', mode: 'edit' })
      record('P3b hosted-editor-path write (edit-role invitation, mode=edit) to latex-source persists',
        latexHosted.synced && obsLatexHosted.synced && obsLatexHosted.conn.ydoc.getText('latex-source').toString() === '\\section{Hosted edit}',
        { content: obsLatexHosted.conn.ydoc.getText('latex-source').toString() })
      closeConn(obsLatexHosted.conn)

      // --- P4: concurrent multi-session edits must merge via Yjs CRDT semantics, never clobber
      // each other — the server-side guarantee the hosted editor's client-side diff/transact
      // bindings (verified manually in-browser this phase, including LaTeX's common-prefix/suffix
      // diff) depend on. Two independent edit-role connections editing concurrently, uncoordinated.
      const slidesA = await tryConnectAndSync(wsBase, { name: slidesDocId, token: wsInviteToken(slidesEdit.id, slidesEdit.secret), mode: 'edit' })
      const slidesB = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
      slidesA.conn.ydoc.getMap('slide-objects').set('concurrentA', { from: 'A' })
      slidesB.conn.ydoc.getMap('slide-pages').set('concurrentB', 7)
      await sleep(500)
      closeConn(slidesA.conn)
      closeConn(slidesB.conn)
      const obsSlidesConcurrent = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
      record('P4a concurrent edits from two independent hosted-editor-path connections (different keys) both persist',
        obsSlidesConcurrent.synced &&
        obsSlidesConcurrent.conn.ydoc.getMap('slide-objects').get('concurrentA')?.from === 'A' &&
        obsSlidesConcurrent.conn.ydoc.getMap('slide-pages').get('concurrentB') === 7,
        { concurrentA: obsSlidesConcurrent.conn.ydoc.getMap('slide-objects').get('concurrentA'), concurrentB: obsSlidesConcurrent.conn.ydoc.getMap('slide-pages').get('concurrentB') })
      closeConn(obsSlidesConcurrent.conn)

      const latexA = await tryConnectAndSync(wsBase, { name: latexDocId, token: wsInviteToken(latexEdit.id, latexEdit.secret), mode: 'edit' })
      const latexB = await tryConnectAndSync(wsBase, { name: latexDocId, token: 'owner-token', mode: 'edit' })
      const baseLen = latexA.conn.ydoc.getText('latex-source').toString().length
      latexA.conn.ydoc.getText('latex-source').insert(0, 'PREFIX-')
      latexB.conn.ydoc.getText('latex-source').insert(baseLen, '-SUFFIX')
      await sleep(500)
      closeConn(latexA.conn)
      closeConn(latexB.conn)
      const obsLatexConcurrent = await tryConnectAndSync(wsBase, { name: latexDocId, token: 'owner-token', mode: 'edit' })
      const mergedLatex = obsLatexConcurrent.conn.ydoc.getText('latex-source').toString()
      record('P4b concurrent edits from two independent hosted-editor-path connections (prepend + append) both merge, neither clobbers the other',
        obsLatexConcurrent.synced && mergedLatex.startsWith('PREFIX-') && mergedLatex.endsWith('-SUFFIX') && mergedLatex.includes('\\section{Hosted edit}'),
        { mergedLatex })
      closeConn(obsLatexConcurrent.conn)

      // --- P5: mid-session revocation must force-close an ACTIVE hosted-editing connection too,
      // not only a passive reader (O18/O19 already prove the passive case for these formats;
      // this proves the same for a connection that is itself actively sending edits).
      const slidesActiveEdit = await mkEditInvite(slidesDocId, 'op-sh04e-slides-active-revoke')
      const { conn: activeEditor, synced: activeSynced } = await tryConnectAndSync(wsBase, { name: slidesDocId, token: wsInviteToken(slidesActiveEdit.id, slidesActiveEdit.secret), mode: 'edit' })
      let activeClosed = false, activeCloseEvent = null
      activeEditor.provider.on('close', (e) => { activeClosed = true; activeCloseEvent = e })
      activeEditor.ydoc.getMap('slide-pages').set('beforeRevoke2', true)
      await sleep(300)

      await api(httpBase, 'DELETE', `/api/v1/invitations/${slidesActiveEdit.id}`, { token: 'owner-token' })

      // The active editor keeps trying to edit after revocation — beforeHandleMessage must
      // reject/close on the very next message it sends, not just the proactive passive-timer path.
      activeEditor.ydoc.getMap('slide-pages').set('afterRevokeAttempt', true)
      await sleep(2000)
      activeEditor.ydoc.getMap('slide-pages').set('afterRevokeAttempt2', true)
      await sleep(4000) // > proactive revalidation interval either way

      closeConn(activeEditor)
      const obsActiveRevoke = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
      record('P5 an ACTIVE hosted-editing connection (edit-role, sending real edits) is force-closed on revocation and its post-revoke edit attempts never persist',
        activeSynced && activeClosed &&
        obsActiveRevoke.conn.ydoc.getMap('slide-pages').get('beforeRevoke2') === true &&
        obsActiveRevoke.conn.ydoc.getMap('slide-pages').get('afterRevokeAttempt') === undefined &&
        obsActiveRevoke.conn.ydoc.getMap('slide-pages').get('afterRevokeAttempt2') === undefined,
        { activeSynced, activeClosed, reason: activeCloseEvent?.event?.reason,
          beforeRevoke2: obsActiveRevoke.conn.ydoc.getMap('slide-pages').get('beforeRevoke2'),
          afterRevokeAttempt: obsActiveRevoke.conn.ydoc.getMap('slide-pages').get('afterRevokeAttempt'),
          afterRevokeAttempt2: obsActiveRevoke.conn.ydoc.getMap('slide-pages').get('afterRevokeAttempt2') })
      closeConn(obsActiveRevoke.conn)

      // --- P6: hostedEditingEnabled=false gates only the client-side /share editor-vs-reader
      // decision (mount() in api.js) — it must never affect the underlying WS protocol, exactly
      // as J1/J2 already establish for richtext. Documented explicitly for slides/latex since that
      // is the new hosted-editing surface this phase adds.
      await api(httpBase, 'PATCH', `/api/v1/documents/${encodeURIComponent(slidesDocId)}`, { token: 'owner-token', body: { hostedEditingEnabled: false } })
      const rResolveDisabled = await api(httpBase, 'GET', `/api/v1/invitations/${slidesEdit.id}/resolve`, { inviteAuth: inviteHttpHeader(slidesEdit.id, slidesEdit.secret) })
      const stillEditable = await tryConnectAndSync(wsBase, { name: slidesDocId, token: wsInviteToken(slidesEdit.id, slidesEdit.secret), mode: 'edit' })
      stillEditable.conn.ydoc.getMap('slide-pages').set('editedWhileDisabled', true)
      await sleep(400)
      closeConn(stillEditable.conn)
      const obsDisabled = await tryConnectAndSync(wsBase, { name: slidesDocId, token: 'owner-token', mode: 'edit' })
      record('P6 hostedEditingEnabled=false is reported truthfully and never blocks the underlying WS edit protocol (only gates the client-side hosted editor UI, unverifiable via this HTTP/WS harness)',
        rResolveDisabled.json?.hostedEditingEnabled === false &&
        stillEditable.synced && obsDisabled.conn.ydoc.getMap('slide-pages').get('editedWhileDisabled') === true,
        { hostedEditingEnabled: rResolveDisabled.json?.hostedEditingEnabled, edited: obsDisabled.conn.ydoc.getMap('slide-pages').get('editedWhileDisabled') })
      closeConn(obsDisabled.conn)

      console.log('NOTE: the client-side suppression of the hosted Slides/LaTeX editor UI when hostedEditingEnabled=false (mount() in api.js, shareBootstrapScript) is NOT exercised by this harness, same limitation as J\'s NOTE for richtext — only the resolve API field (P6) and the protocol-level edit path are verified here.')
    }

    // ================= Q. Multi-file LaTeX projects =================
    {
      const mkLatexV1 = async (id, operationId, seed) => {
        const body = { id, format: 'latex', operationId }
        if (seed !== undefined) body.seed = seed
        return api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body })
      }
      const mkEditInviteQ = async (docId, opId) => {
        const { secret, secretHash } = randomSecret()
        const r = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(docId)}/invitations`, {
          token: 'owner-token', body: { operationId: opId, role: 'edit', secretHash },
        })
        return { id: r.json?.id, secret }
      }
      const mkReadInviteQ = async (docId, opId) => {
        const { secret, secretHash } = randomSecret()
        const r = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(docId)}/invitations`, {
          token: 'owner-token', body: { operationId: opId, role: 'read', secretHash },
        })
        return { id: r.json?.id, secret }
      }
      // Mirrors latex-project-yjs.js's readLatexProjectSnapshot, read directly off a synced
      // Y.Doc (the same shapes the vendored client-side module reads/writes).
      const readProjectSnapshot = (ydoc) => {
        const metadata = ydoc.getMap('latex-project')
        const files = ydoc.getMap('latex-files')
        const rows = []
        files.forEach((entry, id) => rows.push({ id, path: entry.get('path'), source: entry.get('source').toString(), removed: entry.get('removed') ?? false }))
        return { schemaVersion: metadata.get('schemaVersion'), mainFileId: metadata.get('mainFileId'), files: rows }
      }

      const seedTwoFiles = {
        schemaVersion: 1,
        mainFileId: 'main',
        files: [
          { id: 'main', path: 'main.tex', source: '\\documentclass{article}\n\\begin{document}\nHello\n\\end{document}\n' },
          { id: 'chap1', path: 'chapter1.tex', source: '\\section{One}\n' },
        ],
      }

      // --- Q1: seeded creation persists through a fresh connection. No connection for this id
      // has ever existed before this point, so loading it is a simulated reopen/restart — the
      // server loads straight from the `data` BLOB written atomically at creation, never from an
      // in-memory cache.
      const qDoc1Id = 'docs/latexproj-' + randomBytes(4).toString('hex')
      const rQ1 = await mkLatexV1(qDoc1Id, 'op-q1', seedTwoFiles)
      record('Q1 create latex v1 document with a multi-file seed -> 201', rQ1.status === 201 && rQ1.json?.id === qDoc1Id, rQ1)

      const qObs1 = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      const qSnap1 = readProjectSnapshot(qObs1.conn.ydoc)
      closeConn(qObs1.conn)
      record('Q1b seed persists through creation + fresh connection (simulated reopen): schemaVersion/mainFileId/files match',
        qObs1.synced && qSnap1.schemaVersion === 1 && qSnap1.mainFileId === 'main' &&
        qSnap1.files.length === 2 &&
        qSnap1.files.find(f => f.id === 'main')?.source.includes('Hello') &&
        qSnap1.files.find(f => f.id === 'chap1')?.source === '\\section{One}\n',
        qSnap1)

      // --- Q2: idempotent identical replay (same operationId, same seed) -> 200, unchanged.
      const rQ2 = await mkLatexV1(qDoc1Id, 'op-q1', seedTwoFiles)
      record('Q2 identical replay (same operationId + same seed) -> 200, same document', rQ2.status === 200 && rQ2.json?.id === qDoc1Id, rQ2)

      // --- Q3: same operationId, different seed -> 409 (the seed hash is folded into the
      // idempotency check, so a seed change is treated as a parameter conflict).
      const rQ3 = await mkLatexV1(qDoc1Id, 'op-q1', { ...seedTwoFiles, mainFileId: 'chap1' })
      record('Q3 same operationId, different seed -> 409 conflict', rQ3.status === 409, rQ3)

      // --- Q4: invalid seeds are rejected (400) before any row is written.
      const invalidSeeds = [
        { label: 'bad filename', seed: { schemaVersion: 1, mainFileId: 'main', files: [{ id: 'main', path: 'not-a-tex-file.txt', source: 'x' }] } },
        { label: 'duplicate path', seed: { schemaVersion: 1, mainFileId: 'a', files: [{ id: 'a', path: 'same.tex', source: 'x' }, { id: 'b', path: 'same.tex', source: 'y' }] } },
        { label: 'oversized file', seed: { schemaVersion: 1, mainFileId: 'main', files: [{ id: 'main', path: 'main.tex', source: 'x'.repeat(200001) }] } },
        { label: 'missing mainFile', seed: { schemaVersion: 1, mainFileId: 'ghost', files: [{ id: 'main', path: 'main.tex', source: 'x' }] } },
        { label: 'main file removed', seed: { schemaVersion: 1, mainFileId: 'main', files: [{ id: 'main', path: 'main.tex', source: 'x', removed: true }] } },
        { label: 'bad version', seed: { schemaVersion: 2, mainFileId: 'main', files: [{ id: 'main', path: 'main.tex', source: 'x' }] } },
      ]
      for (const [i, { label, seed }] of invalidSeeds.entries()) {
        const id = 'docs/latexproj-invalid-' + i + '-' + randomBytes(4).toString('hex')
        const r = await mkLatexV1(id, 'op-q4-' + i, seed)
        const rOwnerCheck = await api(httpBase, 'GET', `/api/v1/documents/${encodeURIComponent(id)}`, { token: 'owner-token' })
        record(`Q4 invalid seed (${label}) -> 400, no row written`,
          r.status === 400 && typeof r.json?.error?.code === 'string' && rOwnerCheck.status === 404,
          { r, rOwnerCheck })
      }

      // --- Q5: two participants, independent files, concurrent edits merge independently
      // (each picks its own local activeId/file to edit, uncoordinated).
      const qEdit = await mkEditInviteQ(qDoc1Id, 'op-q5-edit')
      const qA = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: wsInviteToken(qEdit.id, qEdit.secret), mode: 'edit' })
      const qB = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      qA.conn.ydoc.getMap('latex-files').get('main').get('source').insert(5, 'A-')
      qB.conn.ydoc.getMap('latex-files').get('chap1').get('source').insert(0, 'B-')
      await sleep(500)
      closeConn(qA.conn); closeConn(qB.conn)
      const qObs5 = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      const qSnap5 = readProjectSnapshot(qObs5.conn.ydoc)
      record('Q5 concurrent edits to two different files by two participants both persist independently',
        qObs5.synced &&
        qSnap5.files.find(f => f.id === 'main')?.source.includes('A-') &&
        qSnap5.files.find(f => f.id === 'chap1')?.source.startsWith('B-'),
        qSnap5)

      // --- Q6: concurrent edits to the SAME file merge via Yjs CRDT, neither clobbers the other.
      const chap1Len = qObs5.conn.ydoc.getMap('latex-files').get('chap1').get('source').toString().length
      closeConn(qObs5.conn)
      const qEdit2 = await mkEditInviteQ(qDoc1Id, 'op-q6-edit')
      const qC = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: wsInviteToken(qEdit2.id, qEdit2.secret), mode: 'edit' })
      const qD = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      qC.conn.ydoc.getMap('latex-files').get('chap1').get('source').insert(0, 'PREFIX-')
      qD.conn.ydoc.getMap('latex-files').get('chap1').get('source').insert(chap1Len, '-SUFFIX')
      await sleep(500)
      closeConn(qC.conn); closeConn(qD.conn)
      const qObs6 = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      const chap1Merged = qObs6.conn.ydoc.getMap('latex-files').get('chap1').get('source').toString()
      record('Q6 concurrent edits to the SAME file (prepend + append) merge, neither clobbers the other',
        qObs6.synced && chap1Merged.startsWith('PREFIX-') && chap1Merged.endsWith('-SUFFIX') && chap1Merged.includes('B-'),
        { chap1Merged })

      // --- Q7: structural operations (rename / main-file change / remove-vs-concurrent-edit /
      // restore / duplicate-path-still-visible) round-trip over the raw WS protocol exactly as
      // applyLatexProjectOperation would mutate them (direct Y.Map mutation here, mirroring what
      // the vendored controller does client-side — this harness tests the wire shapes, not the
      // controller module itself, which was verified manually in a real browser).
      qObs6.conn.ydoc.transact(() => {
        qObs6.conn.ydoc.getMap('latex-files').get('chap1').set('path', 'chapter-one-renamed.tex')
      })
      await sleep(300)
      const qEdit3 = await mkEditInviteQ(qDoc1Id, 'op-q7-edit')
      const qE = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: wsInviteToken(qEdit3.id, qEdit3.secret), mode: 'edit' })
      // Remove-the-old-main (with a replacement main) concurrently with an independent
      // connection's edit of a different, still-active file.
      qObs6.conn.ydoc.transact(() => {
        qObs6.conn.ydoc.getMap('latex-files').get('main').set('removed', true)
        qObs6.conn.ydoc.getMap('latex-project').set('mainFileId', 'chap1')
      })
      qE.conn.ydoc.getMap('latex-files').get('chap1').get('source').insert(0, 'CONCURRENT-')
      await sleep(500)
      closeConn(qObs6.conn); closeConn(qE.conn)
      const qObs7 = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      const qSnap7 = readProjectSnapshot(qObs7.conn.ydoc)
      record('Q7a remote rename + remove-the-old-main (with replacement) survive and are visible to a fresh connection',
        qObs7.synced &&
        qSnap7.mainFileId === 'chap1' &&
        qSnap7.files.find(f => f.id === 'main')?.removed === true &&
        qSnap7.files.find(f => f.id === 'chap1')?.path === 'chapter-one-renamed.tex',
        qSnap7)
      record('Q7b remove-of-one-file does not clobber a concurrent edit to a different (still-active) file',
        !!qSnap7.files.find(f => f.id === 'chap1')?.source.startsWith('CONCURRENT-'),
        { chap1: qSnap7.files.find(f => f.id === 'chap1') })

      // restore-after-remove: bring 'main' back.
      qObs7.conn.ydoc.transact(() => {
        qObs7.conn.ydoc.getMap('latex-files').get('main').set('removed', false)
      })
      await sleep(300)
      closeConn(qObs7.conn)
      const qObs7c = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      const qSnap7c = readProjectSnapshot(qObs7c.conn.ydoc)
      record('Q7c restore-after-remove: a previously-removed file can be brought back and is visible to a fresh connection',
        qSnap7c.files.find(f => f.id === 'main')?.removed === false, qSnap7c)

      // duplicate-path-still-visible: a structural conflict (two active files sharing a path,
      // the kind validateLatexProjectFiles({allowNameConflicts:true}) tolerates mid-edit) still
      // round-trips over raw Yjs unrepaired — conflict *resolution* is a client/UI concern, never
      // a server-side invariant (same "UI disabling is not authorization" principle: the server
      // never silently fixes or rejects it on the wire).
      const qEdit4 = await mkEditInviteQ(qDoc1Id, 'op-q7-dup')
      const qF = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: wsInviteToken(qEdit4.id, qEdit4.secret), mode: 'edit' })
      qF.conn.ydoc.getMap('latex-files').get('main').set('path', 'chapter-one-renamed.tex')
      await sleep(400)
      closeConn(qF.conn)
      const qObs7d = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      const qSnap7d = readProjectSnapshot(qObs7d.conn.ydoc)
      closeConn(qObs7d.conn)
      const activeDupPaths = qSnap7d.files.filter(f => !f.removed).map(f => f.path.toLowerCase())
      record('Q7d a duplicate-path conflict between two active files round-trips over the wire unrepaired (server never silently fixes it)',
        activeDupPaths.filter(p => p === 'chapter-one-renamed.tex').length === 2, qSnap7d)

      // --- Q8: hosted policy for multi-file projects — mode=read cannot mutate latex-files
      // (same mode-reduction mechanism as B1/legacy), and revocation during an open multi-file
      // EDIT session force-closes it (mirrors P5's active-revoke proof, applied to the
      // latex-files/latex-project structures instead of slide-objects).
      const qReadInv = await mkReadInviteQ(qDoc1Id, 'op-q8-read')
      const qReadConn = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: wsInviteToken(qReadInv.id, qReadInv.secret), mode: 'read' })
      qReadConn.conn.ydoc.getMap('latex-files').get('chap1').get('source').insert(0, 'SHOULD-NOT-PERSIST-')
      await sleep(400)
      closeConn(qReadConn.conn)
      const qObs8 = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      const chap1AfterReadAttempt = qObs8.conn.ydoc.getMap('latex-files').get('chap1').get('source').toString()
      closeConn(qObs8.conn)
      record('Q8a a read-role (mode=read) connection cannot mutate the multi-file project state',
        qReadConn.synced && qObs8.synced && !chap1AfterReadAttempt.includes('SHOULD-NOT-PERSIST-'),
        { chap1AfterReadAttempt })

      const qActiveEdit = await mkEditInviteQ(qDoc1Id, 'op-q8-active-revoke')
      const { conn: qActiveEditor, synced: qActiveSynced } = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: wsInviteToken(qActiveEdit.id, qActiveEdit.secret), mode: 'edit' })
      let qActiveClosed = false
      qActiveEditor.provider.on('close', () => { qActiveClosed = true })
      qActiveEditor.ydoc.getMap('latex-files').get('chap1').get('source').insert(0, 'BEFORE-REVOKE-')
      await sleep(300)
      await api(httpBase, 'DELETE', `/api/v1/invitations/${qActiveEdit.id}`, { token: 'owner-token' })
      qActiveEditor.ydoc.getMap('latex-files').get('chap1').get('source').insert(0, 'AFTER-REVOKE-')
      await sleep(6000) // > proactive revalidation interval either way
      closeConn(qActiveEditor)
      const qObs8b = await tryConnectAndSync(wsBase, { name: qDoc1Id, token: 'owner-token', mode: 'edit' })
      const chap1AfterRevoke = qObs8b.conn.ydoc.getMap('latex-files').get('chap1').get('source').toString()
      closeConn(qObs8b.conn)
      record('Q8b an ACTIVE hosted-editing connection on a multi-file project is force-closed on revocation and its post-revoke edits never persist',
        qActiveSynced && qActiveClosed && chap1AfterRevoke.includes('BEFORE-REVOKE-') && !chap1AfterRevoke.includes('AFTER-REVOKE-'),
        { qActiveSynced, qActiveClosed, chap1AfterRevoke })

      // --- Q9: legacy regression — creating a latex v1 document with NO seed must never
      // auto-seed a multi-file project structure; the legacy single-`latex-source` path stays
      // exactly as it was before this phase.
      const qLegacyId = 'docs/latexlegacy-' + randomBytes(4).toString('hex')
      const rQLegacy = await mkLatexV1(qLegacyId, 'op-q9')
      record('Q9a creating a latex v1 document with no seed -> 201, unaffected', rQLegacy.status === 201, rQLegacy)
      const qLegacyConn = await tryConnectAndSync(wsBase, { name: qLegacyId, token: 'owner-token', mode: 'edit' })
      qLegacyConn.conn.ydoc.getText('latex-source').insert(0, '\\section{Still legacy}')
      await sleep(400)
      closeConn(qLegacyConn.conn)
      const qObs9 = await tryConnectAndSync(wsBase, { name: qLegacyId, token: 'owner-token', mode: 'edit' })
      record('Q9b a no-seed latex document never auto-gains a latex-project/latex-files share (legacy single-file path stays the one used)',
        qObs9.synced &&
        !qObs9.conn.ydoc.share.has('latex-project') && !qObs9.conn.ydoc.share.has('latex-files') &&
        qObs9.conn.ydoc.getText('latex-source').toString() === '\\section{Still legacy}',
        { shares: [...qObs9.conn.ydoc.share.keys()], content: qObs9.conn.ydoc.getText('latex-source').toString() })
      closeConn(qObs9.conn)

      console.log('NOTE: the client-side branching between the vendored multi-file project view (assets/latex-project/*.js: file tabs, New/Rename/Remove/Restore/Set-main controls) and the legacy single-file textarea/pre in latexReaderModuleScript/latexEditorModuleScript (api.js) is NOT exercised by this harness — only the underlying Yjs share shapes (Q1-Q9 above) and the already-format-agnostic WS protocol are verified here. The hosted UI itself was verified manually in a real browser; see the completion report.')

      // --- Q10: capabilities() advertises the new seed schema version — wired in last, per the
      // plan's own sequencing, only after creation + hosted editor/reader work and all of the
      // above pass.
      const rQ10 = await api(httpBase, 'GET', '/api/capabilities')
      record('Q10 capabilities advertises latexProjectVersions: [1]',
        rQ10.status === 200 && Array.isArray(rQ10.json?.latexProjectVersions) && rQ10.json.latexProjectVersions.includes(1),
        rQ10.json)
    }

    // ================= R. document deletion (owner-only, invitation-v1 only) =================
    {
      const rDoc1Id = 'docs/delete-' + randomBytes(4).toString('hex')
      await api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body: { id: rDoc1Id, operationId: 'create-rdoc1' } })

      const rDelNonOwner = await api(httpBase, 'DELETE', `/api/v1/documents/${encodeURIComponent(rDoc1Id)}`, { token: 'intruder-token' })
      record('R1 non-owner DELETE -> 403, document untouched',
        rDelNonOwner.status === 403 && !!readDbRow(dbPath, 'SELECT id FROM documents WHERE id = ?', rDoc1Id),
        rDelNonOwner)

      const rDelOwner = await api(httpBase, 'DELETE', `/api/v1/documents/${encodeURIComponent(rDoc1Id)}`, { token: 'owner-token' })
      record('R2 owner DELETE -> 200, row actually removed',
        rDelOwner.status === 200 && rDelOwner.json?.deleted === true && !readDbRow(dbPath, 'SELECT id FROM documents WHERE id = ?', rDoc1Id),
        { rDelOwner: rDelOwner.json })

      const rDelAgain = await api(httpBase, 'DELETE', `/api/v1/documents/${encodeURIComponent(rDoc1Id)}`, { token: 'owner-token' })
      record('R3 deleting an already-gone id -> 404', rDelAgain.status === 404, rDelAgain)

      // legacy (non-invitation-v1) document: deletion via this route is refused outright,
      // not silently accepted — the ownership model for legacy docs (nullable owner, no
      // DID/namespace tracking for pre-migration rows) can't support an owner-only guarantee.
      seedLegacyDoc(dbPath, { id: 'legacy/delete-test', allowAnonymous: true, owner: 'test-owner', seedText: 'SEED' })
      const rDelLegacy = await api(httpBase, 'DELETE', '/api/v1/documents/legacy%2Fdelete-test', { token: 'owner-token' })
      record('R4 DELETE on a legacy (non-invitation-v1) document -> 409, left untouched',
        rDelLegacy.status === 409 && !!readDbRow(dbPath, 'SELECT id FROM documents WHERE id = ?', 'legacy/delete-test'),
        rDelLegacy)

      // cascade: deleting the document must also remove every invitation that pointed at
      // it — nothing should be left able to resolve against a document that's gone.
      const rDoc2Id = 'docs/delete-' + randomBytes(4).toString('hex')
      await api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body: { id: rDoc2Id, operationId: 'create-rdoc2' } })
      const { secret: rSecret, secretHash: rHash } = randomSecret()
      const rInv = await api(httpBase, 'POST', `/api/v1/documents/${encodeURIComponent(rDoc2Id)}/invitations`, {
        token: 'owner-token', body: { operationId: 'op-r-cascade', role: 'read', secretHash: rHash },
      })
      await api(httpBase, 'DELETE', `/api/v1/documents/${encodeURIComponent(rDoc2Id)}`, { token: 'owner-token' })
      const rResolveAfterDelete = await api(httpBase, 'GET', `/api/v1/invitations/${rInv.json.id}/resolve`, { inviteAuth: inviteHttpHeader(rInv.json.id, rSecret) })
      record('R5 deleting a document cascade-deletes its invitations (resolve -> 404, row itself gone)',
        rResolveAfterDelete.status === 404 && !readDbRow(dbPath, 'SELECT id FROM invitations WHERE id = ?', rInv.json.id),
        rResolveAfterDelete)

      // live-session enforcement: an open editing WS connection on the document being
      // deleted must be force-closed by the DELETE route itself (server.closeConnections),
      // not left to linger until the connection's own next message/interval check — and the
      // row must still be gone afterward (not resurrected by that session's own pending
      // store), confirming the close actually wins the race against this test's short wait.
      const rDoc3Id = 'docs/delete-' + randomBytes(4).toString('hex')
      await api(httpBase, 'POST', '/api/v1/documents', { token: 'owner-token', body: { id: rDoc3Id, operationId: 'create-rdoc3' } })
      const { conn: rLiveConn, synced: rLiveSynced } = await tryConnectAndSync(wsBase, { name: rDoc3Id, token: 'owner-token', mode: 'edit' })
      let rLiveClosed = false
      rLiveConn.provider.on('close', () => { rLiveClosed = true })
      const rDelLive = await api(httpBase, 'DELETE', `/api/v1/documents/${encodeURIComponent(rDoc3Id)}`, { token: 'owner-token' })
      await waitUntil(() => rLiveClosed, { timeoutMs: 2000 })
      rLiveConn.socket.shouldConnect = false // stop it from auto-reconnecting before we check the row below
      await sleep(200)
      record('R6 DELETE force-closes a live editing session on the document, and the row stays deleted',
        rLiveSynced && rDelLive.status === 200 && rLiveClosed && !readDbRow(dbPath, 'SELECT id FROM documents WHERE id = ?', rDoc3Id),
        { rDelLive: rDelLive.json, rLiveClosed })
      closeConn(rLiveConn)
    }

  } finally {
    await stopServerGracefully(child)
    await sleep(150)
    stub.kill('SIGTERM')
    fs.rmSync(dataDir, { recursive: true, force: true })
  }

  const failed = results.filter(r => !r.pass)
  console.log('\n==================== SUMMARY ====================')
  console.log(`${results.length - failed.length}/${results.length} passed`)
  if (failed.length) {
    console.log('FAILED:')
    for (const f of failed) console.log(`  - ${f.name}`, JSON.stringify(f.detail))
  }
  fs.writeFileSync(path.join(HERE, 'sh03-out.json'), JSON.stringify({ results }, null, 2))
  process.exit(failed.length ? 1 : 0)
}

main().catch(e => { console.error('HARNESS FAILURE:', e); process.exit(1) })
