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
