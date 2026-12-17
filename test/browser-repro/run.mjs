// Orchestrates a disposable local collab instance (real server.js, real
// vendored assets/latex-project/*.js, temp SQLite DB) behind the throwaway
// TLS proxy, seeds a multi-file LaTeX project + edit & read invitations,
// and prints the /share URLs for manual/agent-browser verification of the
// hosted multi-file LaTeX initialization path. Never touches live data/.
// See README.md in this directory for prerequisites (key.pem/cert.pem) and
// the exact regression this is meant to catch.
import { spawn } from 'node:child_process'
import net from 'node:net'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const COLLAB_DIR = path.resolve(HERE, '..', '..')
const SCRATCH = HERE

for (const f of ['key.pem', 'cert.pem']) {
  if (!fs.existsSync(path.join(SCRATCH, f))) {
    console.error(`Missing ${f} in ${SCRATCH} — see README.md for the openssl command to generate a throwaway cert.`)
    process.exit(1)
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.listen(0, '127.0.0.1', () => { const p = srv.address().port; srv.close(() => resolve(p)) })
    srv.on('error', reject)
  })
}

function waitForPort(port, host = '127.0.0.1', timeoutMs = 10000) {
  const start = Date.now()
  return new Promise((resolve, reject) => {
    (function attempt() {
      const sock = net.connect(port, host)
      sock.once('connect', () => { sock.destroy(); resolve() })
      sock.once('error', () => {
        sock.destroy()
        if (Date.now() - start > timeoutMs) reject(new Error(`timeout waiting for ${host}:${port}`))
        else setTimeout(attempt, 100)
      })
    })()
  })
}

async function main() {
  const kvstorePort = await freePort()
  const backendPort = await freePort()
  const tlsPort = await freePort()

  const stub = spawn(process.execPath, ['test/sh03-stub-kvstore.mjs', String(kvstorePort)], {
    cwd: COLLAB_DIR, stdio: ['ignore', 'pipe', 'pipe'],
  })
  await waitForPort(kvstorePort)
  const kvstoreUrl = `http://127.0.0.1:${kvstorePort}`

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'collab-latex-init-repro-'))
  const wsUrl = `wss://127.0.0.1:${tlsPort}`

  const server = spawn(process.execPath, ['server.js'], {
    cwd: COLLAB_DIR,
    env: {
      ...process.env, PORT: String(backendPort), DATA_DIR: dataDir,
      KVSTORE_URL: kvstoreUrl, ADMIN_USERNAMES: '', SERVER_WS_URL: wsUrl,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let serverOut = '', serverErr = ''
  server.stdout.on('data', d => { serverOut += d })
  server.stderr.on('data', d => { serverErr += d })
  await waitForPort(backendPort)

  const proxy = spawn(process.execPath, ['tls-proxy.mjs', String(tlsPort), String(backendPort)], {
    cwd: SCRATCH, stdio: ['ignore', 'pipe', 'pipe'],
  })
  await waitForPort(tlsPort)

  const base = `https://127.0.0.1:${tlsPort}`
  const insecureFetch = (url, opts) => fetch(url, { ...opts, dispatcher: undefined })

  // Node's fetch rejects the self-signed cert by default; disable TLS
  // verification for this throwaway disposable-instance setup script only.
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'

  async function api(method, p, { token, body } = {}) {
    const headers = {}
    if (token) headers['Authorization'] = `Bearer ${token}`
    if (body !== undefined) headers['Content-Type'] = 'application/json'
    const res = await insecureFetch(base + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined })
    let json = null
    try { json = await res.json() } catch {}
    return { status: res.status, json }
  }

  const ownerToken = 'owner-token'
  const docId = 'repro-latex-init-' + Date.now()

  const seed = {
    schemaVersion: 1,
    mainFileId: 'main',
    files: [
      { id: 'main', path: 'main.tex', source: '\\documentclass{article}\\begin{document}\\section{Intro}Hello from main.\\input{chapter}\\end{document}' },
      { id: 'chapter', path: 'chapter.tex', source: '\\section{Chapter One}Body text.' },
      { id: 'removed', path: 'removed-notes.tex', source: 'should not appear', removed: true },
    ],
  }

  const create = await api('POST', '/api/v1/documents', {
    token: ownerToken,
    body: { id: docId, format: 'latex', hostedEditingEnabled: true, operationId: 'op-create-' + docId, seed },
  })
  if (create.status !== 201 && create.status !== 200) {
    console.error('CREATE_FAILED', create.status, JSON.stringify(create.json))
    process.exit(1)
  }

  async function makeInvitation(role) {
    const secretBytes = crypto.getRandomValues(new Uint8Array(32))
    const secretB64url = Buffer.from(secretBytes).toString('base64url')
    const hashBuf = await crypto.subtle.digest('SHA-256', secretBytes)
    const secretHash = Buffer.from(hashBuf).toString('base64url')
    const inv = await api('POST', `/api/v1/documents/${encodeURIComponent(docId)}/invitations`, {
      token: ownerToken,
      body: { operationId: 'op-invite-' + role + '-' + docId, role, secretHash },
    })
    if (inv.status !== 201 && inv.status !== 200) {
      console.error('INVITE_FAILED', role, inv.status, JSON.stringify(inv.json))
      process.exit(1)
    }
    const invitationId = inv.json.id || inv.json.invitation?.id
    return `${base}/share/${encodeURIComponent(invitationId)}#key=${secretB64url}`
  }

  const editUrl = await makeInvitation('edit')
  const readUrl = await makeInvitation('read')

  console.log('REPRO_READY')
  console.log('EDIT_URL ' + editUrl)
  console.log('READ_URL ' + readUrl)
  console.log('DOC_ID ' + docId)
  console.log('PIDS', { stub: stub.pid, server: server.pid, proxy: proxy.pid })

  process.on('SIGTERM', cleanup)
  process.on('SIGINT', cleanup)
  function cleanup() {
    try { server.kill('SIGTERM') } catch {}
    try { stub.kill('SIGTERM') } catch {}
    try { proxy.kill('SIGTERM') } catch {}
    try { fs.rmSync(dataDir, { recursive: true, force: true }) } catch {}
    process.exit(0)
  }

  server.on('exit', (code) => {
    if (code !== null && code !== 0) {
      console.error('SERVER_EXITED', code, serverErr.slice(-2000))
    }
  })

  // Idle — this process is meant to be kept running in the background while
  // a browser drives the printed URLs; clean up via SIGTERM.
}

main().catch(e => { console.error('FATAL', e); process.exit(1) })
