// Isolated auth-boundary fixture for SH03 regression tests. Stands in for a
// real kvstore's GET /auth/verify endpoint (the opaque-token fallback path in
// auth.js's verifyIdentity()). Fakes only the network boundary; verifyIdentity()
// itself, resolveNamespace(), ownsDocument(), and everything in grants.js runs
// real code. /users/<u>/did.json intentionally 404s for every user so
// resolveNamespace() falls back to qualifiedId (did:web:<host>:users:<user>) —
// exercising the same fallback path SH01a's stub already relied on.
import http from 'node:http'

const PORT = parseInt(process.argv[2] || '0')

const TOKENS = {
  'owner-token':    'owner-user',
  'intruder-token': 'intruder-user',
  'test-auth-token': 'sh01a-test-user', // kept for ported SH01a regression cases
}

const server = http.createServer((req, res) => {
  if (req.url.startsWith('/auth/verify')) {
    const auth = req.headers['authorization'] || ''
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : null
    const username = token && TOKENS[token]
    if (!username) {
      res.writeHead(401, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: 'Invalid token' }))
      return
    }
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ username }))
    return
  }
  res.writeHead(404)
  res.end()
})

server.listen(PORT, '127.0.0.1', () => {
  console.log(`STUB_KVSTORE_LISTENING ${server.address().port}`)
})
