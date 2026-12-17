// Throwaway TLS-terminating proxy, used only to give a disposable local
// collab instance a real https/wss origin (production CSP hard-codes
// connect-src to wss: regardless of configured scheme, so a plain-http
// backend can't be driven by a real browser without this). Not part of
// the app; lives in the session scratchpad.
import https from 'node:https'
import http from 'node:http'
import net from 'node:net'
import fs from 'node:fs'

const [, , tlsPortArg, backendPortArg] = process.argv
const TLS_PORT = parseInt(tlsPortArg)
const BACKEND_PORT = parseInt(backendPortArg)

const options = {
  key: fs.readFileSync(new URL('./key.pem', import.meta.url)),
  cert: fs.readFileSync(new URL('./cert.pem', import.meta.url)),
}

const server = https.createServer(options, (req, res) => {
  const proxyReq = http.request({
    host: '127.0.0.1', port: BACKEND_PORT, method: req.method, path: req.url, headers: req.headers,
  }, proxyRes => {
    res.writeHead(proxyRes.statusCode, proxyRes.headers)
    proxyRes.pipe(res)
  })
  req.pipe(proxyReq)
  proxyReq.on('error', () => res.destroy())
})

server.on('upgrade', (req, socket, head) => {
  const backend = net.connect(BACKEND_PORT, '127.0.0.1', () => {
    const lines = [`${req.method} ${req.url} HTTP/1.1`]
    for (const [k, v] of Object.entries(req.headers)) {
      if (Array.isArray(v)) v.forEach(vv => lines.push(`${k}: ${vv}`))
      else lines.push(`${k}: ${v}`)
    }
    backend.write(lines.join('\r\n') + '\r\n\r\n')
    if (head && head.length) backend.write(head)
    backend.pipe(socket)
    socket.pipe(backend)
  })
  backend.on('error', () => socket.destroy())
  socket.on('error', () => backend.destroy())
})

server.listen(TLS_PORT, '127.0.0.1', () => {
  console.log(`TLS_PROXY_LISTENING ${TLS_PORT}`)
})
