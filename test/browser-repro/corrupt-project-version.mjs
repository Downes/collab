// Connects to a disposable collab backend (see run.mjs) as the owner via
// the real @hocuspocus/provider client (already a package.json
// devDependency, used by sh03-tests.mjs too), joins an existing multi-file
// LaTeX project doc, and sets metadata schemaVersion to an unsupported
// value - simulating a corrupt/unsupported project for the "shares exist
// but mount throws" browser error-path check. One-shot: connects, waits
// for sync, mutates, exits. Run with cwd=collab app root (see README.md):
//   node test/browser-repro/corrupt-project-version.mjs <wsUrl> <docId> <ownerToken>
import { HocuspocusProvider, HocuspocusProviderWebsocket } from '@hocuspocus/provider'
import WebSocket from 'ws'
import * as Y from 'yjs'

const [, , wsUrl, docId, token] = process.argv

const ydoc = new Y.Doc()
const websocketProvider = new HocuspocusProviderWebsocket({
  url: wsUrl,
  WebSocketPolyfill: WebSocket,
})
const provider = new HocuspocusProvider({
  websocketProvider,
  name: docId,
  document: ydoc,
  token,
  onSynced() {
    const metadata = ydoc.getMap('latex-project')
    ydoc.transact(() => {
      metadata.set('schemaVersion', 99)
    })
    setTimeout(() => { provider.destroy(); process.exit(0) }, 800)
  },
})

setTimeout(() => { console.error('TIMEOUT'); process.exit(1) }, 10000)
