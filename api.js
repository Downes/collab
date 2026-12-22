import { db } from './db.js'
import { verifyIdentity, resolveUserDid, resolveNamespace, ownsDocument, defaultKvstoreUrl, kvHostShort } from './auth.js'
import { handleAdminSettingsRoutes, isAdmin, getSetting, SettingField } from './admin_settings.js'
import { randomBytes } from 'crypto'
import { readFileSync } from 'fs'
import {
  CONTRACT_VERSION, capabilities, parseHttpAuthorization,
  createDocumentV1, getDocumentForOwner, getDocumentForInvitation, patchDocumentV1,
  deleteDocumentV1,
  createInvitation, listInvitations, getInvitationForOwner, revokeInvitation,
  resolveInvitation,
} from './grants.js'
import { API_DOC_MARKDOWN, renderApiDocHtml } from './api-docs.js'
import { classifyLegacyFormat } from './format-classifier.js'

// Set once at startup by server.js (handleRequest here is itself wired in as
// server.js's onRequest hook, so this is the only direction that avoids a
// circular import). Used only to force-close any live WS connections to a
// document right before it's deleted — see deleteDocumentV1's own comment.
let hocuspocusServer = null
export function setHocuspocusServer(instance) { hocuspocusServer = instance }

const PORT          = parseInt(process.env.PORT  || '3003')
const SERVER_WS_URL = process.env.SERVER_WS_URL || 'wss://collab.mooc.ca'
const KVSTORE_URL_ENV_DEFAULT = process.env.KVSTORE_URL || 'https://kvstore.mooc.ca'

// KVSTORE_URL must match the `iss` that kvstore puts in its tokens, which is
// always its public HTTPS address. An internal Docker address (e.g.
// http://kvstore:5000) saves fine but then locks every admin out with 403,
// including out of this settings page (incident 2026-12-22), so refuse it.
function validatePublicHttpsUrl (value) {
  let url
  try {
    url = new URL(String(value).trim())
  } catch {
    return 'must be a valid URL'
  }
  if (url.protocol !== 'https:') return 'must be an https:// URL (the public kvstore address)'
  const host = url.hostname
  if (!host.includes('.') || host === 'localhost' || host.endsWith('.localhost') ||
      /^[\d.]+$/.test(host) || host.startsWith('[')) {
    return 'must use a public hostname, not an internal Docker name, localhost or IP address'
  }
  if (url.username || url.password || url.search || url.hash) return 'must be a plain address, with no credentials, query or fragment'
  return null
}

const SETTINGS_SCHEMA = [
  new SettingField(
    'ENABLED', 'Enabled', 'boolean', false, null,
    "When off, this server's HTTP API (everything except /admin/settings) " +
    'returns 503. Independent of WS_ENABLED below, which gates the ' +
    'real-time editing WebSocket protocol.',
  ),
  new SettingField(
    'WS_ENABLED', 'Real-time editing enabled', 'boolean', false, null,
    'When off, new WebSocket (Hocuspocus) connections are rejected — ' +
    'existing open editing sessions are not forcibly dropped. Independent ' +
    'of ENABLED above, which gates the HTTP API.',
  ),
  new SettingField(
    'KVSTORE_URL', 'KVStore URL', 'url', false, validatePublicHttpsUrl,
    'Opaque (pre-migration) token fallback verification target, and the sole ' +
    'trusted admin issuer. Must be the public HTTPS URL of this kvstore ' +
    "instance, not an internal Docker address — a real JWT's own iss claim " +
    'is what gets verified for ordinary auth (open to any issuer, no ' +
    'allowlist), so this setting only matters for opaque tokens and for ' +
    'deciding which issuer is trusted to grant admin rights.',
  ),
]
const SETTINGS_DEFAULTS = { ENABLED: 'true', WS_ENABLED: 'true', KVSTORE_URL: KVSTORE_URL_ENV_DEFAULT }

// Hosted Slides reader assets (reused CList renderer, read-only integration
// — see /share/{invitationId}'s mount() below). Loaded once at startup;
// served as static same-origin assets so the /share landing shell's CSP
// never needs to allow a third-party script/style origin for this.
const SLIDES_EDITOR_JS   = readFileSync(new URL('./assets/slides/editor.js', import.meta.url))
const SLIDES_EDITOR_CSS  = readFileSync(new URL('./assets/slides/editor.css', import.meta.url))
const SLIDES_LICENSE_TXT = readFileSync(new URL('./assets/slides/LICENSE', import.meta.url))

// Multi-file LaTeX project modules, vendored verbatim from CList's
// js/editors/shared/ (see /srv/apps/collab/CLAUDE.md for provenance/hashes).
// Pure ES modules, no bundling needed — served same-origin so the /share
// shell's CSP ('self') covers them without a third-party script origin.
const LATEX_PROJECT_ASSET_NAMES = [
  'latex-project-contract.js',
  'latex-project-yjs.js',
  'latex-project-operations.js',
  'latex-project-controller.js',
  'latex-project-view.js',
  'keyed-part-list.js',
  'collaborative-part-selection.js',
]
const LATEX_PROJECT_ASSETS = Object.fromEntries(
  LATEX_PROJECT_ASSET_NAMES.map(name => [name, readFileSync(new URL(`./assets/latex-project/${name}`, import.meta.url))])
)

// ADMIN_USERNAMES stays issuer-gated even though ordinary auth is now open to
// any issuer: an admin check means "this specific person, as vouched for by
// an instance I trust," not "anyone who can mint a matching username" on
// some other kvstore. KVSTORE_URL is DB-overridable here (see schema above),
// so this can't just defer to admin_settings.js's own bare-username isAdmin().
function isAdminIdentity(identity) {
  return isAdmin(identity.username) && identity.iss === defaultKvstoreUrl()
}

async function requireAdmin(request) {
  const authHeader = request.headers['authorization'] || ''
  const token = authHeader.replace(/^Bearer\s+/i, '').trim()
  const result = await verifyIdentity(token)
  if (!result.ok) return { username: null, err: { status: 401, body: { error: result.message } } }
  const identity = result.identity
  if (!isAdminIdentity(identity)) return { username: null, err: { status: 403, body: { error: 'forbidden' } } }
  return { username: identity.username, err: null }
}

// SH03: owner-authenticated account Bearer token, discriminated from an
// invitation credential before any identity verification call (an
// invitation must never reach verifyIdentity/kvstore — contract §4).
async function requireOwnerAccount(request) {
  const authHeader = request.headers['authorization'] || ''
  const parsed = parseHttpAuthorization(authHeader)
  if (parsed.kind !== 'account') {
    return { namespace: null, err: { status: 401, body: { error: 'owner account Bearer token required' } } }
  }
  const result = await verifyIdentity(parsed.token)
  if (!result.ok) return { namespace: null, err: { status: 401, body: { error: result.message } } }
  const namespace = await resolveNamespace(result.identity)
  return { namespace, err: null }
}

// SH03: the TipTap + Hocuspocus hosted rich-text editing/reading path,
// shared verbatim by the legacy /doc/... route and the new /share/<id>
// invitation route (contract: "adapt the existing rich-text hosted path to
// grants" rather than duplicating it). Reads runtime config from
// window.__collabConfig, which each caller sets up differently: /doc knows
// id/title/role server-side at request time; /share only learns them after
// the client resolves the invitation using the URL fragment secret.
function editorModuleScript() {
  return `
    import { Editor }        from 'https://esm.sh/@tiptap/core@2'
    import StarterKit        from 'https://esm.sh/@tiptap/starter-kit@2'
    import Collaboration     from 'https://esm.sh/@tiptap/extension-collaboration@2'
    import Link              from 'https://esm.sh/@tiptap/extension-link@2'
    import { HocuspocusProvider } from 'https://esm.sh/@hocuspocus/provider@2'
    import * as Y            from 'https://esm.sh/yjs@13'

    const cfg = window.__collabConfig

    const w1 = ['cat','crow','dawn','dusk','fox','frost','gold','jade','lake','moon','oak','pine','rain','reef','rose','sage','star','sun','tree','wolf']
    const w2 = ['brook','burn','crest','fall','field','gate','hill','house','land','light','ridge','rise','side','stone','vale','watch','way','wood','croft','moor']
    const _hashUser = new URLSearchParams(location.hash.replace(/^#/, '')).get('user')
    let myName  = (_hashUser && _hashUser.trim()) || w1[Math.random() * w1.length | 0] + w2[Math.random() * w2.length | 0]
    const HUES  = ['#e06c75','#98c379','#e5c07b','#61afef','#c678dd','#56b6c2','#d19a66','#be5046']
    const myColor = HUES[Math.floor(Math.random() * HUES.length)]

    const ydoc = new Y.Doc()
    const provider = new HocuspocusProvider({
      url:        cfg.wsUrl,
      name:       cfg.id,
      document:   ydoc,
      token:      cfg.token,
      parameters: cfg.parameters || {},
      onStatus: ({ status }) => {
        const s = document.getElementById('collab-status')
        if (s) s.textContent = status
      },
      onAuthenticationFailed: () => {
        const s = document.getElementById('collab-status')
        if (s) s.textContent = 'Authentication required — this document is not publicly accessible.'
      },
    })

    const myId = provider.awareness.clientID
    provider.awareness.setLocalStateField('user', { name: myName, color: myColor })
    const myNameInput = document.getElementById('my-name')
    if (myNameInput) myNameInput.value = myName

    function renderPresence() {
      const list = document.getElementById('presence-list')
      if (!list) return
      list.textContent = ''
      const entries = [...provider.awareness.getStates().entries()].filter(([, s]) => s.user)
      if (!entries.length) {
        const none = document.createElement('span')
        none.style.color = '#aaa'
        none.textContent = 'no one else here yet'
        list.appendChild(none)
        return
      }
      entries.forEach(([uid, s], i) => {
        if (i > 0) list.appendChild(document.createTextNode(' '))
        const safeColor = /^#[0-9a-f]{3,6}$/i.test(s.user.color || '') ? s.user.color : '#888888'
        const span = document.createElement('span')
        span.className = 'presence-dot' + (uid === myId ? ' is-me' : '')
        span.style.background = safeColor
        span.textContent = s.user.name || 'Anonymous'
        list.appendChild(span)
      })
    }
    provider.awareness.on('change', renderPresence)
    provider.on('connect', renderPresence)

    function applyName(raw) {
      const name = raw.trim()
      if (!name) return
      myName = name
      provider.awareness.setLocalStateField('user', { name: myName, color: myColor })
    }
    if (myNameInput) {
      const nameSetBtn = document.getElementById('name-set')
      if (nameSetBtn) nameSetBtn.addEventListener('click', () => applyName(myNameInput.value))
      myNameInput.addEventListener('keydown', e => { if (e.key === 'Enter') applyName(myNameInput.value) })
    }

    const editor = new Editor({
      element:    document.getElementById('tiptap-editor'),
      editable:   cfg.isEditable,
      extensions: [
        StarterKit.configure({ history: false }),
        Collaboration.configure({ document: ydoc }),
        Link.configure({ openOnClick: !cfg.isEditable, validate: href => /^https?:\\/\\//i.test(href) }),
      ],
    })

    if (cfg.isEditable) {
      function updateToolbar() {
        document.querySelectorAll('#format-toolbar button').forEach(btn => {
          const c = btn.dataset.cmd
          const active =
            c === 'bold'       ? editor.isActive('bold') :
            c === 'italic'     ? editor.isActive('italic') :
            c === 'strike'     ? editor.isActive('strike') :
            c === 'h1'         ? editor.isActive('heading', { level: 1 }) :
            c === 'h2'         ? editor.isActive('heading', { level: 2 }) :
            c === 'bullet'     ? editor.isActive('bulletList') :
            c === 'ordered'    ? editor.isActive('orderedList') :
            c === 'blockquote' ? editor.isActive('blockquote') :
            c === 'link'       ? editor.isActive('link') : false
          btn.classList.toggle('is-active', active)
        })
      }
      editor.on('selectionUpdate', updateToolbar)
      editor.on('transaction', updateToolbar)
      document.querySelectorAll('#format-toolbar button').forEach(btn => {
        btn.addEventListener('mousedown', e => {
          e.preventDefault()
          const c = btn.dataset.cmd
          if      (c === 'bold')       editor.chain().focus().toggleBold().run()
          else if (c === 'italic')     editor.chain().focus().toggleItalic().run()
          else if (c === 'strike')     editor.chain().focus().toggleStrike().run()
          else if (c === 'h1')         editor.chain().focus().toggleHeading({ level: 1 }).run()
          else if (c === 'h2')         editor.chain().focus().toggleHeading({ level: 2 }).run()
          else if (c === 'bullet')     editor.chain().focus().toggleBulletList().run()
          else if (c === 'ordered')    editor.chain().focus().toggleOrderedList().run()
          else if (c === 'blockquote') editor.chain().focus().toggleBlockquote().run()
          else if (c === 'link') {
            const bar = document.getElementById('link-bar')
            const inp = document.getElementById('link-url')
            inp.value = editor.getAttributes('link').href || ''
            inp.style.borderColor = '#ccc'
            document.getElementById('link-err').style.display = 'none'
            bar.style.display = 'flex'
            inp.focus(); inp.select()
          }
        })
      })
      function applyLinkBar() {
        const inp = document.getElementById('link-url')
        const url = inp.value.trim()
        if (url === '') {
          editor.chain().focus().unsetLink().run()
          document.getElementById('link-bar').style.display = 'none'
        } else if (/^https?:\\/\\//i.test(url)) {
          editor.chain().focus().extendMarkRange('link').setLink({ href: url }).run()
          document.getElementById('link-bar').style.display = 'none'
        } else {
          inp.style.borderColor = '#c00'
          document.getElementById('link-err').style.display = 'inline'
        }
      }
      document.getElementById('link-apply').addEventListener('click', applyLinkBar)
      document.getElementById('link-remove').addEventListener('click', () => {
        editor.chain().focus().unsetLink().run()
        document.getElementById('link-bar').style.display = 'none'
      })
      document.getElementById('link-cancel').addEventListener('click', () => {
        document.getElementById('link-bar').style.display = 'none'
      })
      document.getElementById('link-url').addEventListener('keydown', e => {
        if (e.key === 'Enter') { e.preventDefault(); applyLinkBar() }
        if (e.key === 'Escape') document.getElementById('link-bar').style.display = 'none'
      })
    }
  `
}

// SH04: hosted read-only Slides viewer, mounted for info.document.format
// === 'slides' in mount() below. Reuses CList's own reader/presentation
// renderer unmodified (served same-origin from /assets/slides/editor.js) —
// never instantiates the editor, never mutates the Yjs document. Always
// connects with parameters.mode = 'read' regardless of the invitation's
// actual role, so an edit-role invitation never silently gains an editable
// surface in this viewer (see shareBootstrapScript's mount()).
function slidesReaderModuleScript() {
  return `
    import { createSlideReader } from '/assets/slides/editor.js'
    import { HocuspocusProvider } from 'https://esm.sh/@hocuspocus/provider@2'
    import * as Y from 'https://esm.sh/yjs@13'

    const cfg = window.__collabConfig

    fetch('/assets/slides/editor.css').then(r => r.text()).then(text => {
      const style = document.createElement('style')
      style.textContent = text
      document.head.appendChild(style)
    })

    const ydoc = new Y.Doc()
    let closed = false

    function setStatus(text) {
      const s = document.getElementById('collab-status')
      if (s) s.textContent = text
    }

    const reader = createSlideReader(document.getElementById('slides-reader'), {
      document: ydoc,
      Y,
      onError: setStatus,
    })

    const provider = new HocuspocusProvider({
      url:        cfg.wsUrl,
      name:       cfg.id,
      document:   ydoc,
      token:      cfg.token,
      parameters: cfg.parameters || {},
      onStatus: ({ status }) => setStatus(status),
      onAuthenticationFailed: () => {
        setStatus('Access denied — this invitation may have been revoked or expired.')
        teardown()
      },
    })

    function teardown() {
      if (closed) return
      closed = true
      reader.destroy()
      provider.destroy()
    }
    window.addEventListener('pagehide', teardown)
  `
}

// Hosted Slides EDITING, mounted for info.document.format === 'slides' in
// mount() below when the resolved role is editable (edit + hostedEditingEnabled).
// Reuses the same bundle's createSlideEditor — already exported but unused
// until now — rather than the read-only renderer. createSlideEditor manages
// its own internal Y.Doc/HocuspocusProvider lifecycle; it is not handed an
// external ydoc the way the reader is. openSharedDocument() is its own
// built-in invitation-aware connect path (already present in the bundle,
// used by no current caller): it independently re-validates
// authorization.role === 'edit' and the clist-invite-v1: token shape before
// ever opening a socket, so a routing mistake in mount() below can't by
// itself grant editing — defense in depth, not the only enforcement (mode
// is still enforced server-side by Hocuspocus, same as every other format).
// seed:false suppresses the bundle's default-content seeding (meant for a
// brand-new local presentation), which would otherwise run synchronously at
// construction and could merge placeholder content into the real shared
// document. The editor reports connection status into its own built-in
// "Collaboration" panel DOM node, not via any callback option — mirrored
// into our own #collab-status line via MutationObserver below so a holder
// sees it without opening that panel.
function slidesEditorModuleScript() {
  return `
    import { createSlideEditor } from '/assets/slides/editor.js'
    import { Editor }        from 'https://esm.sh/@tiptap/core@2'
    import StarterKit        from 'https://esm.sh/@tiptap/starter-kit@2'
    import Collaboration     from 'https://esm.sh/@tiptap/extension-collaboration@2'
    import Link              from 'https://esm.sh/@tiptap/extension-link@2'
    import { HocuspocusProvider } from 'https://esm.sh/@hocuspocus/provider@2'
    import * as Y from 'https://esm.sh/yjs@13'

    const cfg = window.__collabConfig

    fetch('/assets/slides/editor.css').then(r => r.text()).then(text => {
      const style = document.createElement('style')
      style.textContent = text
      document.head.appendChild(style)
    })

    function setStatus(text) {
      const s = document.getElementById('collab-status')
      if (s) s.textContent = text
    }

    const container = document.getElementById('slides-editor')
    const editorApi = createSlideEditor(container, {
      seed: false,
      dependencies: { Y, Editor, StarterKit, Collaboration, Link, HocuspocusProvider },
    })

    const statusEl = container.querySelector('[data-control="connection-status"]')
    if (statusEl) {
      setStatus(statusEl.textContent)
      new MutationObserver(() => setStatus(statusEl.textContent))
        .observe(statusEl, { characterData: true, childList: true, subtree: true })
    }

    editorApi.openSharedDocument({
      mode: 'edit',
      docId: cfg.id,
      wsUrl: cfg.wsUrl,
      authorization: { kind: 'invitation', role: 'edit', token: cfg.token },
    }).catch(err => {
      console.error('Could not open shared slides for editing:', err)
      setStatus('Access denied — this invitation may have been revoked or expired.')
    })

    window.addEventListener('pagehide', () => editorApi.destroy())
  `
}

// SH04: hosted read-only LaTeX source viewer, mounted for
// info.document.format === 'latex' in mount() below. The shared document
// IS the live source — shown as literal, non-editable text (no compilation,
// no PDF substitution; PDF export is explicitly out of scope here). Always
// connects read-only, same rationale as slidesReaderModuleScript above.
//
// Multi-file LaTeX projects (2026-12-16): once the provider reports
// onSynced, check whether the doc actually has the 'latex-project'/
// 'latex-files' shares at all. If not, this is a genuinely legacy
// single-file document (or an old cached client that never seeded them) —
// fall back to exactly the single-Y.Text('latex-source') path above,
// unchanged. If the shares DO exist but mounting still throws (corrupt
// structure, or a schemaVersion this server doesn't support), that is a
// damaged/unsupported multi-file project, not a legacy document — showing
// the single-file editor there would silently render an empty textarea
// (latex-source doesn't exist on this doc) and hide the real problem, so
// that case shows an explicit error instead of falling back. The project
// view is built into a detached wrapper first, so a failed/thrown
// construction leaves no half-built DOM behind either way.
function latexReaderModuleScript() {
  return `
    import { HocuspocusProvider } from 'https://esm.sh/@hocuspocus/provider@2'
    import * as Y from 'https://esm.sh/yjs@13'
    import { createLatexProjectView } from '/assets/latex-project/latex-project-view.js'
    import { createLatexProjectController } from '/assets/latex-project/latex-project-controller.js'

    const cfg = window.__collabConfig
    const ydoc = new Y.Doc()
    const root = document.getElementById('latex-root')
    let closed = false
    let legacyUnbind = null
    let projectController = null

    function setStatus(text) {
      const s = document.getElementById('collab-status')
      if (s) s.textContent = text
    }

    function mountLegacy() {
      const pre = document.createElement('pre')
      pre.className = 'latex-source'
      root.appendChild(pre)
      const ytext = ydoc.getText('latex-source')
      function render() { pre.textContent = ytext.toString() }
      ytext.observe(render)
      render()
      legacyUnbind = () => ytext.unobserve(render)
    }

    function mountProject() {
      // Attach the wrapper to the live, connected root BEFORE constructing
      // the view/controller: the view's current() gate checks
      // container.isConnected, and the controller's constructor runs one
      // synchronous refresh() immediately — if the wrapper is still
      // detached at that point, that first refresh silently no-ops (the
      // observed bug: a connected-looking editor with no nav/content),
      // and nothing re-triggers it once the wrapper is appended afterward.
      const wrapper = document.createElement('div')
      root.appendChild(wrapper)
      let view, controller
      try {
        view = createLatexProjectView(wrapper, { readOnly: true })
        controller = createLatexProjectController({
          document: ydoc,
          Y,
          view,
          readOnly: true,
          isCurrent: () => !closed,
          createBinding: ({ element, text, isCurrent }) => {
            const pre = document.createElement('pre')
            pre.className = 'latex-source'
            element.appendChild(pre)
            function render() { if (isCurrent()) pre.textContent = text.toString() }
            text.observe(render)
            render()
            return { destroy: () => text.unobserve(render) }
          },
          log: error => console.error('[LaTeX project]', error),
        })
      } catch (e) {
        if (controller) { try { controller.destroy() } catch (_) {} }
        else if (view) { try { view.destroy() } catch (_) {} }
        wrapper.remove()
        throw e
      }
      projectController = controller
    }

    function mountError(e) {
      const div = document.createElement('div')
      div.className = 'latex-project-error'
      div.textContent = 'This multi-file LaTeX project could not be loaded (' +
        (e && e.message ? e.message : 'unknown error') +
        '). It may be damaged or use an unsupported version. Contact the document owner.'
      root.appendChild(div)
    }

    function decide() {
      const hasProject = ydoc.share.has('latex-project') && ydoc.share.has('latex-files')
      if (!hasProject) { mountLegacy(); return }
      try { mountProject() } catch (e) { console.error('[LaTeX project]', e); mountError(e) }
    }

    const provider = new HocuspocusProvider({
      url:        cfg.wsUrl,
      name:       cfg.id,
      document:   ydoc,
      token:      cfg.token,
      parameters: cfg.parameters || {},
      onStatus: ({ status }) => setStatus(status),
      onSynced: () => decide(),
      onAuthenticationFailed: () => {
        setStatus('Access denied — this invitation may have been revoked or expired.')
        teardown()
      },
    })

    function teardown() {
      if (closed) return
      closed = true
      if (legacyUnbind) legacyUnbind()
      if (projectController) projectController.destroy()
      provider.destroy()
    }
    window.addEventListener('pagehide', teardown)
  `
}

// Hosted LaTeX EDITING, mounted for info.document.format === 'latex' in
// mount() below when the resolved role is editable. Unlike Slides, the
// handoff bundle has no LaTeX "editor" export to reuse — this is a small,
// purpose-written binding between a plain <textarea> and the existing
// Y.Text('latex-source'), the same CRDT shape latexReaderModuleScript above
// already renders read-only.
//
// Concurrency safety: never replace the whole text. Every local keystroke
// and every remote update is applied as a positional insert/delete over
// only the common-prefix/suffix delta between old and new content, inside
// a single ydoc.transact(). Two people (or a hosted session and CList
// itself) editing different parts of the document concurrently merge via
// Yjs's normal positional CRDT resolution instead of one full-text replace
// clobbering the other's concurrent edit — the hazard a naive
// "textarea.value = ytext.toString(); ytext.delete(0,len); ytext.insert(...)"
// binding would have. Cursor position on a remote-originated update is
// restored by character offset, clamped to the new length — a best-effort
// approximation, not a full OT-style cursor transform.
// Multi-file LaTeX projects (2026-12-16): same onSynced-gated share-existence
// check / mountProject / mountError|mountLegacy branch as
// latexReaderModuleScript above (mountLegacy only for a doc with no
// 'latex-project'/'latex-files' shares at all; a corrupt/unsupported
// existing project shows mountError instead). The per-file textarea<->Y.Text
// binding is the same concurrency-safe prefix/suffix delta used by the
// legacy single-file path, factored into bindTextarea() and reused once per
// file by the project controller's createBinding callback — guarded by the
// isCurrent() the controller passes in, so a binding left over from a file
// that's since been switched away from (or removed) never writes a stale
// edit back.
function latexEditorModuleScript() {
  return `
    import { HocuspocusProvider } from 'https://esm.sh/@hocuspocus/provider@2'
    import * as Y from 'https://esm.sh/yjs@13'
    import { createLatexProjectView } from '/assets/latex-project/latex-project-view.js'
    import { createLatexProjectController } from '/assets/latex-project/latex-project-controller.js'

    const cfg = window.__collabConfig
    const ydoc = new Y.Doc()
    const root = document.getElementById('latex-root')
    let closed = false
    let legacyUnbind = null
    let projectController = null

    function setStatus(text) {
      const s = document.getElementById('collab-status')
      if (s) s.textContent = text
    }

    function applyDelta(text, oldValue, newValue) {
      let start = 0
      const maxStart = Math.min(oldValue.length, newValue.length)
      while (start < maxStart && oldValue[start] === newValue[start]) start++
      let oldEnd = oldValue.length, newEnd = newValue.length
      while (oldEnd > start && newEnd > start && oldValue[oldEnd - 1] === newValue[newEnd - 1]) { oldEnd--; newEnd-- }
      if (oldEnd > start) text.delete(start, oldEnd - start)
      if (newEnd > start) text.insert(start, newValue.slice(start, newEnd))
    }

    function bindTextarea(ta, text, isCurrent) {
      let applyingLocal = false
      let lastValue = text.toString()
      ta.value = lastValue

      function renderRemote() {
        if (applyingLocal || !isCurrent()) return
        const newValue = text.toString()
        if (newValue === lastValue) return
        const hadFocus = document.activeElement === ta
        const selStart = ta.selectionStart, selEnd = ta.selectionEnd
        ta.value = newValue
        if (hadFocus) {
          ta.selectionStart = Math.min(selStart, newValue.length)
          ta.selectionEnd   = Math.min(selEnd, newValue.length)
        }
        lastValue = newValue
      }
      text.observe(renderRemote)

      function onInput() {
        const newValue = ta.value
        applyingLocal = true
        try {
          ydoc.transact(() => applyDelta(text, lastValue, newValue))
        } finally {
          applyingLocal = false
        }
        lastValue = newValue
      }
      ta.addEventListener('input', onInput)

      return {
        destroy: () => {
          text.unobserve(renderRemote)
          ta.removeEventListener('input', onInput)
        },
      }
    }

    function mountLegacy() {
      const ta = document.createElement('textarea')
      ta.id = 'latex-editor'
      ta.className = 'latex-source'
      ta.spellcheck = false
      root.appendChild(ta)
      const binding = bindTextarea(ta, ydoc.getText('latex-source'), () => !closed)
      legacyUnbind = binding.destroy
    }

    function mountProject() {
      // See the matching comment in latexReaderModuleScript's mountProject:
      // the wrapper must be attached to the live root BEFORE the view and
      // controller are constructed, or the controller's one synchronous
      // initial refresh() silently no-ops against a still-detached
      // container and nothing ever re-triggers it.
      const wrapper = document.createElement('div')
      root.appendChild(wrapper)
      let view, controller
      try {
        view = createLatexProjectView(wrapper, { readOnly: false })
        controller = createLatexProjectController({
          document: ydoc,
          Y,
          view,
          readOnly: false,
          isCurrent: () => !closed,
          createBinding: ({ element, text, isCurrent }) => {
            const ta = document.createElement('textarea')
            ta.className = 'latex-source latex-project-editor-textarea'
            ta.spellcheck = false
            element.appendChild(ta)
            return bindTextarea(ta, text, isCurrent)
          },
          log: error => console.error('[LaTeX project]', error),
        })
      } catch (e) {
        if (controller) { try { controller.destroy() } catch (_) {} }
        else if (view) { try { view.destroy() } catch (_) {} }
        wrapper.remove()
        throw e
      }
      projectController = controller
    }

    function mountError(e) {
      const div = document.createElement('div')
      div.className = 'latex-project-error'
      div.textContent = 'This multi-file LaTeX project could not be loaded (' +
        (e && e.message ? e.message : 'unknown error') +
        '). It may be damaged or use an unsupported version. Contact the document owner.'
      root.appendChild(div)
    }

    function decide() {
      const hasProject = ydoc.share.has('latex-project') && ydoc.share.has('latex-files')
      if (!hasProject) { mountLegacy(); return }
      try { mountProject() } catch (e) { console.error('[LaTeX project]', e); mountError(e) }
    }

    const provider = new HocuspocusProvider({
      url:        cfg.wsUrl,
      name:       cfg.id,
      document:   ydoc,
      token:      cfg.token,
      parameters: cfg.parameters || {},
      onStatus: ({ status }) => setStatus(status),
      onSynced: () => decide(),
      onAuthenticationFailed: () => {
        setStatus('Access denied — this invitation may have been revoked or expired.')
        teardown()
      },
    })

    function teardown() {
      if (closed) return
      closed = true
      if (legacyUnbind) legacyUnbind()
      if (projectController) projectController.destroy()
      provider.destroy()
    }
    window.addEventListener('pagehide', teardown)
  `
}

// SH03: client-side bootstrap for /share/<id> — resolves the invitation
// using the secret from the URL fragment (never sent to the server except
// as this fetch's Authorization header), then builds the hosted view and
// mounts the shared editor module. The server never embeds title/content
// in the page itself (see renderShareShellHtml).
function shareBootstrapScript({ nonce }) {
  return `
    function b64urlFromString(s) {
      const b64 = btoa(unescape(encodeURIComponent(s)))
      return b64.replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '')
    }
    function showError(msg) {
      const root = document.getElementById('root')
      root.innerHTML = ''
      const div = document.createElement('div')
      div.className = 'error'
      div.textContent = msg
      root.appendChild(div)
    }

    const invitationId = window.__shareInvitationId
    const secret = new URLSearchParams(location.hash.replace(/^#/, '')).get('key')
    if (!secret) {
      showError('This link is missing its access key fragment and cannot be opened.')
    } else {
      const envelopeJson = JSON.stringify({ version: 1, invitationId: invitationId, secret: secret })
      const authHeader = 'CListInvitation ' + b64urlFromString(envelopeJson)
      fetch('/api/v1/invitations/' + encodeURIComponent(invitationId) + '/resolve', {
        headers: { Authorization: authHeader },
      }).then(r => r.ok ? r.json() : Promise.reject(new Error('invalid'))).then(mount).catch(() => {
        showError('This link is invalid, expired, or has been revoked.')
      })
    }

    function mount(info) {
      const root = document.getElementById('root')
      root.innerHTML = ''
      const h1 = document.createElement('h1')
      h1.textContent = info.document.title || info.document.id
      root.appendChild(h1)
      const badge = document.createElement('div')
      badge.className = 'badge'
      badge.textContent = info.role === 'read' ? 'Read-only' : 'Collaborative editing'
      root.appendChild(badge)

      if (info.document.format === 'slides' || info.document.format === 'latex') {
        const isEditable = info.role === 'edit' && info.hostedEditingEnabled
        if (info.role === 'edit' && !info.hostedEditingEnabled) {
          const banner = document.createElement('div')
          banner.className = 'banner'
          banner.textContent = 'The hosted editor is turned off for this document. Showing a read-only view — open this link in CList to edit.'
          root.appendChild(banner)
        }
        root.insertAdjacentHTML('beforeend', '<div id="collab-status">connecting…</div>')
        if (info.document.format === 'slides') {
          root.insertAdjacentHTML('beforeend', '<div id="' + (isEditable ? 'slides-editor' : 'slides-reader') + '"></div>')
        } else {
          // Single generic container: the module script below decides, after
          // the Yjs doc syncs, whether this is a multi-file LaTeX project or
          // a legacy single-file document, and builds whichever DOM it needs
          // inside it (see latexEditorModuleScript/latexReaderModuleScript).
          root.insertAdjacentHTML('beforeend', '<div id="latex-root"></div>')
        }

        window.__collabConfig = {
          wsUrl: info.wsUrl,
          id: info.document.id,
          token: 'clist-invite-v1:' + JSON.stringify({ version: 1, invitationId: invitationId, secret: secret }),
          parameters: isEditable ? {} : { mode: 'read' },
          isEditable: isEditable,
        }
        const rs = document.createElement('script')
        rs.type = 'module'
        rs.nonce = ${scriptJson(nonce)}
        rs.textContent = info.document.format === 'slides'
          ? (isEditable ? ${scriptJson(slidesEditorModuleScript())} : ${scriptJson(slidesReaderModuleScript())})
          : (isEditable ? ${scriptJson(latexEditorModuleScript())} : ${scriptJson(latexReaderModuleScript())})
        document.body.appendChild(rs)
        return
      }

      if (info.document.format !== 'richtext') {
        const banner = document.createElement('div')
        banner.className = 'banner'
        banner.textContent = 'No hosted viewer is available for this document format yet. Open this link in CList instead.'
        root.appendChild(banner)
        return
      }

      const isEditable = info.role === 'edit' && info.hostedEditingEnabled
      if (info.role === 'edit' && !info.hostedEditingEnabled) {
        const banner = document.createElement('div')
        banner.className = 'banner'
        banner.textContent = 'The hosted editor is turned off for this document. Showing a read-only view — open this link in CList to edit.'
        root.appendChild(banner)
      }

      root.insertAdjacentHTML('beforeend', '<div id="collab-status">connecting…</div><div id="presence-bar"><span id="presence-list"></span><span id="name-edit">You: <input id="my-name" type="text" maxlength="30" placeholder="your name"><button id="name-set">Set</button></span></div>')
      if (isEditable) {
        root.insertAdjacentHTML('beforeend', '<div id="format-toolbar"><button data-cmd="bold"><strong>B</strong></button><button data-cmd="italic"><em>I</em></button><button data-cmd="strike"><s>S</s></button><div class="sep"></div><button data-cmd="h1">H1</button><button data-cmd="h2">H2</button><div class="sep"></div><button data-cmd="bullet">• List</button><button data-cmd="ordered">1. List</button><button data-cmd="blockquote">❝</button><div class="sep"></div><button data-cmd="link">Link</button></div><div id="link-bar" style="display:none;align-items:center;gap:5px;padding:4px 8px;border:1px solid #ddd;border-top:none;border-bottom:none;background:#f9f9f9"><input id="link-url" type="url" placeholder="https://…" style="flex:1;padding:2px 6px;border:1px solid #ccc;border-radius:3px;font-size:0.82em"><button id="link-apply" style="padding:2px 8px;font-size:0.82em;border:1px solid #ccc;border-radius:3px;background:#fff;cursor:pointer">Apply</button><button id="link-remove" style="padding:2px 8px;font-size:0.82em;border:1px solid #ccc;border-radius:3px;background:#fff;cursor:pointer">Remove</button><button id="link-cancel" style="padding:2px 8px;font-size:0.82em;border:1px solid #ccc;border-radius:3px;background:#fff;cursor:pointer">✕</button><span id="link-err" style="font-size:0.8em;color:#c00;display:none">https:// links only</span></div>')
      }
      root.insertAdjacentHTML('beforeend', '<div id="editor-area"' + (isEditable ? '' : ' class="readonly"') + '><div id="tiptap-editor"></div></div>')

      window.__collabConfig = {
        wsUrl: info.wsUrl,
        id: info.document.id,
        token: 'clist-invite-v1:' + JSON.stringify({ version: 1, invitationId: invitationId, secret: secret }),
        parameters: isEditable ? {} : { mode: 'read' },
        isEditable: isEditable,
      }
      const s = document.createElement('script')
      s.type = 'module'
      s.nonce = ${scriptJson(nonce)}
      s.textContent = ${scriptJson(editorModuleScript())}
      document.body.appendChild(s)
    }
  `
}

// SH03: GET /share/<invitationId> — public, non-disclosing landing shell.
// The server can never see the #key= fragment, so this response is
// byte-identical for every invitationId (valid or not) — title/content are
// only ever returned after the client resolves the invitation over HTTP.
function renderShareShellHtml({ invitationId, nonce }) {
  const httpSelf = SERVER_WS_URL.replace(/^wss?:/, 'https:')
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}' https://esm.sh 'self'`,
    "style-src 'unsafe-inline'",
    `connect-src ${SERVER_WS_URL.replace(/^wss?:/, 'wss:')} ${httpSelf} https://esm.sh`,
    "img-src data:",
    "worker-src 'none'",
  ].join('; ')
  return { csp, html: `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Shared document — Collab</title>
  <style>
    body { font-family: sans-serif; max-width: 860px; margin: 40px auto; padding: 0 20px; color: #222; }
    h1   { font-size: 1.4em; margin-bottom: 4px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 0.8em; background: #ddeedd; color: #333; margin-bottom: 16px; }
    .banner { padding: 8px 12px; border: 1px solid #e5c07b; background: #fdf6e3; border-radius: 4px; margin-bottom: 12px; font-size: 0.9em; }
    .error  { padding: 10px 14px; border: 1px solid #e06c75; background: #fdecee; border-radius: 4px; }
    #format-toolbar { display: flex; flex-wrap: wrap; gap: 3px; padding: 6px 8px; border: 1px solid #ddd; border-bottom: none; border-radius: 4px 4px 0 0; background: #f9f9f9; margin-top: 4px; }
    #format-toolbar button { padding: 2px 7px; font-size: 0.82em; min-width: 28px; border-radius: 3px; background: #fff; border: 1px solid #ccc; cursor: pointer; line-height: 1.5; }
    #format-toolbar button:hover { background: #e8e8e8; }
    #format-toolbar button.is-active { background: #dde8ff; border-color: #99a; }
    #format-toolbar .sep { width: 1px; background: #ddd; margin: 2px 3px; align-self: stretch; }
    #editor-area { border: 1px solid #ddd; border-radius: 0 0 4px 4px; background: #fff; }
    #editor-area.readonly { border-radius: 4px; background: #fafafa; }
    #editor-area .ProseMirror { outline: none; min-height: 240px; padding: 14px; color: #111; }
    #editor-area .ProseMirror p { margin: 0.5em 0; }
    #presence-bar { display: flex; align-items: center; gap: 8px; margin: 10px 0 4px; flex-wrap: wrap; font-size: 0.82em; }
    #presence-list { display: flex; gap: 4px; flex-wrap: wrap; flex: 1; min-height: 22px; }
    .presence-dot { display: inline-block; padding: 2px 9px; border-radius: 10px; color: #fff; font-weight: 500; }
    .presence-dot.is-me { outline: 2px solid #555; outline-offset: 1px; }
    #name-edit { display: flex; align-items: center; gap: 4px; color: #666; white-space: nowrap; }
    #name-edit input { padding: 1px 6px; border: 1px solid #ccc; border-radius: 3px; font-size: 1em; width: 110px; }
    #collab-status { font-size: 0.8em; color: #888; margin: 12px 0 4px; }
    #slides-reader { border: 1px solid #ddd; border-radius: 4px; background: #fff; min-height: 300px; }
    #slides-editor { border: 1px solid #ddd; border-radius: 4px; background: #fff; min-height: 560px; }
    .latex-source { white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size: 0.88em; line-height: 1.5; border: 1px solid #ddd; border-radius: 4px; background: #fafafa; padding: 14px; margin: 0; }
    textarea.latex-source { width: 100%; box-sizing: border-box; min-height: 400px; resize: vertical; white-space: pre; background: #fff; }
    /* Multi-file LaTeX project view (assets/latex-project/latex-project-view.js, vendored from CList) */
    .latex-project { display: flex; flex-direction: column; gap: 8px; }
    .latex-project nav { display: flex; flex-wrap: wrap; gap: 4px; }
    .latex-project .btn-small { padding: 2px 8px; font-size: 0.82em; border-radius: 3px; background: #fff; border: 1px solid #ccc; cursor: pointer; }
    .latex-project nav .btn-small[aria-current="true"] { background: #dde8ff; border-color: #99a; }
    .latex-project .btn-small:hover { background: #e8e8e8; }
    .latex-project > div:nth-of-type(1) { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; }
    .latex-project > div:nth-of-type(1) input, .latex-project > div:nth-of-type(1) select { padding: 1px 6px; border: 1px solid #ccc; border-radius: 3px; font-size: 0.85em; }
    .latex-project-error { color: #c00; padding: 14px; border: 1px solid #f3c9c9; border-radius: 4px; background: #fff5f5; }
    .latex-project .error-message { color: #c00; font-size: 0.82em; margin: 0; min-height: 1.1em; }
    .latex-project .feed-status-message { color: #2a7a2a; font-size: 0.82em; margin: 0; min-height: 1.1em; }
    .latex-project-editor { min-height: 400px; }
  </style>
</head>
<body>
  <div id="root">Loading…</div>
  <script nonce="${nonce}">window.__shareInvitationId = ${scriptJson(invitationId)}</script>
  <script type="module" nonce="${nonce}">${shareBootstrapScript({ nonce })}</script>
</body>
</html>` }
}

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

// JSON-encode a value for safe embedding inside an HTML <script> block.
// JSON.stringify does not escape </, which the HTML parser reads as </script>.
function scriptJson(v) {
  return JSON.stringify(v).replace(/<\//g, '<\\/')
}

// 512 KB. Originally 64 KB ("enough for any document metadata payload"), but
// POST /api/v1/documents can now carry a multi-file LaTeX `seed` — up to
// LATEX_PROJECT_LIMITS.maxTotalBytes (200,000 bytes) of raw source, which as
// JSON can nearly double in size (backslash/newline escaping, e.g. every
// LaTeX "\section" becomes "\\section") plus per-file id/path/removed field
// overhead (up to maxFiles=64 files). 512 KB leaves comfortable headroom
// above that worst case while still bounding the body for every route.
const BODY_LIMIT = 524288

function readBody(request) {
  return new Promise((resolve, reject) => {
    let body = ''
    request.on('data', chunk => {
      body += chunk
      if (body.length > BODY_LIMIT) {
        request.destroy()
        reject(new Error('Request body too large'))
      }
    })
    request.on('end', () => resolve(body))
    request.on('error', reject)
  })
}

// Lightweight HTTP handler for health check and document management API.
// Resolve to indicate the request was handled; throw to let Hocuspocus 404.
export async function handleRequest({ request, response }) {
  // Hocuspocus calls writeHead/end again after onRequest resolves without
  // checking headersSent first.  Make both idempotent so the second call
  // is a silent no-op instead of throwing ERR_HTTP_HEADERS_SENT.
  const _writeHead = response.writeHead.bind(response)
  const _end       = response.end.bind(response)
  response.writeHead = (...a) => response.headersSent   ? response : _writeHead(...a)
  response.end       = (...a) => response.writableEnded ? response : _end(...a)

  const url    = new URL(request.url, `http://localhost:${PORT}`)
  const method = request.method

  if (method === 'GET' && url.pathname === '/health') {
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify({ ok: true }))
    return
  }

  // GET /api/capabilities — public contract discovery (SH03). Bypasses the
  // ENABLED kill switch, same as /health, since it's a discovery endpoint.
  if (method === 'GET' && url.pathname === '/api/capabilities') {
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify(capabilities()))
    return
  }

  // GET /api/index.md, /api/index.html — published API reference (SH03).
  // Bypasses the ENABLED kill switch, same as /health and /api/capabilities,
  // since this is documentation, not an API operation.
  if (method === 'GET' && url.pathname === '/api/index.md') {
    response.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8' })
    response.end(API_DOC_MARKDOWN)
    return
  }
  if (method === 'GET' && url.pathname === '/api/index.html') {
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' })
    response.end(renderApiDocHtml())
    return
  }

  if (url.pathname !== '/admin/settings' && getSetting(db, 'ENABLED', 'true') === 'false') {
    response.writeHead(503, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify({ error: 'Service temporarily disabled by administrator' }))
    return
  }

  // POST /api/register — register a user on this collab server.
  if (method === 'POST' && url.pathname === '/api/register') {
    const authHeader = request.headers['authorization'] || ''
    const token = authHeader.replace(/^Bearer\s+/i, '').trim()
    const result = await verifyIdentity(token)
    if (!result.ok) {
      response.writeHead(401, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: result.message }))
      return
    }
    const identity = result.identity
    await new Promise(resolve => {
      request.on('data', () => {})
      request.on('end', resolve)
    })
    const { username, iss } = identity
    const didInfo = await resolveUserDid(username, iss)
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
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify({ username, didKey: didInfo?.didKey || null, didWeb: didInfo?.didWeb || null }))
    return
  }

  // POST /api/documents — create a document record before first connection.
  if (method === 'POST' && url.pathname === '/api/documents') {
    const authHeader = request.headers['authorization'] || ''
    const token = authHeader.replace(/^Bearer\s+/i, '').trim()
    const result = await verifyIdentity(token)
    if (!result.ok) {
      response.writeHead(401, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: result.message }))
      return
    }
    const identity = result.identity
    let body
    try { body = await readBody(request) } catch (e) {
      response.writeHead(413, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: e.message }))
      return
    }
    try {
      const { id, title, allow_anonymous, expires_in } = JSON.parse(body)
      if (!id) throw new Error('id is required')
      const namespace = await resolveNamespace(identity)
      const expires_at = expires_in ? Math.floor(Date.now() / 1000) + expires_in : null
      db.prepare(`
        INSERT OR IGNORE INTO documents (id, title, allow_anonymous, expires_at, owner)
        VALUES (?, ?, ?, ?, ?)
      `).run(id, title || '', allow_anonymous ? 1 : 0, expires_at, namespace)
      response.writeHead(201, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ id }))
    } catch (e) {
      response.writeHead(400, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: e.message }))
    }
    return
  }

  // GET /api/documents — list documents owned by the authenticated user.
  if (method === 'GET' && url.pathname === '/api/documents') {
    const authHeader = request.headers['authorization'] || ''
    const token = authHeader.replace(/^Bearer\s+/i, '').trim()
    const result = await verifyIdentity(token)
    if (!result.ok) {
      response.writeHead(401, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: result.message }))
      return
    }
    const identity = result.identity
    const namespace  = await resolveNamespace(identity)
    // Also match the legacy `username@kvhost` owner shape (see ownsDocument)
    // so documents created before this migration still show up in the list.
    const legacyOwner = `${identity.username}@${kvHostShort(identity.iss)}`
    const docs = db.prepare(
      `SELECT id, title, allow_anonymous, created_at, updated_at, expires_at, format, access_policy, data
       FROM documents WHERE owner IN (?, ?) ORDER BY updated_at DESC`
    ).all(namespace, legacyOwner)
    // format: v1 documents declared it explicitly at creation (grants.js's
    // createDocumentV1), so the stored column is authoritative. Legacy
    // documents never declared anything — their `format` column is only
    // ever the blanket schema-migration default (db.js), not real evidence
    // — so it's derived read-only from the actual stored Yjs content
    // instead, never trusted, and never inferred from id/title/extension.
    // Unrecognized/ambiguous/corrupt content reports null, never a silent
    // 'richtext' default.
    const rows = docs.map(d => {
      const format = d.access_policy === 'invitation-v1' ? d.format : classifyLegacyFormat(d.data)
      return {
        id: d.id, title: d.title, allow_anonymous: !!d.allow_anonymous,
        created_at: d.created_at, updated_at: d.updated_at, expires_at: d.expires_at,
        format,
      }
    })
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify(rows))
    return
  }

  // SH04: hosted Slides reader assets — served same-origin so the /share
  // landing shell's CSP never needs a third-party script/style origin for
  // this. Read-only reader bundle only (createSlideEditor is bundled
  // alongside it but is never instantiated by slidesReaderModuleScript).
  if (method === 'GET' && url.pathname === '/assets/slides/editor.js') {
    response.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8' })
    response.end(SLIDES_EDITOR_JS)
    return
  }
  if (method === 'GET' && url.pathname === '/assets/slides/editor.css') {
    response.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' })
    response.end(SLIDES_EDITOR_CSS)
    return
  }
  if (method === 'GET' && url.pathname === '/assets/slides/LICENSE') {
    response.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' })
    response.end(SLIDES_LICENSE_TXT)
    return
  }

  // Multi-file LaTeX project modules, vendored verbatim from CList (see
  // /srv/apps/collab/CLAUDE.md for provenance/hashes) — served same-origin
  // for the same CSP reason as the Slides assets above.
  if (method === 'GET' && url.pathname.startsWith('/assets/latex-project/') && url.pathname.endsWith('.js')) {
    const name = url.pathname.slice('/assets/latex-project/'.length)
    const asset = LATEX_PROJECT_ASSETS[name]
    if (asset) {
      response.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8' })
      response.end(asset)
      return
    }
  }

  // GET /doc/...  — public share-link endpoint (CORS open to all origins).
  // Supports single-segment IDs (/doc/Test2/edit) and namespaced IDs
  // (/doc/alice/my-notes/edit).  The last segment is treated as the mode
  // if it equals 'edit' or 'read'; everything else is the document ID.
  if (method === 'GET' && url.pathname.startsWith('/doc/')) {
    const segs = url.pathname.slice(5).split('/').filter(Boolean).map(decodeURIComponent)
    const last = segs[segs.length - 1]
    const mode = (last === 'edit' || last === 'read') ? last : 'edit'
    const id   = (last === 'edit' || last === 'read') ? segs.slice(0, -1).join('/') : segs.join('/')
    const cors = { 'Access-Control-Allow-Origin': '*' }
    if (!id) {
      response.writeHead(404, { 'Content-Type': 'application/json', ...cors })
      response.end(JSON.stringify({ error: 'not found' }))
      return
    }
    const doc = db
      .prepare('SELECT id, title, allow_anonymous, owner, access_policy FROM documents WHERE id = ?')
      .get(id)
    // invitation-v1 documents have no legacy-route fallback: treat exactly like
    // "not found" here rather than disclosing title/owner/allow_anonymous without
    // a resolved grant (contract §9 / SH03 requirement 7-8).
    if (!doc || doc.access_policy === 'invitation-v1') {
      const accepts = request.headers['accept'] || ''
      if (accepts.includes('text/html')) {
        response.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8', ...cors })
        response.end(`<!DOCTYPE html><html><body><h2>Document not found</h2><p>No document with ID <code>${esc(id)}</code> exists on this server.</p></body></html>`)
      } else {
        response.writeHead(404, { 'Content-Type': 'application/json', ...cors })
        response.end(JSON.stringify({ error: 'not found' }))
      }
      return
    }
    const ownerDisplay = doc.owner || null
    const accepts = request.headers['accept'] || ''
    if (accepts.includes('text/html')) {
      const title     = doc.title || (doc.id.includes('/') ? doc.id.split('/').pop() : doc.id)
      const modeLabel = mode === 'read' ? 'Read-only' : 'Collaborative editing'
      const ownerUser = ownerDisplay
        ? db.prepare('SELECT username, did_web FROM users WHERE did_key = ?').get(ownerDisplay)
        : null
      const ownerName    = ownerUser?.username || ownerDisplay
      // did:web:host:path → https://host/path/did.json
      const ownerDidUrl  = ownerUser?.did_web
        ? 'https://' + ownerUser.did_web.replace(/^did:web:/, '').replace(/:/g, '/') + '/did.json'
        : null
      const ownerLine = ownerName
        ? `<p><strong>Owner:</strong> ${ownerDidUrl ? `<a href="${esc(ownerDidUrl)}" target="_blank" rel="noopener">${esc(ownerName)}</a>` : esc(ownerName)}</p>`
        : ''
      const showEditor = !!doc.allow_anonymous
      const isEditable = doc.allow_anonymous && mode === 'edit'
      const nonce = randomBytes(16).toString('base64')
      const csp = [
        "default-src 'none'",
        `script-src 'nonce-${nonce}' https://esm.sh`,
        "style-src 'unsafe-inline'",
        `connect-src ${SERVER_WS_URL.replace(/^wss?:/, 'wss:')} https://esm.sh`,
        "img-src 'none'",
        "worker-src 'none'",
      ].join('; ')
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp, ...cors })
      response.end(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${esc(title)} — Collab</title>
  <style>
    body { font-family: sans-serif; max-width: ${showEditor ? '860px' : '600px'}; margin: 40px auto; padding: 0 20px; color: #222; }
    h1   { font-size: 1.4em; margin-bottom: 4px; }
    code { background: #f4f4f4; padding: 2px 6px; border-radius: 3px; font-size: 0.9em; word-break: break-all; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 0.8em;
             background: ${mode === 'read' ? '#eee' : '#ddeedd'}; color: #333; margin-bottom: 16px; }
    .link-row { display: flex; gap: 8px; align-items: center; margin-top: 8px; }
    button { padding: 4px 12px; cursor: pointer; border: 1px solid #ccc; border-radius: 3px;
             background: #f5f5f5; font-size: 0.85em; }
    button:hover { background: #e8e8e8; }
    .note { margin-top: 24px; font-size: 0.85em; color: #666; border-top: 1px solid #eee; padding-top: 12px; }
    #collab-status { font-size: 0.8em; color: #888; margin: 12px 0 4px; }
    #format-toolbar { display: flex; flex-wrap: wrap; gap: 3px; padding: 6px 8px; border: 1px solid #ddd; border-bottom: none; border-radius: 4px 4px 0 0; background: #f9f9f9; margin-top: 4px; }
    #format-toolbar button { padding: 2px 7px; font-size: 0.82em; min-width: 28px; border-radius: 3px; background: #fff; border: 1px solid #ccc; cursor: pointer; line-height: 1.5; }
    #format-toolbar button:hover { background: #e8e8e8; }
    #format-toolbar button.is-active { background: #dde8ff; border-color: #99a; }
    #format-toolbar .sep { width: 1px; background: #ddd; margin: 2px 3px; align-self: stretch; }
    #editor-area { border: 1px solid #ddd; border-radius: ${isEditable ? '0 0 4px 4px' : '4px'}; background: ${isEditable ? '#fff' : '#fafafa'}; }
    #editor-area .ProseMirror { outline: none; min-height: 240px; padding: 14px; color: #111; }
    #editor-area .ProseMirror p { margin: 0.5em 0; }
    #editor-area .ProseMirror h1 { font-size: 1.6em; margin: 0.8em 0 0.3em; }
    #editor-area .ProseMirror h2 { font-size: 1.3em; margin: 0.7em 0 0.3em; }
    #editor-area .ProseMirror ul, #editor-area .ProseMirror ol { padding-left: 1.5em; }
    #editor-area .ProseMirror blockquote { border-left: 3px solid #ccc; margin: 0.5em 0; padding-left: 1em; color: #555; }
    #presence-bar { display: flex; align-items: center; gap: 8px; margin: 10px 0 4px; flex-wrap: wrap; font-size: 0.82em; }
    #presence-list { display: flex; gap: 4px; flex-wrap: wrap; flex: 1; min-height: 22px; }
    .presence-dot { display: inline-block; padding: 2px 9px; border-radius: 10px; color: #fff; font-weight: 500; }
    .presence-dot.is-me { outline: 2px solid #555; outline-offset: 1px; }
    #name-edit { display: flex; align-items: center; gap: 4px; color: #666; white-space: nowrap; }
    #name-edit input { padding: 1px 6px; border: 1px solid #ccc; border-radius: 3px; font-size: 1em; width: 110px; }
  </style>
</head>
<body>
  <h1>${esc(title)}</h1>
  <div style="display:flex;align-items:center;gap:16px;margin-bottom:12px">
    <div class="badge" style="margin-bottom:0">${esc(modeLabel)}</div>
    ${ownerLine ? ownerLine.replace('<p>', '<span>').replace('</p>', '</span>') : ''}
  </div>
  ${showEditor ? `
  <div id="collab-status">connecting…</div>
  <div id="presence-bar">
    <span id="presence-list"></span>
    <span id="name-edit">You: <input id="my-name" type="text" maxlength="30" placeholder="your name"><button id="name-set">Set</button></span>
  </div>
  ${isEditable ? `
  <div id="format-toolbar">
    <button data-cmd="bold"><strong>B</strong></button>
    <button data-cmd="italic"><em>I</em></button>
    <button data-cmd="strike"><s>S</s></button>
    <div class="sep"></div>
    <button data-cmd="h1">H1</button>
    <button data-cmd="h2">H2</button>
    <div class="sep"></div>
    <button data-cmd="bullet">• List</button>
    <button data-cmd="ordered">1. List</button>
    <button data-cmd="blockquote">❝</button>
    <div class="sep"></div>
    <button data-cmd="link">Link</button>
  </div>
  <div id="link-bar" style="display:none;align-items:center;gap:5px;padding:4px 8px;border:1px solid #ddd;border-top:none;border-bottom:none;background:#f9f9f9">
    <input id="link-url" type="url" placeholder="https://…" style="flex:1;padding:2px 6px;border:1px solid #ccc;border-radius:3px;font-size:0.82em">
    <button id="link-apply" style="padding:2px 8px;font-size:0.82em;border:1px solid #ccc;border-radius:3px;background:#fff;cursor:pointer">Apply</button>
    <button id="link-remove" style="padding:2px 8px;font-size:0.82em;border:1px solid #ccc;border-radius:3px;background:#fff;cursor:pointer">Remove</button>
    <button id="link-cancel" style="padding:2px 8px;font-size:0.82em;border:1px solid #ccc;border-radius:3px;background:#fff;cursor:pointer">✕</button>
    <span id="link-err" style="font-size:0.8em;color:#c00;display:none">https:// links only</span>
  </div>` : ''}
  <div id="editor-area"><div id="tiptap-editor"></div></div>
  <script nonce="${nonce}">window.__collabConfig = ${scriptJson({
    wsUrl: SERVER_WS_URL, id, token: 'anonymous',
    parameters: isEditable ? {} : { mode: 'read' }, isEditable,
  })}</script>
  <script type="module" nonce="${nonce}">${editorModuleScript()}</script>` : `
  <p class="note">To open this document, paste the link above into a CList collab panel.</p>`}
</body>
</html>`)
    } else {
      response.writeHead(200, { 'Content-Type': 'application/json', ...cors })
      response.end(JSON.stringify({
        id: doc.id, title: doc.title, allow_anonymous: !!doc.allow_anonymous,
        owner: ownerDisplay, server: SERVER_WS_URL, mode,
      }))
    }
    return
  }

  // GET /api/documents/:id — fetch document metadata (not Yjs content).
  if (method === 'GET' && url.pathname.startsWith('/api/documents/')) {
    const id  = decodeURIComponent(url.pathname.replace('/api/documents/', ''))
    const doc = db
      .prepare(`SELECT id, title, allow_anonymous, created_at, updated_at, expires_at
                FROM documents WHERE id = ?`)
      .get(id)
    if (!doc) {
      response.writeHead(404, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: 'not found' }))
      return
    }
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify({ ...doc, allow_anonymous: !!doc.allow_anonymous }))
    return
  }

  // PATCH /api/documents/:id — update allow_anonymous or title.
  if (method === 'PATCH' && url.pathname.startsWith('/api/documents/')) {
    const authHeader = request.headers['authorization'] || ''
    const token = authHeader.replace(/^Bearer\s+/i, '').trim()
    const result = await verifyIdentity(token)
    if (!result.ok) {
      response.writeHead(401, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: result.message }))
      return
    }
    const identity = result.identity
    const id = decodeURIComponent(url.pathname.replace('/api/documents/', ''))
    // Ownership check: resolve the caller's namespace and compare to the
    // stored owner, accepting the legacy pre-migration owner shape too.
    const namespace = await resolveNamespace(identity)
    const doc = db.prepare('SELECT owner FROM documents WHERE id = ?').get(id)
    if (!doc) {
      response.writeHead(404, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: 'document not found' }))
      return
    }
    if (doc.owner && !ownsDocument(doc.owner, identity, namespace)) {
      response.writeHead(403, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: 'forbidden' }))
      return
    }
    let body
    try { body = await readBody(request) } catch (e) {
      response.writeHead(413, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: e.message }))
      return
    }
    try {
      const updates = JSON.parse(body)
      const setClauses = []
      const params = []
      if (updates.allow_anonymous !== undefined) {
        setClauses.push('allow_anonymous = ?')
        params.push(updates.allow_anonymous ? 1 : 0)
      }
      if (updates.title !== undefined) {
        setClauses.push('title = ?')
        params.push(String(updates.title).slice(0, 500))
      }
      if (!setClauses.length) throw new Error('No updatable fields provided')
      setClauses.push('updated_at = unixepoch()')
      params.push(id)
      const result = db.prepare(
        `UPDATE documents SET ${setClauses.join(', ')} WHERE id = ?`
      ).run(...params)
      if (result.changes === 0) {
        response.writeHead(404, { 'Content-Type': 'application/json' })
        response.end(JSON.stringify({ error: 'document not found' }))
        return
      }
      response.writeHead(200, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ id }))
    } catch (e) {
      response.writeHead(400, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: e.message }))
    }
    return
  }

  // GET /share/<invitationId> — public, non-disclosing landing shell (SH03).
  if (method === 'GET' && url.pathname.startsWith('/share/')) {
    const invitationId = decodeURIComponent(url.pathname.slice('/share/'.length))
    if (!invitationId || invitationId.includes('/')) {
      response.writeHead(404, { 'Content-Type': 'text/plain' })
      response.end('not found')
      return
    }
    const nonce = randomBytes(16).toString('base64')
    const { csp, html } = renderShareShellHtml({ invitationId, nonce })
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp })
    response.end(html)
    return
  }

  // POST /api/v1/documents — create a contract-v1 document (owner Bearer).
  // Idempotent on (owner, id, operationId): identical params replay the
  // same result; changed params conflict (SH03 contract — recoverable
  // operation identity, no side-effect creation from GET).
  if (method === 'POST' && url.pathname === '/api/v1/documents') {
    const { namespace, err } = await requireOwnerAccount(request)
    if (err) { response.writeHead(err.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(err.body)); return }
    let body
    try { body = await readBody(request) } catch (e) {
      response.writeHead(413, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: e.message })); return
    }
    let parsed
    try { parsed = JSON.parse(body) } catch (e) {
      response.writeHead(400, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: 'invalid JSON' })); return
    }
    const { id, format, title, hostedEditingEnabled, expiresAt, operationId, seed } = parsed
    if (!id || !operationId) {
      response.writeHead(400, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: 'id and operationId are required' }))
      return
    }
    const result = createDocumentV1({ id, owner: namespace, format, title, hostedEditingEnabled, expiresAt, operationId, seed })
    if (!result.ok) {
      response.writeHead(result.status, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: result.error }))
      return
    }
    response.writeHead(result.status, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify(result.document))
    return
  }

  // GET /api/v1/invitations/<id>/resolve — invitation-credential auth.
  if (method === 'GET' && url.pathname.startsWith('/api/v1/invitations/') && url.pathname.endsWith('/resolve')) {
    const invitationId = decodeURIComponent(
      url.pathname.slice('/api/v1/invitations/'.length, -'/resolve'.length)
    )
    const parsedAuth = parseHttpAuthorization(request.headers['authorization'] || '')
    if (parsedAuth.kind !== 'invitation') {
      response.writeHead(401, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: 'invitation credential required' }))
      return
    }
    const result = resolveInvitation({ invitationId: parsedAuth.invitationId, secret: parsedAuth.secret })
    if (!result.ok) {
      response.writeHead(result.status, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify({ error: result.error }))
      return
    }
    response.writeHead(200, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify({
      contractVersion: CONTRACT_VERSION,
      document: result.document,
      role: result.role,
      wsUrl: SERVER_WS_URL,
      hostedEditingEnabled: !!result.document.hostedEditingEnabled,
    }))
    return
  }

  // GET/DELETE /api/v1/invitations/<id> — owner inspect / revoke.
  if (url.pathname.startsWith('/api/v1/invitations/') && !url.pathname.endsWith('/resolve')) {
    const invitationId = decodeURIComponent(url.pathname.slice('/api/v1/invitations/'.length))
    const { namespace, err } = await requireOwnerAccount(request)
    if (err) { response.writeHead(err.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(err.body)); return }
    if (method === 'GET') {
      const result = getInvitationForOwner({ invitationId, owner: namespace })
      if (!result.ok) { response.writeHead(result.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: result.error })); return }
      response.writeHead(200, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify(result.invitation))
      return
    }
    if (method === 'DELETE') {
      const result = revokeInvitation({ invitationId, owner: namespace })
      if (!result.ok) { response.writeHead(result.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: result.error })); return }
      response.writeHead(200, { 'Content-Type': 'application/json' })
      response.end(JSON.stringify(result.invitation))
      return
    }
  }

  // /api/v1/documents/<encodedId>[/invitations] — owner + invitation routes.
  // The ID is a single encodeURIComponent'd path segment (unlike the legacy
  // /api/documents/:id and /doc/... routes, which accept a literal '/' in
  // the id) so namespaced IDs round-trip unambiguously through one segment.
  {
    const m = url.pathname.match(/^\/api\/v1\/documents\/([^/]+)(\/invitations)?$/)
    if (m) {
      const id = decodeURIComponent(m[1])
      const isInvitationsSubpath = !!m[2]

      if (!isInvitationsSubpath && method === 'GET') {
        // Owner OR invitation credential — separately authorized (contract).
        const authHeader = request.headers['authorization'] || ''
        const parsedAuth = parseHttpAuthorization(authHeader)
        if (parsedAuth.kind === 'invitation') {
          const result = getDocumentForInvitation({ id, invitationId: parsedAuth.invitationId, secret: parsedAuth.secret })
          if (!result.ok) { response.writeHead(result.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: result.error })); return }
          response.writeHead(200, { 'Content-Type': 'application/json' })
          response.end(JSON.stringify({ document: result.document, role: result.role }))
          return
        }
        const { namespace, err } = await requireOwnerAccount(request)
        if (err) { response.writeHead(err.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(err.body)); return }
        const result = getDocumentForOwner({ id, owner: namespace })
        if (!result.ok) { response.writeHead(result.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: result.error })); return }
        response.writeHead(200, { 'Content-Type': 'application/json' })
        response.end(JSON.stringify(result.document))
        return
      }

      if (!isInvitationsSubpath && method === 'PATCH') {
        const { namespace, err } = await requireOwnerAccount(request)
        if (err) { response.writeHead(err.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(err.body)); return }
        let body
        try { body = await readBody(request) } catch (e) {
          response.writeHead(413, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: e.message })); return
        }
        let updates
        try { updates = JSON.parse(body) } catch (e) {
          response.writeHead(400, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: 'invalid JSON' })); return
        }
        const result = patchDocumentV1({ id, owner: namespace, updates })
        if (!result.ok) { response.writeHead(result.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: result.error })); return }
        response.writeHead(200, { 'Content-Type': 'application/json' })
        response.end(JSON.stringify(result.document))
        return
      }

      // DELETE /api/v1/documents/<id> — owner only, any format
      // (richtext/slides/latex/future). Force-close any live WS sessions on
      // this document first, so a still-open editor/reader can't re-persist
      // the Yjs doc into a fresh row (see onStoreDocument) after we delete
      // it here. Ownership is re-checked inside deleteDocumentV1 itself —
      // closing connections first is pre-emptive cleanup, not the auth gate.
      if (!isInvitationsSubpath && method === 'DELETE') {
        const { namespace, err } = await requireOwnerAccount(request)
        if (err) { response.writeHead(err.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(err.body)); return }
        hocuspocusServer?.closeConnections(id)
        const result = deleteDocumentV1({ id, owner: namespace })
        if (!result.ok) { response.writeHead(result.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: result.error })); return }
        response.writeHead(200, { 'Content-Type': 'application/json' })
        response.end(JSON.stringify({ id, deleted: true }))
        return
      }

      if (isInvitationsSubpath && method === 'POST') {
        const { namespace, err } = await requireOwnerAccount(request)
        if (err) { response.writeHead(err.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(err.body)); return }
        let body
        try { body = await readBody(request) } catch (e) {
          response.writeHead(413, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: e.message })); return
        }
        let parsed
        try { parsed = JSON.parse(body) } catch (e) {
          response.writeHead(400, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: 'invalid JSON' })); return
        }
        const { operationId, role, subjectType, secretHash, expiresAt } = parsed
        if (!operationId || !role || !secretHash) {
          response.writeHead(400, { 'Content-Type': 'application/json' })
          response.end(JSON.stringify({ error: 'operationId, role and secretHash are required' }))
          return
        }
        const result = createInvitation({ documentId: id, owner: namespace, role, subjectType, secretHash, operationId, expiresAt })
        if (!result.ok) {
          response.writeHead(result.status, { 'Content-Type': 'application/json' })
          response.end(JSON.stringify('groupGrants' in result ? { error: result.error, groupGrants: result.groupGrants } : { error: result.error }))
          return
        }
        response.writeHead(result.status, { 'Content-Type': 'application/json' })
        response.end(JSON.stringify(result.invitation))
        return
      }

      if (isInvitationsSubpath && method === 'GET') {
        const { namespace, err } = await requireOwnerAccount(request)
        if (err) { response.writeHead(err.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(err.body)); return }
        const operationId = url.searchParams.get('operationId') || undefined
        const result = listInvitations({ documentId: id, owner: namespace, operationId })
        if (!result.ok) { response.writeHead(result.status, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ error: result.error })); return }
        response.writeHead(200, { 'Content-Type': 'application/json' })
        response.end(JSON.stringify(result.invitations))
        return
      }
    }
  }

  if (await handleAdminSettingsRoutes({
    method, url, request, response, db, schema: SETTINGS_SCHEMA, requireAdmin, defaults: SETTINGS_DEFAULTS,
  })) return

  // Unrecognised route.
  response.writeHead(404, { 'Content-Type': 'application/json' })
  response.end(JSON.stringify({ error: 'not found' }))
}
