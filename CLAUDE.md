# collab

Collaborative editing server for CList, powered by Hocuspocus (Yjs) and SQLite.

## Stack
- Node.js 20 / Hocuspocus v2
- SQLite via better-sqlite3
- Yjs CRDT for conflict-free real-time sync
- Auth: local JWT/JWKS verification ("Pattern B") — see §Auth below

## Container
| Name   | Port | Network |
|--------|------|---------|
| collab | 3003 | web     |

## Domain
`collab.mooc.ca` — LIVE

## Auth
WebSocket connections pass a kvstore Bearer token via `HocuspocusProvider({ token: '...' })`.
Documents flagged `allow_anonymous=1` permit unauthenticated (read-only) connections.

- Token verification is local JWT/JWKS ("Pattern B"), hand-implemented in
  `auth.js` (`verifyIdentity()`) using the `jose` package — this app has no
  shared `clist-kvstore-auth` package import since it's the only Node app in
  the fleet; see the other apps' CLAUDE.md for the Python equivalent. A
  JWT's own `iss` claim names the kvstore instance that signed it; we fetch
  *that* instance's `/.well-known/jwks.json` and verify the ES256 signature
  — open to any issuer, no allowlist (anyone can run their own kvstore and
  interoperate). A client-supplied `kvstoreUrl` (query param or WS connection
  parameter) is never consulted for real JWTs — `iss` is tamper-proof and
  already says where to verify.
- Opaque (pre-migration) tokens carry no `iss` and can't be verified
  locally, so they fall back to the callback (`GET {KVSTORE_URL}/auth/verify`)
  — but *only* against this server's own default `KVSTORE_URL`. A client-
  supplied `kvstoreUrl` is no longer honored for this fallback (previously it
  was, with only an HTTPS-protocol check — see the removed security note
  below); opaque tokens predate federation entirely, so they could only ever
  have come from this server's own instance.
- Identity used for document ownership is qualified, not a bare username:
  `verifyIdentity()` returns `{ username, iss, qualifiedId }`, and
  `resolveNamespace()` picks did:key (preferred, portable across kvstore
  migrations) > did:web (tied to the current instance) > `qualifiedId`
  (`did:web:<host-from-iss>:users:<username>`, derived from the verified
  `iss`) as a last-resort fallback for users with no registered DID. This
  three-tier resolution already existed here before Pattern B (richer than
  most other apps); the fix was making the kvstore instance it's driven by
  come from the authenticated `iss`, not a client-supplied hint.
- Documents created before this migration stored owner as a bare
  `username@kvhost` fallback (no instance qualifier). `ownsDocument()` in
  `auth.js` accepts either the current qualifiedId shape or that legacy
  shape, so pre-migration documents stay editable by their original owner
  with no data migration needed.
- `/admin/settings` is additionally gated by a locally-reimplemented
  `isAdminIdentity(identity)` in `api.js`, not `admin_settings.js`'s own
  `isAdmin(username)` directly, because `KVSTORE_URL` is DB-overridable here
  (see Admin settings below) and `admin_settings.js`'s `isAdmin()` only
  checks the username, not which issuer vouched for it.

## Document ID conventions
- Legacy creation (`POST /api/documents`): namespaced (preferred) `{username}/{slug}` —
  only the namespace owner may CREATE it; anyone may JOIN. Legacy flat IDs are still
  accepted for backward compatibility. Client auto-namespaces bare IDs: typing
  `my-notes` → `alice/my-notes` on Join/Create.
- Invitation-v1 creation (`POST /api/v1/documents`, see below): accepts **any** `id`
  string with no namespace-prefix check at all — ownership is tracked explicitly via
  the `owner` column and enforced per-request, not inferred from the ID shape. IDs are
  passed through `encodeURIComponent`/`decodeURIComponent` unchanged (round-trips
  exactly, including slashes/spaces/symbols) in the `/api/v1/documents/<encodedId>...`
  routes and as the raw Yjs/WS document name.

## Environment
| Variable        | Default             | Purpose                      |
|-----------------|---------------------|------------------------------|
| KVSTORE_URL     | https://kvstore.mooc.ca | This app's own kvstore instance — opaque-token fallback target and sole trusted admin issuer (overridable at runtime, see Admin settings). Must be the public HTTPS URL, not an internal Docker address — a verified JWT's `iss` is always the public URL. |
| DATA_DIR        | /data               | SQLite database directory    |
| PORT            | 3003                | Listen port                  |
| ADMIN_USERNAMES | (none)              | Comma-separated usernames allowed to use `/admin/settings` |

## API

### Legacy (`accessPolicy: 'legacy'` documents)
| Method | Path                | Auth     | Description                        |
|--------|---------------------|----------|------------------------------------|
| GET    | /health             | none     | Health check                       |
| POST   | /api/register       | Bearer   | Register user (stores username+DID) |
| GET    | /api/documents      | Bearer   | List all documents (newest first)  |
| POST   | /api/documents      | Bearer   | Create document record             |
| GET    | /api/documents/{id} | none (public, despite the name) | Get document metadata |
| PATCH  | /api/documents/{id} | Bearer, ownership-checked | Update title or allow_anonymous |
| GET    | /doc/{id}/edit      | none     | HTML share page (or JSON for API). Treats any `invitation-v1` document as not-found — see Invitation-based sharing below |
| GET    | /doc/{id}/read      | none     | HTML share page (read-only mode). Same invitation-v1 exclusion as above |
| WS     | /                   | token    | Hocuspocus WebSocket endpoint      |
| GET/PUT | /admin/settings    | Bearer, admin | Generic admin-editable settings pattern (see below) |

### Invitation-based sharing v1 (`accessPolicy: 'invitation-v1'` documents — SH03)
See `/srv/shared/` or the adopted contract doc for the full protocol rationale; this
table is the as-implemented wire surface.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | /api/capabilities | none | `{contractVersion, formats, invitation:{supported,roles}, groupGrants:false, hostedEditingPolicy, revocationExpiry, hostedReaders, hostedEditors, latexProjectVersions}` |
| POST | /api/v1/documents | owner Bearer | Create a v1 document. Body: `{id, format?, title?, hostedEditingEnabled?, expiresAt?, operationId, seed?}`. Idempotent on `(id, owner, operationId)`: identical replay → 200; changed params → 409; id already used by a legacy doc → 409. `seed` (format `'latex'` only, see Multi-file LaTeX projects below) is folded into the idempotency check too — same `operationId` with a changed seed → 409 |
| GET | /api/v1/documents/{encodedId} | owner Bearer, or invitation credential | Owner gets full metadata (403 if not owner); an invitation credential resolves via the same path and returns `{document, role}` |
| PATCH | /api/v1/documents/{encodedId} | owner Bearer | Only `title`, `hostedEditingEnabled`, `expiresAt` are updatable — `format`/`accessPolicy` are not patchable metadata fields; a body with none of the three → 400 |
| DELETE | /api/v1/documents/{encodedId} | owner Bearer | Deletes the document (any format — richtext/slides/latex/future) and cascade-deletes all of its invitations. 404 if missing, 409 if not an invitation-v1 document (legacy documents have no owner-only guarantee — see Legacy table above — so this route never touches them), 403 if not the owner. See Document deletion below for the live-session handling and a known residual race |
| POST | /api/v1/documents/{encodedId}/invitations | owner Bearer | Create a link invitation. Body: `{operationId, role: 'read'\|'edit', secretHash, expiresAt?}`. `secretHash` = base64url(SHA-256(32 random raw bytes)), the raw secret is generated and kept client-side only. Idempotent on `(documentId, owner, operationId)`. Response never includes the secret/hash |
| GET | /api/v1/documents/{encodedId}/invitations | owner Bearer | List invitations (nonsecret), optional `?operationId=` filter |
| GET | /api/v1/invitations/{id} | owner Bearer | Inspect one invitation (nonsecret) |
| DELETE | /api/v1/invitations/{id} | owner Bearer | Revoke — invalidates the grant only, never deletes the document or other invitations. Idempotent |
| GET | /api/v1/invitations/{id}/resolve | invitation credential | `{contractVersion, document, role, wsUrl, hostedEditingEnabled}`. 403 bad secret, 404 unknown, 410 revoked/expired (document or invitation) |
| GET | /share/{invitationId} | none (public, non-disclosing) | Minimal landing shell; secret stays in the URL `#key=` fragment, never sent to the server until the client resolves it. Byte-identical shape for a real vs. nonexistent invitation ID — never discloses title/content |
| WS | / | token (see below) | Same Hocuspocus endpoint as legacy; invitation credentials are discriminated before any account/kvstore lookup |

**Auth envelopes** (as implemented in `grants.js`):
- HTTP: `Authorization: CListInvitation <base64url(JSON {version:1, invitationId, secret})>`
- WS token parameter: `clist-invite-v1:<JSON {version:1, invitationId, secret}>` (literal JSON, not base64)
- Both are parsed and rejected (`malformed`/`unrecognized_scheme`) *before* any account/JWT/kvstore
  code runs — an invitation secret is never sent to kvstore, and a malformed invitation-shaped
  credential never falls through to the legacy opaque-token path.

**Mode reduction** (requested `?mode=read|edit` on WS connect, enforced via `connection.readOnly`,
same mechanism as SH01a):
| Invitation role | Requested mode | Result |
|---|---|---|
| read | read / none | read-only connection |
| read | edit | connection refused outright (no escalation) |
| edit | read | downgraded to read-only |
| edit | edit / none | full edit |

**Revocation/expiry invalidate live sessions, not just new connections**: `onAuthenticate` returns
`{ grant: { kind: 'invitation', invitationId } }` into Hocuspocus's per-connection `context`;
`beforeHandleMessage` re-checks `revalidateInvitation(invitationId)` on every incoming message and
throws (force-closing the socket) the moment a grant is revoked or expires — an already-open
session stops working immediately on the next message, no reconnect required to take effect.
  - This alone only covers a connection that itself sends something (an editor's own edit
    attempt, or an awareness/presence update). A **passive** read-only holder who sends nothing
    at all has nothing to trigger that check, and Hocuspocus's own broadcast path
    (`Document.handleUpdate`/`handleAwarenessUpdate` in `@hocuspocus/server`) sends to every
    connected socket unconditionally, with no revocation check of its own — confirmed by reading
    the library source, and by an empirical test (a silent read-only connection kept receiving
    other users' edits indefinitely after its invitation was revoked, before this fix). So
    `server.js` also runs a proactive timer, independent of message traffic: the `connected` hook
    starts a `setInterval` (`INVITATION_REVALIDATION_INTERVAL_MS`, currently 5000ms) per
    invitation-based connection that re-checks `revalidateInvitation()` and force-closes the real
    Hocuspocus `Connection` instance (via `connectionInstance.close(...)`, not just the thrown-error
    path) the moment it goes invalid; `onDisconnect` clears the timer on ordinary disconnects.
    Net effect: an already-open invitation-based session — editing or passive — is dropped within
    one revalidation interval of revoke/expire, not strictly "immediately," but bounded and without
    requiring the holder to send anything. Covered by `test/sh03-tests.mjs` H5.

**Owner identity**: a v1 document's `owner` column is a verified namespace (did:key > did:web >
qualifiedId, same resolution as legacy). Only the owner may connect via account Bearer token to a
v1 document over WS, or use any `/api/v1/...` owner-only route — an edit invitation grants content
read/edit only, never sharing administration, policy changes, or document deletion. The legacy
`allow_anonymous`/any-authenticated-user fallback never applies to `invitation-v1` documents,
including through the old `/doc/...` and `/api/documents/...` routes.

**Known gaps / not implemented** (tracked, not silently promised): `contentRevision` (contract §2)
is not yet in `toDocMeta()`; group grants (`subject.type:'group'`) are explicitly rejected with
`groupGrants:false`, per contract — no group UI/storage/DID-resolution exists.

**Document deletion (2026-12-17, implemented)**: `DELETE /api/v1/documents/{encodedId}`, owner
only, scoped to invitation-v1 documents only (`deleteDocumentV1` in `grants.js` — same
404/409/403 ordering as `patchDocumentV1`). Deliberately **not** extended to legacy documents:
pre-migration legacy rows can have a NULL `owner` column, so an owner-only guarantee can't be
enforced for all of them; invitation-v1 is also where richtext/slides/latex formats actually
live going forward. Deleting cascade-deletes every invitation row pointing at that document
(`DELETE FROM invitations WHERE document_id = ?`) — nothing is left behind to 404 on resolve.
- **Live-session handling**: before deleting, the route calls `hocuspocusServer.closeConnections(id)`
  (the real `@hocuspocus/server` `Server` instance, injected into `api.js` at startup via
  `setHocuspocusServer()` — called once from `server.js` right after `Server.configure(...)`,
  since `server.js` already imports `handleRequest` from `api.js` and a reverse import would be
  circular) to force-close any open WS editors/readers on the document before the row is
  removed. This is needed because `onStoreDocument` (`server.js`) upserts on every store — a
  live session's own pending debounced write landing *after* the DB delete would otherwise
  resurrect a bare row.
- **Known residual race (accepted, not fixed — documented, not silently promised)**: closing
  connections and deleting the row are not a single atomic step. (a) The async flush inside
  `onStoreDocument` means there's a narrow window where an in-flight store from the
  just-closed session could still land after the delete — same bounded-not-instant tradeoff
  this file already accepts elsewhere (e.g. the 5s invitation revalidation interval), not
  solved with extension-hook synchronization since that would need one-off cleanup machinery
  per delete call for no real gain at this scope. (b) `onAuthenticate`'s account-token path
  does an unconditional `INSERT OR IGNORE INTO documents (id, owner)` for *any* nonexistent/
  non-v1 document on a new connection — a client that auto-reconnects (default
  `HocuspocusProvider` behavior) immediately after its document is deleted will silently
  recreate it as a bare **legacy** document (wrong format/access_policy, invitation-v1-ness
  lost). This is pre-existing general behavior of the connect path for any nonexistent
  document id, not something newly introduced by adding delete, so it was left alone rather
  than widening this task's scope.
- Regression coverage: `test/sh03-tests.mjs` section R (R1–R6: owner delete, non-owner 403,
  already-deleted 404, legacy-document 409, invitation cascade-delete + resolve 404, and a live
  WS editing session force-closed by the route with the row confirmed still gone afterward).

**Hosted reading for Slides/LaTeX (SH04, implemented)**: `capabilities().hostedReaders` is
`['richtext', 'slides', 'latex']`. `GET /share/{invitationId}` for a `slides`/`latex` document with
role `read` (or role `edit`, since there's no hosted editor for these formats) mounts a dedicated
read-only viewer instead of the richtext editor:
- Built from `api.js`'s `mount(info)`, which for `format === 'slides' || format === 'latex'` injects
  `window.__collabConfig.parameters = { mode: 'read' }` and a module script importing
  `createSlideReader` (from `assets/slides/editor.js`, served at `/assets/slides/editor.js` — also
  `.css`/`LICENSE`) for slides, or a plain Yjs `Y.Text('latex-source').observe()` render loop for
  latex. Neither reader ever mutates the Yjs document.
- Slides viewer: title, "Read-only" badge, connection status, Previous/Next slide navigation with
  a position indicator; live-updates via the same Yjs subscription without a page reload.
- LaTeX viewer: renders the literal `latex-source` text verbatim (no PDF compilation); also
  live-updates without reload.
- Both readers register `onAuthenticationFailed` (shows "Access denied — this invitation may have
  been revoked or expired." and tears down) and a `pagehide` listener that destroys the
  provider/reader — confirmed in a real browser (not just HTTP/Node tests) that revocation while a
  passive reader is open force-closes it and updates the UI within one revalidation interval, and
  that navigating away cleanly drops the WS connection (checked at the OS socket level).
- CSP (`script-src`, `img-src: data:`) and the asset-serving routes were extended accordingly in
  `api.js`. `grants.js`'s `capabilities()` is the only change there; `server.js`'s Hocuspocus hooks
  needed no changes — they were already format-agnostic.
- Regression coverage: `test/sh03-tests.mjs` sections O1–O19 (invitation resolve for slides/latex,
  mode reduction, and — per O18/O19 — a passive-reader-plus-active-writer proof that a *silently*
  revoked/expired invitation is force-closed and receives nothing sent after the close, not just
  nothing sent during an ambiguous wait window).

**Hosted editing for Slides/LaTeX (Phase L, implemented)**: `capabilities().hostedEditors` is now
`['richtext', 'slides', 'latex']`. `GET /share/{invitationId}` for a `slides`/`latex` document
mounts a real hosted editor instead of the read-only viewer when `info.role === 'edit' &&
info.hostedEditingEnabled` (computed client-side in `api.js`'s `mount(info)`, same gate richtext
already used) — otherwise it falls back to the SH04 read-only viewer above.
- Built from `api.js`'s `slidesEditorModuleScript()` / `latexEditorModuleScript()`, which for
  slides import and run the full `createSlideEditor(container, options)` (the same editor CList
  itself uses, via `assets/slides/editor.js`'s `openSharedDocument` path — toolbar, slide list,
  drag/rotate/resize handles, text editing, all mutating the real Yjs shapes directly), and for
  latex render a `<textarea>` bound to `latex-source` through a **concurrency-safe diff**: on
  local input, compute the common prefix/suffix between the old and new textarea value inside
  `ydoc.transact()` and apply only `text.delete(start, oldEnd-start)` +
  `text.insert(start, newValue.slice(start,newEnd))` — never replacing the whole `Y.Text` — so a
  concurrent remote edit merges instead of being clobbered. This was an explicit design
  requirement (hosted LaTeX editing needed a concurrency-safe binding) and was empirically verified
  this phase: a local browser edit and a concurrent raw-WS remote edit both survived and merged
  correctly in the same document.
- `mount()` picks the container element/import per format (`slides-editor` div vs. `#latex-source`
  pre / `<textarea id="latex-editor">`), and CSS for both editor surfaces was added alongside the
  existing reader CSS.
- Server-side enforcement needed no changes: `onAuthenticate`/`beforeHandleMessage`/mode-reduction
  were already format-agnostic, so an edit-role invitation requesting `mode=edit` already worked
  over the raw WS protocol before this phase — hosted editing adds a client-side UI on top of an
  access path that already existed. `hostedEditingEnabled=false` only suppresses that client-side
  UI decision; it has never gated the underlying WS edit protocol itself (same as it already
  didn't for richtext).
- Verified manually in a real browser this phase (via a disposable local instance + a self-signed
  TLS stunnel, since `agent-browser` needs a real `https`/`wss` origin to satisfy the production
  CSP) for both formats: Slides move/rotate/resize/text-edit and LaTeX concurrent-edit merging, each
  independently confirmed by reading the persisted Yjs state back over a separate WS connection.
- Regression coverage: `test/sh03-tests.mjs` section P (P1–P6: capabilities/resolve flags,
  write-persistence over the hosted-editor's own WS path for both formats, concurrent
  multi-session CRDT merge for both formats, an *active* hosted-editing session force-closed on
  mid-session revocation — not just the passive-reader case O18/O19 already covered — and the
  `hostedEditingEnabled=false` protocol-boundary check).

**Multi-file LaTeX projects (2026-12-16, implemented)**: a `latex` document can now optionally
hold several `.tex` files (not just one `latex-source` blob), matching CList's own multi-file
project editor. This is purely additive/opt-in — a `latex` document created with no `seed` is
completely unaffected and keeps using the single-`Y.Text('latex-source')` shape exactly as
before; a document is never auto-seeded into the multi-file shape on open.
- **Vendored modules**: `assets/latex-project/` holds 7 files copied byte-for-byte from CList's
  `js/editors/shared/` (`latex-project-contract.js`, `latex-project-yjs.js`,
  `latex-project-operations.js`, `latex-project-controller.js`, `latex-project-view.js`,
  `keyed-part-list.js`, `collaborative-part-selection.js`), served same-origin at
  `GET /assets/latex-project/<name>.js` (mirrors the `/assets/slides/*` pattern) so the `/share`
  page's CSP (`script-src 'self'`) covers them with no change needed. `latex-project-contract.js`
  and `latex-project-yjs.js` (pure, DOM-free) are also imported directly server-side, in
  `grants.js`, for validation and seed-doc construction.
- **Seeded creation**: `POST /api/v1/documents` accepts `seed` (a `CListLatexProjectSnapshot` —
  `{schemaVersion, mainFileId, files:[{id, path, source, removed?}]}`) only for `format: 'latex'`.
  `grants.js`'s `createDocumentV1` validates it with `validateLatexProject` (400
  `{error:{code,message}}` on any failure — bad filename, duplicate path, oversized
  file/project, missing/removed main file, wrong `schemaVersion` — before any row is written),
  canonicalizes and SHA-256-hashes it (`create_seed_hash` column), and on a fresh insert builds
  the Yjs seed doc (`createLatexProjectDocument(Y, seed)` → `Y.encodeStateAsUpdate()`) as the
  `data` column of the *same* single `INSERT` that already creates the row — one atomic SQLite
  statement, no transaction wrapper needed. No new row is left behind on a rejected seed.
- **Hosted editor/reader branching**: `latexReaderModuleScript()`/`latexEditorModuleScript()` in
  `api.js`, after the Hocuspocus `onSynced` fires, first check whether the doc actually has
  *both* the `latex-project` and `latex-files` Yjs shares. Three outcomes, not two:
  - **Neither share exists** → genuinely legacy document (or an old cached client that never
    seeded them) → falls back unchanged to the original single-`latex-source` textarea/pre.
  - **Both shares exist and `createLatexProjectController(...)` mounts successfully** → the
    vendored `createLatexProjectView` multi-file UI (file tabs, New/Rename/Remove/Restore/
    Set-main, each file bound via a `<textarea>`/`<pre>` using the same concurrency-safe
    common-prefix/suffix diff Phase L already proved for single-file LaTeX), built into a
    detached wrapper `<div>` and only attached after construction succeeds.
  - **The shares exist but mounting throws anyway** (corrupt structure, or a `schemaVersion`
    this server doesn't support — `readLatexProjectSnapshot`'s own `UnsupportedVersion`/
    `InvalidFile` errors) → this is a damaged/unsupported multi-file project, not a legacy
    document, so it shows an explicit `.latex-project-error` message (the thrown error's
    `message`, plus a pointer to contact the document owner) instead of silently falling back to
    the single-file editor — which would otherwise render an empty textarea (`latex-source`
    doesn't exist on this doc) and hide the real problem. (Fixed 2026-12-16, same day as the
    initial build, per review feedback on the first version of this fallback logic, which caught
    both cases identically.)
  `mount()` injects one generic `<div id="latex-root">` for `format==='latex'` and lets the
  module script decide. CSS for the vendored view's classes (`latex-project`,
  `latex-project-editor`, `btn-small`, `error-message`, `feed-status-message`) plus the new
  `.latex-project-error` block was added to `renderShareShellHtml()`'s `<style>` block.
- **`BODY_LIMIT`** (the shared raw-HTTP-body cap in `api.js`) was raised from 64 KB to 512 KB:
  the seed's `LATEX_PROJECT_LIMITS.maxTotalBytes` is 200,000 bytes, which as escaped JSON can
  approach double that, and the old 64 KB cap caused a bare `ECONNRESET` (not a clean 400) for
  any seed anywhere near its own documented size limit.
- **Capability**: `capabilities().latexProjectVersions` is `[1]` — the seed schema version(s)
  accepted/rendered. Added only after the creation + hosted editor/reader work above was built
  and tested, per the original request's own sequencing.
- Regression coverage: `test/sh03-tests.mjs` section Q (Q1–Q10: seeded creation persisting
  through a fresh/"reopened" connection, idempotent replay, seed-mismatch 409, six distinct
  invalid-seed 400 cases each confirmed to leave no row behind, two-participant concurrent edits
  to different files and to the *same* file (CRDT merge), structural operations — rename,
  main-file change, remove-with-replacement concurrent with an unrelated edit, restore-after-
  remove, and an unrepaired duplicate-path conflict — round-tripping over raw Yjs, mode=read
  unable to mutate project state, an *active* multi-file edit session force-closed on revocation,
  a no-seed `latex` document never auto-gaining the multi-file shares, and the `capabilities()`
  flag). The vendored UI's own DOM (file tabs, controls) is not exercised by this Node/WS
  harness — only manually, in a real browser.
- **Not done / out of scope**: CList's own native single-file LaTeX editor was not made
  multi-file-aware as part of this — this phase is Collab-server (hosted `/share`) support only.
- **Initialization-order bug (fixed 2026-12-17)**: the first shipped version of the branching
  above (previous bullet) constructed `createLatexProjectView`/`createLatexProjectController`
  against a wrapper `<div>` that was only appended to the live `#latex-root` *after*
  construction. The vendored view's `current()` gate checks `container.isConnected`, and the
  controller's constructor runs one synchronous `refresh()` at the end — so with the wrapper
  still detached at that point, that first refresh silently no-op'd. Both the editor and reader
  mounted "successfully" (connected, no error), but the file nav and source/editor host stayed
  permanently empty — nothing re-triggers that refresh once the wrapper is appended afterward.
  Fixed in both `latexReaderModuleScript()`'s and `latexEditorModuleScript()`'s
  `mountProject()`: `root.appendChild(wrapper)` now happens *before*
  `createLatexProjectView`/`createLatexProjectController`, wrapped in try/catch that destroys
  whatever got constructed and removes the wrapper on failure (rethrowing so the existing
  `.latex-project-error` path handles it — see the bullet above). Verified with a disposable
  local instance and a real browser: first-open rendering (no second open/reload/mutation
  needed), live sync, reader read-only enforcement, all five file-management controls, reconnect
  without duplication, the corrupt-schema error path on a fresh connection, and narrow-viewport
  layout. Regression harness: `test/browser-repro/` (see below) — committed because the existing
  Node/WS harness (previous bullet) cannot see this DOM-level bug class at all.

## Admin settings

Implements the generic admin-editable settings pattern (see
`/srv/shared/clist-server-admin/node/admin_settings.js` for the canonical reference copy — this
app's `admin_settings.js` is a verbatim copy kept in sync by hand, since Node can't consume the
`clist-server-admin` Python package). This is the
Node + better-sqlite3 + manual-`http`-routing variant: `handleAdminSettingsRoutes({...})` is called
inline from `api.js`'s existing if-chain dispatcher (`handleRequest`), not registered on a
framework router, since collab has none.

Settings are stored in the `app_settings` SQLite table (`CREATE TABLE IF NOT EXISTS`, created by
`initSettingsTable(db)` in `db.js`). An admin (username in `ADMIN_USERNAMES`) can `GET`/`PUT`
`/admin/settings` with a Bearer token verified against the default kvstore instance.

Current fields:
- `ENABLED` (boolean, default `true`) — kill switch for the HTTP API. Checked as the first
  thing in `api.js`'s `handleRequest` after the `/health` check, before every other route
  except `/admin/settings`; when `false`, returns `503 {"error": "Service temporarily disabled
  by administrator"}`.
- `WS_ENABLED` (boolean, default `true`) — separate kill switch for the real-time editing
  WebSocket (Hocuspocus) protocol, independent of `ENABLED`. Checked in `server.js`'s
  `onAuthenticate`; when `false`, new connection attempts are rejected (`throw new Error(...)`,
  which Hocuspocus surfaces to the client as an auth failure). Existing open editing sessions
  are not forcibly dropped — only new connection attempts are gated.
- `KVSTORE_URL` (text, not sensitive) — this app's own kvstore instance: the opaque-token
  fallback verification target, and the sole trusted admin issuer (see Auth above). Falls back to
  the `KVSTORE_URL` env var if no override has been saved; reads happen at point of use via
  `getSetting(db, "KVSTORE_URL", ...)`, so a saved override takes effect immediately, no restart.
  Since 2026-12-22 a PUT is validated (`validatePublicHttpsUrl` in `api.js`): it must be
  `https://` with a public dotted hostname — Docker names, localhost, IP literals, credentials,
  query and fragment are rejected with 400.
  Caution: since this is also the trusted-admin-issuer, saving a bad value here can lock the
  admin out of `/admin/settings` itself (ordinary callers are unaffected — their JWT verification
  is open to any issuer regardless of this setting). Recovery doesn't need a restart — a direct
  SQLite write: `docker exec collab sqlite3 /data/collab.db "UPDATE app_settings SET value =
  'https://kvstore.mooc.ca' WHERE key = 'KVSTORE_URL'"` (adjust path/value for collab2).

**Security note (resolved by the Pattern B migration):** collab previously accepted an arbitrary
**client-supplied** `kvstoreUrl` per request (via a `?kvstoreUrl=` query param, or a WS connection
parameter) for token verification, with only an HTTPS-protocol check applied — unlike
`annotations`/`opml2json`, there was no domain allowlist. This is now closed: real JWTs are
verified against their own tamper-proof `iss` claim (open to any issuer by design, not a
client-supplied hint), and the opaque-token fallback only ever targets this app's own
`KVSTORE_URL` — a client-supplied `kvstoreUrl` is no longer read anywhere.

## Database
SQLite at `$DATA_DIR/collab.db` — `documents` table:
- `id` TEXT PRIMARY KEY
- `title` TEXT
- `data` BLOB (Yjs binary state, updated by Hocuspocus after each change)
- `created_at`, `updated_at` INTEGER (Unix timestamps)
- `allow_anonymous` INTEGER (0/1)
- `expires_at` INTEGER (NULL = permanent; document expiry, distinct from any invitation's own expiry)
- `owner` TEXT (resolved namespace of creator; NULL for legacy docs)
- `format` TEXT NOT NULL DEFAULT `'richtext'` (SH03; `richtext`/`slides`/`latex` — storage only, see API table above for hosted support)
- `access_policy` TEXT NOT NULL DEFAULT `'legacy'` (SH03; `'legacy'` or `'invitation-v1'` — explicit, never inferred from the ID)
- `hosted_editing_enabled` INTEGER NOT NULL DEFAULT 1 (SH03; gates only the server's own standalone `/share` editor UI, independent of invitation role/embedded editing/hosted reading)
- `create_operation_id` TEXT (SH03; paired with `owner` for idempotent-creation replay detection)
- `create_seed_hash` TEXT (multi-file LaTeX projects, 2026-12-16; SHA-256 of the canonicalized
  `seed` given at creation, NULL if none — folded into the idempotency check alongside
  `create_operation_id`)

`invitations` table (SH03, additive — link invitations only; typed-subject design leaves room for
future group grants without a second permission engine):
- `id` TEXT PRIMARY KEY, `document_id` TEXT, `role` TEXT CHECK(`read`\|`edit`)
- `subject_type` TEXT NOT NULL DEFAULT `'link'` (only `'link'` implemented; unsupported types rejected explicitly)
- `subject_id` TEXT, `secret_hash` TEXT (never the raw secret), `operation_id` TEXT, `owner` TEXT
- `created_at`, `expires_at`, `revoked_at` INTEGER
- Unique index on `(document_id, owner, operation_id)`; index on `document_id`

All SH03 columns/tables are added via idempotent `CREATE TABLE IF NOT EXISTS` / `ALTER TABLE`
wrapped in `try{}catch{}` in `db.js`, run automatically at every server startup — safe against a
database that already has them, no manual migration step needed.

Also: `users` table — `did_key` (TEXT PRIMARY KEY), `did_web`, `username`, `kvhost`,
`registered_at` (migrated from an earlier `username`/`did`/`registered_at` shape — see `db.js`'s
startup migration block, which rebuilds the table on first run against an old schema)

## Testing
`test/sh03-tests.mjs` — reproducible regression harness (legacy/SH01a cases + SH03 invitation
contract: creation, invitations, resolve/mode-reduction, revocation/expiry, hosted-editing flag,
`/share` and legacy-route non-disclosure, namespace/encoded-ID round-trip). Spawns the real
`server.js` against a disposable temp SQLite DB and a stub kvstore — never touches live `data/`.
See `test/README.md`. Run before rebuilding after any change to `server.js`/`grants.js`/`api.js`/
`auth.js`/`db.js`:
```bash
cd /srv/apps/collab
npm install   # pulls in test-only devDependencies too
npm test
```

`test/browser-repro/` — disposable real-browser harness for the hosted multi-file LaTeX UI
specifically (file nav/editor/reader DOM, which `sh03-tests.mjs` cannot see — it only drives the
WS protocol, not a browser). Manual/on-demand, not part of `npm test`. See its own README.md.
Re-run after any change to `latexReaderModuleScript`/`latexEditorModuleScript`/`mountProject` in
`api.js` or to the vendored `assets/latex-project/*.js` modules.

## Rebuild
```bash
cd /srv/apps/collab
docker compose up -d --build
```
`collab2` (collab.downes.ca) builds from this same source (`build: ../collab` in its own
`docker-compose.yml`) — rebuild it too after any change here:
```bash
cd /srv/apps/collab2
docker compose up -d --build
```
