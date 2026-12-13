// SH03: service-published API reference, served at /api/index.md (raw
// source) and /api/index.html (rendered). One markdown source of truth —
// renderMarkdown() below is a small renderer for exactly the subset of
// markdown this document uses, not a general-purpose implementation.
export const API_DOC_MARKDOWN = `# CList Collab API

This is the as-implemented wire contract for \`collab.mooc.ca\`. It covers the
invitation-based sharing surface (contract v1, "SH03"). The legacy document
API (\`/api/register\`, \`/doc/{id}/edit\|read\`, admin settings) is unchanged
and not repeated here, except for \`GET /api/documents\`'s \`format\` field,
documented below, since it's new.

## Capabilities

\`GET /api/capabilities\` — no auth. Advertises what this server supports so
clients can feature-detect rather than hardcode assumptions:

\`\`\`json
{
  "contractVersion": 1,
  "formats": ["richtext", "slides", "latex"],
  "invitation": { "supported": true, "roles": ["read", "edit"] },
  "groupGrants": false,
  "hostedEditingPolicy": true,
  "revocationExpiry": true,
  "hostedReaders": ["richtext", "slides", "latex"],
  "hostedEditors": ["richtext", "slides", "latex"]
}
\`\`\`

\`groupGrants: false\` means invitation \`subject.type\` only supports \`"link"\`
today; group-typed subjects are rejected explicitly, not silently ignored.
\`hostedReaders\`/\`hostedEditors\` list only the formats this server can
actually render/edit in its own hosted \`/share\` view — \`formats\` lists every
format that can be stored, which is broader.

## Document listing — \`GET /api/documents\`

Auth: owner Bearer (account token). Unchanged otherwise: still the same
array shape, same owner-only filtering (including the legacy
\`username@kvhost\` owner fallback), same opaque \`id\` values, same existing
fields. Each row now also carries \`format\`:

\`\`\`json
[
  { "id": "alice/notes", "title": "Notes", "allow_anonymous": false,
    "created_at": 1765000000, "updated_at": 1765000100, "expires_at": null,
    "format": "richtext" },
  { "id": "alice/old-doc", "title": "Untitled", "allow_anonymous": false,
    "created_at": 1700000000, "updated_at": 1700000100, "expires_at": null,
    "format": null }
]
\`\`\`

\`format\` is one of \`"richtext"\`, \`"slides"\`, \`"latex"\`, or \`null\` when it
can't be reliably identified — unknown never silently becomes \`"richtext"\`.

- For an \`invitation-v1\` document, \`format\` is the value the owner declared
  at creation time (\`POST /api/v1/documents\`'s \`format\`), which is already
  authoritative — no inspection of content is needed or performed.
- For a legacy document, the stored \`format\` column is **not** evidence of
  anything — it's only ever the blanket default SQLite applied when the
  column was added, to every pre-existing row alike. So instead, legacy rows
  are classified read-only from their actual stored Yjs content: a non-empty
  richtext \`Y.XmlFragment\` (TipTap's own default shared-type name,
  \`"default"\`) reports \`"richtext"\`; a non-empty \`Y.Text\` under
  \`"latex-source"\` reports \`"latex"\`; a non-empty \`Y.Map\` under
  \`"slide-pages"\` or \`"slide-objects"\` reports \`"slides"\`. This is never
  inferred from the id, slug, title, file extension, or which editor last
  touched it. A document matching none of these (empty content) or more than
  one (an unexpected/ambiguous shape) reports \`null\`, as does a document
  whose stored Yjs state fails to decode at all — a corrupt record is
  reported as unknown, not guessed, and is never excluded from the list or
  allowed to break it for other rows.
- Classification only ever reads the already-loaded \`data\` column into a
  disposable, in-memory Yjs document to inspect its shape — it never writes
  back, and never touches the live, persisted copy or any open editing
  session's state. Listing a document never changes its title, content,
  \`access_policy\`, \`allow_anonymous\`, timestamps, invitations, or hosted-
  editing settings.

## Document lifecycle

### Create — \`POST /api/v1/documents\`

Auth: owner Bearer (account token).

Request:

\`\`\`json
{
  "id": "any string, no namespace convention required",
  "format": "richtext | slides | latex",
  "title": "optional",
  "hostedEditingEnabled": true,
  "expiresAt": 1234567890,
  "operationId": "client-generated idempotency key, required"
}
\`\`\`

Only \`id\` and \`operationId\` are required. \`format\` defaults to \`richtext\`,
\`hostedEditingEnabled\` defaults to \`true\`, \`title\` defaults to \`""\`,
\`expiresAt\` defaults to \`null\` (no document expiry).

Response (\`201\` new, \`200\` identical replay):

\`\`\`json
{
  "id": "...",
  "format": "...",
  "title": "...",
  "accessPolicy": "invitation-v1",
  "hostedEditingEnabled": true,
  "expiresAt": null,
  "createdAt": 1234567890,
  "updatedAt": 1234567890
}
\`\`\`

Idempotency is keyed on \`(owner, id, operationId)\`:

- Same key, identical other params → \`200\`, returns the stored result again.
- Same key, different params → \`409 "operationId already used with different parameters"\`.
- \`id\` already used by a legacy document → \`409 "id already in use by a legacy document"\`.
- \`id\` already used by a different operation on a v1 document → \`409 "document id already exists"\`.

There is no separate "look up by operationId" endpoint for documents —
recovery after a lost response is: resubmit the identical create request and
read back the \`200\` replay.

### Read / update

- \`GET /api/v1/documents/{encodedId}\` — owner Bearer **or** an invitation
  credential (see Auth below), discriminated by the \`Authorization\` header
  shape before any owner check runs. Owner gets the full metadata object
  above (\`403\` if not the owner). An invitation credential gets
  \`{ "document": {...}, "role": "read|edit" }\` (\`403\` if the invitation isn't
  bound to this document).
- \`PATCH /api/v1/documents/{encodedId}\` — owner Bearer only. Only \`title\`,
  \`hostedEditingEnabled\`, \`expiresAt\` are updatable metadata; \`format\` and
  \`accessPolicy\` are not patchable (format changes need content migration,
  accessPolicy changes would be a legacy↔v1 cutover). A body with none of the
  three updatable fields → \`400\`.

\`{encodedId}\` is a single \`encodeURIComponent\`'d path segment — unlike the
legacy routes, a v1 document ID has no namespace convention and may contain
\`/\`, spaces or symbols; it round-trips exactly through this one segment.

## Invitations

### Create — \`POST /api/v1/documents/{encodedId}/invitations\`

Auth: owner Bearer only.

Request:

\`\`\`json
{
  "operationId": "...",
  "role": "read | edit",
  "subjectType": "link",
  "secretHash": "base64url(SHA-256(32 random raw bytes))",
  "expiresAt": 1234567890
}
\`\`\`

\`operationId\`, \`role\`, \`secretHash\` are required. \`subjectType\` defaults to
\`"link"\`, the only implemented value — anything else returns
\`400 { "error": "unsupported subject type '<x>'", "groupGrants": false }\`.

The server never sees or stores the raw secret — only its hash. The client
generates 32 random bytes, keeps them (base64url-encoded) as the secret, and
sends \`SHA-256(raw bytes)\` (also base64url-encoded) as \`secretHash\`.

Response (\`201\` new, \`200\` identical replay):

\`\`\`json
{
  "id": "...",
  "documentId": "...",
  "role": "read | edit",
  "subject": { "type": "link" },
  "createdAt": 1234567890,
  "expiresAt": null,
  "revokedAt": null,
  "operationId": "..."
}
\`\`\`

Never includes the secret or its hash. Idempotency is keyed on
\`(documentId, owner, operationId)\`, same replay/conflict semantics as
document creation above.

### Lookup, list, revoke

- \`GET /api/v1/documents/{encodedId}/invitations\` — owner only, nonsecret
  list. Optional \`?operationId=<id>\` filters to one operation — this is how
  an owner recovers a lost creation response (minus the secret, which only
  ever existed client-side) without risking a duplicate create.
- \`GET /api/v1/invitations/{id}\` — owner only, inspect one invitation
  (nonsecret).
- \`DELETE /api/v1/invitations/{id}\` — owner only, revoke. Idempotent — only
  sets \`revokedAt\` once. Never deletes the document or any other invitation.

### Resolve — \`GET /api/v1/invitations/{id}/resolve\`

Auth: invitation credential (not Bearer) — see Auth below.

Response (\`200\`):

\`\`\`json
{
  "contractVersion": 1,
  "document": {
    "id": "...", "format": "...", "title": "...",
    "accessPolicy": "invitation-v1", "hostedEditingEnabled": true,
    "expiresAt": null, "createdAt": 1234567890, "updatedAt": 1234567890
  },
  "role": "read | edit",
  "wsUrl": "wss://collab.mooc.ca",
  "hostedEditingEnabled": true
}
\`\`\`

No secret or hash ever appears in the response. Failure modes:
\`404\` unknown invitation, \`403\` bad secret, \`410\` revoked or expired
(invitation **or** document), \`409\` if the bound document is somehow no
longer \`invitation-v1\`.

## Auth envelopes

An invitation credential is distinguished from account auth before any
JWT/kvstore verification code runs — a malformed or invitation-shaped
credential never falls through to account auth, and an invitation secret is
never sent to kvstore.

**HTTP**: \`Authorization: CListInvitation <base64url(JSON)>\`, where the JSON
is \`{"version":1,"invitationId":"...","secret":"..."}\`.

**WebSocket**: pass this string as the Hocuspocus \`token\`:
\`clist-invite-v1:\` followed by the **literal JSON** (not base64) of the same
\`{"version":1,"invitationId":"...","secret":"..."}\` object.

Example client-side connection:

\`\`\`js
const token = 'clist-invite-v1:' + JSON.stringify({ version: 1, invitationId, secret })
new HocuspocusProvider({
  url: wsUrl,
  name: documentId,
  token,
  parameters: isEditable ? {} : { mode: 'read' },
})
\`\`\`

## Mode reduction and live revocation

A WS connection may request \`?mode=read\|edit\` (or Hocuspocus
\`parameters.mode\`). Authority can only ever be reduced, never escalated:

- invitation role \`read\`, requested mode \`read\` or none → read-only connection.
- invitation role \`read\`, requested mode \`edit\` → connection refused outright.
- invitation role \`edit\`, requested mode \`read\` → downgraded to read-only.
- invitation role \`edit\`, requested mode \`edit\` or none → full edit.

Revocation and expiry invalidate **live sessions**, not just new connection
attempts: the invitation ID is carried in the per-connection context after
\`onAuthenticate\`, and every incoming message is revalidated against the
\`invitations\` table before being handled. A revoked or expired invitation
drops an already-open session on its very next message — no reconnect
required for the revocation to take effect.

That per-message check alone only catches a connection that sends something
of its own (an edit attempt, an awareness/presence update). A **passive**
read-only holder who sends nothing at all has nothing to trigger it, and the
server's own broadcast of other users' changes is not gated by grant state.
So invitation-based connections are also revalidated on a proactive timer
(currently every 5 seconds), independent of whether they ever send a
message — a revoked or expired holder is force-closed within one interval
even if completely silent.

## Hosted link — \`GET /share/{invitationId}\`

Public, unauthenticated, and **byte-identical** for a real vs. a nonexistent
invitation ID — the route never looks anything up by \`invitationId\` alone,
it just serves a static shell. The secret lives only in the URL fragment
(\`#key=<secret>\`), which browsers never send to any server, so even this
route's own access logs can't leak it.

The shell's own bootstrap script (runs in-browser) reads \`key\` from the
fragment, builds the same \`CListInvitation\` envelope as above, calls
\`/api/v1/invitations/{id}/resolve\`, and then:

- \`document.format === "slides"\` or \`"latex"\`, role \`read\` → mounts a
  dedicated **read-only hosted viewer** for that format (SH04). The viewer
  never mutates the Yjs document — it only observes it:
  - Slides: renders the deck read-only (title, "Read-only" badge, connection
    status, Previous/Next navigation, slide position indicator), reflecting
    further edits made elsewhere live, with no page reload.
  - LaTeX: renders the literal \`latex-source\` text verbatim in a \`<pre>\`
    block (not a compiled PDF), also live-updating as the source changes.
  - Both tear down their Yjs/WS connection on \`pagehide\` and show "Access
    denied — this invitation may have been revoked or expired." if the
    invitation is revoked/expired while open (see Revocation/expiry above —
    the same proactive-timer force-close applies; the viewer just reacts to
    the resulting auth failure).
- \`document.format === "slides"\` or \`"latex"\`, role \`edit\`, and
  \`hostedEditingEnabled: true\` → mounts a dedicated **hosted editor** for
  that format:
  - Slides: the same full editor CList itself uses (toolbar, slide list,
    drag/rotate/resize, text editing), mutating the real Yjs shapes directly.
  - LaTeX: a \`<textarea>\` bound to \`latex-source\` through a
    concurrency-safe common-prefix/suffix diff (never replaces the whole
    text), so a concurrent remote edit merges instead of being clobbered.
- role \`edit\` but \`hostedEditingEnabled: false\` → forced read-only view with
  a banner ("the hosted editor is turned off for this document... open in
  CList to edit"). \`hostedEditingEnabled\` gates only this standalone hosted
  editor UI — it is independent of the invitation's own role and of embedded
  (CList-side) editing, and never affects the underlying WS edit protocol
  itself.
- otherwise mounts the real collaborative editor/viewer over the WS
  connection described above.

A client integrating directly (e.g. CList itself, not using this hosted
shell) only needs the sections above — \`/share\` is a fallback UI for
recipients who don't have CList.

## Owner identity

A v1 document's \`owner\` is a resolved namespace (did:key > did:web >
qualifiedId — same resolution as the legacy API). Only the owner may use any
\`/api/v1/...\` owner-only route or connect via an account Bearer token to a v1
document over WS. An \`edit\` invitation grants content read/edit only — never
sharing administration, policy changes, or document deletion. The legacy
\`allow_anonymous\`/any-authenticated-user fallback never applies to
\`invitation-v1\` documents, including through the legacy \`/doc/...\` and
\`/api/documents/...\` routes (both treat an \`invitation-v1\` document exactly
like "not found").

## Known gaps

- \`contentRevision\` is not yet reported in document metadata.
- Group grants (\`subject.type: "group"\`) are explicitly rejected — no
  group UI, storage, or DID resolution exists yet; \`capabilities()\` reports
  \`groupGrants: false\` accordingly.
- The LaTeX hosted viewer/editor shows the literal \`latex-source\` text, not a
  compiled PDF — no LaTeX compilation happens on this server.
`

// ---- tiny markdown renderer for exactly the subset used above ----
// (headers, fenced code blocks, inline code/bold/links, lists, hr, paragraphs)

function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

function renderInline(line) {
  let s = escapeHtml(line)
  s = s.replace(/`([^`]+)`/g, (_, code) => `<code>${code}</code>`)
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
  s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>')
  return s
}

export function renderMarkdown(md) {
  const lines = md.split('\n')
  const out = []
  let i = 0
  let paragraph = []

  function flushParagraph() {
    if (paragraph.length) {
      out.push('<p>' + paragraph.map(renderInline).join(' ') + '</p>')
      paragraph = []
    }
  }

  while (i < lines.length) {
    const line = lines[i]

    if (line.startsWith('```')) {
      flushParagraph()
      const lang = line.slice(3).trim()
      const codeLines = []
      i++
      while (i < lines.length && !lines[i].startsWith('```')) {
        codeLines.push(lines[i])
        i++
      }
      i++ // skip closing fence
      const cls = lang ? ` class="language-${escapeHtml(lang)}"` : ''
      out.push(`<pre><code${cls}>${escapeHtml(codeLines.join('\n'))}</code></pre>`)
      continue
    }

    const header = /^(#{1,6})\s+(.*)$/.exec(line)
    if (header) {
      flushParagraph()
      const level = header[1].length
      out.push(`<h${level}>${renderInline(header[2])}</h${level}>`)
      i++
      continue
    }

    if (/^-\s+/.test(line)) {
      flushParagraph()
      const items = []
      while (i < lines.length && /^-\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^-\s+/, ''))
        i++
      }
      out.push('<ul>' + items.map((it) => `<li>${renderInline(it)}</li>`).join('') + '</ul>')
      continue
    }

    if (line.trim() === '---') {
      flushParagraph()
      out.push('<hr>')
      i++
      continue
    }

    if (line.trim() === '') {
      flushParagraph()
      i++
      continue
    }

    paragraph.push(line)
    i++
  }
  flushParagraph()
  return out.join('\n')
}

export function renderApiDocHtml() {
  const body = renderMarkdown(API_DOC_MARKDOWN)
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CList Collab API</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  body { max-width: 800px; margin: 2rem auto; padding: 0 1.5rem; font-family: -apple-system, system-ui, sans-serif; line-height: 1.55; color: #222; }
  h1, h2, h3 { line-height: 1.25; }
  h1 { border-bottom: 2px solid #eee; padding-bottom: 0.4rem; }
  h2 { margin-top: 2.2rem; border-bottom: 1px solid #eee; padding-bottom: 0.3rem; }
  code { background: #f4f4f4; padding: 0.1em 0.35em; border-radius: 3px; font-size: 0.92em; }
  pre { background: #f6f8fa; padding: 0.9rem; border-radius: 6px; overflow-x: auto; }
  pre code { background: none; padding: 0; }
  a { color: #0969da; }
  hr { border: none; border-top: 1px solid #eee; margin: 2rem 0; }
  ul { padding-left: 1.4rem; }
</style>
</head>
<body>
${body}
</body>
</html>
`
}
