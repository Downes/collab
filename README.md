# collab

> **`CLAUDE.md` in this directory is the source of truth** for auth internals, the full
> invitation-sharing (v1/SH03) contract, and the database schema. This README is a lighter
> overview — for the authoritative, always-current API reference, use the server's own
> published docs: **https://collab.mooc.ca/api/index.html** (or `/api/index.md` for raw
> markdown).

Real-time collaborative document editing server for [CList](https://github.com/Downes/CList).

Built on [Hocuspocus v2](https://tiptap.dev/docs/hocuspocus/introduction) (a Yjs WebSocket server) with SQLite persistence. The client side uses TipTap with the Collaboration extension.

---

## How it works

Clients connect over WebSocket using `HocuspocusProvider`. There are two kinds of documents:

- **Legacy documents** — identified by a namespaced ID (see [Document namespacing](#document-namespacing) below); any authenticated user may join.
- **Invitation-based documents (v1 / SH03)** — identified by an arbitrary ID with no namespace convention; access is granted explicitly via link invitations with a `read` or `edit` role. See [Invitation-based sharing](#invitation-based-sharing-v1--sh03) below.

For both kinds, the server:

1. Authenticates the connection — an account Bearer token (verified via Pattern B, see [Auth](#auth) below) or, for v1 documents, an invitation credential.
2. Loads any persisted Yjs state from SQLite and applies it to the shared document.
3. Streams real-time updates between all connected clients using the Yjs CRDT protocol.
4. Persists the merged Yjs state back to SQLite after each change.

---

## Document namespacing

This applies to **legacy documents only** — invitation-based (v1) documents accept any ID string and track ownership explicitly instead (see below).

Every legacy document ID is prefixed with the owner's identity namespace to prevent collisions between users — including users from different kvstore instances.

The namespace is resolved in this priority order:

1. **`did:key:...`** — derived from the user's Ed25519 keypair. Portable across kvstore migrations; this is the preferred form.
2. **`did:web:...`** — tied to a specific kvstore URL. Used as fallback if no `did:key` is available.
3. **`username@kvhost`** — e.g. `stephen@mooc.ca`. Last resort for accounts without a DID.

A document ID looks like: `did:key:z6Mk.../my-notes`

Only the namespace owner can *create* a document in their namespace. Anyone with the link can *join* an existing document.

---

## Auth

Account auth uses local JWT/JWKS verification ("Pattern B"): a JWT's own `iss` claim names the
kvstore instance that signed it, and the server fetches *that* instance's `/.well-known/jwks.json`
to verify the signature — open to any issuer, no allowlist. Opaque (pre-migration) tokens carry no
`iss` and fall back to a `GET /auth/verify` callback against this server's own `KVSTORE_URL` only.
A client-supplied `kvstoreUrl` is never consulted for either path — this closed a prior security
gap where it was. Full detail (DID resolution order, legacy-document ownership compatibility,
admin-issuer gating): see `CLAUDE.md`'s Auth section.

Documents can optionally allow anonymous (unauthenticated) read access by setting `allow_anonymous = 1` — legacy documents only; v1 documents are never anonymously readable, access is always via an invitation credential.

---

## Invitation-based sharing (v1 / SH03)

Any document can instead be created under the v1 contract (`accessPolicy: 'invitation-v1'`),
which replaces namespace-based any-authenticated-user access with explicit, revocable link
invitations:

- An owner creates a v1 document (any ID, any of `richtext`/`slides`/`latex` as its `format`), then creates one or more link invitations, each bound to a `read` or `edit` role.
- A recipient resolves an invitation (owner never shares secrets — only invitation links, each carrying its own secret in the URL fragment) and connects with read or edit access accordingly; a read invitation can never escalate to edit.
- Revoking or expiring an invitation invalidates an already-open editing session immediately, not just future connections.
- `GET /share/{invitationId}` is a public, non-disclosing hosted fallback viewer/editor for recipients without CList itself.

**This is documented in full, as actually implemented, at the server's own published API
reference: https://collab.mooc.ca/api/index.html** (raw markdown at `/api/index.md`) — request/
response bodies, the HTTP (`CListInvitation`) and WebSocket (`clist-invite-v1:`) auth envelope
formats, idempotency/operation-ID semantics, the mode-reduction table, and known gaps
(`contentRevision`, group grants, Slides/LaTeX hosted support). `GET /api/capabilities` is the
machine-readable feature-detection endpoint for the same contract.

---

## File structure

| File | Purpose |
|------|---------|
| `server.js` | Entry point. Hocuspocus configuration and WebSocket hooks (`onAuthenticate`, `onLoadDocument`, `onStoreDocument`, `beforeHandleMessage`). |
| `db.js` | SQLite database initialization and schema migrations. Exports the `db` instance. |
| `auth.js` | Token verification (`verifyIdentity`), DID resolution, namespace resolution, and kvstore host utilities. |
| `api.js` | HTTP request handler for the REST API and share-link pages. |
| `grants.js` | Invitation-based sharing (v1 / SH03) — the single authorization boundary: document/invitation CRUD, auth-envelope parsing, resolve/revalidate, mode reduction, `capabilities()`. |
| `admin_settings.js` | Generic admin-editable settings pattern (`ENABLED`, `WS_ENABLED`, `KVSTORE_URL` overrides) — a verbatim copy of the shared reference implementation. |
| `api-docs.js` | Source and renderer for the published API reference served at `/api/index.md` and `/api/index.html`. |

---

## REST API

### Legacy

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/health` | none | Health check — returns `{"ok":true}` |
| `GET` | `/api/capabilities` | none | Feature-detection for the v1 contract — see below |
| `GET` | `/api/index.md` / `/api/index.html` | none | Published API reference (this document's v1 contract, as-implemented) |
| `POST` | `/api/register` | Bearer | Register a user; resolves and caches their DID from kvstore |
| `GET` | `/api/documents` | Bearer | List all documents, newest first |
| `POST` | `/api/documents` | Bearer | Pre-create a document record (to set title, expiry, or anonymous access before first connection) |
| `GET` | `/api/documents/:id` | none (public, despite the name) | Fetch document metadata |
| `PATCH` | `/api/documents/:id` | Bearer, ownership-checked | Update `title` or `allow_anonymous` |
| `GET` | `/doc/:id/edit` | none | Share page for co-edit link (HTML for browsers, JSON for API clients) |
| `GET` | `/doc/:id/read` | none | Share page for read-only link |
| `GET`/`PUT` | `/admin/settings` | Bearer, admin | Generic admin-editable settings pattern |
| `WS` | `/` | token | Hocuspocus WebSocket endpoint |

Document IDs containing `/` (namespaced IDs) must be URL-encoded per segment — e.g. `did%3Akey%3Az6Mk.../my-notes` — so the `/` between namespace and slug remains a real path separator while `:` characters are encoded.

### Invitation-based sharing (v1 / SH03)

Full endpoint list, request/response bodies, and auth envelope formats:
**https://collab.mooc.ca/api/index.html** — not duplicated here to avoid two copies drifting out
of sync; that page is generated from the same source the server runs.

---

## Environment variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `KVSTORE_URL` | `http://kvstore:5000` | kvstore base URL for token verification and DID resolution |
| `DATA_DIR` | `/data` | Directory for the SQLite database |
| `PORT` | `3003` | HTTP/WebSocket listen port |
| `SERVER_WS_URL` | `wss://collab.mooc.ca` | Public WebSocket URL, used to generate share links |
| `ADMIN_USERNAMES` | (none) | Comma-separated usernames allowed to use `/admin/settings` |

---

## Database

SQLite at `$DATA_DIR/collab.db`.

**`documents` table**

| Column | Type | Notes |
|--------|------|-------|
| `id` | TEXT PK | Namespaced document ID |
| `title` | TEXT | Human-readable title |
| `data` | BLOB | Serialized Yjs state vector |
| `owner` | TEXT | Namespace of the creator (DID or `username@kvhost`) |
| `allow_anonymous` | INTEGER | 1 = anonymous read access permitted |
| `created_at` | INTEGER | Unix timestamp |
| `updated_at` | INTEGER | Unix timestamp |
| `expires_at` | INTEGER | Unix timestamp, NULL = permanent |
| `format` | TEXT | v1 only; `richtext`/`slides`/`latex`, default `richtext` |
| `access_policy` | TEXT | `legacy` or `invitation-v1`, default `legacy` |
| `hosted_editing_enabled` | INTEGER | v1 only; gates the standalone `/share` hosted editor, default 1 |
| `create_operation_id` | TEXT | v1 only; idempotency key paired with `owner` |

**`invitations` table** (v1 only, additive — see `CLAUDE.md` for the full schema and
`/api/index.html` for the API that uses it)

| Column | Type | Notes |
|--------|------|-------|
| `id` | TEXT PK | Invitation ID |
| `document_id` | TEXT | The document this invitation grants access to |
| `role` | TEXT | `read` or `edit` |
| `subject_type` | TEXT | Only `link` is implemented today |
| `secret_hash` | TEXT | Hash only — the raw secret is never stored server-side |
| `operation_id`, `owner` | TEXT | Idempotency key, paired with `owner` |
| `created_at`, `expires_at`, `revoked_at` | INTEGER | Unix timestamps |

**`users` table**

| Column | Type | Notes |
|--------|------|-------|
| `did_key` | TEXT PK | Portable `did:key:...` identifier |
| `did_web` | TEXT | `did:web:...` tied to a kvstore URL |
| `username` | TEXT | Username on the kvstore instance |
| `kvhost` | TEXT | Short kvstore hostname (e.g. `mooc.ca`) |
| `registered_at` | INTEGER | Unix timestamp |

---

## Deployment

The server runs in Docker, proxied by Caddy.

```bash
# Run the regression suite first (safe — uses a disposable temp DB, never touches data/)
cd /srv/apps/collab
npm install
npm test

# Build and start
docker compose up -d --build

# View logs
docker logs collab

# Health check
curl https://collab.mooc.ca/health
```

The `data/` directory is bind-mounted from the host, so the SQLite database persists across container rebuilds.

---

## Related projects

- [CList](https://github.com/Downes/CList) — the client-side app that uses this server (`js/collab.js`)
- [kvstore](https://github.com/Downes/kvstore) — credential store that handles authentication
