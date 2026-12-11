# Collab regression harness

`sh03-tests.mjs` is a reproducible, sanitized regression harness covering:

- Legacy behavior (ported SH01a cases: anonymous/authenticated read vs edit,
  `allow_anonymous`), to confirm SH03 didn't regress the pre-existing contract.
- SH03 — invitation-based document access: capabilities, v1 document creation
  (incl. idempotent replay/conflict), owner metadata GET/PATCH, invitation
  creation/list/inspect/revoke (incl. idempotency and non-owner rejection),
  resolve + WS mode-reduction matrix (read/edit invitation × read/edit/no-mode
  request, escalation refusal, document-binding substitution rejection),
  revocation of an already-open session, document/invitation expiry,
  hosted-editing-availability flag reporting, `/share` shell non-disclosure,
  the legacy `/doc/<id>` route's invitation-v1 non-disclosure, and
  namespace/encoded-ID round-tripping.

It spawns the real `server.js` from this checkout as a child process against
a disposable SQLite database in a fresh OS temp directory, and a tiny stub
`GET /auth/verify` server (`sh03-stub-kvstore.mjs`) standing in for a real
kvstore — only that one network boundary is faked; `auth.js`, `grants.js`,
`db.js`'s migrations, and the real `@hocuspocus/server`/`@hocuspocus/provider`/
`yjs` packages are exercised unmodified. It never touches the live `data/`
directory and binds to ephemeral ports, so it's safe to run at any time
against this source tree, including against currently-deployed code.

## Running

From `/srv/apps/collab`:

```bash
npm install   # pulls in devDependencies (@hocuspocus/provider, ws) too —
              # the Dockerfile's `npm install --omit=dev` skips these, so a
              # fresh container build is unaffected by this file's presence
npm test      # or: node test/sh03-tests.mjs
```

Exits non-zero if any scenario fails; prints a PASS/FAIL line per scenario
and a final summary, and writes full detail to `test/sh03-out.json`
(gitignored).

## Known gaps not covered by this harness

- Browser-side suppression of the hosted editor when `hostedEditingEnabled`
  is `false` (`/share`'s `shareBootstrapScript()`) is client-side JS behavior,
  not observable via HTTP status or the WS protocol alone — only the
  `resolve` API's reported field and the underlying WS edit path (which must
  keep working for embedded/edit-invitation use regardless of this flag) are
  verified here.
- Slides/LaTeX hosted reading/editing and stored-format freshness: SH04 work,
  not implemented, not tested.
- `contentRevision` (contract §2): not yet implemented in `grants.js`'s
  `toDocMeta()`.
- Group grants are untested because they are unimplemented by design (SH03
  requires only that they be explicitly refused — see scenario E5 — and that
  `capabilities()` report `groupGrants:false`, which A1 covers).
