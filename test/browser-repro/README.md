# Browser-level repro/regression harness for hosted multi-file LaTeX

`test/sh03-tests.mjs` is a Node/WS harness: it spawns the real `server.js`
and drives the Hocuspocus protocol directly, but it never loads a page in
a real browser, so it cannot see the vendored `assets/latex-project/*.js`
UI's actual DOM (file nav, controls, editor textarea/pre). That was
exactly the class of bug fixed 2026-12-17: `latexReaderModuleScript()`/
`latexEditorModuleScript()` in `api.js` constructed the canonical
`createLatexProjectView`/`createLatexProjectController` against a detached
wrapper `<div>` and only attached it afterward. The view's `current()`
gate checks `container.isConnected`, and the controller runs one
synchronous `refresh()` at the end of its own constructor — so that first
refresh silently no-op'd, leaving a connected-looking `.latex-project`
section with an empty file nav and empty editor host forever (matching
the originally reported symptom exactly). The fix: attach the wrapper to
the live root *before* constructing the view/controller, with try/catch
cleanup (destroy + remove the wrapper, rethrow) if construction fails, so
`decide()`'s existing error path shows a visible `.latex-project-error`
instead of a misleading empty editor.

This harness stands up a disposable local instance and drives it with a
real browser (`agent-browser`, or any browser CLI that can load an
`https`/`wss` origin) so that bug class — and this fix — can be checked
against the real generated module scripts and the real canonical view/
controller, not a reimplementation. It is **not** wired into `npm test`:
it needs a real browser tool and a throwaway TLS cert, neither of which
belong in the automated Node suite. Re-run it manually after any change to
`latexReaderModuleScript`/`latexEditorModuleScript`/`mountProject` in
`api.js`, or to the vendored `assets/latex-project/*.js` modules.

Never touches live `/data` — everything runs against a fresh
`fs.mkdtempSync` temp directory and disposable documents/invitations.

## Setup (one-time per use)

Production's CSP hard-codes `connect-src` to `wss:`/`https:` regardless of
the configured scheme, so a plain-HTTP disposable backend can't be driven
by a real browser — it needs a genuine TLS-terminated origin. Generate a
throwaway self-signed cert for `127.0.0.1` (do **not** commit these — kept
out of git by the entries below):

```bash
cd test/browser-repro
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 1 -nodes \
  -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1"
```

## Run

```bash
cd /srv/apps/collab
node test/browser-repro/run.mjs
```

Prints `EDIT_URL`, `READ_URL`, and `DOC_ID` for a freshly seeded 3-file
multi-file LaTeX project (`main.tex` as main + `\input{chapter}`,
`chapter.tex`, and a pre-removed `removed-notes.tex`). The process stays
running (stub kvstore + real `server.js` on a temp DB + TLS proxy) until
killed (`Ctrl-C`, or `kill <pid>`); it cleans up the temp data dir on exit.

Open `EDIT_URL` in a browser (with cert errors ignored, since it's a
throwaway self-signed cert — e.g. `agent-browser open <url>`). **The
regression check**: on the very first page load, before any second
open/reload, the file nav must show `chapter.tex` and `main.tex (main)`
and the editor host must show `main.tex`'s literal source — not an empty
`.latex-project` section. Open `READ_URL` the same way to check the
reader path; it should show the same content in a read-only `<pre>`, with
its New/Rename/Set-main/Remove/Restore controls functionally blocked
(clicking "New file" should surface "This project is read-only." and
create nothing — the controls are not visually disabled, a pre-existing,
out-of-scope detail of the vendored view).

To check the "shares exist but mount throws" error path (an unsupported/
corrupt project must show `.latex-project-error`, never an empty or
legacy-fallback editor), corrupt the just-created document's schema
version, then open a **fresh** tab (a tab already connected before the
corruption only sees the reactive per-file error message, not the
initial-mount failure path — open a new tab to see the real first-connect
failure):

```bash
node test/browser-repro/corrupt-project-version.mjs "wss://127.0.0.1:<tlsPort>" "<docId>" owner-token
```

(`tlsPort` and `docId` are printed by `run.mjs`; `owner-token` is the stub
kvstore credential from `test/sh03-stub-kvstore.mjs`.)
