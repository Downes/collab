// Read-only classification of a legacy document's actual content format,
// derived from its stored Yjs state — never from the document's id, slug,
// title, file extension, or "default editor". Used only for legacy
// (access_policy='legacy') documents, whose `format` column is just the
// schema-migration default applied to every pre-existing row (db.js's
// `ALTER TABLE documents ADD COLUMN format TEXT NOT NULL DEFAULT 'richtext'`),
// not real evidence of content. invitation-v1 documents never go through
// this: their `format` column is explicitly set at creation time
// (grants.js's createDocumentV1) and is already authoritative.
//
// Evidence, confirmed by reading CList's own editor source (read-only, not
// modified) for how each format actually shapes its Y.Doc:
//   - richtext (js/services/collab/collab_connection.js): TipTap's
//     Collaboration extension is configured with no `field` override, so it
//     uses its own default shared-type name — a Y.XmlFragment keyed "default"
//     (confirmed in @tiptap/extension-collaboration's own dist source).
//   - latex (js/editors/latex/latex_resource.js): a Y.Text keyed
//     "latex-source".
//   - slides (slides/clist-slides-poc/src/editor.js): several Y.Maps keyed
//     "slide-pages", "slide-objects", etc. — "slide-pages"/"slide-objects"
//     are checked here since every non-empty slide deck populates at least
//     one of them.
//
// A document matching none, or more than one, of these shapes is reported
// as unknown (null) rather than guessed — per-format storage shapes are
// disjoint in practice (each editor only ever touches its own shared
// types), so "more than one" in practice means something unexpected, not a
// real multi-format document; treating it as unknown is the safe call
// either way.
import * as Y from 'yjs'

export function classifyLegacyFormat(data) {
  if (!data) return null

  let ydoc
  try {
    ydoc = new Y.Doc()
    Y.applyUpdate(ydoc, data)
  } catch (e) {
    console.error('[collab] format-classifier: corrupt Yjs state, cannot classify (not disclosing content):', e.message)
    return null
  }

  const isRichtext = ydoc.getXmlFragment('default').length > 0
  const isLatex = ydoc.getText('latex-source').length > 0
  const isSlides = ydoc.getMap('slide-pages').size > 0 || ydoc.getMap('slide-objects').size > 0

  const matchCount = [isRichtext, isLatex, isSlides].filter(Boolean).length
  if (matchCount !== 1) return null

  if (isRichtext) return 'richtext'
  if (isLatex) return 'latex'
  return 'slides'
}
