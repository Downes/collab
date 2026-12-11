import { db } from './db.js'
import { getSetting } from './admin_settings.js'
import { createRemoteJWKSet, jwtVerify, decodeJwt } from 'jose'

const KVSTORE_URL_ENV_DEFAULT = process.env.KVSTORE_URL || 'https://kvstore.mooc.ca'

// Resolves the current default kvstore instance: an admin override saved via
// /admin/settings takes effect immediately (no restart), falling back to the
// KVSTORE_URL env var if none has been saved. Also the sole trusted admin
// issuer (see isAdminIdentity in api.js) and the opaque-token fallback
// target. Must be the kvstore instance's public HTTPS URL, not an internal
// Docker address — a verified JWT's `iss` claim is always the public URL
// (that's what it signs with and what /.well-known/jwks.json is served
// from), so comparing against an internal address would never match.
export function defaultKvstoreUrl() {
  return getSetting(db, 'KVSTORE_URL', KVSTORE_URL_ENV_DEFAULT)
}

function qualifiedId(iss, username) {
  return `did:web:${new URL(iss).hostname}:users:${username}`
}

// Fetch the user's DID document and return { didKey, didWeb }, or null if none exists.
// didKey (did:key:...) is portable across kvstore migrations.
// didWeb (did:web:...) is tied to the current kvstore instance.
export async function resolveUserDid(username, kvstoreUrl) {
  try {
    const res = await fetch(`${kvstoreUrl}/users/${username}/did.json`)
    if (!res.ok) return null
    const doc = await res.json()
    const didWeb = doc.id || null
    const didKey = (Array.isArray(doc.alsoKnownAs) ? doc.alsoKnownAs : [])
      .find(id => typeof id === 'string' && id.startsWith('did:key:')) || null
    return (didKey || didWeb) ? { didKey, didWeb } : null
  } catch {
    return null
  }
}

// Derive the short-host identifier embedded in legacy document namespaces
// (the pre-migration `username@kvhost` fallback shape, see ownsDocument).
// kvstore.mooc.ca  →  mooc.ca   (strip default 'kvstore.' prefix)
// accounts.mooc.ca →  accounts.mooc.ca  (non-default subdomain, keep as-is)
export function kvHostShort(kvstoreUrl) {
  return new URL(kvstoreUrl).hostname.replace(/^kvstore\./, '')
}

const jwksCache = new Map() // iss -> createRemoteJWKSet(...), cached per issuer, no allowlist

function jwksFor(iss) {
  let jwks = jwksCache.get(iss)
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(`${iss}/.well-known/jwks.json`))
    jwksCache.set(iss, jwks)
  }
  return jwks
}

// Every failure mode below (same rationale as clist_kvstore_auth's Python
// sync/asyncio variants): a message a user can act on, not one flattened
// "invalid token" for every cause. KEY_MISMATCH in particular covers a
// token signed before an issuer started publishing a `kid` — jose's
// createRemoteJWKSet throws ERR_JWKS_NO_MATCHING_KEY /
// ERR_JWKS_MULTIPLE_MATCHING_KEYS for that case, distinct from
// ERR_JWT_EXPIRED and from every other verification failure.
const MSG_KEY_MISMATCH = "Your session can't be verified against the current signing key. Please log out and log back in."
const MSG_EXPIRED = 'Your session has expired. Please log in again.'
const MSG_INVALID = 'Invalid or expired token. Please log in again.'

function ok(identity) {
  return { ok: true, identity }
}

function fail(reason, message) {
  return { ok: false, reason, message }
}

// Verify a Bearer token and return { ok: true, identity: { username, iss,
// qualifiedId } } on success, or { ok: false, reason, message } on failure
// — message is safe to surface directly to the user, reason is for callers
// that want to branch on it (none currently do, but see the Python
// package's _MSG_* constants for the same split).
//
// Real JWTs: open federation, no allowlist. The token's own `iss` claim
// names the kvstore instance that signed it; we fetch *that* instance's
// /.well-known/jwks.json and verify the ES256 signature against it — any
// instance can interoperate, no pre-registration needed. A client-supplied
// kvstoreUrl hint is never consulted here — `iss` is tamper-proof and
// already says where to verify.
//
// Opaque (pre-migration) tokens carry no verifiable `iss`, so they can't be
// checked locally — fall back to the callback (`GET {iss}/auth/verify`),
// but only against this server's own default kvstore (defaultKvstoreUrl()).
// Opaque tokens predate federation entirely, so they could only ever have
// come from this server's own instance; no longer honoring a client-
// supplied kvstoreUrl for this path closes the unallowlisted SSRF/token-
// forwarding gap previously documented in CLAUDE.md.
export async function verifyIdentity(token) {
  if (!token) return fail('missing_token', 'Authorization required.')
  if (token.split('.').length === 3) {
    let iss
    try { iss = decodeJwt(token).iss } catch { return fail('malformed', MSG_INVALID) }
    if (!iss) return fail('malformed', MSG_INVALID)
    let payload
    try {
      ;({ payload } = await jwtVerify(token, jwksFor(iss), { issuer: iss }))
    } catch (e) {
      if (e?.code === 'ERR_JWT_EXPIRED') return fail('expired', MSG_EXPIRED)
      if (e?.code === 'ERR_JWKS_NO_MATCHING_KEY' || e?.code === 'ERR_JWKS_MULTIPLE_MATCHING_KEYS') {
        return fail('key_mismatch', MSG_KEY_MISMATCH)
      }
      return fail('invalid', MSG_INVALID)
    }
    if (!payload.sub) return fail('invalid', MSG_INVALID)
    return ok({ username: payload.sub, iss, qualifiedId: qualifiedId(iss, payload.sub) })
  }
  const iss = defaultKvstoreUrl()
  let res
  try {
    res = await fetch(`${iss}/auth/verify`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
    })
  } catch {
    return fail('kvstore_unreachable', 'KVStore unreachable.')
  }
  if (!res.ok) {
    // Relay kvstore's own message (e.g. "Token expired") when it gave one,
    // rather than flattening every opaque-token failure to the same text.
    let detail = null
    try { detail = (await res.json())?.error } catch { /* non-JSON body */ }
    return fail('invalid', detail || MSG_INVALID)
  }
  const data = await res.json()
  if (!data.username) return fail('invalid', MSG_INVALID)
  return ok({ username: data.username, iss, qualifiedId: qualifiedId(iss, data.username) })
}

// Resolve the namespace an identity's documents are stored/owned under:
// did:key (portable across kvstore migrations) preferred, did:web (tied to
// the current instance) next, qualifiedId (did:web:<host-from-iss>:users:
// <username>, derived from the verified iss) as the last-resort fallback for
// users with no registered DID.
export async function resolveNamespace(identity) {
  const didInfo = await resolveUserDid(identity.username, identity.iss)
  return didInfo?.didKey || didInfo?.didWeb || identity.qualifiedId
}

// Backward compatibility for documents created before this migration, whose
// owner column holds the old `username@kvhost` fallback shape (derived from
// whichever kvstoreUrl was in play at creation time, pre-federation) instead
// of a qualifiedId. did:key/did:web-owned rows need no special case — they're
// already covered by the exact-match check, since resolveNamespace() prefers
// the same DID an owning session would have resolved at creation time.
export function ownsDocument(storedOwner, identity, resolvedNamespace) {
  if (storedOwner === resolvedNamespace) return true
  return storedOwner === `${identity.username}@${kvHostShort(identity.iss)}`
}
