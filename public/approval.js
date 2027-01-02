/**
 * approval.js — Approval-sharing primitives for NostCard (see docs/approval-sharing.md)
 *
 * Pure helpers for the approval sharing mode: NIP-44 conversation keys, the
 * grant d-tag, the six-word verification codes, payload encryption, event
 * validation, backup-field extraction and access-list merging.
 *
 * This module deliberately imports ONLY the vendored bundles — never nostr.js
 * or utils.js — so nostr.js can import the validators below without an
 * import cycle (nostr.js → approval.js → vendor only).
 *
 * Security:
 *   - The grant d-tag is an HMAC keyed by the NIP-44 conversation key, so it
 *     cannot be computed from public values — relays cannot match requests to
 *     grants or see who was approved.
 *   - Verification codes are 66 bits of SHA-256 rendered as 6 BIP39 words;
 *     forging one means finding a key matching a specific 66-bit value.
 *   - Every fetched event is re-validated here (signature, author, kind,
 *     d/p tags, expiration) — a relay can ignore the filter it was given.
 *   - decryptPayload caps the input size before calling NIP-44 (DoS hardening).
 */

import { nip44, verifyEvent } from './vendor/nostr-tools.js';
import { BIP39_ENGLISH } from './vendor/bip39-wordlist.js';

// ---------------------------------------------------------------------------
// Protocol constants — do not rename: they are part of KDF/HMAC inputs and
// would orphan events already published to relays.
// ---------------------------------------------------------------------------

/** Domain-separation prefix for the grant d-tag HMAC. */
const GRANT_TAG_PREFIX = 'nostcard-grant-v1';

/** Domain-separation prefix for the verification-code hash. */
const CODE_PREFIX = 'nostcard-code-v1';

/** Payload format version written into every request/grant/state payload. */
export const PAYLOAD_VERSION = 1;

/** Requester display name cap — untrusted input, rendered with textContent. */
export const MAX_REQUEST_NAME_LENGTH = 60;

/** Largest NIP-44 payload accepted for decryption (characters of base64). */
const MAX_PAYLOAD_CHARS = 65_536;

/** Largest accepted request/grant event content (a name or a key fits easily). */
const MAX_SMALL_EVENT_CONTENT = 4_096;

/** Clock-skew slack for "dated in the future" request rejection (seconds). */
const FUTURE_SKEW_SECONDS = 300;
/** Requests are republished at most every seven days; older requests are stale. */
const REQUEST_TTL_SECONDS = 7 * 24 * 60 * 60;

// ---------------------------------------------------------------------------
// Small local codecs (kept local so this module stays vendor-only)
// ---------------------------------------------------------------------------

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function verifyEventSafe(event) {
  try {
    return verifyEvent(event);
  } catch {
    return false;
  }
}

function isHexPubkey(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value);
}

// ---------------------------------------------------------------------------
// NIP-44 conversation keys and payload encryption
// ---------------------------------------------------------------------------

/**
 * The NIP-44 conversation key shared by two keys. Same value in both
 * directions, so the owner can also decrypt grants they sent.
 * @param {Uint8Array} nsecBytes raw 32-byte private key
 * @param {string} pubkeyHex the other party's public key (hex)
 * @returns {Uint8Array} 32-byte conversation key
 */
export function conversationKeyFor(nsecBytes, pubkeyHex) {
  return nip44.getConversationKey(nsecBytes, pubkeyHex);
}

/**
 * Encrypt a JSON payload with NIP-44.
 * @param {Uint8Array} conversationKey
 * @param {object} payload
 * @returns {string} base64 NIP-44 payload
 */
export function encryptPayload(conversationKey, payload) {
  return nip44.v2.encrypt(JSON.stringify(payload), conversationKey);
}

/**
 * Decrypt a NIP-44 payload and parse it as JSON. Returns null on any
 * failure — wrong key, malformed payload, oversized input — so callers can
 * treat undecryptable events as absent instead of crashing.
 * @param {Uint8Array} conversationKey
 * @param {string} content
 * @returns {object|null}
 */
export function decryptPayload(conversationKey, content) {
  if (typeof content !== 'string' || content.length === 0 || content.length > MAX_PAYLOAD_CHARS) {
    return null;
  }
  try {
    return JSON.parse(nip44.v2.decrypt(content, conversationKey));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Grant d-tag — HMAC keyed by the conversation key, so it cannot be
// computed from public values (a plain hash would let anyone match requests
// to grants and see who was approved or revoked).
// ---------------------------------------------------------------------------

/**
 * Compute the grant event's d-tag: first 32 hex characters of
 * HMAC-SHA-256(conversationKey, "nostcard-grant-v1" + cardId).
 * Both sides can compute it; nobody else can.
 * @param {Uint8Array} conversationKey NIP-44 key shared by card and requester
 * @param {string} cardId
 * @returns {Promise<string>} 32 hex characters
 */
export async function grantTag(conversationKey, cardId) {
  const key = await crypto.subtle.importKey(
    'raw', conversationKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const msg = new TextEncoder().encode(GRANT_TAG_PREFIX + cardId);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  return bytesToHex(sig).slice(0, 32);
}

// ---------------------------------------------------------------------------
// Verification codes — 66 bits of SHA-256 as 6 BIP39 words (6 × 11 bits)
// ---------------------------------------------------------------------------

/**
 * The six-word verification code for a public key:
 * first 66 bits of SHA-256("nostcard-code-v1" + pubkeyHex) as 6 BIP39 words.
 * Two separate codes exist — the requester's (read out to the owner) and the
 * card's (read out to the requester) — and they must be compared outside the
 * channel that carried the link.
 * @param {string} pubkeyHex
 * @returns {Promise<string[]>} 6 words from the BIP39 English list
 */
export async function verificationCode(pubkeyHex) {
  const data = new TextEncoder().encode(CODE_PREFIX + pubkeyHex);
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
  const words = [];
  let bitPos = 0;
  for (let i = 0; i < 6; i++) {
    let idx = 0;
    for (let b = 0; b < 11; b++) {
      const byte = hash[bitPos >> 3];
      const bit = (byte >> (7 - (bitPos & 7))) & 1;
      idx = (idx << 1) | bit;
      bitPos++;
    }
    words.push(BIP39_ENGLISH[idx]);
  }
  return words;
}

/**
 * True when the six entered words match the code for the given pubkey.
 * Used to gate the Approve button — all six words must match, so an
 * attacker cannot precompute a key matching only the checked subset.
 * @param {string[]} words six entered words
 * @param {string} pubkeyHex
 * @returns {Promise<boolean>}
 */
export async function codeMatches(words, pubkeyHex) {
  if (!Array.isArray(words) || words.length !== 6) return false;
  const expected = await verificationCode(pubkeyHex);
  return words.every((w, i) => String(w).trim().toLowerCase() === expected[i]);
}

// ---------------------------------------------------------------------------
// Request name sanitization (untrusted input)
// ---------------------------------------------------------------------------

/**
 * Normalize a requester-supplied name: collapse whitespace, trim, cap length.
 * @param {unknown} name
 * @returns {string} possibly empty
 */
export function sanitizeRequestName(name) {
  if (typeof name !== 'string') return '';
  return name.replace(/\s+/g, ' ').trim().slice(0, MAX_REQUEST_NAME_LENGTH);
}

// ---------------------------------------------------------------------------
// Event validation — defense in depth on every fetched event, mirroring
// isAuthenticEvent in nostr.js. kind is passed in by the caller (nostr.js
// owns the kind constants) so this module stays free of app imports.
// ---------------------------------------------------------------------------

/**
 * Validate a fetched access-request event (kind 36352). Requests are signed
 * by strangers, so the author is not pinned — but the signature, kind, d tag,
 * p tag, expiration and timestamp all are.
 * @param {object} event
 * @param {{ kind: number, cardPubkey: string, cardId: string, nowSec: number }} expected
 * @returns {boolean}
 */
export function validateRequestEvent(event, { kind, cardPubkey, cardId, nowSec }) {
  if (!event || typeof event !== 'object') return false;
  if (event.kind !== kind) return false;
  if (!isHexPubkey(event.pubkey)) return false;
  if (!Array.isArray(event.tags) || !event.tags.every(Array.isArray)) return false;
  if (!event.tags.some(t => t[0] === 'd' && t[1] === cardId)) return false;
  if (!event.tags.some(t => t[0] === 'p' && t[1] === cardPubkey)) return false;
  const expiration = event.tags.find(t => t[0] === 'expiration');
  if (!expiration || !/^\d+$/.test(expiration[1] || '')) return false;
  const exp = Number(expiration[1]);
  if (!Number.isSafeInteger(exp) || exp <= nowSec) return false;
  // Future-dated requests are skipped — with a small clock-skew slack so a
  // legit request from a slightly-fast clock is not dropped.
  if (!Number.isSafeInteger(event.created_at)
      || event.created_at > nowSec + FUTURE_SKEW_SECONDS
      || event.created_at < nowSec - REQUEST_TTL_SECONDS - FUTURE_SKEW_SECONDS) return false;
  if (typeof event.content !== 'string' || event.content.length > MAX_SMALL_EVENT_CONTENT) return false;
  return verifyEventSafe(event);
}

/**
 * Validate a fetched grant event (kind 36353): signed by the card, correct
 * kind and grant d-tag. Empty content is valid — it is the revocation
 * marker (see docs/approval-sharing.md, "Revoke and rotate").
 * @param {object} event
 * @param {{ kind: number, cardPubkey: string, grantTag: string }} expected
 * @returns {boolean}
 */
export function validateGrantEvent(event, { kind, cardPubkey, grantTag: expectedTag }) {
  if (!event || typeof event !== 'object') return false;
  if (event.kind !== kind) return false;
  if (event.pubkey !== cardPubkey) return false;
  if (!Array.isArray(event.tags) || !event.tags.every(Array.isArray)) return false;
  if (!event.tags.some(t => t[0] === 'd' && t[1] === expectedTag)) return false;
  if (!Number.isSafeInteger(event.created_at)) return false;
  if (typeof event.content !== 'string' || event.content.length > MAX_SMALL_EVENT_CONTENT) return false;
  return verifyEventSafe(event);
}

/**
 * Validate a fetched owner-state event (kind 36354): signed by the card,
 * correct kind and card d-tag.
 * @param {object} event
 * @param {{ kind: number, cardPubkey: string, cardId: string }} expected
 * @returns {boolean}
 */
export function validateOwnerStateEvent(event, { kind, cardPubkey, cardId }) {
  if (!event || typeof event !== 'object') return false;
  if (event.kind !== kind) return false;
  if (event.pubkey !== cardPubkey) return false;
  if (!Array.isArray(event.tags) || !event.tags.every(Array.isArray)) return false;
  if (!event.tags.some(t => t[0] === 'd' && t[1] === cardId)) return false;
  if (!Number.isSafeInteger(event.created_at)) return false;
  if (typeof event.content !== 'string' || event.content.length > MAX_PAYLOAD_CHARS) return false;
  return verifyEventSafe(event);
}

// ---------------------------------------------------------------------------
// Share output — the single place share URLs are derived, so a test can
// prove an approval card's share output never contains the AES key.
// ---------------------------------------------------------------------------

/**
 * Build the invite link for an approval card: no key, invite=1 so card.js
 * takes the approval branch instead of the two-part key-entry screen.
 * @param {string} origin e.g. https://example.com
 * @param {string} cardPath e.g. /card
 * @param {string} naddr
 * @returns {string}
 */
export function buildInviteUrl(origin, cardPath, naddr) {
  return `${origin}${cardPath}?naddr=${naddr}&invite=1`;
}

/**
 * True when `url` is an approval invite link — the keyless form carrying
 * invite=1, as built by buildInviteUrl. Used to mark approval-shared contacts.
 * @param {string} url
 * @returns {boolean}
 */
export function isInviteUrl(url) {
  try { return new URL(url).searchParams.get('invite') === '1'; } catch { return false; }
}

/**
 * The share output for a card. Approval cards yield only the invite link —
 * never the AES key; link-mode cards yield the secret link as before.
 * @param {object} card stored card object
 * @param {string} origin
 * @param {string} cardPath
 * @param {string} naddr
 * @returns {{ mode: 'approval'|'link', url: string }}
 */
export function shareOutputForCard(card, origin, cardPath, naddr) {
  if (card?.mode === 'approval') {
    return { mode: 'approval', url: buildInviteUrl(origin, cardPath, naddr) };
  }
  return { mode: 'link', url: `${origin}${cardPath}?naddr=${naddr}#${card.key}` };
}

// ---------------------------------------------------------------------------
// Backup / sync fields — extraction and merge of approval state carried
// on each card object.
// ---------------------------------------------------------------------------

/**
 * Extract and sanitize the approval fields from a backup/sync card payload.
 * Returns {} for link-mode payloads so callers can spread the result
 * unconditionally. Invalid entries (bad pubkeys, oversized names) are
 * dropped — a backup file is untrusted input.
 * @param {object} payload card object from a backup or sync snapshot
 * @returns {{ mode?: string, keyVersion?: number, approved?: Array, revoked?: Array, ignored?: string[], rotationPending?: object }}
 */
export function approvalFieldsFromBackup(payload) {
  if (!payload || payload.mode !== 'approval') return {};
  const rotationPending = sanitizeRotationPending(payload.rotationPending);
  return {
    mode: 'approval',
    keyVersion: Number.isInteger(payload.keyVersion) && payload.keyVersion > 0 ? payload.keyVersion : 1,
    approved: sanitizeAccessList(payload.approved, 'approvedAt'),
    revoked: sanitizeAccessList(payload.revoked, 'revokedAt'),
    ignored: Array.isArray(payload.ignored) ? payload.ignored.filter(isHexPubkey) : [],
    ...(rotationPending ? { rotationPending } : {}),
  };
}

function sanitizeRotationPending(pending) {
  if (!pending || typeof pending !== 'object'
      || !Number.isInteger(pending.keyVersion) || pending.keyVersion < 1) return null;
  return {
    keyVersion: pending.keyVersion,
    revokedPub: isHexPubkey(pending.revokedPub) ? pending.revokedPub.toLowerCase() : null,
    needsFreshKey: pending.needsFreshKey === true,
    startedAt: typeof pending.startedAt === 'string' ? pending.startedAt : new Date(0).toISOString(),
  };
}

/** Sanitize an access list ({ pub, name, <timestamp> }) from untrusted input. */
function sanitizeAccessList(list, tsField) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const entry of list) {
    if (!entry || !isHexPubkey(entry.pub)) continue;
    out.push({
      pub: entry.pub.toLowerCase(),
      name: sanitizeRequestName(entry.name),
      [tsField]: typeof entry[tsField] === 'string' ? entry[tsField] : new Date(0).toISOString(),
    });
  }
  return out;
}

/**
 * Merge approval state between two card objects (local vs. incoming
 * backup/sync). Rules (docs/approval-sharing.md, "Easy to miss"):
 *   - approved and revoked merge as unions, with revoked winning;
 *   - a revoked pubkey is never approved again;
 *   - the higher keyVersion wins, and takes that snapshot's key with it;
 *   - a revoke that was not reflected in the winning key version requires
 *     another rotation after the merge.
 * Returns null when neither side is an approval card, so callers can
 * distinguish "nothing to merge" from an empty merge result.
 * @param {object} local
 * @param {object} incoming
 * @returns {object|null} fields to assign onto the local card
 */
export function mergeApprovalState(local, incoming) {
  const localApproval = local?.mode === 'approval';
  const incomingApproval = incoming?.mode === 'approval';
  if (!localApproval && !incomingApproval) return null;

  // Mode switched to approval on the other device — adopt its fields wholesale.
  if (incomingApproval && !localApproval) {
    return { ...approvalFieldsFromBackup(incoming), ...(typeof incoming.key === 'string' ? { key: incoming.key } : {}) };
  }
  // Local is approval, incoming snapshot is link-mode — keep local state.
  if (!incomingApproval) return null;

  const localRevoked = sanitizeAccessList(local.revoked, 'revokedAt');
  const incomingRevoked = sanitizeAccessList(incoming.revoked, 'revokedAt');
  const revokedPubs = new Set([...localRevoked, ...incomingRevoked].map(r => r.pub));

  const approvedMap = new Map();
  for (const a of [...sanitizeAccessList(incoming.approved, 'approvedAt'), ...sanitizeAccessList(local.approved, 'approvedAt')]) {
    if (revokedPubs.has(a.pub)) continue; // revoked wins over approved
    if (!approvedMap.has(a.pub)) approvedMap.set(a.pub, a);
  }
  const revokedMap = new Map();
  for (const r of [...localRevoked, ...incomingRevoked]) {
    if (!revokedMap.has(r.pub)) revokedMap.set(r.pub, r);
  }
  const ignored = [...new Set([
    ...(Array.isArray(local.ignored) ? local.ignored.filter(isHexPubkey) : []),
    ...(Array.isArray(incoming.ignored) ? incoming.ignored.filter(isHexPubkey) : []),
  ])];

  const localV = Number.isInteger(local.keyVersion) && local.keyVersion > 0 ? local.keyVersion : 1;
  const incomingV = Number.isInteger(incoming.keyVersion) && incoming.keyVersion > 0 ? incoming.keyVersion : 1;
  const winning = incomingV > localV ? incoming : local;
  const winningRevoked = new Set(sanitizeAccessList(winning.revoked, 'revokedAt').map(r => r.pub));
  const newlyMergedRevocation = [...revokedMap.keys()].some(pub => !winningRevoked.has(pub));
  const sameVersionKeyConflict = localV === incomingV
    && typeof local.key === 'string'
    && typeof incoming.key === 'string'
    && local.key !== incoming.key;
  const pendingCandidates = [
    sanitizeRotationPending(local.rotationPending),
    sanitizeRotationPending(incoming.rotationPending),
  ].filter(Boolean);
  const pendingRevokedPubs = [...new Set(pendingCandidates.map(p => p.revokedPub).filter(Boolean))];

  const merged = {
    mode: 'approval',
    keyVersion: Math.max(localV, incomingV),
    approved: [...approvedMap.values()],
    revoked: [...revokedMap.values()],
    ignored,
  };
  if (incomingV > localV && typeof incoming.key === 'string') {
    merged.key = incoming.key; // the higher keyVersion wins the key
  }

  if (newlyMergedRevocation || sameVersionKeyConflict) {
    merged.rotationPending = {
      keyVersion: merged.keyVersion,
      revokedPub: pendingRevokedPubs.length === 1 ? pendingRevokedPubs[0] : null,
      needsFreshKey: true,
      startedAt: new Date().toISOString(),
    };
  } else if (pendingCandidates.length) {
    merged.rotationPending = {
      keyVersion: merged.keyVersion,
      revokedPub: pendingRevokedPubs.length <= 1 ? (pendingRevokedPubs[0] || null) : null,
      needsFreshKey: pendingCandidates.some(p => p.needsFreshKey || p.keyVersion < merged.keyVersion),
      startedAt: pendingCandidates[0].startedAt,
    };
  }
  return merged;
}
