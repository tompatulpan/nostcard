# Approval sharing (proposal)

**Status:** build steps 1–4 implemented. New approval cards are enabled;
revoke/rotate is retryable, keyless invite plus recovery passphrase restores
the owner key and current approval list on another device, existing link-mode
cards can be switched to approval mode, the in-app contact viewer handles
invite links, and in-person pairing creates grants instead of sending the
card key. See the build order table for details.

## Goal

Today a NostCard link contains the decryption key, so the link is the password. This proposal adds a second sharing mode where the link holds no secret. It only lets someone **ask** for access, and the owner approves each person once.

The mode is chosen per card:

| | Link mode (today) | Approval mode (new) |
|---|---|---|
| Link contains the key | Yes | No |
| Who can read | Anyone with the link | Approved devices |
| Safe to post publicly | No | Yes |
| Revoke one person | No | Yes |
| Recipient can read at once | Yes | No, the owner must approve |

One card never offers both. The modes would share one AES key, so a secret link would bypass approval, and revoking one person would break every secret link.

## How it works

```
Recipient (Anna)                 Relays                    Owner
      │  opens invite link                                   │
      │  creates her own key pair                            │
      │── request (encrypted to card) ──►  ──────────────────►│
      │                                                      │
      │◄───────── compare codes by phone or in person ──────►│
      │                                                      │ approves
      │  ◄──────────────────────────────  ◄── grant ─────────│  (card AES key,
      │                                                      │   encrypted to Anna)
      │  fetches the card event and decrypts it              │
```

The card event (`kind 36350`, AES-256-GCM) does not change. Only the way the AES key reaches the recipient changes.

## Links

| Purpose | Format |
|---|---|
| Secret link (today) | `/card?naddr=…#<key>` |
| Invite link | `/card?naddr=…&invite=1` |

`invite=1` is needed because a link without `#key` already means "two-part sharing" and opens the key entry screen (`showKeyEntry` in `card.js`).

The invite link is the same for everyone and can be printed or published. Strangers can therefore send requests, and the owner must be able to ignore them.

## Events

Kinds 36352–36354 were not listed in the Nostr registry of kinds when this was written. Check again before release, and check that the default relays accept them.

| Event | Kind | Signed by | Tags | Content (NIP-44) |
|---|---|---|---|---|
| Request | 36352 | requester | `d`=cardId, `p`=card pubkey, `expiration`=now+7 days | requester → card: `{ v, name }` |
| Grant | 36353 | card | `d`=grant tag | card → requester: `{ v, cardId, key, keyVersion }` |
| Owner state | 36354 | card | `d`=cardId | card → itself: `{ v, key, keyVersion, approved, revoked }` |

- Grant tag: first 32 hex characters of `HMAC-SHA-256(conversationKey, "nostcard-grant-v1" + cardId)`, where `conversationKey` is the NIP-44 key shared by the card and the requester. Both sides can compute it. A hash of public values would let anyone match requests to grants and see who was approved or revoked.
- NIP-44 gives the same conversation key in both directions, so the owner can also decrypt grants they sent.
- Verify signature, author, kind and `d` tag on every fetched event, as `isAuthenticEvent` does for cards.
- `expiration` (NIP-40) is best effort. Relays may ignore it.

## Verification codes

A request only proves that someone has a key. The codes prove who.

```
code(pubkey) = first 66 bits of SHA-256("nostcard-code-v1" + pubkeyHex), as 6 BIP39 words
```

There are **two separate codes**, not one combined code:

- **Anna's code:** Anna reads it out and the owner compares it with the request. This protects the owner from giving the card to the wrong person. It is required before approving.
- **Card code:** the owner reads it out and Anna compares it with her page. This protects Anna from a swapped invite link.

Forging either one means finding a key that matches a specific 66-bit value, which is impractical. The word list is already in `public/vendor/bip39-wordlist.js`.

The codes only work if they are compared outside the channel that carried the link, by voice or in person.

The owner must **enter all six of Anna's words** (or scan them as a QR code in person) before **Approve** is enabled. A checkbox or a shown code gets clicked through, and checking only some words lets an attacker generate a key that matches those.

## Stored data

Owner, new fields on each card in `e2e:cards`:

```js
{
  mode: 'approval',          // missing means 'link'
  keyVersion: 1,             // +1 on every rotation
  approved: [{ pub, name, approvedAt }],
  revoked:  [{ pub, revokedAt }],
  ignored:  [pub],           // requests not to show again
  rotationPending: { keyVersion, revokedPub, needsFreshKey, startedAt } // omitted when complete
}
```

Recipient, new key `e2e:requests`:

```js
{ "<cardPubkey>:<cardId>": { nsec, name, naddr, createdAt } }
```

Use a new key pair for each card, so one recipient cannot be linked across cards. This key must not expire with the 30-day trust flag.

## Flows

### Request

1. Ask "personal device or public computer?" **first**. On a public computer, explain that approval needs a personal device, and create nothing.
2. Ask for a name, create the key pair, save it, publish the request.
3. Show "waiting for approval" with both codes.

### Approve

1. The editor fetches requests: `{ kinds: [36352], "#p": [cardPubkey], "#d": [cardId], limit: 50 }`, then pages back with `until` so a flood of requests cannot hide a real one. Skip expired requests and ones dated in the future.
2. Show name, **Approve** and **Ignore**. The name is untrusted input: cap its length, render with `textContent`, and drop oversized events.
3. On approve (after the code matches), add to `approved`, save locally, publish the grant and the owner state.
4. If no relay accepts the grant, show it as pending with a retry button.

### Open

1. If there is no local key for this card, start the request flow.
2. Fetch the grant. No grant means still waiting. Empty content means access was removed: delete the local key pair and offer a new request with a new one.
3. Decrypt the grant, check `cardId`, then fetch and decrypt the card.
4. If the card does not decrypt, fetch both again once. If it still fails, say the owner is updating and to try later.

Fetch the grant on every visit so rotations are picked up. Never put the key in the address bar, in saved links or in the copy box.

Once an approved card opens on a trusted device, its keyless invite link is
saved to **Saved contacts**. Opening it there uses this browser's request key,
so it only works where access was requested; elsewhere the viewer offers the
invite page. Pasting an invite link under Saved contacts works the same way.
Paired contacts are already listed and are not saved a second time. The public
computer choice saves nothing, and pending requests are not listed.

### Update

No change. `saveCard` publishes one card event.

### Revoke and rotate

Fetch and verify the latest owner state from every configured relay first. If
any relay cannot complete its read with EOSE, stop without changing the local
key.

1. Move the person to `revoked`, create a new key, increase `keyVersion`. Save locally, then publish the owner state.
2. Publish a new grant for every approved person.
3. Publish the card with the new key.
4. Replace the revoked person's grant with empty content. **Do not send a NIP-09 deletion** for it: deleting by address also removes the empty replacement, and the revoked browser would show "waiting" instead of "removed".

Save the new key, version and `rotationPending` record locally before
publishing. Steps 2–4 must be safe to run again, so an interrupted rotation
can be retried using the same key and version. Each replacement event needs a
later `created_at` than the one before (timestamps have one-second
resolution). Until every grant, the card update and all revocation markers
have each been accepted by at least one relay, show the rotation as
**pending**, never as done. Block card edits while a rotation is pending.

Revoking stops access to **future** versions. It cannot remove what the person already saw, copied or saved, and relays may keep old events. An approved person can also pass the key on, and it works until the next rotation.

### Switch an existing card to approval mode

1. Warn that secret links, saved links and paired connections for this card stop working.
2. Read owner state on every configured relay. If a read fails, change nothing.
   If state already exists (switched on another device), keep its access lists
   and rotate from it.
3. Save the fresh key, `mode: 'approval'` and a `rotationPending` record locally before publishing anything.
4. Publish owner state (including `cardId`), then the re-encrypted card with a later timestamp. Check that each event is accepted by at least one relay.
5. Clear the pending record only after both publications succeed, and push the sync snapshot. Interrupted switches reuse the saved key via the rotation retry in the access panel, even if no initial owner state reached a relay. Edits and pairing remain blocked while pending.

Switching back is not supported. Create a new card instead.

Approval pairing puts the grants in the handshake, so nobody types the
verification words — both people are standing there. The starter's offer
carries a fresh requester public key. A joiner who picks an approval card
grants that key before answering; a starter with an approval card grants the
joiner's key after accepting. If the starter rejects the answer, the joiner's
approved list keeps an entry whose private key was discarded.

Storing a requester key requires confirmation that this is a personal, trusted
device. Cancelling stores no key or connection. A key whose access was removed
is replaced, not reused. Device trust still expires after 30 days; the inline
viewer then shows the normal trust gate, including public-mode clearing.
Failed grant or owner-state publication leaves pairing incomplete with a retry;
the pairing channel is retained until success, cancellation or expiry. Logout
removes requester keys and trust flags.

### Recover an approval card on another device

1. Paste the keyless approval invite link and enter the card's recovery
   passphrase in **Advanced → Recover card**.
2. Recover the signing key from the passphrase-protected recovery event.
3. Read and verify owner state on every configured relay. If any relay cannot
   complete its read with EOSE, stop without importing partial access state.
4. Decrypt the owner state locally and validate its card ID, key and access
   lists. Use that key to decrypt the current card event before saving the
   recovered card and fields on this device.

The invite link alone is not enough to recover ownership. The passphrase must
remain private from recipients; together they grant full control of the card.
Concurrent changes from two owner devices can still race. If sync merges a
revocation that the winning key version did not apply, rotate again before
sharing updates.

## Changes by file

| File | Change |
|---|---|
| `vendor-entry.js` | `export * as nip44 from 'nostr-tools/nip44';`, then `npm run build:vendor` |
| `public/nostr.js` | New kinds; publish and fetch for request, grant and state |
| `public/approval.js` (new) | Grant tag, codes, payload encryption and checks, state merge |
| `public/recovery.js` | Recover the owner signing key and approval state from an invite plus passphrase |
| `public/card.js`, `card.html` | `invite=1` branch before `openCard`; request and waiting screens |
| `public/app.js` | Mode choice on create; access panel; share dialog; rotate; invite-based recovery; backup, restore and sync |
| `public/utils.js` | `STORAGE_KEYS.requests` |
| `public/i18n.js`, `public/locales/` | New strings, English and Swedish |
| `tests/security-tests.js` | Tests listed below |

## Easy to miss

These are places where the current code assumes every card has a secret link.

- **Restore drops unknown fields.** `importBackup` builds each card from a fixed list of properties. A restored approval card would come back as a link card, and the share dialog would hand out the key. Carry `mode`, `keyVersion`, `approved`, `revoked`, `ignored` and `rotationPending`. **(addressed)**
- **Old versions of the app.** Use backup `version: 4` when a snapshot holds an approval card, so older deployments reject it instead of dropping the fields. **(addressed)**
- **Sync is last-writer-wins.** Merge `approved` and `revoked` as unions, with `revoked` winning. The higher `keyVersion` wins the key. A revoked public key is never approved again; the person sends a new request. **(addressed in mergeApprovalState)**
- **Two devices can undo a revocation.** Both can create the same `keyVersion`, or the winning key may come from a device that had not seen a revocation and granted it to that person. In either case, rotate again after the merge. **(addressed — merge marks rotationPending)**
- **The vCard `SOURCE` field** (`canonicalUrl`) has no key, so it opens the key entry screen. Approval cards need `&invite=1` there. **(addressed — all canonicalUrl call sites pass the invite flag for approval cards)**
- **Backups hold other people's names.** The access lists go into the backup file, which is plain JSON today. Encrypt backups with a passphrase before release. **(still open)**
- **Links with a key are built in several places:** `buildShareUrl`, `buildDownloadUrl`, the compact and split fields in `openShareModal`, and the QR code. Approval cards show only the invite link and its QR code. **(addressed — shareOutputForCard)**
- **Pairing sends the card key** (`beginPairStart`, `confirmPairJoin`). Hide approval cards from the pairing card picker until pairing can create a grant instead. **(addressed — both directions create grants inside the handshake; the card key is never sent for approval cards)**
- **The in-app contact viewer expects a key.** `card.js` auto-saves links, and `app.js` asks for a key when one is missing. Do not auto-save invite links until the viewer handles them. **(addressed — showCardViewScreen handles invite links via grant flow; see "Saved contacts" below)**
- **Approval recovery must not require `#key`.** It recovers the signing key with the recovery passphrase, then reads the current AES key and approved/revoked lists from owner state. **(addressed)**
- **Interrupted rotations** persist as `rotationPending` in backups and sync. A retry reuses the pending key/version unless merge conflict requires a fresh key. **(addressed)**
- **Card identity.** Require a new key pair for approval cards, not an imported personal `nsec`. **(addressed)**

## Prerequisite: detect failed publishes (done)

`publishToRelays` in `public/nostr.js` reports per relay whether the event was accepted. Use it for all new events. In nostr-tools 2.23.9 `publish` returns an **array** of promises, and a connection failure **resolves** with a `"connection failure: …"` string instead of rejecting.

Revocation must not claim success when nothing was published. Link-mode key rotation now keeps the old key if no relay accepts the new version.

## Build order

| Step | Contents | Done when | Status |
|---|---|---|---|
| 0 | Publish result fix (**done**) | An unreachable relay is shown as failed | done |
| 1 | New approval cards: request, codes, approve, read. Backup and restore keep the fields. Pairing remains unavailable | A second browser reads the card only after approval, also after the owner restores a backup | implemented — `public/approval.js`, kinds 36352–36354 in `public/nostr.js`, invite flow in `public/card.js`, access panel in `public/app.js`, covered by `tests/security-tests.js` and `tools/smoke-approval.mjs`. Browser-UI pass still pending |
| 2 | Revoke and rotate, merge rules | A revoked browser cannot read the next update; others can | implemented — ordered, retryable publication; sync merge marks stale/conflicting revocations for another rotation; covered by `tests/security-tests.js` and `tools/smoke-approval.mjs` |
| 3 | Owner state event, recovery, two owner devices | Recovery with invite link and passphrase restores the approved list | implemented — keyless invite recovery restores the owner key, current card key and access lists from verified relay events; covered by `tools/smoke-approval.mjs` |
| 4 | Switch existing cards, in-app contacts, in-person pairing as approval | Pairing creates a grant without sending the card key | implemented — switch-to-approval flow in `public/app.js` (warn, rotate key, set mode, publish owner state); inline viewer resolves invite links via grant flow; pairing shows approval cards and exchanges grants in both directions inside the handshake. Browser-UI pass still pending |

Release to real users after step 2.

## Tests

- A grant decrypts only with the intended recipient's key.
- A grant or request with the wrong author, `d` tag or signature is rejected.
- Codes are stable for a key and differ between keys.
- Backup and restore keep `mode` and the access lists.
- Merge: a revoked key stays revoked, and the higher `keyVersion` wins.
- Recovery from an approval invite and passphrase restores the current owner state and approved list.
- Share output for an approval card never contains the AES key.
- The grant tag cannot be computed from public values.

## Limits

- **The recipient's key stays on one device.** A new phone or cleared storage means a new request.
- **Safari may delete website storage** after seven days of Safari use without a visit to the site. On iOS a home screen app has its own storage, separate from Safari, so approval in one does not carry over.
- **Relays see metadata:** that requests exist for a card, roughly how many grants there are, and when keys rotate. Names and card contents are encrypted.
- **No forward secrecy.** If a private key leaks later, stored events for it can be read.
- **Keys are in `localStorage`.** An XSS bug would expose them, as with card keys today.
- **Whoever serves the web page is trusted.** Changed code could read keys and cards.
- **Recovery passphrase.** With the owner state on relays, the public invite link plus the passphrase gives full control of an approval card.

## Open questions

- Should recipients be able to back up or move their request keys?
- Should the owner be notified of new requests, or only see them when opening the card?
- If spam becomes a problem, is a changeable token in the invite link needed?
