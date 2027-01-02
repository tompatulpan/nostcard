# Nostr protocol usage

This is an inventory of the current implementation, not a claim of complete
NIP conformance or a security audit. For proposed changes, see the
[future-work plan](nostr-future-work.md).

## NIPs in use

| Standard | Use in NostCard | Limitations |
| --- | --- | --- |
| [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md) | Signed events, relay communication and addressable events identified by kind, author and `d` tag. The addressable-event rules were formerly described in [NIP-33](https://github.com/nostr-protocol/nips/blob/master/33.md). | Relay availability and retention are not guaranteed. Addressable events with equal timestamps are resolved by event ID, not publication order. |
| [NIP-09](https://github.com/nostr-protocol/nips/blob/master/09.md) | Kind 5 deletion requests with `a` tags for card, recovery, owner-state, sync and pairing addresses. | Deletion is best-effort; copies may persist. Card deletion checks whether the current and legacy card events are still served, not whether every related event was removed. Requests currently omit the recommended `k` tags. |
| [NIP-19](https://github.com/nostr-protocol/nips/blob/master/19.md) | `naddr` share addresses with relay hints, `npub` display and `nsec` input. | Relay hints are not availability guarantees. A link-mode card's AES key is in the URL fragment, not in the NIP-19 address. |
| [NIP-40](https://github.com/nostr-protocol/nips/blob/master/40.md) | Access requests have an `expiration` tag set to seven days; clients also validate expiry and request age. | Relays may ignore expiry or retain copies. Pairing has a separate client-side 30-minute age limit, not a NIP-40 tag. |
| [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md) | Version 2 encrypts approval request, grant and owner-state payloads. | This is separate from the AES-256-GCM encryption of card content, pairing and sync payloads. |
| [NIP-78](https://github.com/nostr-protocol/nips/blob/master/78.md) | Kind 30078 stores an encrypted addressable cross-device sync snapshot. | NIP-78 recommends NIP-42 authentication for reads and writes. The current sync relay operations do not implement an explicit authentication flow, so restrictive relays may not work. |

Approval sharing is implemented; its payloads and flows are described in
[approval sharing](approval-sharing.md). The app's AES-encrypted content,
recovery format and plaintext JSON backup format are application-specific;
they are not NIP-44 or NIP-49 formats.

## Event kinds

| Kind | Purpose | Status |
| --- | --- | --- |
| 5 | Deletion request | NIP-09 |
| 30078 | Sync snapshot | NIP-78 |
| 36350 | Encrypted card | NostCard custom addressable kind |
| 36351 | Encrypted ownership recovery blob | NostCard custom addressable kind |
| 36352 | Approval request | NostCard custom addressable kind |
| 36353 | Approval grant | NostCard custom addressable kind |
| 36354 | Approval owner state | NostCard custom addressable kind |
| 30403 | In-person pairing slots | **Collision:** [NIP-99](https://github.com/nostr-protocol/nips/blob/master/99.md) defines this as a draft/inactive classified listing. Still used by the current implementation. |
| 30402 | Legacy card address | No longer read or published as a card; included in card deletion requests. NIP-99 defines it as a classified listing. |

Registry availability is time-sensitive: check both the
[kind registry](https://github.com/nostr-protocol/registry-of-kinds/blob/master/schema.yaml)
and current specifications before selecting or registering a kind. A registry
entry communicates intended use but does not technically prevent collisions.

## Related standards not currently implemented

- [NIP-07](https://github.com/nostr-protocol/nips/blob/master/07.md) and
  [NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md):
  browser-extension and remote signing.
- [NIP-17](https://github.com/nostr-protocol/nips/blob/master/17.md) and
  [NIP-59](https://github.com/nostr-protocol/nips/blob/master/59.md):
  private messaging and gift wrapping. Ordinary kind 1059 gift wraps can be
  stored for offline delivery; kind 21059 is the ephemeral variant.
- [NIP-49](https://github.com/nostr-protocol/nips/blob/master/49.md):
  interoperable password-encrypted private keys (`ncryptsec`), not a complete
  encrypted NostCard backup.
