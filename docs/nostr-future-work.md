# Nostr protocol future work

This is a prioritized proposal, not a record of completed work. See the
[protocol inventory](nostr-protocol.md) for current behavior. Recheck upstream
specifications and registry entries before implementation.

## 1. Migrate the pairing kind

**Priority:** high. Kind 30403 collides with NIP-99. Kind 36355 is a candidate,
not a reservation; verify it is still available before release.

- Design a versioned rollout for an existing pairing session where devices run
  different app versions. Decide whether to support a bounded legacy
  interoperability window or clearly require both devices to update and
  restart pairing. Avoid silently reporting success when only one side moved.
- Publish new pairing events under the selected new kind. If legacy cleanup is
  needed, target only the known pairing identity and its `a` and `b` slots;
  do not read or publish legacy pairing events indefinitely by default.
- Update protocol documentation, diagrams and tests. Consider proposing the
  custom kinds for inclusion in the
  [kind registry](https://github.com/nostr-protocol/registry-of-kinds).

**Acceptance:** new-to-new pairing succeeds; mixed-version behavior is
explicit and tested in both directions; interrupted and expired sessions
receive best-effort cleanup; no existing card addresses or sync snapshots
change. Test cleanup of both old and new slots where applicable.

## 2. Make deletion and expiry guarantees precise

**Priority:** high. Addressable replacement and NIP-09 are not guarantees that
published ciphertext has disappeared from all relays or archives.

- Harden pairing cleanup against same-second replacement ties and per-relay
  publish failures; report or record partial results without claiming a
  successful overwrite when it was not confirmed. Apply the same assessment to
  sync and other overwrite-before-delete flows.
- Review deletion requests for NIP-09's recommended `k` tags. Evaluate
  per-address verification for recovery, sync and pairing separately from card
  verification; distinguish confirmed absence from an unavailable relay.
- Consider adding a NIP-40 expiration tag to pairing slots as an additional
  best-effort relay hint, while retaining client-side expiry. Review NIP-40
  relay capability guidance. Neither expiry nor deletion revokes archived
  copies; advise rotating affected card keys if a pairing code is exposed.

**Acceptance:** tests cover timestamp ties, ignored deletions, unavailable
relays, partial publication and archived-data caveats. User-facing outcomes
distinguish verified, failed and unknown states where verification is offered.

## 3. Improve NIP-78 relay compatibility

**Priority:** medium. Determine whether to support NIP-42 authentication for
sync reads and writes or explicitly require relays that allow unauthenticated
access to kind 30078. Authentication would use the passphrase-derived sync
identity and must not expose the passphrase or sync encryption key.

**Acceptance:** integration tests exercise an AUTH-requiring relay and an open
relay, including rejected authentication and actionable errors. Document the
chosen behavior and any unsupported relay policies.

## 4. Evaluate external signing

**Priority:** medium, subject to product and design decisions. Explore NIP-07
and/or NIP-46 for the optional existing-identity workflow so that the user's
private key need not be pasted into the page.

Signing alone is not a drop-in replacement for the existing local-secret
model: review publishing, deletion, recovery, backups, sync and any NIP-44
operations separately. NIP-07 encryption support is optional. Define which
features are supported for external identities and what users must back up.
External signing reduces private-key exposure; it does not prevent a malicious
page from reading plaintext or requesting authorized operations.

**Acceptance:** an approved design specifies signer permissions, failure and
reconnection behavior, feature limitations, privacy implications, and tests
for supported signer flows before implementation.

## 5. Evaluate interoperable key exports and backups

**Priority:** medium. Current JSON backups contain raw card private keys and
other secrets. Investigate optional NIP-49 `ncryptsec` import/export for
individual Nostr private keys, and separately design protection for the full
backup, including AES keys, saved links and connection data.

NIP-49 uses scrypt and XChaCha20-Poly1305; adopting it requires evaluating
browser support, dependencies, performance and interoperability. It does not
by itself encrypt the rest of a NostCard backup. Preserve a documented restore
path for existing backups.

**Acceptance:** any adopted format has cross-client test vectors, versioned
import/export, clear password and data-coverage guidance, and tests for wrong
passwords and legacy restores.

## 6. Reassess approval transport only if needed

**Priority:** exploratory. NIP-17/NIP-59 can provide metadata protection, but
would change relay discovery, storage, permissions and event flows. Ordinary
kind 1059 gift wraps support asynchronous delivery; kind 21059 is ephemeral.
Compare benefits and operational costs against the existing custom
addressable request/grant design before proposing a migration.

**Acceptance:** document a threat model, interoperability and migration
analysis, including offline delivery and relay support, before changing the
protocol.
