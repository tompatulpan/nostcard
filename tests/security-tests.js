/**
 * security-tests.js — smoke tests for the security-sensitive code paths
 *
 * Run with: node tests/security-tests.js   (Node >= 19, or 18 with --experimental-global-webcrypto)
 * Uses browser shims (localStorage, location) so the app modules load as-is.
 */

// ---------------------------------------------------------------------------
// Browser shims
// ---------------------------------------------------------------------------

const store = new Map();
globalThis.localStorage = {
  getItem: k => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: k => store.delete(k),
};
globalThis.window = globalThis;
globalThis.location = { origin: 'https://nostcard.test', hostname: 'nostcard.test', protocol: 'https:' };

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const results = [];
const check = (name, ok) => { results.push({ name, ok }); console.log(`${ok ? '✅' : '❌'} ${name}`); };

async function testPassphraseValidation() {
  const { isValidSyncPassphrase, generateSyncPassphrase } = await import('../public/sync.js');
  const { BIP39_ENGLISH } = await import('../public/vendor/bip39-wordlist.js');

  // Words taken straight from the wordlist at spread-out indices
  const spread = [0, 300, 600, 900, 1200, 1500, 1800, 2000].map(i => BIP39_ENGLISH[i]).join('-');
  check('valid 8-word passphrase accepted', isValidSyncPassphrase(spread));
  check('too few words rejected', !isValidSyncPassphrase('zoo-zebra-yellow-wine-violin'));
  check('repeated words rejected', !isValidSyncPassphrase('abandon-abandon-abandon-abandon-abandon-abandon'));
  check('non-BIP39 word rejected', !isValidSyncPassphrase('zoo-zebra-yellow-xray-wine-violin'));
  check('excessive sequential pattern rejected', !isValidSyncPassphrase('abandon-ability-able-absurd-academy-across-action-actual'));

  // The generator is the only legitimate passphrase source — its output must always validate
  let allValid = true;
  for (let i = 0; i < 200; i++) {
    if (!isValidSyncPassphrase(generateSyncPassphrase())) { allValid = false; break; }
  }
  check('200 generated passphrases all accepted', allValid);
}

async function testSecureStorage() {
  const { secureStorage } = await import('../public/secureStorage.js');

  // Roundtrip
  await secureStorage.setItem('k1', JSON.stringify({ secret: 'nsec-data', n: 42 }));
  check('stored value is not plaintext', !store.get('k1').includes('nsec-data'));
  const back = JSON.parse(await secureStorage.getItem('k1'));
  check('roundtrip decrypts correctly', back.secret === 'nsec-data' && back.n === 42);

  // Absent key
  check('missing key returns null', (await secureStorage.getItem('nope')) === null);

  // Legacy plaintext value must throw so callers (secureReadJson) fall back to a plain read
  store.set('k2', JSON.stringify({ legacy: true }));
  let threw = false;
  try { await secureStorage.getItem('k2'); } catch { threw = true; }
  check('legacy plaintext throws (caller falls back + migrates)', threw);
}

async function testOwnerCardKeyImport() {
  const { generateKey, keyToFragment, fragmentToKey, importCardKey, encryptVCard, decryptVCard } = await import('../public/crypto.js');
  const keyFragment = await keyToFragment(await generateKey());
  const ownerKey = await importCardKey(keyFragment);
  const recipientKey = await fragmentToKey(keyFragment);
  const vcard = 'BEGIN:VCARD\nVERSION:3.0\nFN:Owner key test\nEND:VCARD';

  check('owner card-key import permits encryption', ownerKey.usages.includes('encrypt'));
  check('recipient card-key import stays decrypt-only', !recipientKey.usages.includes('encrypt'));
  const blob = await encryptVCard(vcard, ownerKey);
  check('owner-imported key decrypts its newly encrypted card', await decryptVCard(blob, recipientKey) === vcard);
}

async function testSignatureVerification() {
  const { generateSecretKey, finalizeEvent, verifyEvent } = await import('../public/vendor/nostr-tools.js');

  const nsec = generateSecretKey();
  const ev = finalizeEvent({ kind: 30078, created_at: 1_700_000_000, tags: [['d', 'test']], content: 'blob' }, nsec);

  // Simulate the relay→browser wire path: a WebSocket delivers parsed JSON,
  // which strips the verified-symbol cache finalizeEvent stamps on the local
  // object. (Object spread would keep that cache and make verifyEvent a no-op
  // — that is why the test goes through JSON.)
  const wire = JSON.parse(JSON.stringify(ev));
  check('valid wire event verifies', verifyEvent(wire) === true);
  check('tampered wire event rejected', verifyEvent(JSON.parse(JSON.stringify({ ...ev, content: 'evil' }))) === false);
}

async function testPublishResults() {
  const { publishCard, deleteCardVerified, generateKeypair } = await import('../public/nostr.js');
  const { WebSocketServer } = await import('ws');

  // Behaviour is chosen by the path: /accept and /reject answer EVENT with that
  // verdict. Reads get an empty EOSE from /reject and are refused elsewhere.
  const server = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  await new Promise(resolve => server.once('listening', resolve));
  server.on('connection', (ws, req) => ws.on('message', raw => {
    const [type, data] = JSON.parse(raw);
    if (type === 'EVENT') ws.send(JSON.stringify(['OK', data.id, req.url !== '/reject', 'blocked']));
    if (type === 'REQ') {
      ws.send(JSON.stringify(req.url === '/reject' ? ['EOSE', data] : ['CLOSED', data, 'auth-required: no']));
    }
  }));
  const base = `ws://127.0.0.1:${server.address().port}`;
  const dead = 'ws://127.0.0.1:1';

  const { nsec } = generateKeypair();
  const published = await publishCard([`${base}/accept`, `${base}/reject`, dead], nsec, 'testcard', 'blob');
  check('accepting relay reported ok', published[0].ok === true);
  check('rejecting relay reported failed', published[1].ok === false);
  check('unreachable relay reported failed', published[2].ok === false);

  const [unreachable, refusesReads, emptyRead] = await deleteCardVerified(
    [dead, `${base}/accept`, `${base}/reject`], nsec, 'testcard', { verifyDelayMs: 0 });
  check('unreachable relay: deletion neither accepted nor verified', !unreachable.accepted && !unreachable.verified);
  check('refused read does not verify deletion', refusesReads.accepted && !refusesReads.verified);
  check('empty read verifies even when the request was rejected', !emptyRead.accepted && emptyRead.verified);
  server.close();
}

// ---------------------------------------------------------------------------
// Approval sharing (docs/approval-sharing.md)
// ---------------------------------------------------------------------------

async function testApprovalCodes() {
  const approval = await import('../public/approval.js');
  const { generateSecretKey, getPublicKey } = await import('../public/vendor/nostr-tools.js');
  const { BIP39_ENGLISH } = await import('../public/vendor/bip39-wordlist.js');

  const pubA = getPublicKey(generateSecretKey());
  const pubB = getPublicKey(generateSecretKey());

  const codeA1 = await approval.verificationCode(pubA);
  const codeA2 = await approval.verificationCode(pubA);
  const codeB  = await approval.verificationCode(pubB);

  check('code is stable for a key', codeA1.join(' ') === codeA2.join(' '));
  check('code is 6 BIP39 words', codeA1.length === 6 && codeA1.every(w => BIP39_ENGLISH.includes(w)));
  check('codes differ between keys', codeA1.join(' ') !== codeB.join(' '));
  check('codeMatches accepts the right six words', await approval.codeMatches(codeA1, pubA));
  check('codeMatches rejects a wrong word', !(await approval.codeMatches([...codeA1.slice(0, 5), codeB[5]], pubA)));
  check('codeMatches rejects five of six words', !(await approval.codeMatches(codeA1.slice(0, 5), pubA)));
}

async function testGrantTag() {
  const approval = await import('../public/approval.js');
  const { generateSecretKey, getPublicKey } = await import('../public/vendor/nostr-tools.js');

  const cardNsec = generateSecretKey();
  const cardPub  = getPublicKey(cardNsec);
  const annaNsec = generateSecretKey();
  const annaPub  = getPublicKey(annaNsec);

  const ckCard = approval.conversationKeyFor(cardNsec, annaPub);
  const ckAnna = approval.conversationKeyFor(annaNsec, cardPub);
  check('conversation key is symmetric', Buffer.from(ckCard).equals(Buffer.from(ckAnna)));

  const tagCard = await approval.grantTag(ckCard, 'card123');
  const tagAnna = await approval.grantTag(ckAnna, 'card123');
  check('grant tag is identical both directions', tagCard === tagAnna);
  check('grant tag is 32 hex chars', /^[0-9a-f]{32}$/.test(tagCard));
  check('grant tag differs per card', tagCard !== await approval.grantTag(ckCard, 'card999'));

  // The tag must not be computable from public values — a plain hash of
  // public inputs would let relays match requests to grants.
  const publicCombos = [
    'nostcard-grant-v1card123',
    'card123' + cardPub + annaPub,
    cardPub + annaPub + 'card123',
    'nostcard-grant-v1' + cardPub + 'card123',
  ];
  let leaked = false;
  for (const combo of publicCombos) {
    const hash = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(combo)))
      .toString('hex').slice(0, 32);
    if (hash === tagCard) { leaked = true; break; }
  }
  check('grant tag cannot be computed from public values', !leaked);
}

async function testGrantEncryption() {
  const approval = await import('../public/approval.js');
  const { generateSecretKey, getPublicKey } = await import('../public/vendor/nostr-tools.js');

  const cardNsec = generateSecretKey();
  const cardPub  = getPublicKey(cardNsec);
  const annaNsec = generateSecretKey();
  const annaPub  = getPublicKey(annaNsec);
  const eveNsec  = generateSecretKey();
  const evePub   = getPublicKey(eveNsec);

  const ckCard = approval.conversationKeyFor(cardNsec, annaPub);
  const ckAnna = approval.conversationKeyFor(annaNsec, cardPub);
  const ckEve  = approval.conversationKeyFor(eveNsec, cardPub);

  const grant = { v: 1, cardId: 'card123', key: 'AES-KAY-VALUE', keyVersion: 1 };
  const content = approval.encryptPayload(ckCard, grant);

  const decrypted = approval.decryptPayload(ckAnna, content);
  check('grant decrypts with the intended recipient key',
    decrypted && decrypted.cardId === 'card123' && decrypted.key === 'AES-KAY-VALUE');
  check('grant does not decrypt with a third party key', approval.decryptPayload(ckEve, content) === null);
  check('grant does not decrypt with the wrong conversation key',
    approval.decryptPayload(approval.conversationKeyFor(cardNsec, evePub), content) === null);
  check('oversized payload is refused before decryption',
    approval.decryptPayload(ckAnna, 'x'.repeat(70_000)) === null);
}

async function testApprovalEventValidation() {
  const approval = await import('../public/approval.js');
  const { generateSecretKey, getPublicKey, finalizeEvent } = await import('../public/vendor/nostr-tools.js');

  const cardNsec = generateSecretKey();
  const cardPub  = getPublicKey(cardNsec);
  const annaNsec = generateSecretKey();
  const annaPub  = getPublicKey(annaNsec);
  const nowSec   = Math.floor(Date.now() / 1000);

  // --- Grant events (kind 36353) ---
  const tag = 'a'.repeat(32);
  const grantEv = finalizeEvent({
    kind: 36353, created_at: nowSec, tags: [['d', tag]], content: 'payload',
  }, cardNsec);
  const wire = ev => JSON.parse(JSON.stringify(ev)); // strip the verify cache

  check('valid grant event accepted',
    approval.validateGrantEvent(wire(grantEv), { kind: 36353, cardPubkey: cardPub, grantTag: tag }));
  check('grant with wrong author rejected',
    !approval.validateGrantEvent(wire(finalizeEvent({ kind: 36353, created_at: nowSec, tags: [['d', tag]], content: 'x' }, annaNsec)),
      { kind: 36353, cardPubkey: cardPub, grantTag: tag }));
  check('grant with wrong d tag rejected',
    !approval.validateGrantEvent(wire(grantEv), { kind: 36353, cardPubkey: cardPub, grantTag: 'b'.repeat(32) }));
  check('grant with wrong kind rejected',
    !approval.validateGrantEvent(wire(grantEv), { kind: 36354, cardPubkey: cardPub, grantTag: tag }));
  check('grant with tampered content rejected (bad signature)',
    !approval.validateGrantEvent(wire({ ...grantEv, content: 'evil' }), { kind: 36353, cardPubkey: cardPub, grantTag: tag }));
  check('empty-content grant (revocation marker) still validates',
    approval.validateGrantEvent(wire(finalizeEvent({ kind: 36353, created_at: nowSec, tags: [['d', tag]], content: '' }, cardNsec)),
      { kind: 36353, cardPubkey: cardPub, grantTag: tag }));

  // --- Request events (kind 36352) ---
  const reqTags = [['d', 'card123'], ['p', cardPub], ['expiration', String(nowSec + 3600)]];
  const reqEv = finalizeEvent({ kind: 36352, created_at: nowSec, tags: reqTags, content: 'payload' }, annaNsec);
  const reqExpected = { kind: 36352, cardPubkey: cardPub, cardId: 'card123', nowSec };

  check('valid request event accepted', approval.validateRequestEvent(wire(reqEv), reqExpected));
  check('request with wrong p tag rejected',
    !approval.validateRequestEvent(wire(finalizeEvent({ kind: 36352, created_at: nowSec, tags: [['d', 'card123'], ['p', annaPub]], content: 'x' }, annaNsec)), reqExpected));
  check('request with wrong d tag rejected',
    !approval.validateRequestEvent(wire(finalizeEvent({ kind: 36352, created_at: nowSec, tags: [['d', 'other'], ['p', cardPub]], content: 'x' }, annaNsec)), reqExpected));
  check('expired request rejected',
    !approval.validateRequestEvent(wire(finalizeEvent({ kind: 36352, created_at: nowSec, tags: [['d', 'card123'], ['p', cardPub], ['expiration', String(nowSec - 10)]], content: 'x' }, annaNsec)), reqExpected));
  check('request without expiration rejected',
    !approval.validateRequestEvent(wire(finalizeEvent({ kind: 36352, created_at: nowSec, tags: [['d', 'card123'], ['p', cardPub]], content: 'x' }, annaNsec)), reqExpected));
  check('request with malformed tags rejected',
    !approval.validateRequestEvent(wire({ ...reqEv, tags: [null] }), reqExpected));
  check('stale request rejected',
    !approval.validateRequestEvent(wire(finalizeEvent({
      kind: 36352,
      created_at: nowSec - 8 * 24 * 60 * 60,
      tags: [['d', 'card123'], ['p', cardPub], ['expiration', String(nowSec + 3600)]],
      content: 'x',
    }, annaNsec)), reqExpected));
  check('future-dated request rejected',
    !approval.validateRequestEvent(wire(finalizeEvent({ kind: 36352, created_at: nowSec + 10000, tags: reqTags, content: 'x' }, annaNsec)), reqExpected));
  check('request with tampered content rejected (bad signature)',
    !approval.validateRequestEvent(wire({ ...reqEv, content: 'evil' }), reqExpected));
}

async function testApprovalBackupAndMerge() {
  const approval = await import('../public/approval.js');
  const { generateSecretKey, getPublicKey } = await import('../public/vendor/nostr-tools.js');

  const pubA = getPublicKey(generateSecretKey());
  const pubB = getPublicKey(generateSecretKey());

  // Backup extraction keeps mode and the access lists, drops invalid entries
  const payload = {
    mode: 'approval', keyVersion: 3, key: 'k',
    approved: [{ pub: pubA, name: 'Anna', approvedAt: '2026-01-01T00:00:00Z' }, { pub: 'not-hex', name: 'Eve' }],
    revoked:  [{ pub: pubB, revokedAt: '2026-01-02T00:00:00Z' }],
    ignored:  [pubA, 'junk'],
    rotationPending: { keyVersion: 3, revokedPub: pubB, needsFreshKey: false, startedAt: '2026-01-03T00:00:00Z' },
  };
  const fields = approval.approvalFieldsFromBackup(payload);
  check('backup keeps mode and keyVersion', fields.mode === 'approval' && fields.keyVersion === 3);
  check('backup keeps valid approved entries and drops invalid pubkeys',
    fields.approved.length === 1 && fields.approved[0].pub === pubA && fields.approved[0].name === 'Anna');
  check('backup keeps revoked and filters ignored', fields.revoked.length === 1 && fields.ignored.length === 1);
  check('backup keeps a valid pending rotation', fields.rotationPending?.keyVersion === 3
    && fields.rotationPending.revokedPub === pubB && fields.rotationPending.needsFreshKey === false);
  check('link-mode payload yields no approval fields',
    Object.keys(approval.approvalFieldsFromBackup({ mode: undefined })).length === 0);

  // Merge: revoked wins over approved, higher keyVersion wins the key
  const local = {
    mode: 'approval', keyVersion: 1, key: 'old-key',
    approved: [{ pub: pubA, name: 'Anna', approvedAt: '2026-01-01T00:00:00Z' }],
    revoked: [], ignored: [],
  };
  const incoming = {
    mode: 'approval', keyVersion: 2, key: 'new-key',
    approved: [{ pub: pubB, name: 'Bertil', approvedAt: '2026-01-03T00:00:00Z' }],
    revoked: [{ pub: pubA, revokedAt: '2026-01-04T00:00:00Z' }],
    ignored: [],
  };
  const merged = approval.mergeApprovalState(local, incoming);
  check('merge: revoked key stays revoked (not re-approved)',
    merged.revoked.some(r => r.pub === pubA) && !merged.approved.some(a => a.pub === pubA));
  check('merge: unions keep the other approved entry',
    merged.approved.some(a => a.pub === pubB));
  check('merge: higher keyVersion wins and takes the key',
    merged.keyVersion === 2 && merged.key === 'new-key');
  check('merge: lower keyVersion does not replace the key',
    (() => { const m = approval.mergeApprovalState({ ...local, keyVersion: 5, key: 'v5' }, incoming); return m.keyVersion === 5 && !('key' in m); })());
  check('merge: link-mode cards are untouched',
    approval.mergeApprovalState({ id: 'x' }, { id: 'x' }) === null);

  const sameVersionConflict = approval.mergeApprovalState(
    { mode: 'approval', keyVersion: 4, key: 'local-key', approved: [{ pub: pubA }], revoked: [] },
    { mode: 'approval', keyVersion: 4, key: 'remote-key', approved: [], revoked: [{ pub: pubA }] },
  );
  check('merge: same-version key conflict requires a fresh rotation',
    sameVersionConflict.rotationPending?.keyVersion === 4 && sameVersionConflict.rotationPending.needsFreshKey);
  check('merge: revoke absent from winning higher version requires rotation',
    approval.mergeApprovalState(
      { mode: 'approval', keyVersion: 2, key: 'v2', approved: [], revoked: [{ pub: pubA }] },
      { mode: 'approval', keyVersion: 3, key: 'v3', approved: [{ pub: pubA }], revoked: [] },
    ).rotationPending?.needsFreshKey === true);
}

async function testApprovalShareOutput() {
  const approval = await import('../public/approval.js');

  const approvalCard = { mode: 'approval', key: 'SECRET-AES-KEY', npub: 'ab'.repeat(32), id: 'card123', relays: [] };
  const linkCard     = { key: 'SECRET-AES-KEY', npub: 'ab'.repeat(32), id: 'card123', relays: [] };
  const naddr = 'naddr1qqexample';

  const outApproval = approval.shareOutputForCard(approvalCard, 'https://nostcard.test', '/card', naddr);
  check('approval share output is the invite link',
    outApproval.mode === 'approval' && outApproval.url.includes('invite=1'));
  check('approval share output never contains the AES key',
    !outApproval.url.includes('SECRET-AES-KEY') && !outApproval.url.includes('#'));

  const outLink = approval.shareOutputForCard(linkCard, 'https://nostcard.test', '/card', naddr);
  check('link-mode share output still carries the key',
    outLink.mode === 'link' && outLink.url.endsWith('#SECRET-AES-KEY'));
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

await testPassphraseValidation();
await testSecureStorage();
await testOwnerCardKeyImport();
await testSignatureVerification();
await testPublishResults();
await testApprovalCodes();
await testGrantTag();
await testGrantEncryption();
await testApprovalEventValidation();
await testApprovalBackupAndMerge();
await testApprovalShareOutput();

const failed = results.filter(r => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
process.exit(failed.length > 0 ? 1 : 0);
