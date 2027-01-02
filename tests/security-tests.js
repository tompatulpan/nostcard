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

/** Source of one top-level function, for running it against stubs in a VM. */
function functionSource(source, name) {
  const start = source.search(new RegExp(`(?:async )?function ${name}\\(`));
  if (start < 0) throw new Error(`Missing function: ${name}`);
  return source.slice(start, source.indexOf('\n}', start) + 2);
}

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
    !approval.validateRequestEvent(wire(finalizeEvent({ kind: 36352, created_at: nowSec, tags: [['d', 'card123'], ['p', annaPub], ['expiration', String(nowSec + 3600)]], content: 'x' }, annaNsec)), reqExpected));
  check('request with wrong d tag rejected',
    !approval.validateRequestEvent(wire(finalizeEvent({ kind: 36352, created_at: nowSec, tags: [['d', 'other'], ['p', cardPub], ['expiration', String(nowSec + 3600)]], content: 'x' }, annaNsec)), reqExpected));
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

async function testApprovalUiFlows() {
  const { readFile } = await import('node:fs/promises');
  const { createContext, runInContext } = await import('node:vm');
  const source = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  const elements = new Map();
  const element = id => {
    if (!elements.has(id)) elements.set(id, {
      textContent: '', className: '', disabled: false,
      classList: { add() {}, remove() {} },
      appendChild(child) { this.child = child; },
      remove() { elements.delete(id); },
      addEventListener(_event, handler) { this.handler = handler; },
    });
    return elements.get(id);
  };
  const cards = [{ id: 'a', key: 'old', npub: 'owner', nsec: '00', relays: ['relay'] },
    { id: 'b', key: 'other', npub: 'other-owner', nsec: '11', relays: ['relay'] }];
  const newFragment = 'n'.repeat(43);
  const offeredPub = 'ab'.repeat(32);
  const data = new Map([['fields:a', { fn: 'Alice' }], ['trust:x', 1], ['lang', 'sv']]);
  let confirm = true, stateOk = false, cardOk = true, relayDown = true, existingGrant = null;
  let keys = 0, connections = [], cleanups = 0, renders = [], savedLinks = [], syncPushes = 0;
  let ownerPayload, remoteOwnerState = null, grantPayload, answer, publishOrder = [];
  const context = createContext({
    activeCardId: 'a', accessModalCardId: null, pairStartState: null, CARD_KIND: 1,
    document: { getElementById: element, createElement: () => ({}) },
    URL, Date, Math, JSON, Array,
    t: key => key, reportError() {},
    localStorage: {
      getItem: k => (data.has(k) ? JSON.stringify(data.get(k)) : null),
      setItem: (k, v) => data.set(k, JSON.parse(v)),
      removeItem: k => data.delete(k),
      key: i => [...data.keys()][i],
      get length() { return data.size; },
    },
    STORAGE_KEYS: { fields: id => `fields:${id}`, trust: id => `trust:${id}`, relayStatus: id => `status:${id}`, requests: 'requests' },
    readJson: (key, fallback) => (data.has(key) ? data.get(key) : fallback),
    writeJson: (key, value) => data.set(key, value),
    getCard: id => cards.find(card => card.id === id),
    mutateCard: (id, mutate) => { const card = cards.find(c => c.id === id); if (card) mutate(card); return card; },
    generateKey: async () => { context.activeCardId = 'b'; return 'new-key'; },
    keyToFragment: async () => newFragment,
    generateKeypair: () => { keys++; return { nsec: `nsec${keys}`, npub: `pub-of-nsec${keys}` }; },
    derivePublicKey: nsec => `pub-of-${nsec}`,
    openConfirmModal: async () => confirm,
    showModeButtons() {}, renderApprovedList() {},
    pullLatestFields: async () => true,
    pushSyncSnapshot: async () => { syncPushes++; },
    fetchOwnerState: async () => remoteOwnerState,
    fetchCard: async () => ({ created_at: 10 }),
    fetchGrant: async () => existingGrant,
    nextRotationTimestamp: async previous => previous + 1,
    hexToBytes: value => value,
    bytesToHex: value => value,
    importCardKey: async key => key,
    fragmentToKey: async key => key,
    encryptVCard: async (_text, key) => key,
    buildVCard: fields => fields.fn,
    canonicalUrl: () => 'invite-url',
    approval: {
      PAYLOAD_VERSION: 1,
      buildInviteUrl: (origin, path, naddr) => `${origin}${path}?naddr=${naddr}&invite=1`,
      conversationKeyFor: () => 'conversation',
      grantTag: async () => 'grant-tag',
      encryptPayload: (_key, payload) => payload,
      decryptPayload: (_key, payload) => payload,
      approvalFieldsFromBackup: payload => payload,
      mergeApprovalState: (local, remote) => ({ ...local, ...remote }),
    },
    publishOwnerState: async (_relays, _nsec, id, payload) => {
      publishOrder.push('state'); ownerPayload = payload;
      if (id !== 'a' || !cards[0].rotationPending || cards[0].key !== newFragment) {
        throw new Error('key was not durably stored before publication');
      }
      if (stateOk) remoteOwnerState = { content: payload, created_at: 11 };
      return [{ ok: stateOk }];
    },
    publishCard: async (_relays, _nsec, id) => {
      publishOrder.push('card');
      if (id !== 'a') throw new Error('wrong card');
      return [{ ok: cardOk }];
    },
    getTrust: () => false, setTrust() {},
    autoSaveLink: url => { savedLinks.push(url); },
    cvLastLoad: null, cvReturnRoute: null, CARD_PATH: '/card', location: { origin: 'https://nostcard.test' },
    isSafeLinkUrl: url => { try { return ['http:', 'https:'].includes(new URL(url).protocol); } catch { return false; } },
    renderCvCard: (_fields, _text, trusted) => renders.push(trusted),
    naddrDecode: () => ({ kind: 1, pubkey: 'peer', identifier: 'peer-id', relays: ['relay'] }),
    isValidRelayUrl: () => true,
    upsertConnection: peer => { connections.push(peer); },
    stopPairStartPolling: () => { context.pairStartState = null; },
    cleanupPairing: async () => { cleanups++; },
    DEFAULT_RELAYS: ['relay'], go() {},
    ensureCardPublished: async () => true,
    naddrEncode: () => 'my-naddr',
    publishPairingPayload: async (_r, _n, _k, _slot, payload) => { answer = payload; return [{ ok: true }]; },
    recoverApprovalState: async () => {
      if (relayDown) throw new Error('relay unreachable');
      if (!remoteOwnerState) throw Object.assign(new Error('none'), { code: 'no-owner-state' });
      return { mode: 'approval', key: newFragment, keyVersion: 1, approved: [], revoked: [] };
    },
    publishGrant: async (_r, _n, _t, payload) => { publishOrder.push('grant'); grantPayload = payload; return [{ ok: true }]; },
  });
  for (const name of ['setRotationStatus', 'runApprovalRotation', 'publishPendingApprovalRotation',
    'storeRequesterKey', 'confirmPersonalDevice', 'ensurePairingRequester', 'showCvTrustGate',
    'parsePastedShareLink', 'buildContactShareUrl', 'savedLinkFromBackup', 'addContactFromPaste',
    'completePairStart', 'confirmPairJoin', 'showPairJoinError', 'createPairingGrant',
    'publishApprovalGrant', 'isValidPeerPayload', 'connectionFromBackup']) {
    runInContext(functionSource(source, name), context);
  }
  const importedInvite = context.savedLinkFromBackup({
    url: 'https://evil.example/card?naddr=naddr1qqpz&invite=1',
    label: 'Mom',
  });
  check('imported invite links are rebuilt on this app origin',
    importedInvite?.url === 'https://nostcard.test/card?naddr=naddr1qqpz&invite=1');
  check('incomplete imported links are rejected',
    context.savedLinkFromBackup({ url: 'https://evil.example/card?naddr=naddr1qqpz' }) === null);
  const start = source.indexOf("document.getElementById('btn-switch-mode').addEventListener");
  const end = source.indexOf("document.getElementById('btn-rotate-key').addEventListener", start);
  runInContext(source.slice(start, end), context);

  await element('btn-switch-mode').handler();
  check('switch with an unreadable relay leaves the card in link mode',
    cards[0].mode === undefined && cards[0].key === 'old' && publishOrder.length === 0);

  relayDown = false; context.activeCardId = 'a';
  await element('btn-switch-mode').handler();
  check('switch binds the original card despite navigation during key generation',
    cards[0].mode === 'approval' && cards[1].key === 'other' && cards[1].mode === undefined);
  check('failed initial owner state leaves a durable retry key and does not publish the card',
    cards[0].key === newFragment && !!cards[0].rotationPending && publishOrder.join() === 'state');
  stateOk = true; cardOk = false;
  check('failed switch card publication remains pending', !(await context.runApprovalRotation('a')) && !!cards[0].rotationPending);
  cardOk = true;
  check('switch retry reuses the key after owner state succeeded but the card failed',
    await context.runApprovalRotation('a') && !cards[0].rotationPending && cards[0].key === newFragment);
  check('switch owner state includes the recovery card ID', ownerPayload.cardId === 'a');

  // A switch that succeeds first time must reach other devices.
  remoteOwnerState = null; syncPushes = 0;
  Object.assign(cards[0], { mode: undefined, key: 'old' });
  context.activeCardId = 'a';
  await element('btn-switch-mode').handler();
  check('first-time switch pushes the sync snapshot after publishing', !cards[0].rotationPending && syncPushes === 2);

  // Owner state already on the relays: another device switched this card.
  Object.assign(cards[0], { mode: undefined, key: 'old', keyVersion: undefined });
  context.activeCardId = 'a';
  await element('btn-switch-mode').handler();
  check('switching an already switched card rotates from the existing owner state',
    cards[0].mode === 'approval' && cards[0].keyVersion === 2 && !cards[0].rotationPending);

  const decoded = { pubkey: 'peer', identifier: 'peer-id', relays: ['relay'] };
  confirm = false;
  check('public-device pairing cancellation stores no requester key',
    await context.ensurePairingRequester(decoded, 'naddr', 'Alice') === null && !data.has('requests'));
  await context.confirmPairJoin({}, { mode: 'approval', naddr: 'peer' }, cards[1]);
  check('join cancellation publishes no response and saves no connection',
    answer === undefined && connections.length === 0);
  confirm = true;
  const first = await context.ensurePairingRequester(decoded, 'naddr', 'Alice');
  existingGrant = { content: 'sealed' };
  const reused = await context.ensurePairingRequester(decoded, 'naddr', 'Alice');
  existingGrant = { content: '' };
  const replaced = await context.ensurePairingRequester(decoded, 'naddr', 'Alice');
  check('pairing reuses a key with access and replaces a revoked one',
    reused.npub === first.npub && replaced.npub !== first.npub);

  const inviteLink = 'https://nostcard.test/card?naddr=naddr1qqpz&invite=1';
  context.showCvTrustGate('peer:peer-id', { fn: 'Alice' }, 'vcard', inviteLink, 1);
  element('cv-btn-public').onclick();
  check('invite viewer public choice uses auto-clearing public render and saves no link',
    renders.at(-1) === false && savedLinks.length === 0);
  element('cv-btn-trusted').onclick();
  check('trusted invite viewer saves the approved contact', savedLinks.join() === inviteLink);
  savedLinks = [];
  context.cvLastLoad = { mode: 'connection' };
  element('cv-btn-trusted').onclick();
  check('a paired contact is not saved a second time', savedLinks.length === 0);

  // An invite link has no key: pasting it must open it, not ask for one.
  let opened;
  context.showCardViewScreen = url => { opened = url; };
  element('paste-contact-input').value = inviteLink;
  await context.addContactFromPaste();
  check('pasted invite link opens without asking for a key',
    opened === 'https://nostcard.test/card?naddr=naddr1qqpz&invite=1');

  // Pairing must record recovery state before issuing a grant.
  context.publishOwnerState = async (_r, _n, _id, payload) => {
    publishOrder.push('state'); ownerPayload = payload; return [{ ok: stateOk }];
  };
  const linkOffer = { naddr: 'peer', key: 'k'.repeat(43), requesterNpub: offeredPub };
  publishOrder = []; stateOk = false; answer = undefined;
  await context.confirmPairJoin({}, linkOffer, cards[0]);
  check('rejected owner state stops the join before any grant or answer',
    publishOrder.join() === 'state' && answer === undefined && connections.length === 0);
  publishOrder = []; stateOk = true;
  await context.confirmPairJoin({}, linkOffer, cards[0]);
  check('approval joiner grants the offered key before answering, without sending the card key',
    publishOrder.join() === 'state,grant' && ownerPayload.cardId === 'a' && grantPayload.cardId === 'a'
      && ownerPayload.approved.some(entry => entry.pub === offeredPub)
      && answer.grantedNpub === offeredPub && !('key' in answer));

  data.delete('requests'); connections = [];
  const pairing = { pairNsec: 'pair-key', card: cards[1], requester: { nsec: 'offer-nsec', npub: offeredPub } };
  context.pairStartState = pairing;
  await context.completePairStart(pairing, { mode: 'approval', naddr: 'peer' });
  check('starter stays incomplete when the approval joiner granted nothing',
    connections.length === 0 && !data.has('requests') && !!element('pair-start-status').child);
  await context.completePairStart(pairing, { mode: 'approval', naddr: 'peer', grantedNpub: offeredPub });
  check('starter stores the granted offer key and completes without an access request',
    data.get('requests')['peer:peer-id'].nsec === 'offer-nsec' && connections.length === 1 && cleanups === 1);

  const imported = context.connectionFromBackup({ id: 'c1', peerNaddr: 'peer', peerKey: null, peerMode: 'approval' });
  check('restore keeps approval connections and still requires a key for link connections',
    imported?.peerMode === 'approval' && imported.peerKey === null
      && context.connectionFromBackup({ id: 'c2', peerNaddr: 'peer', peerKey: null }) === null);

  confirm = true;
  let wipes = 0;
  context.clearAccountData = () => { wipes++; };
  context.location.reload = () => {};
  const logout = source.indexOf("document.getElementById('btn-clear-all').addEventListener");
  runInContext(source.slice(logout, source.indexOf('\n});', logout) + 4), context);
  await element('btn-clear-all').handler();
  check('logout wipes all account data', wipes === 1);
}

async function testVCardExport() {
  const { buildVCard, parseVCard, toDisplayedVCard } = await import('../public/vcard.js');
  const shown = { fn: 'Alice', tel: [{ value: '+461', type: 'cell' }] };
  const hostile = buildVCard(shown)
    .replace('END:VCARD', 'item1.TEL:+999\r\nPHOTO;VALUE=uri:https://evil.test/x\r\nKEY;TYPE=PGP;ENCODING=b:QUJD\r\nEND:VCARD')
    + '\r\nBEGIN:VCARD\r\nVERSION:3.0\r\nitem1.FN:Your Bank\r\nitem1.TEL:+998\r\nEND:VCARD';
  check('recipient export holds only the displayed fields', toDisplayedVCard(hostile) === buildVCard(shown));

  const injected = buildVCard({ fn: 'A\rTEL:+999', tel: ['+461\r\nTEL:+999'], email: ['a@b.test\nTEL:+999'], url: ['https://a.test\rTEL:+999'] });
  check('field values cannot start a new vCard line', !/[\r\n]TEL:\+999/.test(injected));

  const tricky = {
    fn: 'A', lastName: 'X;Y', firstName: 'back\\new', org: ['R;D, Inc'], note: ['line 1\nline 2 \\n'],
    adr: [{ street: 'Main; 3', city: 'Lund\\', region: '', postcode: '1', country: 'SE', type: 'home' },
      { street: 'Side 1', city: '', region: '', postcode: '', country: '', type: 'other' }],
  };
  const back = parseVCard(toDisplayedVCard(buildVCard(tricky)));
  check('semicolons, backslashes and newlines survive the rebuild',
    Object.entries(tricky).every(([k, v]) => JSON.stringify(back[k]) === JSON.stringify(v)));
}

async function testBackupFieldOwnership() {
  const { readFile } = await import('node:fs/promises');
  const { createContext, runInContext } = await import('node:vm');
  const { mergeFieldCaches, STORAGE_KEYS, isSafeLinkUrl, sameSharedCardUrl } = await import('../public/utils.js');
  const { naddrEncode, naddrDecode, CARD_KIND } = await import('../public/nostr.js');
  const approval = await import('../public/approval.js');
  const source = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');

  const mine = { id: 'mycard01', label: 'Mine', nsec: '1'.repeat(64), npub: 'pub', key: 'k', relays: ['wss://r.test'] };
  let cards = [mine], links = [];
  const context = createContext({
    STORAGE_KEYS, mergeFieldCaches, approval, localStorage, URL,
    isSafeLinkUrl, sameSharedCardUrl, naddrDecode, CARD_KIND, CARD_PATH: '/card', location,
    getCards: () => cards, saveCards: next => { cards = next; },
    getDeletedCards: () => [], getSavedLinks: () => links, saveSavedLinks: next => { links = next; },
    getConnections: () => [], saveConnections() {},
    isValidRelayUrl: () => true, hexToBytes: v => v, derivePublicKey: () => 'pub2',
    fetchCard: async () => ({ content: '' }), DEFAULT_RELAYS: [], t: k => k, alert() {},
  });
  for (const name of ['importBackup', 'savedLinkFromBackup', 'parsePastedShareLink', 'buildContactShareUrl']) {
    runInContext(functionSource(source, name), context);
  }

  const cached = id => JSON.parse(store.get(STORAGE_KEYS.fields(id)) ?? 'null')?.fn;
  const newer = Date.now() + 1000;
  const restore = (cardList, fields) => context.importBackup({ version: 3, cards: cardList, fields }, { navigate: false });
  store.set(STORAGE_KEYS.fields(mine.id), JSON.stringify({ fn: 'Real', __relayTs: 1000 }));

  await restore([], { [mine.id]: { fn: 'Evil', __relayTs: newer } });
  check('backup without the card cannot replace its fields', cached(mine.id) === 'Real');
  await restore([{ ...mine, nsec: '2'.repeat(64) }], { [mine.id]: { fn: 'Evil', __relayTs: newer } });
  check('backup with the wrong nsec cannot replace its fields', cached(mine.id) === 'Real');
  await restore([mine, { ...mine, id: 'newcard1' }],
    { [mine.id]: { fn: 'Updated', __relayTs: newer }, newcard1: { fn: 'New', __relayTs: 1 } });
  check('backup holding the nsec restores fields for known and new cards',
    cached(mine.id) === 'Updated' && cached('newcard1') === 'New');

  const naddr = naddrEncode('a'.repeat(64), 'card0001', ['wss://r.test']);
  await context.importBackup(
    { version: 3, cards: [], savedLinks: [{ url: `https://evil.example/card?naddr=${naddr}#KEY` }] },
    { navigate: false });
  check('backup import stores saved links on this origin only',
    links.length === 1 && links[0].url === `https://nostcard.test/card?naddr=${naddr}#KEY`);
}

async function testEditorRefresh() {
  const { readFile } = await import('node:fs/promises');
  const { createContext, runInContext } = await import('node:vm');
  const { buildVCard, parseVCard } = await import('../public/vcard.js');
  const source = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');

  let cache, form, rendered, duringFetch, keyWorks;
  const context = createContext({
    activeCardId: 'a', editorBaseline: 'clean', editorSnapshot: () => form,
    getCard: () => ({}), importCardKey: async k => k,
    fetchCard: async () => { duringFetch(); return { content: buildVCard({ fn: 'Remote' }), created_at: 2 }; },
    decryptVCard: async v => { if (!keyWorks) throw new Error('wrong key'); return v; },
    parseVCard, buildVCard,
    STORAGE_KEYS: { fields: id => id }, readJson: () => cache,
    localStorage: { setItem: (_k, v) => { cache = JSON.parse(v); } },
    restoreFields: () => { rendered++; },
  });
  runInContext(functionSource(source, 'cardContent'), context);
  runInContext(functionSource(source, 'pullLatestFields'), context);

  const pull = async ({ fn = 'Local', edited = false, during = () => {}, readable = true } = {}) => {
    cache = { fn, __relayTs: 1000 };
    context.editorBaseline = 'clean';
    form = edited ? 'edited' : 'clean';
    rendered = 0;
    duringFetch = during;
    keyWorks = readable;
    return context.pullLatestFields({ id: 'a', key: 'k', relays: [] });
  };

  await pull();
  check('a newer version is cached and shown', cache.fn === 'Remote' && rendered === 1);
  await pull({ during: () => { cache = { fn: 'Saved', __relayTs: 3000 }; } });
  check('a save made during the fetch is kept', cache.fn === 'Saved' && rendered === 0);
  await pull({ edited: true });
  check('a newer version is cached without re-rendering over edits', cache.fn === 'Remote' && rendered === 0);
  await pull({ fn: 'Remote' });
  check('a republish of unchanged content does not re-render', rendered === 0);
  check('a newer version no key can read is reported and not cached',
    await pull({ readable: false }) === false && cache.fn === 'Local');
}

async function testViewerClearing() {
  const { readFile } = await import('node:fs/promises');
  const { createContext, runInContext } = await import('node:vm');
  const { extractNaddrFromUrl, STORAGE_KEYS } = await import('../public/utils.js');
  const approval = await import('../public/approval.js');
  const app = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  const card = await readFile(new URL('../public/card.js', import.meta.url), 'utf8');

  // Just enough DOM: elements remember listeners and can be swapped for a clone
  const elements = new Map(), visibility = new Set(), timers = new Map();
  let nextTimer = 0, opened, savedLinks = [];
  const make = id => {
    const el = {
      id, textContent: '', innerHTML: '', className: '', style: {}, children: [], handlers: [],
      classList: { add() {}, remove() {}, toggle() {} },
      appendChild(child) { el.children.push(child); },
      insertAdjacentElement() {},
      addEventListener(_event, handler) { el.handlers.push(handler); },
      click() { el.handlers.forEach(handler => handler()); },
      querySelector: () => null, querySelectorAll: () => [],
      cloneNode: () => make(id),
      replaceWith(next) {
        elements.delete('cv-btn-download'); // a real swap discards the card's children
        elements.set(id, next);
      },
    };
    return el;
  };
  const get = id => {
    if (!elements.has(id)) elements.set(id, make(id));
    return elements.get(id);
  };
  const addTimer = fn => { timers.set(++nextTimer, fn); return nextTimer; };
  const dropTimer = id => timers.delete(id);
  const document = {
    title: '', visibilityState: 'visible', getElementById: get, querySelector: get,
    createElement: () => make(),
    addEventListener: (_event, handler) => visibility.add(handler),
    removeEventListener: (_event, handler) => visibility.delete(handler),
  };
  const globals = {
    document, URL, approval, extractNaddrFromUrl, STORAGE_KEYS, CARD_PATH: '/card', location,
    window: { addEventListener() {} },
    setTimeout: addTimer, setInterval: addTimer, clearTimeout: dropTimer, clearInterval: dropTimer,
    t: (key, vars) => (vars?.fn ? `${key}:${vars.fn}` : key),
    htmlEscape: s => s, formatDate: () => '', makeInitials: () => '', appendContactRows() {}, contactFieldRow() {},
    downloadVcf() {}, applyTranslations() {}, restorePublicTraces() {}, history: { replaceState() {} },
  };
  const context = createContext({
    ...globals,
    cvCardTemplate: make('cv-screen-card'), cvStopView: null, cvViewSeq: 0, cvLastLoad: null,
    activeCardId: null, cvReturnRoute: null,
    getConnections: () => [], getSavedLinks: () => savedLinks, sameCardAddress: () => false,
    renderConnectionRow() {}, showCardViewScreen: url => { opened = url; },
  });
  const screens = app.indexOf('const ALL_SCREENS');
  runInContext(app.slice(screens, app.indexOf(';', screens) + 1), context);
  for (const name of ['showScreen', 'resetCvView', 'renderCvCard', 'renderSavedLinks',
    'ownOriginLink', 'parsePastedShareLink', 'buildContactShareUrl', 'buildApprovalBadge']) {
    runInContext(functionSource(app, name), context);
  }
  const page = createContext({ ...globals, approvalSession: false, cardFullUrl: null });
  runInContext(functionSource(card, 'renderCard'), page);

  const fields = { fn: 'Alice' };
  page.renderCard(fields, 'vcard', false, false);
  check('public card page keeps the name out of the title', document.title === 'page.title.card');
  elements.clear(); timers.clear(); visibility.clear();

  context.cvLastLoad = { url: 'https://nostcard.test/card?naddr=x#KEY', mode: 'saved-card' };
  context.renderCvCard(fields, 'vcard', false, false);
  const shown = get('cv-screen-card');
  check('public in-app view keeps the name out of the title', document.title === 'page.title.card');
  context.showScreen('screen-cards');
  check('leaving a public view drops its card, link, timers and listeners',
    get('cv-screen-card') !== shown && context.cvLastLoad === null && timers.size === 0 && visibility.size === 0);

  context.renderCvCard(fields, 'vcard', true, false);
  get('cv-btn-download').click();
  context.showScreen('screen-cards');
  check('a pending clear-after-download cannot hit the next view', timers.size === 0);

  context.renderCvCard(fields, 'vcard', true, false);
  get('cv-btn-download').click();
  get('cv-btn-download').click();
  check('repeated downloads schedule a single clear', timers.size === 1);
  [...timers.values()][0]();
  check('the clear shows the locked message', get('cv-screen-card').innerHTML.includes('cv.kill.download'));

  const naddr = 'naddr1qqpz';
  savedLinks = [{ url: `https://evil.example/card?naddr=${naddr}#KEY` }];
  context.renderSavedLinks();
  const walk = el => [el, ...el.children.flatMap(walk)];
  walk(get('saved-links-list')).find(el => el.textContent === 'btn.open').click();
  check('a previously stored foreign link opens on this origin',
    opened === `https://nostcard.test/card?naddr=${naddr}#KEY`);

  savedLinks = [{ url: `https://nostcard.test/card?naddr=${naddr}&invite=1`, label: 'Anna' }];
  context.renderSavedLinks();
  check('an approval invite contact shows the approval badge',
    walk(get('saved-links-list')).some(el => el.textContent === 'contacts.badge.approval'));
  savedLinks = [{ url: `https://nostcard.test/card?naddr=${naddr}#KEY`, label: 'Bob' }];
  context.renderSavedLinks();
  // The stub container keeps children across renders (innerHTML='' is a no-op
  // there), so check only the row from this render pass.
  check('a secret-link contact shows no approval badge',
    !walk(get('saved-links-list').children.at(-1)).some(el => el.textContent === 'contacts.badge.approval'));
}

async function testConnectionRefreshKeepsBadges() {
  const { readFile } = await import('node:fs/promises');
  const { createContext, runInContext } = await import('node:vm');
  const app = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');

  // As in the real DOM, assigning textContent removes an element's children
  const all = el => el.children.flatMap(child => [child, ...all(child)]);
  const make = () => {
    let text = '';
    const el = {
      className: '', dataset: {}, children: [],
      get textContent() { return text; },
      set textContent(value) { text = value; el.children = []; },
      appendChild(child) { el.children.push(child); },
      addEventListener() {},
      querySelector: selector => all(el).find(child => child.className.split(' ').includes(selector.slice(1))) || null,
    };
    return el;
  };
  const list = make();
  const conn = { id: 'c1', peerNaddr: 'peer', peerKey: 'k', peerMode: 'approval', peerLabel: 'Alex' };
  const context = createContext({
    document: { createElement: make, querySelector: () => list.children[0] },
    t: key => key, getConnectionFields: () => null, saveConnectionFields() {}, formatDate: () => '',
    naddrDecode: () => ({ relays: ['relay'], pubkey: 'p', identifier: 'i' }), isValidRelayUrl: () => true,
    fetchCard: async () => ({ content: '' }), readJson: () => ({ 'p:i': { nsec: '00' } }),
    STORAGE_KEYS: {}, hexToBytes: v => v, fetchGrant: async () => ({ content: 'grant' }),
    approval: { conversationKeyFor: () => 'ck', grantTag: async () => 'tag', decryptPayload: () => ({ key: 'k' }) },
    fragmentToKey: async key => key, decryptVCard: async () => '', parseVCard: () => ({ fn: 'Alexandra' }),
    saveConnections() {}, reportError() {},
  });
  for (const name of ['buildApprovalBadge', 'renderConnectionRow', 'refreshConnections']) {
    runInContext(functionSource(app, name), context);
  }
  context.renderConnectionRow(list, conn);
  await context.refreshConnections([conn]);

  const texts = all(list).map(el => el.textContent);
  check('a connection refresh updates the name and keeps both badges',
    ['Alexandra', 'contacts.badge.paired', 'contacts.badge.approval'].every(text => texts.includes(text)));
}

async function testManifestKeepsKeysLocal() {
  const { readFile } = await import('node:fs/promises');
  const manifest = JSON.parse(await readFile(new URL('../public/manifest.json', import.meta.url), 'utf8'));
  check('manifest has no share target (it would send the #key to the host)', !('share_target' in manifest));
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
await testApprovalUiFlows();
await testVCardExport();
await testBackupFieldOwnership();
await testEditorRefresh();
await testViewerClearing();
await testConnectionRefreshKeepsBadges();
await testManifestKeepsKeysLocal();

const failed = results.filter(r => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
process.exit(failed.length > 0 ? 1 : 0);
