/**
 * smoke-approval.mjs — end-to-end offline test of approval sharing (build steps 1–3)
 *
 * Spawns tools/test-relay.mjs and drives the real nostr.js + approval.js
 * layers through the full flow from docs/approval-sharing.md:
 *
 *   owner creates card → recipients request access → owner verifies the
 *   six-word code and approves → recipients read the card → owner revokes
 *   one recipient and rotates the key → a second device recovers the owner
 *   key and access list using an invite and recovery passphrase.
 *
 * Verifies approval and rotation: the card is unreadable before approval,
 * approved recipients can read it, a revoked recipient cannot read the next
 * version, and recovery restores current owner state.
 *
 * No test framework: `node tools/smoke-approval.mjs`
 *
 * Not covered here: the browser UI (card.html/app.js screens need a real
 * browser).
 */

import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const TOOLS_DIR = dirname(fileURLToPath(import.meta.url));
const RELAY_PORT = 48779;
const RELAY_URL = `ws://127.0.0.1:${RELAY_PORT}`;

// --- start the local test relay ---------------------------------------------

const relay = spawn(process.execPath, [join(TOOLS_DIR, 'test-relay.mjs'), String(RELAY_PORT)], {
  stdio: ['ignore', 'pipe', 'inherit'],
});
await new Promise((resolve, reject) => {
  relay.stdout.on('data', chunk => { if (String(chunk).includes('listening')) resolve(); });
  relay.on('error', reject);
  relay.on('exit', code => reject(new Error(`test relay exited early (code ${code})`)));
  setTimeout(() => reject(new Error('test relay did not start in 10s')), 10_000);
});

let failures = 0;
const check = (name, ok) => {
  console.log(`${ok ? '✅' : '❌'} ${name}`);
  if (!ok) failures++;
};

try {
  const assert = (await import('node:assert')).default;

  const {
    generateKeypair, publishCard, fetchCard, publishRequest, fetchRequests,
    publishGrant, fetchGrant, publishOwnerState, fetchOwnerState,
  } = await import('../public/nostr.js');
  const { generateKey, encryptVCard, decryptVCard, keyToFragment, fragmentToKey } = await import('../public/crypto.js');
  const { finalizeEvent } = await import('../public/vendor/nostr-tools.js');
  const approval = await import('../public/approval.js');
  const recovery = await import('../public/recovery.js');

  const relays = [RELAY_URL];
  const noFallback = { fallbackRelays: [] };
  const cardId = 'testcard1';

  // --- owner creates the card -------------------------------------------------

  const { nsec: cardNsec, npub: cardPub } = generateKeypair();
  const aesKey = await generateKey();
  const keyFrag = await keyToFragment(aesKey);
  const vcardText = 'BEGIN:VCARD\nVERSION:4.0\nFN:Alice Smith\nTEL:+123456\nEND:VCARD';
  const blob = await encryptVCard(vcardText, aesKey);
  const cardPubResults = await publishCard(relays, cardNsec, cardId, blob);
  check('card published', cardPubResults.some(r => r.ok));

  // --- recipient (Anna) sends an access request -------------------------------

  const { nsec: annaNsec, npub: annaPub } = generateKeypair();
  const ckAnna = approval.conversationKeyFor(annaNsec, cardPub);
  const reqContent = approval.encryptPayload(ckAnna, { v: 1, name: 'Anna' });
  const reqResults = await publishRequest(relays, annaNsec, cardId, cardPub, reqContent);
  check('request published', reqResults.some(r => r.ok));

  // --- before approval: no grant exists, the card is unreadable ---------------

  const tagAnna = await approval.grantTag(ckAnna, cardId);
  const grantBefore = await fetchGrant(relays, cardPub, tagAnna, noFallback);
  check('no grant before approval', grantBefore === null);
  check('a completed relay read proves owner state is absent',
    await fetchOwnerState(relays, cardPub, 'missing1') === null);

  // --- owner fetches the request, reads the name, checks the code --------------

  const requests = await fetchRequests(relays, cardPub, cardId, noFallback);
  check('owner sees exactly one request', requests.length === 1);
  check('request is from Anna', requests[0]?.pubkey === annaPub);

  const ckOwner = approval.conversationKeyFor(cardNsec, annaPub);
  const reqPayload = approval.decryptPayload(ckOwner, requests[0].content);
  check('owner decrypts the requester name', reqPayload?.name === 'Anna');

  const annaCode = await approval.verificationCode(annaPub);
  check('owner-side code check passes for Anna’s six words', await approval.codeMatches(annaCode, annaPub));
  check('owner-side code check fails for wrong words',
    !(await approval.codeMatches(['abandon', 'ability', 'able', 'about', 'above', 'absent'], annaPub)));

  // --- owner approves: grant + owner state --------------------------------------

  const tagOwner = await approval.grantTag(ckOwner, cardId);
  check('both sides compute the same grant tag', tagOwner === tagAnna);

  const { nsec: bertilNsec, npub: bertilPub } = generateKeypair();
  const ckBertil = approval.conversationKeyFor(bertilNsec, cardPub);
  const tagBertil = await approval.grantTag(ckBertil, cardId);
  const ownerCkBertil = approval.conversationKeyFor(cardNsec, bertilPub);
  const baseTimestamp = Math.floor(Date.now() / 1000) + 10;

  const selfCk = approval.conversationKeyFor(cardNsec, cardPub);
  const stateContent = approval.encryptPayload(selfCk, {
    v: 1, cardId, key: keyFrag, keyVersion: 1,
    approved: [
      { pub: annaPub, name: 'Anna', approvedAt: new Date().toISOString() },
      { pub: bertilPub, name: 'Bertil', approvedAt: new Date().toISOString() },
    ],
    revoked: [],
  });
  const reversedStateContent = approval.encryptPayload(selfCk, {
    v: 1, cardId, key: keyFrag, keyVersion: 1,
    approved: [
      { pub: bertilPub, name: 'Bertil', approvedAt: new Date().toISOString() },
      { pub: annaPub, name: 'Anna', approvedAt: new Date().toISOString() },
    ],
    revoked: [],
  });
  const stateResults = await publishOwnerState(relays, cardNsec, cardId, stateContent, baseTimestamp);
  check('owner state published', stateResults.some(r => r.ok));
  const tiedStateResults = await publishOwnerState(relays, cardNsec, cardId, reversedStateContent, baseTimestamp);
  check('same-second owner state replacement published', tiedStateResults.some(r => r.ok));
  const tiedCandidates = [stateContent, reversedStateContent].map(content => finalizeEvent({
    kind: 36354, created_at: baseTimestamp, tags: [['d', cardId]], content,
  }, cardNsec));
  const expectedTiedContent = tiedCandidates.sort((a, b) => a.id.localeCompare(b.id))[0].content;

  const grantContent = approval.encryptPayload(ckOwner, {
    v: 1, cardId, key: keyFrag, keyVersion: 1,
  });
  const grantResults = await publishGrant(relays, cardNsec, tagOwner, grantContent, baseTimestamp + 1);
  check('Anna grant published', grantResults.some(r => r.ok));
  const bertilGrantContent = approval.encryptPayload(ownerCkBertil, {
    v: 1, cardId, key: keyFrag, keyVersion: 1,
  });
  const bertilGrantResults = await publishGrant(relays, cardNsec, tagBertil, bertilGrantContent, baseTimestamp + 2);
  check('Bertil grant published', bertilGrantResults.some(r => r.ok));

  const state = await fetchOwnerState(relays, cardPub, cardId);
  const statePayload = state && approval.decryptPayload(selfCk, state.content);
  check('owner state same-timestamp tie resolves deterministically',
    state?.content === expectedTiedContent);
  check('owner state round-trips with the approved list',
    statePayload?.approved?.length === 2 && statePayload.approved.some(entry => entry.pub === annaPub));

  // --- after approval: Anna reads the card ---------------------------------------

  const grant = await fetchGrant(relays, cardPub, tagAnna, noFallback);
  check('grant exists after approval', grant !== null && grant.content !== '');

  const grantPayload = approval.decryptPayload(ckAnna, grant.content);
  check('grant decrypts for Anna with the right cardId and key',
    grantPayload?.cardId === cardId && grantPayload?.key === keyFrag);

  const cardEvent = await fetchCard(relays, cardPub, cardId, noFallback);
  const annaKey = await fragmentToKey(grantPayload.key);
  const decrypted = await decryptVCard(cardEvent.content, annaKey);
  check('Anna reads the card after approval', decrypted === vcardText);

  // --- a third party still cannot read anything ------------------------------------

  const { nsec: eveNsec, npub: evePub } = generateKeypair();
  const ckEve = approval.conversationKeyFor(eveNsec, cardPub);
  check('third party cannot decrypt the grant', approval.decryptPayload(ckEve, grant.content) === null);
  const eveTag = await approval.grantTag(ckEve, cardId);
  check('third party computes a different grant tag (finds no grant)',
    eveTag !== tagAnna && (await fetchGrant(relays, cardPub, eveTag, noFallback)) === null);

  // --- owner state is not readable by non-owners ------------------------------------

  check('third party cannot decrypt the owner state', approval.decryptPayload(ckEve, state.content) === null);

  // --- revoke Anna and rotate the card; publish strictly later replacements -----

  const newAesKey = await generateKey();
  const newKeyFrag = await keyToFragment(newAesKey);
  const newVCard = 'BEGIN:VCARD\nVERSION:4.0\nFN:Alice Smith Updated\nTEL:+123456\nEND:VCARD';
  const newBlob = await encryptVCard(newVCard, newAesKey);
  const revokedAt = new Date().toISOString();
  const rotatedStateContent = approval.encryptPayload(selfCk, {
    v: 1,
    cardId,
    key: newKeyFrag,
    keyVersion: 2,
    approved: [{ pub: bertilPub, name: 'Bertil', approvedAt: new Date().toISOString() }],
    revoked: [{ pub: annaPub, name: 'Anna', revokedAt }],
  });

  const rotatedStateResults = await publishOwnerState(
    relays, cardNsec, cardId, rotatedStateContent, baseTimestamp + 3
  );
  const rotatedBertilGrant = approval.encryptPayload(ownerCkBertil, {
    v: 1, cardId, key: newKeyFrag, keyVersion: 2,
  });
  const rotatedGrantResults = await publishGrant(
    relays, cardNsec, tagBertil, rotatedBertilGrant, baseTimestamp + 4
  );
  const rotatedCardResults = await publishCard(
    relays, cardNsec, cardId, newBlob, baseTimestamp + 5
  );
  const revokedMarkerResults = await publishGrant(
    relays, cardNsec, tagOwner, '', baseTimestamp + 6
  );

  check('rotation owner state published', rotatedStateResults.some(r => r.ok));
  check('approved recipient receives the rotated grant', rotatedGrantResults.some(r => r.ok));
  check('new card version published', rotatedCardResults.some(r => r.ok));
  check('revoked recipient marker published', revokedMarkerResults.some(r => r.ok));

  const annaAfterRevoke = await fetchGrant(relays, cardPub, tagAnna, noFallback);
  check('revoked recipient fetches the empty access-removed marker', annaAfterRevoke?.content === '');
  const bertilAfterRotate = await fetchGrant(relays, cardPub, tagBertil, noFallback);
  const bertilPayload = bertilAfterRotate && approval.decryptPayload(ckBertil, bertilAfterRotate.content);
  check('remaining recipient receives the version 2 key', bertilPayload?.key === newKeyFrag && bertilPayload.keyVersion === 2);

  const rotatedCard = await fetchCard(relays, cardPub, cardId, noFallback);
  const annaStillHasOldKey = await fragmentToKey(keyFrag);
  let annaCanReadFutureVersion = true;
  try { await decryptVCard(rotatedCard.content, annaStillHasOldKey); }
  catch { annaCanReadFutureVersion = false; }
  check('revoked recipient cannot read the next card version', !annaCanReadFutureVersion);
  const bertilNewKey = await fragmentToKey(bertilPayload.key);
  check('remaining approved recipient reads the next card version',
    await decryptVCard(rotatedCard.content, bertilNewKey) === newVCard);
  const rotatedOwnerState = await fetchOwnerState(relays, cardPub, cardId);
  check('rotation replacement timestamps are strictly increasing',
    rotatedOwnerState?.created_at < bertilAfterRotate?.created_at
      && bertilAfterRotate?.created_at < rotatedCard?.created_at
      && rotatedCard?.created_at < annaAfterRevoke?.created_at);

  // --- a second owner device restores approval state from an invite link ------

  const recoveryPassphrase = recovery.generateRecoveryPassphrase();
  const recoveryResults = await recovery.setRecoveryData(relays, cardNsec, cardId, recoveryPassphrase);
  check('owner recovery event published', recoveryResults.some(result => result.ok));
  const recoveredNsec = await recovery.recoverCardSecret(relays, cardPub, cardId, recoveryPassphrase);
  check('recovery passphrase restores the card signing key',
    Buffer.from(recoveredNsec).equals(Buffer.from(cardNsec)));
  const restoredApproval = await recovery.recoverApprovalState(relays, cardPub, cardId, recoveredNsec);
  check('keyless invite recovery restores current key and access lists',
    restoredApproval.mode === 'approval'
      && restoredApproval.key === newKeyFrag
      && restoredApproval.keyVersion === 2
      && restoredApproval.approved.length === 1
      && restoredApproval.approved[0].pub === bertilPub
      && restoredApproval.revoked.some(entry => entry.pub === annaPub));
  let missingOwnerStateCode = null;
  try { await recovery.recoverApprovalState(relays, cardPub, 'missing1', recoveredNsec); }
  catch (error) { missingOwnerStateCode = error.code; }
  check('keyless recovery rejects cards with no owner state', missingOwnerStateCode === 'no-owner-state');

  console.log(failures === 0 ? '\nsmoke-approval: all checks passed' : `\nsmoke-approval: ${failures} FAILED`);
  process.exitCode = failures === 0 ? 0 : 1;
} catch (err) {
  console.error('smoke-approval: unexpected error', err);
  process.exitCode = 1;
} finally {
  relay.kill();
}
