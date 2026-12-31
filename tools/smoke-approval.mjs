/**
 * smoke-approval.mjs — end-to-end offline test of approval sharing (build step 1)
 *
 * Spawns tools/test-relay.mjs and drives the real nostr.js + approval.js
 * layers through the full flow from docs/approval-sharing.md:
 *
 *   owner creates card → recipient requests access → owner fetches the
 *   request, verifies the six-word code, approves (grant + owner state) →
 *   recipient fetches the grant, decrypts the key and reads the card.
 *
 * Verifies the step-1 "done when": the card is unreadable before approval
 * and readable after — and unreadable for a third party even then.
 *
 * No test framework: `node tools/smoke-approval.mjs`
 *
 * Not covered here: the browser UI (card.html/app.js screens need a real
 * browser) and revocation/rotation (build step 2).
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
  const approval = await import('../public/approval.js');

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

  const grantContent = approval.encryptPayload(ckOwner, {
    v: 1, cardId, key: keyFrag, keyVersion: 1,
  });
  const grantResults = await publishGrant(relays, cardNsec, tagOwner, grantContent);
  check('grant published', grantResults.some(r => r.ok));

  const selfCk = approval.conversationKeyFor(cardNsec, cardPub);
  const stateContent = approval.encryptPayload(selfCk, {
    v: 1, key: keyFrag, keyVersion: 1,
    approved: [{ pub: annaPub, name: 'Anna', approvedAt: new Date().toISOString() }],
    revoked: [],
  });
  const stateResults = await publishOwnerState(relays, cardNsec, cardId, stateContent);
  check('owner state published', stateResults.some(r => r.ok));

  const state = await fetchOwnerState(relays, cardPub, cardId, noFallback);
  const statePayload = state && approval.decryptPayload(selfCk, state.content);
  check('owner state round-trips with the approved list',
    statePayload?.approved?.length === 1 && statePayload.approved[0].pub === annaPub);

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

  console.log(failures === 0 ? '\nsmoke-approval: all checks passed' : `\nsmoke-approval: ${failures} FAILED`);
  process.exitCode = failures === 0 ? 0 : 1;
} catch (err) {
  console.error('smoke-approval: unexpected error', err);
  process.exitCode = 1;
} finally {
  relay.kill();
}
