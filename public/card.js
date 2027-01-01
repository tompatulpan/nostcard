/**
 * card.js — Recipient page for NostCard
 *
 * Flow:
 *  1. Parse ?naddr= from query string; parse #AES-key from fragment
 *  2. naddrDecode(naddr) → { pubkey, identifier, relays }
 *  3. fragmentToKey(hash) → CryptoKey (non-extractable)
 *  4. fetchCard(relays, pubkey, identifier) → encrypted blob from Nostr relay
 *  5. decryptVCard(blob, key) → plain vCard text
 *  6. Trust gate → render card
 *
 * Security:
 *  - The AES key lives only in location.hash — never sent to any server
 *  - All user data rendered via textContent (never innerHTML with user data)
 *  - Anchor hrefs validated to safe schemes only
 *  - e2e:trusted:<pubkey>:<cardId> TTL: 30 days (stored as { ok: true, expires: <unix ms> })
 */

import { fragmentToKey, decryptVCard } from './crypto.js';
import { parseVCard, buildVCard, toDisplayedVCard } from './vcard.js';
import { naddrDecode, fetchCard, isValidRelayUrl, CARD_KIND, generateKeypair, derivePublicKey, publishRequest, fetchGrant } from './nostr.js';
import * as approval from './approval.js';
import { initI18n, t, setLang, getCurrentLang } from './i18n.js';
import {
  STORAGE_KEYS, htmlEscape, makeInitials, sameSharedCardUrl, readJson, writeJson,
  bytesToHex, hexToBytes,
  getTrust, setTrust, contactFieldRow, appendContactRows, downloadVcf,
} from './utils.js';

/** Full card URL including the #key — captured before any address-bar scrub. */
let cardFullUrl = null;

/**
 * True while rendering a card opened through the approval flow. The AES key
 * came from a grant, never from the URL — so the link auto-save and the
 * copy box (which exist to move a #key-bearing link into the app) are
 * skipped: there is no key in the address bar to save or copy.
 */
let approvalSession = false;

// The only storage keys a public visit can still write: the language and
// theme choices (setLang / theme.js persist them). Captured before anything
// runs so a public session can restore the browser to its pre-visit state
// on exit.
const publicTracesBeforeLoad = (() => {
  const keys = [STORAGE_KEYS.lang, STORAGE_KEYS.theme];
  const saved = {};
  for (const k of keys) {
    try { saved[k] = localStorage.getItem(k); } catch { saved[k] = null; }
  }
  return saved;
})();

/** Public sessions: undo the only writes this session may have made. */
function restorePublicTraces() {
  try {
    for (const [k, before] of Object.entries(publicTracesBeforeLoad)) {
      const now = localStorage.getItem(k);
      if (before === null) { if (now !== null) localStorage.removeItem(k); }
      else if (now !== before) localStorage.setItem(k, before);
    }
  } catch {}
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------

async function init() {
  await initI18n();

  // Wire up language switcher
  document.querySelectorAll('.lang-btn').forEach(btn => {
    btn.classList.toggle('lang-btn--active', btn.dataset.lang === getCurrentLang());
    btn.addEventListener('click', () => setLang(btn.dataset.lang));
  });
  window.addEventListener('i18n:changed', () => {
    document.querySelectorAll('.lang-btn').forEach(b => {
      b.classList.toggle('lang-btn--active', b.dataset.lang === getCurrentLang());
    });
  });

  const params   = new URLSearchParams(location.search);
  const naddr    = params.get('naddr');
  const fragment = location.hash.slice(1); // strip leading '#'

  // Approval mode: the invite link carries no key — it only lets someone ask
  // for access. Must branch before the two-part key-entry screen, which a
  // key-less link would otherwise open.
  if (naddr && params.get('invite') === '1') {
    return inviteFlow(naddr);
  }

  // Two-part sharing: the recipient opened part 1 (base link, no #key) —
  // ask them to paste part 2 instead of dead-ending with a generic error.
  if (naddr && !fragment) {
    return showKeyEntry(naddr);
  }

  if (!naddr || !fragment) {
    return showError(
      t('error.invalidLink.title'),
      t('error.invalidLink.missingParams')
    );
  }

  await openCard(naddr, fragment);
}

/**
 * Decode the card address, fetch and decrypt the card, show the trust gate.
 * Called either directly from init() or after the recipient pastes part 2
 * on the key-entry screen.
 */
async function openCard(naddr, fragment) {
  const params = new URLSearchParams(location.search);

  // Capture the full URL (incl. #key) before anything scrubs the address bar —
  // the trusted view offers it as a copy box so the link can be moved from a
  // browser into the installed app (Contacts → paste).
  cardFullUrl = location.href;

  // Decode naddr → relay hints, pubkey, card ID
  let decoded;
  try {
    decoded = naddrDecode(naddr);
  } catch (err) {
    return showError(t('error.invalidLink.title'), t('error.invalidLink.malformedNaddr'));
  }

  // A crafted naddr could point at the wrong event kind or carry unsafe relay
  // URLs — only card-kind addresses with wss:// (or ws:// in dev) hints are used.
  if (decoded.kind !== CARD_KIND) {
    return showError(t('error.invalidLink.title'), t('error.invalidLink.malformedNaddr'));
  }

  const { pubkey, identifier: cardId } = decoded;
  const relays = (decoded.relays || []).filter(isValidRelayUrl);

  if (relays.length === 0) {
    return showError(t('error.invalidLink.title'), t('error.invalidLink.noRelays'));
  }

  // Import AES key from fragment
  let key;
  try {
    key = await fragmentToKey(fragment);
  } catch {
    return showError(t('error.invalidKey.title'), t('error.invalidKey.detail'));
  }

  // Fetch encrypted blob from Nostr relays
  let event;
  try {
    event = await fetchCard(relays, pubkey, cardId);
  } catch (err) {
    return showError(t('error.network.title'), t('error.network.detail'), true);
  }

  if (!event) {
    return showError(t('error.notFound.title'), t('error.notFound.detail'), true);
  }

  // Decrypt
  let vcardText;
  try {
    vcardText = toDisplayedVCard(await decryptVCard(event.content, key));
  } catch {
    return showError(t('error.decrypt.title'), t('error.decrypt.detail'));
  }

  const fields = parseVCard(vcardText);

  // Relay-side timestamp (when the owner last published) — used as updatedAt
  // for saved links so the contacts list reflects the card's last real change.
  const relayTs = event.created_at ? new Date(event.created_at * 1000).toISOString() : null;

  // Trust is keyed by pubkey:cardId so a different owner reusing a card ID
  // cannot inherit a previously granted trust flag.
  const trustId = `${pubkey}:${cardId}`;

  // ?dl=1 — auto-download mode; only downloads without prompt on trusted devices
  if (params.get('dl') === '1') {
    const cleanParams = new URLSearchParams(location.search);
    cleanParams.delete('dl');
    const cleanUrl = `${location.origin}${location.pathname}?${cleanParams}${location.hash}`;
    if (getTrust(trustId)) {
      downloadVcf(vcardText, fields.fn, { stripSource: true });
      showDownloadConfirmation(fields.fn, trustId, cleanUrl, relayTs);
    } else {
      showDownloadGate(fields.fn, trustId, cleanUrl, vcardText, relayTs);
    }
    return;
  }

  // Always show the trust gate — owner preview is handled by the inline viewer
  // in app.js and never navigates to card.html, so no mode param is honoured here.
  showTrustGate(trustId, fields, vcardText, relayTs);
}

// ---------------------------------------------------------------------------
// Key entry — two-part sharing (recipient side)
// ---------------------------------------------------------------------------

/**
 * The base link (part 1) was opened without the #key. Prompt the recipient
 * to paste the key (part 2) they received in a separate message. The pasted
 * key is validated locally, then written into the fragment via
 * history.replaceState — it never travels to any server, and the assembled
 * link keeps working on refresh.
 */
function showKeyEntry(naddr) {
  document.getElementById('screen-loading').classList.add('hidden');

  const section = document.getElementById('screen-keyentry');
  const input   = document.getElementById('keyentry-input');
  const errEl   = document.getElementById('keyentry-error');
  const btn     = document.getElementById('btn-keyentry-open');

  section.classList.remove('hidden');
  input.focus();

  const submit = async () => {
    // Accept the key with or without a leading '#'
    const key = input.value.trim().replace(/^#/, '').trim();
    errEl.classList.add('hidden');

    if (!key) {
      errEl.textContent = t('keyentry.error.empty');
      errEl.classList.remove('hidden');
      return;
    }

    // Validate before touching the address bar — a wrong code stays in the
    // input; nothing is written anywhere until it decodes.
    try {
      await fragmentToKey(key);
    } catch {
      errEl.textContent = t('keyentry.error.invalid');
      errEl.classList.remove('hidden');
      return;
    }

    input.value = '';
    history.replaceState(null, '', `${location.pathname}${location.search}#${key}`);

    section.classList.add('hidden');
    document.getElementById('screen-loading').classList.remove('hidden');
    await openCard(naddr, key);
  };

  btn.addEventListener('click', submit);
  input.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });
}

// ---------------------------------------------------------------------------
// Approval mode — recipient flows (docs/approval-sharing.md)
//
// The invite link (?naddr=…&invite=1) carries no secret. Opening it either
// starts a request (fresh key pair stored under e2e:requests, one per card)
// or — when a request already exists on this device — fetches the grant and
// reads the card. The AES key arrives inside the NIP-44 encrypted grant,
// never in the address bar, saved links or the copy box.
// ---------------------------------------------------------------------------

/** Local request record for this card, or null. Keyed `<cardPubkey>:<cardId>`. */
function getLocalRequest(cardPubkey, cardId) {
  const all = readJson(STORAGE_KEYS.requests, {});
  const rec = all[`${cardPubkey}:${cardId}`];
  return rec && typeof rec.nsec === 'string' ? rec : null;
}

function saveLocalRequest(cardPubkey, cardId, record) {
  const all = readJson(STORAGE_KEYS.requests, {});
  all[`${cardPubkey}:${cardId}`] = record;
  writeJson(STORAGE_KEYS.requests, all);
}

function deleteLocalRequest(cardPubkey, cardId) {
  const all = readJson(STORAGE_KEYS.requests, {});
  delete all[`${cardPubkey}:${cardId}`];
  writeJson(STORAGE_KEYS.requests, all);
}

function showScreenOnly(id) {
  for (const s of document.querySelectorAll('.screen')) s.classList.add('hidden');
  document.getElementById(id).classList.remove('hidden');
}

/**
 * Entry point for ?invite=1 links. Decodes and validates the card address,
 * then either starts the request flow (no local key yet) or opens the card
 * with the existing request's grant.
 */
async function inviteFlow(naddr) {
  let decoded;
  try {
    decoded = naddrDecode(naddr);
  } catch {
    return showError(t('error.invalidLink.title'), t('error.invalidLink.malformedNaddr'));
  }
  if (decoded.kind !== CARD_KIND) {
    return showError(t('error.invalidLink.title'), t('error.invalidLink.malformedNaddr'));
  }
  const { pubkey: cardPubkey, identifier: cardId } = decoded;
  const relays = (decoded.relays || []).filter(isValidRelayUrl);
  if (relays.length === 0) {
    return showError(t('error.invalidLink.title'), t('error.invalidLink.noRelays'));
  }

  const ctx = { naddr, cardPubkey, cardId, relays };
  const saved = getLocalRequest(cardPubkey, cardId);
  if (!saved) return showInviteDeviceQuestion(ctx);
  return openWithGrant(ctx, saved);
}

/** Step 1 of the request flow — asked before anything is created. */
function showInviteDeviceQuestion(ctx) {
  showScreenOnly('screen-invite-device');
  document.getElementById('btn-invite-personal').onclick = () => showInviteNameForm(ctx);
  document.getElementById('btn-invite-public').onclick = () => {
    // Public computer: explain, and create nothing.
    showScreenOnly('screen-invite-public');
  };
}

/** Step 2 — name, then key pair, storage and the published request. */
function showInviteNameForm(ctx) {
  showScreenOnly('screen-invite-name');
  const input = document.getElementById('invite-name-input');
  const errEl = document.getElementById('invite-name-error');
  const btn   = document.getElementById('btn-invite-request');
  input.value = '';
  errEl.classList.add('hidden');
  input.focus();

  const submit = async () => {
    if (btn.disabled) return;
    const name = approval.sanitizeRequestName(input.value);
    if (!name) {
      errEl.textContent = t('invite.name.error.empty');
      errEl.classList.remove('hidden');
      return;
    }
    btn.disabled = true;
    try {
      // Fresh key pair per card — one recipient cannot be linked across cards.
      const { nsec, npub } = generateKeypair();
      saveLocalRequest(ctx.cardPubkey, ctx.cardId, {
        nsec: bytesToHex(nsec),
        name,
        naddr: ctx.naddr,
        createdAt: new Date().toISOString(),
      });

      const ck = approval.conversationKeyFor(nsec, ctx.cardPubkey);
      const content = approval.encryptPayload(ck, { v: approval.PAYLOAD_VERSION, name });
      let publishOk = false;
      try {
        const results = await publishRequest(ctx.relays, nsec, ctx.cardId, ctx.cardPubkey, content);
        publishOk = results.some(r => r.ok);
      } catch { /* shown on the waiting screen */ }

      showWaitingScreen(ctx, { nsec, npub, name, publishOk });
    } finally {
      btn.disabled = false;
    }
  };

  btn.onclick = submit;
  input.onkeydown = e => { if (e.key === 'Enter') submit(); };
}

/** Step 3 — waiting screen with both verification codes. */
async function showWaitingScreen(ctx, { nsec, npub, name, publishOk }) {
  showScreenOnly('screen-invite-waiting');
  const statusEl = document.getElementById('invite-waiting-status');
  statusEl.textContent = publishOk ? t('invite.waiting.published') : t('invite.waiting.publishFailed');
  statusEl.className = publishOk ? 'status-msg success' : 'status-msg error';

  // Anna's code ( hers to read out) and the card code (the owner's to read out).
  const [requesterCode, cardCode] = await Promise.all([
    approval.verificationCode(npub),
    approval.verificationCode(ctx.cardPubkey),
  ]);
  document.getElementById('invite-code-requester').textContent = requesterCode.join(' ');
  document.getElementById('invite-code-card').textContent = cardCode.join(' ');

  document.getElementById('btn-invite-check').onclick = () => {
    const saved = getLocalRequest(ctx.cardPubkey, ctx.cardId);
    if (saved) openWithGrant(ctx, saved);
    else showInviteDeviceQuestion(ctx);
  };
}

/**
 * Open flow — fetch the grant on every visit so key rotations are picked up.
 * No grant means still waiting; empty content means access was removed.
 */
async function openWithGrant(ctx, saved) {
  showScreenOnly('screen-loading');
  const nsec = hexToBytes(saved.nsec);
  const ck = approval.conversationKeyFor(nsec, ctx.cardPubkey);
  const tag = await approval.grantTag(ck, ctx.cardId);

  let grant = null;
  try {
    grant = await fetchGrant(ctx.relays, ctx.cardPubkey, tag);
  } catch { /* treated as "no grant yet" below */ }

  if (!grant) {
    // The first request may have failed to publish, or its seven-day expiry
    // may have elapsed. Re-publish with the same key and replace the prior
    // request instead of creating a new identity on each visit.
    let publishOk = false;
    try {
      const content = approval.encryptPayload(ck, {
        v: approval.PAYLOAD_VERSION,
        name: approval.sanitizeRequestName(saved.name),
      });
      const results = await publishRequest(ctx.relays, nsec, ctx.cardId, ctx.cardPubkey, content);
      publishOk = results.some(result => result.ok);
    } catch {
      // The waiting screen shows that the request still needs to be published.
    }
    return showWaitingScreen(ctx, {
      nsec,
      npub: derivePublicKey(nsec),
      name: saved.name,
      publishOk,
    });
  }

  if (grant.content === '') {
    // Access removed: drop the local key pair and offer a fresh request.
    deleteLocalRequest(ctx.cardPubkey, ctx.cardId);
    showScreenOnly('screen-invite-removed');
    document.getElementById('btn-invite-rerequest').onclick = () => showInviteDeviceQuestion(ctx);
    return;
  }

  const payload = approval.decryptPayload(ck, grant.content);
  if (!payload || payload.cardId !== ctx.cardId || typeof payload.key !== 'string') {
    return showError(t('invite.error.grant.title'), t('invite.error.grant.detail'), true);
  }

  let key;
  try {
    key = await fragmentToKey(payload.key);
  } catch {
    return showError(t('invite.error.grant.title'), t('invite.error.grant.detail'), true);
  }

  // Fetch and decrypt the card; on failure refetch both once (the owner may
  // be mid-rotation) before giving up.
  let card = await fetchAndDecrypt(ctx, key);
  if (card === null) {
    try {
      grant = await fetchGrant(ctx.relays, ctx.cardPubkey, tag);
      if (grant && grant.content !== '') {
        const retryPayload = approval.decryptPayload(ck, grant.content);
        if (retryPayload && retryPayload.cardId === ctx.cardId && typeof retryPayload.key === 'string') {
          key = await fragmentToKey(retryPayload.key);
          card = await fetchAndDecrypt(ctx, key);
        }
      }
    } catch { /* fall through to the error below */ }
  }
  if (card === null) {
    return showError(t('invite.error.rotating.title'), t('invite.error.rotating.detail'), true);
  }

  approvalSession = true;
  // A request key only exists on a device the user called personal, so the
  // in-app viewer need not ask again when opening the saved contact.
  setTrust(`${ctx.cardPubkey}:${ctx.cardId}`);
  renderCard(parseVCard(card.vcardText), card.vcardText, true, false, card.relayTs);
}

/** Fetch the card event and decrypt it; null on any failure. */
async function fetchAndDecrypt(ctx, key) {
  try {
    const event = await fetchCard(ctx.relays, ctx.cardPubkey, ctx.cardId);
    if (!event) return null;
    return {
      vcardText: toDisplayedVCard(await decryptVCard(event.content, key)),
      relayTs: event.created_at ? new Date(event.created_at * 1000).toISOString() : null,
    };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Trust gate
// ---------------------------------------------------------------------------

// Trust helpers (30-day sliding TTL) live in utils.js — shared with the
// inline viewer in app.js.

function showTrustGate(trustId, fields, vcardText, relayTs) {
  if (getTrust(trustId)) {
    // Returning trusted visitor — skip the gate
    renderCard(fields, vcardText, true, false, relayTs);
    return;
  }

  document.getElementById('screen-loading').classList.add('hidden');
  document.getElementById('screen-trust').classList.remove('hidden');

  document.getElementById('btn-trusted').addEventListener('click', () => {
    setTrust(trustId);
    document.getElementById('screen-trust').classList.add('hidden');
    renderCard(fields, vcardText, true, false, relayTs);
  });

  document.getElementById('btn-public').addEventListener('click', () => {
    document.getElementById('screen-trust').classList.add('hidden');
    renderCard(fields, vcardText, false, false, relayTs);
  });
}

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------

function renderCard(fields, vcardText, trusted, ownerPreview, relayTs) {
  // A public device must not get the contact's name into its title or history
  document.title = trusted
    ? t('page.title.card.loaded', { fn: fields.fn || t('cv.contact.fallback') })
    : t('page.title.card');

  // Avatar initials
  document.getElementById('contact-avatar').textContent = makeInitials(fields.fn || '');
  document.getElementById('contact-fn').textContent     = fields.fn || '';

  // Subtitle: title + org
  const firstTitle = Array.isArray(fields.title) ? fields.title[0] : fields.title;
  const firstOrg   = Array.isArray(fields.org)   ? fields.org[0]   : fields.org;
  const subtitle   = [firstTitle, firstOrg].filter(Boolean).join(' · ');
  const subtitleEl = document.getElementById('contact-title-org');
  if (subtitleEl) {
    subtitleEl.textContent   = subtitle;
    subtitleEl.style.display = subtitle ? '' : 'none';
  }

  // Fields
  const container = document.getElementById('contact-fields');
  appendContactRows(container, fields, contactFieldRow, { typeLabel: type => t('field.type.' + type) });

  // Download button — trusted and non-owner-preview only
  const downloadBtn = document.getElementById('btn-download');
  if (trusted) {
    downloadBtn.addEventListener('click', () => {
      downloadVcf(vcardText, fields.fn, { stripSource: true });
      if (!ownerPreview) setTimeout(() => triggerKill('download'), 3000);
    });
    const downloadHint = document.createElement('p');
    downloadHint.className = 'muted';
    downloadHint.style.cssText = 'font-size:0.8rem;margin:0.25rem 0 0;text-align:center';
    downloadHint.textContent = t('cv.download.hint');
    downloadBtn.insertAdjacentElement('afterend', downloadHint);
  } else {
    downloadBtn.style.display = 'none';
  }

  // Done button — public mode only
  const doneBtn = document.getElementById('btn-done');
  if (!trusted && !ownerPreview) {
    doneBtn.classList.remove('hidden');
    doneBtn.addEventListener('click', () => triggerKill('manual'));
    doneBtn.classList.add('btn-done-public');
    doneBtn.classList.remove('btn-secondary');
  }

  // Save link — trusted devices only; auto-save immediately; show as confirmed.
  const saveLinkBtn = document.getElementById('btn-save-link');
  if (trusted && !ownerPreview) {
    saveLinkBtn.classList.remove('hidden');
    const SAVED_KEY = STORAGE_KEYS.savedLinks;
    // Secret links include the #key fragment. Approval cards are saved as the
    // keyless invite link; this browser's request key is what opens them.
    const currentUrl = approvalSession
      ? approval.buildInviteUrl(location.origin, location.pathname, new URLSearchParams(location.search).get('naddr'))
      : location.href;
    let links = [];
    try { links = JSON.parse(localStorage.getItem(SAVED_KEY) || '[]'); } catch {}
    const idx = links.findIndex(l => sameSharedCardUrl(l.url, currentUrl));
    const ts = relayTs || new Date().toISOString();
    if (idx >= 0) {
      links[idx] = { ...links[idx], url: currentUrl, label: fields.fn || links[idx].label, updatedAt: ts };
    } else {
      links.push({ url: currentUrl, label: fields.fn || 'Contact', savedAt: new Date().toISOString(), updatedAt: ts });
    }
    try { localStorage.setItem(SAVED_KEY, JSON.stringify(links)); } catch {}
    saveLinkBtn.textContent = t('cv.btn.save.link.done');
    saveLinkBtn.disabled    = true;
    const saveLinkHint = document.createElement('p');
    saveLinkHint.className = 'muted';
    saveLinkHint.style.cssText = 'font-size:0.8rem;margin:0.25rem 0 0;text-align:center';
    saveLinkHint.textContent = t('cv.saved.hint');
    saveLinkBtn.insertAdjacentElement('afterend', saveLinkHint);
  }

  // Copyable full link — trusted devices only. The #key in the address bar is
  // awkward to select on mobile; this box hands the link to the installed app
  // (Contacts → paste) or lets it be re-shared. Public mode keeps it hidden,
  // consistent with "nothing is saved on this device". Approval sessions
  // never show it: the URL holds no key and there is nothing to hand over.
  if (trusted && !approvalSession) {
    const box = document.getElementById('copy-link-box');
    if (box) {
      box.classList.remove('hidden');
      const fullUrl = cardFullUrl || location.href;
      document.getElementById('card-full-url').value = fullUrl;
      document.getElementById('btn-copy-full-url').addEventListener('click', async () => {
        const btn = document.getElementById('btn-copy-full-url');
        try { await navigator.clipboard.writeText(fullUrl); } catch { /* fallback: select */ }
        btn.textContent = t('btn.copied');
        setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
      });
    }
  }

  // Public mode: banner + bookmark hint swapped for a "not saved here" warning
  if (!trusted) {
    document.getElementById('public-mode-banner').classList.remove('hidden');
    const hint = document.querySelector('.update-hint');
    if (hint) {
      // Hide the trusted-only bookmark instructions, keep the public warning
      hint.querySelectorAll('.update-hint-title, .update-hint-body:not(.public-warning)').forEach(el => {
        el.style.display = 'none';
      });
      const warning = hint.querySelector('.public-warning');
      if (warning) warning.classList.remove('hidden');
    }
    // Drop the whole query string and #key from the address bar and history
    // right away — the key reopens the card, and even the (public) card
    // address reveals that this visit happened. Nothing of the link remains.
    history.replaceState(null, '', location.pathname);
    // The tab can be closed without a kill (user just closes it) — undo any
    // language-switch write at that point too.
    window.addEventListener('pagehide', restorePublicTraces);
  }

  // Auto-kill: tab hidden — public mode only; disabled in owner-preview
  const onVisibility = () => {
    if (document.visibilityState === 'hidden') triggerKill('tab-hidden');
  };
  if (!trusted && !ownerPreview) {
    document.addEventListener('visibilitychange', onVisibility);
  }

  // Auto-kill timeout: 5 min for public, skip for trusted/owner-preview
  let autoKillTimer = null;
  let countdownInterval = null;
  if (!trusted && !ownerPreview) {
    const AUTO_KILL_MS = 5 * 60 * 1000;
    const killAt = Date.now() + AUTO_KILL_MS;

    const countdownEl = document.createElement('p');
    countdownEl.className = 'auto-clear-countdown muted';
    document.querySelector('.card-actions:not(.card-actions-header)').appendChild(countdownEl);

    countdownInterval = setInterval(() => {
      const remaining = Math.max(0, killAt - Date.now());
      const m = Math.floor(remaining / 60000);
      const s = Math.floor((remaining % 60000) / 1000);
      countdownEl.textContent = t('cv.countdown', { m, ss: String(s).padStart(2, '0') });
    }, 1000);

    autoKillTimer = setTimeout(() => triggerKill('timeout'), AUTO_KILL_MS);
  }

  // Idempotent kill function
  function triggerKill(reason) {
    document.removeEventListener('visibilitychange', onVisibility);
    if (autoKillTimer)    clearTimeout(autoKillTimer);
    if (countdownInterval) clearInterval(countdownInterval);

    vcardText = ''; // zero plaintext from closure
    cardFullUrl = null;
    document.title = t('page.title.card');
    const fullUrlInput = document.getElementById('card-full-url');
    if (fullUrlInput) fullUrlInput.value = '';

    history.replaceState(null, '', location.pathname);
    if (!trusted) restorePublicTraces();

    const section = document.getElementById('screen-card');
    if (!section) return;
    const messages = {
      manual:       t('cv.kill.manual'),
      download:     t('cv.kill.download'),
      'tab-hidden': t('cv.kill.tab'),
      timeout:      t('cv.kill.timeout'),
    };
    // Use textContent-safe construction — no user data in these messages
    section.innerHTML = `
      <div class="card-panel centered">
        <div style="font-size:3rem">🔒</div>
        <h2>${htmlEscape(messages[reason] || t('cv.kill.manual'))}</h2>
        <p class="muted">
          ${htmlEscape(t('cv.kill.detail'))}<br>
          Safe to close this tab.
        </p>
      </div>
    `;
  }

  // vCard QR code
  if (typeof window.qrcode !== 'undefined') {
    try {
      const qr = window.qrcode(0, 'L');
      qr.addData(vcardText);
      qr.make();
      const qrContainer = document.getElementById('vcard-qr-container');
      if (qrContainer) {
        qrContainer.innerHTML = qr.createSvgTag({ scalable: true, cellSize: 4, margin: 4 });
      }
    } catch {
      // silently skip if vCard is too large for QR
    }
  }

  // Show card
  document.getElementById('screen-loading').classList.add('hidden');
  document.getElementById('screen-card').classList.remove('hidden');
}

// ---------------------------------------------------------------------------
// Auto-download confirmation screen (?dl=1 mode)
// ---------------------------------------------------------------------------

// Shown when ?dl=1 is opened on a device not yet trusted — requires an
// explicit click before the .vcf is written to disk.
function showDownloadGate(fn, trustId, cleanUrl, vcardText, relayTs) {
  document.getElementById('screen-loading').classList.add('hidden');
  // Non-trusted device: drop the whole link from the address bar/history
  // immediately. cleanUrl was already captured, so saving after an explicit
  // "Yes" still works.
  history.replaceState(null, '', location.pathname);

  const panel = document.createElement('div');
  panel.className = 'card-panel centered';

  const icon = document.createElement('div');
  icon.style.fontSize = '3rem';
  icon.textContent = '⬇️';

  const heading = document.createElement('h2');
  heading.textContent = t('dl.confirm.heading');

  const p = document.createElement('p');
  p.className = 'muted';
  p.textContent = t('dl.confirm.body', { fn: fn || t('cv.contact.fallback') });

  const btn = document.createElement('button');
  btn.className = 'btn btn-primary btn-lg';
  btn.textContent = t('dl.confirm.btn');
  btn.addEventListener('click', () => {
    downloadVcf(vcardText, fn, { stripSource: true });
    showDownloadConfirmation(fn, trustId, cleanUrl, relayTs);
  });

  panel.appendChild(icon);
  panel.appendChild(heading);
  panel.appendChild(p);
  panel.appendChild(btn);

  const section = document.getElementById('screen-card');
  section.innerHTML = '';
  section.appendChild(panel);
  section.classList.remove('hidden');
}

function showDownloadConfirmation(fn, trustId, cleanUrl, relayTs) {
  document.getElementById('screen-loading').classList.add('hidden');

  const panel = document.createElement('div');
  panel.className = 'card-panel centered';

  const icon = document.createElement('div');
  icon.style.fontSize = '3rem';
  icon.textContent = '📱';

  const heading = document.createElement('h2');
  heading.textContent = t('dl.heading');

  const p = document.createElement('p');
  p.className = 'muted';
  p.textContent = t('dl.body', { fn: fn || t('cv.contact.fallback') });

  panel.appendChild(icon);
  panel.appendChild(heading);
  panel.appendChild(p);

  const saveLink = (label) => {
    try {
      const SAVED_KEY = STORAGE_KEYS.savedLinks;
      let links = [];
      try { links = JSON.parse(localStorage.getItem(SAVED_KEY) || '[]'); } catch {}
      const idx = links.findIndex(l => sameSharedCardUrl(l.url, cleanUrl));
      const ts = relayTs || new Date().toISOString();
      if (idx >= 0) {
        links[idx] = { ...links[idx], url: cleanUrl, label: label || links[idx].label, updatedAt: ts };
      } else {
        links.push({ url: cleanUrl, label: label || 'Contact', savedAt: new Date().toISOString(), updatedAt: ts });
      }
      localStorage.setItem(SAVED_KEY, JSON.stringify(links));
    } catch { /* storage blocked — non-fatal */ }
  };

  // Trust / save prompt — only when device is not yet trusted for this card
  if (!getTrust(trustId)) {
    const trustHeading = document.createElement('p');
    trustHeading.style.cssText = 'margin-top:1.5rem;font-weight:600';
    trustHeading.textContent = t('dl.save.prompt');

    const choices = document.createElement('div');
    choices.className = 'trust-choices';
    choices.style.marginTop = '0.75rem';

    const yesBtn = document.createElement('button');
    yesBtn.className = 'btn btn-trust-yes';
    yesBtn.innerHTML = `<span class="trust-choice-icon">✅</span><span class="trust-choice-label">${htmlEscape(t('dl.yes.label'))}</span><span class="trust-choice-hint">${htmlEscape(t('dl.yes.hint'))}</span>`;

    const noBtn = document.createElement('button');
    noBtn.className = 'btn btn-trust-no';
    noBtn.innerHTML = `<span class="trust-choice-icon">🏛️</span><span class="trust-choice-label">${htmlEscape(t('dl.no.label'))}</span><span class="trust-choice-hint">${htmlEscape(t('dl.no.hint'))}</span>`;

    const replaceChoices = (msg, hint) => {
      choices.innerHTML = '';
      const conf = document.createElement('p');
      conf.className = 'muted';
      conf.textContent = msg;
      choices.appendChild(conf);
      if (hint) {
        const hintEl = document.createElement('p');
        hintEl.className = 'muted';
        hintEl.style.cssText = 'font-size:0.8rem;margin:0.25rem 0 0;text-align:center';
        hintEl.textContent = hint;
        choices.appendChild(hintEl);
      }
    };

    yesBtn.addEventListener('click', () => {
      setTrust(trustId);
      saveLink(fn);
      replaceChoices(t('dl.saved'), t('dl.saved.hint'));
    });

    noBtn.addEventListener('click', () => {
      replaceChoices(t('dl.no.saved'));
    });

    choices.appendChild(yesBtn);
    choices.appendChild(noBtn);
    panel.appendChild(trustHeading);
    panel.appendChild(choices);
  } else {
    // Already trusted — save silently and confirm
    saveLink(fn);
    const saved = document.createElement('p');
    saved.className = 'muted';
    saved.style.marginTop = '1rem';
    saved.textContent = t('dl.saved');
    panel.appendChild(saved);
    const savedHint = document.createElement('p');
    savedHint.className = 'muted';
    savedHint.style.cssText = 'font-size:0.8rem;margin:0.25rem 0 0;text-align:center';
    savedHint.textContent = t('dl.saved.hint');
    panel.appendChild(savedHint);
  }

  const section = document.getElementById('screen-card');
  section.innerHTML = '';
  section.appendChild(panel);
  section.classList.remove('hidden');
}

// ---------------------------------------------------------------------------
// Error screen
// ---------------------------------------------------------------------------

function showError(title, detail, retryable = false) {
  document.getElementById('screen-loading').classList.add('hidden');
  document.getElementById('error-title').textContent  = title;
  document.getElementById('error-detail').textContent = detail;

  // "Not found" and network errors are often transient relay flakiness —
  // offer a reload rather than making the recipient believe the card is gone.
  if (retryable) {
    const btn = document.createElement('button');
    btn.className   = 'btn btn-primary';
    btn.style.marginTop = '1rem';
    btn.textContent  = t('error.retry.btn');
    btn.addEventListener('click', () => location.reload());
    document.getElementById('error-detail').insertAdjacentElement('afterend', btn);
  }

  document.getElementById('screen-error').classList.remove('hidden');
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

init();
