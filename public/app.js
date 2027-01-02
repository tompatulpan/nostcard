/**
 * app.js — Owner app for NostCard
 *
 * State stored in localStorage:
 *   e2e:cards          JSON array of card credential objects
 *   e2e:fields:<id>    per-card cached vCard fields
 *   e2e:saved-links    JSON array of { url, label, savedAt, updatedAt }
 *   e2e:exported:<id>  "1" — marks a card as backed up
 *   e2e:sync-identity  JSON { syncNsecHex, syncNpub, syncKeyRaw (base64url), createdAt } — cached passphrase-derived sync identity
 *   e2e:sync-meta      JSON { lastPushedAt, lastPulledAt }
 *   e2e:connections    JSON array of connection objects (see below)
 *   e2e:connection-fields:<id>  per-connection cached decrypted vCard fields
 *
 * Each card credential object:
 *   { id, label, nsec, npub, key, relays, recovery? }
 * `recovery: true` marks that a passphrase-encrypted copy of the nsec is
 * published to the card's relays (see recovery.js) — a UI hint only; the
 * relays are the source of truth.
 *
 * Each connection object (mutual in-person pairing — see pairing.js):
 *   { id, peerLabel, peerNaddr, peerKey, myCardId, pairedAt, updatedAt }
 *
 * AES key encoded in the URL fragment (#) of every share link —
 * never sent to any relay or server.
 *
 * Security:
 *   - nsec is never logged (redacted in all console statements)
 *   - All user input rendered via textContent / htmlEscape()
 *   - Relay URLs validated as wss:// before use
 *   - naddrDecode always wrapped in try/catch
 */

import { generateKey, encryptVCard, decryptVCard, keyToFragment, fragmentToKey, importCardKey, generateRandom } from './crypto.js';
import { buildVCard, parseVCard, toDisplayedVCard } from './vcard.js';
import { generateKeypair, derivePublicKey, parseSecretKey, publishCard, fetchCard, fetchOwnerState, fetchGrant, deleteCardVerified, naddrEncode, naddrDecode, npubEncode, sameCardAddress, isValidRelayUrl, DEFAULT_RELAYS, CARD_KIND, fetchRequests, publishGrant, publishOwnerState } from './nostr.js';
import * as approval from './approval.js';
import { initI18n, t, setLang, getCurrentLang, applyTranslations, formatDate } from './i18n.js';
import { generateSyncPassphrase, deriveSyncIdentity, isValidSyncPassphrase, pushSyncData, pullSyncData, deleteSyncData } from './sync.js';
import { generateRecoveryPassphrase, isValidRecoveryPassphrase, setRecoveryData, recoverCardSecret, recoverApprovalState, removeRecoveryData } from './recovery.js';
import { generatePairingCode, derivePairingIdentity, publishPairingPayload, fetchPairingPayload, cleanupPairing, PAIR_TTL_MS } from './pairing.js';
import {
  STORAGE_KEYS, readJson, writeJson, secureReadJson, secureWriteJson,
  clearAccountData,
  htmlEscape, makeInitials, extractNaddrFromUrl, sameSharedCardUrl, isSafeLinkUrl,
  bytesToHex, hexToBytes, bytesToBase64url, base64urlToBytes,
  getTrust, setTrust, contactFieldRow, appendContactRows, downloadVcf, detectUrlPlatform,
  mergeFieldCaches,
  reportError, debounce, checkRateLimit, recordRateLimitedAttempt, clearRateLimit,
} from './utils.js';
import { brandIconSvg } from './brand-icons.js';

// Absolute path to card.html relative to this page — lets the app live under a
// subpath (e.g. GitHub Pages project sites at username.github.io/nostcard/).
const CARD_PATH = new URL('./card', location.href).pathname;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

let activeCardId = null; // ID of the card open in the editor
let cvReturnRoute = '/cards'; // where cv-btn-back navigates to after the inline viewer closes
let savedReturnRoute = null;   // where btn-back-to-cards on the Contacts screen returns to;
                               // null (deep link) falls back to cards-or-setup

// ---------------------------------------------------------------------------
// localStorage helpers
// ---------------------------------------------------------------------------

function getCards() {
  return readJson(STORAGE_KEYS.cards, []);
}

function saveCards(cards) {
  writeJson(STORAGE_KEYS.cards, cards);
}

function getCard(id) {
  return getCards().find(c => c.id === id) || null;
}

function getSavedLinks() {
  return readJson(STORAGE_KEYS.savedLinks, []);
}

function saveSavedLinks(links) {
  writeJson(STORAGE_KEYS.savedLinks, links);
}

async function getSyncIdentity() {
  return await secureReadJson(STORAGE_KEYS.syncIdentity, null);
}

async function saveSyncIdentity(identity) {
  await secureWriteJson(STORAGE_KEYS.syncIdentity, identity);
}

function clearSyncIdentity() {
  localStorage.removeItem(STORAGE_KEYS.syncIdentity);
  localStorage.removeItem(STORAGE_KEYS.syncMeta);
}

function getDeletedCards() {
  const list = readJson(STORAGE_KEYS.deletedCards, []);
  return Array.isArray(list) ? list.filter(d => typeof d?.id === 'string') : [];
}

function addDeletedCard(id) {
  const list = getDeletedCards();
  if (list.some(d => d.id === id)) return;
  list.push({ id, deletedAt: new Date().toISOString() });
  writeJson(STORAGE_KEYS.deletedCards, list);
}

function getSyncMeta() {
  return readJson(STORAGE_KEYS.syncMeta, {});
}

function saveSyncMeta(meta) {
  writeJson(STORAGE_KEYS.syncMeta, meta);
}

function getConnections() {
  return readJson(STORAGE_KEYS.connections, []);
}

function saveConnections(connections) {
  writeJson(STORAGE_KEYS.connections, connections);
}

function getConnectionFields(id) {
  return readJson(STORAGE_KEYS.connectionFields(id), null);
}

function saveConnectionFields(id, fields) {
  writeJson(STORAGE_KEYS.connectionFields(id), fields);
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

  // Re-render dynamic content when language changes
  window.addEventListener('i18n:changed', () => {
    document.querySelectorAll('.lang-btn').forEach(b => {
      b.classList.toggle('lang-btn--active', b.dataset.lang === getCurrentLang());
    });
    const screenCards = document.getElementById('screen-cards');
    const screenSaved = document.getElementById('screen-saved');
    if (screenCards && !screenCards.classList.contains('hidden')) renderCardList();
    if (screenSaved && !screenSaved.classList.contains('hidden')) { renderSavedLinks(); updateSavedBackBtn(); }
    if (activeCardId) renderRelayManager();
    // Update type-select option labels and address subfield placeholders without losing user input
    document.querySelectorAll('.dynamic-type-select option').forEach(opt => {
      opt.textContent = t('field.type.' + opt.value);
    });
    document.querySelectorAll('.adr-row .muted').forEach(el => {
      el.textContent = t('field.adr.type.label');
    });
    const adrMap = {
      'adr-street': 'field.adr.street', 'adr-city': 'field.adr.city',
      'adr-region': 'field.adr.region', 'adr-postcode': 'field.adr.postcode',
      'adr-country': 'field.adr.country',
    };
    for (const [cls, key] of Object.entries(adrMap)) {
      document.querySelectorAll(`.${cls}`).forEach(el => { el.placeholder = t(key); });
    }
  });

  // Installs that still have the old manifest launch with the shared link, key
  // included, in the query string. Keep it out of the address bar and history.
  if (/[?&]shared-(url|text|title)=/.test(location.search)) {
    history.replaceState(null, '', location.pathname + location.hash);
  }

  route();
}

// ---------------------------------------------------------------------------
// Screens
// ---------------------------------------------------------------------------

const ALL_SCREENS = ['screen-setup', 'screen-cards', 'screen-editor', 'screen-saved', 'screen-card-view', 'screen-pair-start', 'screen-pair-join', 'screen-help'];

function showScreen(name) {
  if (name !== 'screen-card-view') resetCvView();
  for (const s of ALL_SCREENS) {
    document.getElementById(s).classList.toggle('hidden', s !== name);
  }
  document.getElementById('btn-back-cards').classList.toggle('hidden',  !(name === 'screen-editor' || name === 'screen-pair-start' || name === 'screen-pair-join'));
  document.getElementById('btn-delete-card').classList.toggle('hidden', name !== 'screen-editor');
  document.getElementById('cv-btn-back').classList.toggle('hidden',     name !== 'screen-card-view');
  
  // Reset document title based on current screen
  // Skip setting title for card-view as it will be set by renderCvCard
  if (name !== 'screen-card-view') {
    const titles = {
      'screen-setup': t('page.title.index'),
      'screen-cards': t('page.title.index'),
      'screen-editor': t('page.title.index'),
      'screen-saved': t('saved.heading') + ' — NostCard',
      'screen-pair-start': t('pair.start.heading') + ' — NostCard',
      'screen-pair-join': t('pair.join.heading') + ' — NostCard',
      'screen-help': t('help.heading') + ' — NostCard',
    };
    document.title = titles[name] || t('page.title.index');
  }
}

function showSetup()     { activeCardId = null; showScreen('screen-setup');     }
function showCardList()  { activeCardId = null; showScreen('screen-cards');  renderCardList(); }
function showEditor()    { showScreen('screen-editor'); }
let pendingPasteFocus = false; // set by "Add by link" — expand + focus the paste box on arrival

/**
 * Where the Contacts screen's back button leads: the screen the user came
 * from, or the sensible home for deep links
 * (My Cards if any cards exist, else the setup screen).
 */
function savedBackTarget() {
  return savedReturnRoute || (getCards().length > 0 ? '/cards' : '/setup');
}

/** Label the Contacts back button with where it actually goes. */
function updateSavedBackBtn() {
  document.getElementById('btn-back-to-cards').textContent =
    savedBackTarget() === '/setup' ? t('btn.back.setup') : t('btn.back.cards');
}

function showSavedLinks(){
  activeCardId = null;
  showScreen('screen-saved');
  updateSavedBackBtn();
  renderSavedLinks();
  if (pendingPasteFocus) {
    pendingPasteFocus = false;
    const details = document.getElementById('paste-contact-details');
    if (details) details.open = true;
    const input = document.getElementById('paste-contact-input');
    if (input) input.focus();
  }
}
function showHelp()      { activeCardId = null; showScreen('screen-help'); }

// ---------------------------------------------------------------------------
// Router — location.hash is the single source of truth for the current screen
// (enables deep links like index.html#/saved and working back/forward)
// ---------------------------------------------------------------------------

/** Navigate to a route (e.g. '/cards', '/editor/abc123', '/saved', '/setup') */
function go(path) {
  if (location.hash === `#${path}`) { route(); } else { location.hash = path; }
}

/** The sensible screen for a user with no explicit route */
function defaultRoute() {
  if (getCards().length > 0)                                     return '/cards';
  if (getSavedLinks().length > 0 || getConnections().length > 0) return '/saved';
  return '/setup';
}

let helpReturnRoute = null; // route the user was on before opening Help

function route() {
  const hash = location.hash.replace(/^#\/?/, '');
  const [name, param] = hash.split('/');

  if (name === 'editor' && param && getCard(param)) { openEditor(param); return; }
  if (name === 'saved') { showSavedLinks(); return; }
  if (name === 'cards')  { showCardList();  return; }
  if (name === 'setup')  { showSetup();     return; }
  if (name === 'connections') { go('/saved'); return; } // legacy route — merged into Contacts
  if (name === 'pair-join' && param) { showPairJoin(param); return; }
  if (name === 'pair') { showPairStart(); return; }
  if (name === 'help') { showHelp(); return; }

  // No/invalid hash — pick the sensible default screen and normalize the URL
  go(defaultRoute());
}

window.addEventListener('hashchange', route);

// ---------------------------------------------------------------------------
// Card list
// ---------------------------------------------------------------------------

function renderCardList() {
  const cards     = getCards();
  const container = document.getElementById('cards-list');
  container.innerHTML = '';

  if (cards.length === 0) {
    container.innerHTML = `<p class="muted">${htmlEscape(t('cards.empty'))}</p>`;
    return;
  }

  for (const card of cards) {
    let fn = '';
    try {
      const cached = localStorage.getItem(STORAGE_KEYS.fields(card.id));
      if (cached) { const f = JSON.parse(cached); fn = f.fn || ''; }
    } catch {}
    const subtitle = fn && fn !== card.label ? fn : '';

    const row = document.createElement('div');
    row.className = 'card-list-row';

    // Relay status badges (pre-saved from last publish, or placeholder)
    let badgesHtml = '';
    const lastStatus = (() => {
      try { return JSON.parse(localStorage.getItem(STORAGE_KEYS.relayStatus(card.id)) || 'null'); } catch { return null; }
    })();
    if (lastStatus) {
      for (const r of lastStatus) {
        const short = r.relay.replace(/^wss?:\/\//, '').split('/')[0];
        badgesHtml += `<span class="relay-badge relay-badge--${r.ok ? 'ok' : 'fail'}" title="${htmlEscape(r.relay)}">${htmlEscape(short)}</span>`;
      }
    }

    row.innerHTML = `
      <div class="card-list-info">
        <span class="card-list-name">${htmlEscape(card.label)}</span>
        <button class="btn btn-ghost btn-sm btn-card-rename" title="${htmlEscape(t('cards.row.btn.rename.title'))}">✎</button>
        <span class="card-list-meta">${subtitle ? htmlEscape(subtitle) + ' · ' : ''}${htmlEscape(t('cards.relays.count', { n: (card.relays || []).length }))}</span>
        ${badgesHtml ? `<div class="relay-badges">${badgesHtml}</div>` : ''}
      </div>
      <div class="card-list-actions">
        <button class="btn btn-ghost    btn-sm btn-card-view">${htmlEscape(t('cards.row.btn.view'))}</button>
        <button class="btn btn-primary  btn-sm btn-card-edit">${htmlEscape(t('cards.row.btn.edit'))}</button>
        <button class="btn btn-success  btn-sm btn-card-share">${htmlEscape(t('cards.row.btn.share'))}</button>
      </div>
    `;

    row.querySelector('.btn-card-view').addEventListener('click', () => viewCardFromList(card));
    row.querySelector('.btn-card-edit').addEventListener('click', () => go(`/editor/${card.id}`));
    row.querySelector('.btn-card-share').addEventListener('click', () => openShareModalForCard(card));
    row.querySelector('.btn-card-rename').addEventListener('click', () => renameCard(row, card));

    container.appendChild(row);
  }
}

function renameCard(row, card) {
  const nameEl    = row.querySelector('.card-list-name');
  const renameBtn = row.querySelector('.btn-card-rename');
  const current   = card.label;

  const input = document.createElement('input');
  input.type      = 'text';
  input.value     = current;
  input.className = 'card-rename-input';
  nameEl.replaceWith(input);
  renameBtn.textContent = 'Save';
  input.focus();
  input.select();

  const commit = () => {
    const newLabel = input.value.trim() || current;
    const cards    = getCards();
    const idx      = cards.findIndex(c => c.id === card.id);
    if (idx >= 0) { cards[idx].label = newLabel; saveCards(cards); card.label = newLabel; }
    const span = document.createElement('span');
    span.className   = 'card-list-name';
    span.textContent = newLabel;
    input.replaceWith(span);
    renameBtn.textContent = '✎';
    renameBtn.onclick = () => renameCard(row, card);
  };

  renameBtn.onclick = commit;
  input.addEventListener('keydown', e => {
    if (e.key === 'Enter')  commit();
    if (e.key === 'Escape') { input.value = current; commit(); }
  });
}

function viewCardFromList(card) {
  const url = buildShareUrl(card);
  cvReturnRoute = '/cards';
  showCardViewScreen(url, 'owner-preview');
}

// ---------------------------------------------------------------------------
// Editor — open
// ---------------------------------------------------------------------------

/** Approval cards show the access panel; link cards also show switch and privacy check; recovery applies to both modes. */
function showModeButtons(card) {
  const isApproval = card?.mode === 'approval';
  document.getElementById('btn-access-requests').classList.toggle('hidden', !isApproval);
  // The 🛟 recovery passphrase applies to both modes: the card signing key
  // never changes on approval rotations, so one recovery event covers them.
  document.getElementById('btn-recovery').classList.remove('hidden');
  document.getElementById('btn-verify-privacy').classList.toggle('hidden', isApproval);
  document.getElementById('btn-switch-mode').classList.toggle('hidden', isApproval);
}

/** Form state as last rendered or published — a mismatch means the user has
 *  since typed, changed a type, or added or removed a row. */
let editorBaseline = '';

/** Card content the form was rendered from or last published. saveCard asks
 *  before replacing a cached version that differs from it. */
let editorShown = '';

/** Comparable card content, ignoring the timestamp and source URL. */
function cardContent(fields) {
  return buildVCard({ ...fields, sourceUrl: '' });
}

function editorSnapshot() {
  const inputs = document.querySelectorAll('#fn, #firstName, #lastName, #screen-editor .dynamic-list :is(input, textarea, select)');
  return JSON.stringify(Array.from(inputs, el => el.value));
}

async function openEditor(id) {
  activeCardId = id;
  showEditor();
  renderRelayManager();

  // Show cached fields immediately
  restoreFields(id);
  editorBaseline = editorSnapshot();

  // Populate card name field and the signing identity shown in the editor
  const cardForName = getCard(id);
  if (cardForName) {
    const nameInput = document.getElementById('card-name');
    if (nameInput) nameInput.value = cardForName.label || '';
    const npubEl = document.getElementById('editor-npub');
    // Stored as hex; displayed as NIP-19 npub — the format other Nostr
    // clients accept, and recognisable as a *public* key, not a secret.
    if (npubEl) {
      try { npubEl.textContent = cardForName.npub ? npubEncode(cardForName.npub) : ''; }
      catch { npubEl.textContent = cardForName.npub || ''; }
    }
  }

  showModeButtons(cardForName);
  if (cardForName?.rotationPending) setRotationStatus(id, t('access.status.rotationPendingGeneric'), true);

  const card = getCard(id);
  if (card) {
    try {
      await pullLatestFields(card);
    } catch (err) {
      reportError(err, 'app.editor-refresh');
    }
  }
}

/**
 * Load the newest card version from the relays into the field cache — another
 * owner device may have published since this device last looked. Runs on
 * editor open and before anything republishes the card. An editor showing the
 * card is re-rendered too, unless that would discard unsaved edits.
 *
 * @param {object}   card   Stored card
 * @param {string[]} [keys] Card keys to try for decryption
 * @returns {Promise<boolean>} false if a newer version exists that none of the
 *   keys can decrypt; the cache is then left untouched
 */
async function pullLatestFields(card, keys = [card.key]) {
  const event = await fetchCard(card.relays, card.npub, card.id);
  if (!event || !getCard(card.id)) return true;

  // Read the cache only after each await — a save may have run meanwhile.
  const relayTs = event.created_at * 1000;
  const readCache = () => readJson(STORAGE_KEYS.fields(card.id), null) || {};
  if (relayTs <= (readCache().__relayTs || 0)) return true;

  let fields;
  for (const key of keys.filter(Boolean)) {
    try {
      fields = parseVCard(await decryptVCard(event.content, await importCardKey(key)));
      break;
    } catch { /* try the next key */ }
  }
  const cached = readCache();
  if (relayTs <= (cached.__relayTs || 0)) return true;
  if (!fields) return false;

  // Republishing (e.g. key rotation) bumps the timestamp without editing.
  const changed = cardContent(fields) !== cardContent(cached);
  localStorage.setItem(STORAGE_KEYS.fields(card.id), JSON.stringify({ ...fields, __relayTs: relayTs }));
  if (changed && activeCardId === card.id && editorSnapshot() === editorBaseline) {
    restoreFields(card.id);
    editorBaseline = editorSnapshot();
  }
  return true;
}

/** Ask before publishing over a version from another device. */
function confirmReplace(card, bodyKey) {
  return openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t(bodyKey, { label: card.label }),
    confirmLabel: t('dialog.save.conflict.confirm'),
  });
}

// ---------------------------------------------------------------------------
// Editor — field rendering helpers
// ---------------------------------------------------------------------------

function restoreFields(id) {
  // No cache yet → render an empty form, never the previous card's values.
  const fields = readJson(STORAGE_KEYS.fields(id), null) || {};
  editorShown = cardContent(fields);

  // Strip internal metadata fields
  const { __relayTs, ...fieldData } = fields;

  // Ensure all array fields are initialized for older cached data
  if (!fieldData.tel) fieldData.tel = [];
  if (!fieldData.email) fieldData.email = [];
  if (!fieldData.org) fieldData.org = [];
  if (!fieldData.title) fieldData.title = [];
  if (!fieldData.url) fieldData.url = [];
  if (!fieldData.adr) fieldData.adr = [];
  if (!fieldData.note) fieldData.note = [];

  const set = (elId, val) => { const el = document.getElementById(elId); if (el) el.value = val || ''; };
  set('fn',        fieldData.fn);
  set('firstName', fieldData.firstName);
  set('lastName',  fieldData.lastName);

  clearList('tel-list');
  for (const item of (fieldData.tel || [])) {
    const val  = typeof item === 'string' ? item : item.value;
    const type = typeof item === 'string' ? 'cell' : (item.type || 'cell');
    if (val) addDynamicField('tel-list', 'tel', t('editor.tel.placeholder'), val, type);
  }

  clearList('email-list');
  for (const item of (fieldData.email || [])) {
    const val  = typeof item === 'string' ? item : item.value;
    const type = typeof item === 'string' ? 'work' : (item.type || 'work');
    if (val) addDynamicField('email-list', 'email', t('editor.email.placeholder'), val, type);
  }

  clearList('org-list');
  for (const val of (Array.isArray(fieldData.org) ? fieldData.org : (fieldData.org ? [fieldData.org] : []))) {
    if (val) addDynamicField('org-list', 'org', t('editor.org.placeholder'), val);
  }

  clearList('title-list');
  for (const val of (Array.isArray(fieldData.title) ? fieldData.title : (fieldData.title ? [fieldData.title] : []))) {
    if (val) addDynamicField('title-list', 'title', t('editor.jobtitle.placeholder'), val);
  }

  clearList('url-list');
  const urls = Array.isArray(fieldData.url) ? fieldData.url : (fieldData.url ? [{ value: fieldData.url, type: 'work' }] : []);
  for (const item of urls) {
    const val  = typeof item === 'string' ? item : item.value;
    const type = typeof item === 'string' ? 'work' : (item.type || 'work');
    if (val) addDynamicField('url-list', 'url', t('editor.url.placeholder'), val, type);
  }

  clearList('adr-list');
  for (const item of (fieldData.adr || [])) {
    addAdrField(item);
  }

  clearList('note-list');
  for (const val of (Array.isArray(fieldData.note) ? fieldData.note : (fieldData.note ? [fieldData.note] : []))) {
    if (val) addDynamicField('note-list', 'note', t('editor.note.placeholder'), val);
  }
}

function clearList(listId) {
  const el = document.getElementById(listId);
  if (!el) return;
  // Remove all rows, keep the <label> child
  Array.from(el.children).forEach(child => {
    if (child.tagName !== 'LABEL') child.remove();
  });
}

function readFields() {
  const get = id => (document.getElementById(id)?.value || '').trim();

  // TEL
  const tel = [];
  document.querySelectorAll('#tel-list .dynamic-row').forEach(row => {
    const val  = row.querySelector('.dynamic-input')?.value?.trim();
    const type = row.querySelector('.dynamic-type-select')?.value || 'cell';
    if (val) tel.push({ value: val, type });
  });

  // EMAIL
  const email = [];
  document.querySelectorAll('#email-list .dynamic-row').forEach(row => {
    const val  = row.querySelector('.dynamic-input')?.value?.trim();
    const type = row.querySelector('.dynamic-type-select')?.value || 'work';
    if (val) email.push({ value: val, type });
  });

  // ORG
  const org = [];
  document.querySelectorAll('#org-list .dynamic-row').forEach(row => {
    const val = row.querySelector('.dynamic-input')?.value?.trim();
    if (val) org.push(val);
  });

  // TITLE
  const title = [];
  document.querySelectorAll('#title-list .dynamic-row').forEach(row => {
    const val = row.querySelector('.dynamic-input')?.value?.trim();
    if (val) title.push(val);
  });

  // URL
  const url = [];
  document.querySelectorAll('#url-list .dynamic-row').forEach(row => {
    const val  = row.querySelector('.dynamic-input')?.value?.trim();
    const type = row.querySelector('.dynamic-type-select')?.value || 'work';
    if (val) url.push({ value: val, type });
  });

  // ADR
  const adr = [];
  document.querySelectorAll('#adr-list .adr-row').forEach(row => {
    const parts = ['street', 'city', 'region', 'postcode', 'country'].map(
      p => row.querySelector(`.adr-${p}`)?.value?.trim() || ''
    );
    const type = row.querySelector('.dynamic-type-select')?.value || 'home';
    if (parts.some(Boolean)) adr.push({ street: parts[0], city: parts[1], region: parts[2], postcode: parts[3], country: parts[4], type });
  });

  // NOTE
  const note = [];
  document.querySelectorAll('#note-list .dynamic-row').forEach(row => {
    const val = row.querySelector('textarea')?.value?.trim();
    if (val) note.push(val);
  });

  return {
    fn:        get('fn'),
    firstName: get('firstName'),
    lastName:  get('lastName'),
    tel, email, org, title, url, adr, note,
  };
}

// ---------------------------------------------------------------------------
// Dynamic field adders
// ---------------------------------------------------------------------------

const TYPE_OPTIONS = {
  tel:   [['cell','Mobile'],['work','Work'],['home','Home'],['fax','Fax']],
  email: [['work','Work'],['home','Home'],['other','Other']],
  url:   [['work','Work'],['home','Home'],['other','Other']],
};

function addDynamicField(listId, type, placeholder, value = '', selectedType = '') {
  const list = document.getElementById(listId);
  const row  = document.createElement('div');
  row.className = 'dynamic-row';

  const hasType = !!TYPE_OPTIONS[type];
  const inputTag = type === 'note' ? 'textarea' : 'input';
  const inputType = { tel: 'tel', email: 'email', url: 'url' }[type] || 'text';

  const input = document.createElement(inputTag);
  input.className = 'dynamic-input';
  if (inputTag === 'input') { input.type = inputType; input.placeholder = placeholder; }
  else { input.placeholder = placeholder; input.rows = 3; }
  input.value = value;

  // Website rows: live platform icon (plain site → GitHub, Mastodon, …)
  let urlIcon = null;
  if (type === 'url') {
    urlIcon = document.createElement('span');
    urlIcon.className = 'dynamic-url-icon';
    const updateIcon = () => {
      const p  = detectUrlPlatform(input.value);
      const key = p ? p.key : 'website';
      urlIcon.innerHTML = brandIconSvg(key) || (p ? p.icon : '🔗'); // developer-controlled markup
      urlIcon.title = t('platform.' + key);
    };
    input.addEventListener('input', updateIcon);
    updateIcon();
  }

  const removeBtn = document.createElement('button');
  removeBtn.type      = 'button';
  removeBtn.className = 'btn btn-danger btn-sm';
  removeBtn.textContent = '✕';
  removeBtn.addEventListener('click', () => row.remove());

  if (hasType) {
    const select = document.createElement('select');
    select.className = 'dynamic-type-select';
    for (const [val, label] of TYPE_OPTIONS[type]) {
      const opt = document.createElement('option');
      opt.value = val; opt.textContent = t('field.type.' + val);
      if (val === (selectedType || TYPE_OPTIONS[type][0][0])) opt.selected = true;
      select.appendChild(opt);
    }
    row.appendChild(input);
    row.appendChild(select);
  } else {
    row.appendChild(input);
  }
  if (urlIcon) row.insertBefore(urlIcon, row.firstChild);
  row.appendChild(removeBtn);
  list.appendChild(row);
  input.focus();
}

function addAdrField(prefill = {}) {
  const list = document.getElementById('adr-list');
  const row  = document.createElement('div');
  row.className = 'adr-row dynamic-row';
  row.style.flexDirection = 'column';
  row.style.alignItems    = 'stretch';
  row.style.gap           = '4px';

  const typeRow = document.createElement('div');
  typeRow.style.cssText = 'display:flex;gap:8px;align-items:center;justify-content:space-between';

  const typeLabel = document.createElement('span');
  typeLabel.className   = 'muted';
  typeLabel.textContent = t('field.adr.type.label');
  typeLabel.style.fontSize = '13px';

  const select = document.createElement('select');
  select.className = 'dynamic-type-select';
  for (const [val] of [['home'],['work'],['other']]) {
    const opt = document.createElement('option');
    opt.value = val; opt.textContent = t('field.type.' + val);
    if (val === (prefill.type || 'home')) opt.selected = true;
    select.appendChild(opt);
  }

  const removeBtn = document.createElement('button');
  removeBtn.type      = 'button';
  removeBtn.className = 'btn btn-danger btn-sm';
  removeBtn.textContent = '✕';
  removeBtn.addEventListener('click', () => row.remove());

  typeRow.appendChild(typeLabel);
  typeRow.appendChild(select);
  typeRow.appendChild(removeBtn);
  row.appendChild(typeRow);

  const adrSubfields = [
    ['street',   t('field.adr.street')],
    ['city',     t('field.adr.city')],
    ['region',   t('field.adr.region')],
    ['postcode', t('field.adr.postcode')],
    ['country',  t('field.adr.country')],
  ];
  for (const [cls, ph] of adrSubfields) {
    const input = document.createElement('input');
    input.type        = 'text';
    input.className   = `dynamic-input adr-${cls}`;
    input.placeholder = ph;
    input.value       = prefill[cls] || '';
    row.appendChild(input);
  }

  list.appendChild(row);
  row.querySelector('.adr-street').focus();
}

// ---------------------------------------------------------------------------
// Create card
// ---------------------------------------------------------------------------

document.getElementById('btn-create-card').addEventListener('click', async () => {
  await promptCreateCard(document.getElementById('btn-create-card'));
});

document.getElementById('btn-new-card').addEventListener('click', async () => {
  await promptCreateCard(document.getElementById('btn-new-card'));
});

// Two-step create wizard (modal-create): card name → sharing mode → optional
// nsec identity (link mode only). Replaces the previous native prompt() calls
// — the browser-rendered "OK" button could not be labelled per step and read
// as "finished" mid-flow.
const createModal     = document.getElementById('modal-create');
const createStepName  = document.getElementById('create-step-name');
const createStepMode  = document.getElementById('create-step-mode');
const createStepNsec  = document.getElementById('create-step-nsec');
const createNameInput = document.getElementById('create-name-input');
const createNsecInput = document.getElementById('create-nsec-input');
const createNsecError = document.getElementById('create-nsec-error');

let createWizardResolve = null;
const APPROVAL_CARD_CREATION_ENABLED = true;

/** Show one wizard step ('name', 'mode' or 'nsec'); clears any inline error. */
function setCreateWizardStep(step) {
  createStepName.classList.toggle('hidden', step !== 'name');
  createStepMode.classList.toggle('hidden', step !== 'mode');
  createStepNsec.classList.toggle('hidden', step !== 'nsec');
  createNsecError.classList.add('hidden');
}

/**
 * Open the create-card wizard. Resolves with
 * { label: string, identityNsec: Uint8Array|null, mode: 'link'|'approval' }
 * once the user confirms, or null if cancelled at any step. A pasted nsec is
 * validated before the promise resolves, so callers never see an invalid key.
 * @returns {Promise<{ label: string, identityNsec: Uint8Array|null, mode: string }|null>}
 */
function openCreateCardWizard() {
  return new Promise(resolve => {
    createWizardResolve = resolve;
    createNameInput.value = '';
    createNsecInput.value = '';
    setCreateWizardStep('name');
    createModal.classList.remove('hidden');
    createNameInput.focus();
  });
}

/** Close the wizard and hand the result back to the awaiting creator. */
function closeCreateCardWizard(result) {
  createModal.classList.add('hidden');
  const resolve = createWizardResolve;
  createWizardResolve = null;
  if (resolve) resolve(result);
}

// ---------------------------------------------------------------------------
// Generic confirm modal — used for destructive actions where the browser's
// native confirm() reads as an "OK" that users tap without thinking.
// ---------------------------------------------------------------------------

const confirmModalEl    = document.getElementById('modal-confirm');
const confirmModalTitle = document.getElementById('modal-confirm-title');
const confirmModalBody  = document.getElementById('modal-confirm-body');
const confirmModalOkBtn = document.getElementById('btn-modal-confirm-ok');

let confirmModalResolve = null;

/**
 * Ask the user to confirm a consequential action in a modal.
 * Resolves true on confirm, false on cancel (button, overlay, Escape).
 * @param {{ title: string, body: string, confirmLabel: string, okClass?: string }} opts
 * @returns {Promise<boolean>}
 */
function openConfirmModal({ title, body, confirmLabel, okClass = 'btn btn-danger' }) {
  return new Promise(resolve => {
    confirmModalResolve = resolve;
    confirmModalTitle.textContent = title;
    confirmModalBody.textContent  = body;
    confirmModalOkBtn.textContent = confirmLabel;
    confirmModalOkBtn.className   = okClass;
    confirmModalEl.classList.remove('hidden');
    confirmModalOkBtn.focus();
  });
}

/** Close the confirm modal and hand the answer back to the awaiting caller. */
function closeConfirmModal(result) {
  confirmModalEl.classList.add('hidden');
  const resolve = confirmModalResolve;
  confirmModalResolve = null;
  if (resolve) resolve(result);
}

document.getElementById('btn-modal-confirm-cancel').addEventListener('click', () => closeConfirmModal(false));
document.getElementById('btn-modal-confirm-ok').addEventListener('click', () => closeConfirmModal(true));
confirmModalEl.addEventListener('click', e => { if (e.target === confirmModalEl) closeConfirmModal(false); });
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && confirmModalResolve) closeConfirmModal(false);
});

document.getElementById('btn-create-cancel').addEventListener('click', () => closeCreateCardWizard(null));

document.getElementById('btn-create-next').addEventListener('click', () => {
  setCreateWizardStep(APPROVAL_CARD_CREATION_ENABLED ? 'mode' : 'nsec');
});

document.getElementById('btn-create-mode-back').addEventListener('click', () => {
  setCreateWizardStep('name');
  createNameInput.focus();
});

document.getElementById('btn-create-mode-link').addEventListener('click', () => {
  setCreateWizardStep('nsec');
  createNsecInput.focus();
});

document.getElementById('btn-create-mode-approval').addEventListener('click', () => {
  if (!APPROVAL_CARD_CREATION_ENABLED) return;
  // Approval cards always get a fresh key pair — an imported personal nsec
  // would link the card to the owner's real Nostr identity. The nsec step is
  // skipped entirely for this mode.
  closeCreateCardWizard({ label: createNameInput.value.trim(), identityNsec: null, mode: 'approval' });
});

document.getElementById('btn-create-back').addEventListener('click', () => {
  setCreateWizardStep('name');
  createNameInput.focus();
});

document.getElementById('btn-create-skip').addEventListener('click', () => {
  closeCreateCardWizard({ label: createNameInput.value.trim(), identityNsec: null, mode: 'link' });
});

document.getElementById('btn-create-finish').addEventListener('click', () => {
  const raw = createNsecInput.value.trim();
  let identityNsec = null;
  if (raw) {
    try {
      identityNsec = parseSecretKey(raw);
    } catch {
      createNsecError.textContent = t('create.wizard.nsec.invalid');
      createNsecError.classList.remove('hidden');
      return;
    }
  }
  closeCreateCardWizard({ label: createNameInput.value.trim(), identityNsec, mode: 'link' });
});

// Enter advances the current step; Escape cancels without creating anything
createNameInput.addEventListener('keydown', e => {
  if (e.key === 'Enter') document.getElementById('btn-create-next').click();
  if (e.key === 'Escape') closeCreateCardWizard(null);
});
createNsecInput.addEventListener('keydown', e => {
  if (e.key === 'Enter') document.getElementById('btn-create-finish').click();
  if (e.key === 'Escape') closeCreateCardWizard(null);
});

async function promptCreateCard(btn) {
  // Card name, then the optional Nostr identity: Skip (or an empty field) →
  // fresh anonymous keypair; Cancel at any point → abort creation.
  const input = await openCreateCardWizard();
  if (!input) return;

  btn.disabled    = true;
  btn.textContent = t('status.creating');
  try {
    await createCard(input.label || t('dialog.create.default'), null, input.identityNsec, input.mode || 'link');
  } catch (err) {
    alert(t('alert.create.failed', { error: err.message }));
  } finally {
    btn.disabled    = false;
    btn.textContent = btn.id === 'btn-new-card' ? t('cards.btn.new') : t('setup.btn.create');
  }
}

async function createCard(label, prefillFields = null, identityNsec = null, mode = 'link') {
  const approvalMode = mode === 'approval';
  // Approval cards always get a fresh key pair — an imported personal nsec
  // would link the card to the owner's real identity (docs/approval-sharing.md,
  // "Card identity"). The wizard already skips the nsec step for this mode;
  // this guard covers the other call paths (e.g. v1 backup import).
  const { nsec, npub } = (identityNsec && !approvalMode)
    ? { nsec: identityNsec, npub: derivePublicKey(identityNsec) }
    : generateKeypair();
  const aesKey  = await generateKey();
  const keyFrag = await keyToFragment(aesKey);
  const id      = generateRandom(8).toLowerCase();
  const relays  = [...DEFAULT_RELAYS];

  // Do NOT prefill FN with the card label — the label is a local-only
  // nickname, while FN is the contact's real full name (a separate thing
  // from First/Last name). The editor enforces FN via save validation.
  // Approval cards carry &invite=1 in the vCard SOURCE field so the canonical
  // URL opens the approval flow instead of the key-entry screen.
  const fields    = prefillFields
    ? { ...prefillFields, sourceUrl: canonicalUrl(id, npub, relays, approvalMode) }
    : { fn: '',           sourceUrl: canonicalUrl(id, npub, relays, approvalMode) };
  const vcardText = buildVCard(fields);
  const blob      = await encryptVCard(vcardText, aesKey);

  if (approvalMode) {
    const selfCk = approval.conversationKeyFor(nsec, npub);
    const stateContent = approval.encryptPayload(selfCk, {
      v: approval.PAYLOAD_VERSION,
      cardId: id,
      key: keyFrag,
      keyVersion: 1,
      approved: [],
      revoked: [],
    });
    const stateResults = await publishOwnerState(relays, nsec, id, stateContent);
    if (!stateResults.some(result => result.ok)) {
      throw new Error(t('access.status.ownerStateCreateFailed'));
    }
  }

  const createdAt = Math.floor(Date.now() / 1000);
  const results = await publishCard(relays, nsec, id, blob, createdAt);
  const nsecHex = bytesToHex(nsec);
  const cards   = getCards();
  // nsec stored as hex — never in bech32; never logged
  const card = { id, label, nsec: nsecHex, npub, key: keyFrag, relays };
  if (approvalMode) {
    Object.assign(card, {
      mode: 'approval',
      keyVersion: 1,
      approved: [],
      revoked: [],
      ignored: [],
    });
  }
  cards.push(card);
  saveCards(cards);

  localStorage.setItem(STORAGE_KEYS.relayStatus(id), JSON.stringify(results));
  if (prefillFields) {
    // Store fields with timestamp
    const fieldsWithTs = { ...fields, __relayTs: createdAt * 1000 };
    localStorage.setItem(STORAGE_KEYS.fields(id), JSON.stringify(fieldsWithTs));
  }

  activeCardId = id;
  if (!prefillFields) {
    go(`/editor/${id}`);
  }
}

// ---------------------------------------------------------------------------
// Save (encrypt + publish)
// ---------------------------------------------------------------------------

// Debounced: rapid clicks coalesce into one relay publish with the latest
// form state (the disabled flag alone only prevented concurrent publishes,
// not click-mashing straight after a completed save).
const debouncedSave = debounce(cardId => { if (cardId === activeCardId) return saveCard(); }, 300);
document.getElementById('btn-save').addEventListener('click', () => debouncedSave(activeCardId));

async function saveCard() {
  const btn    = document.getElementById('btn-save');
  const status = document.getElementById('save-status');

  const cardId = activeCardId;
  if (!cardId) return;
  let card = getCard(cardId);
  if (!card) return;
  if (card.mode === 'approval' && card.rotationPending) {
    status.textContent = t('access.status.rotationPendingGeneric');
    status.className = 'status-msg error';
    return;
  }

  // Read the form before any await — the user may navigate away meanwhile.
  const fields = readFields();
  if (!fields.fn.trim()) {
    status.textContent = t('status.fn.required');
    status.className   = 'status-msg error';
    return;
  }

  // Read updated card name
  const newCardName = (document.getElementById('card-name')?.value || '').trim() || card.label;

  btn.disabled       = true;
  status.textContent = t('status.publishing');
  status.className   = 'status-msg';

  // Pin what is being saved — the form must not be re-rendered from here on
  const shown     = editorShown;
  const submitted = editorSnapshot();
  editorBaseline  = null;

  try {
    // Never publish over a version from another device without asking
    const readable = await pullLatestFields(card);
    const latest   = readJson(STORAGE_KEYS.fields(cardId), null);
    const conflict = !readable ? 'dialog.save.unreadable'
      : latest && cardContent(latest) !== shown ? 'dialog.save.conflict'
      : null;
    if (conflict && !(await confirmReplace(card, conflict))) {
      status.textContent = '';
      return;
    }
    card = getCard(cardId); // may have been rotated or deleted while waiting
    if (!card || (card.mode === 'approval' && card.rotationPending)) {
      status.textContent = '';
      return;
    }

    const aesKey    = await importCardKey(card.key);
    const nsecBytes = hexToBytes(card.nsec);

    // Persist updated card name if changed
    if (newCardName !== card.label) {
      const cards = getCards();
      const idx   = cards.findIndex(c => c.id === cardId);
      if (idx >= 0) { cards[idx].label = newCardName; saveCards(cards); card.label = newCardName; }
    }

    fields.sourceUrl  = canonicalUrl(cardId, card.npub, card.relays, card.mode === 'approval');
    const vcardText   = buildVCard(fields);
    const blob        = await encryptVCard(vcardText, aesKey);

    const createdAt = Math.floor(Date.now() / 1000);
    const results   = await publishCard(card.relays, nsecBytes, cardId, blob, createdAt);

    // Cache with the event's own timestamp so the editor refresh compares like with like
    const fieldsWithTs = { ...fields, __relayTs: createdAt * 1000 };
    localStorage.setItem(STORAGE_KEYS.fields(cardId), JSON.stringify(fieldsWithTs));
    localStorage.setItem(STORAGE_KEYS.relayStatus(cardId), JSON.stringify(results));
    // Unless the editor was reopened meanwhile, the form now holds this version
    if (editorBaseline === null) {
      editorShown    = cardContent(fields);
      editorBaseline = submitted;
    }

    const allOk = results.every(r => r.ok);
    const okCount = results.filter(r => r.ok).length;
    if (okCount === 0) {
      status.textContent = t('status.publish.failed', { error: t('status.publish.noRelay') });
      status.className   = 'status-msg error';
      return;
    }
    status.textContent = allOk
      ? t('status.published.all',     { ok: okCount, total: results.length })
      : t('status.published.partial', { ok: okCount, total: results.length });
    status.className = allOk ? 'status-msg success' : 'status-msg';

    // Update relay badges in card list (if shown)
    setTimeout(() => { status.textContent = ''; }, 4000);
  } catch (err) {
    status.textContent = t('status.publish.failed', { error: err.message });
    status.className   = 'status-msg error';
  } finally {
    btn.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// Delete card
// ---------------------------------------------------------------------------

document.getElementById('btn-delete-card').addEventListener('click', async () => {
  if (!activeCardId) return;
  const card = getCard(activeCardId);
  if (!card) return;

  if (!(await openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t('dialog.delete.confirm', { label: card.label }),
    confirmLabel: t('editor.btn.delete'),
  }))) return;

  const btn = document.getElementById('btn-delete-card');
  btn.disabled  = true;
  btn.textContent = t('status.deleting');

  // Publish NIP-09 deletion requests and verify per relay that the card is
  // really no longer served (one retry per relay that still has it). Deletion
  // on Nostr is a request, not a guarantee — relays that verifiably keep
  // serving the event are reported to the user instead of failing silently.
  let results = [];
  try {
    const nsecBytes = hexToBytes(card.nsec);
    results = await deleteCardVerified(card.relays, nsecBytes, activeCardId);
  } catch (err) {
    reportError(err, 'app.delete-card');
  }

  // Removing the card also discards its signing key, so ask first when no
  // relay received the request — it could never be sent again.
  const sent = results.some(r => r.accepted);
  if (!sent && !(await openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t('dialog.delete.unsent.confirm', { label: card.label }),
    confirmLabel: t('editor.btn.delete'),
  }))) {
    btn.disabled    = false;
    btn.textContent = t('editor.btn.delete');
    return;
  }
  // One line per outcome; relays that accepted and verifiably dropped the card
  // (or never served it) need none.
  const notices = [
    ['alert.delete.partial',     r => r.accepted && !r.deleted],
    ['alert.delete.unsent',      r => sent && !r.accepted && !r.verified],
    ['alert.delete.unconfirmed', r => r.accepted && r.deleted && !r.verified],
  ].flatMap(([message, matches]) => {
    const relays = results.filter(matches).map(r => r.relay);
    return relays.length ? [t(message, { relays: relays.join(', ') })] : [];
  });
  const remaining = getCards().filter(c => c.id !== activeCardId);
  saveCards(remaining);
  addDeletedCard(card.id);

  // Clean up all localStorage entries related to this card
  // (connectionFields are keyed by connection id — they are cleaned up by
  // removeConnection, not here.)
  localStorage.removeItem(STORAGE_KEYS.fields(activeCardId));
  localStorage.removeItem(STORAGE_KEYS.relayStatus(activeCardId));
  localStorage.removeItem(STORAGE_KEYS.trust(activeCardId)); // legacy format
  localStorage.removeItem(STORAGE_KEYS.trust(`${card.npub}:${activeCardId}`));

  activeCardId = null;
  btn.disabled    = false;
  btn.textContent = t('editor.btn.delete');

  if (notices.length) alert(notices.join('\n\n'));

  // Refresh the sync snapshot so another device pulling a stale copy doesn't
  // re-import (and re-publish) the deleted card. Fire-and-forget: the push
  // must not block the deletion UI, and a failure only leaves the previous
  // snapshot in place until the next manual push.
  (async () => {
    const identity = await getSyncIdentity();
    if (identity) {
      pushSyncSnapshot().catch(err => reportError(err, 'app.sync-push-after-delete'));
    }
  })();

  go(remaining.length === 0 ? '/setup' : '/cards');
});

// ---------------------------------------------------------------------------
// Key rotation
// ---------------------------------------------------------------------------

document.getElementById('btn-switch-mode').addEventListener('click', async () => {
  const cardId = activeCardId;
  if (!cardId) return;
  const card = getCard(cardId);
  if (!card || card.mode === 'approval') return;

  // Warn: switching to approval mode invalidates all existing share links,
  // saved links, and paired connections. Switching back is not supported.
  if (!(await openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t('dialog.switchMode.confirm', { label: card.label }),
    confirmLabel: t('share.btn.switchMode'),
    okClass:      'btn btn-primary',
  }))) return;
  if (activeCardId !== cardId || getCard(cardId)?.mode === 'approval') return;

  const btn    = document.getElementById('btn-switch-mode');
  const status = document.getElementById('save-status');
  btn.disabled = true;
  status.textContent = t('status.switchingMode');
  status.className   = 'status-msg';

  try {
    // Read before changing anything: if a relay can't be read, the card must
    // stay in link mode. State already there means another device switched
    // this card — keep its access lists and rotate from it.
    let remote = null;
    try {
      remote = await recoverApprovalState(card.relays, card.npub, cardId, hexToBytes(card.nsec));
    } catch (err) {
      if (err.code !== 'no-owner-state') throw err;
    }
    if (!(await pullLatestFields(card, [card.key, remote?.key]))
        && !(await confirmReplace(card, 'dialog.save.unreadable'))) {
      status.textContent = '';
      return;
    }
    const fields = readJson(STORAGE_KEYS.fields(cardId), null);
    if (!fields || typeof fields !== 'object') throw new Error(t('status.rotate.no.fields'));

    const newKeyFrag = await keyToFragment(await generateKey());
    const state = remote || {
      mode: 'approval', key: newKeyFrag, keyVersion: 1,
      approved: [], revoked: [], ignored: [],
    };
    // Save the key and retry record before any relay can accept new ciphertext.
    const stored = mutateCard(cardId, current => Object.assign(current, state, {
      rotationPending: {
        keyVersion: state.keyVersion, revokedPub: null, needsFreshKey: !!remote,
        startedAt: new Date().toISOString(),
      },
    }));
    if (!stored) throw new Error(t('access.status.rotationFailed', { error: 'card not found' }));
    localStorage.removeItem(STORAGE_KEYS.trust(cardId));
    localStorage.removeItem(STORAGE_KEYS.trust(`${card.npub}:${cardId}`));
    const completed = await runApprovalRotation(cardId);
    if (completed) setRotationStatus(cardId, t('status.switchedMode'));
  } catch (err) {
    reportError(err, 'app.switch-mode');
    setRotationStatus(cardId, t('status.switchMode.failed', { error: err.message }), true);
  } finally {
    btn.disabled = false;
    // Not openEditor(): it would replace the error shown above.
    const current = getCard(cardId);
    if (activeCardId === cardId && current) showModeButtons(current);
  }
});

document.getElementById('btn-rotate-key').addEventListener('click', async () => {
  // In link mode, rotation breaks already-paired contacts and shared links
  // on recipient devices — their stored peerKey/link URL keeps the old key, so
  // opening the card fails with "Decryption failed" and the paired badge stays
  // on a contact that can no longer be opened. No channel exists to push the
  // new key to peers; recipients must re-pair or receive the new link.
  if (!activeCardId) return;
  const card = getCard(activeCardId);
  if (!card) return;
  if (card.mode === 'approval') {
    if (!card.rotationPending && !(await openConfirmModal({
      title:        t('dialog.confirm.generic.title'),
      body:         t('dialog.approval.rotate.confirm', { label: card.label }),
      confirmLabel: t('share.btn.rotate'),
    }))) return;
    const btn = document.getElementById('btn-rotate-key');
    btn.disabled = true;
    try {
      await runApprovalRotation(card.id);
    } finally {
      btn.disabled = false;
    }
    return;
  }

  if (!(await openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t('dialog.rotate.confirm', { label: card.label }),
    confirmLabel: t('share.btn.rotate'),
  }))) return;

  const btn    = document.getElementById('btn-rotate-key');
  const status = document.getElementById('save-status');
  btn.disabled       = true;
  status.textContent = t('status.rotating');
  status.className   = 'status-msg';

  try {
    // Republish the newest version, not a cache another device has moved past
    if (!(await pullLatestFields(card)) && !(await confirmReplace(card, 'dialog.save.unreadable'))) {
      status.textContent = '';
      return;
    }

    // Generate a fresh AES key
    const newAesKey  = await generateKey();
    const newKeyFrag = await keyToFragment(newAesKey);

    // Re-encrypt the current cached fields with the new key
    const nsecBytes  = hexToBytes(card.nsec);
    const fields     = readJson(STORAGE_KEYS.fields(card.id), null);

    if (!fields) {
      status.textContent = t('status.rotate.no.fields');
      status.className   = 'status-msg error';
      return;
    }

    fields.sourceUrl = canonicalUrl(card.id, card.npub, card.relays);
    const vcardText  = buildVCard(fields);
    const blob       = await encryptVCard(vcardText, newAesKey);

    // Re-publish with the same d-tag (NIP-33 replaces the old event on relays)
    const results = await publishCard(card.relays, nsecBytes, card.id, blob);
    localStorage.setItem(STORAGE_KEYS.relayStatus(card.id), JSON.stringify(results));

    // Keep the old key unless a relay holds the new version — otherwise the
    // old links would stay live while the app reports them as revoked.
    const okCount = results.filter(r => r.ok).length;
    if (okCount === 0) {
      status.textContent = t('status.rotate.unpublished');
      status.className   = 'status-msg error';
      return;
    }

    // Persist the new key; invalidate any stored recipient trust (stale sessions)
    const cards = getCards();
    const idx   = cards.findIndex(c => c.id === card.id);
    if (idx >= 0) { cards[idx].key = newKeyFrag; saveCards(cards); }
    localStorage.removeItem(STORAGE_KEYS.trust(card.id)); // legacy key format
    localStorage.removeItem(STORAGE_KEYS.trust(`${card.npub}:${card.id}`));

    const allOk = okCount === results.length;
    status.textContent = t(allOk ? 'status.rotated.all' : 'status.rotated.partial',
      { ok: okCount, total: results.length });
    status.className = allOk ? 'status-msg success' : 'status-msg';

    // Open share modal so the owner can immediately copy the new link
    openShareModal({ ...card, key: newKeyFrag });

    setTimeout(() => { status.textContent = ''; }, 6000);
  } catch (err) {
    status.textContent = t('status.rotate.failed', { error: err.message });
    status.className   = 'status-msg error';
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// Share modal
// ---------------------------------------------------------------------------

document.getElementById('btn-open-share').addEventListener('click', () => {
  if (!activeCardId) return;
  const card = getCard(activeCardId);
  if (card) openShareModal(card);
});

function openShareModalForCard(card) {
  openShareModal(card);
}

function openShareModal(card) {
  const naddr  = naddrEncode(card.npub, card.id, card.relays);
  // Single derivation point for share output — approval cards yield only the
  // invite link, never the AES key (covered by tests/security-tests.js).
  const output = approval.shareOutputForCard(card, location.origin, CARD_PATH, naddr);
  const isApproval = output.mode === 'approval';

  document.getElementById('share-label').textContent = card.label;
  document.getElementById('share-url-label').textContent = isApproval
    ? t('share.modal.invite.label')
    : t('share.modal.url.label');
  document.getElementById('share-url').value = output.url;
  document.getElementById('share-warning-link').classList.toggle('hidden', isApproval);
  document.getElementById('share-warning-approval').classList.toggle('hidden', !isApproval);
  document.getElementById('share-approval-note').classList.toggle('hidden', !isApproval);
  // Key-bearing outputs (compact, auto-download, split fields) exist only for
  // link-mode cards — an approval card's share output must never contain the key.
  document.getElementById('share-linkmode-fields').classList.toggle('hidden', isApproval);

  if (!isApproval) {
    document.getElementById('dl-url').value = buildDownloadUrl(card);
    // Compact link: naddr + key with no web address — the web part is only a
    // viewer, so the pair alone identifies the card. Pasting it under Contacts
    // resolves it on this origin; it cannot be opened in a browser directly.
    const keyFrag = card.key;
    document.getElementById('share-compact').value = `${naddr}#${keyFrag}`;
    // Split-sharing fields: the base link (no #key) and the key on its own, for
    // sending the two parts through different channels (e.g. email + Signal).
    document.getElementById('share-url-base').value = output.url.split('#')[0];
    document.getElementById('share-key').value      = keyFrag;
  }
  document.getElementById('modal-share').classList.remove('hidden');

  const qrContainer = document.getElementById('qr-container');
  qrContainer.innerHTML = '';
  renderQR(qrContainer, output.url);
}

document.getElementById('btn-copy-url').addEventListener('click', async () => {
  const url = document.getElementById('share-url').value;
  try { await navigator.clipboard.writeText(url); } catch { /* fallback: select */ }
  const btn = document.getElementById('btn-copy-url');
  btn.textContent = t('btn.copied');
  setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
});

document.getElementById('btn-copy-dl-url').addEventListener('click', async () => {
  const url = document.getElementById('dl-url').value;
  try { await navigator.clipboard.writeText(url); } catch { /* fallback: select */ }
  const btn = document.getElementById('btn-copy-dl-url');
  btn.textContent = t('btn.copied');
  setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
});

document.getElementById('btn-copy-base-url').addEventListener('click', async () => {
  const url = document.getElementById('share-url-base').value;
  try { await navigator.clipboard.writeText(url); } catch { /* fallback: select */ }
  const btn = document.getElementById('btn-copy-base-url');
  btn.textContent = t('btn.copied');
  setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
});

document.getElementById('btn-copy-key').addEventListener('click', async () => {
  const key = document.getElementById('share-key').value;
  try { await navigator.clipboard.writeText(key); } catch { /* fallback: select */ }
  const btn = document.getElementById('btn-copy-key');
  btn.textContent = t('btn.copied');
  setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
});

document.getElementById('btn-copy-compact').addEventListener('click', async () => {
  const compact = document.getElementById('share-compact').value;
  try { await navigator.clipboard.writeText(compact); } catch { /* fallback: select */ }
  const btn = document.getElementById('btn-copy-compact');
  btn.textContent = t('btn.copied');
  setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
});

document.getElementById('btn-modal-close').addEventListener('click', () => {
  document.getElementById('modal-share').classList.add('hidden');
});

document.getElementById('btn-save-qr').addEventListener('click', () => {
  const img = document.querySelector('#qr-container img');
  if (!img) return;
  const label = document.getElementById('share-label').textContent || 'qr';
  const a = document.createElement('a');
  a.href     = img.src;
  a.download = `share-qr-${label.replace(/\s+/g, '-').toLowerCase()}.png`;
  a.click();
});

document.getElementById('modal-share').addEventListener('click', e => {
  if (e.target === e.currentTarget) e.currentTarget.classList.add('hidden');
});

// ---------------------------------------------------------------------------
// Access requests (approval-mode cards) — docs/approval-sharing.md "Approve"
// ---------------------------------------------------------------------------

document.getElementById('btn-access-requests').addEventListener('click', () => openAccessModal());
document.getElementById('btn-access-close').addEventListener('click', () => {
  accessModalGeneration++;
  accessModalCardId = null;
  document.getElementById('modal-access').classList.add('hidden');
});
document.getElementById('modal-access').addEventListener('click', e => {
  if (e.target === e.currentTarget) {
    accessModalGeneration++;
    accessModalCardId = null;
    e.currentTarget.classList.add('hidden');
  }
});

function setAccessStatus(msg, isError = false) {
  const el = document.getElementById('access-status');
  el.textContent = msg;
  el.className = isError ? 'status-msg error' : 'status-msg';
}

let accessModalGeneration = 0;
let accessModalCardId = null;

/** Persist a mutation on a card by id, independent of the currently open editor. */
function mutateCard(cardId, mutate) {
  const cards = getCards();
  const idx = cards.findIndex(c => c.id === cardId);
  if (idx < 0) return null;
  mutate(cards[idx]);
  saveCards(cards);
  return cards[idx];
}

async function openAccessModal() {
  const card = getCard(activeCardId);
  if (!card || card.mode !== 'approval') return;
  const generation = ++accessModalGeneration;
  accessModalCardId = card.id;
  document.getElementById('access-label').textContent = card.label;
  document.getElementById('access-requests-list').innerHTML = '';
  document.getElementById('access-approved-list').innerHTML = '';
  document.getElementById('access-empty').classList.add('hidden');
  setAccessStatus('');
  document.getElementById('modal-access').classList.remove('hidden');

  // The card code — the owner reads these words out so the requester can
  // verify the card (protects the requester from a swapped invite link).
  const cardCode = await approval.verificationCode(card.npub);
  if (generation !== accessModalGeneration) return;
  document.getElementById('access-card-code').textContent = cardCode.join(' ');

  renderApprovedList(card);
  await refreshAccessRequests(card, generation);
}

function renderApprovedList(card) {
  if (accessModalCardId !== card.id) return;
  const listEl = document.getElementById('access-approved-list');
  listEl.innerHTML = '';
  const pendingPanel = document.getElementById('access-rotation-pending');
  const pending = card.rotationPending;
  pendingPanel.classList.toggle('hidden', !pending);
  if (pending) {
    const revokedEntry = (card.revoked || []).find(entry => entry.pub === pending.revokedPub);
    document.getElementById('access-rotation-pending-message').textContent = pending.revokedPub
      ? t('access.status.rotationPending', { name: revokedEntry?.name || t('access.rotation.unknownPerson') })
      : t('access.status.rotationPendingGeneric');
    document.getElementById('btn-access-rotation-retry').onclick = () => runApprovalRotation(card.id);
  }
  const approved = card.approved || [];
  if (!approved.length) {
    listEl.innerHTML = `<p class="muted">${htmlEscape(t('access.approved.empty'))}</p>`;
    return;
  }
  for (const entry of approved) {
    const row = document.createElement('div');
    row.className = 'saved-link-row';
    const nameEl = document.createElement('span');
    nameEl.className = 'saved-link-label';
    nameEl.textContent = entry.name || '—'; // untrusted input — textContent only
    const dateEl = document.createElement('span');
    dateEl.className = 'saved-link-date';
    dateEl.textContent = formatDate(entry.approvedAt);
    const statusEl = document.createElement('span');
    statusEl.className = 'status-msg';
    const resendBtn = document.createElement('button');
    resendBtn.className = 'btn btn-ghost btn-sm';
    resendBtn.textContent = t('access.btn.resend');
    resendBtn.addEventListener('click', () => resendApprovalGrant(card.id, entry.pub, resendBtn, statusEl));
    const revokeBtn = document.createElement('button');
    revokeBtn.className = 'btn btn-danger btn-sm';
    revokeBtn.textContent = t('access.btn.revoke');
    revokeBtn.disabled = !!pending;
    revokeBtn.addEventListener('click', () => beginApprovalRevocation(card.id, entry.pub, revokeBtn));
    row.appendChild(nameEl);
    row.appendChild(dateEl);
    row.appendChild(resendBtn);
    row.appendChild(revokeBtn);
    row.appendChild(statusEl);
    listEl.appendChild(row);
  }
}

function setRotationStatus(cardId, message, isError = false) {
  const status = document.getElementById('save-status');
  if (activeCardId === cardId) {
    status.textContent = message;
    status.className = isError ? 'status-msg error' : 'status-msg';
  }
  if (accessModalCardId === cardId) setAccessStatus(message, isError);
}

async function nextRotationTimestamp(after) {
  const deadline = Date.now() + 30_000;
  let nowSec = Math.floor(Date.now() / 1000);
  while (nowSec <= after) {
    if (Date.now() >= deadline) throw new Error(t('access.status.timestampFailed'));
    await new Promise(resolve => setTimeout(resolve, 100));
    nowSec = Math.floor(Date.now() / 1000);
  }
  return nowSec;
}

async function beginApprovalRevocation(cardId, pubkey, button) {
  const card = getCard(cardId);
  if (!card || card.mode !== 'approval' || card.rotationPending) return;
  const person = (card.approved || []).find(entry => entry.pub === pubkey);
  if (!person) return;
  if (!(await openConfirmModal({
    title: t('dialog.confirm.generic.title'),
    body: t('dialog.approval.revoke.confirm', { name: person.name || pubkey.slice(0, 12) }),
    confirmLabel: t('access.btn.revoke'),
    okClass: 'btn btn-danger',
  }))) return;
  await runApprovalRotation(cardId, pubkey, button);
}

async function runApprovalRotation(cardId, revokePub = null, triggerButton = null) {
  let localRotationStarted = false;
  const retryButton = document.getElementById('btn-access-rotation-retry');
  if (triggerButton) triggerButton.disabled = true;
  if (accessModalCardId === cardId) retryButton.disabled = true;

  try {
    const card = getCard(cardId);
    if (!card || card.mode !== 'approval') throw new Error(t('access.status.rotationFailed', { error: 'card not found' }));
    setRotationStatus(cardId, t('access.status.fetchingState'));

    const latestState = await fetchOwnerState(card.relays, card.npub, card.id);
    // A mode switch can be interrupted before its first owner state exists.
    // Reuse its durable key rather than treating this as a new rotation.
    if (!latestState && card.rotationPending?.keyVersion === 1
        && card.keyVersion === 1 && !card.rotationPending.needsFreshKey) {
      const event = await fetchCard(card.relays, card.npub, card.id);
      const fields = readJson(STORAGE_KEYS.fields(cardId), null);
      if (!fields || typeof fields !== 'object') throw new Error(t('status.rotate.no.fields'));
      pushSyncSnapshot().catch(err => reportError(err, 'app.sync-push-after-switch-start'));
      await publishPendingApprovalRotation(card, event?.created_at || 0, fields);
      const switched = mutateCard(cardId, current => { delete current.rotationPending; });
      if (!switched) throw new Error(t('access.status.rotationFailed', { error: 'card not found' }));
      renderApprovedList(switched);
      setRotationStatus(cardId, t('access.status.rotationComplete'));
      pushSyncSnapshot().catch(err => reportError(err, 'app.sync-push-after-switch'));
      return true;
    }
    if (!latestState) throw new Error(t('access.status.ownerStateMissing'));

    const nsecBytes = hexToBytes(card.nsec);
    const selfCk = approval.conversationKeyFor(nsecBytes, card.npub);
    const payload = approval.decryptPayload(selfCk, latestState.content);
    if (!payload
        || payload.v !== approval.PAYLOAD_VERSION
        || (payload.cardId !== undefined && payload.cardId !== card.id)
        || typeof payload.key !== 'string'
        || !/^[A-Za-z0-9_-]{43}$/.test(payload.key)
        || !Number.isSafeInteger(payload.keyVersion)
        || payload.keyVersion < 1
        || !Array.isArray(payload.approved)
        || !Array.isArray(payload.revoked)) {
      throw new Error(t('access.status.ownerStateInvalid'));
    }

    const remoteFields = approval.approvalFieldsFromBackup({ ...payload, mode: 'approval' });
    if (remoteFields.approved.length !== payload.approved.length
        || remoteFields.revoked.length !== payload.revoked.length) {
      throw new Error(t('access.status.ownerStateInvalid'));
    }
    await fragmentToKey(payload.key);

    if (!card.rotationPending && payload.keyVersion < card.keyVersion) {
      throw new Error(t('access.status.stateBehind'));
    }

    // Re-encrypt the newest card version. On a retry the relays may still hold
    // one under the replaced key, which is expected and must not block it.
    if (!(await pullLatestFields(card, [payload.key, card.key])) && !card.rotationPending
        && !(await confirmReplace(card, 'dialog.save.unreadable'))) {
      setRotationStatus(cardId, '');
      return false;
    }

    const remoteState = {
      mode: 'approval',
      key: payload.key,
      keyVersion: payload.keyVersion,
      approved: remoteFields.approved,
      revoked: remoteFields.revoked,
      ignored: card.ignored || [],
    };
    const merged = approval.mergeApprovalState(card, remoteState);
    if (!merged) throw new Error(t('access.status.ownerStateInvalid'));
    const working = { ...card, ...merged };

    let pending = working.rotationPending;
    if (revokePub) {
      const normalizedPub = revokePub.toLowerCase();
      if (pending && !working.revoked.some(entry => entry.pub === normalizedPub)) {
        throw new Error(t('access.status.finishPendingFirst'));
      }
      if (!pending) {
        const approvedEntry = working.approved.find(entry => entry.pub === normalizedPub);
        if (!approvedEntry) throw new Error(t('access.status.personNotApproved'));
        working.approved = working.approved.filter(entry => entry.pub !== normalizedPub);
        working.revoked = [
          ...working.revoked,
          { pub: normalizedPub, revokedAt: new Date().toISOString(), name: approvedEntry.name },
        ];
      }
    }

    const fields = (() => {
      try { return JSON.parse(localStorage.getItem(STORAGE_KEYS.fields(cardId)) || 'null'); }
      catch { return null; }
    })();
    if (!fields || typeof fields !== 'object') throw new Error(t('status.rotate.no.fields'));

    const needsNewKey = !pending
      || pending.needsFreshKey
      || pending.keyVersion < payload.keyVersion
      || (pending.keyVersion === payload.keyVersion && payload.key !== card.key);
    if (needsNewKey) {
      const newKey = await generateKey();
      working.key = await keyToFragment(newKey);
      working.keyVersion = Math.max(working.keyVersion, payload.keyVersion) + 1;
      pending = {
        keyVersion: working.keyVersion,
        revokedPub: revokePub?.toLowerCase() || pending?.revokedPub || null,
        needsFreshKey: false,
        startedAt: new Date().toISOString(),
      };
    } else if (pending.keyVersion !== working.keyVersion || typeof working.key !== 'string') {
      throw new Error(t('access.status.ownerStateInvalid'));
    }
    working.rotationPending = pending;

    const stored = mutateCard(cardId, current => Object.assign(current, working));
    if (!stored) throw new Error(t('access.status.rotationFailed', { error: 'card not found' }));
    localRotationStarted = true;
    localStorage.removeItem(STORAGE_KEYS.trust(cardId));
    localStorage.removeItem(STORAGE_KEYS.trust(`${stored.npub}:${cardId}`));
    renderApprovedList(stored);
    pushSyncSnapshot().catch(err => reportError(err, 'app.sync-push-after-approval-rotation-start'));

    await publishPendingApprovalRotation(stored, latestState.created_at, fields);

    const completed = mutateCard(cardId, current => { delete current.rotationPending; });
    if (!completed) throw new Error(t('access.status.rotationFailed', { error: 'card not found' }));
    renderApprovedList(completed);
    setRotationStatus(cardId, t('access.status.rotationComplete'));
    pushSyncSnapshot().catch(err => reportError(err, 'app.sync-push-after-approval-rotation'));
    return true;
  } catch (err) {
    reportError(err, 'app.approval-rotation');
    const current = getCard(cardId);
    if (current?.rotationPending) renderApprovedList(current);
    const message = localRotationStarted || current?.rotationPending
      ? t('access.status.rotationPendingError', { error: err.message })
      : err.message;
    setRotationStatus(cardId, message, true);
    return false;
  } finally {
    if (triggerButton) triggerButton.disabled = false;
    if (accessModalCardId === cardId) retryButton.disabled = false;
  }
}

async function publishPendingApprovalRotation(card, previousCreatedAt, fields) {
  const nsecBytes = hexToBytes(card.nsec);
  const nextTimestamp = async () => {
    previousCreatedAt = await nextRotationTimestamp(previousCreatedAt);
    return previousCreatedAt;
  };
  const selfCk = approval.conversationKeyFor(nsecBytes, card.npub);
  const stateContent = approval.encryptPayload(selfCk, {
    v: approval.PAYLOAD_VERSION,
    cardId: card.id,
    key: card.key,
    keyVersion: card.keyVersion,
    approved: card.approved || [],
    revoked: card.revoked || [],
  });

  setRotationStatus(card.id, t('access.status.publishingState'));
  let results = await publishOwnerState(card.relays, nsecBytes, card.id, stateContent, await nextTimestamp());
  if (!results.some(result => result.ok)) throw new Error(t('access.status.ownerStatePublishFailed'));

  const approved = card.approved || [];
  for (let i = 0; i < approved.length; i++) {
    const entry = approved[i];
    setRotationStatus(card.id, t('access.status.publishingGrants', { current: i + 1, total: approved.length }));
    const ck = approval.conversationKeyFor(nsecBytes, entry.pub);
    const tag = await approval.grantTag(ck, card.id);
    const content = approval.encryptPayload(ck, {
      v: approval.PAYLOAD_VERSION,
      cardId: card.id,
      key: card.key,
      keyVersion: card.keyVersion,
    });
    results = await publishGrant(card.relays, nsecBytes, tag, content, await nextTimestamp());
    if (!results.some(result => result.ok)) throw new Error(t('access.status.grantPending'));
  }

  fields.sourceUrl = canonicalUrl(card.id, card.npub, card.relays, true);
  const vcardText = buildVCard(fields);
  const aesKey = await importCardKey(card.key);
  const blob = await encryptVCard(vcardText, aesKey);
  setRotationStatus(card.id, t('access.status.publishingCard'));
  const cardCreatedAt = await nextTimestamp();
  results = await publishCard(card.relays, nsecBytes, card.id, blob, cardCreatedAt);
  localStorage.setItem(STORAGE_KEYS.relayStatus(card.id), JSON.stringify(results));
  if (!results.some(result => result.ok)) throw new Error(t('access.status.cardPending'));
  localStorage.setItem(STORAGE_KEYS.fields(card.id), JSON.stringify({ ...fields, __relayTs: cardCreatedAt * 1000 }));

  const revoked = card.revoked || [];
  for (let i = 0; i < revoked.length; i++) {
    const entry = revoked[i];
    setRotationStatus(card.id, t('access.status.publishingRevocations', { current: i + 1, total: revoked.length }));
    const ck = approval.conversationKeyFor(nsecBytes, entry.pub);
    const tag = await approval.grantTag(ck, card.id);
    results = await publishGrant(card.relays, nsecBytes, tag, '', await nextTimestamp());
    if (!results.some(result => result.ok)) throw new Error(t('access.status.revocationPending'));
  }
}

async function publishApprovalGrant(card, pubkey, conversationKey, { stateFirst = false, createdAt } = {}) {
  const nsecBytes = hexToBytes(card.nsec);
  const tag = await approval.grantTag(conversationKey, card.id);
  const content = approval.encryptPayload(conversationKey, {
    v: approval.PAYLOAD_VERSION,
    cardId: card.id,
    key: card.key,
    keyVersion: card.keyVersion || 1,
  });
  const selfCk = approval.conversationKeyFor(nsecBytes, card.npub);
  const stateContent = approval.encryptPayload(selfCk, {
    v: approval.PAYLOAD_VERSION,
    cardId: card.id,
    key: card.key,
    keyVersion: card.keyVersion || 1,
    approved: card.approved || [],
    revoked: card.revoked || [],
  });
  let grantResults;
  if (!stateFirst) grantResults = await publishGrant(card.relays, nsecBytes, tag, content, createdAt);
  const stateResults = await publishOwnerState(card.relays, nsecBytes, card.id, stateContent, createdAt);
  const stateOk = stateResults.some(result => result.ok);
  if (stateFirst) {
    if (!stateOk) return { grantOk: false, stateOk: false };
    grantResults = await publishGrant(card.relays, nsecBytes, tag, content, createdAt);
  }
  return {
    grantOk: grantResults.some(result => result.ok),
    stateOk,
  };
}

async function resendApprovalGrant(cardId, pubkey, button, statusEl) {
  const card = getCard(cardId);
  if (!card || card.mode !== 'approval' || !(card.approved || []).some(entry => entry.pub === pubkey)) return;
  button.disabled = true;
  statusEl.textContent = t('access.status.approving');
  statusEl.className = 'status-msg';
  try {
    const nsecBytes = hexToBytes(card.nsec);
    const ck = approval.conversationKeyFor(nsecBytes, pubkey);
    const result = await publishApprovalGrant(card, pubkey, ck);
    statusEl.textContent = !result.grantOk
      ? t('access.status.grantPending')
      : result.stateOk
        ? t('access.status.approved')
        : t('access.status.statePending');
    statusEl.className = result.grantOk && result.stateOk ? 'status-msg success' : 'status-msg error';
  } catch (err) {
    reportError(err, 'app.access-resend');
    statusEl.textContent = t('access.status.failed');
    statusEl.className = 'status-msg error';
  } finally {
    button.disabled = false;
  }
}

async function refreshAccessRequests(card, generation) {
  const listEl = document.getElementById('access-requests-list');
  listEl.innerHTML = '';
  setAccessStatus(t('access.status.loading'));

  let events = [];
  try {
    events = await fetchRequests(card.relays, card.npub, card.id);
  } catch (err) {
    reportError(err, 'app.access-fetch');
  }
  if (generation !== accessModalGeneration) return;

  const nsecBytes = hexToBytes(card.nsec);
  const known = new Set([
    ...(card.approved || []).map(a => a.pub),
    ...(card.revoked || []).map(r => r.pub),
    ...(card.ignored || []),
  ]);

  let shown = 0;
  for (const ev of events) {
    if (known.has(ev.pubkey)) continue;
    // The name is NIP-44 encrypted to the card — decrypt and sanitize.
    // Undecryptable or empty names are dropped, not rendered.
    const ck = approval.conversationKeyFor(nsecBytes, ev.pubkey);
    const payload = approval.decryptPayload(ck, ev.content);
    const name = approval.sanitizeRequestName(payload?.name);
    if (!name) continue;
    shown++;
    listEl.appendChild(buildRequestRow(card, ev, name, ck));
  }
  document.getElementById('access-empty').classList.toggle('hidden', shown > 0);
  setAccessStatus('');
}

/** One pending request: name, six word inputs, Approve (gated) and Ignore. */
function buildRequestRow(card, ev, name, ck) {
  const row = document.createElement('div');
  row.className = 'card-panel';
  row.style.cssText = 'margin-top:0.75rem;padding:0.75rem';

  const nameEl = document.createElement('p');
  nameEl.style.cssText = 'font-weight:600;margin:0 0 0.5rem';
  nameEl.textContent = name; // untrusted — textContent only
  row.appendChild(nameEl);

  const label = document.createElement('p');
  label.className = 'muted';
  label.style.cssText = 'font-size:0.85rem;margin:0 0 0.25rem';
  label.textContent = t('access.request.code.label');
  row.appendChild(label);

  const inputs = [];
  const wordRow = document.createElement('div');
  wordRow.style.cssText = 'display:flex;flex-wrap:wrap;gap:4px';
  for (let i = 0; i < 6; i++) {
    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'dynamic-input';
    input.style.cssText = 'width:7rem;font-family:monospace';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.addEventListener('input', () => check());
    inputs.push(input);
    wordRow.appendChild(input);
  }
  row.appendChild(wordRow);

  const actions = document.createElement('div');
  actions.style.cssText = 'display:flex;gap:8px;margin-top:0.5rem;align-items:center;flex-wrap:wrap';

  const approveBtn = document.createElement('button');
  approveBtn.className = 'btn btn-primary btn-sm';
  approveBtn.textContent = t('access.btn.approve');
  approveBtn.disabled = true;

  const ignoreBtn = document.createElement('button');
  ignoreBtn.className = 'btn btn-ghost btn-sm';
  ignoreBtn.textContent = t('access.btn.ignore');

  const retryBtn = document.createElement('button');
  retryBtn.className = 'btn btn-ghost btn-sm hidden';
  retryBtn.textContent = t('access.btn.retry');

  const statusEl = document.createElement('span');
  statusEl.className = 'status-msg';

  actions.appendChild(approveBtn);
  actions.appendChild(ignoreBtn);
  actions.appendChild(retryBtn);
  actions.appendChild(statusEl);
  row.appendChild(actions);

  // Approve unlocks only when all six entered words match the requester's
  // code — a shown code or a checkbox would get clicked through, and
  // checking only some words lets an attacker grind a key matching those.
  const check = async () => {
    approveBtn.disabled = !(await approval.codeMatches(inputs.map(i => i.value), ev.pubkey));
  };

  const ui = { row, approveBtn, ignoreBtn, retryBtn, statusEl };
  approveBtn.addEventListener('click', () => approveRequest(card, ev, name, ck, ui));
  retryBtn.addEventListener('click', () => approveRequest(card, ev, name, ck, ui));
  ignoreBtn.addEventListener('click', () => ignoreRequest(card, ev, row));

  return row;
}

async function approveRequest(card, ev, name, ck, ui) {
  ui.approveBtn.disabled = true;
  ui.ignoreBtn.disabled = true;
  ui.retryBtn.classList.add('hidden');
  ui.statusEl.textContent = t('access.status.approving');
  ui.statusEl.className = 'status-msg';

  let approvalSaved = false;
  try {
    // Save locally first (owner intent), then publish grant + owner state.
    // Idempotent on retry: an already-approved pubkey is not added twice.
    const updated = mutateCard(card.id, c => {
      if (!(c.approved || []).some(a => a.pub === ev.pubkey)) {
        c.approved = [...(c.approved || []), { pub: ev.pubkey, name, approvedAt: new Date().toISOString() }];
      }
    });
    if (!updated) throw new Error('card not found');
    approvalSaved = true;
    renderApprovedList(updated);

    const result = await publishApprovalGrant(updated, ev.pubkey, ck);
    if (!result.grantOk) {
      // Never claim success when no relay accepted the grant — pending + retry.
      ui.statusEl.textContent = t('access.status.grantPending');
      ui.statusEl.className = 'status-msg error';
      ui.retryBtn.classList.remove('hidden');
      return;
    }

    if (!result.stateOk) {
      ui.statusEl.textContent = t('access.status.statePending');
      ui.statusEl.className = 'status-msg error';
      ui.retryBtn.classList.remove('hidden');
      return;
    }
    ui.statusEl.textContent = t('access.status.approved');
    ui.statusEl.className = 'status-msg success';
    ui.row.remove();
    if (!document.getElementById('access-requests-list').children.length) {
      document.getElementById('access-empty').classList.remove('hidden');
    }
  } catch (err) {
    reportError(err, 'app.access-approve');
    ui.statusEl.textContent = t('access.status.failed');
    ui.statusEl.className = 'status-msg error';
    if (approvalSaved) {
      ui.retryBtn.classList.remove('hidden');
    } else {
      ui.approveBtn.disabled = false;
      ui.ignoreBtn.disabled = false;
    }
  }
}

function ignoreRequest(card, ev, row) {
  mutateCard(card.id, c => {
    c.ignored = [...new Set([...(c.ignored || []), ev.pubkey])];
  });
  row.remove();
  if (!document.getElementById('access-requests-list').children.length) {
    document.getElementById('access-empty').classList.remove('hidden');
  }
}

// ---------------------------------------------------------------------------
// Inline card viewer
// ---------------------------------------------------------------------------

document.getElementById('btn-view-card').addEventListener('click', () => {
  if (!activeCardId) return;
  const card = getCard(activeCardId);
  if (card) showCardViewScreen(buildShareUrl(card), 'owner-preview');
});

document.getElementById('btn-verify-privacy').addEventListener('click', (e) => {
  if (!activeCardId) return;
  const card = getCard(activeCardId);
  if (!card) return;
  if (card.mode === 'approval') return;
  // Pass the share URL (which contains the #key) in the fragment — the query
  // string is transmitted to servers, the fragment never is.
  const proofUrl = `proof.html#url=${encodeURIComponent(buildShareUrl(card))}`;
  e.currentTarget.href = proofUrl;
});

document.getElementById('cv-btn-back').addEventListener('click', () => {
  go(activeCardId ? `/editor/${activeCardId}` : cvReturnRoute);
});

document.getElementById('cv-btn-back-error').addEventListener('click', () => {
  go(activeCardId ? `/editor/${activeCardId}` : cvReturnRoute);
});

// Pristine copy of the viewer card. Showing a card and clearing it both rewrite
// this subtree, so every view starts from a fresh clone.
const cvCardTemplate = document.getElementById('cv-screen-card').cloneNode(true);
let cvStopView = null; // stops the current view's timers and listeners
let cvViewSeq = 0;

/** Discard the current view: card contents, timers, listeners and the link. */
function resetCvView() {
  cvViewSeq++;
  cvStopView?.();
  cvStopView = null;
  cvLastLoad = null;
  const fresh = cvCardTemplate.cloneNode(true);
  applyTranslations(fresh);
  document.getElementById('cv-screen-card').replaceWith(fresh);
  document.getElementById('cv-btn-trusted').onclick = null;
  document.getElementById('cv-btn-public').onclick = null;
}

async function showCardViewScreen(url, mode) {
  resetCvView();
  const seq = cvViewSeq;
  cvLastLoad = { url, mode };
  showScreen('screen-card-view');

  // Reset inline viewer state (the card itself is already a fresh clone)
  document.getElementById('cv-screen-loading').classList.remove('hidden');
  document.getElementById('cv-screen-trust').classList.add('hidden');
  document.getElementById('cv-screen-error').classList.add('hidden');

  // Parse url
  const urlObj  = new URL(url);
  const naddr   = urlObj.searchParams.get('naddr');
  const fragment = urlObj.hash.slice(1);
  const isInvite = urlObj.searchParams.get('invite') === '1';

  if (!naddr || (!fragment && !isInvite)) {
    showCvError(t('error.invalidLink.title'), t('error.invalidLink.missingParams'));
    return;
  }

  let decoded;
  try { decoded = naddrDecode(naddr); } catch {
    showCvError(t('error.invalidLink.title'), t('error.invalidLink.malformedNaddr'));
    return;
  }

  // Same hardening as card.js: reject wrong-kind addresses and unsafe relay hints
  if (decoded.kind !== CARD_KIND) {
    showCvError(t('error.invalidLink.title'), t('error.invalidLink.malformedNaddr'));
    return;
  }
  const { pubkey, identifier: cardId } = decoded;
  const relays = (decoded.relays || []).filter(isValidRelayUrl);
  if (relays.length === 0) {
    showCvError(t('error.invalidLink.title'), t('error.invalidLink.noRelays'));
    return;
  }

  let aesKey;
  if (isInvite && mode === 'owner-preview') {
    const ownCard = getCards().find(card => card.npub === pubkey && card.id === cardId);
    if (!ownCard) {
      showCvError(t('error.invalidKey.title'), t('error.invalidKey.detail'));
      return;
    }
    try { aesKey = await fragmentToKey(ownCard.key); } catch {
      showCvError(t('error.invalidKey.title'), t('error.invalidKey.detail'));
      return;
    }
  } else if (isInvite) {
    // Approval-mode invite link: no key in the URL. Look up the local request
    // key, fetch the grant, and decrypt the AES key from it (same flow as
    // card.js openWithGrant). The key never appears in the address bar.
    const requests = readJson(STORAGE_KEYS.requests, {});
    const saved = requests[`${pubkey}:${cardId}`];
    if (!saved || typeof saved.nsec !== 'string') {
      showCvError(t('cv.error.invite.noRequest.title'), t('cv.error.invite.noRequest.detail'), false, url);
      return;
    }
    try {
      const nsec = hexToBytes(saved.nsec);
      const ck = approval.conversationKeyFor(nsec, pubkey);
      const tag = await approval.grantTag(ck, cardId);
      const grant = await fetchGrant(relays, pubkey, tag);
      if (!grant) {
        showCvError(t('cv.error.invite.waiting.title'), t('cv.error.invite.waiting.detail'), true, url);
        return;
      }
      if (grant.content === '') {
        showCvError(t('cv.error.invite.revoked.title'), t('cv.error.invite.revoked.detail'), false, url);
        return;
      }
      const payload = approval.decryptPayload(ck, grant.content);
      if (!payload || payload.cardId !== cardId || typeof payload.key !== 'string') {
        showCvError(t('cv.error.invite.grantInvalid.title'), t('cv.error.invite.grantInvalid.detail'), true);
        return;
      }
      aesKey = await fragmentToKey(payload.key);
    } catch {
      showCvError(t('cv.error.invite.grantInvalid.title'), t('cv.error.invite.grantInvalid.detail'), true);
      return;
    }
  } else {
    try { aesKey = await fragmentToKey(fragment); } catch {
      showCvError(t('error.invalidKey.title'), t('error.invalidKey.detail'));
      return;
    }
  }

  let event;
  try { event = await fetchCard(relays, pubkey, cardId); } catch {
    showCvError(t('error.network.title'), t('error.network.detail'), true);
    return;
  }
  if (!event) {
    showCvError(t('error.notFound.title'), t('error.notFound.detail'), true);
    return;
  }

  let vcardText;
  try { vcardText = await decryptVCard(event.content, aesKey); } catch {
    showCvError(t('error.decrypt.title'), t('error.decrypt.detail'));
    return;
  }

  // The user left, or opened another card, while this one was loading
  if (seq !== cvViewSeq) return;

  if (mode !== 'owner-preview') vcardText = toDisplayedVCard(vcardText);
  const fields = parseVCard(vcardText);

  if (mode === 'owner-preview') {
    renderCvCard(fields, vcardText, true, true);
  } else {
    // Trust keyed by pubkey:cardId — see card.js
    showCvTrustGate(`${pubkey}:${cardId}`, fields, vcardText, url, event.created_at);
  }
}

function showCvError(title, detail, retryable = false, inviteUrl = null) {
  document.getElementById('cv-screen-loading').classList.add('hidden');
  document.getElementById('cv-error-title').textContent  = title;
  document.getElementById('cv-error-detail').textContent = detail;

  // The invite page can request access and shows the verification words.
  document.getElementById('cv-btn-invite-page')?.remove();
  const parsedInvite = inviteUrl && parsePastedShareLink(inviteUrl);
  if (parsedInvite?.invite) {
    const safeInviteUrl = buildContactShareUrl(parsedInvite);
    const btn = document.createElement('button');
    btn.id        = 'cv-btn-invite-page';
    btn.className = 'btn btn-primary';
    btn.style.cssText = 'margin-top:1rem;margin-right:8px';
    btn.textContent = t('cv.error.invite.open');
    btn.addEventListener('click', () => location.assign(safeInviteUrl));
    document.getElementById('cv-btn-back-error').insertAdjacentElement('beforebegin', btn);
  }

  // Relay flakiness is the usual cause of the retryable errors — offer a retry
  // instead of a dead end (mirrors the retry button on card.html).
  document.getElementById('cv-btn-retry')?.remove();
  if (retryable && cvLastLoad) {
    const btn = document.createElement('button');
    btn.id        = 'cv-btn-retry';
    btn.className = 'btn btn-primary';
    btn.style.cssText = 'margin-top:1rem;margin-right:8px';
    btn.textContent = t('error.retry.btn');
    btn.addEventListener('click', () => showCardViewScreen(cvLastLoad.url, cvLastLoad.mode));
    document.getElementById('cv-btn-back-error').insertAdjacentElement('beforebegin', btn);
  }

  document.getElementById('cv-screen-error').classList.remove('hidden');
}

/** Last inline-viewer load attempt — lets the error screen offer a retry. */
let cvLastLoad = null;

function showCvTrustGate(trustId, fields, vcardText, shareUrl, eventCreatedAt) {
  const relayTs = eventCreatedAt ? new Date(eventCreatedAt * 1000).toISOString() : new Date().toISOString();
  // A paired contact is already listed as a connection.
  const save = () => { if (cvLastLoad?.mode !== 'connection') autoSaveLink(shareUrl, fields.fn, relayTs); };
  if (getTrust(trustId)) {
    save();
    renderCvCard(fields, vcardText, true, false);
    return;
  }
  document.getElementById('cv-screen-loading').classList.add('hidden');
  document.getElementById('cv-screen-trust').classList.remove('hidden');

  document.getElementById('cv-btn-trusted').onclick = () => {
    setTrust(trustId);
    save();
    document.getElementById('cv-screen-trust').classList.add('hidden');
    renderCvCard(fields, vcardText, true, false);
  };
  document.getElementById('cv-btn-public').onclick = () => {
    document.getElementById('cv-screen-trust').classList.add('hidden');
    renderCvCard(fields, vcardText, false, false);
  };
}

function autoSaveLink(url, label, relayTs) {
  const SAVED_KEY = STORAGE_KEYS.savedLinks;
  let links = [];
  try { links = JSON.parse(localStorage.getItem(SAVED_KEY) || '[]'); } catch {}
  const idx = links.findIndex(l => sameSharedCardUrl(l.url, url));
  const ts = relayTs || new Date().toISOString();
  if (idx >= 0) {
    // Same card, possibly re-shared with a new key/relay — keep the freshest link, don't duplicate.
    // updatedAt reflects the card's last change on the relays (event created_at), not the local
    // re-open time, so the contacts list shows when the owner actually republished.
    links[idx] = { ...links[idx], url, label: label || links[idx].label, updatedAt: ts };
  } else {
    links.push({ url, label: label || 'Contact', savedAt: new Date().toISOString(), updatedAt: ts });
  }
  try { localStorage.setItem(SAVED_KEY, JSON.stringify(links)); } catch {}
}

function renderCvCard(fields, vcardText, trusted, ownerPreview) {
  document.getElementById('cv-screen-loading').classList.add('hidden');
  // A public device must not get the contact's name into its title or history
  document.title = trusted
    ? t('page.title.card.loaded', { fn: fields.fn || t('cv.contact.fallback') })
    : t('page.title.card');

  const initials = makeInitials(fields.fn || '');
  document.getElementById('cv-contact-avatar').textContent = initials;
  document.getElementById('cv-contact-fn').textContent     = fields.fn || '';

  const firstTitle = Array.isArray(fields.title) ? fields.title[0] : fields.title;
  const firstOrg   = Array.isArray(fields.org)   ? fields.org[0]   : fields.org;
  const subtitle   = [firstTitle, firstOrg].filter(Boolean).join(' · ');
  const subtitleEl = document.getElementById('cv-contact-title-org');
  if (subtitleEl) {
    subtitleEl.textContent    = subtitle;
    subtitleEl.style.display  = subtitle ? '' : 'none';
  }

  const container = document.getElementById('cv-contact-fields');
  appendContactRows(container, fields, contactFieldRow, { typeLabel: type => t('field.type.' + type) });

  let cvDownloadTimer = null;
  const dlBtn = document.getElementById('cv-btn-download');
  if (trusted) {
    dlBtn.addEventListener('click', () => {
      downloadVcf(vcardText, fields.fn);
      if (!ownerPreview) {
        clearTimeout(cvDownloadTimer);
        cvDownloadTimer = setTimeout(() => cvKill('download'), 3000);
      }
    });
  } else {
    dlBtn.style.display = 'none';
  }

  const doneBtn = document.getElementById('cv-btn-done');
  if (!trusted && !ownerPreview) {
    doneBtn.classList.remove('hidden');
    doneBtn.addEventListener('click', () => cvKill('manual'));
    doneBtn.classList.add('btn-done-public');
    doneBtn.classList.remove('btn-secondary');
  }

  const saveLinkBtn = document.getElementById('cv-btn-save-link');
  const isInviteView = cvLastLoad?.url && new URL(cvLastLoad.url).searchParams.get('invite') === '1';
  if (trusted && !ownerPreview && cvLastLoad?.mode !== 'connection') {
    saveLinkBtn.classList.remove('hidden');
    saveLinkBtn.textContent = t('cv.btn.save.link.done');
    saveLinkBtn.disabled    = true;
  }

  // Copyable full link — saved contacts on trusted devices. The contact's URL
  // otherwise lives only in localStorage; this box lets the user re-share or
  // re-send it. Owner preview has the Share modal instead; public mode keeps
  // the box hidden, consistent with "nothing is saved on this device".
  // Invite links are never shown: they carry no secret and are identical for
  // everyone — copying one would not grant access.
  const copyBox = document.getElementById('cv-copy-link-box');
  if (copyBox) {
    copyBox.classList.add('hidden');
    if (trusted && !ownerPreview && !isInviteView && cvLastLoad?.url) {
      copyBox.classList.remove('hidden');
      document.getElementById('cv-card-full-url').value = cvLastLoad.url;
      document.getElementById('cv-btn-copy-full-url').onclick = async () => {
        const btn = document.getElementById('cv-btn-copy-full-url');
        try { await navigator.clipboard.writeText(cvLastLoad.url); } catch { /* fallback: select */ }
        btn.textContent = t('btn.copied');
        setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
      };
    }
  }

  if (!trusted) {
    document.getElementById('cv-public-mode-banner').classList.remove('hidden');
    const hint = document.querySelector('.cv-update-hint');
    if (hint) {
      // Hide the trusted-only bookmark instructions, keep the public warning
      hint.querySelectorAll('.update-hint-title, .update-hint-body:not(.public-warning)').forEach(el => {
        el.style.display = 'none';
      });
      const warning = hint.querySelector('.public-warning');
      if (warning) warning.classList.remove('hidden');
    }
  }

  let cvKillTimer = null, cvCountdownInterval = null;
  const onVisibility = () => { if (document.visibilityState === 'hidden') cvKill('tab-hidden'); };
  if (!trusted && !ownerPreview) {
    document.addEventListener('visibilitychange', onVisibility);
    const AUTO_KILL_MS = 5 * 60 * 1000;
    const killAt = Date.now() + AUTO_KILL_MS;
    const countdownEl = document.createElement('p');
    countdownEl.className = 'auto-clear-countdown muted';
    document.querySelector('.cv-card-actions:not(.card-actions-header)').appendChild(countdownEl);
    cvCountdownInterval = setInterval(() => {
      const rem = Math.max(0, killAt - Date.now());
      const m = Math.floor(rem / 60000), s = Math.floor((rem % 60000) / 1000);
      countdownEl.textContent = t('cv.countdown', { m, ss: String(s).padStart(2,'0') });
    }, 1000);
    cvKillTimer = setTimeout(() => cvKill('timeout'), AUTO_KILL_MS);
  }

  cvStopView = () => {
    document.removeEventListener('visibilitychange', onVisibility);
    clearTimeout(cvDownloadTimer);
    clearTimeout(cvKillTimer);
    clearInterval(cvCountdownInterval);
    vcardText = '';
  };

  function cvKill(reason) {
    resetCvView();
    document.title = t('page.title.index');
    const section = document.getElementById('cv-screen-card');
    const msgs = { manual: t('cv.kill.manual'), download: t('cv.kill.download'), 'tab-hidden': t('cv.kill.tab'), timeout: t('cv.kill.timeout') };
    section.innerHTML = `<div class="card-panel centered"><div style="font-size:3rem">🔒</div><h2>${htmlEscape(msgs[reason] || t('cv.kill.manual'))}</h2><p class="muted">${htmlEscape(t('cv.kill.detail'))}</p></div>`;
    section.classList.remove('hidden');
  }

  if (typeof window.qrcode !== 'undefined') {
    try {
      const qr = window.qrcode(0, 'L');
      qr.addData(vcardText);
      qr.make();
      const c = document.getElementById('cv-vcard-qr-container');
      if (c) c.innerHTML = qr.createSvgTag({ scalable: true, cellSize: 4, margin: 4 });
    } catch {}
  }

  document.getElementById('cv-screen-card').classList.remove('hidden');
}

// ---------------------------------------------------------------------------
// Relay manager (editor sidebar)
// ---------------------------------------------------------------------------

document.getElementById('relay-manager-toggle').addEventListener('click', () => {
  const body = document.getElementById('relay-manager-body');
  const icon = document.getElementById('relay-toggle-icon');
  const hidden = body.classList.toggle('hidden');
  icon.textContent = hidden ? '▼' : '▲';
});

document.getElementById('btn-add-relay').addEventListener('click', () => {
  const input = document.getElementById('relay-input');
  const url   = input.value.trim();
  const errEl = document.getElementById('relay-error');
  errEl.classList.add('hidden');

  if (!isValidRelayUrl(url)) {
    errEl.textContent = t('relay.error.invalid');
    errEl.classList.remove('hidden');
    return;
  }

  if (!activeCardId) return;
  const cards = getCards();
  const idx   = cards.findIndex(c => c.id === activeCardId);
  if (idx < 0) return;

  if (cards[idx].relays.includes(url)) {
    errEl.textContent = t('relay.error.duplicate');
    errEl.classList.remove('hidden');
    return;
  }

  cards[idx].relays.push(url);
  saveCards(cards);
  input.value = '';
  renderRelayManager();
});

function renderRelayManager() {
  if (!activeCardId) return;
  const card    = getCard(activeCardId);
  if (!card) return;

  const relays     = card.relays || [];
  const lastStatus = (() => {
    try { return JSON.parse(localStorage.getItem(STORAGE_KEYS.relayStatus(activeCardId)) || '[]'); } catch { return []; }
  })();
  const statusMap  = Object.fromEntries(lastStatus.map(r => [r.relay, r.ok]));

  const listEl = document.getElementById('relay-list');
  listEl.innerHTML = '';

  for (const relay of relays) {
    const row = document.createElement('div');
    row.className = 'relay-row';

    const statusClass = relay in statusMap
      ? (statusMap[relay] ? 'relay-status-badge--ok' : 'relay-status-badge--fail')
      : 'relay-status-badge--wait';
    const statusText = relay in statusMap ? (statusMap[relay] ? '✓' : '✗') : '—';

    const badge = document.createElement('span');
    badge.className   = `relay-status-badge ${statusClass}`;
    badge.textContent = statusText;

    const urlSpan = document.createElement('span');
    urlSpan.className   = 'relay-row-url';
    urlSpan.textContent = relay;
    urlSpan.title       = relay;

    const removeBtn = document.createElement('button');
    removeBtn.type      = 'button';
    removeBtn.className = 'btn btn-danger btn-sm';
    removeBtn.textContent = '✕';
    removeBtn.addEventListener('click', () => {
      const cards = getCards();
      const idx   = cards.findIndex(c => c.id === activeCardId);
      if (idx >= 0 && cards[idx].relays.length > 1) {
        cards[idx].relays = cards[idx].relays.filter(r => r !== relay);
        saveCards(cards);
        renderRelayManager();
      } else {
        alert(t('relay.error.minimum'));
      }
    });

    row.appendChild(badge);
    row.appendChild(urlSpan);
    row.appendChild(removeBtn);
    listEl.appendChild(row);
  }
}

// ---------------------------------------------------------------------------
// Back / Log out
// ---------------------------------------------------------------------------

document.getElementById('btn-back-cards').addEventListener('click', () => {
  go('/cards');
});

// Help — reachable from every screen; back returns to where you came from
document.getElementById('btn-help').addEventListener('click', () => {
  const current = location.hash.replace(/^#\/?/, '');
  if (current && current !== 'help') helpReturnRoute = '/' + current;
  go('/help');
});

document.getElementById('btn-help-back').addEventListener('click', () => {
  const target = (helpReturnRoute && helpReturnRoute !== '/help') ? helpReturnRoute : defaultRoute();
  helpReturnRoute = null;
  go(target);
});

document.getElementById('btn-back-to-cards').addEventListener('click', () => {
  go(savedBackTarget());
});

document.getElementById('btn-go-saved').addEventListener('click', () => {
  savedReturnRoute = '/cards';
  go('/saved');
});

document.getElementById('btn-go-saved-setup').addEventListener('click', () => {
  savedReturnRoute = '/setup';
  go('/saved');
});

// "Add by link" — go to Contacts and put the cursor straight into the paste box.
// Accepts full links and the compact form (naddr#key) — the web address is
// never needed; the card is fetched from Nostr via the naddr's relay hints.
function openPasteContact() {
  pendingPasteFocus  = true;
  savedReturnRoute    = getCards().length > 0 ? '/cards' : '/setup';
  go('/saved');
}

document.getElementById('btn-paste-link').addEventListener('click', openPasteContact);
document.getElementById('btn-paste-link-setup').addEventListener('click', openPasteContact);

document.getElementById('btn-clear-all').addEventListener('click', async () => {
  if (!(await openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t('dialog.logout.confirm'),
    confirmLabel: t('cards.btn.logout'),
  }))) return;
  clearAccountData();
  activeCardId = null;
  location.reload();
});

// ---------------------------------------------------------------------------
// Advanced menu (Sync, Backup, Restore, Log out)
// ---------------------------------------------------------------------------

function openAdvancedModal() {
  document.getElementById('modal-advanced').classList.remove('hidden');
}

document.getElementById('btn-advanced-setup').addEventListener('click', openAdvancedModal);
document.getElementById('btn-advanced-cards').addEventListener('click', openAdvancedModal);
document.getElementById('btn-advanced-saved').addEventListener('click', openAdvancedModal);

document.getElementById('btn-advanced-close').addEventListener('click', () => {
  document.getElementById('modal-advanced').classList.add('hidden');
});

document.getElementById('modal-advanced').addEventListener('click', e => {
  if (e.target === e.currentTarget) e.currentTarget.classList.add('hidden');
});

// ---------------------------------------------------------------------------
// Contacts screen — merged view of paired connections and plain saved links.
// Storage stays separate (e2e:connections / e2e:saved-links); a saved link
// pointing at an already-paired card is hidden so each contact appears once.
// ---------------------------------------------------------------------------

/** Badge marking a contact whose card is shared via approval mode. */
function buildApprovalBadge() {
  const badge = document.createElement('span');
  badge.className = 'relay-badge relay-badge--ok';
  badge.title = t('contacts.badge.approval.title');
  badge.textContent = t('contacts.badge.approval');
  return badge;
}

function renderSavedLinks() {
  const connections = getConnections();
  const links       = getSavedLinks();
  const container   = document.getElementById('saved-links-list');
  container.innerHTML = '';

  // Paired entry wins over a plain saved link for the same card
  const unpairedLinks = links.filter(link => {
    const naddr = extractNaddrFromUrl(link.url);
    return !naddr || !connections.some(c => sameCardAddress(c.peerNaddr, naddr));
  });

  if (connections.length === 0 && unpairedLinks.length === 0) {
    container.innerHTML = `<p class="muted">${htmlEscape(t('saved.empty'))}</p>`;
    return;
  }

  for (const conn of connections) renderConnectionRow(container, conn);

  for (const link of unpairedLinks) {
    const row = document.createElement('div');
    row.className = 'saved-link-row';

    const saved = formatDate(link.updatedAt || link.savedAt);

    const info = document.createElement('div');
    info.className = 'saved-link-info';
    const titleEl = document.createElement('div');
    titleEl.className = 'saved-link-title';
    const nameEl = document.createElement('span');
    nameEl.className   = 'saved-link-label';
    nameEl.textContent = link.label || 'Contact';
    titleEl.appendChild(nameEl);
    if (approval.isInviteUrl(link.url)) titleEl.appendChild(buildApprovalBadge());
    const dateEl = document.createElement('span');
    dateEl.className   = 'saved-link-date';
    dateEl.textContent = saved;
    info.appendChild(titleEl);
    info.appendChild(dateEl);

    const actions = document.createElement('div');
    actions.className = 'saved-link-actions';

    const openBtn = document.createElement('button');
    openBtn.className   = 'btn btn-primary btn-sm';
    openBtn.textContent = t('btn.open');
    openBtn.addEventListener('click', () => { cvReturnRoute = '/saved'; showCardViewScreen(ownOriginLink(link.url), 'saved-card'); });

    // TODO This copy-button might not be a good solution due to potential security concerns with the clipboard and user experience issues.
    // const copyBtn = document.createElement('button');
    // copyBtn.className   = 'btn btn-ghost btn-sm';
    // copyBtn.textContent = t('btn.copy.link');
    // copyBtn.title       = t('btn.copy.link.title');
    // copyBtn.addEventListener('click', async () => {
    //   try { await navigator.clipboard.writeText(link.url); } catch { /* best-effort */ }
    //   copyBtn.textContent = t('btn.copied');
    //   setTimeout(() => { copyBtn.textContent = t('btn.copy.link'); }, 2000);
    // });

    const removeBtn = document.createElement('button');
    removeBtn.className   = 'btn btn-danger btn-sm';
    removeBtn.textContent = t('btn.remove');
    removeBtn.addEventListener('click', async () => {
      const ok = await openConfirmModal({
        title:        t('dialog.contact.remove.title'),
        body:         t('dialog.contact.remove.body'),
        confirmLabel: t('btn.remove'),
      });
      if (!ok) return;
      const updated = getSavedLinks().filter(l => l.url !== link.url);
      saveSavedLinks(updated);
      renderSavedLinks();
    });

    actions.appendChild(openBtn);
    // actions.appendChild(copyBtn);
    actions.appendChild(removeBtn);
    row.appendChild(info);
    row.appendChild(actions);
    container.appendChild(row);
  }

  // Re-fetch each peer's card in the background so paired entries stay current
  if (connections.length > 0) refreshConnections(connections);
}

// ---------------------------------------------------------------------------
// Contacts — add a contact by pasting a share link
// ---------------------------------------------------------------------------

document.getElementById('btn-paste-contact').addEventListener('click', () => addContactFromPaste());
document.getElementById('paste-contact-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') addContactFromPaste();
});
document.getElementById('paste-contact-input').addEventListener('input', () => {
  document.getElementById('paste-contact-error').classList.add('hidden');
});
document.getElementById('paste-contact-key-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') addContactFromPaste();
});

/**
 * Parse any pasted share-link variant into { naddr, key, invite }. The key is null
 * for part 1 of a two-part share (a base link or a bare card address with no
 * #key) — the recipient is then asked to paste part 2 separately. Returns
 * null when the text identifies no card at all. Key-only pastes are still
 * rejected: without the card address there is nothing to fetch.
 */
function parsePastedShareLink(raw) {
  const text = (raw || '').trim();
  if (!text) return null;

  // Compact form: naddr#key — or a bare naddr (part 1 without the key)
  const compact = text.match(/^(naddr1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+)(?:#([A-Za-z0-9_-]+))?$/i);
  if (compact) {
    return { naddr: compact[1].toLowerCase(), key: compact[2] || null, invite: false };
  }

  let urlObj;
  try { urlObj = new URL(text); } catch { return null; }
  if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') return null;
  const naddr = urlObj.searchParams.get('naddr');
  if (!naddr) return null;
  // Part 1 of a two-part share carries no #key — the key is pasted separately
  const fragment = urlObj.hash.slice(1);
  const invite = urlObj.searchParams.get('invite') === '1';
  if (!fragment) return { naddr, key: null, invite };
  let key = fragment;
  try { key = decodeURIComponent(fragment); } catch { /* keep raw — base64url needs no decoding */ }
  return { naddr, key, invite };
}

/** Rebuild a share URL on this origin from a parsed link. Invite links have no key. */
function buildContactShareUrl({ naddr, key, invite }) {
  if (invite) return approval.buildInviteUrl(location.origin, CARD_PATH, encodeURIComponent(naddr));
  return `${location.origin}${CARD_PATH}?naddr=${encodeURIComponent(naddr)}#${encodeURIComponent(key)}`;
}

/** Links restored by older versions can point at another site; open them on this one. */
function ownOriginLink(url) {
  const parsed = parsePastedShareLink(url);
  return parsed && (parsed.key || parsed.invite) ? buildContactShareUrl(parsed) : url;
}

function savedLinkFromBackup(item) {
  if (typeof item?.url !== 'string' || !isSafeLinkUrl(item.url)) return null;
  const parsed = parsePastedShareLink(item.url);
  if (!parsed || (!parsed.key && !parsed.invite)) return null;

  let decoded;
  try { decoded = naddrDecode(parsed.naddr); } catch { return null; }
  if (decoded.kind !== CARD_KIND) return null;

  const stamp = typeof item.savedAt === 'string' ? item.savedAt : new Date().toISOString();
  return {
    url: buildContactShareUrl(parsed),
    label: String(item.label || 'Contact').slice(0, 100),
    savedAt: stamp,
    updatedAt: typeof item.updatedAt === 'string' ? item.updatedAt : stamp,
  };
}

async function addContactFromPaste() {
  const input    = document.getElementById('paste-contact-input');
  const keyBox   = document.getElementById('paste-contact-key');
  const keyInput = document.getElementById('paste-contact-key-input');
  const errEl    = document.getElementById('paste-contact-error');

  const parsed = parsePastedShareLink(input.value);
  if (!parsed) {
    keyBox.classList.add('hidden');
    errEl.textContent = t('contacts.paste.error');
    errEl.classList.remove('hidden');
    return;
  }

  // Two-part share: part 1 pasted without the #key — ask for part 2 here,
  // then assemble the full link. The key never leaves this page.
  if (!parsed.key && !parsed.invite) {
    keyBox.classList.remove('hidden');
    const key = keyInput.value.trim().replace(/^#/, '').trim();
    if (!key) {
      errEl.textContent = t('keyentry.error.empty');
      errEl.classList.remove('hidden');
      keyInput.focus();
      return;
    }
    // Validate the format before anything is opened or saved
    try {
      await fragmentToKey(key);
    } catch {
      errEl.textContent = t('keyentry.error.invalid');
      errEl.classList.remove('hidden');
      return;
    }
    parsed.key = key;
  } else {
    keyBox.classList.add('hidden');
  }

  errEl.classList.add('hidden');
  input.value = '';
  keyInput.value = '';
  // Reuse the inline viewer: it validates the naddr, fetches and decrypts the
  // card (with its own error screens and retry), and the trust gate auto-saves
  // the link. No navigation happens, so nothing lands in browser history.
  cvReturnRoute = '/saved';
  showCardViewScreen(buildContactShareUrl(parsed), 'saved-card');
}

// ---------------------------------------------------------------------------
// Connections (mutual in-person pairing)
// ---------------------------------------------------------------------------

document.getElementById('btn-connections-new').addEventListener('click', () => go('/pair'));
document.getElementById('btn-cards-connect').addEventListener('click', () => go('/pair'));

function renderConnectionRow(container, conn) {
  const cached = getConnectionFields(conn.id);

  const row = document.createElement('div');
  row.className = 'saved-link-row';
  row.dataset.connId = conn.id;

  const info = document.createElement('div');
  info.className = 'saved-link-info';

  // Label: the peer's actual name (from their vCard) — same as link-shared
  // rows where link.label IS the contact's fn. Falls back to the pairing
  // label until the vCard has been fetched.
  const titleEl = document.createElement('div');
  titleEl.className = 'saved-link-title';
  const nameEl = document.createElement('span');
  nameEl.className = 'saved-link-label';
  nameEl.textContent = cached?.fn || conn.peerLabel || 'Connection';
  const badge = document.createElement('span');
  badge.className = 'relay-badge relay-badge--ok';
  badge.title = t('contacts.badge.paired.title');
  badge.textContent = t('contacts.badge.paired');
  titleEl.appendChild(nameEl);
  titleEl.appendChild(badge);
  if (conn.peerMode === 'approval') titleEl.appendChild(buildApprovalBadge());

  const dateEl = document.createElement('span');
  dateEl.className = 'saved-link-date conn-meta';
  dateEl.textContent = formatDate(conn.updatedAt || conn.pairedAt);

  info.appendChild(titleEl);
  info.appendChild(dateEl);

  const actions = document.createElement('div');
  actions.className = 'saved-link-actions';

  const openBtn = document.createElement('button');
  openBtn.className = 'btn btn-primary btn-sm';
  openBtn.textContent = t('btn.open');
  openBtn.addEventListener('click', () => viewConnection(conn));

  // const copyBtn = document.createElement('button');
  // copyBtn.className = 'btn btn-ghost btn-sm';
  // copyBtn.textContent = t('btn.copy.link');
  // copyBtn.title = t('btn.copy.link.title');
  // copyBtn.addEventListener('click', async () => {
  //   try { await navigator.clipboard.writeText(buildContactShareUrl(conn.peerNaddr, conn.peerKey)); } catch { /* best-effort */ }
  //   copyBtn.textContent = t('btn.copied');
  //   setTimeout(() => { copyBtn.textContent = t('btn.copy.link'); }, 2000);
  // });

  const removeBtn = document.createElement('button');
  removeBtn.className = 'btn btn-danger btn-sm';
  removeBtn.textContent = t('btn.remove');
  removeBtn.addEventListener('click', () => removeConnection(conn.id));

  actions.appendChild(openBtn);
  // actions.appendChild(copyBtn);
  actions.appendChild(removeBtn);
  row.appendChild(info);
  row.appendChild(actions);
  container.appendChild(row);
}

async function refreshConnections(connections) {
  let updated = false;
  for (const conn of connections) {
    try {
      const decoded   = naddrDecode(conn.peerNaddr);
      const relays    = (decoded.relays || []).filter(isValidRelayUrl);
      if (relays.length === 0) continue;
      const event     = await fetchCard(relays, decoded.pubkey, decoded.identifier);
      if (!event) continue;

      let aesKey;
      if (conn.peerMode === 'approval' || !conn.peerKey) {
        // Approval-mode connection: resolve the AES key from the grant using
        // the local request key (same flow as the inline viewer).
        const requests = readJson(STORAGE_KEYS.requests, {});
        const saved = requests[`${decoded.pubkey}:${decoded.identifier}`];
        if (!saved || typeof saved.nsec !== 'string') continue;
        const nsec = hexToBytes(saved.nsec);
        const ck = approval.conversationKeyFor(nsec, decoded.pubkey);
        const tag = await approval.grantTag(ck, decoded.identifier);
        const grant = await fetchGrant(relays, decoded.pubkey, tag);
        if (!grant || grant.content === '') continue;
        const payload = approval.decryptPayload(ck, grant.content);
        if (!payload || typeof payload.key !== 'string') continue;
        aesKey = await fragmentToKey(payload.key);
      } else {
        aesKey = await fragmentToKey(conn.peerKey);
      }

      const vcardText = await decryptVCard(event.content, aesKey);
      const fields    = parseVCard(vcardText);
      saveConnectionFields(conn.id, fields);

      // Update updatedAt to the relay event's created_at so the contacts
      // list reflects when the peer last republished — not the local fetch time.
      const relayTs = event.created_at ? new Date(event.created_at * 1000).toISOString() : null;
      if (relayTs && conn.updatedAt !== relayTs) {
        conn.updatedAt = relayTs;
        updated = true;
      }

      const row = document.querySelector(`.saved-link-row[data-conn-id="${conn.id}"]`);
      if (row) {
        const labelEl = row.querySelector('.saved-link-label');
        if (labelEl && fields.fn) labelEl.textContent = fields.fn;
        const dateEl = row.querySelector('.conn-meta');
        if (dateEl) dateEl.textContent = formatDate(conn.updatedAt || conn.pairedAt);
      }
    } catch (err) {
      reportError(err, 'app.connection-refresh');
    }
  }
  if (updated) saveConnections(connections);
}

function viewConnection(conn) {
  cvReturnRoute = '/saved';
  if (conn.peerMode === 'approval' || !conn.peerKey) {
    // Approval-mode connection: no key stored. Open via the invite URL —
    // showCardViewScreen resolves the AES key from the grant using the local
    // request key in e2e:requests.
    const url = `${location.origin}${CARD_PATH}?naddr=${encodeURIComponent(conn.peerNaddr)}&invite=1`;
    showCardViewScreen(url, 'connection');
    return;
  }
  const url = `${location.origin}${CARD_PATH}?naddr=${encodeURIComponent(conn.peerNaddr)}#${encodeURIComponent(conn.peerKey)}`;
  showCardViewScreen(url, 'owner-preview');
}

async function removeConnection(id) {
  const ok = await openConfirmModal({
    title:        t('dialog.contact.remove.title'),
    body:         t('dialog.connection.remove.confirm'),
    confirmLabel: t('btn.remove'),
  });
  if (!ok) return;
  saveConnections(getConnections().filter(c => c.id !== id));
  localStorage.removeItem(STORAGE_KEYS.connectionFields(id));
  renderSavedLinks();
}

/** Render a compact list of the user's own cards with a "use this card" action.
 *  Approval-mode cards are included: pairing creates a grant for the peer
 *  instead of sending the card key (build step 4). */
function renderCardPicker(container, onPick) {
  const all   = getCards();
  const cards = all;
  container.innerHTML = '';
  if (cards.length === 0) {
    container.innerHTML = `<p class="muted">${htmlEscape(t('cards.empty'))}</p>`;
    return;
  }
  for (const card of cards) {
    const row = document.createElement('div');
    row.className = 'card-list-row';
    const modeBadge = card.mode === 'approval'
      ? ` <span class="muted" style="font-size:0.85em">(${htmlEscape(t('pair.badge.approval'))})</span>`
      : '';
    row.innerHTML = `
      <div class="card-list-info"><span class="card-list-name">${htmlEscape(card.label)}${modeBadge}</span></div>
      <div class="card-list-actions"><button class="btn btn-primary btn-sm">${htmlEscape(t('pair.btn.useCard'))}</button></div>
    `;
    row.querySelector('button').addEventListener('click', () => onPick(card));
    container.appendChild(row);
  }
}

// ---------------------------------------------------------------------------
// Pairing — initiate (generate QR/link, poll for the peer's response)
// ---------------------------------------------------------------------------

/** Add a connection, or update the existing one if this peer card is already paired (dedupes by card identity, not exact naddr string — a relay-list edit or re-pairing shouldn't create a duplicate) */
function upsertConnection(peerPayload, myCardId) {
  const connections = getConnections();
  const peerLabel = String(peerPayload.label || 'Connection').slice(0, 100);
  const peerMode = peerPayload.mode === 'approval' ? 'approval' : 'link';
  const idx = connections.findIndex(c => sameCardAddress(c.peerNaddr, peerPayload.naddr));
  const now = new Date().toISOString();
  if (idx >= 0) {
    connections[idx] = {
      ...connections[idx],
      peerLabel: peerLabel,
      peerNaddr: peerPayload.naddr,
      peerKey:   peerMode === 'link' ? peerPayload.key : null,
      peerMode,
      updatedAt: now,
    };
    saveConnections(connections);
    return connections[idx];
  }

  const conn = {
    id:        generateRandom(8),
    peerLabel,
    peerNaddr: peerPayload.naddr,
    peerKey:   peerMode === 'link' ? peerPayload.key : null,
    peerMode,
    myCardId,
    pairedAt:  now,
    updatedAt: now,
  };
  connections.push(conn);
  saveConnections(connections);
  return conn;
}

/**
 * Validate a peer pairing payload before trusting it: the naddr must decode to a
 * card-kind address and `requesterNpub`, the key to grant, must be 64-char hex.
 * Link-mode payloads carry a `key` (exactly 32 base64url bytes). Approval-mode
 * payloads carry `mode: 'approval'` and never the card's AES key.
 */
function isValidPeerPayload(p) {
  if (!p || typeof p.naddr !== 'string') return false;
  try { if (naddrDecode(p.naddr).kind !== CARD_KIND) return false; } catch { return false; }
  if (p.requesterNpub !== undefined && !/^[0-9a-f]{64}$/i.test(p.requesterNpub)) return false;
  if (p.mode === 'approval') return !('key' in p);
  // Link-mode payload: key must be exactly 32 base64url bytes.
  if (typeof p.key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(p.key)) return false;
  return true;
}

/**
 * Verify a card is actually retrievable from its relays before handing its
 * address out to a pairing peer — a card that only ever exists locally
 * (e.g. publish silently failed on every relay at creation time) would
 * otherwise pair "successfully" but show "Card not found" for the other side.
 * Attempts one republish from cached fields if the relay fetch comes up empty.
 * @returns {Promise<boolean>}
 */
async function ensureCardPublished(card) {
  if (card.rotationPending) return false;
  try {
    const event = await fetchCard(card.relays, card.npub, card.id);
    if (event) return true;
  } catch { /* fall through to republish attempt */ }

  const cachedRaw = localStorage.getItem(STORAGE_KEYS.fields(card.id));
  if (!cachedRaw) return false;

  try {
    const fields    = JSON.parse(cachedRaw);
    fields.sourceUrl = canonicalUrl(card.id, card.npub, card.relays, card.mode === 'approval');
    const aesKey    = await importCardKey(card.key);
    const nsecBytes = hexToBytes(card.nsec);
    const vcardText = buildVCard(fields);
    const blob      = await encryptVCard(vcardText, aesKey);
    const results   = await publishCard(card.relays, nsecBytes, card.id, blob);
    localStorage.setItem(STORAGE_KEYS.relayStatus(card.id), JSON.stringify(results));
    return results.some(r => r.ok);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Pairing helpers for approval-mode cards (build step 4)
// ---------------------------------------------------------------------------

/**
 * Save the local requester key for someone else's approval card, stored in
 * e2e:requests under `<cardPubkey>:<cardId>`.
 */
function storeRequesterKey(decoded, naddr, name, nsec) {
  const all = readJson(STORAGE_KEYS.requests, {});
  all[`${decoded.pubkey}:${decoded.identifier}`] = {
    nsec: bytesToHex(nsec), name: name || '', naddr, createdAt: new Date().toISOString(),
  };
  writeJson(STORAGE_KEYS.requests, all);
}

/** Approval access is only ever stored on a device the user calls their own. */
async function confirmPersonalDevice(decoded) {
  const trustId = `${decoded.pubkey}:${decoded.identifier}`;
  if (getTrust(trustId)) return true;
  const personal = await openConfirmModal({
    title: t('dialog.confirm.generic.title'),
    body: t('dialog.pair.personalDevice'),
    confirmLabel: t('btn.accept'),
    okClass: 'btn btn-primary',
  });
  if (personal) setTrust(trustId);
  return personal;
}

/**
 * Requester key for the joiner to send to the owner of an approval card.
 * Reuses the stored key unless its access was removed — a revoked public key
 * is never approved again, so pairing again needs a new one.
 * Returns null when the device is not confirmed as personal.
 */
async function ensurePairingRequester(decoded, naddr, name) {
  if (!(await confirmPersonalDevice(decoded))) return null;
  const saved = readJson(STORAGE_KEYS.requests, {})[`${decoded.pubkey}:${decoded.identifier}`];
  if (typeof saved?.nsec === 'string') {
    const nsec = hexToBytes(saved.nsec);
    const ck = approval.conversationKeyFor(nsec, decoded.pubkey);
    const tag = await approval.grantTag(ck, decoded.identifier);
    const relays = (decoded.relays || []).filter(isValidRelayUrl);
    const grant = await fetchGrant(relays, decoded.pubkey, tag);
    if (grant?.content !== '') return { nsec, npub: derivePublicKey(nsec) };
  }
  const requester = generateKeypair();
  storeRequesterKey(decoded, naddr, name, requester.nsec);
  return requester;
}

/**
 * Create and publish a grant giving `requesterNpub` access to an approval
 * card, and update the owner state to include them in the approved list.
 * Called during in-person pairing — the owner visually confirms the person,
 * so the six-word code verification is skipped.
 *
 * @returns {Promise<boolean>} true if both owner state and grant were accepted
 */
async function createPairingGrant(card, requesterNpub, requesterName) {
  card = getCard(card.id);
  if (!card || card.rotationPending) throw new Error(t('access.status.rotationPendingGeneric'));
  const nsecBytes = hexToBytes(card.nsec);
  const remote = await recoverApprovalState(card.relays, card.npub, card.id, nsecBytes);
  card = getCard(card.id);
  if (!card || card.rotationPending) throw new Error(t('access.status.rotationPendingGeneric'));
  const merged = approval.mergeApprovalState(card, remote);
  card = { ...card, ...merged };
  if (card.rotationPending) throw new Error(t('access.status.rotationPendingGeneric'));
  if ((card.revoked || []).some(entry => entry.pub === requesterNpub)) {
    throw new Error(t('pair.error.revoked'));
  }
  const ck = approval.conversationKeyFor(nsecBytes, requesterNpub);
  const approved = [...(card.approved || [])];
  if (!approved.some(e => e.pub === requesterNpub)) {
    approved.push({ pub: requesterNpub, name: requesterName || '', approvedAt: new Date().toISOString() });
  }
  const stored = mutateCard(card.id, current => Object.assign(current, card, { approved }));
  if (!stored) throw new Error(t('access.status.failed'));
  const createdAt = await nextRotationTimestamp(Math.floor(Date.now() / 1000));
  const current = getCard(stored.id);
  if (!current || current.rotationPending || current.key !== stored.key
      || current.keyVersion !== stored.keyVersion) {
    throw new Error(t('access.status.rotationPendingGeneric'));
  }
  const result = await publishApprovalGrant(current, requesterNpub, ck, { stateFirst: true, createdAt });
  if (!result.stateOk) throw new Error(t('access.status.statePending'));
  if (!result.grantOk) throw new Error(t('access.status.grantPending'));
  return true;
}

let pairStartState = null; // { pairNsec, pollInterval, countdownInterval, fetching, completing }

function showPairStart() {
  activeCardId = null;
  showScreen('screen-pair-start');
  abandonPairStart();
  document.getElementById('pair-start-pick').classList.remove('hidden');
  document.getElementById('pair-start-active').classList.add('hidden');
  document.getElementById('pair-start-expired').classList.add('hidden');
  document.getElementById('pair-start-status').textContent = '';
  document.getElementById('pair-start-pick-status').textContent = '';
  renderCardPicker(document.getElementById('pair-start-card-list'), card => beginPairStart(card));
}

function stopPairStartPolling() {
  if (pairStartState) {
    clearInterval(pairStartState.pollInterval);
    clearInterval(pairStartState.countdownInterval);
    pairStartState = null;
  }
}

/**
 * Stop any in-progress pairing and scrub its slots from the relays (best-effort
 * overwrite + delete — see cleanupPairing in pairing.js). Covers every exit
 * path: expiry, regenerate, cancel, and navigating away mid-pairing. Without
 * this, an abandoned pairing leaves the payload — which contains the card's
 * AES key — live on the relays indefinitely. Safe to fire-and-forget: the old
 * identity is captured before the state is discarded.
 */
async function abandonPairStart() {
  const state = pairStartState;
  stopPairStartPolling();
  if (!state) return;
  try { await cleanupPairing(DEFAULT_RELAYS, state.pairNsec); } catch { /* best-effort */ }
}

async function beginPairStart(card) {
  document.getElementById('pair-start-pick').classList.add('hidden');
  document.getElementById('pair-start-active').classList.remove('hidden');
  const statusEl = document.getElementById('pair-start-status');
  statusEl.textContent = t('pair.start.checking');
  statusEl.className   = 'status-msg';

  const published = !card.rotationPending && await ensureCardPublished(card);
  if (!published) {
    const pickStatus = document.getElementById('pair-start-pick-status');
    pickStatus.textContent = t(card.rotationPending ? 'pair.card.rotationPending' : 'pair.card.unpublished');
    pickStatus.className   = 'status-msg error';
    document.getElementById('pair-start-active').classList.add('hidden');
    document.getElementById('pair-start-pick').classList.remove('hidden');
    return;
  }
  statusEl.textContent = '';

  const code = generatePairingCode();
  const { pairNsec, pairNpub, pairKeyRaw } = await derivePairingIdentity(code);
  const isApproval = card.mode === 'approval';

  // If the joiner's card is approval-mode, they grant this key before they
  // answer. It is only stored once their card is known.
  const requester = generateKeypair();

  // Approval-mode cards never send the AES key in the pairing payload —
  // the peer gets a grant (kind 36353) instead, created after they respond
  // with their requester npub.
  const payload = {
    naddr: naddrEncode(card.npub, card.id, card.relays),
    label: card.label,
    requesterNpub: requester.npub,
    ...(isApproval ? { mode: 'approval' } : { key: card.key }),
  };
  try {
    const results = await publishPairingPayload(DEFAULT_RELAYS, pairNsec, pairKeyRaw, 'a', payload);
    if (!results.some(r => r.ok)) throw new Error(t('status.publish.noRelay'));
  } catch (err) {
    statusEl.textContent = t('pair.start.publish.failed', { error: err.message });
    statusEl.className   = 'status-msg error';
    return;
  }

  const link = `${location.origin}${location.pathname}#/pair-join/${code}`;
  document.getElementById('pair-start-link').value = link;
  const qrContainer = document.getElementById('pair-start-qr');
  qrContainer.innerHTML = '';
  renderQR(qrContainer, link);

  // Own state object, captured by both intervals below — protects against a
  // slow in-flight fetch overlapping with the next tick (which would otherwise
  // create duplicate connections), and against a stale interval from a
  // previously-regenerated code still resolving after this one replaced it.
  const myState = { pairNsec, pairNpub, pairKeyRaw, card, requester, pollInterval: null, countdownInterval: null, fetching: false, completing: false };

  const killAt = Date.now() + PAIR_TTL_MS;
  const countdownEl = document.getElementById('pair-start-countdown');
  myState.countdownInterval = setInterval(() => {
    const remaining = Math.max(0, killAt - Date.now());
    if (remaining <= 0) { onPairStartExpired(); return; }
    const m = Math.floor(remaining / 60000), s = Math.floor((remaining % 60000) / 1000);
    countdownEl.textContent = t('pair.countdown', { m, ss: String(s).padStart(2, '0') });
  }, 1000);

  myState.pollInterval = setInterval(async () => {
    if (pairStartState !== myState || myState.fetching || myState.completing) return;
    myState.fetching = true;
    try {
      const found = await fetchPairingPayload(DEFAULT_RELAYS, pairNpub, pairKeyRaw, 'b');
      if (found && pairStartState === myState && !myState.completing) {
        if (!isValidPeerPayload(found.payload)) {
          console.warn('[app.pairing-poll] rejected malformed pairing response');
          return;
        }
        myState.completing = true;
        // Anyone holding the code can write slot b — an explicit accept makes a
        // hijacked handshake visible instead of silently stored.
        const label = String(found.payload.label || 'Connection').slice(0, 100);
        if (await openConfirmModal({
          title:        t('dialog.confirm.generic.title'),
          body:         t('dialog.pair.accept.confirm', { label }),
          confirmLabel: t('btn.accept'),
          okClass:      'btn btn-primary',
        })) {
          await completePairStart(myState, found.payload);
        } else {
          stopPairStartPolling();
          try { await cleanupPairing(DEFAULT_RELAYS, pairNsec); } catch { /* best-effort */ }
          showPairStart();
        }
      }
    } catch (err) {
      reportError(err, 'app.pairing-poll');
    } finally {
      myState.fetching = false;
    }
  }, 3000);

  pairStartState = myState;
}

function onPairStartExpired() {
  abandonPairStart();
  document.getElementById('pair-start-active').classList.add('hidden');
  document.getElementById('pair-start-expired').classList.remove('hidden');
}

async function completePairStart(myState, peerPayload) {
  if (pairStartState !== myState) return;
  const { pairNsec, card } = myState;
  document.getElementById('btn-pair-complete-retry')?.remove();
  try {
    if (peerPayload.mode === 'approval') {
      // The peer must have granted the key from our offer.
      if (peerPayload.grantedNpub !== myState.requester.npub) throw new Error(t('pair.error.peerOutdated'));
      const decoded = naddrDecode(peerPayload.naddr);
      if (!(await confirmPersonalDevice(decoded))) throw new Error(t('pair.personalDeviceRequired'));
      if (pairStartState !== myState) return;
      storeRequesterKey(decoded, peerPayload.naddr, card.label, myState.requester.nsec);
    }
    if (card.mode === 'approval' && peerPayload.requesterNpub) {
      await createPairingGrant(card, peerPayload.requesterNpub, peerPayload.label);
    }
    if (pairStartState !== myState) return;
    upsertConnection(peerPayload, card.id);
  } catch (err) {
    reportError(err, 'app.pairing-complete');
    if (pairStartState === myState) {
      const status = document.getElementById('pair-start-status');
      status.textContent = t('pair.complete.failed', { error: err.message });
      status.className = 'status-msg error';
      const retry = document.createElement('button');
      retry.id = 'btn-pair-complete-retry';
      retry.className = 'btn btn-primary';
      retry.textContent = t('error.retry.btn');
      retry.onclick = () => completePairStart(myState, peerPayload);
      status.appendChild(retry);
    }
    return;
  }
  stopPairStartPolling();
  try { await cleanupPairing(DEFAULT_RELAYS, pairNsec); } catch { /* best-effort */ }

  go('/saved');
}

document.getElementById('btn-pair-start-cancel').addEventListener('click', async () => {
  await abandonPairStart();
  go('/saved');
});

document.getElementById('btn-pair-start-copy').addEventListener('click', async () => {
  const value = document.getElementById('pair-start-link').value;
  try { await navigator.clipboard.writeText(value); } catch { /* fallback: select */ }
  const btn = document.getElementById('btn-pair-start-copy');
  btn.textContent = t('btn.copied');
  setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
});

document.getElementById('btn-pair-start-regenerate').addEventListener('click', () => showPairStart());

// ---------------------------------------------------------------------------
// Pairing — join (scanned the QR/opened the link)
// ---------------------------------------------------------------------------

async function showPairJoin(code) {
  activeCardId = null;
  showScreen('screen-pair-join');
  document.getElementById('pair-join-loading').classList.remove('hidden');
  document.getElementById('pair-join-found').classList.add('hidden');
  document.getElementById('pair-join-success').classList.add('hidden');
  document.getElementById('pair-join-nocards').classList.add('hidden');
  document.getElementById('pair-join-error').classList.add('hidden');

  // The code is a channel secret — remove it from the address bar and history
  // as soon as it's been captured (same hygiene as the #key fragment in card.js)
  history.replaceState(null, '', location.pathname + '#/saved');

  if (!/^[a-zA-Z0-9]+$/.test(code)) {
    return showPairJoinError(t('pair.join.error.badCode'));
  }

  let identity, offer;
  try {
    identity = await derivePairingIdentity(code);
    offer    = await fetchPairingPayload(DEFAULT_RELAYS, identity.pairNpub, identity.pairKeyRaw, 'a');
  } catch {
    return showPairJoinError(t('pair.join.error.detail'));
  }
  if (!offer || !isValidPeerPayload(offer.payload)) return showPairJoinError(t('pair.join.error.detail'));

  document.getElementById('pair-join-loading').classList.add('hidden');

  if (getCards().length === 0) {
    document.getElementById('pair-join-nocards').classList.remove('hidden');
    document.getElementById('btn-pair-join-create-card').onclick = () => go('/cards');
    return;
  }

  document.getElementById('pair-join-found').classList.remove('hidden');
  document.getElementById('pair-join-found-body').textContent = t('pair.join.found', { label: offer.payload.label || 'Connection' });
  renderCardPicker(document.getElementById('pair-join-card-list'), card => {
    // Hide immediately so a double-click/tap can't submit two publishes and duplicate the connection
    document.getElementById('pair-join-found').classList.add('hidden');
    confirmPairJoin(identity, offer.payload, card);
  });
}

function showPairJoinError(detail, title = t('pair.join.error.title')) {
  document.getElementById('pair-join-loading').classList.add('hidden');
  document.getElementById('pair-join-error-title').textContent = title;
  document.getElementById('pair-join-error-detail').textContent = detail;
  document.getElementById('pair-join-error').classList.remove('hidden');
}

async function confirmPairJoin(identity, peerPayload, myCard) {
  document.getElementById('pair-join-error').classList.add('hidden');
  document.getElementById('pair-join-loading').classList.remove('hidden');

  // The code is still valid after these failures — show the picker again.
  const retryable = detail => {
    showPairJoinError(detail, t('pair.join.error.incomplete'));
    document.getElementById('pair-join-found').classList.remove('hidden');
  };

  if (myCard.rotationPending) return retryable(t('pair.card.rotationPending'));
  if (!(await ensureCardPublished(myCard))) return retryable(t('pair.card.unpublished'));

  const peerIsApproval = peerPayload.mode === 'approval';
  const myIsApproval = myCard.mode === 'approval';

  // Build our response payload. Approval-mode cards never send the AES key.
  const myPayload = {
    naddr: naddrEncode(myCard.npub, myCard.id, myCard.relays),
    label: myCard.label,
    ...(myIsApproval ? { mode: 'approval' } : { key: myCard.key }),
  };

  try {
    // If the peer's card is approval-mode, include our requester npub so they
    // can create a grant for us.
    if (peerIsApproval) {
      const decoded = naddrDecode(peerPayload.naddr);
      const requester = await ensurePairingRequester(decoded, peerPayload.naddr, myCard.label);
      if (!requester) throw new Error(t('pair.personalDeviceRequired'));
      myPayload.requesterNpub = requester.npub;
    }

    // Picking an approval card here, in person, is the consent to share it, so
    // the grant goes out with the answer. No verification words are needed.
    if (myIsApproval) {
      if (!peerPayload.requesterNpub) throw new Error(t('pair.error.peerOutdated'));
      await createPairingGrant(myCard, peerPayload.requesterNpub, peerPayload.label);
      myPayload.grantedNpub = peerPayload.requesterNpub;
    }

    const results = await publishPairingPayload(DEFAULT_RELAYS, identity.pairNsec, identity.pairKeyRaw, 'b', myPayload);
    if (!results.some(r => r.ok)) throw new Error(t('status.publish.noRelay'));
  } catch (err) {
    reportError(err, 'app.pair-join');
    return retryable(t('pair.complete.failed', { error: err.message }));
  }

  upsertConnection(peerPayload, myCard.id);

  document.getElementById('pair-join-loading').classList.add('hidden');
  document.getElementById('pair-join-success-heading').textContent = t('pair.join.success', { label: peerPayload.label || 'Connection' });
  document.getElementById('pair-join-success').classList.remove('hidden');
}

document.getElementById('btn-pair-join-done').addEventListener('click', () => go('/saved'));

// ---------------------------------------------------------------------------
// Backup & Restore
// ---------------------------------------------------------------------------

document.getElementById('btn-backup').addEventListener('click', exportBackup);

function exportBackup() {
  const cards       = getCards();
  const savedLinks  = getSavedLinks();
  const connections = getConnections();
  const fields      = {};
  for (const card of cards) {
    const cached = localStorage.getItem(STORAGE_KEYS.fields(card.id));
    if (cached) { try { fields[card.id] = JSON.parse(cached); } catch {} }
  }
  const backup = {
    // Version 4 when a snapshot holds an approval card, so older deployments
    // reject it instead of silently dropping the approval fields on restore.
    version:  cards.some(c => c.mode === 'approval') ? 4 : 3,
    exported: new Date().toISOString(),
    cards,       // includes nsec (raw hex) — keep the file secure
    savedLinks,
    connections, // includes peerKey (AES key) — keep the file secure
    fields,
  };
  downloadJson(backup, `nostcard-backup-${backup.exported.slice(0, 10)}.json`);
  for (const card of cards) localStorage.setItem(STORAGE_KEYS.exported(card.id), '1');
}

function downloadJson(data, filename) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// File restore (Advanced menu)
document.getElementById('restore-file-input').addEventListener('change', async e => {
  const file = e.target.files[0];
  if (!file) return;
  try { await importBackup(JSON.parse(await file.text())); } catch { alert(t('alert.backup.error')); }
  e.target.value = '';
});

// Paste restore (Advanced menu)
document.getElementById('btn-paste-restore').addEventListener('click', () => {
  document.getElementById('modal-advanced').classList.add('hidden');
  document.getElementById('modal-restore').classList.remove('hidden');
});

document.getElementById('btn-restore-paste-confirm').addEventListener('click', async () => {
  const raw = document.getElementById('restore-paste-input').value.trim();
  try {
    await importBackup(JSON.parse(raw));
    document.getElementById('modal-restore').classList.add('hidden');
    document.getElementById('restore-paste-input').value = '';
  } catch {
    alert(t('alert.json.error'));
  }
});

document.getElementById('btn-restore-paste-cancel').addEventListener('click', () => {
  document.getElementById('modal-restore').classList.add('hidden');
});

/** Sanitise one connection from a backup or sync snapshot; null if unusable. */
function connectionFromBackup(item) {
  if (!item?.id) return null;
  const isApproval = item.peerMode === 'approval';
  const peer = isApproval
    ? { naddr: item.peerNaddr, mode: 'approval' }
    : { naddr: item.peerNaddr, key: item.peerKey };
  if (!isValidPeerPayload(peer)) return null;
  const stamp = item.pairedAt || new Date().toISOString();
  return {
    id:        item.id,
    peerLabel: String(item.peerLabel || 'Connection').slice(0, 100),
    peerNaddr: item.peerNaddr,
    peerKey:   isApproval ? null : item.peerKey,
    peerMode:  isApproval ? 'approval' : 'link',
    myCardId:  item.myCardId || null,
    pairedAt:  stamp,
    updatedAt: item.updatedAt || stamp,
  };
}

async function importBackup(json, { navigate = true, fromSync = false } = {}) {
  // Deletion tombstones only come from sync snapshots (authenticated by the
  // passphrase); a manually restored file never deletes local cards.
  if (fromSync) applyDeletionTombstones(json?.deletedCards);
  const tombstoned = new Set(getDeletedCards().map(d => d.id));

  let cardPayloads = [], linkPayloads = [], fieldsMap = {}, connectionPayloads = [];

  if ((json?.version === 3 || json?.version === 4) && Array.isArray(json.cards)) {
    // v3 — NostCard native backup (adds connections)
    // v4 — same, plus approval-mode fields on cards (mode, keyVersion,
    //      approved, revoked, ignored); older deployments reject v4 rather
    //      than dropping those fields.
    cardPayloads       = json.cards;
    linkPayloads       = Array.isArray(json.savedLinks) ? json.savedLinks : [];
    fieldsMap          = (json.fields && typeof json.fields === 'object') ? json.fields : {};
    connectionPayloads = Array.isArray(json.connections) ? json.connections : [];
  } else if (json?.version === 2 && Array.isArray(json.cards)) {
    // v2 — NostCard native backup
    cardPayloads = json.cards;
    linkPayloads = Array.isArray(json.savedLinks) ? json.savedLinks : [];
    fieldsMap    = (json.fields && typeof json.fields === 'object') ? json.fields : {};
  } else if (json?.version === 1 && Array.isArray(json.cards)) {
    // v1 — legacy Cloudflare app backup; cards have ownerToken, no nsec/npub
    // We import fields + AES keys and generate fresh Nostr keypairs
    if (await openConfirmModal({
      title:        t('dialog.confirm.generic.title'),
      body:         t('dialog.v1import.confirm'),
      confirmLabel: t('btn.import'),
      okClass:      'btn btn-primary',
    })) {
      fieldsMap    = (json.fields && typeof json.fields === 'object') ? json.fields : {};
      linkPayloads = Array.isArray(json.savedLinks) ? json.savedLinks : [];
      let imported = 0;
      for (const payload of json.cards) {
        if (!payload?.id || !payload?.key) continue;
        const label = (fieldsMap[payload.id]?.fn) || payload.label || 'Imported Card';
        try {
          await createCard(label, { ...(fieldsMap[payload.id] || { fn: label }) });
          imported++;
        } catch {}
      }
      alert(t('alert.import.v1', { n: imported, s: imported !== 1 ? 's' : '' }));
    }
    linkPayloads = Array.isArray(json.savedLinks) ? json.savedLinks : [];
  } else if (Array.isArray(json)) {
    cardPayloads = json;
  } else if (json?.id && json?.nsec && json?.key) {
    cardPayloads = [json];
  } else {
    alert(t('alert.unknown.format'));
    return;
  }

  const existingIds = new Set(getCards().map(c => c.id));
  // Card IDs are public (they are in every share link), so field caches are only
  // accepted for cards whose nsec the file also holds.
  const ownedIds = new Set();
  let added = 0, skipped = 0, failed = 0, republished = 0, unpublished = 0;

  for (const payload of cardPayloads) {
    if (!payload?.id || !payload?.nsec || !payload?.key) { failed++; continue; }

    // Deleted on another device — never resurrect it from a stale snapshot
    if (fromSync && tombstoned.has(payload.id)) { skipped++; continue; }

    // Validate nsec looks like 64-char hex
    if (!/^[0-9a-f]{64}$/i.test(payload.nsec)) { failed++; continue; }

    if (existingIds.has(payload.id)) {
      // Card already known locally — refresh key/relays/label from the incoming
      // snapshot (e.g. a key rotation on another device) instead of ignoring it.
      const cards = getCards();
      const idx   = cards.findIndex(c => c.id === payload.id);
      if (idx >= 0 && cards[idx].nsec === payload.nsec) {
        ownedIds.add(payload.id);
        const validRelays = Array.isArray(payload.relays) ? payload.relays.filter(isValidRelayUrl) : [];
        let changed = false;
        if (payload.key && payload.key !== cards[idx].key) {
          // Keys differ (rotation on one side). Only adopt the incoming key if it
          // actually decrypts the event on the relays — never blindly downgrade
          // to a stale pre-rotation key from an old backup.
          const relaysToCheck = validRelays.length > 0 ? validRelays : cards[idx].relays;
          try {
            const event = await fetchCard(relaysToCheck, cards[idx].npub, payload.id);
            if (event) {
              const currentWorks  = await keyDecryptsBlob(cards[idx].key, event.content);
              const incomingWorks = await keyDecryptsBlob(payload.key, event.content);
              if (incomingWorks && !currentWorks) { cards[idx].key = payload.key; changed = true; }
            }
          } catch { /* relays unreachable — keep current key */ }
        }
        if (validRelays.length > 0 && JSON.stringify(validRelays) !== JSON.stringify(cards[idx].relays)) { cards[idx].relays = validRelays; changed = true; }
        if (payload.label && payload.label !== cards[idx].label) { cards[idx].label = payload.label; changed = true; }
        // Approval-mode fields: carry mode/keyVersion/access lists across
        // restore and sync — unions with revoked winning, higher keyVersion
        // wins the key (approval.mergeApprovalState).
        const mergedApproval = approval.mergeApprovalState(cards[idx], payload);
        if (mergedApproval) { Object.assign(cards[idx], mergedApproval); changed = true; }
        if (changed) {
          saveCards(cards);
          // Old share links may have relied on the previous key — drop any cached trust for them
          localStorage.removeItem(STORAGE_KEYS.trust(payload.id));
          localStorage.removeItem(STORAGE_KEYS.trust(`${cards[idx].npub}:${payload.id}`));
        }
      }
      skipped++;
      continue;
    }

    // Derive npub from nsec — never trust the value stored in the file
    let npub;
    try { npub = derivePublicKey(hexToBytes(payload.nsec)); } catch { failed++; continue; }

    // Keep only valid wss:// relay URLs; fall back to defaults
    const validRelays = Array.isArray(payload.relays) ? payload.relays.filter(isValidRelayUrl) : [];
    const relayList   = validRelays.length > 0 ? validRelays : [...DEFAULT_RELAYS];

    // Check whether the card is on the relays at all. If an event exists but
    // the backup's key can't decrypt it, the key was rotated after the backup —
    // the card is still live, and re-publishing the stale backup key would
    // break the links shared after the rotation, so we leave it alone.
    let event = null;
    try {
      event = await fetchCard(relayList, npub, payload.id);
    } catch {}
    const onNetwork = !!event;

    const cards = getCards();
    cards.push({
      id:     payload.id,
      label:  payload.label || 'Restored Card',
      nsec:   payload.nsec,
      npub,
      key:    payload.key,
      relays: relayList,
      // UI hint that a recovery passphrase protects this card — the relays
      // remain the source of truth (see recovery.js)
      ...(payload.recovery ? { recovery: true } : {}),
      // Approval-mode fields (mode, keyVersion, approved, revoked, ignored) —
      // without these a restored approval card would come back as a link card
      // and the share dialog would hand out the key.
      ...approval.approvalFieldsFromBackup(payload),
    });
    saveCards(cards);
    existingIds.add(payload.id);
    ownedIds.add(payload.id);

    // The fields cache for every card (new and already-known) is filled by the
    // shared mergeFieldCaches pass below, which keeps the snapshot's own
    // __relayTs instead of stamping it with the import time.

    if (!onNetwork) {
      // Card not on the relays at all — a restore must also re-publish it,
      // otherwise the card exists only locally and every shared link stays
      // broken until the owner opens the editor and hits Save. A sync pull
      // never re-publishes: a card missing from the relays may have been
      // taken down deliberately, so the owner must Save it explicitly.
      if (fromSync) {
        unpublished++;
      } else if (fieldsMap[payload.id]) {
        try {
          const aesKey    = await importCardKey(payload.key);
          const nsecBytes = hexToBytes(payload.nsec);
          const fields    = { ...fieldsMap[payload.id] };
          fields.sourceUrl = canonicalUrl(payload.id, npub, relayList, payload.mode === 'approval');
          const vcardText = buildVCard(fields);
          const blob      = await encryptVCard(vcardText, aesKey);
          const results   = await publishCard(relayList, nsecBytes, payload.id, blob);
          localStorage.setItem(STORAGE_KEYS.relayStatus(payload.id), JSON.stringify(results));
          if (results.some(r => r.ok)) republished++;
        } catch {}
      } else {
        // No cached fields — the vCard can't be rebuilt, so the owner must
        // open the card and Save once. Reported in the restore summary.
        unpublished++;
      }
    }

    added++;
  }

  // Merge saved links (dedupe by card identity, not exact URL string)
  const existingLinks = getSavedLinks();
  let linksAdded = 0;
  for (const item of linkPayloads) {
    const link = savedLinkFromBackup(item);
    if (!link || existingLinks.some(l => sameSharedCardUrl(l.url, link.url))) continue;
    existingLinks.push(link);
    linksAdded++;
  }
  saveSavedLinks(existingLinks);

  // Merge connections (dedupe by card identity, not local id — same peer paired
  // from another device shouldn't produce a second entry)
  const existingConnections = getConnections();
  const existingConnIds     = new Set(existingConnections.map(c => c.id));
  let connsAdded = 0;
  for (const item of connectionPayloads) {
    const conn = connectionFromBackup(item);
    if (!conn) continue;
    if (existingConnIds.has(conn.id)) continue;
    if (existingConnections.some(c => sameCardAddress(c.peerNaddr, conn.peerNaddr))) continue;
    existingConnections.push(conn);
    existingConnIds.add(conn.id);
    connsAdded++;
  }
  saveConnections(existingConnections);

  // Merge field caches — newest __relayTs wins, so a sync pull picks up edits
  // made on another device while a restore never downgrades newer local data.
  mergeFieldCaches(Object.fromEntries(
    Object.entries(fieldsMap).filter(([id]) => ownedIds.has(id))
  ));

  const linksPart = linksAdded > 0 ? t('alert.links.imported', { n: linksAdded, s: linksAdded !== 1 ? 's' : '' }) : '';
  const connsPart = connsAdded > 0 ? t('alert.connections.imported', { n: connsAdded, s: connsAdded !== 1 ? 's' : '' }) : '';
  const republishedPart = republished > 0 ? t('alert.restore.republished', { n: republished, s: republished !== 1 ? 's' : '' }) : '';
  const unpublishedPart = unpublished > 0 ? t('alert.restore.notpublished', { n: unpublished, s: unpublished !== 1 ? 's' : '' }) : '';
  alert(t('alert.restore.done', { added, s: added !== 1 ? 's' : '', skipped, failed, links: linksPart + connsPart + republishedPart + unpublishedPart }));

  // Sync pulls stay on the current screen (e.g. Saved Cards) instead of jumping to My Cards
  if (!navigate) return;

  const cards = getCards();
  go(cards.length > 0 ? '/cards' : '/setup');
}

// ---------------------------------------------------------------------------
// Sync (cross-device, via passphrase-derived Nostr identity)
// ---------------------------------------------------------------------------

function buildSyncPayload() {
  const cards       = getCards();
  const savedLinks  = getSavedLinks();
  const connections = getConnections();
  const fields      = {};
  for (const card of cards) {
    const cached = localStorage.getItem(STORAGE_KEYS.fields(card.id));
    if (cached) { try { fields[card.id] = JSON.parse(cached); } catch {} }
  }
  return { version: getCards().some(c => c.mode === 'approval') ? 4 : 3, exported: new Date().toISOString(), cards, savedLinks, connections, fields, deletedCards: getDeletedCards() };
}

/** Merge incoming deletion tombstones and drop any local cards they cover (local only — relays were handled by the deleting device) */
function applyDeletionTombstones(incoming) {
  if (!Array.isArray(incoming)) return;
  const known = new Set(getDeletedCards().map(d => d.id));
  const added = [];
  for (const d of incoming) {
    if (typeof d?.id !== 'string' || !/^[a-z0-9]{1,64}$/i.test(d.id) || known.has(d.id)) continue;
    const deletedAt = typeof d.deletedAt === 'string' ? d.deletedAt : new Date().toISOString();
    added.push({ id: d.id, deletedAt });
    known.add(d.id);
  }
  if (added.length === 0) return;
  writeJson(STORAGE_KEYS.deletedCards, [...getDeletedCards(), ...added]);
  const ids = new Set(added.map(d => d.id));
  const cards = getCards();
  const remaining = cards.filter(c => !ids.has(c.id));
  if (remaining.length === cards.length) return;
  saveCards(remaining);
  for (const c of cards.filter(c => ids.has(c.id))) {
    localStorage.removeItem(STORAGE_KEYS.fields(c.id));
    localStorage.removeItem(STORAGE_KEYS.relayStatus(c.id));
    localStorage.removeItem(STORAGE_KEYS.trust(c.id));
    localStorage.removeItem(STORAGE_KEYS.trust(`${c.npub}:${c.id}`));
  }
}

/** Re-render whichever list screen (My Cards / Contacts) is currently visible, without navigating */
function refreshVisibleList() {
  const screenCards = document.getElementById('screen-cards');
  const screenSaved = document.getElementById('screen-saved');
  if (screenCards && !screenCards.classList.contains('hidden')) renderCardList();
  if (screenSaved && !screenSaved.classList.contains('hidden')) renderSavedLinks();
}

function setSyncStatus(msg, isError) {
  const el = document.getElementById('sync-status');
  el.textContent = msg;
  el.className   = isError ? 'status-msg error' : 'status-msg success';
}

async function openSyncModal() {
  const identity = await getSyncIdentity();
  document.getElementById('sync-setup-section').classList.toggle('hidden', !!identity);
  document.getElementById('sync-passphrase-reveal').classList.add('hidden');
  document.getElementById('sync-manage-section').classList.toggle('hidden', !identity);
  if (identity) {
    const meta = getSyncMeta();
    const parts = [];
    if (meta.lastPushedAt) parts.push(t('sync.status.lastPushed', { time: new Date(meta.lastPushedAt).toLocaleString() }));
    if (meta.lastPulledAt) parts.push(t('sync.status.lastPulled', { time: new Date(meta.lastPulledAt).toLocaleString() }));
    document.getElementById('sync-status').textContent = parts.join(' · ');
    document.getElementById('sync-status').className   = 'status-msg';
  }
  document.getElementById('modal-sync').classList.remove('hidden');
}

document.getElementById('btn-adv-sync').addEventListener('click', async () => {
  document.getElementById('modal-advanced').classList.add('hidden');
  await openSyncModal();
});

/** Close the sync modal. The passphrase input is cleared so the one-time
 *  reveal doesn't linger in the DOM (and in screen-reader/browser memory). */
function closeSyncModal() {
  document.getElementById('modal-sync').classList.add('hidden');
  document.getElementById('sync-passphrase-value').value = '';
}

document.getElementById('btn-sync-close').addEventListener('click', closeSyncModal);

document.getElementById('modal-sync').addEventListener('click', e => {
  if (e.target === e.currentTarget) closeSyncModal();
});

async function setupSyncIdentity(passphrase) {
  const { syncNsec, syncNpub, syncKeyRaw } = await deriveSyncIdentity(passphrase);
  await saveSyncIdentity({
    syncNsecHex: bytesToHex(syncNsec),
    syncNpub,
    syncKeyRaw:  bytesToBase64url(syncKeyRaw),
    createdAt:   new Date().toISOString(),
  });
  return { syncNsec, syncNpub, syncKeyRaw };
}

document.getElementById('btn-sync-generate').addEventListener('click', async () => {
  const btn = document.getElementById('btn-sync-generate');
  btn.disabled = true;
  try {
    const passphrase = generateSyncPassphrase();
    await setupSyncIdentity(passphrase);

    document.getElementById('sync-passphrase-value').value = passphrase;
    document.getElementById('sync-passphrase-reveal').classList.remove('hidden');
    const qrContainer = document.getElementById('sync-qr-container');
    qrContainer.innerHTML = '';
    renderQR(qrContainer, passphrase);

    const results = await pushSyncSnapshot();

    document.getElementById('sync-setup-section').classList.add('hidden');
    document.getElementById('sync-manage-section').classList.remove('hidden');
    showPushResult(results);
  } catch (err) {
    alert(t('alert.sync.error', { error: err.message }));
  } finally {
    btn.disabled = false;
  }
});

// On-device friction against scripted passphrase grinding: every attempt
// costs a 600k-iteration PBKDF2 derivation plus relay reads, and too many
// misses lock the join form for a cooldown. Honest scope: this does not (and
// cannot) protect the relay-side snapshot against offline brute force — that
// defence is the passphrase entropy (8 BIP39 words ≈ 88 bits).
const SYNC_JOIN_RATE_LIMIT = { max: 5, windowMs: 10 * 60 * 1000, lockoutMs: 15 * 60 * 1000 };

document.getElementById('btn-sync-join').addEventListener('click', async () => {
  const input = document.getElementById('sync-join-passphrase-input');
  const passphrase = input.value.trim();
  if (!passphrase) return;

  const rl = checkRateLimit('sync-join', SYNC_JOIN_RATE_LIMIT);
  if (!rl.allowed) {
    alert(t('sync.join.error.locked', { minutes: Math.ceil(rl.waitMs / 60000) }));
    return;
  }

  // Only generated passphrases are accepted — see isValidSyncPassphrase in sync.js.
  // Check before deriving anything: a rejected passphrase must never become a
  // persisted (and therefore pushable) identity on this device.
  if (!isValidSyncPassphrase(passphrase)) {
    recordRateLimitedAttempt('sync-join', SYNC_JOIN_RATE_LIMIT);
    alert(t('sync.join.error.weak'));
    return;
  }
  const btn = document.getElementById('btn-sync-join');
  btn.disabled = true;
  try {
    // Derive WITHOUT persisting first: a passphrase that finds nothing must
    // not become a pushable identity on this device. A form-valid typo would
    // otherwise leave the user holding the wrong identity, and a later Push
    // would publish their full snapshot (all card nsecs + contact keys)
    // encrypted under a passphrase no other device knows.
    const { syncNsec, syncNpub, syncKeyRaw } = await deriveSyncIdentity(passphrase);

    const pulled = await pullSyncData(DEFAULT_RELAYS, syncNpub, syncKeyRaw);
    if (!pulled) {
      // A well-formed passphrase that finds no snapshot is a miss — count it.
      // Stay on the setup form and keep the input so the user can retry.
      recordRateLimitedAttempt('sync-join', SYNC_JOIN_RATE_LIMIT);
      setSyncStatus(t('sync.status.nothingFound'), true);
    } else {
      clearRateLimit('sync-join');
      // Proven passphrase — only now does it earn a place on this device.
      await saveSyncIdentity({
        syncNsecHex: bytesToHex(syncNsec),
        syncNpub,
        syncKeyRaw:  bytesToBase64url(syncKeyRaw),
        createdAt:   new Date().toISOString(),
      });
      input.value = '';
      await importBackup(pulled.payload, { navigate: false, fromSync: true });
      refreshVisibleList();
      saveSyncMeta({ ...getSyncMeta(), lastPulledAt: new Date().toISOString() });

      document.getElementById('sync-setup-section').classList.add('hidden');
      document.getElementById('sync-manage-section').classList.remove('hidden');
      setSyncStatus(t('sync.status.pulled'), false);
    }
  } catch (err) {
    reportError(err, 'app.sync-join');
    alert(t('alert.sync.error', { error: err.message }));
  } finally {
    btn.disabled = false;
  }
});

document.getElementById('btn-sync-copy-passphrase').addEventListener('click', async () => {
  const value = document.getElementById('sync-passphrase-value').value;
  try { await navigator.clipboard.writeText(value); } catch {}
  const btn = document.getElementById('btn-sync-copy-passphrase');
  btn.textContent = t('btn.copied');
  setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
});

// Debounced like Save: rapid clicks coalesce into one snapshot publish.
document.getElementById('btn-sync-push').addEventListener('click', debounce(pushSyncNow, 300));

/**
 * Push the current local state as the sync snapshot. Shared by the manual
 * push button and best-effort background pushes after local changes (e.g.
 * card deletion) that must not linger in a stale snapshot.
 * @returns {Promise<Array<{relay: string, ok: boolean}> | null>} per-relay results, or null when no sync identity exists
 */
async function pushSyncSnapshot() {
  const identity = await getSyncIdentity();
  if (!identity) return null;
  const syncNsec   = hexToBytes(identity.syncNsecHex);
  const syncKeyRaw = base64urlToBytes(identity.syncKeyRaw);
  const results    = await pushSyncData(DEFAULT_RELAYS, syncNsec, syncKeyRaw, buildSyncPayload());
  if (results.some(r => r.ok)) {
    saveSyncMeta({ ...getSyncMeta(), lastPushedAt: new Date().toISOString() });
  }
  return results;
}

function showPushResult(results) {
  const okCount = results.filter(r => r.ok).length;
  if (okCount === 0) return setSyncStatus(t('sync.status.push.failed'), true);
  const allOk = okCount === results.length;
  setSyncStatus(allOk ? t('sync.status.pushed') : t('sync.status.pushed.partial'), !allOk);
}

async function pushSyncNow() {
  const identity = await getSyncIdentity();
  if (!identity) return;
  const btn = document.getElementById('btn-sync-push');
  btn.disabled = true;
  try {
    showPushResult(await pushSyncSnapshot());
  } catch (err) {
    reportError(err, 'app.sync-push');
    setSyncStatus(t('alert.sync.error', { error: err.message }), true);
  } finally {
    btn.disabled = false;
  }
}

document.getElementById('btn-sync-pull').addEventListener('click', async () => {
  const identity = await getSyncIdentity();
  if (!identity) return;
  const btn = document.getElementById('btn-sync-pull');
  btn.disabled = true;
  try {
    const syncKeyRaw = base64urlToBytes(identity.syncKeyRaw);
    const pulled = await pullSyncData(DEFAULT_RELAYS, identity.syncNpub, syncKeyRaw);
    if (!pulled) {
      setSyncStatus(t('sync.status.nothingFound'), true);
    } else {
      await importBackup(pulled.payload, { navigate: false, fromSync: true });
      refreshVisibleList();
      saveSyncMeta({ ...getSyncMeta(), lastPulledAt: new Date().toISOString() });
      setSyncStatus(t('sync.status.pulled'), false);
    }
  } catch (err) {
    setSyncStatus(t('alert.sync.error', { error: err.message }), true);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById('btn-sync-delete').addEventListener('click', async () => {
  const identity = await getSyncIdentity();
  if (!identity) return;
  if (!(await openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t('dialog.sync.delete.confirm'),
    confirmLabel: t('sync.btn.delete'),
  }))) return;
  const btn = document.getElementById('btn-sync-delete');
  btn.disabled = true;
  try {
    const results = await deleteSyncData(DEFAULT_RELAYS, hexToBytes(identity.syncNsecHex), base64urlToBytes(identity.syncKeyRaw));
    // Keep the identity when nothing was overwritten, so the user can retry
    if (!results.some(r => r.ok)) {
      setSyncStatus(t('alert.sync.delete.failed'), true);
      return;
    }
    clearSyncIdentity();
    document.getElementById('modal-sync').classList.add('hidden');
    alert(t(results.every(r => r.ok) ? 'alert.sync.deleted' : 'alert.sync.deleted.partial'));
  } catch (err) {
    setSyncStatus(t('alert.sync.error', { error: err.message }), true);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById('btn-sync-rotate').addEventListener('click', async () => {
  if (!(await openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t('dialog.sync.rotate.confirm'),
    confirmLabel: t('sync.btn.rotate'),
  }))) return;
  const identity = await getSyncIdentity();
  if (identity) {
    const btn = document.getElementById('btn-sync-rotate');
    btn.disabled = true;
    try {
      const results = await deleteSyncData(DEFAULT_RELAYS, hexToBytes(identity.syncNsecHex), base64urlToBytes(identity.syncKeyRaw));
      if (!results.some(r => r.ok)) return alert(t('alert.sync.rotate.partial'));
    } catch (err) {
      reportError(err, 'app.sync-rotate');
      return alert(t('alert.sync.rotate.partial'));
    } finally {
      btn.disabled = false;
    }
  }
  clearSyncIdentity();
  document.getElementById('sync-setup-section').classList.remove('hidden');
  document.getElementById('sync-manage-section').classList.add('hidden');
  document.getElementById('sync-passphrase-reveal').classList.add('hidden');
  document.getElementById('sync-passphrase-value').value = '';
});

// ---------------------------------------------------------------------------
// Recovery passphrase — per-card ownership recovery (see recovery.js)
//
// Manage (editor → 🛟): generate/replace/remove the passphrase-encrypted copy
// of the card's signing key published to its relays.
// Recover (Advanced → Recover card): share link + passphrase → full
// ownership restored on this device.
// ---------------------------------------------------------------------------

function setRecoveryStatus(msg, isError) {
  const el = document.getElementById('recovery-status');
  el.textContent = msg;
  el.className   = isError ? 'status-msg error' : 'status-msg success';
}

/** Sync the manage-modal buttons/labels with the current card state. */
function updateRecoveryModalState() {
  const card   = getCard(activeCardId);
  const has    = !!card?.recovery;
  const status = document.getElementById('recovery-status');
  if (has) {
    status.textContent = t('recovery.status.set');
    status.className   = 'status-msg success';
  } else {
    status.textContent = t('recovery.status.none');
    status.className   = 'status-msg';
  }
  document.getElementById('btn-recovery-generate').textContent =
    has ? t('recovery.btn.regenerate') : t('recovery.btn.generate');
  document.getElementById('btn-recovery-remove').classList.toggle('hidden', !has);
}

function openRecoveryModal() {
  const card = getCard(activeCardId);
  if (!card) return;
  document.getElementById('recovery-label').textContent = card.label;
  document.getElementById('recovery-reveal').classList.add('hidden');
  document.getElementById('recovery-passphrase-value').value = '';
  updateRecoveryModalState();
  document.getElementById('modal-recovery').classList.remove('hidden');
}

function closeRecoveryModal() {
  document.getElementById('modal-recovery').classList.add('hidden');
  // Don't let the one-time passphrase linger in the DOM after close
  document.getElementById('recovery-passphrase-value').value = '';
}

document.getElementById('btn-recovery').addEventListener('click', openRecoveryModal);
document.getElementById('btn-recovery-close').addEventListener('click', closeRecoveryModal);
document.getElementById('modal-recovery').addEventListener('click', e => {
  if (e.target === e.currentTarget) closeRecoveryModal();
});

document.getElementById('btn-recovery-copy').addEventListener('click', async () => {
  const value = document.getElementById('recovery-passphrase-value').value;
  try { await navigator.clipboard.writeText(value); } catch {}
  const btn = document.getElementById('btn-recovery-copy');
  btn.textContent = t('btn.copied');
  setTimeout(() => { btn.textContent = t('btn.copy'); }, 2000);
});

/** Best-effort sync refresh after a recovery change, so another device
 *  pulling a stale snapshot doesn't keep the old `recovery` flag. */
function pushSyncAfterRecoveryChange() {
  (async () => {
    const identity = await getSyncIdentity();
    if (identity) {
      pushSyncSnapshot().catch(err => reportError(err, 'app.sync-push-after-recovery'));
    }
  })();
}

document.getElementById('btn-recovery-generate').addEventListener('click', async () => {
  const card = getCard(activeCardId);
  if (!card) return;

  // Replacing an existing passphrase invalidates the old one — confirm first
  if (card.recovery && !(await openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t('dialog.recovery.replace.confirm', { label: card.label }),
    confirmLabel: t('recovery.btn.regenerate'),
  }))) return;

  const btn = document.getElementById('btn-recovery-generate');
  btn.disabled = true;
  try {
    const passphrase = generateRecoveryPassphrase();
    const results = await setRecoveryData(card.relays, hexToBytes(card.nsec), activeCardId, passphrase);
    const okCount  = results.filter(r => r.ok).length;
    if (okCount === 0) throw new Error('No relay accepted the recovery event');

    // Persist the flag so the editor can show state without a relay round-trip
    const cards = getCards();
    const idx   = cards.findIndex(c => c.id === activeCardId);
    if (idx >= 0) { cards[idx].recovery = true; saveCards(cards); }

    // Shown once — never persisted (see recovery.reveal.warning)
    document.getElementById('recovery-passphrase-value').value = passphrase;
    document.getElementById('recovery-reveal').classList.remove('hidden');
    const qrContainer = document.getElementById('recovery-qr-container');
    qrContainer.innerHTML = '';
    renderQR(qrContainer, passphrase);

    updateRecoveryModalState();
    const allOk = results.every(r => r.ok);
    setRecoveryStatus(
      allOk
        ? t('recovery.status.published')
        : t('recovery.status.published.partial', { ok: okCount, n: results.length }),
      !allOk
    );
    pushSyncAfterRecoveryChange();
  } catch (err) {
    reportError(err, 'app.recovery-generate');
    setRecoveryStatus(t('recovery.error.publish'), true);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById('btn-recovery-remove').addEventListener('click', async () => {
  const card = getCard(activeCardId);
  if (!card || !card.recovery) return;
  if (!(await openConfirmModal({
    title:        t('dialog.confirm.generic.title'),
    body:         t('dialog.recovery.remove.confirm', { label: card.label }),
    confirmLabel: t('recovery.btn.remove'),
  }))) return;

  const btn = document.getElementById('btn-recovery-remove');
  btn.disabled = true;
  try {
    const results = await removeRecoveryData(card.relays, hexToBytes(card.nsec), activeCardId);
    if (!results.some(r => r.ok)) throw new Error(t('status.publish.noRelay'));
    const cards = getCards();
    const idx   = cards.findIndex(c => c.id === activeCardId);
    if (idx >= 0) { delete cards[idx].recovery; saveCards(cards); }
    updateRecoveryModalState();
    document.getElementById('recovery-reveal').classList.add('hidden');
    document.getElementById('recovery-passphrase-value').value = '';
    setRecoveryStatus(t('recovery.status.removed'), false);
    pushSyncAfterRecoveryChange();
  } catch (err) {
    reportError(err, 'app.recovery-remove');
    setRecoveryStatus(t('recovery.error.remove'), true);
  } finally {
    btn.disabled = false;
  }
});

// --- Recover a card from a share link + passphrase (Advanced menu) --------

// Same friction limiter as the sync join form: every attempt costs a 600k
// PBKDF2 derivation plus relay reads. Offline brute force is what actually
// matters and is defeated by passphrase entropy — see recovery.js.
const RECOVER_RATE_LIMIT = { max: 5, windowMs: 10 * 60 * 1000, lockoutMs: 15 * 60 * 1000 };

function setRecoverStatus(msg, isError) {
  const el = document.getElementById('recover-status');
  el.textContent = msg;
  el.className   = isError ? 'status-msg error' : 'status-msg';
}

document.getElementById('btn-adv-recover').addEventListener('click', () => {
  document.getElementById('modal-advanced').classList.add('hidden');
  setRecoverStatus('', false);
  document.getElementById('recover-status').className = 'status-msg';
  document.getElementById('modal-recover').classList.remove('hidden');
});

document.getElementById('btn-recover-cancel').addEventListener('click', () => {
  document.getElementById('modal-recover').classList.add('hidden');
});

document.getElementById('modal-recover').addEventListener('click', e => {
  if (e.target === e.currentTarget) e.currentTarget.classList.add('hidden');
});

document.getElementById('btn-recover-confirm').addEventListener('click', async () => {
  const linkInput = document.getElementById('recover-link-input');
  const passInput  = document.getElementById('recover-passphrase-input');
  const err        = (key) => setRecoverStatus(t(key), true);

  const parsed = parsePastedShareLink(linkInput.value);
  if (!parsed || !parsed.naddr) return err('recover.error.link');

  let decoded;
  try { decoded = naddrDecode(parsed.naddr); }
  catch { return err('recover.error.link'); }
  if ((!parsed.key || parsed.invite) && decoded.kind !== CARD_KIND) return err('recover.error.link');

  const passphrase = passInput.value.trim();
  if (!passphrase) return err('recover.error.weak');

  const rl = checkRateLimit('recover', RECOVER_RATE_LIMIT);
  if (!rl.allowed) {
    return err('recover.error.locked');
  }
  // Only generated passphrases are accepted — same rationale as sync join
  if (!isValidRecoveryPassphrase(passphrase)) {
    recordRateLimitedAttempt('recover', RECOVER_RATE_LIMIT);
    return err('recover.error.weak');
  }

  const btn = document.getElementById('btn-recover-confirm');
  btn.disabled = true;
  setRecoverStatus(t('recover.status.working'), false);
  try {
    const relays = [...new Set([
      ...(decoded.relays || []).filter(isValidRelayUrl),
      ...DEFAULT_RELAYS,
    ])];

    // Link locates the card (naddr), passphrase unlocks the signing key
    const nsecBytes = await recoverCardSecret(relays, decoded.pubkey, decoded.identifier, passphrase);
    const nsecHex   = bytesToHex(nsecBytes);

    if (getCards().some(c => c.id === decoded.identifier && c.nsec === nsecHex)) {
      clearRateLimit('recover');
      setRecoverStatus(t('recover.status.alreadyOwned'), false);
      return;
    }

    const existing = getCards().find(c => c.id === decoded.identifier);
    if (existing && existing.nsec !== nsecHex) return err('recover.error.cardConflict');

    // A keyless approval invite gets its current AES key and access lists from
    // the owner-state event; a secret link keeps the legacy recovery flow.
    const approvalInvite = !parsed.key || parsed.invite;
    const approvalState = !approvalInvite
      ? null
      : await recoverApprovalState(relays, decoded.pubkey, decoded.identifier, nsecBytes);
    const recoveredKey = approvalState?.key || parsed.key;

    let fields = null;
    let event  = null;
    try {
      event = await fetchCard(relays, decoded.pubkey, decoded.identifier);
    } catch (fetchError) {
      if (approvalState) throw fetchError;
    }
    if (approvalState && !event) return err('recover.error.cardUnavailable');
    if (event) {
      try {
        const aesKey = await fragmentToKey(recoveredKey);
        fields = parseVCard(await decryptVCard(event.content, aesKey));
        fields.__relayTs = event.created_at ? event.created_at * 1000 : Date.now();
      } catch {
        return err(approvalState ? 'recover.error.approvalCardMismatch' : 'recover.error.keyRotated');
      }
    }

    const cards   = getCards();
    const idx     = cards.findIndex(c => c.id === decoded.identifier);
    const existingCard = idx >= 0 ? cards[idx] : null;
    const cardObj = {
      ...existingCard,
      id:       decoded.identifier,
      label:    existingCard?.label || fields?.fn || t('recover.default.label'),
      nsec:     nsecHex,
      npub:     decoded.pubkey,
      key:      recoveredKey,
      relays:   [...new Set([...(existingCard?.relays || []), ...relays])],
      recovery: true,  // the blob we just decrypted is live on the relays
      ...(approvalState || {}),
    };
    if (existing) cards[idx] = cardObj; else cards.push(cardObj);
    saveCards(cards);
    if (fields) localStorage.setItem(STORAGE_KEYS.fields(cardObj.id), JSON.stringify(fields));

    clearRateLimit('recover');
    linkInput.value = '';
    passInput.value = '';
    document.getElementById('modal-recover').classList.add('hidden');
    alert(t(approvalState ? 'recover.status.done.approval' : 'recover.status.done', { label: cardObj.label }));
    go('/cards');
  } catch (e) {
    reportError(e, 'app.recover-card');
    // Only real misses count toward the limiter — network errors don't
    if (e?.code === 'no-recovery' || e?.code === 'bad-passphrase'
        || e?.code === 'key-mismatch' || e?.code === 'bad-format') {
      recordRateLimitedAttempt('recover', RECOVER_RATE_LIMIT);
    }
    if (e?.code === 'no-recovery')       err('recover.error.none');
    else if (e?.code === 'bad-passphrase' || e?.code === 'key-mismatch') err('recover.error.passphrase');
    else if (e?.code === 'bad-format')   err('recover.error.none');
    else if (e?.code === 'no-owner-state' || e?.code === 'bad-owner-state') err('recover.error.ownerState');
    else                                 err('recover.error.network');
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// Dynamic field add buttons
// ---------------------------------------------------------------------------

document.getElementById('btn-add-tel').addEventListener('click', () => addDynamicField('tel-list', 'tel', t('editor.tel.placeholder')));
document.getElementById('btn-add-email').addEventListener('click', () => addDynamicField('email-list', 'email', t('editor.email.placeholder')));
document.getElementById('btn-add-org').addEventListener('click', () => addDynamicField('org-list', 'org', t('editor.org.placeholder')));
document.getElementById('btn-add-title').addEventListener('click', () => addDynamicField('title-list', 'title', t('editor.jobtitle.placeholder')));
document.getElementById('btn-add-url').addEventListener('click', () => addDynamicField('url-list', 'url', t('editor.url.placeholder')));
document.getElementById('btn-add-adr').addEventListener('click', () => addAdrField());
document.getElementById('btn-add-note').addEventListener('click', () => addDynamicField('note-list', 'note', t('editor.note.placeholder')));

// ---------------------------------------------------------------------------
// QR code helper
// ---------------------------------------------------------------------------

function renderQR(container, text) {
  if (typeof window.qrcode === 'undefined') return;
  try {
    const qr = window.qrcode(0, 'M');
    qr.addData(text);
    qr.make();

    const tempDiv = document.createElement('div');
    tempDiv.innerHTML = qr.createSvgTag({ scalable: false, cellSize: 4, margin: 4 });
    const svgEl   = tempDiv.querySelector('svg');
    const svgData = new XMLSerializer().serializeToString(svgEl);
    const svgBlob = new Blob([svgData], { type: 'image/svg+xml;charset=utf-8' });
    const svgUrl  = URL.createObjectURL(svgBlob);

    const size   = 320;
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = size;
    const ctx    = canvas.getContext('2d');
    const tmpImg = new Image();
    tmpImg.onload = () => {
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, size, size);
      ctx.drawImage(tmpImg, 0, 0, size, size);
      URL.revokeObjectURL(svgUrl);
      const img = document.createElement('img');
      img.src   = canvas.toDataURL('image/png');
      img.alt   = 'QR code';
      img.style.cssText = 'display:block;width:100%;max-width:320px;margin:0 auto;border-radius:4px;';
      container.appendChild(img);
    };
    tmpImg.src = svgUrl;
  } catch {}
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

/** Build the full share URL (includes #AES-key fragment) */
function buildShareUrl(card) {
  const naddr = naddrEncode(card.npub, card.id, card.relays);
  return `${location.origin}${CARD_PATH}?naddr=${naddr}#${card.key}`;
}

/** Build the auto-download URL (?dl=1) — triggers .vcf download on open */
function buildDownloadUrl(card) {
  const naddr = naddrEncode(card.npub, card.id, card.relays);
  return `${location.origin}${CARD_PATH}?naddr=${naddr}&dl=1#${card.key}`;
}

/** Canonical URL for vCard SOURCE field (no fragment, no key).
 *  Approval cards carry &invite=1 so the URL opens the approval flow
 *  instead of the two-part key-entry screen. */
function canonicalUrl(cardId, npub, relays, invite = false) {
  const naddr = naddrEncode(npub, cardId, relays);
  return `${location.origin}${CARD_PATH}?naddr=${naddr}${invite ? '&invite=1' : ''}`;
}

/** True if the stored key fragment decrypts the given encrypted blob */
async function keyDecryptsBlob(keyFragment, encryptedBlob) {
  try {
    const key = await importCardKey(keyFragment);
    await decryptVCard(encryptedBlob, key);
    return true;
  } catch { return false; }
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

init();
