# NostCard

Decentralized, zero-knowledge, client-side encrypted contact card (vCard) sharing via the Nostr protocol.

Owners publish AES-256-GCM encrypted contact data as signed Nostr events to public relays.  
Recipients open a single link in any browser — no app install, no account, no central server.

**Live demo:** <https://tompatulpan.github.io/nostcard>

## Decentralized — any client works

The card data lives on Nostr relays, not on any particular website. NostCard is just one client: the same encrypted events can be read by any deployment of this app (any host, even `localhost`) or by any Nostr client that understands `kind:36350` events. If this app or its hosting domain disappears, your cards survive on the relays — see [Accessing a card without the original domain](#accessing-a-card-without-the-original-domain).

## Why not just upload a `.vcf` to Dropbox?

You could — and a static file is fine for a one-time handoff. NostCard exists for everything after that:

1. **Privacy from the storage itself.** A cloud host sees your unencrypted personal data; a Nostr relay only ever sees AES-256-GCM ciphertext. The decryption key lives in the URL fragment (`#key`), which browsers never send to any server — the relay cannot read the card even if it wants to. (The share link itself is still the password; see [Trust models](README.md#trust-models).)
2. **Links that keep working.** On a cloud provider, a share link lives only as long as that provider hosts your file — close the account, hit a quota, or move the file and the link is dead. NostCard republishes the card as a NIP-33 addressable event with the same d tag across multiple relays, so the link you shared keeps serving your latest details with no single provider able to switch it off.
3. **A contact relationship**, not a one-off download. Receiving a NostCard link on a personal device saves it locally — the start of an address book of saved contacts that shows each owner's latest details whenever opened. In-person pairing (+ Connect) makes the exchange mutual: both people walk away with each other's card. A static file is download-and-done; there's nothing to build a contact list from.
4. **Updatable contacts (future direction).** Nostr ties a card to a public key (`npub`). If the card is signed with the owner's real identity, a future client could watch relays in the background and refresh the entry in a recipient's address book whenever the owner changes their number — no new link, no re-download. This is a direction, not a feature NostCard ships today.

## How it works

![Simplified overview of NostCard](docs/how-it-works-simple.svg)

- The **AES key** lives exclusively in the URL fragment (`#key`) — browsers never send it to any server.
- The **encrypted blob** is stored on public Nostr relays as a NIP-33 addressable event (kind 36350).
- The **relay** only ever sees ciphertext. It cannot read the contact data.
- Updating a card re-publishes a new event; relays auto-replace it (same `d` tag). No API token needed.

### Detailed flow diagram

![How NostCard works — owner, Nostr relays, recipient, and the share link](docs/how-it-works.svg)

### Signing identity

Each card is signed by its own Nostr keypair, generated in your browser. At creation you can instead paste an existing private key (`nsec…` or 64-char hex) to sign the card with your real Nostr identity — recipients can then verify the card against your known `npub` on any Nostr client. The public key is visible on the relays either way; using your main identity publicly links the card to it.

## Using the app

1. **Create a card** — a fresh Nostr identity and AES encryption key are generated inside your browser. Nothing is sent anywhere yet.
2. **Fill in your details** and press *Save & publish* — the card is encrypted (AES-256-GCM) and published to public relays.
3. **Share it** (see below) — recipients open a plain link in any browser. No app, no account.
4. **Keep it live** — saving again updates the same card, so every shared link always shows your latest details.

Your keys never leave your browser except inside the links you share. Use *Advanced → Backup* to move to another device.

## Ways to share a card

- **Share link** — the decryption key rides in the `#fragment`. Anyone with the full link can view the card.
- **QR code** — the share dialog renders the link as a scannable QR code.
- **Add-to-contacts link** — opens with a `?dl=1` parameter and downloads the card as a `.vcf` file straight into the contacts app.
- **In-person pairing** — *+ Connect* starts a mutual exchange: one person shows a QR, the other scans it, and both pick which card to share back. Codes stop working after 30 minutes and the exchange is scrubbed from the relays afterwards (best-effort). Treat a pairing code like a password — if it may have been photographed, rotate the card key.

## Trust models

The share link **is the password** — anyone holding the full link can read the card. For extra safety, send the base link and the `#key` through two different channels (e.g. email + Signal).

When a recipient opens a card, the app asks where they are, and the answer controls what is stored on that device:

| Choice | What happens |
| --- | --- |
| **My personal device** | Link saved locally, device remembered for 30 days, `.vcf` download allowed, bookmarking encouraged. |
| **Shared / public computer** | Nothing saved. Session auto-clears on tab switch, after 5 minutes, or on "Done". Download disabled. |

Owner controls:

- **Rotate key** — re-encrypts with a new key and re-publishes; all old links stop working immediately.
- **Delete card** — removes local credentials and sends a NIP-09 deletion request (best-effort; an archived relay may keep a copy).
- **Verify privacy** — a built-in proof page shows exactly what a relay sees versus what the key unlocks.

The app ships with a full in-app help page at `index.html#/help`.

## Quick start (local dev)

```bash
npm install
npm run dev          # serves public/ at http://localhost:8123
```

No build step. nostr-tools is bundled into `public/vendor/nostr-tools.js` (rebuild with `npm run build:vendor`) — no CDN is used at runtime.

`npm run dev` enforces the same security headers as production via `public/serve.json`. Production headers live in `public/_headers` (Cloudflare Pages). Each page also carries the CSP and referrer policy as `<meta>` tags, for hosts that ignore `_headers` — keep the resource rules in step (a `<meta>` CSP cannot set `frame-ancestors`, and it allows `ws:` for local test relays).

---

## Deployment

### Cloudflare Pages

```bash
# First time: authenticate
npx wrangler login

# Create the Pages project (once)
npx wrangler pages project create nostcard

# Deploy or update (every time)
npm run deploy
```

The deploy script runs `wrangler pages deploy public --project-name nostcard`.  
Your site is live at `https://nostcard.pages.dev` (or a custom domain you configure in the Cloudflare dashboard).

**Cloudflare dashboard (no CLI):**  
Go to [pages.cloudflare.com](https://pages.cloudflare.com) → Create project → Direct Upload → drag & drop the `public/` folder.

---

### GitHub Pages

The repo ships with a deploy workflow (`.github/workflows/deploy.yml`) that publishes `public/` on every push to `main`.

1. Push the repo to GitHub.
2. Go to **Settings → Pages → Build and deployment → Source** → select **GitHub Actions**.
3. GitHub serves the site at `https://<username>.github.io/<repo>/` and redeploys automatically on every push.

**Working deployment:** <https://tompatulpan.github.io/nostcard>

GitHub Pages ignores `_headers`: only the `<meta>` CSP and referrer policy apply there. It cannot send `X-Frame-Options` or `frame-ancestors`, so `theme-boot.js` hides the page when it is framed.

---

### Netlify

```bash
# CLI deploy
npm install -g netlify-cli
netlify deploy --dir public --prod
```

Or connect the GitHub repo in the Netlify dashboard and set **Publish directory** to `public`. Leave Build command empty.

---

### Any static host (nginx, Caddy, Apache, …)

Copy the contents of `public/` to your web root. No server-side logic required.

Set the security headers from `public/_headers` in your host config — CSP (`script-src 'self'`, `connect-src 'self' wss:`, etc.), `X-Content-Type-Options`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. `_headers` is the source of truth for the exact policy.

---

## Accessing a card without the original domain

The card data lives on Nostr relays, not on your hosting domain. If the original URL host goes down, the encrypted blob is still available on every relay the card was published to.

### Option 1 — Open with any other deployment of this app

Host the `public/` folder anywhere (even `localhost`) and construct the card URL manually:

```
http://localhost:8123/card?naddr=<naddr1...>#<AES-key>
```

The `naddr` encodes the relays, so the new host will fetch the blob from the same Nostr relays.  
The `#AES-key` must come from the original share URL (the fragment is never stored server-side).

### Option 2 — Fetch the event with any Nostr client and decrypt locally

1. Decode the `naddr` from the share URL with any NIP-19 decoder (e.g. [nostr.band](https://nostr.band) or `nip19.decode()`).
2. Query the listed relays for `kind:36350` with the matching `pubkey` and `d` tag.
3. Take the `content` field (base64 blob), decode the AES key from the URL fragment, and decrypt with AES-256-GCM.

### Option 3 — Save the card as a .vcf while the link is live

On a trusted device, the recipient view offers a **Download .vcf** button. This saves the plaintext contact permanently to the device, independent of any relay or host.

---

## Security notes

- The AES key is **only** in the URL `#fragment` — never in query params, never sent to a server.
- `nsec` (Nostr private key) is stored as raw hex in `localStorage`. Never logged.
- All user strings are DOM-sanitised (`textContent` / explicit escaping). No `innerHTML` with user data.
- Trust gate TTL: trusted-device flag expires after 30 days.

### Known residual risks (accepted)

- **Card keys live in plaintext `localStorage`** (`e2e:cards` holds each card's `nsec` + AES key). Any XSS on the page's origin could read them. The primary defence is the strict CSP (`public/_headers` and each page's `<meta>`: `script-src 'self'`, `object-src 'none'`), not encryption — a page-origin script could re-derive any wrapper key anyway. The sync identity is additionally stored encrypted (`secureStorage.js`), which protects against a *passive* leak of a browser-profile dump, not against XSS.
- **The sync passphrase equals full keyring access.** The sync snapshot on the relays contains every card's private key, encrypted only under the 8-word passphrase (≈88 bits, 600k PBKDF2 iterations). Anyone holding the passphrase can read *and overwrite* the snapshot. Losing it means losing sync (the cards on each device and the share links keep working); leaking it means total compromise — rotate keys if in doubt.
- **Sync is last-writer-wins** — no conflict resolution or version pinning. Two devices editing concurrently can clobber each other; a malicious passphrase holder can wipe the snapshot (recoverable by pushing again from any device).
- **Relay deletions are best-effort** (NIP-09). Deleting a card also overwrites the relay event with an empty one, but relays that ignore deletions may retain history — assume anything published is permanently public.

### Future risks: AI and quantum computers (plain language)

**Short answer: your data is safe for anything practical — with one small asterisk.**

- **How your data is protected today.** Your card details are locked with the same kind of encryption banks and governments use (AES-256). Even the fastest computers on Earth would need longer than the age of the universe to break it by guessing. Recovery passphrases are 8 randomly generated words — deliberately not something you invent yourself, because humans are predictable and computers are good at guessing human choices.
- **What about AI?** AI doesn't change the math. It can't "figure out" encryption — there is nothing to figure out, only trillions of wrong guesses. What AI *can* do is help criminals trick *people* (fake messages, phishing) into handing over passwords. That is why the app never lets you type your own weak passphrase and why the passphrase is shown only once.
- **What about quantum computers?** Future quantum machines could, in principle, break one specific part of the system — the Nostr layer that carries encrypted access requests (NIP-44, which relies on secp256k1 key exchange). But this affects **all of Nostr and most of the internet**, not just this app; when the world upgrades (years before any machine is powerful enough), this app upgrades with it. Your actual card content is protected by a second, separate lock (AES-256) that quantum computers only weaken slightly — still far beyond reach. Experts do not expect machines capable of this before roughly 2035–2045, if ever.
- **What if the connection itself (HTTPS/TLS) is broken?** Two very different cases. The connection between your browser and the Nostr relays carries only encrypted data, so breaking it reveals nothing new — the relays already see only ciphertext, and forged events are rejected by signature checks. The connection between your browser and the *website serving the app* is the sensitive one: an attacker who could tamper with it could serve a modified app that steals your keys — no encryption-breaking needed. That is why the app ships with strict security headers (CSP, frame protection) and why you should only ever use the official HTTPS address.
- **What you should do:** nothing different. Use a generated passphrase, store it somewhere safe, delete recovery data you no longer need, and only open card links from the official HTTPS address.

## File structure

```
public/
  index.html   owner UI
  card.html    recipient read-only view
  app.js       owner logic
  card.js      recipient logic
  nostr.js     Nostr layer (publish, fetch, naddr encode/decode)
  crypto.js    AES-256-GCM helpers (Web Crypto API)
  vcard.js     vCard 3.0 builder / parser
  css/         stylesheets, split by concern — load order defines the cascade:
               theme.css (Classic light/dark tokens) → base.css (reset, layout,
               forms, buttons) → components.css (screens, modals, lists) →
               responsive.css (phone/touch media-query overrides, loaded last)
  theme-boot.js  pre-paint light/dark application (no flash, CSP-safe)
  theme.js     light/dark toggle (persists to localStorage, syncs meta theme-color)
  qrcode.js    QR code library
```

## Acknowledgements
* With the assistance of [Mistral Vibe](https://mistral.ai/).
