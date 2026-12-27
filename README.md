# Campfire Web/PWA Lite Client (`@campfire/web`)

Zero-3D, zero-dependency, Apache-2.0 Web/PWA Lite Client (`@campfire/web@0.9.0`) for **Campfire**. It matches server protocol **v0.12** and the Godot desktop client `ThemeManager`.

---

## Key Features

- **Zero 3D and zero runtime dependencies:** Uses plain ES modules with no bundler or external npm runtime packages.
- **Theme parity:** Includes all **13 semantic tokens** and **7 built-in presets** (`campfire_dark`, `light`, `terminal`, `darcula`, `hacker`, `tango_dark`, `tango_light`). Supports custom theme JSON validation, import, and export.
- **Zero hardcoded colors:** `src/styles.css` and `src/app.js` use CSS custom properties from `src/themes.js` only.
- **Self-hosted PQ WASM WebWorker:** Compiles MIT `liboqs 0.15.0` (`ML-KEM-768`, `ML-DSA-65`, `OQS_USE_OPENSSL=OFF`) and CC0/BSD-2-Clause `Monocypher 4.0.2` (`X25519`, `Ed25519`, `64 MiB` `Argon2id`) into `public/assets/campfire_pq.wasm`. Uses `emsdk 7.0.5` and verifies byte-for-byte parity with `pqc_v1_vectors.json` (see [`THIRD_PARTY_NOTICES.txt`](./THIRD_PARTY_NOTICES.txt)). Runs in a dedicated ES-module WebWorker with same-origin loading and `SHA-384` SRI checks at build time and runtime. Uses zero classical fallback (`PqProviderUnavailableError` when missing).
- **Live E2EE auth, CEK wrapping, and messaging:** Supports challenge-login, `Argon2id`, MFA prompts, vault unwrap (`vaultKey` zeroed immediately), and `sender_device_id` to `author_id` checks. Validates `32 B` CEK envelopes, TOFU pins, and live send/edit/delete over WebSocket. Tampered edits keep the last verified text. Uses single-flight `401` refresh with monotonic epoch guards, Safety Fingerprints over `1984`-byte `ik_sig_pub`, and secret zeroing on `logout()` and `destroy()`.
- **DM calling, federated attachments, and P2P file transfers (Phase 9.8):** Adds E2EE DM LiveKit calling, federated encrypted attachments, and `campfire-p2p-file-v1` WebRTC file transfers (`src/p2p_file_transfer.js`). Verifies Hybrid `Ed25519 + ML-DSA-65` signals before decryption, chunks files into `64 KiB` `CFP2` frames with `SHA-384` checks, and defaults `iceServers` to `[]` (no third-party STUN/TURN defaults).
- **Virtualized message feed (`<= 40` rows):** Uses `RENDER_REGIONS` dirty bitmasks for small DOM updates. Keeps inputs persistent and wipes DM-ID and Markdown caches on `dm_removed`, leave, `logout()`, `visitPortal()`, `returnHome()`, and `destroy()`.
- **Federation Portals and The Campsite (`src/campsite.js`):** Shows 1–2 hop peer gossip and Nexus directories on a `0%` 3D GPU 2D map with Guest Passport travel. Verifies cards with WASM `pqSigVerify`. Rejects unverified third-party Nexus cards by default and marks unverified gossip cards with **`Unverified gossip`**.
- **Zero-plaintext local cache (`src/cache.js`):** Stores only `AES-256-GCM` `{ iv, ciphertext }` blobs in IndexedDB. `purgeUnreadable()` removes stale rows on open. Logout wipes the store.
- **XSS and CSP defense (`src/sanitize.js`, `public/index.html`):** Allows `http` and `https` URLs only. Escapes HTML and renders Markdown with a bounded LRU cache. Sets strict CSP (`script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self' https: wss:; form-action 'none';`). `campfire-server/Caddyfile` adds `frame-ancestors 'none'`.
- **Secure transport and hashed PWA cache (`src/api.js`, `src/ws.js`, `src/sw.js`):** Uses same-origin REST and WSS with first-frame auth only (no query tokens). Stamps `CACHE_NAME` with a `SHA-256` bundle hash (`campfire-shell-v<version>-<hash12>`). Bypasses `/api/*`, `/livekit/*`, and non-GET requests.
- **Safe avatar cropping (`src/avatar_crop.js`):** Reads binary headers for PNG, JPEG, WebP, and GIF before creating `new Image()`. Enforces `<= 4096×4096` and `<= 16,777,216` pixels. Crops to `256×256` PNG/WebP and strips EXIF/GPS metadata.
- **Optional LiveKit SFrame adapter (`src/livekit_adapter.js`):** Supports audio-only campfires and 2D video calls when `livekit-client` is loaded.

---

## Prerequisites

- **Node.js 20+** (Node.js 24+ recommended to run full PQ WASM vector tests).
- **Optional (only to rebuild `public/assets/campfire_pq.wasm`):** `emsdk`, `cmake`, `ninja`, and pinned `liboqs 0.15.0` and `Monocypher 4.0.2` in `wasm/.cache/`.

---

## Download the Code

Clone the `main` branch next to `campfire-server/`:

```bash
git clone --branch main https://github.com/omegamike84/campfire-web.git
cd campfire-web
```

To use a specific release tag instead of `main`, run `git checkout <release-tag>`.

---

## Build and Install

### Build the Static Bundle

1. Optional: Rebuild `public/assets/campfire_pq.wasm` only if you changed C/WASM code:

```bash
bash wasm/build_wasm.sh
```

2. Run the build script (checks the `SHA-384` SRI pin on `campfire_pq.wasm` and writes `dist/` and `dist/build-manifest.json`):

```bash
node scripts/build.mjs
```

You can also run `npm run build`.

3. Run the test suite:

```bash
node --test test/*.test.mjs
```

You can also run `npm test`.

### Install and Serve

- **With `campfire-server` Docker Compose:** Place `campfire-web/` next to `campfire-server/`. By default, `campfire-server/docker-compose.yml` mounts `../campfire-web/dist` read-only at `/srv/web`. Set `CAMPFIRE_WEB_DIR` in `campfire-server/.env` if you use a different path.
- **With another static HTTPS server:** Copy the contents of `dist/` to your web root. Configure these HTTP response headers:
  - `Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self' https: wss:; frame-ancestors 'none';`
  - Serve `.wasm` files with `Content-Type: application/wasm`.

**Note:** When testing against `campfire-server`'s `docker-compose.dev.yml` (`https://localhost`), trust `/tmp/campfire-caddy-root.crt` in your browser or OS. That lets `wss://` sockets and the Service Worker register.

---

## Upgrade After a Release

1. Fetch and pull the latest `main` branch (or check out a release tag):

```bash
git fetch origin
git checkout main
git pull --ff-only origin main
```

To upgrade to a tagged release instead, run `git checkout <release-tag>`.

2. Rebuild `dist/` and run the test suite:

```bash
node scripts/build.mjs
node --test test/*.test.mjs
```

3. If you serve `dist/` with `campfire-server` Docker Compose, no container restart is needed. `scripts/build.mjs` keeps the `dist/` directory inode, so Caddy serves the new files immediately.
4. If you use a different web server, copy the new `dist/` contents to your web root.
5. Reload the browser. The build stamps a new `SHA-256` `CACHE_NAME` into `dist/src/sw.js`, so the browser loads the new release.

---

## License

Apache License 2.0 — see [`LICENSE`](./LICENSE) and [`THIRD_PARTY_NOTICES.txt`](./THIRD_PARTY_NOTICES.txt).
