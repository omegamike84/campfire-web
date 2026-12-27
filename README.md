# Campfire Web/PWA Lite Client (`@campfire/web`)

Zero-3D, zero-dependency, Apache-2.0 Web/PWA Lite Client (`@campfire/web@0.9.0`) matching Campfire server protocol **v0.11** (Phases 5.5–9.1) and the Godot desktop client's `ThemeManager` 1:1.

## Highlights

- **Zero 3D / lightweight ES modules**: no bundler or external npm runtime dependencies required.
- **Exact theme parity**: all **13 semantic tokens** and **7 built-in presets** (`campfire_dark`, `light`, `terminal`, `darcula`, `hacker`, `tango_dark`, `tango_light`) plus strict custom theme JSON validation and import/export.
- **Zero hardcoded colors**: `src/styles.css` and `src/app.js` bind exclusively to CSS custom properties driven by `src/themes.js`.
- **Fail-closed post-quantum cryptography & Safety Fingerprints (`src/crypto.js`, `src/app.js`)**: WebCrypto AES-256-GCM / HKDF-SHA384 / HMAC-SHA384 / SHA-384 with a pluggable `PqProvider` (`ML-KEM-768` + `ML-DSA-65`). When no PQ WASM provider is registered (full self-hosted WASM worker arrives in Phase 9.5), PQ operations throw `PqProviderUnavailableError` and the UI displays an explicit notice — **never** downgrading to classical-only crypto. Peer Safety Fingerprints compute strictly over active `1984`-byte `ik_sig_pub` keys from `GET /api/v1/users/{id}/keys` and fail closed with an unavailable notice whenever keys cannot be verified.
- **Federation Portals & "The Campsite" Discovery Explorer (`src/campsite.js`)**: Browse 1–2 hop peer gossip and opt-in Nexus directories on a `0%`-3D-GPU 2D Constellation map with one-click Phase 8 Guest Passport travel. Wires `pqSigVerify` whenever `isPqAvailable()`, rejects unverified third-party Nexus cards fail-closed by default, and marks unverified non-local neighborhood gossip cards with an explicit **`Unverified gossip`** badge.
- **Zero-plaintext local cache (`src/cache.js`)**: AES-256-GCM encrypted IndexedDB store holding only `{ iv, ciphertext }` blobs; `purgeUnreadable()` clears stale/unreadable ephemeral ciphertext rows on open, and logout wipes the store completely.
- **Strict XSS & CSP defense (`src/sanitize.js`, `public/index.html`)**: `http`/`https`-only URL validator (blocks `javascript:`, `data:`, `vbscript:`, userinfo, and control chars), HTML escaping, safe DOM-based Markdown rendering, and CSP (`connect-src 'self' https: wss:` in `<meta>` + authoritative `frame-ancestors 'none'` served via HTTP headers in `campfire-server/Caddyfile`).
- **Secure transport & hashed PWA cache (`src/api.js`, `src/ws.js`, `src/sw.js`)**: same-origin REST, same-origin WSS with first-frame auth only and zero query tokens, and a Service Worker whose `CACHE_NAME` is stamped with a deterministic SHA-256 bundle hash (`campfire-shell-v<version>-<hash12>`) by `scripts/build.mjs` while strictly bypassing `/api/*`, `/livekit/*`, and non-GET requests.
- **Decompression-bomb-safe avatars (`src/avatar_crop.js`)**: binary header parser checks PNG (`IHDR`), JPEG (`SOF0`–`SOF3`, guarded by JPEG SOI magic bytes), WebP (`VP8`/`VP8L`/`VP8X`), and GIF dimensions (`<= 4096×4096` and `<= 16,777,216` px) strictly *before* creating `new Image()`, then crops/resizes on HTML5 canvas to `256×256` PNG/WebP (stripping EXIF/GPS metadata).
- **Optional LiveKit SFrame E2EE adapter (`src/livekit_adapter.js`)**: audio-only campfire and 2D video call support with graceful fallback when `livekit-client` is not loaded.

## Build, Test & Localhost Serving

```bash
node scripts/build.mjs
node --test test/*.test.mjs
```

`scripts/build.mjs` emits a self-contained static `dist/` bundle (plus `dist/build-manifest.json` with `bundleHash` and `cacheName`) mounted read-only at `/srv/web` by `campfire-server`'s `docker-compose*.yml`. When testing locally against `docker-compose.dev.yml` (`https://localhost`), trust Caddy's internal root CA (`/tmp/campfire-caddy-root.crt`) in your browser/OS so `wss://` sockets and the Service Worker register cleanly.
