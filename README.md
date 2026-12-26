# Campfire Web/PWA Lite Client (`@campfire/web`)

Zero-3D, zero-dependency, Apache-2.0 Web/PWA Lite Client matching Campfire server protocol **v0.7** and the Godot desktop client's `ThemeManager` 1:1.

## Highlights

- **Zero 3D / lightweight ES modules**: no bundler or external npm runtime dependencies required.
- **Exact theme parity**: all **13 semantic tokens** and **7 built-in presets** (`campfire_dark`, `light`, `terminal`, `darcula`, `hacker`, `tango_dark`, `tango_light`) plus strict custom theme JSON validation and import/export.
- **Zero hardcoded colors**: `src/styles.css` and `src/app.js` bind exclusively to CSS custom properties driven by `src/themes.js`.
- **Fail-closed post-quantum cryptography (`src/crypto.js`)**: WebCrypto AES-256-GCM / HKDF-SHA384 / HMAC-SHA384 / SHA-384 with a pluggable `PqProvider` (`ML-KEM-768` + `ML-DSA-65`). When no PQ WASM provider is registered, PQ operations throw `PqProviderUnavailableError` and the UI displays an explicit notice — **never** downgrading to classical-only crypto.
- **Zero-plaintext local cache (`src/cache.js`)**: AES-256-GCM encrypted IndexedDB store holding only `{ iv, ciphertext }` blobs, wiped completely on logout.
- **Strict XSS defense (`src/sanitize.js`)**: `http`/`https`-only URL validator (blocks `javascript:`, `data:`, `vbscript:`, userinfo, and control chars), HTML escaping, and safe DOM-based Markdown rendering.
- **Secure transport**: same-origin REST (`src/api.js`), same-origin WSS with first-frame auth only and zero query tokens (`src/ws.js`), and a Service Worker (`src/sw.js`) that caches the app shell only while strictly bypassing `/api/*`, `/livekit/*`, and non-GET requests.
- **Privacy-preserving avatars (`src/avatar_crop.js`)**: client-side HTML5 canvas circular crop/resize to `256x256` PNG/WebP (redrawing strips EXIF/GPS metadata).
- **Optional LiveKit SFrame E2EE adapter (`src/livekit_adapter.js`)**: audio-only campfire and 2D video call support with graceful fallback when `livekit-client` is not loaded.

## Build & Test

```bash
node scripts/build.mjs
node --test test/*.test.mjs
```

`scripts/build.mjs` emits a static, self-contained `dist/` bundle suitable for serving behind Caddy on the same origin as `campfire-server`.
