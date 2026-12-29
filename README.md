# Campfire Web/PWA Lite Client (`@campfire/web`)

Zero-3D, zero-runtime-dependency, `Apache-2.0` Web/PWA Lite Client for **Campfire**. Matches `campfire-server/PROTOCOL.md` **v0.25** and shares semantic theme parity with `campfire-client`, `campfire-desktop`, and `campfire-pager`.

- **Current Milestone:** Phase 20 Complete (PQXDH + SPQR, Tabletop OS WASM, Multi-Hub Constellation Admin Modal, and Relayed 1:1 Calls)
- **Protocol:** `campfire-server/PROTOCOL.md` v0.25
- **PQC Suite:** `mlkem768-mldsa65-aes256gcm-v1`

---

## Key Features

- **Zero 3D and Zero Runtime Dependencies:** Uses plain modular ES modules (`src/app*.js`) with no bundler and no external npm runtime packages.
- **Theme Parity (9 Presets + System Auto):** Includes all **13 semantic tokens** across **9 built-in presets** (`campfire_dark`, `light`, `terminal`, `darcula`, `hacker`, `tango_dark`, `tango_light`, `pager_dark`, `pager_light`) plus `system` auto-switching. Supports custom theme JSON validation, import, and export.
- **Zero Hardcoded Colors:** `src/styles.css` and `src/app*.js` read CSS custom properties from `src/themes.js` only.
- **Self-Hosted PQ WASM WebWorker:** Compiles MIT `liboqs 0.15.0` (`ML-KEM-768`, `ML-DSA-65`, `OQS_USE_OPENSSL=OFF`) and CC0/BSD-2-Clause `Monocypher 4.0.2` (`X25519`, `Ed25519`, `64 MiB` `Argon2id`) into `public/assets/campfire_pq.wasm`. Runs in an ES-module WebWorker with same-origin loading, `SHA-384` SRI verification, and zero classical fallback (`PqProviderUnavailableError` when missing).
- **Live E2EE Auth, Ratchet, and Group Trees:** Supports challenge-login, `Argon2id`, TOTP MFA, vault unwrap (with immediate `vaultKey` zeroing), two-sided `PQXDH + SPQR` 1:1 DMs, Deniable DMs, Delete-on-Delivery, `PQ-TreeKEM v2`, and Hearth Keeper domain migration.
- **Sparks, Traces, Booths, and Tabletop OS:** Supports Hearth Sparks, ephemeral Traces, Archived/Bridged channels, Booths, and a deterministic WebAssembly `.cfcart` tabletop cartridge runner.
- **DM Calling, Relayed Calls, and P2P Files:** Supports E2EE 1:1, Group, and Federated DM calls (including zero-IP-disclosure relayed 1:1 calls with TURN-only `rtcConfig`), blind-proxied encrypted attachments, and `campfire-p2p-file-v1` `CFP2` transfers (`iceServers: []` by default).
- **Federation, Portals, and Constellation Admin Modal:** Displays 1–2 hop peer gossip, Nexus directories, Portals, Parties, Reachability policies, and PQ Contact Cards on a `0%` 3D GPU 2D map. Includes an Owner/Admin Federation & Multi-Nexus Constellation Hubs modal (up to 5 hubs).
- **Virtualized Feed and Zero-Plaintext Cache:** Renders `<= 40` rows with `RENDER_REGIONS` dirty bitmasks. Stores only `AES-256-GCM` `{ iv, ciphertext }` blobs in IndexedDB (`src/cache.js`) and wipes caches on logout.
- **XSS, CSP, and Hashed PWA Service Worker:** Allows `http` and `https` URLs only, escapes HTML, and stamps `CACHE_NAME` with a `SHA-256` bundle hash (`campfire-shell-v<version>-<hash12>`). Bypasses `/api/*`, `/livekit/*`, and non-GET requests.
- **Safe Avatar Cropping (`src/avatar_crop.js`):** Checks PNG, JPEG, WebP, and GIF headers before decode (`<= 4096×4096`), crops to `256×256`, and strips EXIF/GPS metadata.

---

## Prerequisites

- **Node.js 20+** (Node.js 24+ recommended to run full PQ WASM vector tests).
- **Optional (only to rebuild `public/assets/campfire_pq.wasm`):** `emsdk`, `cmake`, `ninja`, and pinned `liboqs 0.15.0` and `Monocypher 4.0.2` in `wasm/.cache/`.

---

## Clone the Repository

Clone `campfire-web` (`main` for releases, or `dev` for active development) next to `campfire-server/`:

```bash
git clone --branch main https://github.com/omegamike84/campfire-web.git
cd campfire-web
```

To use a specific release tag instead of `main`, run `git checkout <release-tag>`.

---

## Install and Compile

### Build the Static Bundle

1. Optional: Rebuild `public/assets/campfire_pq.wasm` only if you changed C or WASM code:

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
- **With another static HTTPS server:** Copy the contents of `dist/` to your web root and set these HTTP response headers:
  - `Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self' https: wss:; frame-ancestors 'none';`
  - Serve `.wasm` files with `Content-Type: application/wasm`.

**Note:** When testing against `campfire-server`'s `docker-compose.dev.yml` (`https://localhost`), trust `/tmp/campfire-caddy-root.crt` in your browser or OS so `wss://` sockets and the Service Worker register.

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
