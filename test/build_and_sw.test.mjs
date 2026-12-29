import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { APP_SHELL_ASSETS, isAppShellAsset, shouldBypassCache } from "../src/sw.js";
import { LiveKitAdapter } from "../src/livekit_adapter.js";
import { buildWsUrl, CampfireWsClient } from "../src/ws.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const DIST_DIR = path.join(WEB_ROOT, "dist");

test("dist/ contains built PWA app shell and all modules", () => {
  const expectedFiles = [
    "index.html",
    "manifest.webmanifest",
    "icon.svg",
    "sw.js",
    "build-manifest.json",
    "assets/campfire_pq.wasm",
    "src/themes.js",
    "src/crypto.js",
    "src/pq_wasm_loader.js",
    "src/pq_worker.js",
    "src/e2ee_protocol.js",
    "src/cache.js",
    "src/sanitize.js",
    "src/virtual_list.js",
    "src/api.js",
    "src/ws.js",
    "src/livekit_adapter.js",
    "src/p2p_file_transfer.js",
    "src/avatar_crop.js",
    "src/qr_svg.js",
    "src/toys.js",
    "src/campsite.js",
    "src/styles.css",
    "src/app_dom.js",
    "src/app_media_helpers.js",
    "src/app_domain_models.js",
    "src/app_auth_session.js",
    "src/app_messaging.js",
    "src/app_calls_media.js",
    "src/app_federation_discovery.js",
    "src/app_tabletop_toys.js",
    "src/app_views.js",
    "src/app.js",
  ];
  for (const rel of expectedFiles) {
    assert.equal(existsSync(path.join(DIST_DIR, rel)), true, `Missing dist/${rel}`);
  }
});

test("sw.js strictly skips /api/*, /livekit/*, auth/WS, non-GET, and cross-origin requests", () => {
  const origin = "https://campfire.example";

  // MUST bypass:
  assert.equal(shouldBypassCache(`${origin}/api/v1/messages`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/api/v1/auth/me`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/api`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/livekit/rtc`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/livekit`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/api/v1/ws`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/healthz`, "GET", origin), true);
  assert.equal(shouldBypassCache("wss://campfire.example/api/v1/ws", "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/index.html`, "POST", origin), true);
  assert.equal(shouldBypassCache("https://other.example/index.html", "GET", origin), true);

  // Arbitrary paths not in APP_SHELL_ASSETS MUST NOT be cached:
  assert.equal(shouldBypassCache(`${origin}/unlisted-page`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/data/secret.enc`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/sw.js`, "GET", origin), true);
  assert.equal(isAppShellAsset(`${origin}/unlisted-page`, origin), false);
  assert.equal(isAppShellAsset(`${origin}/healthz`, origin), false);

  // MAY cache same-origin allowlisted app shell GETs:
  for (const asset of APP_SHELL_ASSETS) {
    assert.equal(isAppShellAsset(`${origin}${asset}`, origin), true, `Expected allowlisted: ${asset}`);
    assert.equal(shouldBypassCache(`${origin}${asset}`, "GET", origin), false, `Expected cacheable: ${asset}`);
  }
});

test("livekit_adapter fails closed when setE2EEEnabled is absent, returns false, or E2EE is not active", async () => {
  const key = new Uint8Array(32).fill(7);

  class FakeKeyProvider {
    async setKey() {}
  }

  // Case 1: setE2EEEnabled absent
  {
    let connected = false;
    const adapter = new LiveKitAdapter({
      livekitGlobal: {
        ExternalE2EEKeyProvider: FakeKeyProvider,
        Room: class {
          async connect() {
            connected = true;
          }
        },
      },
    });
    const res = await adapter.join({ channelId: "ch-1", livekitUrl: "wss://lk.example", token: "tok", sframeKeyBytes: key });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "sframe_unsupported");
    assert.equal(connected, false);
    assert.equal(adapter.getState().e2eeActive, false);
  }

  // Case 2: setE2EEEnabled returns false
  {
    let connected = false;
    const adapter = new LiveKitAdapter({
      livekitGlobal: {
        ExternalE2EEKeyProvider: FakeKeyProvider,
        Room: class {
          constructor() {
            this.isE2EEEnabled = false;
          }
          async setE2EEEnabled() {
            return false;
          }
          async connect() {
            connected = true;
          }
        },
      },
    });
    const res = await adapter.join({ channelId: "ch-1", livekitUrl: "wss://lk.example", token: "tok", sframeKeyBytes: key });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "sframe_enable_failed");
    assert.equal(connected, false);
    assert.equal(adapter.getState().e2eeActive, false);
  }

  // Case 3: setE2EEEnabled succeeds before connect and room.isE2EEEnabled === true
  {
    const calls = [];
    const adapter = new LiveKitAdapter({
      livekitGlobal: {
        ExternalE2EEKeyProvider: FakeKeyProvider,
        Room: class {
          constructor() {
            this.isE2EEEnabled = false;
            this.localParticipant = {
              identity: "me",
              setMicrophoneEnabled: async () => calls.push("mic"),
            };
          }
          async setE2EEEnabled(v) {
            calls.push(`e2ee:${v}`);
            this.isE2EEEnabled = v;
            return true;
          }
          async connect() {
            calls.push("connect");
          }
          async disconnect() {
            calls.push("disconnect");
          }
        },
      },
    });
    const res = await adapter.join({ channelId: "ch-1", livekitUrl: "wss://lk.example", token: "tok", sframeKeyBytes: key });
    assert.equal(res.ok, true);
    assert.equal(res.state.e2eeActive, true);
    assert.deepEqual(calls, ["e2ee:true", "connect", "mic"]);
    await adapter.leave();
  }

  // Case 4: isE2EEEnabled false after connect -> disconnects and refuses to publish
  {
    let micPublished = false;
    let disconnected = false;
    const adapter = new LiveKitAdapter({
      livekitGlobal: {
        ExternalE2EEKeyProvider: FakeKeyProvider,
        Room: class {
          constructor() {
            this.isE2EEEnabled = false;
            this.localParticipant = {
              setMicrophoneEnabled: async () => {
                micPublished = true;
              },
            };
          }
          async setE2EEEnabled() {
            this.isE2EEEnabled = true;
            return true;
          }
          async connect() {
            this.isE2EEEnabled = false;
          }
          async disconnect() {
            disconnected = true;
          }
        },
      },
    });
    const res = await adapter.join({ channelId: "ch-1", livekitUrl: "wss://lk.example", token: "tok", sframeKeyBytes: key });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "sframe_not_active");
    assert.equal(disconnected, true);
    assert.equal(micPublished, false);
    assert.equal(adapter.getState().e2eeActive, false);
  }
});

test("app.js never uses innerHTML/outerHTML/document.write and ws.js enforces first-frame auth with zero query tokens", async () => {
  const appJs = await readFile(path.join(WEB_ROOT, "src/app.js"), "utf8");
  assert.equal(appJs.includes("innerHTML"), false);
  assert.equal(appJs.includes("outerHTML"), false);
  assert.equal(appJs.includes("insertAdjacentHTML"), false);
  assert.equal(appJs.includes("document.write"), false);

  const wsUrl = buildWsUrl({ protocol: "https:", host: "campfire.example" }, "/api/v1/ws?token=leak");
  assert.equal(wsUrl, "wss://campfire.example/api/v1/ws");

  const ws = new CampfireWsClient({
    url: "wss://campfire.example/api/v1/ws?token=forbidden",
    getToken: () => "jwt-token",
    WebSocketImpl: class MockWs {},
  });
  assert.throws(() => ws.connect(), /query string/i);
});
