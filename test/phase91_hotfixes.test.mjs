import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApp } from "../src/app.js";
import {
  cropAvatarToCircularData,
  parseImageHeaderDimensions,
  validateImageHeaderDimensions,
} from "../src/avatar_crop.js";
import { createMemoryStoreAdapter, EncryptedCache } from "../src/cache.js";
import { HYBRID_SIG_LEN, HYBRID_SIG_PUB_LEN } from "../src/campsite.js";
import {
  computeSafetyFingerprint,
  formatFingerprint,
  generateAesKeyBytes,
  PQC_SUITE_VERSION,
  registerPqProvider,
  toBase64,
  toHex,
  utf8Encode,
} from "../src/crypto.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

async function sha384Hex(bytes) {
  const digest = await webcrypto.subtle.digest("SHA-384", bytes);
  return toHex(new Uint8Array(digest)).toLowerCase();
}

function createMinimalDomEnv() {
  class FakeNode {
    constructor(tag = "#text", text = "") {
      this.tagName = tag.toUpperCase();
      this.nodeType = tag === "#text" ? 3 : tag === "#fragment" ? 11 : 1;
      this.textContent = text;
      this.childNodes = [];
      this.attrs = new Map();
      this.className = "";
      this.listeners = new Map();
      this.disabled = false;
      this.checked = false;
      this.value = "";
      this.width = 640;
      this.height = 300;
    }
    get firstChild() {
      return this.childNodes[0] ?? null;
    }
    appendChild(child) {
      if (child.nodeType === 11) {
        for (const c of [...child.childNodes]) this.childNodes.push(c);
        child.childNodes = [];
      } else {
        this.childNodes.push(child);
      }
      return child;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) this.childNodes.splice(idx, 1);
      return child;
    }
    setAttribute(k, v) {
      const s = String(v);
      this.attrs.set(k, s);
      if (k === "value") this.value = s;
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    getContext() {
      return null;
    }
    querySelector() {
      return null;
    }
    querySelectorAll() {
      return [];
    }
  }

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLocalStorage = globalThis.localStorage;
  const storage = new Map();
  const root = new FakeNode("div");
  root.id = "app";

  const fakeDoc = {
    documentElement: {
      dataset: {},
      style: { setProperty() {} },
      setAttribute() {},
    },
    body: new FakeNode("body"),
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", text),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: (id) => (id === "app" ? root : null),
  };
  globalThis.document = fakeDoc;
  globalThis.window = {
    location: { protocol: "https:", host: "campfire.example", origin: "https://campfire.example" },
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.localStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
  };

  function collectText(node) {
    if (node.nodeType === 3) return String(node.textContent || "");
    return node.childNodes.map(collectText).join("");
  }

  function findAll(node, pred, out = []) {
    if (pred(node)) out.push(node);
    for (const c of node.childNodes) findAll(c, pred, out);
    return out;
  }

  return {
    root,
    collectText,
    findAll,
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.localStorage = prevLocalStorage;
    },
  };
}

async function makeValidEnvelope(overrides = {}, { sigByte = 0x55, keySeed = 0x11 } = {}) {
  const pubKey = new Uint8Array(HYBRID_SIG_PUB_LEN);
  for (let i = 0; i < pubKey.length; i += 1) pubKey[i] = (keySeed + i) & 0xff;
  const sig = new Uint8Array(HYBRID_SIG_LEN).fill(sigByte);
  const fp = await sha384Hex(pubKey);
  const nowMs = Date.now();
  const card = {
    schema_version: 1,
    domain: "nexus-peer.example",
    api_base_url: "https://nexus-peer.example",
    community_name: "Nexus Peer Campfire",
    description: "Verified community card.",
    tags: ["cozy"],
    public_link: "https://nexus-peer.example/welcome",
    require_invite: false,
    server_sig_public_key: toBase64(pubKey),
    server_sig_fingerprint_sha384: fp,
    listed_rooms: [],
    linked_portals: [],
    issued_at: new Date(nowMs - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    expires_at: new Date(nowMs + 3600_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    ...overrides,
  };
  return {
    envelope: { card, signature: toBase64(sig) },
    pubKey,
    sig,
    fp,
  };
}

function makePngHeader(width, height, ihdrLen = 13) {
  const buf = new Uint8Array(24);
  buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const view = new DataView(buf.buffer);
  view.setUint32(8, ihdrLen, false);
  buf.set([0x49, 0x48, 0x44, 0x52], 12); // "IHDR"
  view.setUint32(16, width, false);
  view.setUint32(20, height, false);
  return buf;
}

function makeGifHeader(sig, width, height) {
  const buf = new Uint8Array(10);
  for (let i = 0; i < 6; i += 1) buf[i] = sig.charCodeAt(i);
  const view = new DataView(buf.buffer);
  view.setUint16(6, width, true);
  view.setUint16(8, height, true);
  return buf;
}

function makeJpegHeader(sofMarker, width, height, { includeApp1 = true } = {}) {
  const parts = [0xff, 0xd8];
  if (includeApp1) {
    // APP1 segment of length 6 (2 length bytes + "Exif")
    parts.push(0xff, 0xe1, 0x00, 0x06, 0x45, 0x78, 0x69, 0x66);
  }
  // SOFn: length 11 (2 len + 1 prec + 2 H + 2 W + 1 comp + 3 comp info)
  parts.push(
    0xff,
    sofMarker,
    0x00,
    0x0b,
    0x08,
    (height >>> 8) & 0xff,
    height & 0xff,
    (width >>> 8) & 0xff,
    width & 0xff,
    0x01,
    0x01,
    0x11,
    0x00,
  );
  return new Uint8Array(parts);
}

function makeWebpVp8xHeader(width, height) {
  const buf = new Uint8Array(30);
  buf.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  buf.set([0x57, 0x45, 0x42, 0x50], 8); // "WEBP"
  buf.set([0x56, 0x50, 0x38, 0x58], 12); // "VP8X"
  const view = new DataView(buf.buffer);
  view.setUint32(16, 10, true);
  const wm1 = width - 1;
  const hm1 = height - 1;
  buf[24] = wm1 & 0xff;
  buf[25] = (wm1 >>> 8) & 0xff;
  buf[26] = (wm1 >>> 16) & 0xff;
  buf[27] = hm1 & 0xff;
  buf[28] = (hm1 >>> 8) & 0xff;
  buf[29] = (hm1 >>> 16) & 0xff;
  return buf;
}

function makeWebpVp8lHeader(width, height) {
  const buf = new Uint8Array(25);
  buf.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  buf.set([0x57, 0x45, 0x42, 0x50], 8); // "WEBP"
  buf.set([0x56, 0x50, 0x38, 0x4c], 12); // "VP8L"
  const view = new DataView(buf.buffer);
  view.setUint32(16, 5, true);
  buf[20] = 0x2f;
  const packed = ((width - 1) & 0x3fff) | (((height - 1) & 0x3fff) << 14);
  view.setUint32(21, packed >>> 0, true);
  return buf;
}

function makeWebpVp8Header(width, height) {
  const buf = new Uint8Array(30);
  buf.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  buf.set([0x57, 0x45, 0x42, 0x50], 8); // "WEBP"
  buf.set([0x56, 0x50, 0x38, 0x20], 12); // "VP8 "
  const view = new DataView(buf.buffer);
  view.setUint32(16, 10, true);
  buf[23] = 0x9d;
  buf[24] = 0x01;
  buf[25] = 0x2a;
  view.setUint16(26, width & 0x3fff, true);
  view.setUint16(28, height & 0x3fff, true);
  return buf;
}

test("Item 17: openVerifyModal computes real Safety Fingerprint from ik_sig_pub and fails closed when unavailable", async () => {
  const dom = createMinimalDomEnv();
  try {
    const app = new CampfireApp(dom.root);
    const localPub = new Uint8Array(HYBRID_SIG_PUB_LEN).fill(0x1a);
    const peerRevokedPub = new Uint8Array(HYBRID_SIG_PUB_LEN).fill(0x99);
    const peerActivePub = new Uint8Array(HYBRID_SIG_PUB_LEN).fill(0x2b);
    const fetchedIds = [];

    app.state.view = "workspace";
    app.state.demoMode = false;
    app.state.user = { id: "u-alice", username: "alice" };
    app.state.dms = [
      {
        id: "dm-1",
        channelId: "ch-dm-1",
        is_group: false,
        participants: [{ id: "u-bob", username: "bob" }],
      },
    ];
    app.state.activeChannelId = "ch-dm-1";

    app.api.listUserKeys = async (userId) => {
      fetchedIds.push(userId);
      if (userId === "u-alice") {
        return [{ device_id: "dev-a1", ik_sig_pub: toBase64(localPub), revoked_at: null }];
      }
      if (userId === "u-bob") {
        return [
          { device_id: "dev-b0", ik_sig_pub: toBase64(peerRevokedPub), revoked_at: "2026-01-01T00:00:00Z" },
          { device_id: "dev-b1", ik_sig_pub: toBase64(peerActivePub), revoked_at: null },
        ];
      }
      throw new Error("not found");
    };

    const expectedFp = formatFingerprint(await sha384Hex(peerActivePub), 4, 24);
    const fakeUsernameFp = await computeSafetyFingerprint(
      utf8Encode(`campfire-local:alice:${PQC_SUITE_VERSION}`),
      utf8Encode("campfire-peer:ch-dm-1"),
    );
    assert.notEqual(expectedFp, fakeUsernameFp);

    await app.openVerifyModal();
    assert.deepEqual(fetchedIds.sort(), ["u-alice", "u-bob"]);
    assert.equal(app.state.modal, "verify");
    assert.equal(app.state.verifyFingerprint, expectedFp);
    assert.equal(app.state.verifyError, "");
    assert.ok(dom.collectText(dom.root).includes(expectedFp));

    // Fail closed when peer key fetch throws (never fall back to username/channel_id).
    app.api.listUserKeys = async () => {
      throw new Error("503 offline");
    };
    await app.openVerifyModal();
    assert.equal(app.state.verifyFingerprint, "");
    assert.ok(app.state.verifyError.includes("unavailable"));
    assert.equal(app.state.notice?.kind, "warning");
    assert.ok(app.state.notice?.text.includes("unavailable"));
    assert.equal(dom.collectText(dom.root).includes(fakeUsernameFp), false);
    assert.ok(dom.collectText(dom.root).includes("unavailable"));

    // Fail closed when peer only has revoked devices.
    app.api.listUserKeys = async (userId) =>
      userId === "u-alice"
        ? [{ device_id: "dev-a1", ik_sig_pub: toBase64(localPub), revoked_at: null }]
        : [{ device_id: "dev-b0", ik_sig_pub: toBase64(peerRevokedPub), revoked_at: "2026-01-01T00:00:00Z" }];
    await app.openVerifyModal();
    assert.equal(app.state.verifyFingerprint, "");
    assert.ok(app.state.verifyError.includes("identity key"));
    assert.equal(app.state.notice?.kind, "warning");

    // Fail closed in demoMode (no placeholder username/channel_id fingerprint).
    app.state.demoMode = true;
    await app.openVerifyModal();
    assert.equal(app.state.verifyFingerprint, "");
    assert.equal(app.state.notice?.kind, "warning");

    // Fail closed on truncated or oversized ik_sig_pub (!== HYBRID_SIG_PUB_LEN = 1984).
    app.state.demoMode = false;
    for (const badLen of [64, HYBRID_SIG_PUB_LEN - 1, HYBRID_SIG_PUB_LEN + 1]) {
      const badKey = new Uint8Array(badLen).fill(0x3c);
      app.api.listUserKeys = async (userId) =>
        userId === "u-alice"
          ? [{ device_id: "dev-a1", ik_sig_pub: toBase64(localPub), revoked_at: null }]
          : [{ device_id: "dev-b1", ik_sig_pub: toBase64(badKey), revoked_at: null }];
      await app.openVerifyModal();
      assert.equal(app.state.verifyFingerprint, "", `Expected rejection for peer key length ${badLen}`);
      assert.ok(app.state.verifyError.includes("identity key"));
      assert.equal(app.state.notice?.kind, "warning");
    }
    app.api.listUserKeys = async (userId) =>
      userId === "u-alice"
        ? [{ device_id: "dev-a1", ik_sig_pub: toBase64(new Uint8Array(HYBRID_SIG_PUB_LEN - 1).fill(0x4d)), revoked_at: null }]
        : [{ device_id: "dev-b1", ik_sig_pub: toBase64(peerActivePub), revoked_at: null }];
    await app.openVerifyModal();
    assert.equal(app.state.verifyFingerprint, "", "Expected rejection for truncated local ik_sig_pub");
    assert.ok(app.state.verifyError.includes("identity key"));
  } finally {
    dom.restore();
  }
});

test("Item 17: refreshCampsiteDirectory wires pqSigVerify when isPqAvailable() and rejects unverified Nexus cards fail-closed", async () => {
  const dom = createMinimalDomEnv();
  try {
    registerPqProvider(null);
    const app = new CampfireApp(dom.root);
    const good = await makeValidEnvelope({ domain: "good.example", api_base_url: "https://good.example" }, { sigByte: 0xaa });
    const bad = await makeValidEnvelope({ domain: "bad.example", api_base_url: "https://bad.example" }, { sigByte: 0xbb, keySeed: 0x22 });

    app.state.campsiteSource = "nexus";
    app.state.campsiteRelayUrl = "https://nexus.example";
    app.api.fetchNexusDirectory = async () => ({
      cards: [good.envelope, bad.envelope],
      total: 2,
    });

    // Without PQ provider loaded: unverified third-party Nexus cards MUST be rejected fail-closed.
    await app.refreshCampsiteDirectory();
    assert.equal(app.state.campsiteCards.length, 0);
    assert.ok(app.state.campsiteError.toLowerCase().includes("unverified"));

    // With PQ provider registered: pqSigVerify MUST be invoked with (messageBytes, sigBytes, pubKeyBytes).
    let verifyCalls = 0;
    registerPqProvider({
      suite: PQC_SUITE_VERSION,
      mlKem: "ML-KEM-768",
      mlDsa: "ML-DSA-65",
      async kemKeypair() {},
      async kemEncapsulate() {},
      async kemDecapsulate() {},
      async sigKeypair() {},
      async sigSign() {},
      async sigVerify(message, signature, publicKey) {
        verifyCalls += 1;
        assert.ok(message instanceof Uint8Array && message.byteLength > 0);
        assert.equal(signature.byteLength, HYBRID_SIG_LEN);
        assert.equal(publicKey.byteLength, HYBRID_SIG_PUB_LEN);
        return signature[0] === 0xaa;
      },
    });

    await app.refreshCampsiteDirectory();
    assert.equal(verifyCalls, 2);
    assert.equal(app.state.campsiteCards.length, 1);
    assert.equal(app.state.campsiteCards[0].domain, "good.example");
    assert.equal(app.state.campsiteCards[0].signatureVerified, true);
  } finally {
    registerPqProvider(null);
    dom.restore();
  }
});

test("Item 18: public/index.html CSP allows https: and wss: and omits meta frame-ancestors", async () => {
  const html = await readFile(path.join(WEB_ROOT, "public", "index.html"), "utf8");
  const match = /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i.exec(html);
  assert.ok(match, "Expected CSP meta tag in public/index.html");
  const csp = match[1];
  assert.ok(csp.includes("connect-src 'self' https: wss:;"), `Unexpected CSP connect-src: ${csp}`);
  assert.equal(csp.includes("frame-ancestors"), false, "frame-ancestors must not be in <meta> CSP");
});

test("Item 18: image header parser handles PNG/JPEG/WebP/GIF and rejects decompression bombs before Image()", async () => {
  // Valid headers
  assert.deepEqual(parseImageHeaderDimensions(makePngHeader(512, 256)), { format: "png", width: 512, height: 256 });
  assert.deepEqual(parseImageHeaderDimensions(makeGifHeader("GIF87a", 320, 240)), { format: "gif", width: 320, height: 240 });
  assert.deepEqual(parseImageHeaderDimensions(makeGifHeader("GIF89a", 4096, 4096)), { format: "gif", width: 4096, height: 4096 });
  assert.deepEqual(parseImageHeaderDimensions(makeJpegHeader(0xc0, 800, 600)), { format: "jpeg", width: 800, height: 600 }); // SOF0
  assert.deepEqual(parseImageHeaderDimensions(makeJpegHeader(0xc1, 640, 480)), { format: "jpeg", width: 640, height: 480 }); // SOF1
  assert.deepEqual(parseImageHeaderDimensions(makeJpegHeader(0xc2, 1024, 768)), { format: "jpeg", width: 1024, height: 768 }); // SOF2
  assert.deepEqual(parseImageHeaderDimensions(makeJpegHeader(0xc3, 500, 500)), { format: "jpeg", width: 500, height: 500 }); // SOF3
  assert.deepEqual(parseImageHeaderDimensions(makeWebpVp8xHeader(1024, 512)), { format: "webp", width: 1024, height: 512 });
  assert.deepEqual(parseImageHeaderDimensions(makeWebpVp8lHeader(256, 256)), { format: "webp", width: 256, height: 256 });
  assert.deepEqual(parseImageHeaderDimensions(makeWebpVp8Header(300, 200)), { format: "webp", width: 300, height: 200 });

  // Boundary accept: exactly 4096 x 4096 (16_777_216 pixels)
  assert.deepEqual(validateImageHeaderDimensions(makePngHeader(4096, 4096)), { format: "png", width: 4096, height: 4096 });

  // Bombs rejected (> 4096 or > 16_777_216)
  assert.throws(() => validateImageHeaderDimensions(makePngHeader(4097, 1)), /exceed/i);
  assert.throws(() => validateImageHeaderDimensions(makePngHeader(10000, 10000)), /exceed/i);
  assert.throws(() => validateImageHeaderDimensions(makeJpegHeader(0xc2, 5000, 200)), /exceed/i);
  assert.throws(() => validateImageHeaderDimensions(makeWebpVp8xHeader(8192, 4096)), /exceed/i);
  assert.throws(() => validateImageHeaderDimensions(makeWebpVp8lHeader(4097, 10)), /exceed/i);
  assert.throws(() => validateImageHeaderDimensions(makeGifHeader("GIF89a", 4097, 10)), /exceed/i);

  // Zero / corrupt / truncated / invalid IHDR length rejected
  assert.throws(() => validateImageHeaderDimensions(makePngHeader(0, 100)), /zero|invalid/i);
  assert.throws(() => validateImageHeaderDimensions(makePngHeader(64, 64, 12)), /IHDR/i);
  assert.throws(() => validateImageHeaderDimensions(makePngHeader(64, 64, 14)), /IHDR/i);
  assert.throws(() => validateImageHeaderDimensions(makeGifHeader("GIF87a", 100, 0)), /zero|invalid/i);
  assert.throws(() => validateImageHeaderDimensions(new Uint8Array([0x89, 0x50, 0x4e, 0x47])), /truncated/i);
  assert.throws(() => validateImageHeaderDimensions(makePngHeader(64, 64).slice(0, 18)), /truncated/i);
  assert.throws(() => validateImageHeaderDimensions(new Uint8Array([0xff, 0xd8, 0xff, 0xd9, 0, 0, 0, 0, 0, 0])), /missing SOF/i);
  assert.throws(() => validateImageHeaderDimensions(new Uint8Array(12).fill(0x41)), /unsupported|corrupt/i);

  // cropAvatarToCircularData MUST reject header bomb BEFORE touching globalThis.Image.
  const prevImage = globalThis.Image;
  let imageConstructed = false;
  globalThis.Image = class FakeImage {
    constructor() {
      imageConstructed = true;
    }
  };
  try {
    const bombBytes = makePngHeader(5000, 5000);
    const bombFile = new Blob([bombBytes], { type: "image/png" });
    await assert.rejects(() => cropAvatarToCircularData(bombFile), /exceed/i);
    assert.equal(imageConstructed, false);

    // Non-JPEG magic bytes masquerading as image/jpeg > 256KB must NOT trigger full-buffer retry.
    const fakeLargeSize = 300 * 1024;
    const fakeNonJpegProbe = makePngHeader(64, 64).slice(0, 18); // triggers "Truncated PNG IHDR header."
    let fullReadCount = 0;
    const fakeJpegMimeFile = {
      type: "image/jpeg",
      size: fakeLargeSize,
      slice(start, end) {
        return {
          async arrayBuffer() {
            return fakeNonJpegProbe.slice(start, end).buffer;
          },
        };
      },
      async arrayBuffer() {
        fullReadCount += 1;
        return new Uint8Array(fakeLargeSize).buffer;
      },
    };
    await assert.rejects(() => cropAvatarToCircularData(fakeJpegMimeFile), /truncated/i);
    assert.equal(fullReadCount, 0, "Expected no full-buffer read when JPEG magic bytes are absent");
    assert.equal(imageConstructed, false);

    // Valid large JPEG with SOI magic (0xFF 0xD8) and SOF pushed past 256KB MUST retry full buffer.
    const largeJpegSize = 270 * 1024;
    const largeJpeg = new Uint8Array(largeJpegSize);
    largeJpeg[0] = 0xff;
    largeJpeg[1] = 0xd8;
    let pos = 2;
    for (let i = 0; i < 5; i += 1) {
      const segLen = 55000;
      largeJpeg[pos] = 0xff;
      largeJpeg[pos + 1] = 0xe1; // APP1
      largeJpeg[pos + 2] = (segLen >>> 8) & 0xff;
      largeJpeg[pos + 3] = segLen & 0xff;
      pos += 2 + segLen;
    }
    const sof = makeJpegHeader(0xc0, 5000, 5000, { includeApp1: false }).slice(2);
    largeJpeg.set(sof, pos);
    let realJpegFullReads = 0;
    const realLargeJpegFile = {
      type: "image/jpeg",
      size: largeJpeg.byteLength,
      slice(start, end) {
        return {
          async arrayBuffer() {
            return largeJpeg.slice(start, end).buffer;
          },
        };
      },
      async arrayBuffer() {
        realJpegFullReads += 1;
        return largeJpeg.slice().buffer;
      },
    };
    await assert.rejects(() => cropAvatarToCircularData(realLargeJpegFile), /exceed/i);
    assert.equal(realJpegFullReads, 1, "Expected one full-buffer retry for valid large JPEG");
    assert.equal(imageConstructed, false);
  } finally {
    globalThis.Image = prevImage;
  }
});

test("Wave 3 audit: unverified non-local neighborhood gossip cards display explicit Unverified badge", async () => {
  const dom = createMinimalDomEnv();
  try {
    registerPqProvider(null);
    const app = new CampfireApp(dom.root);
    const home = await makeValidEnvelope({ domain: "home.example", api_base_url: "https://home.example", community_name: "Home Fire" }, { keySeed: 0x11 });
    const gossip = await makeValidEnvelope({ domain: "gossip.example", api_base_url: "https://gossip.example", community_name: "Gossip Camp" }, { keySeed: 0x22 });

    app.state.modal = "campsite";
    app.state.campsiteSource = "neighborhood";
    app.state.campsiteView = "list";
    app.api.getFederationDirectory = async () => ({
      local_card: home.envelope,
      cards: [{ hop_distance: 1, ...gossip.envelope }],
    });

    await app.refreshCampsiteDirectory();
    assert.equal(app.state.campsiteCards.length, 2);
    const homeEntry = app.state.campsiteCards.find((c) => c.domain === "home.example");
    const gossipEntry = app.state.campsiteCards.find((c) => c.domain === "gossip.example");
    assert.equal(homeEntry.isLocal, true);
    assert.equal(homeEntry.unverifiedGossip, false);
    assert.equal(gossipEntry.isLocal, false);
    assert.equal(gossipEntry.signatureVerified, false);
    assert.equal(gossipEntry.unverifiedGossip, true);

    const gossipBadges = dom.findAll(
      dom.root,
      (n) => n.className === "badge warning" && dom.collectText(n) === "Unverified gossip",
    );
    assert.equal(gossipBadges.length, 1, "Expected Unverified gossip badge only on non-local gossip card");

    // Selecting the gossip card shows the badge in the preview panel as well.
    app.state.campsiteSelectedDomain = "gossip.example";
    app.render();
    const gossipBadgesWithPreview = dom.findAll(
      dom.root,
      (n) => n.className === "badge warning" && dom.collectText(n) === "Unverified gossip",
    );
    assert.equal(gossipBadgesWithPreview.length, 2);
  } finally {
    dom.restore();
  }
});

test("Item 18: initEncryptedCache clears unreadable ephemeral ciphertext rows on open", async () => {
  const dom = createMinimalDomEnv();
  try {
    const adapter = createMemoryStoreAdapter();
    const oldKey = await generateAesKeyBytes();
    const oldCache = new EncryptedCache({ keyBytes: oldKey, adapter });
    await oldCache.setJson("stale-msg-1", { body: "old ephemeral row" });
    await oldCache.setJson("stale-msg-2", { body: "another stale row" });
    await adapter.put("corrupt-row", { iv: "bad!!!", ciphertext: "data!!!" });

    assert.equal((await adapter.keys()).length, 3);

    const app = new CampfireApp(dom.root);
    await app.initEncryptedCache({ adapter });

    // All rows from the previous ephemeral key + corrupt record must be purged.
    assert.deepEqual(await adapter.keys(), []);

    // With a matching key, readable rows are preserved while unreadable ones are cleared.
    const sameKey = await generateAesKeyBytes();
    const persistent = new EncryptedCache({ keyBytes: sameKey, adapter });
    await persistent.setJson("readable", { ok: true });
    await adapter.put("unreadable", { iv: "AAAA", ciphertext: "BBBB" });
    await app.initEncryptedCache({ keyBytes: sameKey, adapter });
    assert.deepEqual(await adapter.keys(), ["readable"]);
    assert.deepEqual(await app.cache.getJson("readable"), { ok: true });
  } finally {
    dom.restore();
  }
});

test("Item 18: scripts/build.mjs stamps deterministic SHA-256 bundle hash into dist/sw.js CACHE_NAME", async () => {
  execFileSync("node", ["scripts/build.mjs"], { cwd: WEB_ROOT });
  const sw1 = await readFile(path.join(WEB_ROOT, "dist", "sw.js"), "utf8");
  const manifest1 = JSON.parse(await readFile(path.join(WEB_ROOT, "dist", "build-manifest.json"), "utf8"));

  execFileSync("node", ["scripts/build.mjs"], { cwd: WEB_ROOT });
  const sw2 = await readFile(path.join(WEB_ROOT, "dist", "sw.js"), "utf8");
  const manifest2 = JSON.parse(await readFile(path.join(WEB_ROOT, "dist", "build-manifest.json"), "utf8"));

  // Deterministic across rebuilds.
  assert.equal(sw1, sw2);
  assert.equal(manifest1.bundleHash, manifest2.bundleHash);
  assert.equal(manifest1.cacheName, manifest2.cacheName);
  assert.match(manifest1.bundleHash, /^[0-9a-f]{64}$/);
  assert.equal(manifest1.cacheName, `campfire-shell-v${manifest1.version}-${manifest1.bundleHash.slice(0, 12)}`);
  assert.ok(sw1.includes(`const CACHE_NAME = "${manifest1.cacheName}";`));

  // Independently verify SHA-256 over sorted bundle assets.
  const sortedFiles = [...manifest1.files].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const hasher = createHash("sha256");
  for (const rel of sortedFiles) {
    const srcPath =
      rel === "sw.js"
        ? path.join(WEB_ROOT, "src", "sw.js")
        : rel.startsWith("src/")
          ? path.join(WEB_ROOT, rel)
          : path.join(WEB_ROOT, "public", rel);
    hasher.update(`${rel}\0`);
    hasher.update(await readFile(srcPath));
    hasher.update("\0");
  }
  assert.equal(manifest1.bundleHash, hasher.digest("hex"));

  // Source template remains unstamped.
  const srcSw = await readFile(path.join(WEB_ROOT, "src", "sw.js"), "utf8");
  assert.ok(srcSw.includes('const CACHE_NAME = "campfire-shell-v0.15.0";'));
});
