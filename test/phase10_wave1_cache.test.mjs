import test from "node:test";
import assert from "node:assert/strict";

import { CampfireApp } from "../src/app.js";
import { createMemoryStoreAdapter, EncryptedCache } from "../src/cache.js";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  deriveCacheCryptoKey,
  generateAesKeyBytes,
  utf8Decode,
  utf8Encode,
} from "../src/crypto.js";
import { CampfireWsClient } from "../src/ws.js";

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
    removeAttribute(k) {
      this.attrs.delete(k);
    }
  }

  const prevDocument = globalThis.document;
  const prevLocalStorage = globalThis.localStorage;
  const prevWindow = globalThis.window;
  const store = new Map();

  const root = new FakeNode("div");
  const documentElement = new FakeNode("html");
  documentElement.style = {
    props: new Map(),
    setProperty(k, v) {
      this.props.set(k, v);
    },
    getPropertyValue(k) {
      return this.props.get(k) ?? "";
    },
  };

  globalThis.document = {
    documentElement,
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
  };
  globalThis.localStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  globalThis.window = {
    addEventListener: () => {},
    removeEventListener: () => {},
    location: { protocol: "https:", host: "campfire.test" },
  };

  return {
    root,
    restore() {
      globalThis.document = prevDocument;
      globalThis.localStorage = prevLocalStorage;
      globalThis.window = prevWindow;
    },
  };
}

class FakeWebSocket {
  constructor(url) {
    this.url = url;
    this.readyState = 0;
    this.sent = [];
    this.listeners = new Map();
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  emit(type, event = {}) {
    for (const fn of this.listeners.get(type) ?? []) {
      fn(event);
    }
  }
  send(data) {
    this.sent.push(JSON.parse(data));
  }
  close(code = 1000, reason = "") {
    this.readyState = 3;
    this.emit("close", { code, reason });
  }
}

test("deriveCacheCryptoKey returns non-extractable deterministic AES-GCM key scoped to server/user", async () => {
  await assert.rejects(() => deriveCacheCryptoKey(new Uint8Array(16), "scope-a"), TypeError);
  await assert.rejects(() => deriveCacheCryptoKey("not-bytes", "scope-a"), TypeError);

  const vaultKey = await generateAesKeyBytes();
  const scopeA = "https://campfire.example|user-1";
  const scopeB = "https://campfire.example|user-2";

  const keyA1 = await deriveCacheCryptoKey(vaultKey, scopeA);
  const keyA2 = await deriveCacheCryptoKey(vaultKey, scopeA);
  const keyB = await deriveCacheCryptoKey(vaultKey, scopeB);

  assert.equal(keyA1.extractable, false);
  assert.equal(keyA1.algorithm.name, "AES-GCM");
  assert.deepEqual(Array.from(keyA1.usages).sort(), ["decrypt", "encrypt"]);
  await assert.rejects(() => globalThis.crypto.subtle.exportKey("raw", keyA1));

  const pt = "deterministic vault-derived payload";
  const aad = utf8Encode("campfire-cache-v1:test");
  const { iv, ciphertext } = await aesGcmEncrypt(keyA1, pt, aad);
  const decSame = await aesGcmDecrypt(keyA2, iv, ciphertext, aad);
  assert.equal(utf8Decode(decSame), pt);

  await assert.rejects(() => aesGcmDecrypt(keyB, iv, ciphertext, aad));
});

test("EncryptedCache rejects extractable CryptoKey and non-AES-GCM keys", async () => {
  const raw = await generateAesKeyBytes();
  const extractableKey = await globalThis.crypto.subtle.importKey(
    "raw",
    raw,
    { name: "AES-GCM" },
    true,
    ["encrypt", "decrypt"],
  );
  assert.throws(() => new EncryptedCache({ cryptoKey: extractableKey }), TypeError);

  const hmacKey = await globalThis.crypto.subtle.importKey(
    "raw",
    raw,
    { name: "HMAC", hash: "SHA-384" },
    false,
    ["sign"],
  );
  assert.throws(() => new EncryptedCache({ cryptoKey: hmacKey }), TypeError);
  assert.throws(() => new EncryptedCache({}), TypeError);
});

test("EncryptedCache cross-user isolation and purgeUnreadable()", async () => {
  const adapter = createMemoryStoreAdapter();
  const vaultKeyA = await generateAesKeyBytes();
  const vaultKeyB = await generateAesKeyBytes();

  const keyA = await deriveCacheCryptoKey(vaultKeyA, "https://a.test|alice");
  const keyB = await deriveCacheCryptoKey(vaultKeyB, "https://a.test|bob");

  const cacheA = new EncryptedCache({ cryptoKey: keyA, adapter });
  await cacheA.setJson("msg:ch-1:1", { text: "alice private note" });
  await cacheA.setJson("msg:ch-1:2", { text: "alice second note" });

  // Bob opens the same store: Alice's entries are unreadable and purged.
  const cacheB = new EncryptedCache({ cryptoKey: keyB, adapter });
  await cacheB.setJson("msg:ch-2:1", { text: "bob private note" });
  const removed = await cacheB.purgeUnreadable();
  assert.equal(removed, 2);
  assert.deepEqual(await adapter.keys(), ["msg:ch-2:1"]);
  assert.deepEqual(await cacheB.getJson("msg:ch-2:1"), { text: "bob private note" });
});

test("EncryptedCache raw dump stores strictly { iv, ciphertext, ts, size } with zero plaintext", async () => {
  const adapter = createMemoryStoreAdapter();
  const vaultKey = await generateAesKeyBytes();
  const cryptoKey = await deriveCacheCryptoKey(vaultKey, "https://a.test|alice");
  const cache = new EncryptedCache({ cryptoKey, adapter });

  const secret = "ULTRA_SECRET_PHASE10_TEXT_42";
  await cache.setJson("msg:ch-9:1", { body: secret, channel: "secret-room" });

  const raw = adapter._dumpRaw();
  const rec = raw["msg:ch-9:1"];
  assert.deepEqual(Object.keys(rec).sort(), ["ciphertext", "iv", "size", "ts"]);
  assert.equal(typeof rec.iv, "string");
  assert.equal(typeof rec.ciphertext, "string");
  assert.equal(typeof rec.ts, "number");
  assert.equal(typeof rec.size, "number");
  assert.equal(rec.size, rec.ciphertext.length);
  const serialized = JSON.stringify(raw);
  assert.equal(serialized.includes(secret), false);
  assert.equal(serialized.includes("secret-room"), false);
});

test("EncryptedCache LRU eviction enforces maxEntries and preserves recently read entry", async () => {
  const adapter = createMemoryStoreAdapter();
  const vaultKey = await generateAesKeyBytes();
  const cryptoKey = await deriveCacheCryptoKey(vaultKey, "https://a.test|alice");
  const cache = new EncryptedCache({ cryptoKey, adapter, maxEntries: 3 });

  await cache.setJson("k1", { v: 1 });
  await cache.setJson("k2", { v: 2 });
  await cache.setJson("k3", { v: 3 });

  // Touch k1 so k2 becomes the least recently used entry.
  assert.deepEqual(await cache.getJson("k1"), { v: 1 });
  const rawAfterRead = adapter._dumpRaw();
  assert.ok(rawAfterRead.k1.ts > rawAfterRead.k3.ts);

  // Inserting k4 must evict k2 (oldest ts), keeping k1, k3, k4.
  await cache.setJson("k4", { v: 4 });
  const remaining = (await adapter.keys()).sort();
  assert.deepEqual(remaining, ["k1", "k3", "k4"]);
  assert.deepEqual(await cache.getJson("k1"), { v: 1 });
  assert.equal(await cache.getJson("k2"), null);
});

test("EncryptedCache LRU eviction enforces maxBytes and preserves recently read entry", async () => {
  const adapter = createMemoryStoreAdapter();
  const vaultKey = await generateAesKeyBytes();
  const cryptoKey = await deriveCacheCryptoKey(vaultKey, "https://a.test|alice");

  // Measure actual stored ciphertext base64 length for one 100-char payload.
  const probe = new EncryptedCache({ cryptoKey, adapter });
  const payload = "x".repeat(100);
  await probe.setJson("p1", { data: payload });
  const oneEntrySize = adapter._dumpRaw().p1.size;
  await adapter.clear();

  // Allow exactly 2 entries worth of ciphertext bytes.
  const maxBytes = oneEntrySize * 2;
  const cache = new EncryptedCache({ cryptoKey, adapter, maxEntries: 100, maxBytes });

  await cache.setJson("b1", { data: payload });
  await cache.setJson("b2", { data: payload });
  // Touch b1 so b2 becomes least recently used.
  assert.deepEqual(await cache.getJson("b1"), { data: payload });

  // Insert b3 -> must evict b2 to stay within maxBytes.
  await cache.setJson("b3", { data: payload });
  const remaining = (await adapter.keys()).sort();
  assert.deepEqual(remaining, ["b1", "b3"]);
  const totalSize = Object.values(adapter._dumpRaw()).reduce((acc, r) => acc + r.size, 0);
  assert.ok(totalSize <= maxBytes, `totalSize ${totalSize} exceeded maxBytes ${maxBytes}`);
});

test("initEncryptedCache derives deterministic vault-scoped key when _e2ee.vaultKey is present", async () => {
  const dom = createMinimalDomEnv();
  try {
    const adapter = createMemoryStoreAdapter();
    const vaultKey = await generateAesKeyBytes();

    const app1 = new CampfireApp(dom.root);
    app1.state.serverUrl = "https://campfire.example";
    app1.state.user = { id: "user-abc" };
    app1._e2ee.vaultKey = new Uint8Array(vaultKey);
    await app1.initEncryptedCache({ adapter });
    await app1.cache.setJson("msg:ch-1:10", { body: "persists across sessions" });

    // Re-open with a fresh app instance having the same vaultKey, serverUrl, and user.id.
    const app2 = new CampfireApp(dom.root);
    app2.state.serverUrl = "https://campfire.example";
    app2.state.user = { id: "user-abc" };
    app2._e2ee.vaultKey = new Uint8Array(vaultKey);
    await app2.initEncryptedCache({ adapter });
    assert.deepEqual(await app2.cache.getJson("msg:ch-1:10"), { body: "persists across sessions" });

    // Different user scope cannot read the entry and purges it.
    const app3 = new CampfireApp(dom.root);
    app3.state.serverUrl = "https://campfire.example";
    app3.state.user = { id: "user-xyz" };
    app3._e2ee.vaultKey = new Uint8Array(vaultKey);
    await app3.initEncryptedCache({ adapter });
    assert.deepEqual(await adapter.keys(), []);

    // Without vaultKey, falls back to ephemeral random key.
    await app3.cache.setJson("ephemeral", { ok: true });
    const appUnauth = new CampfireApp(dom.root);
    appUnauth._e2ee.vaultKey = null;
    await appUnauth.initEncryptedCache({ adapter });
    assert.deepEqual(await adapter.keys(), []);

    app1.destroy();
    app2.destroy();
    app3.destroy();
    appUnauth.destroy();
  } finally {
    dom.restore();
  }
});

test("WS subscribeChannel and selectChannel send subscribe_channel only when connected and authenticated", async () => {
  const dom = createMinimalDomEnv();
  try {
    let socket = null;
    const ws = new CampfireWsClient({
      url: "wss://campfire.example/api/v1/ws",
      getToken: () => "jwt-token-test",
      WebSocketImpl: class extends FakeWebSocket {
        constructor(url) {
          super(url);
          socket = this;
        }
      },
      heartbeatMs: 60000,
    });

    // Safe no-op before connect.
    assert.equal(ws.subscribeChannel("ch-early"), false);

    ws.connect();
    socket.readyState = 1;
    socket.emit("open");
    // Auth sent, but not yet auth_ok.
    assert.equal(socket.sent.length, 1);
    assert.equal(ws.subscribeChannel("ch-pre-auth"), false);
    assert.equal(socket.sent.length, 1);

    // After auth_ok, subscribeChannel emits the exact frame.
    socket.emit("message", { data: JSON.stringify({ type: "auth_ok" }) });
    assert.equal(ws.subscribeChannel("ch-general"), true);
    assert.deepEqual(socket.sent[1], { type: "subscribe_channel", channel_id: "ch-general" });

    // CampfireApp.selectChannel calls ws.subscribeChannel best-effort.
    const app = new CampfireApp(dom.root);
    app.ws = ws;
    app.state.demoMode = true;
    await app.selectChannel("ch-video");
    assert.deepEqual(socket.sent[2], { type: "subscribe_channel", channel_id: "ch-video" });

    // Disconnect makes subscribeChannel a safe no-op again.
    ws.disconnect();
    await app.selectChannel("ch-ops");
    assert.equal(app.state.activeChannelId, "ch-ops");
    app.destroy();
  } finally {
    dom.restore();
  }
});
